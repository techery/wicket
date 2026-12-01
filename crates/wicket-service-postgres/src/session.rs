//! One client connection, from its first packet to the relay.
//!
//! The client is a command inside the sandbox, connected through a Unix
//! socket only that run can reach. It is not asked for a password. What it
//! may ask for is checked here, before the real server hears of it:
//!
//! 1. The first packet is classified. A cancel request is routed and
//!    answered by hanging up. Requests for encryption are declined.
//! 2. The startup packet must name the configured role, a permitted
//!    database, and no replication.
//! 3. The service signs in to the real server as that role.
//! 4. The client gets the server's parameters and a cancel key of its own.
//!    From the first ReadyForQuery on, bytes are relayed unread.
//!
//! A service may listen on a loopback port instead, for clients that cannot
//! use a socket. Every process on the machine can reach a port, so there a
//! client first proves, by SCRAM, that it holds the password made for the
//! run. Until it has, it is told nothing about the service and the real
//! server does not hear of it.
use crate::{
    cancel::{Registration, Registry},
    config::Settings,
    scram,
    upstream::{self, Stream, Upstream},
    wire::{self, Authentication, First},
};
use anyhow::{Context, Result, ensure};
use std::{ffi::OsString, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    time::{Instant, timeout, timeout_at},
};
use wicket_service::{
    BoxFuture, Io, Listen, Outcome, Peer, Run, Service, Sessions, Target, splice,
};

/// From accepting a client to relaying for it: reading its request, reaching
/// the server and signing in. A client or a server that stalls does not hold
/// a connection, or a session slot, for longer.
const DEADLINE: Duration = Duration::from_secs(15);

/// Time for a client to take the error that ends its connection.
const FAREWELL: Duration = Duration::from_secs(2);

/// What a server may send between accepting the role and its first
/// ReadyForQuery: some twenty parameters and a key.
const MAX_WELCOME: usize = 256 * 1024;

/// Keys handed to clients are as long as PostgreSQL 18 makes its own.
const KEY_LENGTH_3_0: usize = 4;
const KEY_LENGTH_3_2: usize = 32;

/// Why a connection ends before the relay, and what the client is told.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Nothing: the peer does not speak the protocol, or is gone.
    Silent,
    /// An error of this service's own making. `detail` is for whoever
    /// started the run and is never sent to the client.
    Local {
        code: String,
        message: String,
        detail: Option<String>,
    },
    /// The real server's error, where it may be shown.
    Upstream(wire::Fields),
}

impl Refusal {
    pub(crate) fn local(code: &str, message: impl Into<String>) -> Self {
        Self::Local {
            code: code.to_owned(),
            message: message.into(),
            detail: None,
        }
    }

    /// The same refusal, with the reason only the launcher is to know.
    pub(crate) fn because(self, why: String) -> Self {
        match self {
            Self::Local { code, message, .. } => Self::Local {
                code,
                message,
                detail: Some(why),
            },
            other => other,
        }
    }

    /// Why, for whoever started the run. A server's own words are passed on
    /// only where [`Upstream::refused`] found them fit to show.
    pub(crate) fn reason(&self) -> String {
        match self {
            Self::Silent => "a client did not send a PostgreSQL request".into(),
            Self::Local {
                message,
                detail: Some(detail),
                ..
            } => format!("{message}: {detail}"),
            Self::Local { message, .. } => message.clone(),
            Self::Upstream(fields) => {
                let field = |wanted: u8| {
                    fields
                        .iter()
                        .find(|(code, _)| *code == wanted)
                        .map_or("", |(_, value)| value.as_str())
                };
                format!("the server refused: {} ({})", field(b'M'), field(b'C'))
            }
        }
    }

    /// The ErrorResponse for the client. A local message names the service,
    /// so it is not taken for the server's.
    fn response(&self, service: &str) -> Option<Vec<u8>> {
        match self {
            Self::Silent => None,
            Self::Local { code, message, .. } => {
                let message = format!("wicket service {service}: {message}");
                Some(wire::error_response(&[
                    (b'S', "FATAL"),
                    (b'V', "FATAL"),
                    (b'C', code.as_str()),
                    (b'M', message.as_str()),
                ]))
            }
            Self::Upstream(fields) => Some(wire::error_response(fields)),
        }
    }
}

/// A client's StartupMessage.
#[derive(Debug, PartialEq, Eq)]
struct Startup {
    version: u32,
    parameters: Vec<(String, String)>,
}

impl Startup {
    fn parse(version: u32, body: &[u8]) -> Result<Self, Refusal> {
        let (major, minor) = (version >> 16, version & 0xffff);
        // 3.1 was never used: PostgreSQL skipped it and refuses it too.
        if major != 3 || minor == 1 {
            return Err(Refusal::local(
                "0A000",
                format!(
                    "unsupported frontend protocol {major}.{minor}: \
                     this service speaks 3.0 and 3.2"
                ),
            ));
        }
        let parameters = wire::parameters(body).map_err(|flaw| {
            Refusal::local(
                upstream::VIOLATION,
                format!("invalid startup packet: {}", flaw.0),
            )
        })?;
        let startup = Self {
            version,
            parameters,
        };
        if startup.get("user").is_none_or(str::is_empty) {
            return Err(Refusal::local(
                upstream::UNAUTHORIZED,
                "no PostgreSQL user name specified in startup packet",
            ));
        }
        Ok(startup)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }

    fn user(&self) -> &str {
        self.get("user").unwrap_or_default()
    }

    /// The database asked for. As on a real server, the role's name when
    /// none is given.
    fn database(&self) -> &str {
        self.get("database")
            .filter(|name| !name.is_empty())
            .unwrap_or(self.user())
    }

    /// Whether the client speaks 3.2, where cancel keys vary in length.
    fn long_keys(&self) -> bool {
        self.version & 0xffff >= 2
    }

    fn key_length(&self) -> usize {
        if self.long_keys() {
            KEY_LENGTH_3_2
        } else {
            KEY_LENGTH_3_0
        }
    }

    /// Protocol options, which are requests to the server the client talks
    /// to. That is this service, and it knows none.
    fn options(&self) -> Vec<&str> {
        self.parameters
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| name.starts_with("_pq_."))
            .collect()
    }

    /// NegotiateProtocolVersion, when the client asked for a version newer
    /// than 3.2 or for protocol options: the version it gets, and the
    /// options it does not.
    fn negotiation(&self) -> Option<Vec<u8>> {
        let options = self.options();
        (self.version > wire::PROTOCOL_3_2 || !options.is_empty()).then(|| {
            let newest = if self.long_keys() {
                wire::PROTOCOL_3_2
            } else {
                wire::PROTOCOL_3_0
            };
            wire::negotiate_protocol_version(newest, &options)
        })
    }

    /// Session settings the server receives as the client sent them. The
    /// role and the database are decided here, and protocol options end
    /// here.
    fn settings(&self) -> Vec<(&str, &str)> {
        self.parameters
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .filter(|(name, _)| !matches!(*name, "user" | "database") && !name.starts_with("_pq_."))
            .collect()
    }
}

/// What a connection opens with, once requests for encryption are answered.
#[derive(Debug, PartialEq, Eq)]
enum Hello {
    Cancel { pid: u32, key: Vec<u8> },
    Startup(Startup),
}

/// Reads up to the packet that says what the client wants. A client may
/// first ask for TLS and for GSSAPI encryption, once each. The socket is
/// local and offers neither, as a real server answers on its own socket,
/// and the client carries on in the clear.
async fn greet<C: Io + ?Sized>(client: &mut C) -> Result<Hello, Refusal> {
    let (mut tls, mut gss) = (false, false);
    loop {
        // A packet that is not PostgreSQL's gets no answer. That includes a
        // TLS handshake sent without asking.
        match wire::read_first(client)
            .await
            .map_err(|_| Refusal::Silent)?
        {
            First::SslRequest if !tls => tls = true,
            First::GssEncRequest if !gss => gss = true,
            First::SslRequest | First::GssEncRequest => return Err(Refusal::Silent),
            First::Cancel { pid, key } => return Ok(Hello::Cancel { pid, key }),
            First::Startup { version, body } => {
                return Startup::parse(version, &body).map(Hello::Startup);
            }
        }
        client.write_all(b"N").await.map_err(|_| Refusal::Silent)?;
    }
}

/// One configured service for one run.
pub(crate) struct Endpoint {
    target: Target,
    settings: Settings,
    upstream: Upstream,
    cancels: Registry,
    deadline: Duration,
}

/// A session that reached the server. Dropping it gives back the slot and
/// forgets the cancel key.
struct Live {
    upstream: Stream,
    _slot: wicket_service::Session,
    _cancel: Option<Registration>,
}

impl Endpoint {
    pub(crate) fn new(target: Target, settings: Settings, run: &Run) -> Result<Self> {
        let variable = &settings.password_env;
        let password = run
            .keyring
            .text(variable)
            .with_context(|| format!("the password of the role {:?}", settings.user))?;
        // Bytes that mean the same to every sign-in method. Other text
        // would first need the normalisation SCRAM prescribes (SASLprep),
        // and a zero byte ends a password on the wire.
        ensure!(
            password
                .get()?
                .bytes()
                .all(|byte| byte.is_ascii() && byte != 0),
            "the password in {variable} holds a zero byte or characters outside ASCII, \
             which this service cannot send yet"
        );
        Ok(Self {
            upstream: Upstream {
                user: settings.user.clone(),
                password,
                transport: settings.transport(&target)?,
                network: run.network.clone(),
            },
            target,
            settings,
            cancels: Registry::new(),
            deadline: DEADLINE,
        })
    }

    /// The database a startup request may open, when the request is one
    /// this service passes on at all.
    fn admit<'a>(&self, startup: &'a Startup) -> Result<&'a str, Refusal> {
        let role = &self.settings.user;
        if startup.user() != role {
            return Err(Refusal::local(
                upstream::UNAUTHORIZED,
                format!(
                    "this service signs in as {role:?}; connect as user {role:?}, not {:?}",
                    startup.user()
                ),
            ));
        }
        // A replication connection streams the write-ahead log of the
        // whole cluster, whatever databases the profile lists.
        if startup.get("replication").is_some() {
            return Err(Refusal::local(
                "42501",
                "replication connections are not allowed",
            ));
        }
        let database = startup.database();
        let allowed = self.settings.databases.as_deref();
        if let Some(allowed) = allowed.filter(|list| !list.iter().any(|name| name == database)) {
            let allowed: Vec<String> = allowed.iter().map(|name| format!("{name:?}")).collect();
            return Err(Refusal::local(
                "42501",
                format!(
                    "database {database:?} is not allowed; the profile allows {}",
                    allowed.join(", ")
                ),
            ));
        }
        Ok(database)
    }

    /// Takes a session slot, signs in upstream and brings the client to the
    /// point where both sides only need their bytes relayed.
    /// Makes a client of a loopback port show that it holds the run's
    /// password, by SCRAM-SHA-256: the password is not sent, and the client
    /// learns in turn that this end holds it too. Every driver has it.
    async fn prove<C: Io + ?Sized>(&self, client: &mut C, secret: &str) -> Result<(), Refusal> {
        // The wording a server uses, so that drivers and people know it.
        let wrong = || {
            Refusal::local(
                "28P01",
                "password authentication failed: this port takes the password the run was given",
            )
        };
        let violation = || Refusal::local(upstream::VIOLATION, "invalid sign-in message");
        let gone = |_| Refusal::Silent;
        let mut server = scram::Server::fresh(secret.as_bytes())
            .ok_or_else(|| Refusal::local(upstream::BROKEN, "no randomness for the sign-in"))?;
        let offer = Authentication::Sasl(vec![scram::MECHANISM.to_owned()]);
        client
            .write_all(&wire::authentication_message(&offer))
            .await
            .map_err(gone)?;
        let answer = |kind: u8, body: Vec<u8>| (kind == b'p').then_some(body).ok_or_else(violation);
        // SASLInitialResponse: the mechanism's name, a length, and the
        // client's first message.
        let (kind, initial) = wire::read_message(client, wire::MAX_MESSAGE)
            .await
            .map_err(gone)?;
        let initial = answer(kind, initial)?;
        let end = initial
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(violation)?;
        if &initial[..end] != scram::MECHANISM.as_bytes() {
            return Err(violation());
        }
        let first = initial
            .get(end + 5..)
            .and_then(|data| std::str::from_utf8(data).ok())
            .ok_or_else(violation)?;
        let challenge = server.first(first).ok_or_else(violation)?;
        let challenge = Authentication::SaslContinue(challenge.into_bytes());
        client
            .write_all(&wire::authentication_message(&challenge))
            .await
            .map_err(gone)?;
        let (kind, proof) = wire::read_message(client, wire::MAX_MESSAGE)
            .await
            .map_err(gone)?;
        let proof = answer(kind, proof)?;
        let signature = std::str::from_utf8(&proof)
            .ok()
            .and_then(|proof| server.finish(proof))
            .ok_or_else(wrong)?;
        let last = Authentication::SaslFinal(signature.into_bytes());
        client
            .write_all(&wire::authentication_message(&last))
            .await
            .map_err(gone)
    }

    async fn open<C: Io + ?Sized>(
        &self,
        client: &mut C,
        startup: &Startup,
        peer: &Peer,
        sessions: &Sessions,
    ) -> Result<Live, Refusal> {
        if let Some(answer) = startup.negotiation() {
            client
                .write_all(&answer)
                .await
                .map_err(|_| Refusal::Silent)?;
        }
        // First who it is, then what it may have: an unproven client is not
        // told which role or databases this service has.
        if let Peer::Unproven(secret) = peer {
            self.prove(client, secret).await?;
        }
        let database = self.admit(startup)?;
        let slot = sessions
            .try_acquire()
            .ok_or_else(|| Refusal::local("53300", "too many connections through this service"))?;

        let (mut upstream, address) = self.upstream.connect().await?;
        let notices = self
            .upstream
            .login(&mut upstream, database, &startup.settings())
            .await?;

        // Everything up to the first ReadyForQuery is collected and sent at
        // once: the client learns that it is in only when the session is
        // usable, or else gets one error.
        let mut welcome = wire::authentication_message(&Authentication::Ok);
        welcome.extend(notices);
        let mut cancel = None;
        let violation = || {
            Refusal::local(
                upstream::VIOLATION,
                "the upstream server did not follow the PostgreSQL protocol",
            )
        };
        loop {
            let (kind, body) = upstream::receive(&mut upstream).await?;
            match kind {
                // ParameterStatus and notices pass as they are.
                b'S' | b'N' => welcome.extend(wire::message(kind, &body)),
                // BackendKeyData: the client gets the process id and a key
                // of its own. The server's key stays in the registry.
                b'K' if cancel.is_none() => {
                    let (pid, real) = wire::backend_key(&body).map_err(|_| violation())?;
                    let (local, registration) = self
                        .cancels
                        .register(pid, real, address, startup.key_length())
                        .ok_or_else(|| {
                            Refusal::local(upstream::BROKEN, "no randomness for a cancel key")
                        })?;
                    welcome.extend(wire::backend_key_data(pid, &local));
                    cancel = Some(registration);
                }
                b'v' => {}
                b'E' => return Err(self.upstream.refused(&body)),
                b'Z' => {
                    welcome.extend(wire::message(kind, &body));
                    break;
                }
                _ => return Err(violation()),
            }
            if welcome.len() > MAX_WELCOME {
                return Err(violation());
            }
        }
        client
            .write_all(&welcome)
            .await
            .map_err(|_| Refusal::Silent)?;
        Ok(Live {
            upstream,
            _slot: slot,
            _cancel: cancel,
        })
    }

    /// Passes a cancel request on if it presents a key this service handed
    /// out. Like a real server, the client is told nothing either way.
    async fn cancel(&self, pid: u32, key: &[u8], deadline: Instant) -> Outcome {
        // A key that names no session is the usual fate of a cancel that
        // arrives after its query has finished. Nothing is passed on.
        let Some(route) = self.cancels.route(pid, key) else {
            return Outcome::Ignored;
        };
        let Some(_permit) = self.cancels.permit() else {
            return Outcome::Ignored;
        };
        let forward = self.upstream.cancel(route.address, pid, &route.key);
        match timeout_at(deadline, forward).await {
            Ok(Ok(())) => Outcome::Handled,
            _ => Outcome::Failed("a cancel request could not be passed on to the server".into()),
        }
    }

    async fn refuse(&self, client: &mut dyn Io, refusal: &Refusal) {
        if let Some(response) = refusal.response(&self.target.name) {
            let _ = timeout(FAREWELL, async {
                client.write_all(&response).await?;
                client.shutdown().await
            })
            .await;
        }
    }

    async fn run(&self, mut client: Box<dyn Io>, peer: Peer, sessions: Sessions) -> Outcome {
        let deadline = Instant::now() + self.deadline;
        let startup = match timeout_at(deadline, greet(&mut *client)).await {
            Ok(Ok(Hello::Startup(startup))) => startup,
            // The client stays connected until the request has been passed
            // on: clients take the hang-up as "delivered". A cancel request
            // proves itself with its key, on a port as on the socket.
            Ok(Ok(Hello::Cancel { pid, key })) => return self.cancel(pid, &key, deadline).await,
            Ok(Err(refusal)) => {
                self.refuse(&mut *client, &refusal).await;
                return Outcome::Failed(refusal.reason());
            }
            Err(_) => {
                return Outcome::Failed("a client did not say what it wants in time".into());
            }
        };
        let opening = self.open(&mut *client, &startup, &peer, &sessions);
        let opened = timeout_at(deadline, opening).await.unwrap_or_else(|_| {
            Err(Refusal::local(
                upstream::UNREACHABLE,
                "the upstream server did not complete the sign-in in time",
            ))
        });
        match opened {
            Ok(mut live) => {
                // Neither side was read beyond the messages handled above,
                // so whatever either sent early is relayed now.
                splice(&mut *client, &mut live.upstream).await;
                Outcome::Connected
            }
            Err(refusal) => {
                self.refuse(&mut *client, &refusal).await;
                Outcome::Failed(refusal.reason())
            }
        }
    }
}

impl Service for Endpoint {
    fn socket_name(&self) -> String {
        // libpq and most drivers find a server by this name in a directory.
        format!(".s.PGSQL.{}", self.target.port)
    }

    fn listen(&self) -> Listen {
        self.settings.listen
    }

    fn environment(&self, endpoint: &wicket_service::Endpoint<'_>) -> Vec<(String, OsString)> {
        self.settings.environment(&self.target, endpoint)
    }

    fn serve(
        self: Arc<Self>,
        client: Box<dyn Io>,
        peer: Peer,
        sessions: Sessions,
    ) -> BoxFuture<'static, Outcome> {
        Box::pin(async move { self.run(client, peer, sessions).await })
    }
}

#[cfg(test)]
impl Endpoint {
    pub(crate) fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    pub(crate) fn live_sessions(&self) -> usize {
        self.cancels.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup(version: u32, parameters: &[(&str, &str)]) -> Result<Startup, Refusal> {
        let packet = wire::startup(version, parameters);
        Startup::parse(version, &packet[8..])
    }

    fn code(refusal: &Refusal) -> &str {
        match refusal {
            Refusal::Local { code, .. } => code,
            other => panic!("not a local refusal: {other:?}"),
        }
    }

    #[test]
    fn a_startup_request_needs_a_supported_version_and_a_user() {
        let ok = startup(wire::PROTOCOL_3_0, &[("user", "app")]).unwrap();
        assert_eq!((ok.user(), ok.database()), ("app", "app"));
        let named = startup(
            wire::PROTOCOL_3_0,
            &[("database", "appdb"), ("user", "app")],
        )
        .unwrap();
        assert_eq!(named.database(), "appdb");
        // An empty database name means the default, as on a real server.
        let empty = startup(wire::PROTOCOL_3_0, &[("user", "app"), ("database", "")]).unwrap();
        assert_eq!(empty.database(), "app");

        for version in [0x0002_0000, 0x0004_0000, 0x0003_0001, 0x04d2_1631] {
            let refusal = startup(version, &[("user", "app")]).unwrap_err();
            assert_eq!(code(&refusal), "0A000", "{version:#x}");
        }
        for parameters in [&[][..], &[("database", "appdb")], &[("user", "")]] {
            let refusal = startup(wire::PROTOCOL_3_0, parameters).unwrap_err();
            assert_eq!(code(&refusal), "28000", "{parameters:?}");
        }
        let refusal = Startup::parse(wire::PROTOCOL_3_0, b"user\0app\0").unwrap_err();
        assert_eq!(code(&refusal), "08P01");
        let refusal = Startup::parse(wire::PROTOCOL_3_0, b"user\0a\0user\0b\0\0").unwrap_err();
        assert_eq!(code(&refusal), "08P01");
    }

    #[test]
    fn the_version_decides_the_key_length_and_what_is_negotiated() {
        let plain = startup(wire::PROTOCOL_3_0, &[("user", "app")]).unwrap();
        assert_eq!(plain.key_length(), 4);
        assert_eq!(plain.negotiation(), None);

        let newer = startup(wire::PROTOCOL_3_2, &[("user", "app")]).unwrap();
        assert_eq!(newer.key_length(), 32);
        assert_eq!(newer.negotiation(), None);

        // A version from the future is answered with the newest known one.
        let future = startup(0x0003_0007, &[("user", "app")]).unwrap();
        assert_eq!(future.key_length(), 32);
        assert_eq!(
            future.negotiation(),
            Some(wire::negotiate_protocol_version(wire::PROTOCOL_3_2, &[]))
        );

        // Protocol options are named back to the client, whatever its
        // version, and never reach the server.
        let options = startup(
            wire::PROTOCOL_3_0,
            &[
                ("user", "app"),
                ("_pq_.bogus", "1"),
                ("application_name", "psql"),
                ("_pq_.other", "x"),
                ("database", "appdb"),
                ("options", "-c statement_timeout=5s"),
            ],
        )
        .unwrap();
        assert_eq!(
            options.negotiation(),
            Some(wire::negotiate_protocol_version(
                wire::PROTOCOL_3_0,
                &["_pq_.bogus", "_pq_.other"]
            ))
        );
        assert_eq!(
            options.settings(),
            [
                ("application_name", "psql"),
                ("options", "-c statement_timeout=5s")
            ]
        );
    }

    /// What a client that sends `packets` and then nothing asked for, and
    /// what it was answered meanwhile.
    async fn greeted(packets: &[&[u8]]) -> (Result<Hello, Refusal>, Vec<u8>) {
        let (mut near, mut far) = tokio::io::duplex(64 * 1024);
        far.write_all(&packets.concat()).await.unwrap();
        far.shutdown().await.unwrap();
        let hello = greet(&mut near).await;
        drop(near);
        let mut answers = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut far, &mut answers)
            .await
            .unwrap();
        (hello, answers)
    }

    #[tokio::test]
    async fn encryption_requests_are_declined_once_each_before_the_real_request() {
        let ssl: &[u8] = &wire::SSL_REQUEST_PACKET;
        let gss: &[u8] = &[&[0u8, 0, 0, 8][..], &wire::GSSENC_REQUEST.to_be_bytes()].concat();
        let start: &[u8] = &wire::startup(wire::PROTOCOL_3_0, &[("user", "app")]);
        let cancel: &[u8] = &wire::cancel_request(7, &[1, 2, 3, 4]);
        let tls_hello: &[u8] = &[0x16, 3, 1, 0, 0xf1, 1, 0, 0];

        let session = Hello::Startup(Startup {
            version: wire::PROTOCOL_3_0,
            parameters: vec![("user".into(), "app".into())],
        });
        for (packets, answers) in [
            (&[start][..], &b""[..]),
            (&[ssl, start], b"N"),
            (&[gss, ssl, start], b"NN"),
            (&[ssl, gss, start], b"NN"),
        ] {
            let (hello, answered) = greeted(packets).await;
            assert_eq!(hello.as_ref(), Ok(&session), "{packets:?}");
            assert_eq!(answered, answers, "{packets:?}");
        }

        // A cancel request may also follow a declined request: clients on
        // TCP ask for TLS before every connection.
        let wanted = Hello::Cancel {
            pid: 7,
            key: vec![1, 2, 3, 4],
        };
        for (packets, answers) in [
            (&[cancel][..], &b""[..]),
            (&[ssl, cancel], b"N"),
            (&[gss, ssl, cancel], b"NN"),
        ] {
            let (hello, answered) = greeted(packets).await;
            assert_eq!(hello.as_ref(), Ok(&wanted), "{packets:?}");
            assert_eq!(answered, answers, "{packets:?}");
        }

        // Asking twice for the same thing, a TLS hello after the refusal,
        // and a client that never says what it wants.
        for (packets, answers) in [
            (&[ssl, ssl, start][..], &b"N"[..]),
            (&[gss, gss, start], b"N"),
            (&[ssl, gss, ssl], b"NN"),
            (&[ssl, tls_hello], b"N"),
            (&[tls_hello], b""),
            (&[ssl], b"N"),
            (&[], b""),
        ] {
            let (hello, answered) = greeted(packets).await;
            assert_eq!(hello, Err(Refusal::Silent), "{packets:?}");
            assert_eq!(answered, answers, "{packets:?}");
        }
    }

    #[test]
    fn a_local_error_names_the_service_and_a_server_error_is_passed_as_given() {
        let local = Refusal::local("53300", "too many connections through this service");
        let fields = wire::error_fields(&local.response("db").unwrap()[5..]).unwrap();
        assert_eq!(
            fields,
            [
                (b'S', "FATAL".to_owned()),
                (b'V', "FATAL".to_owned()),
                (b'C', "53300".to_owned()),
                (
                    b'M',
                    "wicket service db: too many connections through this service".to_owned()
                ),
            ]
        );
        let theirs = vec![
            (b'C', "3D000".to_owned()),
            (b'M', "no such database".to_owned()),
        ];
        let response = Refusal::Upstream(theirs.clone()).response("db").unwrap();
        assert_eq!(wire::error_fields(&response[5..]).unwrap(), theirs);
        assert_eq!(Refusal::Silent.response("db"), None);
    }
}
