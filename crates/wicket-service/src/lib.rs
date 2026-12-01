//! Per-run local endpoints for named upstream services.
//!
//! The launcher listens on a Unix socket in a private directory, or, for a
//! client that cannot use one, on a loopback port that asks for a secret of
//! the run. What happens on a connection belongs to the service behind the
//! name:
//!
//! * A [`Protocol`] is one kind of service, such as `tcp` or `postgres`. It
//!   checks a profile's settings and creates the service for a run. Each
//!   optional protocol is its own crate, so a build carries only those it
//!   names.
//! * A [`Service`] is one configured name for one run. It holds what the run
//!   needs (the upstream's address, its trust settings, the real credential)
//!   and owns every accepted connection until that connection ends: it
//!   decides whether and when to dial upstream, what to answer the client,
//!   and what to relay.
//!
//! The plain [`Tcp`] protocol dials the destination and relays bytes. A
//! database protocol authenticates upstream with a credential the command
//! never holds. This crate supplies what they share: the listeners, the
//! connection limits, the relay, and the one way a service reaches and
//! verifies its server ([`Transport`]).
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    future::Future,
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream, UnixListener},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_rustls::rustls::{self, CertificateError, pki_types::ServerName};
pub use wicket_keyring::{Credential, Keyring};
pub use wicket_net::Network;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A byte stream to either side, with or without TLS.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The upstream a service name stands for.
#[derive(Clone, Debug)]
pub struct Target {
    /// The service's name in the profile.
    pub name: String,
    pub host: String,
    pub port: u16,
}

/// What a service needs from the run it belongs to.
#[derive(Clone)]
pub struct Run {
    /// How this machine's network reaches and verifies destinations.
    pub network: Arc<Network>,
    /// The credentials the launcher holds, by name.
    pub keyring: Arc<Keyring>,
}

/// Where a service waits for the command. A kind that signs in for the
/// command takes this setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum Listen {
    /// A Unix socket in a directory only the run can reach.
    #[default]
    #[serde(rename = "socket")]
    Socket,
    /// A loopback TCP port, for clients that cannot use a socket. Every
    /// process on the machine can reach such a port, so the service first
    /// asks its client for a password made for the run.
    #[serde(rename = "tcp")]
    Tcp,
}

/// How the command finds a service, for the variables that tell it.
pub enum Endpoint<'a> {
    Socket(&'a Path),
    /// A port on `127.0.0.1`, and the password its clients present.
    Port {
        port: u16,
        secret: &'a str,
    },
}

/// What a service knows of a connection's far end when it arrives.
#[derive(Clone)]
pub enum Peer {
    /// It came through the run's own socket directory: it is the command.
    Command,
    /// It came to a loopback port, as any process can. It is the command
    /// once it has presented this secret, and nothing is done for it before.
    Unproven(Arc<str>),
}

/// How the connection to the real server is protected. Every service kind
/// takes this setting, with the same default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum Tls {
    /// TLS with a certificate that chains to a trusted authority and names
    /// the server. A server that does not offer TLS is refused.
    #[default]
    #[serde(rename = "verify-full")]
    VerifyFull,
    /// No TLS: for a server on this machine, behind a tunnel, or on a
    /// network the account trusts. The profile has to say so.
    #[serde(rename = "disable")]
    Disable,
}

/// Where a service's server is and how the launcher makes sure of it. A
/// service kind dials and starts TLS through this type only, so no kind
/// decides for itself whom a credential is shown to.
#[derive(Clone, Debug)]
pub struct Transport {
    host: String,
    port: u16,
    // The name the certificate must carry, as the profile spells it.
    verified: Option<(String, ServerName<'static>)>,
}

/// A connection whose far end has shown a certificate for the right name.
pub struct Secured {
    pub stream: Box<dyn Io>,
    /// The application protocol the server chose, if it chose one.
    pub alpn: Option<Vec<u8>>,
}

// Why a handshake failed, in words chosen here. Nothing an unverified server
// sent is repeated, and neither are the names its certificate carries.
fn tls_failure(error: &std::io::Error) -> &'static str {
    let cause = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<rustls::Error>());
    match cause {
        Some(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        )) => "the upstream server's certificate is for another name",
        Some(rustls::Error::InvalidCertificate(
            CertificateError::UnknownIssuer | CertificateError::BadSignature,
        )) => "the upstream server's certificate is not signed by an authority this run trusts",
        Some(rustls::Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        )) => "the upstream server's certificate has expired",
        Some(rustls::Error::InvalidCertificate(_)) => {
            "the upstream server's certificate is not valid"
        }
        _ => "the TLS handshake with the upstream server failed",
    }
}

impl Transport {
    /// Checks the forms only: nothing is resolved or read.
    pub fn new(target: &Target, tls: Tls, server_name: Option<&str>) -> Result<Self> {
        let verified = match tls {
            Tls::Disable => {
                ensure!(
                    server_name.is_none(),
                    "server_name has no effect with tls = \"disable\""
                );
                None
            }
            Tls::VerifyFull => {
                let shown = server_name.unwrap_or(&target.host);
                let name = ServerName::try_from(shown.to_owned())
                    .ok()
                    .with_context(|| {
                        format!("{shown:?} is not a host name a certificate can carry")
                    })?;
                Some((shown.to_owned(), name))
            }
        };
        Ok(Self {
            host: target.host.clone(),
            port: target.port,
            verified,
        })
    }

    /// Whether the server has to show a certificate.
    pub fn verifies(&self) -> bool {
        self.verified.is_some()
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// A connection to the server, before any protection. A kind may use it
    /// for what its protocol sends ahead of TLS, never for a credential.
    ///
    /// The error says why, in the launcher's words: a name without a public
    /// address, a tunnel that did not open. It is for whoever started the
    /// run and names addresses, so a kind tells its client only that the
    /// server cannot be reached.
    pub async fn dial(&self, network: &Network) -> Result<TcpStream, String> {
        let tcp = network
            .dial_named(&self.host, self.port)
            .await
            .map_err(|error| format!("{error:#}"))?;
        // Requests and their answers are small and wait on each other.
        let _ = tcp.set_nodelay(true);
        Ok(tcp)
    }

    /// TLS over `tcp`, with the certificate checked for the configured name
    /// and the launcher's own certificate presented where the profile gives
    /// it one for this host. `None` when the profile turns TLS off: the
    /// caller then goes on in the clear, as the profile asked.
    pub async fn secure(
        &self,
        network: &Network,
        tcp: TcpStream,
        alpn: &[&[u8]],
    ) -> Result<Result<Secured, TcpStream>, &'static str> {
        let Some((_, name)) = &self.verified else {
            return Ok(Err(tcp));
        };
        let connector = network.tls_for(&self.host);
        let offered = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        let connecting = if alpn.is_empty() {
            connector.connect(name.clone(), tcp)
        } else {
            connector
                .clone()
                .with_alpn(offered)
                .connect(name.clone(), tcp)
        };
        let stream = connecting.await.map_err(|error| tls_failure(&error))?;
        let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok(Ok(Secured {
            stream: Box::new(stream),
            alpn,
        }))
    }
}

/// One kind of service.
pub trait Protocol: Send + Sync + 'static {
    /// The value of `kind` in a profile.
    fn kind(&self) -> &'static str;

    /// Check a service's settings when the profile loads. Reads no secret
    /// and opens no connection, so previews stay side-effect free.
    fn validate(&self, target: &Target, settings: &toml::Table) -> Result<()>;

    /// Create the service for one run.
    fn start(&self, target: Target, settings: &toml::Table, run: &Run) -> Result<Arc<dyn Service>>;
}

/// How one connection ended, for the run's activity record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A session reached the upstream.
    Connected,
    /// Answered without a session, such as a forwarded cancel request.
    Handled,
    /// Dropped without an answer and without troubling the upstream, such
    /// as a cancel request for a session that has already ended.
    Ignored,
    /// Refused, or the upstream could not be reached or authenticated. The
    /// reason is for whoever started the run: it is shown outside the
    /// sandbox and recorded, so it never holds a credential.
    Failed(String),
}

/// One configured service for one run.
pub trait Service: Send + Sync + 'static {
    /// File name of the listening socket. Some clients find a server by a
    /// conventional name inside a directory.
    fn socket_name(&self) -> String;

    /// Where the service waits for the command.
    fn listen(&self) -> Listen {
        Listen::Socket
    }

    /// Variables that point the command at the endpoint. Never a real
    /// credential: a port's password is a stand-in made for the run.
    fn environment(&self, _endpoint: &Endpoint<'_>) -> Vec<(String, OsString)> {
        Vec::new()
    }

    /// Owns one accepted connection until it ends. `sessions` limits how many
    /// upstream sessions the service holds at once; a connection that needs
    /// none, such as a cancel request, does not take one. A service that
    /// listens on a port does nothing for a `peer` that is unproven.
    fn serve(
        self: Arc<Self>,
        client: Box<dyn Io>,
        peer: Peer,
        sessions: Sessions,
    ) -> BoxFuture<'static, Outcome>;
}

/// The limit on concurrent upstream sessions of one service.
#[derive(Clone)]
pub struct Sessions(Arc<Semaphore>);

/// Held for as long as a session lasts.
pub struct Session(#[allow(dead_code)] OwnedSemaphorePermit);

impl Sessions {
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Semaphore::new(limit)))
    }

    /// A slot, unless the service is at its limit.
    pub fn try_acquire(&self) -> Option<Session> {
        self.0.clone().try_acquire_owned().ok().map(Session)
    }
}

/// Relay bytes both ways until either side closes.
pub async fn splice(client: &mut (impl Io + ?Sized), upstream: &mut (impl Io + ?Sized)) {
    let _ = tokio::io::copy_bidirectional(client, upstream).await;
}

/// A random secret for one run: what a command presents to a local endpoint
/// in place of a credential it must not hold.
pub fn stand_in() -> Result<String> {
    let mut seed = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
        .ok()
        .context("random stand-in")?;
    Ok(seed.iter().map(|b| format!("{b:02x}")).collect())
}

/// Compare two secrets without revealing where they differ.
pub fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A plain relay to one TCP destination.
pub struct Tcp;

struct TcpService {
    target: Target,
    network: Arc<Network>,
}

impl Protocol for Tcp {
    fn kind(&self) -> &'static str {
        "tcp"
    }

    fn validate(&self, target: &Target, settings: &toml::Table) -> Result<()> {
        ensure!(
            settings.is_empty(),
            "service {} is a plain relay and takes no settings besides `to`: {:?}",
            target.name,
            settings.keys().collect::<Vec<_>>()
        );
        Ok(())
    }

    fn start(&self, target: Target, settings: &toml::Table, run: &Run) -> Result<Arc<dyn Service>> {
        self.validate(&target, settings)?;
        Ok(Arc::new(TcpService {
            target,
            network: run.network.clone(),
        }))
    }
}

impl Service for TcpService {
    fn socket_name(&self) -> String {
        // libpq locates a server by this name inside a directory. Other
        // clients accept any path.
        format!(".s.PGSQL.{}", self.target.port)
    }

    fn serve(
        self: Arc<Self>,
        mut client: Box<dyn Io>,
        peer: Peer,
        sessions: Sessions,
    ) -> BoxFuture<'static, Outcome> {
        Box::pin(async move {
            // A plain relay has no protocol in which a client could prove
            // itself, so it is offered on the socket only.
            if matches!(peer, Peer::Unproven(_)) {
                return Outcome::Failed("a plain relay has no port".into());
            }
            let Some(_session) = sessions.try_acquire() else {
                return Outcome::Failed("too many connections at once".into());
            };
            let dial = self.network.dial_named(&self.target.host, self.target.port);
            let mut upstream = match tokio::time::timeout(Duration::from_secs(10), dial).await {
                Ok(Ok(upstream)) => upstream,
                Ok(Err(error)) => return Outcome::Failed(format!("{error:#}")),
                Err(_) => return Outcome::Failed("the destination did not answer in time".into()),
            };
            splice(&mut client, &mut upstream).await;
            Outcome::Connected
        })
    }
}

#[derive(Default)]
struct Counts {
    accepted: AtomicU64,
    connected: AtomicU64,
    failed: AtomicU64,
}

/// Connection totals for one service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Activity {
    pub accepted: u64,
    pub connected: u64,
    pub failed: u64,
}

// Where one service waits for the command.
enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

impl Listener {
    async fn accept(&self) -> std::io::Result<Box<dyn Io>> {
        Ok(match self {
            Self::Unix(listener) => Box::new(listener.accept().await?.0),
            Self::Tcp(listener) => {
                let (client, _) = listener.accept().await?;
                // Requests and their answers are small and wait on each other.
                let _ = client.set_nodelay(true);
                Box::new(client)
            }
        })
    }
}

/// Told why a service turned a connection away: the service's name and the
/// reason. Called once for each distinct reason of a service.
pub type Report = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// The listening endpoints of a run.
pub struct Relays {
    _dir: tempfile::TempDir,
    // The runtime, when these endpoints have one to themselves.
    runtime: Option<tokio::runtime::Runtime>,
    listeners: Vec<tokio::task::JoinHandle<()>>,
    pub sockets: BTreeMap<String, PathBuf>,
    /// The loopback port of each service that listens on one.
    pub ports: BTreeMap<String, u16>,
    environment: Vec<(String, OsString)>,
    counts: BTreeMap<String, Arc<Counts>>,
}

/// Distinct reasons one service reports in a run. More are only counted.
const REPORTED_REASONS: usize = 32;

/// Upstream sessions one service may hold at once.
const SESSION_LIMIT: usize = 64;
/// Connections one service attends to at once, sessions included. A command
/// that opens more is hung up on, so it cannot exhaust the launcher's
/// descriptors.
const CONNECTION_LIMIT: usize = 2 * SESSION_LIMIT;

impl Relays {
    /// `services` maps each profile name to its service. The endpoints get a
    /// runtime of their own and report to standard error.
    pub fn start(services: Vec<(String, Arc<dyn Service>)>) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let report: Report =
            Arc::new(|service, reason| eprintln!("wicket: service {service}: {reason}"));
        let mut relays = Self::start_on(runtime.handle(), services, report)?;
        relays.runtime = Some(runtime);
        Ok(relays)
    }

    /// The same on a runtime the caller owns, which then also carries the
    /// run's other brokers.
    pub fn start_on(
        runtime: &tokio::runtime::Handle,
        services: Vec<(String, Arc<dyn Service>)>,
        report: Report,
    ) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("wicket-net-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")?;
        let mut listeners = Vec::new();
        let mut sockets = BTreeMap::new();
        let mut ports = BTreeMap::new();
        let mut environment: Vec<(String, OsString)> = Vec::new();
        let mut exporters: BTreeMap<String, String> = BTreeMap::new();
        let mut counts = BTreeMap::new();
        {
            let _enter = runtime.enter();
            for (name, service) in services {
                let (listener, peer, exported) = match service.listen() {
                    Listen::Socket => {
                        let base = dir.path().join(&name);
                        fs::create_dir(&base)?;
                        let socket = base.join(service.socket_name());
                        ensure!(
                            socket.as_os_str().len() < 104,
                            "the socket path for service {name} is too long: {socket:?}"
                        );
                        let listener = Listener::Unix(UnixListener::bind(&socket)?);
                        let exported = service.environment(&Endpoint::Socket(&socket));
                        sockets.insert(name.clone(), socket);
                        (listener, Peer::Command, exported)
                    }
                    Listen::Tcp => {
                        let bound = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                        bound.set_nonblocking(true)?;
                        let port = bound.local_addr()?.port();
                        // What the command presents, and nobody else knows.
                        let secret = format!("fake_value_{}", stand_in()?);
                        let exported = service.environment(&Endpoint::Port {
                            port,
                            secret: &secret,
                        });
                        ports.insert(name.clone(), port);
                        let listener = Listener::Tcp(TcpListener::from_std(bound)?);
                        (listener, Peer::Unproven(secret.into()), exported)
                    }
                };
                for (variable, value) in exported {
                    // Two services cannot both be what `PGHOST` points at.
                    if let Some(other) = exporters.insert(variable.clone(), name.clone()) {
                        anyhow::bail!(
                            "services {other} and {name} both export {variable}; \
                             set client_env on one of them only"
                        );
                    }
                    environment.push((variable, value));
                }
                let tally = Arc::new(Counts::default());
                counts.insert(name.clone(), tally.clone());
                let report = report.clone();
                let reported = Arc::new(Mutex::new(std::collections::BTreeSet::new()));
                let sessions = Sessions::new(SESSION_LIMIT);
                let attended = Arc::new(Semaphore::new(CONNECTION_LIMIT));
                listeners.push(runtime.spawn(async move {
                    // Connections are accepted beyond the session limit: the
                    // service decides what needs a session, so a short
                    // request is never queued behind long-lived ones.
                    loop {
                        // Out of descriptors, for one: wait for some to come
                        // back instead of closing the service for the run.
                        let Ok(client) = listener.accept().await else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        tally.accepted.fetch_add(1, Relaxed);
                        let Ok(attending) = attended.clone().try_acquire_owned() else {
                            tally.failed.fetch_add(1, Relaxed);
                            continue;
                        };
                        let (service, tally, sessions) =
                            (service.clone(), tally.clone(), sessions.clone());
                        let (name, report, reported) =
                            (name.clone(), report.clone(), reported.clone());
                        let peer = peer.clone();
                        tokio::spawn(async move {
                            let _attending = attending;
                            match service.serve(client, peer, sessions).await {
                                Outcome::Connected => {
                                    tally.connected.fetch_add(1, Relaxed);
                                }
                                Outcome::Handled | Outcome::Ignored => {}
                                Outcome::Failed(reason) => {
                                    tally.failed.fetch_add(1, Relaxed);
                                    // Each reason once: a client that retries
                                    // says the same thing every time.
                                    let new = reported.lock().is_ok_and(|mut seen| {
                                        seen.len() < REPORTED_REASONS && seen.insert(reason.clone())
                                    });
                                    if new {
                                        report(&name, &reason);
                                    }
                                }
                            }
                        });
                    }
                }));
            }
        }
        Ok(Self {
            _dir: dir,
            runtime: None,
            listeners,
            sockets,
            ports,
            environment,
            counts,
        })
    }

    /// Variables the services ask the command to receive.
    pub fn environment(&self) -> &[(String, OsString)] {
        &self.environment
    }

    pub fn activity(&self) -> BTreeMap<String, Activity> {
        self.counts
            .iter()
            .map(|(name, counts)| {
                let activity = Activity {
                    accepted: counts.accepted.load(Relaxed),
                    connected: counts.connected.load(Relaxed),
                    failed: counts.failed.load(Relaxed),
                };
                (name.clone(), activity)
            })
            .collect()
    }

    pub fn stop(self) {
        for listener in &self.listeners {
            listener.abort();
        }
        if let Some(runtime) = self.runtime {
            runtime.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    struct Refusing;
    impl Service for Refusing {
        fn socket_name(&self) -> String {
            "endpoint".into()
        }
        fn environment(&self, endpoint: &Endpoint<'_>) -> Vec<(String, OsString)> {
            match endpoint {
                Endpoint::Socket(socket) => vec![("REFUSING_SOCKET".into(), socket.into())],
                Endpoint::Port { .. } => Vec::new(),
            }
        }
        fn serve(
            self: Arc<Self>,
            _client: Box<dyn Io>,
            _peer: Peer,
            _sessions: Sessions,
        ) -> BoxFuture<'static, Outcome> {
            Box::pin(async { Outcome::Failed("this endpoint refuses everyone".into()) })
        }
    }

    fn run() -> Run {
        Run {
            network: Arc::new(Network::public()),
            keyring: Arc::new(Keyring::new(BTreeMap::new())),
        }
    }

    #[test]
    fn a_plain_relay_takes_no_settings_and_secrets_compare_in_full() {
        let target = Target {
            name: "api".into(),
            host: "127.0.0.1".into(),
            port: 1,
        };
        Tcp.validate(&target, &toml::Table::new()).unwrap();
        let extra: toml::Table = toml::from_str("user = \"app\"").unwrap();
        assert!(Tcp.validate(&target, &extra).is_err());
        assert!(Tcp.start(target, &extra, &run()).is_err());

        let (one, two) = (stand_in().unwrap(), stand_in().unwrap());
        assert_eq!(one.len(), 32);
        assert_ne!(one, two);
        assert!(same_secret(one.as_bytes(), one.as_bytes()));
        assert!(!same_secret(one.as_bytes(), two.as_bytes()));
        assert!(!same_secret(b"abc", b"abcd"));
        let sessions = Sessions::new(1);
        let held = sessions.try_acquire();
        assert!(held.is_some() && sessions.try_acquire().is_none());
        drop(held);
        assert!(sessions.try_acquire().is_some());
    }

    #[test]
    fn each_service_owns_its_connections_and_reports_how_they_ended() {
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let echo = std::thread::spawn(move || {
            let (mut peer, _) = upstream.accept().unwrap();
            let mut bytes = [0u8; 4];
            peer.read_exact(&mut bytes).unwrap();
            peer.write_all(&bytes).unwrap();
        });
        let target = Target {
            name: "plain".into(),
            host: "127.0.0.1".into(),
            port,
        };
        let plain = Tcp.start(target, &toml::Table::new(), &run()).unwrap();
        let relays = Relays::start(vec![
            ("plain".into(), plain),
            ("closed".into(), Arc::new(Refusing)),
        ])
        .unwrap();
        assert!(relays.sockets["plain"].ends_with(format!("plain/.s.PGSQL.{port}")));
        assert!(relays.sockets["closed"].ends_with("closed/endpoint"));
        assert_eq!(
            relays.environment(),
            [(
                "REFUSING_SOCKET".to_owned(),
                relays.sockets["closed"].clone().into_os_string()
            )]
        );

        let mut plain = std::os::unix::net::UnixStream::connect(&relays.sockets["plain"]).unwrap();
        plain.write_all(b"ping").unwrap();
        let mut reply = [0u8; 4];
        plain.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");
        drop(plain);

        let mut closed =
            std::os::unix::net::UnixStream::connect(&relays.sockets["closed"]).unwrap();
        // The service hangs up without passing anything on.
        let _ = closed.write_all(b"ping");
        assert_eq!(closed.read(&mut reply).unwrap_or(0), 0);
        echo.join().unwrap();

        // The relay records an outcome once the connection has ended.
        let total = |a: Activity| (a.accepted, a.connected, a.failed);
        for _ in 0..100 {
            if total(relays.activity()["plain"]) == (1, 1, 0) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let activity = relays.activity();
        assert_eq!(total(activity["plain"]), (1, 1, 0));
        assert_eq!(total(activity["closed"]), (1, 0, 1));
        relays.stop();
    }

    #[test]
    fn a_transport_verifies_by_default_and_plain_text_has_to_be_asked_for() {
        let target = |host: &str| Target {
            name: "db".into(),
            host: host.into(),
            port: 5432,
        };
        let verified = Transport::new(&target("db.corp.test"), Tls::default(), None).unwrap();
        assert!(verified.verifies());
        assert_eq!((verified.host(), verified.port()), ("db.corp.test", 5432));
        // The certificate may be asked to carry another name than the one dialed.
        Transport::new(&target("10.0.0.7"), Tls::VerifyFull, Some("db.corp.test")).unwrap();
        assert!(Transport::new(&target("not a host"), Tls::VerifyFull, None).is_err());
        let plain = Transport::new(&target("not a host"), Tls::Disable, None).unwrap();
        assert!(!plain.verifies());
        // A name for a certificate nobody will look at is a mistake.
        assert!(
            Transport::new(&target("db.corp.test"), Tls::Disable, Some("db.corp.test")).is_err()
        );
        #[derive(Deserialize)]
        struct Settings {
            #[serde(default)]
            tls: Tls,
        }
        let parse = |text: &str| toml::from_str::<Settings>(text).map(|settings| settings.tls);
        assert_eq!(parse("").unwrap(), Tls::VerifyFull);
        assert_eq!(parse("tls = \"disable\"").unwrap(), Tls::Disable);
        for refused in ["tls = false", "tls = \"prefer\"", "tls = \"require\""] {
            assert!(parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn each_reason_a_service_fails_for_is_reported_once() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let sink = heard.clone();
        let report: Report = Arc::new(move |service, reason| {
            sink.lock().unwrap().push(format!("{service}: {reason}"));
        });
        let relays = Relays::start_on(
            runtime.handle(),
            vec![("closed".into(), Arc::new(Refusing))],
            report,
        )
        .unwrap();
        for _ in 0..3 {
            let mut client =
                std::os::unix::net::UnixStream::connect(&relays.sockets["closed"]).unwrap();
            assert_eq!(client.read(&mut [0u8; 1]).unwrap_or(0), 0);
        }
        for _ in 0..100 {
            if relays.activity()["closed"].failed == 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(relays.activity()["closed"].failed, 3);
        assert_eq!(
            *heard.lock().unwrap(),
            ["closed: this endpoint refuses everyone"]
        );
        relays.stop();
    }

    // Listens on a port and says what it was told about each client.
    struct Guarded;
    impl Service for Guarded {
        fn socket_name(&self) -> String {
            "unused".into()
        }
        fn listen(&self) -> Listen {
            Listen::Tcp
        }
        fn environment(&self, endpoint: &Endpoint<'_>) -> Vec<(String, OsString)> {
            match endpoint {
                Endpoint::Port { port, secret } => vec![
                    ("GUARDED_PORT".into(), port.to_string().into()),
                    ("GUARDED_PASSWORD".into(), (*secret).into()),
                ],
                Endpoint::Socket(_) => Vec::new(),
            }
        }
        fn serve(
            self: Arc<Self>,
            mut client: Box<dyn Io>,
            peer: Peer,
            _sessions: Sessions,
        ) -> BoxFuture<'static, Outcome> {
            Box::pin(async move {
                let told = match peer {
                    Peer::Command => "command".to_owned(),
                    Peer::Unproven(secret) => format!("unproven {secret}"),
                };
                let _ = tokio::io::AsyncWriteExt::write_all(&mut client, told.as_bytes()).await;
                Outcome::Handled
            })
        }
    }

    #[test]
    fn a_service_on_a_port_is_told_that_its_client_has_yet_to_prove_itself() {
        let target = Target {
            name: "plain".into(),
            host: "127.0.0.1".into(),
            port: 1,
        };
        let plain = Tcp.start(target, &toml::Table::new(), &run()).unwrap();
        let relays = Relays::start(vec![
            ("guarded".into(), Arc::new(Guarded)),
            ("plain".into(), plain),
        ])
        .unwrap();
        // A port for the one, a socket for the other.
        assert_eq!(relays.sockets.keys().collect::<Vec<_>>(), ["plain"]);
        let port = relays.ports["guarded"];
        let exported: BTreeMap<_, _> = relays.environment().iter().cloned().collect();
        assert_eq!(exported["GUARDED_PORT"], OsString::from(port.to_string()));
        let secret = exported["GUARDED_PASSWORD"].to_str().unwrap().to_owned();
        assert!(
            secret.starts_with("fake_value_") && secret.len() == 43,
            "{secret}"
        );
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut told = String::new();
        client.read_to_string(&mut told).unwrap();
        assert_eq!(told, format!("unproven {secret}"));
        // Another run of the same services has another secret.
        let again = Relays::start(vec![("guarded".into(), Arc::new(Guarded))]).unwrap();
        assert!(
            !again
                .environment()
                .iter()
                .any(|(_, value)| *value == *secret)
        );
        again.stop();
        relays.stop();
    }

    #[test]
    fn listen_is_a_socket_unless_the_profile_asks_for_a_port() {
        #[derive(Deserialize)]
        struct Settings {
            #[serde(default)]
            listen: Listen,
        }
        let parse = |text: &str| toml::from_str::<Settings>(text).map(|settings| settings.listen);
        assert_eq!(parse("").unwrap(), Listen::Socket);
        assert_eq!(parse("listen = \"socket\"").unwrap(), Listen::Socket);
        assert_eq!(parse("listen = \"tcp\"").unwrap(), Listen::Tcp);
        assert!(parse("listen = \"0.0.0.0:5432\"").is_err());
    }

    // Holds every connection open and exports one fixed variable.
    struct Waiting;
    impl Service for Waiting {
        fn socket_name(&self) -> String {
            "endpoint".into()
        }
        fn environment(&self, _: &Endpoint<'_>) -> Vec<(String, OsString)> {
            vec![("SHARED_URL".into(), "anywhere".into())]
        }
        fn serve(
            self: Arc<Self>,
            mut client: Box<dyn Io>,
            _peer: Peer,
            _sessions: Sessions,
        ) -> BoxFuture<'static, Outcome> {
            Box::pin(async move {
                let mut rest = Vec::new();
                let _ = tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest).await;
                Outcome::Handled
            })
        }
    }

    #[test]
    fn exports_cannot_collide_and_connections_are_capped() {
        let error = Relays::start(vec![
            ("one".into(), Arc::new(Waiting)),
            ("two".into(), Arc::new(Waiting)),
        ])
        .err()
        .unwrap();
        assert_eq!(
            format!("{error:#}"),
            "services one and two both export SHARED_URL; set client_env on one of them only"
        );

        let relays = Relays::start(vec![("one".into(), Arc::new(Waiting))]).unwrap();
        // Connections beyond the cap are hung up on; those within it stay.
        let connect = || std::os::unix::net::UnixStream::connect(&relays.sockets["one"]).unwrap();
        let attended: Vec<_> = (0..CONNECTION_LIMIT).map(|_| connect()).collect();
        let failed = || relays.activity()["one"].failed;
        let mut extra = connect();
        extra
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(extra.read(&mut [0u8; 1]).unwrap(), 0);
        assert_eq!(failed(), 1);
        // A slot comes back when a connection ends.
        drop(attended);
        for _ in 0..200 {
            let mut again = connect();
            again
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            if again.read(&mut [0u8; 1]).is_err() {
                // Still open after the wait: it was attended to.
                relays.stop();
                return;
            }
        }
        panic!("no slot was given back");
    }
}
