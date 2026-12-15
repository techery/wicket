//! The service's own connection to the real server: reaching it, TLS,
//! signing in with the password, and passing a cancel request on.
use crate::{
    md5, scram,
    session::Refusal,
    wire::{self, Authentication},
};
use std::{future::poll_fn, io, net::SocketAddr, pin::Pin, sync::Arc, task::Poll, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use wicket_service::{Credential, Transport};
use wicket_service::{Io, Network};

// SQLSTATE codes for what goes wrong on this side of the server.
/// The server cannot be reached, or cannot be reached safely.
pub(crate) const UNREACHABLE: &str = "08001";
/// The connection broke during sign-in.
pub(crate) const BROKEN: &str = "08006";
/// The server did not follow the protocol.
pub(crate) const VIOLATION: &str = "08P01";
/// Sign-in cannot be completed in a way this service accepts.
pub(crate) const UNAUTHORIZED: &str = "28000";

/// What the service announces in the TLS handshake, as libpq does.
const ALPN: &[u8] = b"postgresql";

/// Time to connect again to an address that answered before.
const RECONNECT: Duration = Duration::from_secs(5);

/// Notices a server may send before it accepts the role.
const MAX_NOTICES: usize = 16 * 1024;

/// A connection to the server, with or without TLS.
pub(crate) type Stream = Box<dyn Io>;

pub(crate) struct Upstream {
    pub(crate) user: String,
    /// The role's password, asked for at each sign-in so a renewed one is
    /// used at once. It leaves this module only inside the messages that
    /// sign in.
    pub(crate) password: Credential<String>,
    /// Where the server is and how the launcher makes sure of it.
    pub(crate) transport: Transport,
    pub(crate) network: Arc<Network>,
}

fn violation() -> Refusal {
    Refusal::local(
        VIOLATION,
        "the upstream server did not follow the PostgreSQL protocol",
    )
}

fn broken(_: io::Error) -> Refusal {
    Refusal::local(
        BROKEN,
        "the upstream server closed the connection during sign-in",
    )
}

/// Whether the peer has already sent something, or hung up, although it is
/// not its turn. One poll: a stream with nothing to give says so at once.
async fn unsolicited<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> bool {
    let mut byte = [0u8; 1];
    let mut buffer = ReadBuf::new(&mut byte);
    poll_fn(|context| {
        Poll::Ready(
            Pin::new(&mut *stream)
                .poll_read(context, &mut buffer)
                .is_ready(),
        )
    })
    .await
}

/// One message from the server, within the size a sign-in needs.
pub(crate) async fn receive<S: Io + ?Sized>(stream: &mut S) -> Result<(u8, Vec<u8>), Refusal> {
    wire::read_message(stream, wire::MAX_MESSAGE)
        .await
        .map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData => violation(),
            _ => broken(error),
        })
}

async fn send<S: Io + ?Sized>(stream: &mut S, bytes: &[u8]) -> Result<(), Refusal> {
    stream.write_all(bytes).await.map_err(broken)?;
    stream.flush().await.map_err(broken)
}

/// How far signing in has come. A server gets one exchange: after an answer
/// it may only accept or refuse.
enum Phase {
    Start,
    /// A password or its MD5 response was sent.
    Answered,
    /// SCRAM: the client's first message was sent.
    Challenged(scram::Client),
    /// SCRAM: the proof was sent. The server owes its signature.
    Proving(scram::Expected),
    /// SCRAM: the server has shown that it knows the password too.
    Proven,
}

impl Upstream {
    /// A connection ready for the startup packet, and the address it
    /// reached.
    pub(crate) async fn connect(&self) -> Result<(Stream, SocketAddr), Refusal> {
        let unreachable = || {
            Refusal::local(
                UNREACHABLE,
                format!(
                    "cannot connect to {}:{}",
                    self.transport.host(),
                    self.transport.port()
                ),
            )
        };
        // Why, for whoever started the run. The client is told only that
        // the server cannot be reached.
        let tcp = self
            .transport
            .dial(&self.network)
            .await
            .map_err(|why| unreachable().because(why))?;
        let address = tcp.peer_addr().map_err(|_| unreachable())?;
        Ok((self.secure(tcp).await?, address))
    }

    /// Starts TLS when the profile asks for it. The password is only ever
    /// written to what this returns.
    async fn secure(&self, mut tcp: TcpStream) -> Result<Stream, Refusal> {
        // Queries and their answers are small and should not wait for more.
        let _ = tcp.set_nodelay(true);
        if !self.transport.verifies() {
            return Ok(Box::new(tcp));
        }
        let silent = |_| {
            Refusal::local(
                UNREACHABLE,
                "the upstream server closed the connection instead of starting TLS",
            )
        };
        tcp.write_all(&wire::SSL_REQUEST_PACKET)
            .await
            .map_err(silent)?;
        let mut answer = [0u8; 1];
        tcp.read_exact(&mut answer).await.map_err(silent)?;
        match answer[0] {
            b'S' => {}
            // No fallback to an unprotected connection: whoever sits in
            // between could have sent this byte.
            b'N' => {
                return Err(Refusal::local(
                    UNREACHABLE,
                    "the upstream server does not offer TLS, which tls = \"verify-full\" requires",
                ));
            }
            // Possibly the start of an error message. The server has not
            // shown who it is, so its words are not passed on.
            _ => {
                return Err(Refusal::local(
                    UNREACHABLE,
                    "the upstream server did not answer the request for TLS",
                ));
            }
        }
        // A server says nothing more until it has seen the TLS hello. Bytes
        // that are already here were put there by someone else, to be taken
        // for part of the protected session. No buffer here could hold them
        // beyond the handshake, but they are reason enough to stop.
        if unsolicited(&mut tcp).await {
            return Err(Refusal::local(
                UNREACHABLE,
                "the upstream server sent data before the TLS handshake",
            ));
        }
        // The certificate is checked, and the launcher's own presented, in
        // the one place every service kind goes through.
        let secured = self
            .transport
            .secure(&self.network, tcp, &[ALPN])
            .await
            .map_err(|reason| Refusal::local(UNREACHABLE, reason))?;
        let Ok(secured) = secured else {
            return Err(violation());
        };
        if secured.alpn.as_deref().is_some_and(|chosen| chosen != ALPN) {
            return Err(Refusal::local(
                UNREACHABLE,
                "the upstream server does not speak PostgreSQL over TLS",
            ));
        }
        Ok(secured.stream)
    }

    /// What the client is told when the server answers with an error.
    ///
    /// Over verified TLS the server's own words are passed on. Without TLS
    /// anyone on the path could have written them, so only the error code
    /// is kept.
    pub(crate) fn refused(&self, body: &[u8]) -> Refusal {
        let Ok(fields) = wire::error_fields(body) else {
            return violation();
        };
        if self.transport.verifies() {
            // Severity, code, message, detail and hint: what a client shows.
            let shown: wire::Fields = fields
                .into_iter()
                .filter(|(code, _)| b"SVCMDH".contains(code))
                .collect();
            // An error always says what happened.
            return if shown.iter().any(|(code, _)| *code == b'M') {
                Refusal::Upstream(shown)
            } else {
                violation()
            };
        }
        let code = fields
            .iter()
            .find(|(code, value)| *code == b'C' && wire::sqlstate(value))
            .map_or(BROKEN, |(_, value)| value.as_str());
        Refusal::local(
            code,
            format!(
                "the upstream server refused the connection (SQLSTATE {code}); \
                 its message is not shown because tls = \"disable\" leaves it unverified"
            ),
        )
    }

    /// Sends the startup packet and signs in. Returns the notices the server
    /// sent on the way, as they arrived.
    pub(crate) async fn login(
        &self,
        stream: &mut Stream,
        database: &str,
        settings: &[(&str, &str)],
    ) -> Result<Vec<u8>, Refusal> {
        // The password as it is now: bytes that mean the same to every
        // sign-in method. Other text would first need the normalisation
        // SCRAM prescribes, and a zero byte ends a password on the wire.
        let password = self
            .password
            .get()
            .ok()
            .filter(|password| password.bytes().all(|byte| byte.is_ascii() && byte != 0))
            .ok_or_else(|| {
                Refusal::local(
                    UNAUTHORIZED,
                    "the password for the upstream server is not available",
                )
            })?;
        let password = password.as_bytes();
        let mut parameters = vec![("user", self.user.as_str()), ("database", database)];
        parameters.extend_from_slice(settings);
        // Always 3.0: the versions differ only in the cancel key, and the
        // client never sees the server's.
        send(stream, &wire::startup(wire::PROTOCOL_3_0, &parameters)).await?;

        let mut phase = Phase::Start;
        let mut notices = Vec::new();
        loop {
            let (kind, body) = receive(stream).await?;
            match kind {
                b'R' => {}
                b'E' => return Err(self.refused(&body)),
                b'N' => {
                    notices.extend(wire::message(kind, &body));
                    if notices.len() > MAX_NOTICES {
                        return Err(violation());
                    }
                    continue;
                }
                // NegotiateProtocolVersion: nothing newer than 3.0 was
                // asked for, so there is nothing to settle.
                b'v' => continue,
                _ => return Err(violation()),
            }
            let request = wire::authentication(&body).map_err(|_| violation())?;
            phase = match (phase, request) {
                // Accepted: with no password asked for, after one was sent,
                // or after the server's own proof. Never between a SCRAM
                // proof and the server's signature.
                (Phase::Start | Phase::Answered | Phase::Proven, Authentication::Ok) => {
                    return Ok(notices);
                }
                (Phase::Start, Authentication::CleartextPassword) => {
                    if !self.transport.verifies() {
                        return Err(Refusal::local(
                            UNAUTHORIZED,
                            "the upstream server asks for the password in clear text, \
                             which is only sent over TLS",
                        ));
                    }
                    send(stream, &wire::password(password)).await?;
                    Phase::Answered
                }
                (Phase::Start, Authentication::Md5Password(salt)) => {
                    let answer = md5::response(&self.user, password, salt);
                    send(stream, &wire::password(answer.as_bytes())).await?;
                    Phase::Answered
                }
                (Phase::Start, Authentication::Sasl(mechanisms)) => {
                    if !mechanisms.iter().any(|name| name == scram::MECHANISM) {
                        return Err(Refusal::local(
                            UNAUTHORIZED,
                            "the upstream server offers no sign-in method this service \
                             supports (SCRAM-SHA-256, MD5 or a password over TLS)",
                        ));
                    }
                    let client = scram::Client::new().ok_or_else(|| {
                        Refusal::local(UNAUTHORIZED, "no randomness for the sign-in")
                    })?;
                    let first = client.first();
                    send(
                        stream,
                        &wire::sasl_initial(scram::MECHANISM, first.as_bytes()),
                    )
                    .await?;
                    Phase::Challenged(client)
                }
                (Phase::Challenged(client), Authentication::SaslContinue(data)) => {
                    let server_first = std::str::from_utf8(&data).map_err(|_| violation())?;
                    let (reply, expected) = client.respond(password, server_first).map_err(
                        |rejected| match rejected {
                            scram::Rejected::Iterations(count) => Refusal::local(
                                UNAUTHORIZED,
                                format!(
                                    "the upstream server asks for {count} SCRAM iterations; \
                                     this service accepts 1 to {}",
                                    scram::MAX_ITERATIONS
                                ),
                            ),
                            scram::Rejected::Malformed | scram::Rejected::Nonce => violation(),
                        },
                    )?;
                    send(stream, &wire::message(b'p', reply.as_bytes())).await?;
                    Phase::Proving(expected)
                }
                (Phase::Proving(expected), Authentication::SaslFinal(data)) => {
                    let proven =
                        std::str::from_utf8(&data).is_ok_and(|text| expected.matches(text));
                    if !proven {
                        return Err(Refusal::local(
                            UNAUTHORIZED,
                            "the upstream server did not prove that it knows the password; \
                             it is not the server this role belongs to",
                        ));
                    }
                    Phase::Proven
                }
                (_, Authentication::Unsupported(_)) => {
                    return Err(Refusal::local(
                        UNAUTHORIZED,
                        "the upstream server asks for a sign-in method this service does \
                         not support, such as GSSAPI, SSPI or Kerberos",
                    ));
                }
                _ => return Err(violation()),
            };
        }
    }

    /// Passes a cancel request on: a new connection to the address the
    /// session reached, protected the way the session was, carrying the
    /// server's own key.
    pub(crate) async fn cancel(
        &self,
        address: SocketAddr,
        pid: u32,
        key: &[u8],
    ) -> Result<(), Refusal> {
        let unreachable = || Refusal::local(UNREACHABLE, format!("cannot connect to {address}"));
        let tcp = timeout(RECONNECT, TcpStream::connect(address))
            .await
            .map_err(|_| unreachable())?
            .map_err(|_| unreachable())?;
        let mut stream = self.secure(tcp).await?;
        send(&mut stream, &wire::cancel_request(pid, key)).await?;
        // The server answers by hanging up, once it has read the request.
        let _ = stream.shutdown().await;
        let mut rest = [0u8; 64];
        while matches!(stream.read(&mut rest).await, Ok(count) if count > 0) {}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn bytes_that_nobody_asked_for_are_noticed_without_waiting() {
        let (mut near, mut far) = duplex(64);
        assert!(!unsolicited(&mut near).await);
        far.write_all(b"S!").await.unwrap();
        let mut answer = [0u8; 1];
        near.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"S");
        assert!(unsolicited(&mut near).await);
        // A peer that hangs up when it should wait is no better.
        let (mut near, far) = duplex(64);
        drop(far);
        assert!(unsolicited(&mut near).await);
    }
}
