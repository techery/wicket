//! One client connection and its one upstream connection.
//!
//! The service authenticates upstream first, then relays: client commands
//! through the framer, replies as they come. When either side ends, so does
//! the other. A lost upstream is never replaced, because the new connection
//! would silently lack the state the client built on the old one.
use crate::{
    frame::{Policy, ProtocolError, Requests, encode},
    policy::Credential,
};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    time::timeout,
};
use wicket_service::Io;

/// How long a client that is being turned away may take to send its first
/// command, and then to read the answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long the upstream may take to close once the client's side has ended.
const LINGER: Duration = Duration::from_secs(10);
/// A server's longest error to AUTH is about a kilobyte.
const MAX_REPLY_LINE: usize = 4096;
const CHUNK: usize = 64 * 1024;

// One reply line, read a byte at a time so nothing after it is consumed.
// Only for the service's own AUTH, sent before any client byte: the
// connection is still RESP2 and nothing else can arrive.
async fn reply_line(upstream: &mut (impl AsyncRead + Unpin + ?Sized)) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        if line.len() >= MAX_REPLY_LINE {
            return None;
        }
        line.push(upstream.read_u8().await.ok()?);
    }
    line.truncate(line.len() - 2);
    Some(line)
}

// Why the server did not accept the credential. The server's own words are
// not passed on: a server that does not know AUTH quotes its arguments.
fn rejection(reply: Option<&[u8]>) -> &'static str {
    const NO_PASSWORD: [&[u8]; 2] = [
        b"-ERR AUTH <password> called without any password configured",
        b"-ERR Client sent AUTH, but no password is set",
    ];
    match reply {
        Some(line) if line.starts_with(b"-WRONGPASS") => {
            "the upstream server rejected the configured user or password"
        }
        Some(line) if NO_PASSWORD.iter().any(|known| line.starts_with(known)) => {
            "the upstream server has no password for its default user, but one is configured"
        }
        Some(line) if line.starts_with(b"-") => {
            "the upstream server answered the configured credential with an error"
        }
        _ => "the upstream did not answer authentication like a Redis server",
    }
}

/// Present the service's credential and check the server's answer.
pub(crate) async fn authenticate(
    upstream: &mut (impl Io + ?Sized),
    credential: &Credential,
) -> Result<(), &'static str> {
    let mut command = Vec::new();
    encode(&credential.auth(), &mut command);
    let sent = async {
        upstream.write_all(&command).await?;
        upstream.flush().await
    };
    if sent.await.is_err() {
        return Err("the upstream server closed the connection before authentication");
    }
    match reply_line(upstream).await {
        Some(line) if line == b"+OK" => Ok(()),
        reply => Err(rejection(reply.as_deref())),
    }
}

/// Answer the client's first command with an error and hang up.
pub(crate) async fn turn_away(client: &mut (impl Io + ?Sized), service: &str, message: &str) {
    // An error sent before the client has asked anything would be lost on a
    // client that connects lazily, or taken for the server's greeting.
    let mut sink = [0u8; 4096];
    let _ = timeout(PATIENCE, client.read(&mut sink)).await;
    let text: String = format!("-ERR wicket service {service}: {message}")
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { ' ' })
        .take(512)
        .collect();
    let answered = async {
        client.write_all(format!("{text}\r\n").as_bytes()).await?;
        client.shutdown().await
    };
    if answered.await.is_err() {
        return;
    }
    // Let the client read the answer before the socket closes under the
    // rest of what it is still writing.
    let drained = async { while matches!(client.read(&mut sink).await, Ok(n) if n > 0) {} };
    let _ = timeout(PATIENCE, drained).await;
}

/// What a client may send before it has shown the run's password.
const GATE_COMMANDS: usize = 32;
const GATE_BYTES: usize = 64 * 1024;

// A command's arguments and its length in bytes.
type Command<'a> = (Vec<&'a [u8]>, usize);

// One command from the front of `buffer`: its arguments and its length in
// bytes. `Ok(None)` when more bytes are needed. The grammar is the strict
// one of the framer: an array of bulk strings and nothing else.
fn command(buffer: &[u8]) -> Result<Option<Command<'_>>, ()> {
    // A length line: digits and CRLF. Returns the number and what follows.
    fn length(buffer: &[u8], limit: usize) -> Result<Option<(usize, &[u8])>, ()> {
        let Some(end) = buffer.iter().position(|&b| b == b'\r') else {
            return if buffer.len() > 8 || !buffer.iter().all(u8::is_ascii_digit) {
                Err(())
            } else {
                Ok(None)
            };
        };
        let digits = &buffer[..end];
        let valid = !digits.is_empty()
            && digits.len() <= 8
            && digits.iter().all(u8::is_ascii_digit)
            && (digits.len() == 1 || digits[0] != b'0');
        let number = std::str::from_utf8(digits)
            .ok()
            .filter(|_| valid)
            .and_then(|text| text.parse::<usize>().ok())
            .filter(|number| *number <= limit)
            .ok_or(())?;
        match buffer.get(end + 1) {
            None => Ok(None),
            Some(b'\n') => Ok(Some((number, &buffer[end + 2..]))),
            Some(_) => Err(()),
        }
    }
    let Some(rest) = buffer.strip_prefix(b"*") else {
        return if buffer.is_empty() { Ok(None) } else { Err(()) };
    };
    let Some((count, mut rest)) = length(rest, 16)? else {
        return Ok(None);
    };
    if count == 0 {
        return Err(());
    }
    let mut argv = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(bulk) = rest.strip_prefix(b"$") else {
            return if rest.is_empty() { Ok(None) } else { Err(()) };
        };
        let Some((size, after)) = length(bulk, 16 * 1024)? else {
            return Ok(None);
        };
        if after.len() < size + 2 {
            // A wrong terminator is found out once the bytes are all here.
            return Ok(None);
        }
        if &after[size..size + 2] != b"\r\n" {
            return Err(());
        }
        argv.push(&after[..size]);
        rest = &after[size + 2..];
    }
    Ok(Some((argv, buffer.len() - rest.len())))
}

// Reached from `crate::fuzzing`; the gate's parser is private to this module.
#[cfg(feature = "fuzzing")]
pub(crate) mod fuzzing {
    /// A command's arguments.
    pub type Argv = Vec<Vec<u8>>;

    /// The first command at the front of a port client's bytes and its length; `Ok(None)` while more are needed.
    pub fn gate_command(buffer: &[u8]) -> Result<Option<(Argv, usize)>, &'static str> {
        match super::command(buffer) {
            Ok(found) => Ok(found
                .map(|(argv, length)| (argv.into_iter().map(<[u8]>::to_vec).collect(), length))),
            Err(()) => Err("not a command the gate reads"),
        }
    }
}

/// On a loopback port any process can be the client. Nothing is done for
/// one until it has presented the run's password: no command of its goes to
/// the server, and no connection to the server is opened for it. It proves
/// itself the way a client logs in to any server, with `AUTH` or with
/// `HELLO ... AUTH`.
///
/// Returns what the relay starts with: the bytes after an `AUTH`, which is
/// answered here, or from a `HELLO` on, whose answer is the server's to give.
/// The error is the reason the client was turned away.
pub(crate) async fn admit(
    client: &mut (impl Io + ?Sized),
    secret: &[u8],
) -> Result<Vec<u8>, &'static str> {
    const WRONG: &[u8] = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n";
    const NOAUTH: &[u8] = b"-NOAUTH Authentication required.\r\n";
    const HELLO: &[u8] = b"-NOAUTH HELLO must be called with the client already authenticated, \
        otherwise the HELLO <proto> AUTH <user> <pass> option can be used to authenticate the \
        client and select the RESP protocol version at the same time\r\n";
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut asked = 0;
    loop {
        let (argv, length) = loop {
            match command(&buffer) {
                Ok(Some((argv, length))) => {
                    let argv: Vec<Vec<u8>> = argv.into_iter().map(<[u8]>::to_vec).collect();
                    break (argv, length);
                }
                Ok(None) if buffer.len() < GATE_BYTES => {}
                _ => {
                    let _ = client
                        .write_all(b"-ERR Protocol error, closed by wicket\r\n")
                        .await;
                    return Err("a client of the port did not speak the protocol");
                }
            }
            match client.read(&mut chunk).await {
                Ok(n) if n > 0 => buffer.extend_from_slice(&chunk[..n]),
                _ => return Err("a client of the port left before presenting the run's password"),
            }
        };
        let name = argv[0].to_ascii_uppercase();
        // The password a client offers: the last argument of `AUTH`, or what
        // follows `AUTH <user>` among the options of `HELLO`.
        let offered = match name.as_slice() {
            b"AUTH" if (2..=3).contains(&argv.len()) => argv.last(),
            b"HELLO" => argv
                .iter()
                .skip(2)
                .position(|option| option.eq_ignore_ascii_case(b"AUTH"))
                .and_then(|at| argv.get(at + 4)),
            _ => None,
        };
        match offered {
            Some(password) if wicket_service::same_secret(password, secret) => {
                if name == b"AUTH" {
                    client
                        .write_all(b"+OK\r\n")
                        .await
                        .map_err(|_| "a client of the port left")?;
                    buffer.drain(..length);
                }
                return Ok(buffer);
            }
            Some(_) => {
                let _ = client.write_all(WRONG).await;
                return Err("a client of the port presented a wrong password");
            }
            None => {
                asked += 1;
                if asked >= GATE_COMMANDS {
                    return Err("a client of the port never presented the run's password");
                }
                let answer = if name == b"HELLO" { HELLO } else { NOAUTH };
                client
                    .write_all(answer)
                    .await
                    .map_err(|_| "a client of the port left")?;
                buffer.drain(..length);
            }
        }
    }
}

enum End {
    /// The client closed its side.
    Client,
    /// The client sent something the framer does not accept.
    Violation(ProtocolError),
    /// The upstream stopped taking bytes.
    Upstream,
}

async fn requests<P: Policy>(
    client: &mut (impl AsyncRead + Unpin),
    upstream: &mut (impl AsyncWrite + Unpin),
    mut framer: Requests<P>,
    early: Vec<u8>,
) -> End {
    let mut input = vec![0u8; CHUNK];
    let mut output = Vec::with_capacity(CHUNK + 1024);
    // What the client had already sent when the relay began comes first.
    let mut early = Some(early).filter(|early| !early.is_empty());
    loop {
        let n = match &early {
            Some(early) => early.len(),
            None => match client.read(&mut input).await {
                Ok(n) if n > 0 => n,
                _ => return End::Client,
            },
        };
        output.clear();
        let parsed = match early.take() {
            Some(early) => framer.feed(&early, &mut output),
            None => framer.feed(&input[..n], &mut output),
        };
        let sent = async {
            upstream.write_all(&output).await?;
            upstream.flush().await
        };
        if sent.await.is_err() {
            return End::Upstream;
        }
        // The upstream may now hold half a command, so nothing more can be
        // sent on it.
        if let Err(error) = parsed {
            return End::Violation(error);
        }
    }
}

/// Relay until either side ends. `upstream` is already authenticated.
/// `early` is what the client sent before the relay began.
pub(crate) async fn relay<P: Policy>(
    client: impl Io,
    upstream: impl Io,
    policy: P,
    early: Vec<u8>,
) {
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (from_upstream, mut to_upstream) = tokio::io::split(upstream);
    let mut from_upstream = BufReader::with_capacity(CHUNK, from_upstream);
    let end = {
        let requests = async {
            let framer = Requests::new(policy);
            let end = requests(&mut from_client, &mut to_upstream, framer, early).await;
            // The server sees the end of the stream and closes in turn.
            let _ = to_upstream.shutdown().await;
            end
        };
        // Replies are not parsed: each command sent has exactly one command
        // in its place upstream, so they arrive in the client's order.
        let replies = async {
            let _ = tokio::io::copy_buf(&mut from_upstream, &mut to_client).await;
        };
        tokio::pin!(requests, replies);
        tokio::select! {
            end = &mut requests => timeout(LINGER, replies).await.ok().map(|()| end),
            () = &mut replies => None,
        }
    };
    // Every reply has been passed on and the upstream is gone, so a last
    // line cannot overtake one.
    if let Some(End::Violation(ProtocolError(reason))) = end {
        let line = format!("-ERR Protocol error, closed by wicket: {reason}\r\n");
        let _ = to_client.write_all(line.as_bytes()).await;
    }
    let _ = to_client.shutdown().await;
}
