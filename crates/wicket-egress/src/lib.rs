//! Outbound connections limited to named hosts. Seatbelt can match a network
//! destination only as "localhost" or "*", so the kernel grant is this
//! proxy's loopback port and the proxy decides by name. The command has no
//! resolver of its own: each permitted name is reached the way the run's
//! [`Network`] reaches it, which by default means a public address that the
//! proxy resolved and checked itself.
//!
//! One port speaks HTTP (CONNECT and absolute-form requests) and SOCKS5. A
//! loopback port is open to every process on the machine, so a client has to
//! present a secret that only the command of this run was told. Programs
//! that cannot sign in, such as the `nc` behind `ssh`, get Unix sockets in a
//! directory of the run's own: one for each `host:port` the profile lists.
//!
//! Most hosts get an opaque tunnel. A host that is read-only, or that receives
//! a masked credential, has its TLS terminated here with a certificate from a
//! per-run authority, so each request can be checked and the real credential
//! put in place of its stand-in before the request leaves, re-encrypted, for
//! the verified upstream. The authority's key never leaves this process.
//! Plain HTTP goes through the same checks request by request, and never
//! carries a credential.
//!
//! On an opened host a command that speaks HTTP/2 is offered it where the
//! real server speaks it too, and a request then travels as HTTP/2 the
//! whole way. That is what gRPC needs: its streams and trailers do not
//! survive a change of protocol in the middle. A gRPC message states its
//! own length, so nothing in one is replaced by a value of another length:
//! credentials are put into the headers of a call, and a real value in an
//! answer is covered by filler of its own length.
use anyhow::{Context as _, Result, ensure};
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Body as HttpBody, Bytes, Frame, Incoming},
    client::conn::http1::SendRequest,
    header::{self, HeaderName, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    convert::Infallible,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{
    LazyConfigAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        server::Acceptor,
    },
};
use wicket_net::{HostRule as Rule, Network, canonical_host as canonical, permitted};

mod capture;
mod decider;
mod edits;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod lists;
mod policy;
mod shape;
mod sigv4;
#[cfg(feature = "websocket")]
mod upgrade;
pub use decider::{
    Allowance, Decide, Event, Events, Hello, NewLists, Question, Remote, Verdict, request_frame,
};
pub use edits::HeaderEdits;
use lists::Lists;
pub use lists::{Answer, Ask, valid_deny_entry};
use policy::Policy;
pub use policy::valid_request_rule;
pub use shape::Mask;
use shape::Shape;
pub use wicket_keyring::{AwsKeys, Credential, Keyring, Program};

const HEAD_LIMIT: usize = 16 * 1024;
// The names of the two protocols in a TLS handshake.
const H2: &[u8] = b"h2";
const HTTP1: &[u8] = b"http/1.1";
// The headers of one HTTP/2 request or answer. The library's own limit is a
// quarter of this, which a long sign-on token alone can pass.
const HEADER_LIST_LIMIT: u32 = 64 * 1024;
/// The user name a client of the proxy presents with this run's secret.
const PROXY_USER: &str = "wicket";

/// Told what the proxy refused or could not do, one line at a time, for
/// whoever started the run. A line never holds a credential.
pub type Report = Arc<dyn Fn(&str) + Send + Sync>;

fn rule(entry: &str) -> Option<Rule> {
    Rule::parse(entry)
}

/// Whether `entry` names a host the proxy can be asked to reach.
pub fn valid_entry(entry: &str) -> bool {
    rule(entry).is_some()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// `host` or `host:port`, with the host in its canonical spelling.
fn authority(text: &str, default: u16) -> Option<(String, u16)> {
    match text.rsplit_once(':') {
        Some((host, port)) => Some((canonical(host)?, port.parse().ok().filter(|p| *p > 0)?)),
        None => Some((canonical(text)?, default)),
    }
}

// What the proxy reads of a connection's first request before it knows what
// kind of connection this is.
struct First {
    // `CONNECT host:port`: the destination of a tunnel.
    connect: Option<(String, u16)>,
    // What the client presented to the proxy itself.
    login: Option<String>,
}

fn first(head: &[u8]) -> Option<First> {
    let text = std::str::from_utf8(head).ok()?;
    let (line, headers) = text.split_once("\r\n")?;
    let mut parts = line.split(' ');
    let (method, uri, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let login = headers.split("\r\n").find_map(|header| {
        let (name, value) = header.split_once(':')?;
        name.eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim().to_owned())
    });
    let connect = match method {
        "CONNECT" => Some(authority(uri, 443)?),
        _ => None,
    };
    Some(First { connect, login })
}

// The host a plain HTTP request names in its request line.
fn plain_target(uri: &hyper::Uri) -> Option<(String, u16)> {
    // A user name in the URL is for the origin, which this proxy does not
    // sign in to.
    let plain = uri.scheme_str() == Some("http")
        && uri
            .authority()
            .is_some_and(|authority| !authority.as_str().contains('@'));
    if !plain {
        return None;
    }
    let port = uri.port_u16().unwrap_or(80);
    (port > 0).then_some((canonical(uri.host()?)?, port))
}

// ---- masked credentials -------------------------------------------------

// The command holds `shown`: a stand-in for the value, or the value with a
// stand-in for each secret part of it. The real value exists only in this
// process and is written only into requests for the credential's own hosts,
// so a stand-in sent anywhere else arrives as the useless stand-in.
struct Secret {
    name: String,
    shown: String,
    // Which parts of the value are secret.
    shape: Shape,
    // Asked for at each request, so a renewed value is used at once.
    real: Credential<String>,
    hosts: Vec<Rule>,
}

const STAND_IN_PREFIX: &str = "fake_value_";

// Padded to the real length where that is longer, so replacing it in a
// request body leaves Content-Length valid.
fn stand_in(real_len: usize) -> Result<String> {
    let mut seed = vec![0u8; 16 + real_len / 2 + 1];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
        .ok()
        .context("random credential stand-in")?;
    let mut value = format!("{STAND_IN_PREFIX}{}", hex(&seed));
    value.truncate(real_len.max(STAND_IN_PREFIX.len() + 32));
    Ok(value)
}

type Pairs = Arc<Vec<(Vec<u8>, Vec<u8>)>>;

// ---- signing identities -------------------------------------------------

// A credential that signs requests instead of travelling in them. The
// command signs with `stand_in`; requests to `hosts` are signed again with
// `real`, which never leaves this process.
struct Signer {
    hosts: Vec<Rule>,
    stand_in: AwsKeys,
    real: Credential<AwsKeys>,
}

// A body is hashed before it is signed, so it is held in memory. Services
// that take large bodies declare the digest in a header instead.
const SIGNED_BODY_LIMIT: usize = 16 * 1024 * 1024;

// An access key that reads as one, and as a fake.
fn stand_in_access_key() -> Result<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut seed = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
        .ok()
        .context("random access key stand-in")?;
    let tail: String = seed
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b % 32)]))
        .collect();
    Ok(format!("AKIAFAKE{tail}"))
}

fn replace_all(input: &[u8], pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let (out, rest) = substitute(input, pairs, true);
    debug_assert!(rest.is_empty());
    out
}

// Replace every complete stand-in. Unless `last`, hold back a tail that
// could be the start of a stand-in continued in the next chunk.
fn substitute(input: &[u8], pairs: &[(Vec<u8>, Vec<u8>)], last: bool) -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::with_capacity(input.len());
    let mut at = 0;
    while at < input.len() {
        let rest = &input[at..];
        let found = pairs.iter().position(|(from, _)| rest.starts_with(from));
        // One value can begin another, as two real values in an answer can.
        // Over a whole input the first pair that matches wins, so while a
        // pair ahead of this match could still match once the next chunk
        // arrives, wait for that chunk.
        let ahead = &pairs[..found.unwrap_or(pairs.len())];
        if !last && ahead.iter().any(|(from, _)| from.starts_with(rest)) {
            break;
        }
        match found {
            Some(index) => {
                let (from, to) = &pairs[index];
                out.extend_from_slice(to);
                at += from.len();
            }
            None => {
                out.push(rest[0]);
                at += 1;
            }
        }
    }
    (out, input[at..].to_vec())
}

// Where the messages of a gRPC stream end. Each begins with one byte of
// flags and four of length.
#[derive(Default)]
struct Framing {
    prefix: [u8; 5],
    have: usize,
    left: usize,
}

impl Framing {
    // Takes the next bytes of the stream, and says whether they end where
    // a message does.
    fn ends_with(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            if self.left > 0 {
                let taken = self.left.min(bytes.len());
                self.left -= taken;
                bytes = &bytes[taken..];
                continue;
            }
            let taken = (self.prefix.len() - self.have).min(bytes.len());
            self.prefix[self.have..self.have + taken].copy_from_slice(&bytes[..taken]);
            self.have += taken;
            bytes = &bytes[taken..];
            if self.have == self.prefix.len() {
                let [_, length @ ..] = self.prefix;
                self.left = u32::from_be_bytes(length) as usize;
                self.have = 0;
            }
        }
        self.left == 0 && self.have == 0
    }
}

// A body with one set of values replaced by another as it streams: a
// request's stand-ins by real values, or the real values in an answer by
// what the command may see. A value the scan cannot see (compressed or
// re-encoded) goes out as it came.
struct Substituting {
    inner: Outgoing,
    pairs: Pairs,
    // What is replaced in the trailers.
    closing: Pairs,
    // Set for gRPC, whose messages are let go of whole.
    framing: Option<Framing>,
    held: Vec<u8>,
    trailers: Option<Frame<Bytes>>,
    finished: bool,
}

impl HttpBody for Substituting {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        loop {
            if this.finished {
                return Poll::Ready(this.trailers.take().map(Ok));
            }
            let frame = match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(frame) => frame.map(|f| f.expect("checked above")),
            };
            let (chunk, last) = match frame {
                Some(frame) => match frame.into_data() {
                    Ok(data) => (data, false),
                    Err(other) => {
                        this.trailers = Some(match other.into_trailers() {
                            Ok(mut trailers) => {
                                substitute_headers(&mut trailers, &this.closing);
                                Frame::trailers(trailers)
                            }
                            Err(other) => other,
                        });
                        (Bytes::new(), true)
                    }
                },
                None => (Bytes::new(), true),
            };
            // Nothing is held back past the end of a gRPC message: its
            // reader waits for the last byte, and on a stream the next
            // message may be long in coming.
            let whole = this
                .framing
                .as_mut()
                .is_some_and(|framing| framing.ends_with(&chunk));
            this.held.extend_from_slice(&chunk);
            let (out, rest) = substitute(&this.held, &this.pairs, last || whole);
            this.held = rest;
            this.finished = last;
            if !out.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
            }
        }
    }
}

// ---- per-run certificate authority --------------------------------------

struct Authority {
    certificate: rcgen::Certificate,
    key: rcgen::KeyPair,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

// Civil date for a day count since 1970-01-01.
fn civil(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year as i32, month as u8, day as u8)
}

// Valid from yesterday for a few weeks: the authority dies with the run.
fn validity(params: &mut rcgen::CertificateParams) {
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| (d.as_secs() / 86_400) as i64);
    let date = |days| {
        let (y, m, d) = civil(days);
        rcgen::date_time_ymd(y, m, d)
    };
    params.not_before = date(today - 1);
    params.not_after = date(today + 30);
}

impl Authority {
    fn new() -> Result<Self> {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Wicket per-run egress authority");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        validity(&mut params);
        let key = rcgen::KeyPair::generate()?;
        Ok(Self {
            certificate: params.self_signed(&key)?,
            key,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    // The TLS identity the command sees for `host`. `http2` also offers
    // HTTP/2, for a host whose real server speaks it.
    fn server(&self, host: &str, http2: bool) -> Result<Arc<ServerConfig>> {
        let plain = self.plain_server(host)?;
        if !http2 {
            return Ok(plain);
        }
        let mut both = (*plain).clone();
        both.alpn_protocols = vec![H2.to_vec(), HTTP1.to_vec()];
        Ok(Arc::new(both))
    }

    // The certificate always names the host the tunnel was opened for,
    // whatever server name the client asks for.
    fn plain_server(&self, host: &str) -> Result<Arc<ServerConfig>> {
        if let Some(found) = self.leaves.lock().ok().and_then(|l| l.get(host).cloned()) {
            return Ok(found);
        }
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        validity(&mut params);
        let key = rcgen::KeyPair::generate()?;
        let leaf = params.signed_by(&key, &self.certificate, &self.key)?;
        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )?;
        config.alpn_protocols = vec![HTTP1.to_vec()];
        let config = Arc::new(config);
        if let Ok(mut leaves) = self.leaves.lock() {
            if leaves.len() < 256 {
                leaves.insert(host.to_owned(), config.clone());
            }
        }
        Ok(config)
    }
}

// ---- proxy ---------------------------------------------------------------

#[derive(Default)]
struct Tally {
    allowed: AtomicU64,
    inspected: AtomicU64,
    #[cfg_attr(not(feature = "websocket"), allow(dead_code))]
    upgraded: AtomicU64,
    failed: AtomicU64,
    refused: Mutex<BTreeSet<String>>,
    // How often each credential was put into a request, by name.
    applied: Mutex<BTreeMap<String, u64>>,
}

struct Proxy {
    // The names the run may and may not reach. Replaced as a whole when the
    // run's controller sends new ones.
    lists: RwLock<Arc<Lists>>,
    // Who is asked about a name no list decides, and what was answered.
    ask: Option<Ask>,
    asked: tokio::sync::Mutex<lists::Asked>,
    // Hosts whose requests are limited by method and path.
    policies: Vec<Policy>,
    // Hosts whose requests and answers have headers set or removed.
    edits: Vec<edits::Edits>,
    secrets: Vec<Secret>,
    signers: Vec<Signer>,
    // Hosts whose answers hold tokens, and the tokens issued so far.
    issuers: Vec<capture::Issuer>,
    issued: capture::Issued,
    authority: Option<Authority>,
    network: Arc<Network>,
    tally: Tally,
    // What a client of the TCP port must present: this run's own secret.
    // Any process on the machine can reach a loopback port, and only the
    // command of this run was told the secret.
    secret: String,
    report: Report,
    // Open WebSockets on opened hosts.
    #[cfg_attr(not(feature = "websocket"), allow(dead_code))]
    upgrades: Arc<tokio::sync::Semaphore>,
    // Whoever started the run decides what no list does, and each request
    // the proxy reads.
    decider: Option<Arc<dyn Decide>>,
    // Told each decision.
    events: Option<Events>,
    // The id of the last question put to the decider.
    questions: AtomicU64,
}

// What an opened tunnel does after its HTTP ends: relay an upgraded stream.
type Pump = Arc<Mutex<Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>>>;

type Outgoing = BoxBody<Bytes, hyper::Error>;

// Compare two secrets without revealing where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Proxy {
    fn policy(&self, host: &str, port: u16, default_port: u16) -> Option<&Policy> {
        self.policies
            .iter()
            .find(|policy| policy.hosts.matches(host, port, default_port))
    }
    fn lists(&self) -> Arc<Lists> {
        match self.lists.read() {
            Ok(lists) => lists.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
    // Whether the lists the run has now name this host, with nobody asked.
    fn listed(&self, host: &str, port: u16, default_port: u16) -> Result<(), String> {
        let name = format!("{host}:{port}");
        let lists = self.lists();
        match lists.denied(host, port) {
            Some("") => return Err(format!("egress to {name} is in deny_domains")),
            Some(reason) => return Err(format!("egress to {name} is denied: {reason}")),
            None => {}
        }
        if lists.allowed(host, port, default_port)
            || self.policy(host, port, default_port).is_some()
        {
            return Ok(());
        }
        Err(format!("egress to {name} is not in allow_domains"))
    }
    // Whether a connection to this host may be made, and what to say when
    // not. Told as an event either way.
    async fn admit(&self, host: &str, port: u16, default_port: u16) -> Result<(), String> {
        let (decided, by) = self.decide_host(host, port, default_port).await;
        self.tell(|| Event {
            kind: "connect",
            host: host.to_owned(),
            port,
            method: None,
            path: None,
            allowed: decided.is_ok(),
            by,
            reason: decided.as_ref().err().cloned(),
        });
        decided
    }
    // A refusal comes first and nothing overrides it. A name that no list
    // decides goes to the decider, where it wants such names, or is asked
    // about, once, where the run has someone to ask. Also says what decided.
    async fn decide_host(
        &self,
        host: &str,
        port: u16,
        default_port: u16,
    ) -> (Result<(), String>, &'static str) {
        let unlisted = match self.listed(host, port, default_port) {
            Ok(()) => return (Ok(()), "list"),
            Err(said) => said,
        };
        // A refusal is not a question.
        if self.lists().denied(host, port).is_some() {
            return (Err(unlisted), "deny_list");
        }
        let name = format!("{host}:{port}");
        if let Some(decider) = self.decider.as_ref().filter(|d| d.connections()) {
            let question = Question::connection(self.next_question(), host, port);
            let decided = match self.put(decider.clone(), question).await {
                Verdict::Allow(_) => {
                    self.note(&format!("egress to {name} was allowed by the decider"));
                    Ok(())
                }
                Verdict::Deny { reason, .. } => Err(match reason.as_deref().map(lists::reason) {
                    Some(why) if !why.is_empty() => {
                        format!("egress to {name} was refused by the decider: {why}")
                    }
                    _ => format!("egress to {name} was refused by the decider"),
                }),
                Verdict::NeedBody { .. } => Err(format!("egress to {name} was refused")),
            };
            return (decided, "decider");
        }
        let Some(ask) = self.ask.as_ref() else {
            return (Err(unlisted), "unlisted");
        };
        // One question at a time: whoever answers sees them in turn.
        let mut asked = self.asked.lock().await;
        let answer = match asked.known(host, port) {
            Some(answer) => answer.clone(),
            None if !asked.may_ask() => {
                return (
                    Err(format!(
                        "egress to {name} was not asked about: this run has asked about too many hosts"
                    )),
                    "limit",
                );
            }
            None => {
                let (ask, about) = (ask.clone(), host.to_owned());
                let answer = tokio::task::spawn_blocking(move || ask(&about, port))
                    .await
                    .unwrap_or(Answer::Deny(None));
                asked.keep(host, port, answer.clone());
                if answer == Answer::Allow {
                    self.note(&format!("egress to {name} was allowed when asked"));
                }
                answer
            }
        };
        let decided = match answer {
            Answer::Allow => Ok(()),
            Answer::Deny(why) => Err(match why.as_deref().map(lists::reason) {
                Some(why) if !why.is_empty() => {
                    format!("egress to {name} was refused when asked: {why}")
                }
                _ => format!("egress to {name} was refused when asked"),
            }),
        };
        (decided, "ask")
    }
    // Tell whoever started the run about a decision.
    fn tell(&self, event: impl FnOnce() -> Event) {
        if let Some(events) = &self.events {
            events(&event());
        }
    }
    fn next_question(&self) -> u64 {
        self.questions.fetch_add(1, Relaxed) + 1
    }
    // Put a question to the decider on a thread of its own, and check what
    // it says.
    async fn put(&self, decider: Arc<dyn Decide>, question: Question) -> Verdict {
        let asked = question.clone();
        let verdict = tokio::task::spawn_blocking(move || decider.decide(&asked))
            .await
            .unwrap_or_else(|_| Verdict::Deny {
                status: 500,
                reason: Some("the decider failed".into()),
            });
        decider::checked(&question, verdict, false)
    }
    // The same with the body it asked for.
    async fn put_body(
        &self,
        decider: Arc<dyn Decide>,
        question: Question,
        body: Vec<u8>,
        cut: bool,
    ) -> Verdict {
        let asked = question.clone();
        let verdict = tokio::task::spawn_blocking(move || decider.decide_body(&asked, &body, cut))
            .await
            .unwrap_or_else(|_| Verdict::Deny {
                status: 500,
                reason: Some("the decider failed".into()),
            });
        decider::checked(&question, verdict, true)
    }
    // Stand-in and real value of everything that may be sent to this host:
    // the profile's credentials as they are now, and tokens issued so far.
    fn pairs(&self, host: &str, port: u16) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut pairs = Vec::new();
        for secret in &self.secrets {
            if !permitted(&secret.hosts, host, port, 443) {
                continue;
            }
            // Without a pair its stand-in leaves as it is, and the request
            // fails.
            match secret.real.get() {
                Ok(real) => match secret.shape.pairs(&secret.shown, &real) {
                    Ok(found) => pairs.extend(found),
                    Err(why) => self.note(&format!("the credential {} {why}", secret.name)),
                },
                Err(error) => self.note(&format!("{error:#}")),
            }
        }
        pairs.extend(self.issued.pairs(host, port));
        pairs
    }
    // The headers a profile sets or removes for this host.
    fn edits(&self, host: &str, port: u16, default_port: u16) -> Option<&edits::Edits> {
        self.edits
            .iter()
            .find(|edits| edits.hosts.matches(host, port, default_port))
    }
    fn signer(&self, host: &str, port: u16) -> Option<&Signer> {
        self.signers
            .iter()
            .find(|signer| permitted(&signer.hosts, host, port, 443))
    }
    // The issuer whose answer to a request for `path` may hold tokens.
    fn issuer(&self, host: &str, port: u16, path: &str) -> Option<&capture::Issuer> {
        self.issuers
            .iter()
            .find(|issuer| issuer.host.matches(host, port, 443) && issuer.answers(path))
    }
    // Hosts the launcher talks to itself: those with request rules or
    // header edits, those that receive a credential, a signature or an
    // issued token, those that issue tokens, and those it presents a
    // certificate to.
    fn inspected(&self, host: &str, port: u16) -> bool {
        self.policy(host, port, 443).is_some()
            || self.edits(host, port, 443).is_some()
            || self
                .secrets
                .iter()
                .any(|secret| permitted(&secret.hosts, host, port, 443))
            || self.signer(host, port).is_some()
            || self
                .issuers
                .iter()
                .any(|issuer| issuer.sends_to(host, port))
            || self.network.presents_certificate(host)
    }
    // One line for whoever started the run, each distinct line once.
    fn note(&self, line: &str) {
        if let Ok(mut refused) = self.tally.refused.lock() {
            if refused.len() < 256 && refused.insert(line.to_owned()) {
                (self.report)(line);
            }
        }
    }
    fn failure(&self, what: &str) {
        self.tally.failed.fetch_add(1, Relaxed);
        self.note(what);
    }
    // Record that the named credentials were put into a request.
    fn applied(&self, names: impl IntoIterator<Item = String>) {
        if let Ok(mut applied) = self.tally.applied.lock() {
            for name in names {
                *applied.entry(name).or_default() += 1;
            }
        }
    }
    // Whether a client presented this run's secret to the proxy.
    fn knows(&self, login: Option<&[u8]>) -> bool {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let expected = format!(
            "Basic {}",
            STANDARD.encode(format!("{PROXY_USER}:{}", self.secret))
        );
        login.is_some_and(|presented| same(presented, expected.as_bytes()))
    }

    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        self.network.dial(host, port).await
    }
}

// What the proxy itself said, kept beside the answer that says it.
#[derive(Clone)]
struct Own(Arc<str>);

// An answer of the proxy's own, in place of the host's.
fn text(status: StatusCode, message: String) -> Response<Outgoing> {
    let said = Own(message.trim_end().into());
    let mut response = Response::new(
        Full::new(Bytes::from(message))
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    response.extensions_mut().insert(said);
    response
}

// Whether these are the headers of a gRPC call, or of the answer to one.
fn grpc(headers: &hyper::HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"application/grpc"))
}

// The proxy's own answer to a gRPC call, as gRPC says such things: a status
// and a message, which reach the caller as they are. An HTTP error would
// reach it as a guess at what the status meant, without the reason.
fn grpc_answer(kind: HeaderValue, status: StatusCode, said: &str) -> Response<Outgoing> {
    let code = match status {
        // PERMISSION_DENIED
        StatusCode::FORBIDDEN
        | StatusCode::METHOD_NOT_ALLOWED
        | StatusCode::MISDIRECTED_REQUEST => "7",
        // RESOURCE_EXHAUSTED
        StatusCode::PAYLOAD_TOO_LARGE => "8",
        // UNIMPLEMENTED
        StatusCode::NOT_IMPLEMENTED => "12",
        // UNAVAILABLE
        StatusCode::BAD_GATEWAY => "14",
        // UNAUTHENTICATED
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => "16",
        // INTERNAL
        _ => "13",
    };
    // The message travels percent-encoded.
    let mut message = String::new();
    for byte in said.bytes() {
        match byte {
            b' '..=b'~' if byte != b'%' => message.push(char::from(byte)),
            _ => message.push_str(&format!("%{byte:02X}")),
        }
    }
    let mut answer = Response::new(
        Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed(),
    );
    let headers = answer.headers_mut();
    headers.insert(header::CONTENT_TYPE, kind);
    headers.insert("grpc-status", HeaderValue::from_static(code));
    if let Ok(message) = HeaderValue::from_str(&message) {
        headers.insert("grpc-message", message);
    }
    answer
}

// `headers` is further header lines, each ending in CRLF.
async fn refuse(client: &mut TcpStream, status: &str, headers: &str, message: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}",
        message.len()
    );
    let _ = client.write_all(reply.as_bytes()).await;
}

// The real credential inside `Authorization: Basic`, where a stand-in sits
// base64-encoded next to a user name. `None` when there is nothing to change.
fn basic(value: &[u8], pairs: &[(Vec<u8>, Vec<u8>)]) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let text = std::str::from_utf8(value).ok()?;
    let (scheme, encoded) = text.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let replaced = replace_all(&decoded, pairs);
    (replaced != decoded).then(|| format!("Basic {}", STANDARD.encode(replaced)).into_bytes())
}
const HOP_BY_HOP: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
];

fn copy_headers(from: &hyper::HeaderMap, to: &mut hyper::HeaderMap) {
    for (name, value) in from {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            to.append(name.clone(), value.clone());
        }
    }
}

#[cfg(feature = "websocket")]
fn empty() -> Outgoing {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed()
}

// Real values in place of stand-ins, in every header. `Authorization: Basic`
// carries its stand-in encoded, so it is decoded first.
fn substitute_headers(headers: &mut hyper::HeaderMap, pairs: &[(Vec<u8>, Vec<u8>)]) {
    for (name, value) in headers.iter_mut() {
        let encoded = (name == header::AUTHORIZATION)
            .then(|| basic(value.as_bytes(), pairs))
            .flatten();
        let replaced = encoded.unwrap_or_else(|| replace_all(value.as_bytes(), pairs));
        if replaced != value.as_bytes() {
            if let Ok(mut real) = HeaderValue::from_bytes(&replaced) {
                real.set_sensitive(true);
                *value = real;
            }
        }
    }
}

// Everything outside RFC 3986 `unreserved` is escaped, so a real value with
// `&`, `=`, `+`, `#` or `%` stays one query value.
fn percent_encode(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() * 3);
    for &b in raw {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

// The request target for the upstream, with stand-ins in the query replaced.
// A stand-in is made of unreserved characters, so it appears as it is however
// the client encoded its URL. A result that does not parse keeps the stand-in.
fn upstream_target(uri: &hyper::Uri, pairs: &[(Vec<u8>, Vec<u8>)]) -> hyper::Uri {
    let original: hyper::Uri = uri
        .path_and_query()
        .and_then(|p| p.as_str().parse().ok())
        .unwrap_or_else(|| hyper::Uri::from_static("/"));
    let Some(query) = uri.query() else {
        return original;
    };
    let encoded: Vec<_> = pairs
        .iter()
        .map(|(stand_in, real)| (stand_in.clone(), percent_encode(real)))
        .collect();
    let replaced = replace_all(query.as_bytes(), &encoded);
    if replaced == query.as_bytes() {
        return original;
    }
    let mut rebuilt = uri.path().as_bytes().to_vec();
    rebuilt.push(b'?');
    rebuilt.extend_from_slice(&replaced);
    hyper::Uri::try_from(rebuilt).unwrap_or(original)
}

// The `Host` of a request for `host`, with the port only where it is not the
// scheme's own.
fn host_header(host: &str, port: u16, default_port: u16) -> Option<HeaderValue> {
    let authority = if port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    HeaderValue::from_str(&authority).ok()
}

#[cfg(feature = "websocket")]
fn authority_header(host: &str, port: u16) -> Option<HeaderValue> {
    host_header(host, port, 443)
}

// A request's target in absolute form: what a forward proxy takes for plain
// HTTP, and the only form HTTP/2 has.
fn absolute_target(uri: &hyper::Uri, scheme: &str, host: &str, port: u16) -> hyper::Uri {
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let usual = if scheme == "https" { 443 } else { 80 };
    let authority = if port == usual {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    format!("{scheme}://{authority}{path}")
        .parse()
        .unwrap_or_else(|_| hyper::Uri::from_static("/"))
}

// A verified TLS connection to the host the tunnel was opened for. `offer`
// names the protocols the proxy is ready to speak on it, most wanted first.
async fn tls_upstream(
    proxy: &Proxy,
    host: &str,
    port: u16,
    offer: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let stream = proxy.dial(host, port).await?;
    let name = ServerName::try_from(host.to_owned())?;
    let connector = proxy.network.tls_for(host);
    let handshake = async {
        match offer {
            [] => connector.connect(name, stream).await,
            _ => {
                let offered = offer.iter().map(|protocol| protocol.to_vec()).collect();
                connector.with_alpn(offered).connect(name, stream).await
            }
        }
    };
    timeout(Duration::from_secs(10), handshake)
        .await?
        .with_context(|| format!("TLS to {host}"))
}

// An upstream connection that takes requests.
enum Channel {
    // One at a time.
    H1(SendRequest<Outgoing>),
    // Many at once.
    H2(hyper::client::conn::http2::SendRequest<Outgoing>),
}

// A connection ready to carry requests for `host`. For an opened tunnel it
// is TLS that the proxy verified, speaking whichever of `offer` the server
// chose. For plain HTTP it is the host itself, or the forward proxy, which
// then takes requests in absolute form.
async fn connect_upstream(
    proxy: &Proxy,
    host: &str,
    port: u16,
    secure: bool,
    offer: &[&[u8]],
) -> Result<Channel> {
    if secure {
        let tls = tls_upstream(proxy, host, port, offer).await?;
        if tls.get_ref().1.alpn_protocol() == Some(H2) {
            let mut http = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
            http.timer(hyper_util::rt::TokioTimer::new())
                .max_header_list_size(HEADER_LIST_LIMIT);
            let (sender, connection) = http.handshake(TokioIo::new(tls)).await?;
            tokio::spawn(connection);
            return Ok(Channel::H2(sender));
        }
        ensure!(offer != [H2], "{host} does not speak HTTP/2");
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(connection);
        return Ok(Channel::H1(sender));
    }
    let stream = match proxy.network.via_proxy(host) {
        true => proxy.network.dial_proxy().await?,
        false => proxy.dial(host, port).await?,
    };
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    Ok(Channel::H1(sender))
}

// One connection from the command, and the upstream connection its requests
// are sent on.
struct Session {
    proxy: Arc<Proxy>,
    // The host an opened tunnel is for. Plain HTTP has none: each request
    // names its own.
    tunnel: Option<(Arc<str>, u16)>,
    // Whether the command speaks HTTP/2 on this connection. Its requests
    // then leave as HTTP/2 too.
    http2: bool,
    // The server name the command asked for in its TLS handshake.
    sni: Option<Arc<str>>,
    upstream: tokio::sync::Mutex<Option<Sender>>,
    // Where an upgraded stream is left for the connection's task to relay.
    #[cfg_attr(not(feature = "websocket"), allow(dead_code))]
    pump: Pump,
}

struct Sender {
    host: Arc<str>,
    port: u16,
    send: Channel,
}

fn unknown_client() -> Response<Outgoing> {
    let mut response = text(
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        "wicket: this proxy serves the command of one run, which finds its login in HTTPS_PROXY\n"
            .into(),
    );
    response.headers_mut().insert(
        header::PROXY_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"wicket\""),
    );
    response
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

// Whether a stand-in is in the request's headers or query, where the proxy
// replaces it at once.
fn carries(parts: &hyper::http::request::Parts, stand_in: &[u8]) -> bool {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let basic = |value: &HeaderValue| {
        let text = value.to_str().ok()?;
        let (scheme, encoded) = text.split_once(' ')?;
        scheme
            .eq_ignore_ascii_case("basic")
            .then(|| STANDARD.decode(encoded.trim()).ok())
            .flatten()
    };
    parts
        .uri
        .query()
        .is_some_and(|query| contains(query.as_bytes(), stand_in))
        || parts.headers.iter().any(|(name, value)| {
            contains(value.as_bytes(), stand_in)
                || (name == header::AUTHORIZATION
                    && basic(value).is_some_and(|decoded| contains(&decoded, stand_in)))
        })
}

// A real value shorter than this is not searched for in responses: it could
// be part of something unrelated.
const MIN_MASKED: usize = 12;
// A token response is read whole before any of it is passed on.
const TOKEN_RESPONSE_LIMIT: usize = 1024 * 1024;

// One request from the command, on an opened tunnel or over plain HTTP:
// where it goes, whether it may, what is put into it, and what is taken out
// of the answer. The steps run in this order because each depends on the
// one before. A signature covers the request as it finally leaves, and an
// issued token has to be kept before the answer is searched for values to
// hide.
// One request of the command and its answer: the host's, or the proxy's
// own, which a gRPC client hears the way it hears everything else.
async fn relay(
    request: Request<Incoming>,
    session: Arc<Session>,
) -> Result<Response<Outgoing>, Infallible> {
    let call = Some(request.headers())
        .filter(|headers| grpc(headers))
        .and_then(|headers| headers.get(header::CONTENT_TYPE).cloned());
    let Ok(answer) = forward(request, session).await;
    Ok(match (call, answer.extensions().get::<Own>()) {
        (Some(kind), Some(Own(said))) => grpc_answer(kind, answer.status(), said),
        _ => answer,
    })
}

async fn forward(
    mut request: Request<Incoming>,
    session: Arc<Session>,
) -> Result<Response<Outgoing>, Infallible> {
    let proxy = &session.proxy;
    if request.method() == hyper::Method::CONNECT {
        return Ok(text(
            StatusCode::METHOD_NOT_ALLOWED,
            "wicket: CONNECT opens a connection and cannot follow other requests on one\n".into(),
        ));
    }

    // 1. Where to. An opened tunnel has one destination. A plain request
    //    names its own, and shows the run's secret each time.
    let (host, port, secure): (Arc<str>, u16, bool) = match &session.tunnel {
        Some((host, port)) => {
            // HTTP/2 carries the name in the request line, not in a header.
            let named = request
                .headers()
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .or_else(|| request.uri().authority().map(|a| a.as_str()))
                .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name).to_owned());
            if named.as_deref().and_then(canonical).as_deref() != Some(&**host) {
                return Ok(text(
                    StatusCode::MISDIRECTED_REQUEST,
                    format!("wicket: this tunnel was opened for {host}\n"),
                ));
            }
            (host.clone(), *port, true)
        }
        None => {
            let login = request.headers().get(header::PROXY_AUTHORIZATION);
            if !proxy.knows(login.map(HeaderValue::as_bytes)) {
                return Ok(unknown_client());
            }
            let Some((host, port)) = plain_target(request.uri()) else {
                return Ok(text(
                    StatusCode::BAD_REQUEST,
                    "wicket: expected CONNECT host:port or an http:// URL naming a host\n".into(),
                ));
            };
            if let Err(said) = proxy.admit(&host, port, 80).await {
                proxy.note(&said);
                return Ok(text(StatusCode::FORBIDDEN, format!("wicket: {said}\n")));
            }
            (host.into(), port, false)
        }
    };
    let default_port = if secure { 443 } else { 80 };

    // 2. Whether it may. A protocol switch is its own kind of request: a
    //    two-way channel that a host's rules must name before it can open.
    let upgrading = request.headers().contains_key(header::UPGRADE);
    let asked = match upgrading {
        true => "WEBSOCKET".to_owned(),
        false => request.method().as_str().to_owned(),
    };
    let ruled = proxy.policy(&host, port, default_port);
    if let Some(policy) = ruled {
        if let Err(reason) = policy.check(&asked, request.uri().path()) {
            let label = if policy.read_only {
                "read-only"
            } else {
                "rules"
            };
            proxy.note(&format!("{asked} {host}:{port} was refused ({label})"));
            proxy.tell(|| Event {
                kind: "request",
                host: host.to_string(),
                port,
                method: Some(asked.clone()),
                path: Some(request.uri().path().to_owned()),
                allowed: false,
                by: "rule",
                reason: Some(format!("{host} {reason}")),
            });
            return Ok(text(
                StatusCode::FORBIDDEN,
                format!("wicket: {host} {reason}\n"),
            ));
        }
    }
    // The profile's own headers go in before anything reads the request's,
    // so a credential one of them names is put in with every other.
    let edits = proxy.edits(&host, port, default_port);
    if let Some(edits) = edits {
        edits.request(request.headers_mut());
    }
    // 2b. What the decider says, where the run has one. It sees the request
    //     as it will leave, before any real credential is put in.
    let (held, decided_credential) = match proxy.decider.clone() {
        Some(decider) => {
            let sni = session.sni.clone();
            match decide_request(
                proxy,
                decider,
                &mut request,
                &host,
                port,
                secure,
                sni.as_deref(),
                upgrading,
            )
            .await
            {
                Ok(decided) => decided,
                Err(refused) => return Ok(*refused),
            }
        }
        None => {
            proxy.tell(|| Event {
                kind: "request",
                host: host.to_string(),
                port,
                method: Some(asked.clone()),
                path: Some(request.uri().path().to_owned()),
                allowed: true,
                by: if ruled.is_some() { "rule" } else { "list" },
                reason: None,
            });
            (Vec::new(), None)
        }
    };
    if upgrading {
        if !secure {
            return Ok(text(
                StatusCode::NOT_IMPLEMENTED,
                "wicket: a protocol upgrade is relayed over TLS only; use wss://\n".into(),
            ));
        }
        #[cfg(feature = "websocket")]
        return Ok(upgrade::relay(request, host, port, proxy.clone(), session.pump.clone()).await);
        #[cfg(not(feature = "websocket"))]
        return Ok(text(
            StatusCode::NOT_IMPLEMENTED,
            "wicket: this build has no WebSocket support for a host whose TLS is opened\n".into(),
        ));
    }

    // 3. What is put in. Credentials are written only into a tunnel whose
    //    far end the proxy verifies itself, never into plain HTTP.
    let pairs = match secure {
        true => proxy.pairs(&host, port),
        false => Vec::new(),
    };
    let (mut parts, body) = request.into_parts();
    let body: Outgoing = match held.is_empty() {
        true => body.boxed(),
        false => Prepended {
            held: held.into(),
            rest: body,
        }
        .boxed(),
    };
    if !parts.headers.contains_key(header::HOST) {
        // What an HTTP/2 client signed as `host`, for a signature check.
        let named = parts.uri.authority().map(|authority| authority.as_str());
        if let Some(value) = named.and_then(|name| HeaderValue::from_str(name).ok()) {
            parts.headers.insert(header::HOST, value);
        }
    }
    let issuer = secure
        .then(|| proxy.issuer(&host, port, parts.uri.path()))
        .flatten();
    // gRPC frames each message with its length, so a value of another
    // length in a body would break the frame. Its credentials travel in
    // headers, and those are where they are replaced.
    let framed = grpc(&parts.headers);
    let rewrite_body =
        !pairs.is_empty() && !framed && !parts.headers.contains_key(header::CONTENT_ENCODING);
    let resized = pairs.iter().any(|(from, to)| from.len() != to.len());
    // A request the command signed with its stand-in key pair is signed
    // again with the real one once its final form is known.
    let original = sigv4::Sent {
        method: parts.method.as_str(),
        uri: &parts.uri,
        headers: &parts.headers,
    };
    let signer = secure
        .then(|| proxy.signer(&host, port))
        .flatten()
        .filter(|signer| sigv4::applies(&original, &signer.stand_in));
    let mut payload = signer
        .and(sigv4::declared_payload(&parts.headers))
        .map(str::to_owned);
    // A body whose digest the client declared is not rewritten: the digest
    // would no longer match it.
    let rewrite_body = rewrite_body && payload.is_none();
    let body: Outgoing = if signer.is_some() && payload.is_none() {
        // The signature covers the body, so the body is read first.
        let Ok(read) = Limited::new(body, SIGNED_BODY_LIMIT).collect().await else {
            return Ok(text(
                StatusCode::PAYLOAD_TOO_LARGE,
                "wicket: a signed request body without a declared digest is limited to 16 MiB\n"
                    .into(),
            ));
        };
        let read = read.to_bytes();
        let sent = match rewrite_body {
            true => Bytes::from(replace_all(&read, &pairs)),
            false => read,
        };
        payload = Some(sigv4::payload_hash(&sent));
        Full::new(sent).map_err(|never| match never {}).boxed()
    } else if rewrite_body {
        Substituting {
            inner: body,
            pairs: Arc::new(pairs.clone()),
            closing: Pairs::default(),
            framing: None,
            held: Vec::new(),
            trailers: None,
            finished: false,
        }
        .boxed()
    } else {
        body
    };
    let mut outgoing = Request::new(body);
    *outgoing.method_mut() = parts.method.clone();
    // A forward proxy takes a plain request in absolute form, and so does
    // HTTP/2, which has no other.
    let through_parent = !secure && proxy.network.via_proxy(&host);
    let target = upstream_target(&parts.uri, &pairs);
    *outgoing.uri_mut() = match (through_parent, session.http2) {
        (true, _) => absolute_target(&parts.uri, "http", &host, port),
        (false, true) => absolute_target(&target, "https", &host, port),
        (false, false) => target,
    };
    copy_headers(&parts.headers, outgoing.headers_mut());
    // The one thing HTTP/2 lets a client say about the hop, and gRPC says it.
    let trailers = HeaderValue::from_static("trailers");
    if session.http2 && parts.headers.get(header::TE) == Some(&trailers) {
        outgoing.headers_mut().insert(header::TE, trailers);
    }
    proxy.applied(
        proxy
            .secrets
            .iter()
            .filter(|secret| {
                secret.shape.stand_ins(&secret.shown).iter().any(|held| {
                    carries(&parts, held.as_bytes())
                        && pairs
                            .iter()
                            .any(|(stand_in, _)| stand_in == held.as_bytes())
                })
            })
            .map(|secret| secret.name.clone()),
    );
    substitute_headers(outgoing.headers_mut(), &pairs);
    if rewrite_body && resized {
        // The body is re-framed as chunked once its length can change.
        outgoing.headers_mut().remove(header::CONTENT_LENGTH);
    }
    if !pairs.is_empty() || issuer.is_some() {
        // The answer is searched for values to hide, which a compressed
        // answer would keep from view. gRPC compresses message by message
        // and has a header of its own for what the client takes.
        let name = match framed {
            true => HeaderName::from_static("grpc-accept-encoding"),
            false => header::ACCEPT_ENCODING,
        };
        outgoing
            .headers_mut()
            .insert(name, HeaderValue::from_static("identity"));
    }
    if let Some(value) = host_header(&host, port, default_port) {
        outgoing.headers_mut().insert(header::HOST, value);
    }
    if through_parent {
        if let Some(value) = proxy.network.proxy_authorization() {
            if let Ok(mut value) = HeaderValue::from_str(&value) {
                value.set_sensitive(true);
                outgoing
                    .headers_mut()
                    .insert(header::PROXY_AUTHORIZATION, value);
            }
        }
    }
    if let (Some(signer), Some(payload)) = (signer, &payload) {
        let Ok(real) = signer.real.get() else {
            proxy.failure("the AWS keys are not available");
            return Ok(text(
                StatusCode::BAD_GATEWAY,
                "wicket: the AWS keys for this host are not available\n".into(),
            ));
        };
        let target = outgoing.uri().clone();
        let headers = outgoing.headers_mut();
        let signed = sigv4::resign(
            &original,
            &target,
            headers,
            payload,
            &signer.stand_in,
            &real,
        );
        match signed {
            sigv4::Outcome::Refused(reason) => {
                proxy.failure(&format!("egress to {host}: {reason}"));
                return Ok(text(StatusCode::BAD_REQUEST, format!("wicket: {reason}\n")));
            }
            sigv4::Outcome::Signed => proxy.applied(["aws".to_owned()]),
            sigv4::Outcome::Untouched => {}
        }
    }

    // 4. Send, on the connection this session already has to that host.
    let method = parts.method;
    if session.http2 {
        // The name travels in the request line. The header was there for
        // the signature, which covers the same name.
        outgoing.headers_mut().remove(header::HOST);
    }
    let mut slot = session.upstream.lock().await;
    // A connection the far end closed while it was idle is found out here,
    // before the request is spent on it.
    let reusable = match slot.as_mut() {
        Some(sender) if sender.host == host && sender.port == port => match &mut sender.send {
            Channel::H1(send) => send.ready().await.is_ok(),
            Channel::H2(send) => !send.is_closed(),
        },
        _ => false,
    };
    if !reusable {
        *slot = None;
        let offer: &[&[u8]] = if session.http2 { &[H2] } else { &[] };
        match connect_upstream(proxy, &host, port, secure, offer).await {
            Ok(send) => {
                *slot = Some(Sender {
                    host: host.clone(),
                    port,
                    send,
                });
            }
            Err(error) => {
                proxy.failure(&format!("egress: {error:#}"));
                return Ok(text(
                    StatusCode::BAD_GATEWAY,
                    "wicket: upstream unavailable\n".into(),
                ));
            }
        }
    }
    // An HTTP/2 connection carries many requests at once, so it is not
    // held while one of them waits for its answer.
    let shared = match slot.as_ref().map(|sender| &sender.send) {
        Some(Channel::H2(send)) => Some(send.clone()),
        _ => None,
    };
    let (reply, mut slot) = match shared {
        Some(mut send) => {
            drop(slot);
            let reply = match send.ready().await {
                Ok(()) => send.send_request(outgoing).await,
                Err(error) => Err(error),
            };
            (reply, None)
        }
        None => {
            let Some(Sender {
                send: Channel::H1(send),
                ..
            }) = slot.as_mut()
            else {
                return Ok(text(StatusCode::BAD_GATEWAY, String::new()));
            };
            let reply = match send.ready().await {
                Ok(()) => send.send_request(outgoing).await,
                Err(error) => Err(error),
            };
            (reply, Some(slot))
        }
    };
    // After a failure the connection is not used again.
    let mut forget = || {
        if let Some(slot) = slot.as_mut() {
            **slot = None;
        }
    };
    let response = match reply {
        // Nothing asked the upstream to switch protocols.
        Ok(response) if response.status() == StatusCode::SWITCHING_PROTOCOLS => {
            forget();
            return Ok(text(
                StatusCode::BAD_GATEWAY,
                "wicket: upstream switched protocols unasked\n".into(),
            ));
        }
        Ok(response) => response,
        Err(error) => {
            forget();
            proxy.failure(&format!("egress to {host}: {error}"));
            return Ok(text(
                StatusCode::BAD_GATEWAY,
                "wicket: upstream request failed\n".into(),
            ));
        }
    };
    drop(slot);
    if !secure {
        proxy.tally.allowed.fetch_add(1, Relaxed);
    }

    // 5. What is taken out of the answer.
    let (parts, body) = response.into_parts();
    let mut answer = Response::new(());
    *answer.status_mut() = parts.status;
    copy_headers(&parts.headers, answer.headers_mut());
    if let Some(edits) = edits {
        edits.answer(answer.headers_mut());
    }
    let encoded = parts.headers.contains_key(header::CONTENT_ENCODING);
    let bodiless = method == hyper::Method::HEAD
        || parts.status.is_informational()
        || parts.status == StatusCode::NO_CONTENT
        || parts.status == StatusCode::NOT_MODIFIED;
    // 5a. A token the host issues is kept here, and the command gets a
    //     stand-in for it. A gRPC answer is not read for one: a token
    //     inside a message cannot give way to a stand-in of another length,
    //     so it passes, as a token in any answer the proxy cannot read.
    let mut whole = None;
    let mut stream = Some(body);
    let readable = parts.status.is_success() && !bodiless && !grpc(&parts.headers);
    if let Some(issuer) = issuer.filter(|_| readable) {
        let unreadable = |why: &str| {
            proxy.failure(&format!("a token response from {host} {why}"));
            Ok(text(
                StatusCode::BAD_GATEWAY,
                format!("wicket: a token response from {host} {why}, so it was not passed on\n"),
            ))
        };
        if encoded {
            return unreadable("arrived compressed");
        }
        let Some(body) = stream.take() else {
            return unreadable("could not be read");
        };
        let Ok(read) = Limited::new(body, TOKEN_RESPONSE_LIMIT).collect().await else {
            return unreadable("is larger than 1 MiB");
        };
        let read = read.to_bytes();
        let kind = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        let mint = || stand_in(0).ok();
        let rewritten = capture::rewrite(&read, kind, issuer, &proxy.issued, &mint);
        whole = Some(rewritten.map_or(read, Bytes::from));
    }
    // 5b. A real value the host sends back is turned into its stand-in
    //     again, so an echo does not hand the command what it was denied.
    let mut mask: Vec<(Vec<u8>, Vec<u8>)> = pairs
        .into_iter()
        .filter(|(_, real)| real.len() >= MIN_MASKED)
        .map(|(stand_in, real)| (real, stand_in))
        .collect();
    // The decider's credential is the run's too, and the command was never
    // shown it: an echo of it is covered by filler of its length.
    if let Some(credential) = decided_credential.filter(|c| c.len() >= MIN_MASKED) {
        let filler = vec![b'*'; credential.len()];
        mask.push((credential.into_bytes(), filler));
    }
    // The first value that matches is the one replaced, so where one real
    // value begins another, the longer goes first and is hidden whole.
    mask.sort_by_key(|(real, _)| std::cmp::Reverse(real.len()));
    substitute_headers(answer.headers_mut(), &mask);
    let body: Outgoing = match (whole, stream) {
        (Some(read), _) => {
            let read = match mask.is_empty() {
                true => read,
                false => Bytes::from(replace_all(&read, &mask)),
            };
            answer
                .headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from(read.len()));
            Full::new(read).map_err(|never| match never {}).boxed()
        }
        (None, Some(body)) if !mask.is_empty() && !encoded && !bodiless => {
            // A gRPC message states its own length, so there a value is
            // covered by filler as long as itself. Anywhere else its
            // stand-in takes its place.
            let framing = grpc(&parts.headers).then(Framing::default);
            let shown: Vec<(Vec<u8>, Vec<u8>)> = match framing {
                Some(_) => mask
                    .iter()
                    .map(|(real, _)| (real.clone(), vec![b'*'; real.len()]))
                    .collect(),
                None => mask.clone(),
            };
            if shown.iter().any(|(from, to)| from.len() != to.len()) {
                answer.headers_mut().remove(header::CONTENT_LENGTH);
            }
            Substituting {
                inner: body.boxed(),
                pairs: Arc::new(shown),
                closing: Arc::new(mask),
                framing,
                held: Vec::new(),
                trailers: None,
                finished: false,
            }
            .boxed()
        }
        (None, Some(body)) => body.boxed(),
        (None, None) => Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed(),
    };
    Ok(answer.map(|()| body))
}

// A request body whose first frames were read, for the decider, before
// the request was sent on.
struct Prepended {
    held: std::collections::VecDeque<Frame<Bytes>>,
    rest: Incoming,
}

impl HttpBody for Prepended {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        match this.held.pop_front() {
            Some(frame) => Poll::Ready(Some(Ok(frame))),
            None => Pin::new(&mut this.rest).poll_frame(cx),
        }
    }
}

// What the decider says about one request: the frames of its body that were
// read for it, which go out ahead of the rest, and the credential it gave,
// or the answer the command gets instead.
#[allow(clippy::too_many_arguments)]
async fn decide_request(
    proxy: &Proxy,
    decider: Arc<dyn Decide>,
    request: &mut Request<Incoming>,
    host: &str,
    port: u16,
    secure: bool,
    sni: Option<&str>,
    upgrading: bool,
) -> Result<(Vec<Frame<Bytes>>, Option<String>), Box<Response<Outgoing>>> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let tell = |allowed: bool, by: &'static str, reason: Option<String>| {
        proxy.tell(|| Event {
            kind: "request",
            host: host.to_owned(),
            port,
            method: Some(method.to_string()),
            path: Some(path.clone()),
            allowed,
            by,
            reason,
        });
    };
    // `by` is `proxy` for what the proxy refuses before the decider is
    // asked, and `decider` for the decider's own refusals.
    let refuse = |status: StatusCode, by: &'static str, said: String| {
        proxy.note(&said);
        tell(false, by, Some(said.clone()));
        Box::new(text(status, format!("wicket: {said}\n")))
    };
    // Their answer repeats the request, and with it a credential the
    // decider put in.
    if matches!(method.as_str(), "TRACE" | "TRACK") {
        return Err(refuse(
            StatusCode::METHOD_NOT_ALLOWED,
            "proxy",
            format!("{method} {host}{path} was refused: its answer repeats the request"),
        ));
    }
    let question = decider::request(
        proxy.next_question(),
        request.method(),
        request.uri(),
        request.headers(),
        host,
        port,
        sni,
        secure,
    )
    .map_err(|why| {
        refuse(
            StatusCode::BAD_REQUEST,
            "proxy",
            format!("{method} {host}{path}: {why}"),
        )
    })?;
    let mut verdict = proxy.put(decider.clone(), question.clone()).await;
    let mut held = Vec::new();
    if let Verdict::NeedBody { max } = verdict {
        let carries = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|length| length.to_str().ok()?.parse::<u64>().ok())
            .is_some_and(|length| length > 0)
            || request.headers().contains_key(header::TRANSFER_ENCODING);
        let bodiless = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
        if upgrading || (bodiless && carries) {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "decider",
                format!(
                    "the decider asked for the body of {method} {host}{path}, which is judged without one"
                ),
            ));
        }
        // Read until there is more than was asked for, or nothing more.
        let (mut data, mut ended) = (Vec::new(), false);
        while data.len() <= max {
            match request.body_mut().frame().await {
                None => {
                    ended = true;
                    break;
                }
                Some(Err(_)) => {
                    return Err(refuse(
                        StatusCode::BAD_REQUEST,
                        "proxy",
                        format!("the body of {method} {host}{path} broke off"),
                    ));
                }
                Some(Ok(frame)) => {
                    if let Some(chunk) = frame.data_ref() {
                        data.extend_from_slice(chunk);
                    }
                    held.push(frame);
                }
            }
        }
        let cut = data.len() > max || !ended;
        data.truncate(max);
        verdict = proxy.put_body(decider, question, data, cut).await;
    }
    match verdict {
        Verdict::Allow(allowance) => {
            if let Err(why) = decider::apply(request.headers_mut(), &allowance, secure) {
                return Err(refuse(
                    StatusCode::FORBIDDEN,
                    "decider",
                    format!("{method} {host}{path}: {why}"),
                ));
            }
            tell(true, "decider", None);
            Ok((held, allowance.credential))
        }
        Verdict::Deny { status, reason } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
            let said = match reason.as_deref().map(lists::reason) {
                Some(why) if !why.is_empty() => {
                    format!("{method} {host}{path} was refused by the decider: {why}")
                }
                _ => format!("{method} {host}{path} was refused by the decider"),
            };
            Err(refuse(status, "decider", said))
        }
        Verdict::NeedBody { .. } => Err(refuse(
            StatusCode::BAD_GATEWAY,
            "decider",
            format!("{method} {host}{path} was refused"),
        )),
    }
}

async fn serve_http<S>(stream: S, session: Arc<Session>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let http2 = session.http2;
    let service = service_fn(move |request| relay(request, session.clone()));
    if http2 {
        let mut http = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        http.timer(hyper_util::rt::TokioTimer::new())
            .max_header_list_size(HEADER_LIST_LIMIT);
        let _ = http.serve_connection(TokioIo::new(stream), service).await;
        return;
    }
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30));
    let connection = http.serve_connection(TokioIo::new(stream), service);
    #[cfg(feature = "websocket")]
    let _ = connection.with_upgrades().await;
    #[cfg(not(feature = "websocket"))]
    let _ = connection.await;
}

// Terminate the command's TLS and serve its requests through `relay`.
async fn inspect(client: TcpStream, host: String, port: u16, proxy: Arc<Proxy>) {
    let Some(authority) = proxy.authority.as_ref() else {
        return;
    };
    // The command's hello says which protocols it speaks.
    let hello = LazyConfigAcceptor::new(Acceptor::default(), client);
    let Ok(Ok(start)) = timeout(Duration::from_secs(10), hello).await else {
        return;
    };
    let offered: Vec<&[u8]> = start
        .client_hello()
        .alpn()
        .map(Iterator::collect)
        .unwrap_or_default();
    let sni: Option<Arc<str>> = start.client_hello().server_name().map(Into::into);
    let speaks_h2 = offered.contains(&H2);
    // A gRPC client, for one, speaks nothing else.
    let only_h2 = speaks_h2 && !offered.contains(&HTTP1);
    // HTTP/2 is offered only where a request can go on as HTTP/2, so for a
    // command that speaks it the real server is asked first. The connection
    // that finds out is kept for the requests to come. A command that does
    // not speak it costs the server nothing until it asks for something.
    let mut probed = None;
    let mut http2 = false;
    if speaks_h2 {
        let probing = connect_upstream(&proxy, &host, port, true, &[H2, HTTP1]);
        match timeout(Duration::from_secs(15), probing).await {
            Ok(Ok(channel)) => {
                http2 = matches!(channel, Channel::H2(_));
                probed = Some(channel);
            }
            // The server did not answer, so what it speaks is not known.
            // The command is not turned away over that here, where it
            // would see a failed handshake: its requests try again, and
            // are told what is wrong. They go as HTTP/1.1, which every
            // server takes, unless the command has no such thing.
            _ => http2 = only_h2,
        }
    }
    let Ok(config) = authority.server(&host, http2) else {
        return;
    };
    let Ok(Ok(stream)) = timeout(Duration::from_secs(10), start.into_stream(config)).await else {
        return;
    };
    proxy.tally.inspected.fetch_add(1, Relaxed);
    let http2 = stream.get_ref().1.alpn_protocol() == Some(H2);
    let host: Arc<str> = host.into();
    let kept = probed
        .filter(|channel| matches!(channel, Channel::H2(_)) == http2)
        .map(|send| Sender {
            host: host.clone(),
            port,
            send,
        });
    let pump: Pump = Arc::new(Mutex::new(None));
    let session = Arc::new(Session {
        proxy,
        tunnel: Some((host, port)),
        http2,
        sni,
        upstream: tokio::sync::Mutex::new(kept),
        pump: pump.clone(),
    });
    serve_http(stream, session).await;
    // An upgraded stream is relayed here, inside this connection's task, so
    // the proxy's connection limit covers it for as long as it lives.
    let job = pump.lock().ok().and_then(|mut job| job.take());
    if let Some(job) = job {
        job.await;
    }
}

// A stream whose first bytes were read before anyone knew who should read
// them.
struct Prefixed<S> {
    head: Vec<u8>,
    at: usize,
    stream: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.at < this.head.len() {
            let take = buffer.remaining().min(this.head.len() - this.at);
            buffer.put_slice(&this.head[this.at..this.at + take]);
            this.at += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

// After the destination passed the name check: either an opaque relay, or
// TLS termination for a host whose requests must be seen. `established` and
// `unreachable` are the protocol's own success and failure replies.
async fn tunnel(
    mut client: TcpStream,
    host: String,
    port: u16,
    proxy: Arc<Proxy>,
    established: &[u8],
    unreachable: &[u8],
    early: &[u8],
) {
    if proxy.inspected(&host, port) {
        if !early.is_empty() || client.write_all(established).await.is_err() {
            return;
        }
        // Only a TLS handshake may follow: anything else would pass unseen.
        let mut first = [0u8; 1];
        match timeout(Duration::from_secs(10), client.peek(&mut first)).await {
            Ok(Ok(1)) if first[0] == 0x16 => inspect(client, host, port, proxy).await,
            _ => proxy.note(&format!(
                "egress to {host}:{port} was closed: only TLS may follow on a host the proxy opens"
            )),
        }
        return;
    }
    let mut upstream = match proxy.dial(&host, port).await {
        Ok(stream) => stream,
        Err(error) => {
            proxy.failure(&format!("egress: {error:#}"));
            let _ = client.write_all(unreachable).await;
            return;
        }
    };
    proxy.tally.allowed.fetch_add(1, Relaxed);
    if client.write_all(established).await.is_ok() && upstream.write_all(early).await.is_ok() {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
}

const SOCKS_REFUSED: [u8; 10] = [5, 2, 0, 1, 0, 0, 0, 0, 0, 0];
const SOCKS_UNREACHABLE: [u8; 10] = [5, 4, 0, 1, 0, 0, 0, 0, 0, 0];
const SOCKS_UNSUPPORTED: [u8; 10] = [5, 7, 0, 1, 0, 0, 0, 0, 0, 0];
const SOCKS_ESTABLISHED: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

// SOCKS5 CONNECT by host name. The client signs in with the run's secret as
// its password (RFC 1929). A numeric address would skip the name check and
// is refused.
async fn socks(mut client: TcpStream, proxy: Arc<Proxy>) {
    let request = async {
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).await.ok()?;
        let mut methods = vec![0u8; usize::from(greeting[1])];
        client.read_exact(&mut methods).await.ok()?;
        // The only method on offer is a user name and password.
        if !methods.contains(&2) {
            let _ = client.write_all(&[5, 0xff]).await;
            return None;
        }
        client.write_all(&[5, 2]).await.ok()?;
        let mut start = [0u8; 2];
        client.read_exact(&mut start).await.ok()?;
        let mut user = vec![0u8; usize::from(start[1])];
        client.read_exact(&mut user).await.ok()?;
        let mut length = [0u8; 1];
        client.read_exact(&mut length).await.ok()?;
        let mut password = vec![0u8; usize::from(length[0])];
        client.read_exact(&mut password).await.ok()?;
        let known = start[0] == 1
            && user == PROXY_USER.as_bytes()
            && same(&password, proxy.secret.as_bytes());
        client.write_all(&[1, u8::from(!known)]).await.ok()?;
        if !known {
            return None;
        }
        let mut head = [0u8; 4];
        client.read_exact(&mut head).await.ok()?;
        if head[0] != 5 || head[1] != 1 {
            let _ = client.write_all(&SOCKS_UNSUPPORTED).await;
            return None;
        }
        if head[3] != 3 {
            let _ = client.write_all(&SOCKS_REFUSED).await;
            return None;
        }
        let mut length = [0u8; 1];
        client.read_exact(&mut length).await.ok()?;
        let mut name = vec![0u8; usize::from(length[0])];
        client.read_exact(&mut name).await.ok()?;
        let mut port = [0u8; 2];
        client.read_exact(&mut port).await.ok()?;
        Some((String::from_utf8(name).ok()?, u16::from_be_bytes(port)))
    };
    let Ok(Some((name, port))) = timeout(Duration::from_secs(10), request).await else {
        return;
    };
    let admitted = match canonical(&name).filter(|_| port > 0) {
        Some(host) => proxy.admit(&host, port, 443).await.map(|()| host),
        None => Err(format!(
            "egress to {}:{port} is not in allow_domains",
            name.escape_default()
        )),
    };
    let host = match admitted {
        Ok(host) => host,
        Err(said) => {
            proxy.note(&said);
            let _ = client.write_all(&SOCKS_REFUSED).await;
            return;
        }
    };
    tunnel(
        client,
        host,
        port,
        proxy,
        &SOCKS_ESTABLISHED,
        &SOCKS_UNREACHABLE,
        &[],
    )
    .await;
}

async fn serve(mut client: TcpStream, proxy: Arc<Proxy>) {
    // A SOCKS5 greeting starts with 0x05. No HTTP method does.
    let mut sniffed = [0u8; 1];
    match timeout(Duration::from_secs(10), client.peek(&mut sniffed)).await {
        Ok(Ok(1)) if sniffed[0] == 5 => return socks(client, proxy).await,
        Ok(Ok(1)) => {}
        _ => return,
    }
    let mut buffer = Vec::with_capacity(2048);
    let end = loop {
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let mut chunk = [0u8; 2048];
        match timeout(Duration::from_secs(10), client.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 && buffer.len() + n <= HEAD_LIMIT => {
                buffer.extend_from_slice(&chunk[..n])
            }
            _ => return,
        }
    };
    let Some(first) = first(&buffer[..end]) else {
        refuse(
            &mut client,
            "400 Bad Request",
            "",
            "wicket: expected CONNECT host:port or an http:// URL naming a host\n",
        )
        .await;
        return;
    };
    let Some((host, port)) = first.connect else {
        // Plain HTTP: every request on the connection is read, checked and
        // sent on by itself. Nothing is passed along unread, so a second
        // request cannot ride on the first one's permission.
        let session = Arc::new(Session {
            proxy,
            tunnel: None,
            http2: false,
            sni: None,
            upstream: tokio::sync::Mutex::new(None),
            pump: Arc::new(Mutex::new(None)),
        });
        let replayed = Prefixed {
            head: buffer,
            at: 0,
            stream: client,
        };
        return serve_http(replayed, session).await;
    };
    if !proxy.knows(first.login.as_deref().map(str::as_bytes)) {
        refuse(
            &mut client,
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"wicket\"\r\n",
            "wicket: this proxy serves the command of one run, which finds its login in HTTPS_PROXY\n",
        )
        .await;
        return;
    }
    if let Err(said) = proxy.admit(&host, port, 443).await {
        proxy.note(&said);
        refuse(
            &mut client,
            "403 Forbidden",
            "",
            &format!("wicket: {said}\n"),
        )
        .await;
        return;
    }
    tunnel(
        client,
        host,
        port,
        proxy,
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        &buffer[end..],
    )
    .await;
}

// A way through for programs that cannot sign in to a proxy, such as the
// `nc` that carries `ssh`: a Unix socket for one `host:port` the profile
// lists, in a directory of the run's own. Whoever connects has a tunnel to
// that destination. Only the command of this run can reach the socket, so
// it asks for no secret. A host whose TLS the proxy opens has no socket.
async fn raw_tunnel(
    mut client: tokio::net::UnixStream,
    host: Arc<str>,
    port: u16,
    proxy: Arc<Proxy>,
) {
    // The socket outlives a change of the lists, so its destination is
    // checked again each time. Nobody is asked: it was listed, or is not.
    let listed = proxy.listed(&host, port, 443);
    proxy.tell(|| Event {
        kind: "connect",
        host: host.to_string(),
        port,
        method: None,
        path: None,
        allowed: listed.is_ok(),
        by: "list",
        reason: listed.as_ref().err().cloned(),
    });
    if let Err(said) = listed {
        return proxy.note(&said);
    }
    match proxy.dial(&host, port).await {
        Ok(mut upstream) => {
            proxy.tally.allowed.fetch_add(1, Relaxed);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(error) => proxy.failure(&format!("egress: {error:#}")),
    }
}

// The destinations that get a socket: entries that name one host and one
// port. A pattern has no single name to put on a socket.
fn socket_destinations(allow: &BTreeSet<String>) -> Vec<(String, u16)> {
    allow
        .iter()
        .filter(|entry| !entry.starts_with("*."))
        .filter_map(|entry| {
            let (host, port) = entry.rsplit_once(':')?;
            Some((
                canonical(host)?,
                port.parse().ok().filter(|port| *port > 0)?,
            ))
        })
        .collect()
}

// What carries `ssh` to a host: a tunnel through the proxy, opened with the
// run's secret. `ssh` reads no proxy variable and has no login to give one,
// so its ProxyCommand is this script, with the port and the login written
// in. The script becomes `nc`, which is what `ssh` stops when it is done.
// One helper puts the request for the tunnel ahead of what `ssh` sends, and
// another takes the proxy's answer off the front of what comes back. A
// refusal reaches the terminal with the proxy's own reason, ahead of
// whatever `ssh` says about a closed connection.
const SSH_PROXY: &str = r#"# Written by wicket for one run. Usage: bash this-file HOST PORT
exec 3<&0
exec /usr/bin/nc 127.0.0.1 {PORT} \
    < <(printf 'CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Authorization: Basic {LOGIN}\r\n\r\n' "$1" "$2" "$1" "$2"
        exec /bin/cat <&3) \
    > >(IFS= read -r status
        while IFS= read -r line && [ "$line" != $'\r' ] && [ -n "$line" ]; do :; done
        if [ "${status#HTTP/1.1 200}" != "$status" ]; then exec /bin/cat; else exec /bin/cat >&2; fi)
"#;

// What points a JVM at the proxy: a JVM reads no proxy variable and has no
// setting for a proxy's password. Built from jvm/ProxyAgent.java by
// scripts/build-jvm-agent.sh and committed, so that building this crate
// needs no JDK.
const JVM_AGENT: &[u8] = include_bytes!("../jvm/proxy-agent.jar");

pub struct Egress {
    // The runtime, when the proxy has one to itself.
    runtime: Option<tokio::runtime::Runtime>,
    listeners: Vec<tokio::task::JoinHandle<()>>,
    pub port: u16,
    proxy: Arc<Proxy>,
    // The certificates the command is to trust: the ones the run adds, if
    // any, by themselves, and a bundle of those with the public roots.
    trust: (Option<PathBuf>, PathBuf),
    // The script that carries `ssh` through the proxy.
    ssh: PathBuf,
    // The agent that points a JVM at the proxy.
    jvm: PathBuf,
    // A directory of the run's own, for the tunnel sockets.
    dir: wicket_fs::TempDir,
    sockets: Vec<PathBuf>,
}

/// Changes the names a running proxy may and may not reach.
#[derive(Clone)]
pub struct Controller(Arc<Proxy>);

impl Controller {
    /// Replace the lists. One that is not given stays as it is. Connections
    /// made from now on are held to the new lists, and one that is open
    /// stays open. Hosts with rules, credentials or header edits are fixed
    /// when the run starts and are not changed here.
    pub fn update(
        &self,
        allow: Option<&BTreeSet<String>>,
        deny: Option<&BTreeMap<String, String>>,
    ) -> Result<()> {
        let mut lists = match self.0.lists.write() {
            Ok(lists) => lists,
            Err(poisoned) => poisoned.into_inner(),
        };
        *lists = Arc::new(lists.replaced(allow, deny)?);
        Ok(())
    }
}

fn rules(entries: &BTreeSet<String>) -> Result<Vec<Rule>> {
    entries
        .iter()
        .map(|entry| rule(entry).with_context(|| format!("invalid egress host {entry:?}")))
        .collect()
}

/// What one run's proxy permits.
pub struct Config<'a> {
    pub allow: &'a BTreeSet<String>,
    /// Hosts refused whatever else names them, each with the reason the
    /// command is told, which may be empty. `*` stands for every host, and
    /// an entry without a port covers every port.
    pub deny: &'a BTreeMap<String, String>,
    /// Asked about a host that neither list names. Without it such a host
    /// is refused.
    pub ask: Option<Ask>,
    /// Hosts limited to GET, HEAD and OPTIONS.
    pub read_only: &'a BTreeSet<String>,
    /// Host to the requests it allows, as `METHODS /path/pattern` rules.
    pub rules: &'a BTreeMap<String, Vec<String>>,
    /// A credential's name to the hosts that receive its real value.
    pub credentials: &'a BTreeMap<String, BTreeSet<String>>,
    /// Credentials of which only a part is secret, by name.
    pub masks: &'a BTreeMap<String, Mask>,
    /// Hosts whose requests and answers have headers set or removed.
    pub headers: &'a BTreeMap<String, HeaderEdits>,
    /// The hosts whose requests are signed with the account's AWS keys.
    pub aws: Option<Aws<'a>>,
    /// A host that issues tokens to what its answers hold.
    pub tokens: &'a BTreeMap<String, Tokens>,
    pub network: Arc<Network>,
    /// Where the real values come from. They stay in this process.
    pub keyring: &'a Keyring,
    /// Receives the certificates the command should trust.
    pub scratch: &'a Path,
    pub report: Report,
    /// Decides connections to unlisted hosts and the requests the proxy
    /// reads, where whoever started the run has one.
    pub decider: Option<Arc<dyn Decide>>,
    /// Told each decision.
    pub events: Option<Events>,
}

/// Where requests signed with the account's AWS keys may go, and the program
/// that prints those keys when they are not in the environment.
pub struct Aws<'a> {
    pub hosts: &'a BTreeSet<String>,
    pub program: Option<&'a Program>,
}

/// What a token issuer's answers hold and where its tokens may be sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tokens {
    /// Hosts that accept the tokens, besides the issuer itself.
    pub hosts: BTreeSet<String>,
    /// Paths that answer with tokens, as rule patterns. Empty: any path.
    pub paths: Vec<String>,
    /// Fields that hold a token. Empty: `access_token` and `refresh_token`.
    pub fields: Vec<String>,
}

fn issuer(host: &str, tokens: &Tokens) -> Result<capture::Issuer> {
    let issuing = rule(host).with_context(|| format!("invalid issuer host {host:?}"))?;
    capture::Issuer::new(issuing, &tokens.paths, &tokens.fields, rules(&tokens.hosts)?)
        .with_context(|| format!("tokens for {host:?}: paths are patterns such as \"/oauth/token\" and fields are plain names"))
}

/// Whether `tokens` describes an issuer the proxy can serve at `host`.
pub fn valid_tokens(host: &str, tokens: &Tokens) -> bool {
    issuer(host, tokens).is_ok()
}

impl Egress {
    /// A proxy with a runtime of its own.
    pub fn start(config: Config<'_>) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let mut egress = Self::start_on(runtime.handle(), config)?;
        egress.runtime = Some(runtime);
        Ok(egress)
    }

    /// The same on a runtime the caller owns, which then also carries the
    /// run's other brokers.
    pub fn start_on(runtime: &tokio::runtime::Handle, config: Config<'_>) -> Result<Self> {
        let Config {
            allow,
            deny,
            ask,
            read_only,
            rules: request_rules,
            credentials,
            masks,
            headers,
            aws,
            tokens,
            network,
            keyring,
            scratch,
            report,
            decider,
            events,
        } = config;
        let destinations = socket_destinations(allow);
        let lists = Lists::parse(allow, deny)?;
        // Explicit rules come first, so they win over the read-only set.
        let mut policies = Vec::new();
        for (host, allowed) in request_rules {
            let hosts = rule(host).with_context(|| format!("invalid egress host {host:?}"))?;
            policies.push(
                Policy::rules(hosts, allowed)
                    .with_context(|| format!("invalid request rules for {host}"))?,
            );
        }
        policies.extend(rules(read_only)?.into_iter().map(Policy::read_only));
        let mut secrets = Vec::new();
        for (name, hosts) in credentials {
            let real = keyring.text(name)?;
            let (shape, shown) = Shape::new(masks.get(name), &real.get()?, &stand_in)
                .with_context(|| format!("the mask of the credential {name}"))?;
            secrets.push(Secret {
                name: name.clone(),
                shown,
                shape,
                real,
                hosts: rules(hosts)?,
            });
        }
        for name in masks.keys() {
            ensure!(
                credentials.contains_key(name),
                "a mask is for a credential the profile has, and {name} is not one"
            );
        }
        let mut edits = Vec::new();
        for (host, edit) in headers {
            let hosts = rule(host).with_context(|| format!("invalid egress host {host:?}"))?;
            // A credential a header names has to be one this host receives:
            // anywhere else its stand-in would leave as it is.
            let shown = |name: &str| {
                secrets
                    .iter()
                    .find(|secret| {
                        secret.name == name && secret.hosts.iter().any(|to| to.covers(&hosts, 443))
                    })
                    .map(|secret| secret.shown.clone())
            };
            edits.push(
                edits::Edits::new(hosts.clone(), edit, &shown)
                    .with_context(|| format!("headers for {host}"))?,
            );
        }
        let mut signers = Vec::new();
        if let Some(aws) = aws {
            let real = keyring.aws(aws.program)?;
            let stand_in = AwsKeys {
                access_key: stand_in_access_key()?,
                secret_key: stand_in(40)?,
                session_token: real
                    .get()?
                    .session_token
                    .as_ref()
                    .map(|_| stand_in(0))
                    .transpose()?,
            };
            signers.push(Signer {
                hosts: rules(aws.hosts)?,
                stand_in,
                real,
            });
        }
        let issuers = tokens
            .iter()
            .map(|(host, tokens)| issuer(host, tokens))
            .collect::<Result<Vec<_>>>()?;
        let inspecting = !policies.is_empty()
            || !edits.is_empty()
            || !secrets.is_empty()
            || !signers.is_empty()
            || !issuers.is_empty()
            || network.has_identities();
        let authority = inspecting.then(Authority::new).transpose()?;
        // Certificates the command must accept: this run's authority for the
        // hosts opened here, and the profile's own authorities for the hosts
        // it verifies itself through an unopened tunnel.
        let own = authority
            .as_ref()
            .map(|authority| authority.certificate.pem())
            .unwrap_or_default();
        let added = format!("{own}\n{}", network.extra_roots());
        // Every run gets the bundle, also one that adds nothing: the tools
        // of this system verify through its trust service, which a run held
        // to named hosts cannot reach, and fall back to a file. Its public
        // roots are the ones the launcher verifies against.
        let dir = scratch.join("egress-trust");
        std::fs::create_dir(&dir)?;
        let bundle = dir.join("bundle.pem");
        std::fs::write(&bundle, format!("{added}\n{}", wicket_net::public_roots()?))?;
        let single = match added.trim().is_empty() {
            true => None,
            false => {
                let single = dir.join("authority.pem");
                std::fs::write(&single, &added)?;
                Some(single)
            }
        };
        let trust = (single, bundle);
        let mut seed = [0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
            .ok()
            .context("random secret for the proxy")?;
        let proxy = Arc::new(Proxy {
            lists: RwLock::new(Arc::new(lists)),
            ask,
            asked: tokio::sync::Mutex::default(),
            policies,
            edits,
            secrets,
            signers,
            issuers,
            issued: capture::Issued::default(),
            authority,
            network,
            tally: Tally::default(),
            secret: hex(&seed),
            report,
            upgrades: Arc::new(tokio::sync::Semaphore::new(64)),
            decider,
            events,
            questions: AtomicU64::new(0),
        });
        let dir = wicket_fs::TempDir::new_in("/private/tmp", "wicket-egress-")?;
        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        tcp.set_nonblocking(true)?;
        let port = tcp.local_addr()?.port();
        let tcp = {
            let _enter = runtime.enter();
            TcpListener::from_std(tcp)?
        };
        let permits = Arc::new(tokio::sync::Semaphore::new(128));
        let (shared, limit) = (proxy.clone(), permits.clone());
        let mut listeners = vec![runtime.spawn(async move {
            loop {
                let Ok(permit) = limit.clone().acquire_owned().await else {
                    break;
                };
                let Ok((client, _)) = tcp.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let proxy = shared.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    serve(client, proxy).await;
                });
            }
        })];
        // One socket for each destination, named by it, so a client needs
        // nothing but the name: `nc -U <directory>/host:port`.
        let to = dir.path().join("to");
        std::fs::create_dir(&to)?;
        let mut sockets = Vec::new();
        for (host, to_port) in destinations {
            let path = to.join(format!("{host}:{to_port}"));
            // The proxy sees inside this host's TLS, which a raw stream
            // would carry past it. And a socket's path has a length limit.
            if proxy.inspected(&host, to_port) || path.as_os_str().len() >= 104 {
                continue;
            }
            let unix = {
                let _enter = runtime.enter();
                tokio::net::UnixListener::bind(&path)?
            };
            sockets.push(path);
            let (shared, limit, host): (_, _, Arc<str>) =
                (proxy.clone(), permits.clone(), host.into());
            listeners.push(runtime.spawn(async move {
                loop {
                    let Ok(permit) = limit.clone().acquire_owned().await else {
                        break;
                    };
                    let Ok((client, _)) = unix.accept().await else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let (proxy, host) = (shared.clone(), host.clone());
                    tokio::spawn(async move {
                        let _permit = permit;
                        raw_tunnel(client, host, to_port, proxy).await;
                    });
                }
            }));
        }
        let ssh = scratch.join("egress-ssh.sh");
        {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let login = STANDARD.encode(format!("{PROXY_USER}:{}", proxy.secret));
            let script = SSH_PROXY
                .replace("{LOGIN}", &login)
                .replace("{PORT}", &port.to_string());
            std::fs::write(&ssh, script)?;
        }
        let jvm = scratch.join("egress-jvm-agent.jar");
        std::fs::write(&jvm, JVM_AGENT)?;
        Ok(Self {
            runtime: None,
            listeners,
            port,
            proxy,
            trust,
            ssh,
            jvm,
            dir,
            sockets,
        })
    }

    /// The Unix sockets the command may connect to, besides the port.
    pub fn sockets(&self) -> &[PathBuf] {
        &self.sockets
    }

    /// A way to change the run's lists from another thread.
    pub fn controller(&self) -> Controller {
        Controller(self.proxy.clone())
    }

    pub fn environment(&self) -> Vec<std::ffi::OsString> {
        // The run's secret is part of the address: a client that takes its
        // proxy from the environment signs in without knowing it does.
        let url = format!(
            "http://{PROXY_USER}:{}@127.0.0.1:{}",
            self.proxy.secret, self.port
        );
        let mut vars: Vec<std::ffi::OsString> = Vec::new();
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            vars.push(format!("{key}={url}").into());
        }
        // Explicitly granted loopback endpoints stay direct.
        for key in ["NO_PROXY", "no_proxy"] {
            vars.push(format!("{key}=localhost,127.0.0.1,::1").into());
        }
        // Node's fetch and http modules read the proxy variables only on request.
        vars.push("NODE_USE_ENV_PROXY=1".into());
        // SSH has no resolver here and reads no proxy variable, so it is
        // given a command that opens its tunnel through the proxy. A host
        // has to be listed with the port, as in "github.com:22".
        // Connection sharing needs a socket under ~/.ssh, which is absent.
        let mut ssh = std::ffi::OsString::from(
            "GIT_SSH_COMMAND=ssh -o ControlMaster=no -o ControlPath=none \
             -o ProxyCommand='/bin/bash ",
        );
        ssh.push(&self.ssh);
        ssh.push(" %h %p'");
        vars.push(ssh);
        // The sockets of the destinations listed with a port when the run
        // started, each named `host:port`, for a program that can do no
        // more than connect.
        let mut tunnels = std::ffi::OsString::from("WICKET_TUNNEL_DIR=");
        tunnels.push(self.dir.path().join("to"));
        vars.push(tunnels);
        // A JVM takes none of the above. An agent, named where every JVM
        // looks, reads these variables and sets the JVM's own properties.
        // The login stays in HTTPS_PROXY and off the command line.
        let mut agent = std::ffi::OsString::from("JAVA_TOOL_OPTIONS=-javaagent:");
        agent.push(&self.jvm);
        vars.push(agent);
        let (single, bundle) = &self.trust;
        let mut set = |key: &str, path: &Path| {
            let mut entry = std::ffi::OsString::from(format!("{key}="));
            entry.push(path);
            vars.push(entry);
        };
        if let Some(single) = single {
            // Node and a JVM come with public roots of their own, and take
            // the run's certificates in addition.
            set("NODE_EXTRA_CA_CERTS", single);
            set("WICKET_CA_FILE", single);
        }
        for key in [
            "SSL_CERT_FILE",
            "CURL_CA_BUNDLE",
            "REQUESTS_CA_BUNDLE",
            "GIT_SSL_CAINFO",
            "CARGO_HTTP_CAINFO",
            "PIP_CERT",
            "AWS_CA_BUNDLE",
            // gRPC libraries carry roots of their own and read this.
            "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        ] {
            set(key, bundle);
        }
        // A Go program asks the system's trust service, which the sandbox
        // keeps closed, and reads SSL_CERT_FILE on macOS only with this
        // setting (Go 1.27 and later; older ones ignore it).
        vars.push("GODEBUG=x509sslcertoverrideplatform=1".into());
        for secret in &self.proxy.secrets {
            vars.push(format!("{}={}", secret.name, secret.shown).into());
        }
        // The names every AWS client reads. The values sign nothing a
        // server accepts.
        for signer in &self.proxy.signers {
            let keys = &signer.stand_in;
            vars.push(format!("AWS_ACCESS_KEY_ID={}", keys.access_key).into());
            vars.push(format!("AWS_SECRET_ACCESS_KEY={}", keys.secret_key).into());
            if let Some(token) = &keys.session_token {
                vars.push(format!("AWS_SESSION_TOKEN={token}").into());
            }
        }
        vars
    }

    /// Maven's own settings, naming this proxy. Maven reads no proxy
    /// variable and no JVM property: a proxy is in its settings file or
    /// nowhere. The launcher writes this into the run's private home.
    pub fn maven_settings(&self) -> String {
        format!(
            "<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">\n  <proxies>\n    <proxy>\n      \
             <id>wicket</id>\n      <active>true</active>\n      <protocol>http</protocol>\n      \
             <host>127.0.0.1</host>\n      <port>{}</port>\n      <username>{PROXY_USER}</username>\n      \
             <password>{}</password>\n      <nonProxyHosts>localhost|127.0.0.1|::1</nonProxyHosts>\n    \
             </proxy>\n  </proxies>\n</settings>\n",
            self.port, self.proxy.secret
        )
    }

    pub fn activity(&self) -> serde_json::Value {
        let tally = &self.proxy.tally;
        serde_json::json!({
            "allowed": tally.allowed.load(Relaxed),
            "inspected": tally.inspected.load(Relaxed),
            "upgraded": tally.upgraded.load(Relaxed),
            "failed": tally.failed.load(Relaxed),
            "noted": tally.refused.lock().map(|r| r.clone()).unwrap_or_default(),
            // How often each credential was put into a request.
            "applied": tally.applied.lock().map(|a| a.clone()).unwrap_or_default(),
        })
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
    use std::net::SocketAddr;

    #[test]
    fn requests_are_reduced_to_a_canonical_host_or_rejected() {
        let connect = first(
            b"CONNECT Example.COM.:443 HTTP/1.1\r\nHost: x\r\nproxy-authorization:  Basic abc \r\n\r\n",
        )
        .unwrap();
        assert_eq!(connect.connect, Some(("example.com".to_owned(), 443)));
        assert_eq!(connect.login.as_deref(), Some("Basic abc"));
        // Anything but CONNECT is plain HTTP, which is read again in full.
        let plain =
            first(b"GET http://example.com:8080/a?b=1 HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .unwrap();
        assert!(plain.connect.is_none() && plain.login.is_none());
        for head in [
            &b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n"[..],
            b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
            b"CONNECT 2130706433:443 HTTP/1.1\r\n\r\n",
            b"CONNECT localhost:443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com\0.allowed.com:443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:443 HTTP/2\r\n\r\n",
            b"GET http://example.com/ HTTP/2\r\n\r\n",
            b"GET  http://example.com/ HTTP/1.1\r\n\r\n",
        ] {
            assert!(first(head).is_none(), "{:?}", String::from_utf8_lossy(head));
        }

        let named = |uri: &str| plain_target(&uri.parse().unwrap());
        assert_eq!(
            named("http://Example.COM/a?b=1"),
            Some(("example.com".into(), 80))
        );
        assert_eq!(
            named("http://example.com:8080/"),
            Some(("example.com".into(), 8080))
        );
        for uri in [
            "/relative",
            "https://example.com/",
            "http://user@example.com/",
            "http://user:pw@example.com/",
            "http://127.0.0.1/",
            "http://localhost/",
            "http://[::1]/",
            "http://example.com:0/",
            "ftp://example.com/",
        ] {
            assert_eq!(named(uri), None, "{uri}");
        }
    }

    #[test]
    fn stand_ins_are_replaced_across_chunk_boundaries_and_only_when_complete() {
        let fake = stand_in(60).unwrap();
        assert_eq!(fake.len(), 60);
        assert_eq!(stand_in(4).unwrap().len(), STAND_IN_PREFIX.len() + 32);
        assert_ne!(fake, stand_in(60).unwrap());
        let pairs = vec![(fake.clone().into_bytes(), b"real-secret".to_vec())];
        let body =
            format!("{{\"token\":\"{fake}\",\"again\":\"{fake}\",\"near\":\"fake_value_x\"}}");
        let expected = body.replace(&fake, "real-secret").into_bytes();
        assert_eq!(replace_all(body.as_bytes(), &pairs), expected);
        // Every split point, including inside a stand-in.
        for cut in 0..=body.len() {
            let (mut out, held) = substitute(&body.as_bytes()[..cut], &pairs, false);
            assert!(held.len() < fake.len());
            let mut tail = held;
            tail.extend_from_slice(&body.as_bytes()[cut..]);
            let (rest, held) = substitute(&tail, &pairs, true);
            assert!(held.is_empty());
            out.extend(rest);
            assert_eq!(out, expected, "split at {cut}");
        }
    }

    #[test]
    fn a_value_that_begins_another_is_replaced_the_same_way_however_the_answer_is_cut() {
        // Two real values in an answer, one the start of the other, each
        // turned back into its own stand-in.
        let pairs = vec![
            (
                b"real-secret-and-more".to_vec(),
                b"fake_value_long".to_vec(),
            ),
            (b"real-secret".to_vec(), b"fake_value_short".to_vec()),
        ];
        let body = br#"{"a":"real-secret-and-more","b":"real-secret"}"#;
        let expected = replace_all(body, &pairs);
        assert_eq!(
            expected,
            br#"{"a":"fake_value_long","b":"fake_value_short"}"#
        );
        for cut in 0..=body.len() {
            let (mut out, held) = substitute(&body[..cut], &pairs, false);
            let mut tail = held;
            tail.extend_from_slice(&body[cut..]);
            let (rest, held) = substitute(&tail, &pairs, true);
            assert!(held.is_empty());
            out.extend(rest);
            assert_eq!(out, expected, "split at {cut}");
        }
    }

    #[test]
    fn the_end_of_a_grpc_message_is_found_however_the_stream_is_cut() {
        let mut stream = Vec::new();
        let mut ends = Vec::new();
        for length in [0u32, 1, 7, 300, 0, 70_000] {
            stream.push(0);
            stream.extend_from_slice(&length.to_be_bytes());
            stream.extend(std::iter::repeat_n(0xAB, length as usize));
            ends.push(stream.len());
        }
        for size in [1, 2, 3, 4, 5, 6, 64, 4096, stream.len()] {
            let mut framing = Framing::default();
            let mut at = 0;
            for piece in stream.chunks(size) {
                at += piece.len();
                assert_eq!(framing.ends_with(piece), ends.contains(&at), "{size} {at}");
            }
        }
        // An empty piece changes nothing.
        let mut framing = Framing::default();
        assert!(framing.ends_with(b""));
        assert!(!framing.ends_with(&[0, 0, 0]));
        assert!(!framing.ends_with(b""));
    }

    #[test]
    fn the_proxys_own_answer_to_a_grpc_call_is_a_status_and_a_message() {
        let kind = HeaderValue::from_static("application/grpc+proto");
        let said = text(
            StatusCode::FORBIDDEN,
            "wicket: api.example.com allows only GET, 100% \u{e9}\n".into(),
        );
        let Some(Own(reason)) = said.extensions().get::<Own>().cloned() else {
            panic!("the reason was not kept");
        };
        let answer = grpc_answer(kind, said.status(), &reason);
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(
            answer.headers()[header::CONTENT_TYPE],
            "application/grpc+proto"
        );
        assert_eq!(answer.headers()["grpc-status"], "7");
        // Percent-encoded, as the protocol has it.
        assert_eq!(
            answer.headers()["grpc-message"],
            "wicket: api.example.com allows only GET, 100%25 %C3%A9"
        );
        // Nothing follows the headers, which is how a call ends early.
        assert!(HttpBody::is_end_stream(answer.body()));
        for (status, code) in [
            (StatusCode::BAD_GATEWAY, "14"),
            (StatusCode::PROXY_AUTHENTICATION_REQUIRED, "16"),
            (StatusCode::MISDIRECTED_REQUEST, "7"),
            (StatusCode::BAD_REQUEST, "13"),
        ] {
            let answer = grpc_answer(HeaderValue::from_static("application/grpc"), status, "");
            assert_eq!(answer.headers()["grpc-status"], code, "{status}");
        }
        assert!(grpc(answer.headers()));
        assert!(!grpc(said.headers()));
    }

    #[test]
    fn the_authority_issues_a_short_lived_certificate_for_the_tunnel_host() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_782), (2024, 2, 29));
        assert_eq!(civil(20_423), (2025, 12, 1));
        let authority = Authority::new().unwrap();
        assert!(
            authority
                .certificate
                .pem()
                .starts_with("-----BEGIN CERTIFICATE-----")
        );
        let first = authority.server("api.example.com", false).unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &authority.server("api.example.com", false).unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &authority.server("other.example.com", false).unwrap()
        ));
        assert_eq!(first.alpn_protocols, [b"http/1.1".to_vec()]);
    }

    // The lists of a proxy that may reach `allow` and nothing else.
    fn listing(allow: &[&str]) -> RwLock<Arc<Lists>> {
        let allow = allow.iter().map(|entry| (*entry).to_owned()).collect();
        RwLock::new(Arc::new(Lists::parse(&allow, &BTreeMap::new()).unwrap()))
    }

    // A proxy with nothing allowed, for a test to add to.
    fn bare(network: Network) -> Proxy {
        Proxy {
            lists: listing(&[]),
            ask: None,
            asked: tokio::sync::Mutex::default(),
            policies: Vec::new(),
            edits: Vec::new(),
            secrets: Vec::new(),
            signers: Vec::new(),
            issuers: Vec::new(),
            issued: capture::Issued::default(),
            authority: None,
            network: Arc::new(network),
            tally: Tally::default(),
            secret: "run-secret".into(),
            report: Arc::new(|_| {}),
            upgrades: Arc::new(tokio::sync::Semaphore::new(1)),
            decider: None,
            events: None,
            questions: AtomicU64::new(0),
        }
    }

    // What a client that was told the run's secret sends with each request.
    fn login() -> String {
        use base64::{Engine, engine::general_purpose::STANDARD};
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode("wicket:run-secret")
        )
    }

    #[test]
    fn inspection_covers_the_hosts_the_proxy_acts_for_and_no_others() {
        let hosts = |names: &[&str]| -> Vec<Rule> {
            names.iter().map(|name| rule(name).unwrap()).collect()
        };
        let issuer = capture::Issuer::new(
            rule("login.example.com").unwrap(),
            &[],
            &[],
            hosts(&["tokens.example.com"]),
        )
        .unwrap();
        let proxy = Proxy {
            lists: listing(&["open.example.com", "api.example.com"]),
            policies: vec![Policy::read_only(rule("*.registry.example.org").unwrap())],
            secrets: vec![Secret {
                name: "TOKEN".into(),
                shown: "fake_value_a".into(),
                shape: Shape::Whole,
                real: Credential::fixed("TOKEN", "real".to_owned()),
                hosts: hosts(&["api.example.com"]),
            }],
            issuers: vec![issuer],
            ..bare(Network::public().unwrap())
        };
        assert!(proxy.listed("open.example.com", 443, 443).is_ok());
        assert!(proxy.listed("a.registry.example.org", 443, 443).is_ok());
        assert_eq!(
            proxy.listed("registry.example.org", 443, 443),
            Err("egress to registry.example.org:443 is not in allow_domains".into())
        );
        assert!(!proxy.inspected("open.example.com", 443));
        assert!(proxy.inspected("api.example.com", 443));
        assert!(proxy.inspected("a.registry.example.org", 443));
        // An issuer, and the hosts that take its tokens.
        assert!(proxy.inspected("login.example.com", 443));
        assert!(proxy.inspected("tokens.example.com", 443));
        assert!(
            proxy
                .issuer("login.example.com", 443, "/oauth/token")
                .is_some()
        );
        assert!(
            proxy
                .issuer("tokens.example.com", 443, "/oauth/token")
                .is_none()
        );
        assert!(
            proxy
                .policy("a.registry.example.org", 443, 443)
                .is_some_and(|p| p.read_only)
        );
        assert!(proxy.policy("api.example.com", 443, 443).is_none());
        assert_eq!(proxy.pairs("api.example.com", 443).len(), 1);
        // A stand-in sent to another permitted host is not replaced there.
        assert!(proxy.pairs("open.example.com", 443).is_empty());
        assert!(proxy.pairs("api.example.com", 8443).is_empty());
        // Only who was told the run's secret is a client of this proxy.
        let presented = login();
        let value = presented.trim_end().split_once(": ").unwrap().1;
        assert!(proxy.knows(Some(value.as_bytes())));
        for other in [
            None,
            Some(&b""[..]),
            Some(b"Basic d2lja2V0Og=="),
            Some(b"Bearer run-secret"),
        ] {
            assert!(!proxy.knows(other), "{other:?}");
        }
    }

    // An upstream on plain HTTP: answers every request it is sent and
    // returns all it received on one connection.
    async fn plain_upstream(listener: TcpListener) -> Vec<u8> {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut seen: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut answered = 0;
        loop {
            match timeout(Duration::from_millis(1200), peer.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => seen.extend_from_slice(&chunk[..n]),
                _ => break,
            }
            let heads = seen.windows(4).filter(|w| w == b"\r\n\r\n").count();
            while answered < heads {
                answered += 1;
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        }
        seen
    }

    // Everything the proxy answers to `requests`, sent in turn on one
    // connection, as a client that keeps its connection does.
    async fn bytes_through_proxy(proxy: Arc<Proxy>, requests: &[&[u8]]) -> Vec<u8> {
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = front.local_addr().unwrap();
        tokio::spawn(async move {
            let (client, _) = front.accept().await.unwrap();
            serve(client, proxy).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        let mut reply = Vec::new();
        let mut chunk = [0u8; 4096];
        for request in requests {
            if client.write_all(request).await.is_err() {
                break;
            }
            while let Ok(Ok(n)) = timeout(Duration::from_millis(250), client.read(&mut chunk)).await
            {
                if n == 0 {
                    break;
                }
                reply.extend_from_slice(&chunk[..n]);
            }
        }
        reply
    }

    async fn through_proxy(proxy: Arc<Proxy>, requests: &[&[u8]]) -> String {
        String::from_utf8_lossy(&bytes_through_proxy(proxy, requests).await).into_owned()
    }

    fn statuses(reply: &str) -> Vec<&str> {
        reply
            .split("HTTP/1.1 ")
            .skip(1)
            .map(|rest| &rest[..3])
            .collect()
    }

    #[tokio::test]
    async fn every_plain_request_is_checked_by_itself() {
        let pinned = |upstream: SocketAddr| {
            Network::new(&wicket_net::Settings {
                resolve: ["open.example.org", "registry.example.org"]
                    .map(|host| (host.to_owned(), upstream.to_string()))
                    .into(),
                ..Default::default()
            })
            .unwrap()
        };
        let proxy_for = |upstream: SocketAddr| {
            Arc::new(Proxy {
                lists: listing(&["open.example.org"]),
                policies: vec![Policy::read_only(rule("registry.example.org").unwrap())],
                ..bare(pinned(upstream))
            })
        };
        let login = login();
        let get =
            |host: &str| format!("GET http://{host}/pkg HTTP/1.1\r\nHost: {host}\r\n{login}\r\n");
        let post = |host: &str| {
            format!(
                "POST http://{host}/publish HTTP/1.1\r\nHost: {host}\r\n{login}Content-Length: 4\r\n\r\nevil"
            )
        };

        // On a read-only host a read passes and a write does not, whether it
        // comes pipelined with the read or after its answer. The run's
        // secret stops at the proxy.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = proxy_for(listener.local_addr().unwrap());
        let upstream = tokio::spawn(plain_upstream(listener));
        let host = "registry.example.org";
        let pipelined = format!("{}{}", get(host), post(host));
        let (write, read) = (post(host), get(host));
        let requests = [pipelined.as_bytes(), write.as_bytes(), read.as_bytes()];
        let reply = through_proxy(proxy, &requests).await;
        assert_eq!(statuses(&reply), ["200", "403", "403", "200"], "{reply}");
        let seen = String::from_utf8(upstream.await.unwrap()).unwrap();
        assert_eq!(seen.matches("GET /pkg HTTP/1.1\r\n").count(), 2, "{seen}");
        assert!(!seen.contains("POST") && !seen.contains("evil"), "{seen}");
        assert!(
            !seen.to_lowercase().contains("proxy-authorization"),
            "{seen}"
        );

        // A request for another host on the same connection is another
        // request: checked by name, and never sent to the first one's server.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = proxy_for(listener.local_addr().unwrap());
        let upstream = tokio::spawn(plain_upstream(listener));
        let requests = [
            get("open.example.org"),
            get("elsewhere.example.org"),
            post("open.example.org"),
        ];
        let requests: Vec<&[u8]> = requests.iter().map(String::as_bytes).collect();
        let reply = through_proxy(proxy.clone(), &requests).await;
        assert_eq!(statuses(&reply), ["200", "403", "200"], "{reply}");
        assert!(reply.contains("egress to elsewhere.example.org:80 is not in allow_domains"));
        let seen = String::from_utf8(upstream.await.unwrap()).unwrap();
        assert!(
            !seen.contains("elsewhere") && seen.ends_with("evil"),
            "{seen}"
        );
        assert_eq!(proxy.tally.allowed.load(Relaxed), 2);

        // Without the run's secret there is no proxy, whatever is asked, and
        // a protocol switch is not relayed in the clear.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for (request, status) in [
            ("GET http://open.example.org/ HTTP/1.1\r\nHost: open.example.org\r\n\r\n".to_owned(), "407"),
            ("CONNECT open.example.org:443 HTTP/1.1\r\nHost: open.example.org:443\r\n\r\n".to_owned(), "407"),
            (
                "CONNECT open.example.org:443 HTTP/1.1\r\nProxy-Authorization: Basic d2lja2V0Ondyb25n\r\n\r\n"
                    .to_owned(),
                "407",
            ),
            (
                format!(
                    "GET http://open.example.org/ HTTP/1.1\r\nHost: open.example.org\r\n{login}Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                ),
                "501",
            ),
            (format!("GET /relative HTTP/1.1\r\nHost: open.example.org\r\n{login}\r\n"), "400"),
            (format!("CONNECT elsewhere.example.org:443 HTTP/1.1\r\n{login}\r\n"), "403"),
        ] {
            let reply = through_proxy(proxy_for(address), &[request.as_bytes()]).await;
            assert_eq!(statuses(&reply), [status], "{request:?}: {reply}");
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err(),
                "the upstream was contacted for {request:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_refusal_a_question_and_a_change_of_the_lists_decide_the_next_connection() {
        let hosts = [
            "open.example.org",
            "a.blocked.example.org",
            "quiet.example.org",
            "asked.example.org",
            "odd.example.org",
            "other.example.org",
            "late.example.org",
        ];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let network = Network::new(&wicket_net::Settings {
            resolve: hosts
                .map(|host| (host.to_owned(), address.to_string()))
                .into(),
            ..Default::default()
        })
        .unwrap();
        let questions = Arc::new(Mutex::new(Vec::new()));
        let heard = questions.clone();
        let ask: Ask = Arc::new(move |host, port| {
            heard.lock().unwrap().push(format!("{host}:{port}"));
            match host {
                "asked.example.org" => Answer::Allow,
                "odd.example.org" => Answer::Deny(Some("not for\r\nthis project".into())),
                _ => Answer::Deny(None),
            }
        });
        let allow = ["open.example.org", "*.blocked.example.org"]
            .map(str::to_owned)
            .into();
        let deny = [
            ("*.blocked.example.org", "use the mirror"),
            ("quiet.example.org", ""),
        ]
        .map(|(entry, why)| (entry.to_owned(), why.to_owned()))
        .into();
        let proxy = Arc::new(Proxy {
            lists: RwLock::new(Arc::new(Lists::parse(&allow, &deny).unwrap())),
            ask: Some(ask),
            ..bare(network)
        });
        // Every host is this one server, which counts what reaches it.
        let reached = Arc::new(AtomicU64::new(0));
        let counted = reached.clone();
        tokio::spawn(async move {
            loop {
                let (mut peer, _) = listener.accept().await.unwrap();
                let counted = counted.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while let Ok(n @ 1..) = peer.read(&mut chunk).await {
                        seen.extend_from_slice(&chunk[..n]);
                        while let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            seen.drain(..end + 4);
                            counted.fetch_add(1, Relaxed);
                            let said = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                            if peer.write_all(said).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        let login = login();
        let get =
            |host: &str| format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n{login}\r\n");
        let asked = [
            "open.example.org",
            // Listed and refused: the refusal decides, and nobody is asked.
            "a.blocked.example.org",
            "quiet.example.org",
            // In no list: asked about once, and the answer is kept.
            "asked.example.org",
            "asked.example.org",
            "odd.example.org",
            "other.example.org",
            "other.example.org",
        ]
        .map(get);
        let requests: Vec<&[u8]> = asked.iter().map(String::as_bytes).collect();
        let reply = through_proxy(proxy.clone(), &requests).await;
        assert_eq!(
            statuses(&reply),
            ["200", "403", "403", "200", "200", "403", "403", "403"],
            "{reply}"
        );
        for said in [
            "wicket: egress to a.blocked.example.org:80 is denied: use the mirror\n",
            "wicket: egress to quiet.example.org:80 is in deny_domains\n",
            "wicket: egress to odd.example.org:80 was refused when asked: not for this project\n",
            "wicket: egress to other.example.org:80 was refused when asked\n",
        ] {
            assert!(reply.contains(said), "{said:?} in {reply}");
        }
        assert_eq!(
            *questions.lock().unwrap(),
            [
                "asked.example.org:80",
                "odd.example.org:80",
                "other.example.org:80"
            ]
        );
        assert_eq!(reached.load(Relaxed), 3);
        assert!(
            proxy
                .tally
                .refused
                .lock()
                .unwrap()
                .contains("egress to asked.example.org:80 was allowed when asked")
        );

        // New lists take the place of the old ones for what comes next: a
        // host that was open is refused, one that was refused is open, and
        // an earlier answer does not outlast a refusal.
        let allow = ["late.example.org", "quiet.example.org"]
            .map(str::to_owned)
            .into();
        let deny = [("open.example.org", "retired"), ("asked.example.org", "")]
            .map(|(entry, why)| (entry.to_owned(), why.to_owned()))
            .into();
        let replaced = proxy.lists().replaced(Some(&allow), Some(&deny)).unwrap();
        *proxy.lists.write().unwrap() = Arc::new(replaced);
        for (host, expected) in [
            ("late.example.org", Ok(())),
            ("quiet.example.org", Ok(())),
            (
                "open.example.org",
                Err("egress to open.example.org:80 is denied: retired"),
            ),
            (
                "asked.example.org",
                Err("egress to asked.example.org:80 is in deny_domains"),
            ),
            (
                "odd.example.org",
                Err("egress to odd.example.org:80 was refused when asked: not for this project"),
            ),
        ] {
            assert_eq!(
                proxy.admit(host, 80, 80).await,
                expected.map_err(str::to_owned),
                "{host}"
            );
        }
        // Only one of the two lists replaced: the other stays.
        let kept = proxy
            .lists()
            .replaced(Some(&BTreeSet::new()), None)
            .unwrap();
        assert_eq!(kept.denied("open.example.org", 80), Some("retired"));
        assert!(!kept.allowed("late.example.org", 80, 80));
        assert_eq!(questions.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn through_a_forward_proxy_each_plain_request_still_passes_the_name_check() {
        // The organisation's proxy would fetch anything it is asked for, so
        // nothing may reach it that this proxy has not read.
        let parent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = Network::new(&wicket_net::Settings {
            upstream_proxy: Some(parent.local_addr().unwrap().to_string()),
            ..Default::default()
        })
        .unwrap()
        .with_proxy_login(Arc::new(|| Some("alice:s3cret".into())));
        let proxy = Arc::new(Proxy {
            lists: listing(&["open.example.org"]),
            ..bare(network)
        });
        let seen = tokio::spawn(plain_upstream(parent));
        let login = login();
        let requests = [
            format!(
                "GET http://open.example.org/a HTTP/1.1\r\nHost: open.example.org\r\n{login}\r\n"
            ),
            format!(
                "GET http://evil.example.net/b HTTP/1.1\r\nHost: evil.example.net\r\n{login}\r\n"
            ),
            format!(
                "CONNECT evil.example.net:443 HTTP/1.1\r\nHost: evil.example.net:443\r\n{login}\r\n"
            ),
            format!(
                "GET http://open.example.org/c HTTP/1.1\r\nHost: open.example.org\r\n{login}\r\n"
            ),
        ];
        let requests: Vec<&[u8]> = requests.iter().map(String::as_bytes).collect();
        let reply = through_proxy(proxy, &requests).await;
        assert_eq!(statuses(&reply), ["200", "403", "405", "200"], "{reply}");
        let seen = String::from_utf8(seen.await.unwrap()).unwrap();
        // Absolute form, with the organisation's login and not the run's.
        assert_eq!(
            seen.matches("GET http://open.example.org/").count(),
            2,
            "{seen}"
        );
        assert_eq!(
            seen.matches("proxy-authorization: Basic YWxpY2U6czNjcmV0")
                .count(),
            2,
            "{seen}"
        );
        assert!(
            !seen.contains("evil") && !seen.contains("CONNECT"),
            "{seen}"
        );
        assert!(!seen.contains("d2lja2V0"), "{seen}");
    }

    #[tokio::test]
    async fn a_socks_client_signs_in_with_the_runs_secret() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = Network::new(&wicket_net::Settings {
            resolve: [(
                "open.example.org".to_owned(),
                upstream.local_addr().unwrap().to_string(),
            )]
            .into(),
            ..Default::default()
        })
        .unwrap();
        let proxy = Arc::new(Proxy {
            lists: listing(&["open.example.org:22"]),
            ..bare(network)
        });
        let connect = b"\x05\x01\x00\x03\x10open.example.org\x00\x16";
        let signed_in = |password: &str| {
            let mut bytes = b"\x05\x01\x02\x01\x06wicket".to_vec();
            bytes.push(password.len() as u8);
            bytes.extend_from_slice(password.as_bytes());
            bytes
        };
        // No sign-in on offer, and a wrong password.
        let reply = bytes_through_proxy(proxy.clone(), &[b"\x05\x01\x00", connect]).await;
        assert_eq!(reply, b"\x05\xff");
        let reply = bytes_through_proxy(proxy.clone(), &[&signed_in("guess"), connect]).await;
        assert_eq!(reply, b"\x05\x02\x01\x01");
        assert!(
            timeout(Duration::from_millis(100), upstream.accept())
                .await
                .is_err()
        );
        // The run's secret opens a tunnel to an allowed name.
        let echo = tokio::spawn(async move {
            let (mut peer, _) = upstream.accept().await.unwrap();
            peer.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        });
        let reply = bytes_through_proxy(proxy, &[&signed_in("run-secret"), connect]).await;
        assert!(reply.starts_with(b"\x05\x02\x01\x00\x05\x00"), "{reply:?}");
        assert!(reply.ends_with(b"SSH-2.0-test\r\n"), "{reply:?}");
        echo.await.unwrap();
    }

    #[test]
    fn a_destination_named_with_its_port_gets_a_socket_and_a_pattern_or_an_opened_host_does_not() {
        let allow: BTreeSet<String> = [
            "git.example.org:22",
            "api.example.org:8443",
            "api.example.org",
            "*.example.net:22",
            "plain.example.org",
        ]
        .map(String::from)
        .into();
        assert_eq!(
            socket_destinations(&allow),
            [
                ("api.example.org".to_owned(), 8443),
                ("git.example.org".to_owned(), 22)
            ]
        );
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let egress = Egress::start(Config {
            allow: &allow,
            deny: &BTreeMap::new(),
            ask: None,
            read_only: &["api.example.org:8443".to_owned()].into(),
            rules: &BTreeMap::new(),
            credentials: &BTreeMap::new(),
            masks: &BTreeMap::new(),
            headers: &BTreeMap::new(),
            aws: None,
            tokens: &BTreeMap::new(),
            network: Arc::new(Network::public().unwrap()),
            keyring: &Keyring::new(BTreeMap::new()),
            scratch: dir.path(),
            report: Arc::new(|_| {}),
            decider: None,
            events: None,
        })
        .unwrap();
        // The proxy opens the TLS of the read-only host, so it has no raw way in.
        let names: Vec<_> = egress
            .sockets()
            .iter()
            .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned())
            .collect();
        assert_eq!(names, ["git.example.org:22"]);
        let variable = |name: &str| {
            let prefix = format!("{name}=");
            egress
                .environment()
                .into_iter()
                .find_map(|entry| entry.to_str()?.strip_prefix(&prefix).map(str::to_owned))
                .unwrap()
        };
        // A program that can only connect is told where the sockets are.
        let directory = egress.sockets()[0].parent().unwrap().display().to_string();
        assert_eq!(variable("WICKET_TUNNEL_DIR"), directory);
        // SSH goes through the proxy, by a script that holds the login.
        let script = dir.path().join("egress-ssh.sh");
        assert!(
            variable("GIT_SSH_COMMAND").ends_with(&format!(
                "-o ProxyCommand='/bin/bash {} %h %p'",
                script.display()
            )),
            "{}",
            variable("GIT_SSH_COMMAND")
        );
        // The public roots reach the command as a file, since it cannot ask
        // the system's trust service for them, with the run's own authority
        // among them. Node and a JVM get that one by itself.
        let bundle = std::fs::read_to_string(variable("SSL_CERT_FILE")).unwrap();
        assert!(bundle.matches("-----BEGIN CERTIFICATE-----").count() > 50);
        assert_eq!(variable("CURL_CA_BUNDLE"), variable("SSL_CERT_FILE"));
        assert_eq!(variable("GODEBUG"), "x509sslcertoverrideplatform=1");
        let own = std::fs::read_to_string(variable("NODE_EXTRA_CA_CERTS")).unwrap();
        assert_eq!(own.matches("-----BEGIN CERTIFICATE-----").count(), 1);
        assert!(bundle.contains(own.trim()));
        assert_eq!(variable("WICKET_CA_FILE"), variable("NODE_EXTRA_CA_CERTS"));
        // Maven is told of the same proxy in its own form.
        let maven = egress.maven_settings();
        assert!(
            maven.contains(&format!("<port>{}</port>", egress.port)),
            "{maven}"
        );
        assert!(
            maven.contains(&format!("<password>{}</password>", egress.proxy.secret)),
            "{maven}"
        );
        // A client of the port finds its login in the address it is given.
        let proxy = variable("HTTPS_PROXY");
        assert!(
            proxy.starts_with("http://wicket:")
                && proxy.ends_with(&format!("@127.0.0.1:{}", egress.port))
        );
        egress.stop();
    }

    // The committed jar is the one built from the committed source.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_jvm_agent_was_built_from_its_source() {
        let source = include_bytes!("../jvm/ProxyAgent.java");
        let digest = hex(ring::digest::digest(&ring::digest::SHA256, source).as_ref());
        let dir = tempfile::tempdir().unwrap();
        let jar = dir.path().join("agent.jar");
        std::fs::write(&jar, JVM_AGENT).unwrap();
        let manifest = std::process::Command::new("/usr/bin/unzip")
            .arg("-p")
            .arg(&jar)
            .arg("META-INF/MANIFEST.MF")
            .output()
            .unwrap();
        // A manifest folds a long line onto the next, after a space.
        let manifest = String::from_utf8(manifest.stdout)
            .unwrap()
            .replace("\r\n ", "")
            .replace("\n ", "");
        assert!(
            manifest.contains("Premain-Class: wicket.proxy.ProxyAgent"),
            "{manifest}"
        );
        assert!(
            manifest.contains(&format!("Source-SHA256: {digest}")),
            "run scripts/build-jvm-agent.sh: the jar records another source than {digest}\n{manifest}"
        );
    }

    // The script that carries `ssh`, run as `ssh` runs it.
    #[cfg(target_os = "macos")]
    #[test]
    fn ssh_is_carried_through_the_proxy_and_told_why_when_it_is_not() {
        use std::io::{Read, Write};
        use std::process::{Command, Stdio};
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let network = Network::new(&wicket_net::Settings {
            resolve: [(
                "git.example.org".to_owned(),
                upstream.local_addr().unwrap().to_string(),
            )]
            .into(),
            ..Default::default()
        })
        .unwrap();
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let egress = Egress::start(Config {
            allow: &["git.example.org:22".to_owned()].into(),
            deny: &[(
                "*.blocked.example.org".to_owned(),
                "use the mirror".to_owned(),
            )]
            .into(),
            ask: None,
            read_only: &BTreeSet::new(),
            rules: &BTreeMap::new(),
            credentials: &BTreeMap::new(),
            masks: &BTreeMap::new(),
            headers: &BTreeMap::new(),
            aws: None,
            tokens: &BTreeMap::new(),
            network: Arc::new(network),
            keyring: &Keyring::new(BTreeMap::new()),
            scratch: dir.path(),
            report: Arc::new(|_| {}),
            decider: None,
            events: None,
        })
        .unwrap();
        // A run that adds no certificate still gets the public roots as a
        // file, and nothing for the clients that only take additions.
        let named = |name: &str| {
            let prefix = format!("{name}=");
            egress
                .environment()
                .into_iter()
                .find_map(|entry| entry.to_str()?.strip_prefix(&prefix).map(str::to_owned))
        };
        let bundle = std::fs::read_to_string(named("SSL_CERT_FILE").unwrap()).unwrap();
        assert!(bundle.matches("-----BEGIN CERTIFICATE-----").count() > 50);
        assert_eq!(named("NODE_EXTRA_CA_CERTS"), None);
        assert_eq!(named("WICKET_CA_FILE"), None);
        let script = dir.path().join("egress-ssh.sh");
        let carry = |host: &str, port: &str| {
            Command::new("/bin/bash")
                .arg(&script)
                .args([host, port])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        };
        // A listed destination: bytes pass both ways, as they are, from the
        // first one the server sends.
        let mut carried = carry("git.example.org", "22");
        let (mut peer, _) = upstream.accept().unwrap();
        peer.write_all(b"SSH-2.0-test\r\n\x00\x01\xff").unwrap();
        let mut said = [0u8; 17];
        let mut output = carried.stdout.take().unwrap();
        output.read_exact(&mut said).unwrap();
        assert_eq!(&said, b"SSH-2.0-test\r\n\x00\x01\xff");
        let mut input = carried.stdin.take().unwrap();
        input.write_all(b"SSH-2.0-client\r\n").unwrap();
        let mut heard = [0u8; 16];
        peer.read_exact(&mut heard).unwrap();
        assert_eq!(&heard, b"SSH-2.0-client\r\n");
        // When the server hangs up, the command ends, though `ssh` has not
        // closed its side yet.
        drop(peer);
        assert!(carried.wait().unwrap().success());
        drop(input);
        // And it is `nc` itself, so that `ssh`, which stops the command it
        // started, stops the connection with it.
        let mut held = carry("git.example.org", "22");
        let (mut peer, _) = upstream.accept().unwrap();
        peer.write_all(b"SSH-2.0-test\r\n").unwrap();
        let mut greeting = [0u8; 14];
        held.stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut greeting)
            .unwrap();
        held.kill().unwrap();
        held.wait().unwrap();
        assert_eq!(
            peer.read(&mut greeting).unwrap(),
            0,
            "the server saw the end"
        );
        // A destination that is not listed, and one that is refused: the
        // command fails and says what the proxy said.
        for (host, port, said) in [
            (
                "git.example.org",
                "2222",
                "wicket: egress to git.example.org:2222 is not in allow_domains\n",
            ),
            (
                "a.blocked.example.org",
                "22",
                "wicket: egress to a.blocked.example.org:22 is denied: use the mirror\n",
            ),
        ] {
            let refused = carry(host, port).wait_with_output().unwrap();
            // Nothing for `ssh` to read, which it reports as a closed
            // connection after the reason.
            assert!(refused.stdout.is_empty(), "{host}:{port}");
            assert_eq!(String::from_utf8_lossy(&refused.stderr), said);
        }
        egress.stop();
    }

    #[tokio::test]
    async fn a_socket_gives_a_stream_to_its_own_destination() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = Network::new(&wicket_net::Settings {
            resolve: [(
                "git.example.org".to_owned(),
                upstream.local_addr().unwrap().to_string(),
            )]
            .into(),
            ..Default::default()
        })
        .unwrap();
        let proxy = Arc::new(Proxy {
            lists: listing(&["git.example.org:22"]),
            ..bare(network)
        });
        let (mut near, far) = tokio::net::UnixStream::pair().unwrap();
        let served = tokio::spawn(raw_tunnel(far, "git.example.org".into(), 22, proxy.clone()));
        let (mut peer, _) = upstream.accept().await.unwrap();
        peer.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        near.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        let mut said = [0u8; 14];
        near.read_exact(&mut said).await.unwrap();
        assert_eq!(&said, b"SSH-2.0-test\r\n");
        let mut heard = [0u8; 16];
        peer.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"SSH-2.0-client\r\n");
        drop((near, peer));
        served.await.unwrap();
        assert_eq!(proxy.tally.allowed.load(Relaxed), 1);
        // The socket is still there after the lists change, and it leads
        // nowhere once its destination is refused.
        let refused = [("git.example.org".to_owned(), "moved".to_owned())].into();
        *proxy.lists.write().unwrap() =
            Arc::new(proxy.lists().replaced(None, Some(&refused)).unwrap());
        let (mut near, far) = tokio::net::UnixStream::pair().unwrap();
        raw_tunnel(far, "git.example.org".into(), 22, proxy.clone()).await;
        assert_eq!(near.read(&mut said).await.unwrap(), 0);
        assert_eq!(proxy.tally.allowed.load(Relaxed), 1);
        assert!(
            proxy
                .tally
                .refused
                .lock()
                .unwrap()
                .contains("egress to git.example.org:22 is denied: moved")
        );
    }

    #[test]
    fn a_stand_in_inside_basic_authorization_is_replaced_and_re_encoded() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let pairs = vec![(b"fake_value_0123".to_vec(), b"real token".to_vec())];
        let header = |pair: &str| format!("Basic {}", STANDARD.encode(pair)).into_bytes();
        assert_eq!(
            basic(&header("dev:fake_value_0123"), &pairs).unwrap(),
            header("dev:real token")
        );
        assert_eq!(
            basic(b"basic ZGV2OmZha2VfdmFsdWVfMDEyMw==", &pairs).unwrap(),
            header("dev:real token")
        );
        // Nothing to change, another scheme, or not base64 at all.
        assert!(basic(&header("dev:other"), &pairs).is_none());
        assert!(basic(b"Bearer fake_value_0123", &pairs).is_none());
        assert!(basic(b"Basic not base64!", &pairs).is_none());
        // In a request's headers both spellings are handled, and the real
        // value is marked so that it is never logged.
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(&header("dev:fake_value_0123")).unwrap(),
        );
        headers.insert("x-api-key", HeaderValue::from_static("fake_value_0123"));
        headers.insert("x-other", HeaderValue::from_static("untouched"));
        substitute_headers(&mut headers, &pairs);
        assert_eq!(
            headers[header::AUTHORIZATION].as_bytes(),
            header("dev:real token")
        );
        assert_eq!(headers["x-api-key"], "real token");
        assert!(
            headers[header::AUTHORIZATION].is_sensitive() && headers["x-api-key"].is_sensitive()
        );
        assert!(headers["x-other"] == "untouched" && !headers["x-other"].is_sensitive());
        // The same in reverse hides a real value a host sends back.
        let mask = vec![(b"real token".to_vec(), b"fake_value_0123".to_vec())];
        substitute_headers(&mut headers, &mask);
        assert_eq!(headers["x-api-key"], "fake_value_0123");
        assert_eq!(
            headers[header::AUTHORIZATION].as_bytes(),
            header("dev:fake_value_0123")
        );
    }

    #[test]
    fn a_stand_in_in_the_query_becomes_one_encoded_value() {
        let pairs = vec![(
            b"fake_value_0123".to_vec(),
            b"k&y+with/odd=chars %".to_vec(),
        )];
        let uri: hyper::Uri = "https://api.example.com/v1/items?api_key=fake_value_0123&page=2"
            .parse()
            .unwrap();
        assert_eq!(
            upstream_target(&uri, &pairs).to_string(),
            "/v1/items?api_key=k%26y%2Bwith%2Fodd%3Dchars%20%25&page=2"
        );
        // The path is no place for a credential, and a request without one
        // is sent as it came.
        for unchanged in ["/v1/fake_value_0123?page=2", "/v1", "/v1?page=2"] {
            let uri: hyper::Uri = unchanged.parse().unwrap();
            assert_eq!(upstream_target(&uri, &pairs).to_string(), unchanged);
        }
        assert_eq!(percent_encode(b"a-b._~c"), b"a-b._~c");
        // A plain request keeps its absolute form for a forward proxy.
        let plain: hyper::Uri = "http://open.example.org/a?b=1".parse().unwrap();
        assert_eq!(
            absolute_target(&plain, "http", "open.example.org", 80).to_string(),
            "http://open.example.org/a?b=1"
        );
        assert_eq!(
            absolute_target(&plain, "http", "open.example.org", 8080).to_string(),
            "http://open.example.org:8080/a?b=1"
        );
    }

    // A decider for the tests below: what it is asked is kept, and it says
    // what each path calls for.
    #[derive(Default)]
    struct Judge {
        connections: bool,
        asked: Mutex<Vec<Question>>,
    }

    impl Decide for Judge {
        fn connections(&self) -> bool {
            self.connections
        }
        fn decide(&self, question: &Question) -> Verdict {
            self.asked.lock().unwrap().push(question.clone());
            match (question.method.as_str(), question.path.as_str()) {
                ("CONNECT", _) if question.host == "new.example.org" => Verdict::allow(),
                ("CONNECT", _) => Verdict::deny("unknown host"),
                ("POST", "/admin") => Verdict::Deny {
                    status: 451,
                    reason: Some("not here".into()),
                },
                (_, "/body") => Verdict::NeedBody { max: 4 },
                (_, "/set") => Verdict::Allow(Allowance {
                    set_headers: vec![("x-tenant".into(), vec!["a".into()])],
                    ..Allowance::default()
                }),
                _ => Verdict::Allow(Allowance {
                    remove_headers: vec!["x-trace".into()],
                    ..Allowance::default()
                }),
            }
        }
        fn decide_body(&self, _: &Question, body: &[u8], cut: bool) -> Verdict {
            match (body, cut) {
                (b"safe", true) => Verdict::allow(),
                _ => Verdict::Deny {
                    status: 400,
                    reason: Some("unsafe body".into()),
                },
            }
        }
    }

    fn told() -> (Events, Arc<Mutex<Vec<Event>>>) {
        let kept = Arc::new(Mutex::new(Vec::new()));
        let sink = kept.clone();
        (
            Arc::new(move |event: &Event| sink.lock().unwrap().push(event.clone())),
            kept,
        )
    }

    #[tokio::test]
    async fn a_decider_judges_each_request_and_reads_a_body_it_asks_for() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = Network::new(&wicket_net::Settings {
            resolve: [(
                "open.example.org".to_owned(),
                listener.local_addr().unwrap().to_string(),
            )]
            .into(),
            ..Default::default()
        })
        .unwrap();
        let judge = Arc::new(Judge::default());
        let (events, kept) = told();
        let proxy = Arc::new(Proxy {
            lists: listing(&["open.example.org"]),
            decider: Some(judge.clone()),
            events: Some(events),
            ..bare(network)
        });
        let upstream = tokio::spawn(plain_upstream(listener));
        let login = login();
        let host = "open.example.org";
        let request = |line: &str, extra: &str, body: &str| {
            format!(
                "{line} HTTP/1.1\r\nHost: {host}\r\n{login}{extra}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let requests = [
            request(&format!("GET http://{host}/pkg"), "X-Trace: 1\r\n", ""),
            request(&format!("POST http://{host}/admin"), "", "evil"),
            request(&format!("POST http://{host}/body"), "", "safe-data"),
            request(&format!("POST http://{host}/body"), "", "evil"),
            request(&format!("GET http://{host}/set"), "", ""),
            request(&format!("TRACE http://{host}/x"), "", ""),
        ];
        let requests: Vec<&[u8]> = requests.iter().map(String::as_bytes).collect();
        let reply = through_proxy(proxy, &requests).await;
        assert_eq!(
            statuses(&reply),
            ["200", "451", "200", "400", "403", "405"],
            "{reply}"
        );
        assert!(
            reply.contains("was refused by the decider: not here"),
            "{reply}"
        );
        assert!(reply.contains("unsafe body"), "{reply}");
        assert!(
            reply.contains("set headers on a plain-HTTP request"),
            "{reply}"
        );
        // The server gets what was allowed, a body read for the decider
        // whole, and nothing the decider removed.
        let seen = String::from_utf8(upstream.await.unwrap()).unwrap();
        assert!(seen.contains("GET /pkg HTTP/1.1"), "{seen}");
        assert!(!seen.to_lowercase().contains("x-trace"), "{seen}");
        assert!(seen.contains("safe-data"), "{seen}");
        assert!(!seen.contains("evil") && !seen.contains("TRACE"), "{seen}");
        // TRACE is refused before anyone is asked.
        let asked: Vec<String> = judge
            .asked
            .lock()
            .unwrap()
            .iter()
            .map(|q| format!("{} {}", q.method, q.path))
            .collect();
        assert_eq!(
            asked,
            [
                "GET /pkg",
                "POST /admin",
                "POST /body",
                "POST /body",
                "GET /set"
            ]
        );
        let first = judge.asked.lock().unwrap()[0].clone();
        assert_eq!(first.host_header.as_deref(), Some(host));
        assert!(!first.secure);
        assert!(first.headers.iter().any(|(name, _)| name == "x-trace"));
        assert!(
            !first
                .headers
                .iter()
                .any(|(name, _)| name == "proxy-authorization")
        );
        let decisions: Vec<(&str, bool, &str)> = kept
            .lock()
            .unwrap()
            .iter()
            .map(|e| (e.kind, e.allowed, e.by))
            .collect();
        let requests: Vec<_> = decisions.iter().filter(|d| d.0 == "request").collect();
        assert_eq!(requests.len(), 6, "{decisions:?}");
        assert_eq!(requests.iter().filter(|d| d.1).count(), 2, "{decisions:?}");
        assert!(decisions.contains(&("connect", true, "list")));
    }

    #[tokio::test]
    async fn a_decider_that_wants_them_decides_hosts_no_list_names() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = Network::new(&wicket_net::Settings {
            resolve: [(
                "new.example.org".to_owned(),
                listener.local_addr().unwrap().to_string(),
            )]
            .into(),
            ..Default::default()
        })
        .unwrap();
        let judge = Arc::new(Judge {
            connections: true,
            ..Judge::default()
        });
        let (events, kept) = told();
        let proxy = Arc::new(Proxy {
            lists: listing(&[]),
            decider: Some(judge.clone()),
            events: Some(events),
            ..bare(network)
        });
        let upstream = tokio::spawn(plain_upstream(listener));
        let login = login();
        let get =
            |host: &str| format!("GET http://{host}/a HTTP/1.1\r\nHost: {host}\r\n{login}\r\n");
        let requests = [get("new.example.org"), get("other.example.org")];
        let requests: Vec<&[u8]> = requests.iter().map(String::as_bytes).collect();
        let reply = through_proxy(proxy, &requests).await;
        assert_eq!(statuses(&reply), ["200", "403"], "{reply}");
        assert!(
            reply.contains("other.example.org:80 was refused by the decider: unknown host"),
            "{reply}"
        );
        assert!(
            String::from_utf8(upstream.await.unwrap())
                .unwrap()
                .contains("GET /a")
        );
        let asked: Vec<String> = judge
            .asked
            .lock()
            .unwrap()
            .iter()
            .map(|q| format!("{} {}:{}", q.method, q.host, q.port))
            .collect();
        assert_eq!(
            asked,
            [
                "CONNECT new.example.org:80",
                "GET new.example.org:80",
                "CONNECT other.example.org:80"
            ]
        );
        let connects: Vec<(bool, &str)> = kept
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.kind == "connect")
            .map(|e| (e.allowed, e.by))
            .collect();
        assert_eq!(connects, [(true, "decider"), (false, "decider")]);
    }
}
