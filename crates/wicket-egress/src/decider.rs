//! Deciding while the command runs. A connection to a host that no list
//! names, and each request the proxy reads (plain HTTP, and requests inside
//! TLS the proxy opens), can be put to a decider: code of whoever started
//! the run, in this process through [`Decide`], or in another process
//! through [`Remote`], which speaks version 1 of the decider protocol of
//! sandbox-runtime's `srt-proxy`.
//!
//! The decider only narrows what the profile allows. A host a list refuses,
//! and a request a rule refuses, never reach it. What it is shown never
//! holds a real credential: the proxy puts those in after the verdict.
//!
//! Every decision the proxy makes, with or without a decider, can also be
//! told as an [`Event`].
use crate::Report;
use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{Read, Write},
    os::unix::net::UnixStream,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

/// One connection or request, as a decider is shown it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Question {
    /// Unique within the run, increasing. A body and the verdict on it
    /// carry the same one.
    pub id: u64,
    /// `CONNECT` for a connection to a host that no list names. Otherwise
    /// the request's method.
    pub method: String,
    /// The host and port the connection or request is for, in canonical
    /// spelling.
    pub host: String,
    pub port: u16,
    /// The request's `Host` (or HTTP/2 `:authority`), as the client sent it.
    pub host_header: Option<String>,
    /// The server name the client asked for in its TLS handshake.
    pub sni: Option<String>,
    /// The request target's path, as the client spelled it: dot segments
    /// and escapes are not resolved. Empty for a connection.
    pub path: String,
    pub query: Option<String>,
    /// Lower-case names with their values in order, without `host` and
    /// the client's login to the proxy.
    pub headers: Vec<(String, Vec<String>)>,
    /// Whether the request travels inside TLS the proxy opened. A plain
    /// request cannot be given headers or a credential.
    pub secure: bool,
}

impl Question {
    /// The question about a connection to a host that no list names.
    pub fn connection(id: u64, host: &str, port: u16) -> Self {
        Self {
            id,
            method: "CONNECT".into(),
            host: host.into(),
            port,
            ..Self::default()
        }
    }

    /// Whether this is about a connection rather than a request.
    pub fn is_connection(&self) -> bool {
        self.method == "CONNECT"
    }
}

/// What a decider says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow(Allowance),
    /// Answer the client with `status`, from 400 to 599, and the reason.
    Deny {
        status: u16,
        reason: Option<String>,
    },
    /// Show the request's body, at most `max` bytes (1 byte to 32 MiB),
    /// before deciding. Not for a connection, and once per request.
    NeedBody {
        max: usize,
    },
}

impl Verdict {
    /// Allow with nothing changed.
    pub fn allow() -> Self {
        Self::Allow(Allowance::default())
    }

    /// Deny with a status of 403 and a reason.
    pub fn deny(reason: impl Into<String>) -> Self {
        Self::Deny {
            status: 403,
            reason: Some(reason.into()),
        }
    }
}

/// What an allowed request carries besides what the client sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowance {
    /// Headers set, each replacing every value of its name.
    pub set_headers: Vec<(String, Vec<String>)>,
    /// Headers removed. Names match whatever their case, with `-`, `_` and
    /// `.` as one character, so every spelling the client sent goes.
    pub remove_headers: Vec<String>,
    /// A credential for this one request. Every credential header the
    /// client sent is removed first, and this goes as
    /// `Authorization: Bearer`.
    pub credential: Option<String>,
}

/// Decides connections to hosts that no list names and requests the proxy
/// reads. It is called on a thread of its own and may take its time, as a
/// person would.
pub trait Decide: Send + Sync {
    /// Whether connections to hosts that no list names are put to it.
    /// Without, such a connection is refused, or asked about where the run
    /// has someone to ask.
    fn connections(&self) -> bool {
        false
    }

    /// The verdict on a connection or a request.
    fn decide(&self, question: &Question) -> Verdict;

    /// The verdict on a request whose body it asked for: `body` holds at
    /// most the bytes asked for, and `cut` says whether there was more.
    /// Allow or deny; a second request for the body is refused.
    fn decide_body(&self, question: &Question, body: &[u8], cut: bool) -> Verdict {
        let _ = (question, body, cut);
        Verdict::deny("the decider asked for a body it does not read")
    }
}

/// One decision of the proxy's, for whoever started the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// `connect` for a connection, `request` for a request the proxy read.
    pub kind: &'static str,
    pub host: String,
    pub port: u16,
    pub method: Option<String>,
    pub path: Option<String>,
    pub allowed: bool,
    /// What decided: `list`, `rule`, `deny_list`, `unlisted`, `ask`,
    /// `decider`, `limit` or `proxy`.
    pub by: &'static str,
    pub reason: Option<String>,
}

impl Event {
    /// The event as one JSON object, fields that do not apply left out.
    pub fn to_json(&self) -> Value {
        let mut object = json!({
            "t": self.kind,
            "host": self.host,
            "port": self.port,
            "allowed": self.allowed,
            "by": self.by,
        });
        for (key, value) in [
            ("method", &self.method),
            ("path", &self.path),
            ("reason", &self.reason),
        ] {
            if let Some(value) = value {
                object[key] = value.as_str().into();
            }
        }
        object
    }
}

/// Told each decision, on the proxy's own threads: it should not block.
pub type Events = Arc<dyn Fn(&Event) + Send + Sync>;

// ---- what a verdict may say ----------------------------------------------

const FRAMING: [&str; 9] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-connection",
];
const CREDENTIALS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
];
/// How many header values, and how many bytes of names and values, a
/// request may have to be put to a decider, and a verdict may set.
const HEADER_VALUES: usize = 190;
const HEADER_BYTES: usize = 64 * 1024;
/// How long a host, a path or a server name may be.
const FIELD_BYTES: usize = 8 * 1024;
const REASON_BYTES: usize = 1024;
pub(crate) const BODY_LIMIT: usize = 32 * 1024 * 1024;

// A header name in one spelling: lower case, with `_` and `.` as `-`.
fn spelling(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '_' | '.' => '-',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Whether two header names are the same name for a verdict.
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    spelling(a) == spelling(b)
}

fn token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

fn printable(text: &str) -> bool {
    text.chars()
        .all(|c| c == '\t' || !(c.is_control() || ('\u{80}'..='\u{9f}').contains(&c)))
}

/// Why a verdict cannot be carried out, if it cannot. `after_body` is set
/// for the verdict on a body, which may not ask for it again.
pub fn invalid(verdict: &Verdict, question: &Question, after_body: bool) -> Option<String> {
    match verdict {
        Verdict::Deny { status, reason } => {
            if !(400..=599).contains(status) {
                return Some(format!("a deny's status is 400 to 599, not {status}"));
            }
            if let Some(reason) = reason {
                if reason.len() > REASON_BYTES || !printable(reason) {
                    return Some("a reason is at most 1 KiB of printable text".into());
                }
            }
            None
        }
        Verdict::NeedBody { max } => {
            if question.is_connection() {
                Some("a connection has no body".into())
            } else if after_body {
                Some("a request's body is asked for once".into())
            } else if !(1..=BODY_LIMIT).contains(max) {
                Some("a body is asked for with a max of 1 byte to 32 MiB".into())
            } else {
                None
            }
        }
        Verdict::Allow(allowance) => {
            let changes = !allowance.set_headers.is_empty()
                || !allowance.remove_headers.is_empty()
                || allowance.credential.is_some();
            if changes && question.is_connection() {
                return Some("a connection is allowed or not, without headers".into());
            }
            let (mut values, mut bytes) = (0, 0);
            for (name, set) in &allowance.set_headers {
                if !token(name) {
                    return Some(format!("{name:?} is not a lower-case header name"));
                }
                if FRAMING.iter().any(|f| same_name(f, name)) {
                    return Some(format!("{name} frames the request and is not set"));
                }
                if CREDENTIALS.iter().any(|c| same_name(c, name)) {
                    return Some(format!(
                        "{name} carries a credential: give it as the credential"
                    ));
                }
                if set.is_empty() {
                    return Some(format!("{name} is set to no value: remove it instead"));
                }
                for value in set {
                    if !printable(value) || value.contains(['\r', '\n']) {
                        return Some(format!("a value of {name} holds a control character"));
                    }
                    values += 1;
                    bytes += name.len() + value.len();
                }
            }
            if values > HEADER_VALUES || bytes > HEADER_BYTES {
                return Some("headers set are at most 190 values and 64 KiB".into());
            }
            let removed: usize = allowance.remove_headers.iter().map(String::len).sum();
            if allowance.remove_headers.len() > HEADER_VALUES || removed > HEADER_BYTES {
                return Some("headers removed are at most 190 names and 64 KiB".into());
            }
            for name in &allowance.remove_headers {
                if !token(&name.to_ascii_lowercase()) {
                    return Some(format!("{name:?} is not a header name"));
                }
                if FRAMING.iter().any(|f| same_name(f, name)) {
                    return Some(format!("{name} frames the request and is not removed"));
                }
            }
            if let Some(credential) = &allowance.credential {
                let shaped = (1..=8192).contains(&credential.len())
                    && credential.bytes().all(|b| b.is_ascii_graphic());
                if !shaped {
                    return Some(
                        "a credential is 1 to 8 KiB of printable ASCII without spaces".into(),
                    );
                }
            }
            None
        }
    }
}

/// Carry out an allowance on a request's headers. A plain request is not
/// given headers or a credential: they would travel in the clear.
pub(crate) fn apply(
    headers: &mut hyper::HeaderMap,
    allowance: &Allowance,
    secure: bool,
) -> Result<(), String> {
    if !secure && (!allowance.set_headers.is_empty() || allowance.credential.is_some()) {
        return Err("the decider set headers on a plain-HTTP request".into());
    }
    let remove = |headers: &mut hyper::HeaderMap, name: &str| {
        let spelled: Vec<_> = headers
            .keys()
            .filter(|key| same_name(key.as_str(), name))
            .cloned()
            .collect();
        for key in spelled {
            headers.remove(key);
        }
    };
    for name in &allowance.remove_headers {
        remove(headers, name);
    }
    if let Some(credential) = &allowance.credential {
        for name in CREDENTIALS {
            remove(headers, name);
        }
        let mut value = hyper::header::HeaderValue::from_str(&format!("Bearer {credential}"))
            .map_err(|_| "the credential is not a header value".to_owned())?;
        value.set_sensitive(true);
        headers.insert(hyper::header::AUTHORIZATION, value);
    }
    for (name, values) in &allowance.set_headers {
        let key = hyper::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| format!("{name} is not a header name"))?;
        remove(headers, name);
        for value in values {
            let value = hyper::header::HeaderValue::from_str(value)
                .map_err(|_| format!("a value of {name} is not a header value"))?;
            headers.append(key.clone(), value);
        }
    }
    Ok(())
}

/// The question about a request, or why it cannot be asked: one too large
/// for a decider to be shown.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request(
    id: u64,
    method: &hyper::Method,
    uri: &hyper::Uri,
    sent: &hyper::HeaderMap,
    host: &str,
    port: u16,
    sni: Option<&str>,
    secure: bool,
) -> Result<Question, String> {
    let host_header = sent
        .get(hyper::header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or_else(|| uri.authority().map(|a| a.as_str().to_owned()));
    let path = uri.path().to_owned();
    let mut headers: Vec<(String, Vec<String>)> = Vec::new();
    let (mut values, mut bytes) = (0, 0);
    for (name, value) in sent {
        // `Host` has a field of its own. The proxy's login is the proxy's:
        // it goes no further than the proxy, decider included.
        if name == hyper::header::HOST
            || name == hyper::header::PROXY_AUTHORIZATION
            || name.as_str() == "proxy-connection"
        {
            continue;
        }
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        values += 1;
        bytes += name.as_str().len() + value.len();
        match headers.iter_mut().find(|(seen, _)| seen == name.as_str()) {
            Some((_, list)) => list.push(value),
            None => headers.push((name.as_str().to_owned(), vec![value])),
        }
    }
    let long = [Some(host), host_header.as_deref(), sni, Some(path.as_str())]
        .into_iter()
        .flatten()
        .any(|field| field.len() > FIELD_BYTES);
    if values > HEADER_VALUES || bytes > HEADER_BYTES || long {
        return Err("the request is too large to be put to the decider".into());
    }
    Ok(Question {
        id,
        method: method.as_str().to_owned(),
        host: host.to_owned(),
        port,
        host_header,
        sni: sni.map(str::to_owned),
        path,
        query: uri.query().map(str::to_owned),
        headers,
        secure,
    })
}

// ---- the decider in another process --------------------------------------

/// The most a frame from the decider may hold.
const FRAME_LIMIT: usize = 1024 * 1024;
/// How long the decider has to answer the proxy's hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long it has for a verdict, unless its hello says otherwise.
const VERDICT_TIMEOUT: Duration = Duration::from_secs(30);

/// What the decider said in its hello: the run's lists, where it gave
/// them, and what it wants.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hello {
    /// Replaces the run's allow list.
    pub allow: Option<BTreeSet<String>>,
    /// Replaces the run's deny list: names and the reasons for them.
    pub deny: Option<BTreeMap<String, String>>,
    /// Put connections to hosts that no list names to the decider.
    pub connections: bool,
    /// How long the proxy waits for each verdict.
    pub timeout: Duration,
}

/// Replaces the run's lists while it runs: what the proxy's controller does.
pub type NewLists =
    Box<dyn Fn(Option<&BTreeSet<String>>, Option<&BTreeMap<String, String>>) -> Result<()> + Send>;

type Waiting = mpsc::Sender<Result<Verdict, String>>;

/// A decider in another process, on a socket, speaking version 1 of the
/// srt-proxy decider protocol: frames of a 4-byte big-endian length and one
/// JSON object. A verdict that does not arrive in time refuses its request,
/// and a decider that breaks the protocol or goes away refuses every
/// request that needs it from then on: the proxy fails closed.
///
/// Wicket adds to the protocol, each addition optional: the decider's hello
/// may say `"connections": true` and `"timeoutMs"`, `deniedDomains` may give
/// reasons as an object, and the decider may send `{"t": "lists", ...}` at
/// any time to replace the run's lists.
pub struct Remote {
    writer: Mutex<UnixStream>,
    reader: Mutex<Option<UnixStream>>,
    pending: Arc<Mutex<HashMap<u64, Waiting>>>,
    // Why the decider can no longer be asked, once it cannot.
    broken: Arc<Mutex<Option<String>>>,
    // The highest id a request was sent with: a verdict for a higher one
    // breaks the protocol, one for a lower one came too late.
    sent: Arc<std::sync::atomic::AtomicU64>,
    connections: bool,
    timeout: Duration,
    report: Report,
    // Set when the run is over and the channel is closed on purpose.
    closed: std::sync::atomic::AtomicBool,
}

fn frame(stream: &mut impl Write, message: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(message)?;
    let mut framed = Vec::with_capacity(body.len() + 4);
    framed.extend_from_slice(&(body.len() as u32).to_be_bytes());
    framed.extend_from_slice(&body);
    stream.write_all(&framed)
}

fn read_frame(stream: &mut impl Read) -> Result<Map<String, Value>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    ensure!(
        length <= FRAME_LIMIT,
        "a frame of {length} bytes is over 1 MiB"
    );
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    match serde_json::from_slice(&body).context("a frame that is not JSON")? {
        Value::Object(object) => Ok(object),
        _ => bail!("a frame that is not a JSON object"),
    }
}

// Fields of a message, taken one at a time, so that one left over is found.
struct Fields(Map<String, Value>);

impl Fields {
    fn take(&mut self, key: &str) -> Option<Value> {
        self.0.remove(key)
    }
    fn string(&mut self, key: &str) -> Result<Option<String>> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => bail!("{key} is not a string"),
        }
    }
    fn number(&mut self, key: &str) -> Result<Option<u64>> {
        match self.take(key) {
            None => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .with_context(|| format!("{key} is not a whole number")),
        }
    }
    fn names(&mut self, key: &str) -> Result<Option<Vec<String>>> {
        match self.take(key) {
            None => Ok(None),
            Some(Value::Array(items)) => items
                .into_iter()
                .map(|item| match item {
                    Value::String(text) => Ok(text),
                    _ => bail!("{key} holds something other than strings"),
                })
                .collect::<Result<_>>()
                .map(Some),
            Some(_) => bail!("{key} is not a list"),
        }
    }
    fn done(self) -> Result<()> {
        match self.0.keys().next() {
            Some(key) => bail!("a field this message does not have: {key}"),
            None => Ok(()),
        }
    }
}

// `deniedDomains`: names, or names with a reason each.
fn denied(fields: &mut Fields) -> Result<Option<BTreeMap<String, String>>> {
    match fields.take("deniedDomains") {
        None => Ok(None),
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::String(name) => Ok((name, String::new())),
                _ => bail!("deniedDomains holds something other than strings"),
            })
            .collect::<Result<_>>()
            .map(Some),
        Some(Value::Object(reasons)) => reasons
            .into_iter()
            .map(|(name, reason)| match reason {
                Value::String(reason) => Ok((name, reason)),
                _ => bail!("a reason in deniedDomains is not a string"),
            })
            .collect::<Result<_>>()
            .map(Some),
        Some(_) => bail!("deniedDomains is not a list"),
    }
}

fn headers(fields: &mut Fields, key: &str) -> Result<Vec<(String, Vec<String>)>> {
    match fields.take(key) {
        None => Ok(Vec::new()),
        Some(Value::Object(set)) => set
            .into_iter()
            .map(|(name, values)| match values {
                Value::Array(values) => values
                    .into_iter()
                    .map(|value| match value {
                        Value::String(value) => Ok(value),
                        _ => bail!("a value in {key} is not a string"),
                    })
                    .collect::<Result<_>>()
                    .map(|values| (name, values)),
                _ => bail!("{key} maps a name to something other than a list"),
            })
            .collect(),
        Some(_) => bail!("{key} is not an object"),
    }
}

/// The decider's hello, read strictly.
pub(crate) fn hello(message: Map<String, Value>) -> Result<Hello> {
    let mut fields = Fields(message);
    ensure!(
        fields.string("t")?.as_deref() == Some("hello"),
        "the decider's first message is not a hello"
    );
    ensure!(
        fields.number("proto")? == Some(1),
        "the decider does not speak version 1 of the protocol"
    );
    let allow = fields
        .names("allowedDomains")?
        .map(|names| names.into_iter().collect());
    let deny = denied(&mut fields)?;
    let connections = match fields.take("connections") {
        None => false,
        Some(Value::Bool(wanted)) => wanted,
        Some(_) => bail!("connections is not true or false"),
    };
    let timeout = match fields.number("timeoutMs")? {
        None => VERDICT_TIMEOUT,
        Some(ms) if (100..=600_000).contains(&ms) => Duration::from_millis(ms),
        Some(_) => bail!("timeoutMs is from 100 to 600000"),
    };
    fields.done()?;
    Ok(Hello {
        allow,
        deny,
        connections,
        timeout,
    })
}

/// A message from the decider, as bytes of one frame, read as a verdict the
/// way the reader of a [`Remote`] reads one. For the fuzz targets.
#[cfg(feature = "fuzzing")]
pub(crate) fn verdict_frame(body: &[u8]) -> Result<(u64, Verdict)> {
    let mut fields = match serde_json::from_slice(body).context("a frame that is not JSON")? {
        Value::Object(object) => Fields(object),
        _ => bail!("a frame that is not a JSON object"),
    };
    ensure!(
        fields.string("t")?.as_deref() == Some("verdict"),
        "not a verdict"
    );
    verdict(&mut fields)
}

/// A verdict frame's id and verdict, every field accounted for.
fn verdict(fields: &mut Fields) -> Result<(u64, Verdict)> {
    let id = fields.number("id")?.context("a verdict without an id")?;
    let action = fields
        .string("action")?
        .context("a verdict without an action")?;
    let verdict = match action.as_str() {
        "allow" => {
            let set_headers = headers(fields, "setHeaders")?;
            let remove_headers = fields.names("removeHeaders")?.unwrap_or_default();
            let class = fields.string("cred")?;
            let credential = fields.string("credential")?;
            ensure!(
                class.is_some() == credential.is_some(),
                "cred and credential come together"
            );
            Verdict::Allow(Allowance {
                set_headers,
                remove_headers,
                credential,
            })
        }
        "deny" => {
            let status = fields
                .number("status")?
                .context("a deny without a status")?;
            Verdict::Deny {
                status: u16::try_from(status).unwrap_or(0),
                reason: fields.string("reason")?,
            }
        }
        "need_body" => {
            let max = fields.number("max")?.context("need_body without a max")?;
            Verdict::NeedBody {
                max: usize::try_from(max).unwrap_or(0),
            }
        }
        other => bail!("a verdict with the action {other:?}"),
    };
    let rest = Fields(std::mem::take(&mut fields.0));
    rest.done()?;
    Ok((id, verdict))
}

impl Remote {
    /// Say hello on `stream` and wait for the decider's. Verdicts are read
    /// once [`Remote::serve`] is called.
    pub fn start(stream: UnixStream, report: Report) -> Result<(Arc<Self>, Hello)> {
        let mut writer = stream.try_clone()?;
        let mut reader = stream;
        writer.set_write_timeout(Some(Duration::from_secs(30)))?;
        frame(&mut writer, &json!({"t": "hello", "proto": 1}))
            .context("say hello to the decider")?;
        reader.set_read_timeout(Some(HELLO_TIMEOUT))?;
        let message = read_frame(&mut reader).context("the decider's hello did not arrive")?;
        let hello = hello(message)?;
        reader.set_read_timeout(None)?;
        let (connections, timeout) = (hello.connections, hello.timeout);
        let remote = Arc::new(Self {
            writer: Mutex::new(writer),
            reader: Mutex::new(Some(reader)),
            pending: Arc::default(),
            broken: Arc::default(),
            sent: Arc::default(),
            connections,
            timeout,
            report,
            closed: Default::default(),
        });
        Ok((remote, hello))
    }

    /// Read verdicts, and lists, until the decider goes away. `lists`
    /// replaces the run's lists when the decider sends new ones.
    pub fn serve(self: &Arc<Self>, lists: NewLists) {
        let Some(mut reader) = self.reader.lock().ok().and_then(|mut r| r.take()) else {
            return;
        };
        let remote = self.clone();
        std::thread::Builder::new()
            .name("wicket-decider".into())
            .spawn(move || {
                let why = loop {
                    match remote.next(&mut reader, &lists) {
                        Ok(()) => {}
                        Err(error) => break error,
                    }
                };
                remote.fail(&why);
            })
            .ok();
    }

    // One message from the decider.
    fn next(&self, reader: &mut UnixStream, lists: &NewLists) -> Result<(), String> {
        let message =
            read_frame(reader).map_err(|error| match error.downcast_ref::<std::io::Error>() {
                Some(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
                    "the decider closed its channel".to_owned()
                }
                _ => format!("the decider broke the protocol: {error:#}"),
            })?;
        let broke = |error: anyhow::Error| format!("the decider broke the protocol: {error:#}");
        let mut fields = Fields(message);
        match fields.string("t").map_err(broke)?.as_deref() {
            Some("verdict") => {
                let (id, verdict) = verdict(&mut fields).map_err(broke)?;
                let waiting = self.pending.lock().ok().and_then(|mut p| p.remove(&id));
                match waiting {
                    Some(waiting) => {
                        let _ = waiting.send(Ok(verdict));
                    }
                    // A verdict that came after its request gave up.
                    None if id <= self.sent.load(std::sync::atomic::Ordering::SeqCst) => {}
                    None => {
                        return Err(format!(
                            "the decider sent a verdict for {id}, which nothing asked"
                        ));
                    }
                }
                Ok(())
            }
            Some("lists") => {
                let allow: Option<BTreeSet<String>> = fields
                    .names("allowedDomains")
                    .map_err(broke)?
                    .map(|names| names.into_iter().collect());
                let deny = denied(&mut fields).map_err(broke)?;
                fields.done().map_err(broke)?;
                match lists(allow.as_ref(), deny.as_ref()) {
                    Ok(()) => (self.report)(&format!(
                        "decider: new lists (allow_domains: {}, deny_domains: {})",
                        allow.map_or("as before".into(), |a| a.len().to_string()),
                        deny.map_or("as before".into(), |d| d.len().to_string()),
                    )),
                    Err(error) => (self.report)(&format!(
                        "decider: lists were not applied, and the lists stay as they are: {error:#}"
                    )),
                }
                Ok(())
            }
            other => Err(format!(
                "the decider broke the protocol: a message of type {other:?}"
            )),
        }
    }

    /// End the conversation: the run is over. The decider sees its channel
    /// close, and the thread that read it ends.
    pub fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.fail("the run is over");
    }

    // From now on every request that needs the decider is refused.
    fn fail(&self, why: &str) {
        if let Ok(mut broken) = self.broken.lock() {
            if broken.is_some() {
                return;
            }
            *broken = Some(why.to_owned());
        }
        if !self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            (self.report)(&format!("{why}; requests that need it are refused"));
        }
        if let Ok(mut pending) = self.pending.lock() {
            for (_, waiting) in pending.drain() {
                let _ = waiting.send(Err(why.to_owned()));
            }
        }
        if let Ok(writer) = self.writer.lock() {
            let _ = writer.shutdown(std::net::Shutdown::Both);
        }
    }

    fn unavailable(why: &str) -> Verdict {
        Verdict::Deny {
            status: 503,
            reason: Some(format!("the decider is not available: {why}")),
        }
    }

    // Send `message` for the question `id` and wait for the verdict.
    fn ask(&self, id: u64, message: Value) -> Verdict {
        if let Some(why) = self.broken.lock().ok().and_then(|b| b.clone()) {
            return Self::unavailable(&why);
        }
        let (waiting, verdict) = mpsc::channel();
        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(id, waiting);
        }
        self.sent.fetch_max(id, std::sync::atomic::Ordering::SeqCst);
        let written = match self.writer.lock() {
            Ok(mut writer) => frame(&mut *writer, &message),
            Err(_) => Err(std::io::Error::other("the decider's channel is held")),
        };
        if let Err(error) = written {
            let why = format!("the decider's channel failed: {error}");
            self.fail(&why);
            return Self::unavailable(&why);
        }
        match verdict.recv_timeout(self.timeout) {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(why)) => Self::unavailable(&why),
            Err(_) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&id);
                }
                Verdict::Deny {
                    status: 503,
                    reason: Some(format!(
                        "the decider gave no verdict within {} ms",
                        self.timeout.as_millis()
                    )),
                }
            }
        }
    }
}

/// The `req` frame for a question.
pub fn request_frame(question: &Question) -> Value {
    let mut headers = Map::new();
    for (name, values) in &question.headers {
        headers.insert(name.clone(), json!(values));
    }
    let mut message = json!({
        "t": "req",
        "id": question.id,
        "method": question.method,
        "host": question.host,
        "port": question.port,
        "path": question.path,
        "headers": headers,
    });
    for (key, value) in [
        ("hostHeader", &question.host_header),
        ("sni", &question.sni),
        ("query", &question.query),
    ] {
        if let Some(value) = value {
            message[key] = value.as_str().into();
        }
    }
    message
}

impl Decide for Remote {
    fn connections(&self) -> bool {
        self.connections
    }

    fn decide(&self, question: &Question) -> Verdict {
        self.ask(question.id, request_frame(question))
    }

    fn decide_body(&self, question: &Question, body: &[u8], cut: bool) -> Verdict {
        let mut message = json!({"t": "body", "id": question.id, "data": STANDARD.encode(body)});
        if cut {
            message["cut"] = true.into();
        }
        self.ask(question.id, message)
    }
}

/// A verdict as it is carried out: one that cannot be becomes a refusal
/// that says why.
pub(crate) fn checked(question: &Question, verdict: Verdict, after_body: bool) -> Verdict {
    match invalid(&verdict, question, after_body) {
        None => verdict,
        Some(why) => Verdict::Deny {
            status: 502,
            reason: Some(format!(
                "the decider's verdict cannot be carried out: {why}"
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question() -> Question {
        Question {
            id: 1,
            method: "POST".into(),
            host: "api.example.com".into(),
            port: 443,
            path: "/v1".into(),
            secure: true,
            ..Question::default()
        }
    }

    #[test]
    fn a_verdict_is_held_to_what_the_protocol_allows() {
        let q = question();
        let allow = |allowance: Allowance| Verdict::Allow(allowance);
        assert_eq!(invalid(&Verdict::allow(), &q, false), None);
        assert_eq!(invalid(&Verdict::deny("no"), &q, false), None);
        for (verdict, why) in [
            (
                Verdict::Deny {
                    status: 302,
                    reason: None,
                },
                "status",
            ),
            (Verdict::deny("line\nbreak"), "printable"),
            (Verdict::NeedBody { max: 0 }, "max"),
            (
                allow(Allowance {
                    set_headers: vec![("Content-Length".into(), vec!["1".into()])],
                    ..Allowance::default()
                }),
                "lower-case",
            ),
            (
                allow(Allowance {
                    set_headers: vec![("transfer-encoding".into(), vec!["chunked".into()])],
                    ..Allowance::default()
                }),
                "frames",
            ),
            (
                allow(Allowance {
                    set_headers: vec![("x_api.key".into(), vec!["k".into()])],
                    ..Allowance::default()
                }),
                "credential",
            ),
            (
                allow(Allowance {
                    set_headers: vec![("x-tenant".into(), vec!["a\r\nb".into()])],
                    ..Allowance::default()
                }),
                "control",
            ),
            (
                allow(Allowance {
                    remove_headers: vec!["Host".into()],
                    ..Allowance::default()
                }),
                "frames",
            ),
            (
                allow(Allowance {
                    credential: Some("has space".into()),
                    ..Allowance::default()
                }),
                "printable ASCII",
            ),
        ] {
            let said = invalid(&verdict, &q, false).unwrap_or_default();
            assert!(said.contains(why), "{verdict:?}: {said}");
        }
        // A body is asked for once, and never of a connection.
        assert!(invalid(&Verdict::NeedBody { max: 10 }, &q, true).is_some());
        let connection = Question::connection(2, "new.example.com", 443);
        assert!(invalid(&Verdict::NeedBody { max: 10 }, &connection, false).is_some());
        let headers = allow(Allowance {
            set_headers: vec![("x-tenant".into(), vec!["a".into()])],
            ..Allowance::default()
        });
        assert!(invalid(&headers, &connection, false).is_some());
    }

    #[test]
    fn an_allowance_removes_every_spelling_and_a_credential_replaces_the_clients() {
        let mut headers = hyper::HeaderMap::new();
        for (name, value) in [
            ("x-api-key", "client-key"),
            ("x_api_key", "other-spelling"),
            ("cookie", "session=1"),
            ("authorization", "Basic abc"),
            ("x-trace", "1"),
            ("x-tenant", "old"),
        ] {
            headers.append(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let allowance = Allowance {
            set_headers: vec![("x-tenant".into(), vec!["a".into(), "b".into()])],
            remove_headers: vec!["X.Trace".into()],
            credential: Some("token-123".into()),
        };
        apply(&mut headers, &allowance, true).unwrap();
        assert!(headers.get("x-trace").is_none());
        assert!(headers.get("x-api-key").is_none() && headers.get("x_api_key").is_none());
        assert!(headers.get("cookie").is_none());
        assert_eq!(headers["authorization"], "Bearer token-123");
        let tenants: Vec<_> = headers.get_all("x-tenant").iter().collect();
        assert_eq!(tenants, ["a", "b"]);
        // Nothing is put into a request that travels in the clear.
        let mut plain = hyper::HeaderMap::new();
        assert!(apply(&mut plain, &allowance, false).is_err());
        let removal = Allowance {
            remove_headers: vec!["x-trace".into()],
            ..Allowance::default()
        };
        assert!(apply(&mut plain, &removal, false).is_ok());
    }

    #[test]
    fn a_request_is_shown_without_its_host_header_and_refused_when_too_large() {
        let request = hyper::Request::post("/v1/things?limit=10")
            .header("host", "api.example.com")
            .header("accept", "a")
            .header("accept", "b")
            .body(())
            .unwrap();
        let (parts, ()) = request.into_parts();
        let q = super::request(
            7,
            &parts.method,
            &parts.uri,
            &parts.headers,
            "api.example.com",
            443,
            Some("api.example.com"),
            true,
        )
        .unwrap();
        assert_eq!(q.host_header.as_deref(), Some("api.example.com"));
        assert_eq!(q.path, "/v1/things");
        assert_eq!(q.query.as_deref(), Some("limit=10"));
        assert_eq!(
            q.headers,
            [("accept".to_owned(), vec!["a".to_owned(), "b".to_owned()])]
        );
        let frame = request_frame(&q);
        assert_eq!(frame["t"], "req");
        assert_eq!(frame["hostHeader"], "api.example.com");
        assert_eq!(frame["headers"]["accept"], json!(["a", "b"]));
        let mut builder = hyper::Request::get("/");
        for n in 0..200 {
            builder = builder.header(format!("x-{n}"), "v");
        }
        let (parts, ()) = builder.body(()).unwrap().into_parts();
        let large = super::request(
            8,
            &parts.method,
            &parts.uri,
            &parts.headers,
            "api.example.com",
            443,
            None,
            true,
        );
        assert!(large.is_err());
    }

    // A decider on the other end of a socket pair, answering with `answer`.
    fn remote(
        hello: Value,
        answer: impl Fn(&Map<String, Value>) -> Option<Value> + Send + 'static,
    ) -> Result<(Arc<Remote>, Hello)> {
        remote_frames(hello, move |message| answer(message).into_iter().collect())
    }

    // The same, answering each message with any number of frames.
    fn remote_frames(
        hello: Value,
        answer: impl Fn(&Map<String, Value>) -> Vec<Value> + Send + 'static,
    ) -> Result<(Arc<Remote>, Hello)> {
        let (ours, theirs) = UnixStream::pair()?;
        std::thread::spawn(move || {
            let mut stream = theirs;
            let Ok(said) = read_frame(&mut stream) else {
                return;
            };
            assert_eq!(said["t"], "hello");
            if frame(&mut stream, &hello).is_err() {
                return;
            }
            while let Ok(message) = read_frame(&mut stream) {
                for reply in answer(&message) {
                    if frame(&mut stream, &reply).is_err() {
                        return;
                    }
                }
            }
        });
        Remote::start(ours, Arc::new(|_| {}))
    }

    #[test]
    fn a_remote_decider_says_hello_with_lists_and_answers_by_id() {
        let (decider, hello) = remote(
            json!({"t": "hello", "proto": 1, "allowedDomains": ["api.example.com"],
                   "deniedDomains": {"x.example.com": "closed"}, "connections": true,
                   "timeoutMs": 2000}),
            |message| {
                let id = message["id"].as_u64()?;
                let path = message.get("path").and_then(Value::as_str);
                Some(match (message["t"].as_str()?, path) {
                    ("req", Some("/body")) => json!({"t": "verdict", "id": id, "action": "need_body", "max": 4}),
                    ("body", _) => {
                        let data = STANDARD.decode(message["data"].as_str()?).ok()?;
                        let cut = message.get("cut").is_some();
                        match (&data[..], cut) {
                            (b"safe", true) => json!({"t": "verdict", "id": id, "action": "allow"}),
                            _ => json!({"t": "verdict", "id": id, "action": "deny", "status": 400}),
                        }
                    }
                    ("req", _) if message.get("method").and_then(Value::as_str) == Some("CONNECT") => {
                        json!({"t": "verdict", "id": id, "action": "deny", "status": 403, "reason": "not today"})
                    }
                    _ => json!({"t": "verdict", "id": id, "action": "allow",
                                "setHeaders": {"x-tenant": ["a"]}, "cred": "api", "credential": "tok"}),
                })
            },
        )
        .unwrap();
        assert_eq!(
            hello,
            Hello {
                allow: Some(["api.example.com".to_owned()].into()),
                deny: Some([("x.example.com".to_owned(), "closed".to_owned())].into()),
                connections: true,
                timeout: Duration::from_millis(2000),
            }
        );
        decider.serve(Box::new(|_, _| Ok(())));
        assert!(decider.connections());
        let q = question();
        assert_eq!(
            decider.decide(&q),
            Verdict::Allow(Allowance {
                set_headers: vec![("x-tenant".into(), vec!["a".into()])],
                remove_headers: Vec::new(),
                credential: Some("tok".into()),
            })
        );
        let connection = Question::connection(2, "new.example.com", 443);
        assert_eq!(
            decider.decide(&connection),
            Verdict::Deny {
                status: 403,
                reason: Some("not today".into())
            }
        );
        let body = Question {
            id: 3,
            path: "/body".into(),
            ..question()
        };
        assert_eq!(decider.decide(&body), Verdict::NeedBody { max: 4 });
        assert_eq!(decider.decide_body(&body, b"safe", true), Verdict::allow());
    }

    #[test]
    fn a_remote_decider_that_breaks_the_protocol_refuses_everything_after() {
        let (decider, _) = remote(json!({"t": "hello", "proto": 1}), |message| {
            let id = message["id"].as_u64()?;
            Some(json!({"t": "verdict", "id": id, "action": "allow", "extra": 1}))
        })
        .unwrap();
        decider.serve(Box::new(|_, _| Ok(())));
        let verdict = decider.decide(&question());
        assert!(
            matches!(verdict, Verdict::Deny { status: 503, .. }),
            "{verdict:?}"
        );
        // From now on nothing is asked.
        let again = decider.decide(&Question {
            id: 2,
            ..question()
        });
        assert!(
            matches!(again, Verdict::Deny { status: 503, .. }),
            "{again:?}"
        );
    }

    #[test]
    fn a_remote_decider_that_is_silent_refuses_after_its_timeout() {
        let (decider, _) = remote(json!({"t": "hello", "proto": 1, "timeoutMs": 200}), |_| {
            None
        })
        .unwrap();
        decider.serve(Box::new(|_, _| Ok(())));
        let started = std::time::Instant::now();
        let verdict = decider.decide(&question());
        assert!(
            matches!(verdict, Verdict::Deny { status: 503, .. }),
            "{verdict:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_hello_is_read_strictly() {
        for hello in [
            json!({"t": "verdict", "proto": 1}),
            json!({"t": "hello", "proto": 2}),
            json!({"t": "hello", "proto": 1, "allowedDomains": "a.example.com"}),
            json!({"t": "hello", "proto": 1, "unknown": true}),
            json!({"t": "hello", "proto": 1, "timeoutMs": 5}),
        ] {
            assert!(remote(hello.clone(), |_| None).is_err(), "{hello}");
        }
    }

    #[test]
    fn a_decider_sends_new_lists_while_the_run_goes_on() {
        // The decider replaces the lists, then answers.
        let (decider, _) = remote_frames(json!({"t": "hello", "proto": 1}), |message| {
            let id = message["id"].as_u64().unwrap();
            vec![
                json!({"t": "lists", "allowedDomains": ["b.example.com"],
                       "deniedDomains": ["x.example.com"]}),
                json!({"t": "lists", "allowedDomains": ["refused.example.com"]}),
                json!({"t": "verdict", "id": id, "action": "allow"}),
            ]
        })
        .unwrap();
        let applied = Arc::new(Mutex::new(Vec::new()));
        let seen = applied.clone();
        decider.serve(Box::new(move |allow, deny| {
            // Lists the proxy cannot take change nothing, and the decider
            // can go on.
            ensure!(
                !allow.is_some_and(|a| a.contains("refused.example.com")),
                "the proxy refused it"
            );
            seen.lock().unwrap().push((allow.cloned(), deny.cloned()));
            Ok(())
        }));
        // Frames are read in turn, so the lists are in place by the time
        // the verdict that follows them is.
        assert_eq!(decider.decide(&question()), Verdict::allow());
        assert_eq!(
            *applied.lock().unwrap(),
            [(
                Some(["b.example.com".to_owned()].into()),
                Some([("x.example.com".to_owned(), String::new())].into())
            )]
        );
    }
}
