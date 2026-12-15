//! The parsers that read what a sandboxed command or a server sends, opened
//! to the fuzz targets in `fuzz/`. This is not an API: each item is a thin
//! wrapper over a private one and changes with it.
use crate::{HeaderEdits, Mask, capture, edits, lists, policy, shape};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use wicket_net::HostRule;

pub use crate::sigv4::fuzzing::{canonical, claim, resign, sign};
pub use hyper::{
    HeaderMap, Uri,
    header::{HeaderName, HeaderValue},
};

/// A host in its canonical spelling, and a port.
pub type Destination = (String, u16);
/// Values to find, each with what takes its place.
pub type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// What the proxy reads of a connection's first request head: the `CONNECT` destination and the login.
pub fn first(head: &[u8]) -> Option<(Option<Destination>, Option<String>)> {
    crate::first(head).map(|first| (first.connect, first.login))
}

/// `host` or `host:port`, with the host in its canonical spelling.
pub fn authority(text: &str, default: u16) -> Option<Destination> {
    crate::authority(text, default)
}

/// The host and port a plain HTTP request names in its request line.
pub fn plain_target(uri: &Uri) -> Option<Destination> {
    crate::plain_target(uri)
}

/// One step of the streaming substitution: what goes out now, and what is held back.
pub fn substitute(input: &[u8], pairs: &[(Vec<u8>, Vec<u8>)], last: bool) -> (Vec<u8>, Vec<u8>) {
    crate::substitute(input, pairs, last)
}

/// Every complete stand-in in a whole input replaced at once.
pub fn replace_all(input: &[u8], pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    crate::replace_all(input, pairs)
}

/// Whether a request rule allows `method path`, or `None` when the rule is malformed.
pub fn request_rule(rule: &str, method: &str, path: &str) -> Option<bool> {
    policy::RequestRule::parse(rule).map(|rule| rule.allows(method, path))
}

/// What hosts with these request rules answer to `method path`, or `None` when a rule is malformed.
pub fn request_policy(
    hosts: HostRule,
    rules: &[String],
    method: &str,
    path: &str,
) -> Option<Result<(), String>> {
    policy::Policy::rules(hosts, rules).map(|policy| policy.check(method, path))
}

/// A refusal's reason as the command is told it.
pub fn reason(text: &str) -> String {
    lists::reason(text)
}

/// What these lists say of `host:port`: the reason it is refused, and whether it is allowed.
pub fn lists(
    allow: &BTreeSet<String>,
    deny: &BTreeMap<String, String>,
    host: &str,
    port: u16,
    default_port: u16,
) -> Result<(Option<String>, bool)> {
    let lists = lists::Lists::parse(allow, deny)?;
    let denied = lists.denied(host, port).map(str::to_owned);
    Ok((denied, lists.allowed(host, port, default_port)))
}

/// What the command is shown for `real`, each stand-in with its real part, and the stand-ins alone.
pub fn mask(
    mask: Option<&Mask>,
    real: &str,
    mint: &dyn Fn(usize) -> Result<String>,
) -> Result<(String, Pairs, Vec<String>)> {
    let (shape, shown) = shape::Shape::new(mask, real, mint)?;
    let pairs = shape.pairs(&shown, real).map_err(anyhow::Error::msg)?;
    let stand_ins = shape
        .stand_ins(&shown)
        .into_iter()
        .map(str::to_owned)
        .collect();
    Ok((shown, pairs, stand_ins))
}

/// A token issuer and the tokens it has issued in one run.
pub struct TokenIssuer {
    issuer: capture::Issuer,
    issued: capture::Issued,
}

impl TokenIssuer {
    /// `None` when a path pattern or a field name is malformed.
    pub fn new(
        host: HostRule,
        paths: &[String],
        fields: &[String],
        audience: Vec<HostRule>,
    ) -> Option<Self> {
        let issuer = capture::Issuer::new(host, paths, fields, audience)?;
        Some(Self {
            issuer,
            issued: capture::Issued::default(),
        })
    }

    /// The answer with each token replaced by a stand-in, or `None` when it holds none.
    pub fn rewrite(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        mint: &dyn Fn() -> Option<String>,
    ) -> Option<Vec<u8>> {
        capture::rewrite(body, content_type, &self.issuer, &self.issued, mint)
    }

    /// Stand-in and real value of each live token that may go to `host:port`.
    pub fn pairs(&self, host: &str, port: u16) -> Pairs {
        self.issued.pairs(host, port)
    }
}

/// Applies a host's header edits to a request and to its answer.
pub fn edit_headers(
    hosts: HostRule,
    profile: &HeaderEdits,
    shown: &dyn Fn(&str) -> Option<String>,
    request: &mut HeaderMap,
    answer: &mut HeaderMap,
) -> Result<()> {
    let ready = edits::Edits::new(hosts, profile, shown)?;
    ready.request(request);
    ready.answer(answer);
    Ok(())
}

/// A frame from a decider read as a verdict: its id and verdict, or why it breaks the protocol.
pub fn decider_verdict(body: &[u8]) -> Result<(u64, crate::Verdict)> {
    crate::decider::verdict_frame(body)
}

/// A decider's hello, read from one frame's JSON.
pub fn decider_hello(body: &[u8]) -> Result<crate::Hello> {
    match serde_json::from_slice(body)? {
        serde_json::Value::Object(object) => crate::decider::hello(object),
        _ => anyhow::bail!("not an object"),
    }
}

/// Why a verdict on `question` cannot be carried out, if it cannot.
pub fn decider_invalid(
    verdict: &crate::Verdict,
    question: &crate::Question,
    after_body: bool,
) -> Option<String> {
    crate::decider::invalid(verdict, question, after_body)
}

/// Carry out an allowance on a request's headers, as the proxy does.
pub fn decider_apply(
    headers: &mut HeaderMap,
    allowance: &crate::Allowance,
    secure: bool,
) -> Result<(), String> {
    crate::decider::apply(headers, allowance, secure)
}
