//! Headers the launcher sets or removes on requests to a host whose TLS it
//! opens, and headers it removes from that host's answers. A value may name
//! one of the profile's credentials as `{NAME}`. The header is then written
//! with that credential's stand-in, and the stand-in becomes the real value
//! where every other one does: in a request to the credential's own hosts,
//! over a connection the proxy verified. So a command can be signed in to a
//! host without holding even the stand-in in a place it chose.
use super::Rule;
use anyhow::{Context as _, Result, bail, ensure};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::{BTreeMap, BTreeSet};

/// What a profile says about the headers of one host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderEdits {
    /// Headers every request is given, replacing what the command sent.
    pub set: BTreeMap<String, String>,
    /// Headers taken out of every request.
    pub remove: BTreeSet<String>,
    /// Headers taken out of every answer.
    pub strip_response: BTreeSet<String>,
}

// Headers that say how a message is framed or where it goes. The proxy
// writes these itself, and a profile that changed one would change what the
// two ends take the message to be.
const FIXED: [&str; 12] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "expect",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
];

fn name(text: &str) -> Result<HeaderName> {
    let name = HeaderName::from_bytes(text.as_bytes())
        .ok()
        .with_context(|| format!("{text:?} is not a header name"))?;
    ensure!(
        !FIXED.contains(&name.as_str()),
        "the header {name} is the proxy's own to write"
    );
    Ok(name)
}

// The credentials a value names, as `{NAME}`.
fn named(value: &str) -> Result<Vec<&str>> {
    let mut names = Vec::new();
    let mut rest = value;
    while let Some(open) = rest.find(['{', '}']) {
        ensure!(
            rest[open..].starts_with('{'),
            "a closing brace without an opening one in {value:?}"
        );
        let Some(close) = rest[open..].find('}') else {
            bail!("an opening brace without a closing one in {value:?}")
        };
        let inside = &rest[open + 1..open + close];
        ensure!(
            !inside.is_empty()
                && inside
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "braces hold the name of a credential, as in \"Bearer {{API_TOKEN}}\": {value:?}"
        );
        names.push(inside);
        rest = &rest[open + close + 1..];
    }
    Ok(names)
}

impl HeaderEdits {
    /// The credentials the values name, each as often as it is named.
    pub fn credentials(&self) -> Vec<&str> {
        self.set
            .values()
            .flat_map(|value| named(value).unwrap_or_default())
            .collect()
    }

    /// Checks the form, and that each credential a value names is one of
    /// `credentials`.
    pub fn validate(&self, credentials: &BTreeSet<String>) -> Result<()> {
        ensure!(
            !(self.set.is_empty() && self.remove.is_empty() && self.strip_response.is_empty()),
            "name a header to set, to remove or to strip from answers"
        );
        ensure!(
            self.set.len() + self.remove.len() + self.strip_response.len() <= 64,
            "at most 64 headers for one host"
        );
        for (header, value) in &self.set {
            name(header)?;
            ensure!(
                !self
                    .remove
                    .iter()
                    .any(|removed| removed.eq_ignore_ascii_case(header)),
                "the header {header} is both set and removed"
            );
            for credential in named(value)? {
                ensure!(
                    credentials.contains(credential),
                    "the header {header} names {credential}, which is not one of the profile's credentials"
                );
            }
            // Checked with the names taken out: a stand-in is plain text.
            let plain = value.replace(['{', '}'], "");
            ensure!(
                HeaderValue::from_str(&plain).is_ok() && value.len() <= 4096,
                "the value of {header} is not one line of header text"
            );
        }
        for header in self.remove.iter().chain(&self.strip_response) {
            name(header)?;
        }
        Ok(())
    }
}

/// The edits of one host, ready to apply.
pub(crate) struct Edits {
    pub(crate) hosts: Rule,
    set: Vec<(HeaderName, HeaderValue)>,
    remove: Vec<HeaderName>,
    strip: Vec<HeaderName>,
}

impl Edits {
    /// `shown` is what the command holds for a credential, by its name.
    pub(crate) fn new(
        hosts: Rule,
        edits: &HeaderEdits,
        shown: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let mut set = Vec::new();
        for (header, value) in &edits.set {
            let mut written = value.clone();
            for credential in named(value)? {
                let stand_in = shown(credential).with_context(|| {
                    format!("the header {header} names {credential}, which is not a credential sent to this host")
                })?;
                written = written.replace(&format!("{{{credential}}}"), &stand_in);
            }
            let mut written = HeaderValue::from_str(&written)
                .ok()
                .with_context(|| format!("the value of {header} is not header text"))?;
            written.set_sensitive(true);
            set.push((name(header)?, written));
        }
        let names = |list: &BTreeSet<String>| {
            list.iter()
                .map(|header| name(header))
                .collect::<Result<Vec<_>>>()
        };
        Ok(Self {
            hosts,
            set,
            remove: names(&edits.remove)?,
            strip: names(&edits.strip_response)?,
        })
    }

    pub(crate) fn request(&self, headers: &mut HeaderMap) {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name.clone(), value.clone());
        }
    }

    pub(crate) fn answer(&self, headers: &mut HeaderMap) {
        for name in &self.strip {
            headers.remove(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edits(set: &[(&str, &str)], remove: &[&str], strip: &[&str]) -> HeaderEdits {
        let list = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        HeaderEdits {
            set: set
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            remove: list(remove),
            strip_response: list(strip),
        }
    }

    #[test]
    fn requests_and_answers_are_edited_by_name() {
        let profile = edits(
            &[
                ("Authorization", "Bearer {API_TOKEN}"),
                ("X-Team", "payments"),
            ],
            &["cookie"],
            &["Set-Cookie"],
        );
        let credentials = ["API_TOKEN".to_owned()].into();
        profile.validate(&credentials).unwrap();
        let shown = |name: &str| (name == "API_TOKEN").then(|| "fake_value_1".to_owned());
        let ready = Edits::new(Rule::parse("api.example.com").unwrap(), &profile, &shown).unwrap();
        let mut request = HeaderMap::new();
        request.insert("authorization", HeaderValue::from_static("Bearer mine"));
        request.insert("cookie", HeaderValue::from_static("a=b"));
        request.append("cookie", HeaderValue::from_static("c=d"));
        request.insert("accept", HeaderValue::from_static("*/*"));
        ready.request(&mut request);
        assert_eq!(request["authorization"], "Bearer fake_value_1");
        assert_eq!(request["x-team"], "payments");
        assert_eq!(request["accept"], "*/*");
        assert!(!request.contains_key("cookie"));
        let mut answer = HeaderMap::new();
        answer.insert("set-cookie", HeaderValue::from_static("s=1"));
        answer.insert("content-type", HeaderValue::from_static("text/plain"));
        ready.answer(&mut answer);
        assert!(!answer.contains_key("set-cookie"));
        assert_eq!(answer["content-type"], "text/plain");
    }

    #[test]
    fn a_profile_cannot_write_the_headers_that_frame_a_message() {
        let credentials = BTreeSet::new();
        for header in FIXED {
            assert!(
                edits(&[(header, "x")], &[], &[])
                    .validate(&credentials)
                    .is_err()
            );
            assert!(edits(&[], &[header], &[]).validate(&credentials).is_err());
            assert!(edits(&[], &[], &[header]).validate(&credentials).is_err());
        }
        assert!(
            edits(&[("Host", "other.example.com")], &[], &[])
                .validate(&credentials)
                .is_err()
        );
        assert!(
            edits(&[(":authority", "x")], &[], &[])
                .validate(&credentials)
                .is_err()
        );
        assert!(
            edits(&[("bad name", "x")], &[], &[])
                .validate(&credentials)
                .is_err()
        );
        assert!(
            edits(&[("x-a", "two\r\nlines")], &[], &[])
                .validate(&credentials)
                .is_err()
        );
        assert!(
            edits(&[("x-a", "v")], &["x-b"], &["x-a"])
                .validate(&credentials)
                .is_ok()
        );
        assert!(
            edits(&[("x-a", "v")], &["X-A"], &[])
                .validate(&credentials)
                .is_err()
        );
        assert!(edits(&[], &[], &[]).validate(&credentials).is_err());
    }

    #[test]
    fn a_value_names_only_credentials_the_profile_has() {
        let credentials: BTreeSet<String> = ["API_TOKEN".to_owned()].into();
        assert!(
            edits(&[("x-a", "{API_TOKEN}")], &[], &[])
                .validate(&credentials)
                .is_ok()
        );
        for value in [
            "{OTHER}",
            "{",
            "}",
            "{}",
            "{a b}",
            "a } b { c",
            "{API_TOKEN",
        ] {
            assert!(
                edits(&[("x-a", value)], &[], &[])
                    .validate(&credentials)
                    .is_err(),
                "{value}"
            );
        }
        // Known to the profile, and not sent to this host.
        let nothing = |_: &str| None;
        let profile = edits(&[("x-a", "{API_TOKEN}")], &[], &[]);
        assert!(Edits::new(Rule::parse("example.com").unwrap(), &profile, &nothing).is_err());
    }
}
