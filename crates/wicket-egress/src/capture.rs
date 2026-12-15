//! Tokens a server hands out while the run lasts.
//!
//! A masked credential is known before the command starts. An OAuth access
//! token is not: the command asks a token endpoint for it, and the answer
//! would put a working credential into the sandbox. For a host the profile
//! names as an issuer, the proxy reads such answers, keeps each token it
//! finds, and gives the command a stand-in in its place. From then on the
//! stand-in is replaced like any other, in requests to the hosts the profile
//! lists for that issuer and to the issuer itself.
//!
//! Only answers the proxy can read are changed: JSON objects and form-encoded
//! bodies, by field name. A token inside anything else passes as it is.
use crate::policy::RequestRule;
use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use wicket_net::{HostRule as Rule, permitted};

/// Fields that hold a credential in an OAuth token response.
const FIELDS: [&str; 2] = ["access_token", "refresh_token"];
/// Tokens remembered at once. The oldest make room for new ones.
const LIMIT: usize = 512;
/// A server's clock and its notion of "expired" are not this machine's.
const GRACE: Duration = Duration::from_secs(300);

/// A host whose answers hold tokens.
pub(crate) struct Issuer {
    pub(crate) host: Rule,
    // The paths that answer with tokens. Empty: any path.
    paths: Vec<RequestRule>,
    fields: Vec<String>,
    // Where a token of this issuer may be sent, the issuer included.
    audience: Arc<Vec<Rule>>,
}

impl Issuer {
    /// `None` when a path pattern or field name is malformed.
    pub(crate) fn new(
        host: Rule,
        paths: &[String],
        fields: &[String],
        audience: Vec<Rule>,
    ) -> Option<Self> {
        let paths = paths
            .iter()
            .map(|path| RequestRule::parse(&format!("* {path}")))
            .collect::<Option<Vec<_>>>()?;
        let named = |field: &String| {
            !field.is_empty()
                && field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        let fields: Vec<String> = match fields {
            [] => FIELDS.map(String::from).into(),
            given => given.to_vec(),
        };
        fields.iter().all(named).then(|| Self {
            host,
            paths,
            fields,
            audience: Arc::new(audience),
        })
    }

    /// Whether a response to a request for `path` may hold tokens.
    pub(crate) fn answers(&self, path: &str) -> bool {
        self.paths.is_empty() || self.paths.iter().any(|rule| rule.allows("GET", path))
    }

    /// Whether this issuer's tokens may be sent to `host`.
    pub(crate) fn sends_to(&self, host: &str, port: u16) -> bool {
        self.host.matches(host, port, 443) || permitted(&self.audience, host, port, 443)
    }
}

struct Token {
    stand_in: String,
    real: String,
    issuer: Rule,
    audience: Arc<Vec<Rule>>,
    expires: Option<Instant>,
}

/// The tokens issued so far in this run.
#[derive(Default)]
pub(crate) struct Issued(Mutex<Vec<Token>>);

impl Issued {
    fn tokens(&self) -> std::sync::MutexGuard<'_, Vec<Token>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stand-in and real value of every live token that may go to `host`.
    pub(crate) fn pairs(&self, host: &str, port: u16) -> Vec<(Vec<u8>, Vec<u8>)> {
        let now = Instant::now();
        let mut tokens = self.tokens();
        tokens.retain(|token| token.expires.is_none_or(|at| at > now));
        tokens
            .iter()
            .filter(|token| {
                token.issuer.matches(host, port, 443) || permitted(&token.audience, host, port, 443)
            })
            .map(|token| {
                (
                    token.stand_in.clone().into_bytes(),
                    token.real.clone().into_bytes(),
                )
            })
            .collect()
    }

    // The stand-in for `real`: the one it already has, or a new one.
    fn stand_in(
        &self,
        issuer: &Issuer,
        real: &str,
        lifetime: Option<Duration>,
        mint: &dyn Fn() -> Option<String>,
    ) -> Option<String> {
        // The issuer writes the lifetime. One too long to count from now
        // is no end at all, rather than a panic.
        let expires =
            lifetime.and_then(|lifetime| Instant::now().checked_add(lifetime)?.checked_add(GRACE));
        let mut tokens = self.tokens();
        let same = |token: &&mut Token| {
            token.real == real && Arc::ptr_eq(&token.audience, &issuer.audience)
        };
        if let Some(known) = tokens.iter_mut().find(same) {
            // Issued again: it lives as long as the newest answer says.
            known.expires = expires;
            return Some(known.stand_in.clone());
        }
        if tokens.len() >= LIMIT {
            tokens.remove(0);
        }
        let stand_in = mint()?;
        tokens.push(Token {
            stand_in: stand_in.clone(),
            real: real.to_owned(),
            issuer: issuer.host.clone(),
            audience: issuer.audience.clone(),
            expires,
        });
        Some(stand_in)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.tokens().len()
    }
}

fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                out.push(u8::from_str_radix(text.get(at + 1..at + 3)?, 16).ok()?);
                at += 2;
            }
            other => out.push(other),
        }
        at += 1;
    }
    String::from_utf8(out).ok()
}

// A JSON object: `{"access_token": "...", "expires_in": 3600, ...}`.
fn json(
    body: &[u8],
    issuer: &Issuer,
    issued: &Issued,
    mint: &dyn Fn() -> Option<String>,
) -> Option<Vec<u8>> {
    let mut value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object_mut()?;
    let lifetime = object.get("expires_in").and_then(|seconds| match seconds {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    });
    let mut changed = false;
    for field in &issuer.fields {
        let Some(serde_json::Value::String(real)) = object.get(field.as_str()) else {
            continue;
        };
        if real.is_empty() {
            continue;
        }
        // Only the access token ends when the answer says so.
        let lifetime = (field == "access_token")
            .then_some(lifetime)
            .flatten()
            .map(Duration::from_secs);
        let stand_in = issued.stand_in(issuer, real, lifetime, mint)?;
        object.insert(field.clone(), serde_json::Value::String(stand_in));
        changed = true;
    }
    changed.then(|| serde_json::to_vec(&value).ok()).flatten()
}

// `access_token=...&token_type=bearer`, as some issuers answer by default.
fn form(
    body: &[u8],
    issuer: &Issuer,
    issued: &Issued,
    mint: &dyn Fn() -> Option<String>,
) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(body).ok()?;
    let pairs: Vec<(&str, &str)> = text
        .trim_end()
        .split('&')
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .collect();
    let lifetime = pairs
        .iter()
        .find(|(name, _)| *name == "expires_in")
        .and_then(|(_, seconds)| seconds.parse().ok());
    let mut changed = false;
    let mut out = Vec::with_capacity(pairs.len());
    for (name, value) in pairs {
        let field = decode(name).filter(|field| issuer.fields.contains(field));
        let real = field
            .as_ref()
            .and_then(|_| decode(value))
            .filter(|real| !real.is_empty());
        match (field, real) {
            (Some(field), Some(real)) => {
                let lifetime = (field == "access_token")
                    .then_some(lifetime)
                    .flatten()
                    .map(Duration::from_secs);
                let stand_in = issued.stand_in(issuer, &real, lifetime, mint)?;
                out.push(format!("{name}={stand_in}"));
                changed = true;
            }
            _ => out.push(format!("{name}={value}")),
        }
    }
    changed.then(|| out.join("&").into_bytes())
}

/// The response body with each token replaced by a stand-in, or `None` when
/// it holds none this module can see. `mint` makes a new stand-in.
pub(crate) fn rewrite(
    body: &[u8],
    content_type: Option<&str>,
    issuer: &Issuer,
    issued: &Issued,
    mint: &dyn Fn() -> Option<String>,
) -> Option<Vec<u8>> {
    let kind = content_type
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if kind == "application/x-www-form-urlencoded" {
        return form(body, issuer, issued, mint);
    }
    // Issuers are not careful about the type they declare for JSON.
    json(body, issuer, issued, mint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    fn issuer(paths: &[&str], fields: &[&str]) -> Issuer {
        let list =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() };
        Issuer::new(
            Rule::parse("login.example.com").unwrap(),
            &list(paths),
            &list(fields),
            vec![Rule::parse("api.example.com").unwrap()],
        )
        .unwrap()
    }

    fn counter() -> impl Fn() -> Option<String> {
        let next = AtomicUsize::new(0);
        move || Some(format!("fake_value_{}", next.fetch_add(1, SeqCst)))
    }

    #[test]
    fn tokens_in_a_json_answer_become_stand_ins_bound_to_the_issuers_hosts() {
        let (issuer, issued, mint) = (issuer(&[], &[]), Issued::default(), counter());
        let body = br#"{"access_token":"real-access","refresh_token":"real-refresh","token_type":"Bearer","expires_in":3600,"id_token":"a.b.c","scope":"read"}"#;
        let out = rewrite(
            body,
            Some("application/json; charset=utf-8"),
            &issuer,
            &issued,
            &mint,
        )
        .unwrap();
        let seen: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(seen["access_token"], "fake_value_0");
        assert_eq!(seen["refresh_token"], "fake_value_1");
        // Everything else is as the issuer sent it.
        assert_eq!(seen["id_token"], "a.b.c");
        assert_eq!(
            (seen["expires_in"].as_u64(), seen["scope"].as_str()),
            (Some(3600), Some("read"))
        );
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("real-access") && !text.contains("real-refresh"));

        let pair = |fake: &str, real: &str| (fake.as_bytes().to_vec(), real.as_bytes().to_vec());
        let both = vec![
            pair("fake_value_0", "real-access"),
            pair("fake_value_1", "real-refresh"),
        ];
        assert_eq!(issued.pairs("api.example.com", 443), both);
        // A refresh goes back to the issuer.
        assert_eq!(issued.pairs("login.example.com", 443), both);
        assert!(issued.pairs("other.example.com", 443).is_empty());
        assert!(issued.pairs("api.example.com", 8443).is_empty());

        // The same token again keeps its stand-in.
        let again = rewrite(
            br#"{"access_token":"real-access"}"#,
            None,
            &issuer,
            &issued,
            &mint,
        )
        .unwrap();
        assert_eq!(again, br#"{"access_token":"fake_value_0"}"#);
        assert_eq!(issued.len(), 2);
    }

    #[test]
    fn a_form_encoded_answer_is_read_too_and_other_bodies_are_left_alone() {
        let (issuer, issued, mint) = (issuer(&[], &[]), Issued::default(), counter());
        let form = b"access_token=gho_real%2Btoken&scope=repo&token_type=bearer\n";
        let out = rewrite(
            form,
            Some("application/x-www-form-urlencoded"),
            &issuer,
            &issued,
            &mint,
        );
        assert_eq!(
            out.unwrap(),
            b"access_token=fake_value_0&scope=repo&token_type=bearer"
        );
        assert_eq!(
            issued.pairs("api.example.com", 443),
            [(b"fake_value_0".to_vec(), b"gho_real+token".to_vec())]
        );
        for (body, kind) in [
            (&b"<html>access_token</html>"[..], Some("text/html")),
            (b"[\"access_token\"]", Some("application/json")),
            (b"{\"access_token\":17}", Some("application/json")),
            (b"{\"access_token\":\"\"}", Some("application/json")),
            (b"{\"error\":\"invalid_client\"}", Some("application/json")),
            (b"scope=repo", Some("application/x-www-form-urlencoded")),
            (b"", None),
        ] {
            assert!(
                rewrite(body, kind, &issuer, &issued, &mint).is_none(),
                "{body:?}"
            );
        }
        assert_eq!(issued.len(), 1);
    }

    #[test]
    fn paths_and_fields_narrow_what_is_read_and_tokens_end_with_their_lifetime() {
        let narrow = issuer(&["/oauth/token", "/realms/*/token"], &["id_token"]);
        assert!(narrow.answers("/oauth/token") && narrow.answers("/realms/dev/token"));
        assert!(!narrow.answers("/oauth/authorize") && !narrow.answers("/"));
        assert!(issuer(&[], &[]).answers("/anything/at/all"));
        assert!(
            narrow.sends_to("login.example.com", 443) && narrow.sends_to("api.example.com", 443)
        );
        assert!(!narrow.sends_to("elsewhere.example.com", 443));
        let (issued, mint) = (Issued::default(), counter());
        let body = br#"{"access_token":"real-access","id_token":"real-id"}"#;
        let out = rewrite(body, None, &narrow, &issued, &mint).unwrap();
        assert_eq!(
            out,
            br#"{"access_token":"real-access","id_token":"fake_value_0"}"#
        );

        for broken in [vec!["no-slash".to_owned()], vec!["/a b".to_owned()]] {
            let host = Rule::parse("login.example.com").unwrap();
            assert!(
                Issuer::new(host, &broken, &[], Vec::new()).is_none(),
                "{broken:?}"
            );
        }
        let host = Rule::parse("login.example.com").unwrap();
        assert!(Issuer::new(host, &[], &["bad field".to_owned()], Vec::new()).is_none());

        // An access token is forgotten once it can no longer work.
        let (issuer, issued) = (issuer(&[], &[]), Issued::default());
        issued
            .stand_in(&issuer, "short", Some(Duration::ZERO), &mint)
            .unwrap();
        issued.stand_in(&issuer, "lasting", None, &mint).unwrap();
        issued.tokens()[0].expires = Some(Instant::now() - Duration::from_secs(1));
        let left = issued.pairs("api.example.com", 443);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].1, b"lasting");
    }

    #[test]
    fn a_lifetime_too_long_to_count_leaves_the_token_without_an_end() {
        let (issuer, issued, mint) = (issuer(&[], &[]), Issued::default(), counter());
        let json = br#"{"access_token":"real-access","expires_in":18446744073709551615}"#;
        assert_eq!(
            rewrite(json, None, &issuer, &issued, &mint).unwrap(),
            br#"{"access_token":"fake_value_0","expires_in":18446744073709551615}"#
        );
        let form = b"access_token=real-form&expires_in=18446744073709551615";
        let kind = Some("application/x-www-form-urlencoded");
        assert!(rewrite(form, kind, &issuer, &issued, &mint).is_some());
        assert_eq!(issued.pairs("api.example.com", 443).len(), 2);
        assert!(issued.tokens().iter().all(|token| token.expires.is_none()));
    }
}
