//! What a host may be asked. For a host whose TLS the proxy opens, a profile
//! can list the requests it allows by method and path, so that a Git host
//! serves clones but takes no pushes, or an API answers reads only.
use wicket_net::HostRule;

/// `GET,HEAD /repos/*/git/**`: methods, then a path pattern. `*` stands for
/// any run of characters inside one segment, `**` for any number of whole
/// segments. The query string is not matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequestRule {
    // Empty means any method.
    methods: Vec<String>,
    path: Vec<Segment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Rest,
    Glob(String),
}

fn glob(pattern: &str, text: &str) -> bool {
    let Some((head, tail)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(rest) = text.strip_prefix(head) else {
        return false;
    };
    // The remaining pattern may start at any later position.
    (0..=rest.len())
        .filter(|at| rest.is_char_boundary(*at))
        .any(|at| glob(tail, &rest[at..]))
}

fn segments(pattern: &[Segment], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((Segment::Rest, rest)) => (0..=path.len()).any(|skip| segments(rest, &path[skip..])),
        Some((Segment::Glob(g), rest)) => path.split_first().is_some_and(|(first, others)| {
            // An empty segment is a trailing slash, which only an empty
            // pattern segment stands for.
            g.is_empty() == first.is_empty() && glob(g, first) && segments(rest, others)
        }),
    }
}

impl RequestRule {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (methods, path) = text.split_once(' ')?;
        let methods = if methods == "*" {
            Vec::new()
        } else {
            let list: Vec<String> = methods.split(',').map(str::to_owned).collect();
            let valid = list
                .iter()
                .all(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()));
            valid.then_some(list)?
        };
        let rest = path.strip_prefix('/')?;
        if path
            .bytes()
            .any(|b| b"?#%; ".contains(&b) || b == 0x5c || b.is_ascii_control())
        {
            return None;
        }
        let mut pattern = Vec::new();
        for (index, segment) in rest.split('/').enumerate() {
            let last = index + 1 == rest.split('/').count();
            pattern.push(match segment {
                "**" => Segment::Rest,
                "." | ".." => return None,
                // An empty segment is a trailing slash, and nothing else.
                "" if !last => return None,
                other if other.contains("**") => return None,
                other => Segment::Glob(other.to_owned()),
            });
        }
        Some(Self {
            methods,
            path: pattern,
        })
    }

    pub(crate) fn allows(&self, method: &str, path: &str) -> bool {
        let Some(rest) = path.strip_prefix('/') else {
            return false;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        (self.methods.is_empty() || self.methods.iter().any(|m| m == method))
            && segments(&self.path, &parts)
    }
}

/// Whether `text` is a request rule a profile may carry.
pub fn valid_request_rule(text: &str) -> bool {
    RequestRule::parse(text).is_some()
}

// A path that this proxy and any server read the same way. Dot segments,
// doubled or encoded separators and path parameters are where two parsers
// disagree, and a rule decided on one reading must not be served on another.
fn plain(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path.starts_with('/')
        && !path.bytes().any(|b| b == b'\\' || b == b';')
        && !["%2f", "%5c", "%2e", "%00", "%3b"]
            .iter()
            .any(|code| lower.contains(code))
        && path[1..]
            .split('/')
            .enumerate()
            .all(|(index, segment)| match segment {
                "." | ".." => false,
                "" => index + 1 == path[1..].split('/').count(),
                _ => true,
            })
}

/// The requests one set of hosts accepts.
pub(crate) struct Policy {
    pub(crate) hosts: HostRule,
    rules: Vec<RequestRule>,
    /// The built-in rule set of `read_only_domains`.
    pub(crate) read_only: bool,
}

impl Policy {
    pub(crate) fn read_only(hosts: HostRule) -> Self {
        Self {
            hosts,
            rules: vec![RequestRule {
                methods: ["GET", "HEAD", "OPTIONS"].map(String::from).into(),
                path: vec![Segment::Rest],
            }],
            read_only: true,
        }
    }

    pub(crate) fn rules(hosts: HostRule, allow: &[String]) -> Option<Self> {
        let rules = allow
            .iter()
            .map(|text| RequestRule::parse(text))
            .collect::<Option<Vec<_>>>()?;
        (!rules.is_empty()).then_some(Self {
            hosts,
            rules,
            read_only: false,
        })
    }

    /// `Err` carries the reason the request is refused.
    pub(crate) fn check(&self, method: &str, path: &str) -> Result<(), String> {
        if self.read_only {
            return if self.rules[0].methods.iter().any(|m| m == method) {
                Ok(())
            } else {
                Err(format!("is read-only; {method} is not allowed"))
            };
        }
        if !plain(path) {
            return Err(format!("takes plain paths only, not {path:?}"));
        }
        if self.rules.iter().any(|rule| rule.allows(method, path)) {
            Ok(())
        } else {
            Err(format!("does not allow {method} {path}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_match_methods_and_path_segments() {
        let rule = |text: &str| RequestRule::parse(text).unwrap();
        for (text, method, path, expected) in [
            ("GET /**", "GET", "/", true),
            ("GET /**", "GET", "/a/b/c", true),
            ("GET /**", "POST", "/a", false),
            ("* /status", "DELETE", "/status", true),
            ("* /status", "GET", "/status/", false),
            ("GET,HEAD /repos/*/info", "HEAD", "/repos/app/info", true),
            ("GET,HEAD /repos/*/info", "GET", "/repos/a/b/info", false),
            ("GET,HEAD /repos/*/info", "GET", "/repos//info", false),
            (
                "POST /**/git-upload-pack",
                "POST",
                "/dev/app.git/git-upload-pack",
                true,
            ),
            ("POST /**/git-upload-pack", "POST", "/git-upload-pack", true),
            (
                "POST /**/git-upload-pack",
                "POST",
                "/dev/app.git/git-receive-pack",
                false,
            ),
            (
                "POST /**/git-upload-pack",
                "POST",
                "/dev/app.git/git-upload-pack/x",
                false,
            ),
            ("GET /*.git/**", "GET", "/app.git/info/refs", true),
            ("GET /*.git/**", "GET", "/app.txt/info", false),
            ("GET /v*/items/*-draft", "GET", "/v2/items/42-draft", true),
            ("GET /a/**/z", "GET", "/a/z", true),
            ("GET /a/**/z", "GET", "/a/b/c/z", true),
            ("GET /dir/", "GET", "/dir/", true),
            ("GET /dir/", "GET", "/dir", false),
        ] {
            assert_eq!(
                rule(text).allows(method, path),
                expected,
                "{text} vs {method} {path}"
            );
        }
        for text in [
            "GET",
            "GET  /a",
            "get /a",
            "GET a",
            "GET /a?x=1",
            "GET /a/../b",
            "GET /a//b",
            "GET /a/**b",
            "GET /%61",
            "GET /a;b",
            "GET, /a",
            " /a",
            "GET /a b",
        ] {
            assert!(!valid_request_rule(text), "{text:?}");
        }
    }

    #[test]
    fn a_ruled_host_refuses_paths_two_parsers_could_read_differently() {
        let hosts = HostRule::parse("git.example.com").unwrap();
        let policy = Policy::rules(
            hosts.clone(),
            &["GET /**".to_owned(), "POST /**/git-upload-pack".to_owned()],
        )
        .unwrap();
        policy.check("GET", "/dev/app.git/info/refs").unwrap();
        policy
            .check("POST", "/dev/app.git/git-upload-pack")
            .unwrap();
        assert!(
            policy
                .check("POST", "/dev/app.git/git-receive-pack")
                .is_err()
        );
        for path in [
            "/dev/app.git/git-receive-pack/../git-upload-pack",
            "/dev/app.git/./git-upload-pack",
            "/dev//git-upload-pack",
            "/dev/app.git/git-receive-pack%2f..%2fgit-upload-pack",
            "/dev/app.git/git-receive-pack;/git-upload-pack",
            "/dev/app.git/%2e%2e/git-upload-pack",
            "/dev\\git-upload-pack",
        ] {
            let refused = policy.check("POST", path).unwrap_err();
            assert!(refused.contains("plain paths"), "{path}: {refused}");
        }
        assert!(Policy::rules(hosts.clone(), &[]).is_none());
        assert!(Policy::rules(hosts.clone(), &["GET nope".to_owned()]).is_none());
        // The read-only set looks at the method alone.
        let read_only = Policy::read_only(hosts);
        read_only.check("GET", "/a/../b").unwrap();
        assert!(
            read_only
                .check("POST", "/a")
                .unwrap_err()
                .contains("read-only")
        );
    }
}
