//! Which hosts a run may reach by name: the names it may, the names it may
//! not, and the answers to what was asked about. The lists can be replaced
//! while the command runs, and the next connection is held to the new ones.
use super::Rule;
use anyhow::{Context as _, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};
use wicket_net::permitted;

/// Asked about a host that no list decides. It is called outside the
/// proxy's own threads and may take as long as a person does.
pub type Ask = Arc<dyn Fn(&str, u16) -> Answer + Send + Sync>;

/// What was said about one host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Reach it for the rest of this run.
    Allow,
    /// Do not, and why, when a reason was given.
    Deny(Option<String>),
}

/// How many hosts one run may ask about. A command that names host after
/// host would otherwise wear down whoever answers.
const QUESTIONS: usize = 32;
/// How long a reason may be. It is repeated to the command and in the record.
const REASON_LIMIT: usize = 300;

/// A reason as it is repeated: one line of printable text.
pub(crate) fn reason(text: &str) -> String {
    let mut line = String::new();
    for word in text.split(|c: char| c.is_control() || c.is_whitespace()) {
        if word.is_empty() {
            continue;
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    match line.char_indices().nth(REASON_LIMIT) {
        Some((cut, _)) => line[..cut].to_owned(),
        None => line,
    }
}

// One entry of a deny list. `host` is a name as an allow list spells it;
// without one the entry covers every host. Without a port it covers every
// port, where an allow entry would stand for the usual one: a refusal is
// wide and a grant is narrow.
#[derive(Clone)]
struct Denied {
    host: Option<Rule>,
    port: Option<u16>,
    reason: String,
}

impl Denied {
    fn parse(entry: &str, why: &str) -> Option<Self> {
        let reason = reason(why);
        let everything = |port| Self {
            host: None,
            port,
            reason: reason.clone(),
        };
        if entry == "*" {
            return Some(everything(None));
        }
        if let Some(port) = entry.strip_prefix("*:") {
            let valid = !port.starts_with('0') && port.bytes().all(|b| b.is_ascii_digit());
            return port
                .parse::<u16>()
                .ok()
                .filter(|_| valid)
                .map(|port| everything(Some(port)));
        }
        Some(Self {
            host: Some(Rule::parse(entry)?),
            port: None,
            reason,
        })
    }

    fn covers(&self, host: &str, port: u16) -> bool {
        match &self.host {
            // Its own port, or any when it names none.
            Some(rule) => rule.matches(host, port, port),
            None => self.port.is_none_or(|only| only == port),
        }
    }
}

/// Whether `entry` can stand in a deny list: a host as in an allow list,
/// `*` for every host, or `*:port`.
pub fn valid_deny_entry(entry: &str) -> bool {
    Denied::parse(entry, "").is_some()
}

/// The names a run may and may not reach.
#[derive(Default)]
pub(crate) struct Lists {
    allow: Vec<Rule>,
    deny: Vec<Denied>,
}

impl Lists {
    pub(crate) fn parse(allow: &BTreeSet<String>, deny: &BTreeMap<String, String>) -> Result<Self> {
        Ok(Self {
            allow: super::rules(allow)?,
            deny: deny
                .iter()
                .map(|(entry, why)| {
                    Denied::parse(entry, why)
                        .with_context(|| format!("invalid deny_domains entry {entry:?}"))
                })
                .collect::<Result<_>>()?,
        })
    }

    /// Why this host is refused whatever else names it. An entry without a
    /// reason gives an empty one.
    pub(crate) fn denied(&self, host: &str, port: u16) -> Option<&str> {
        self.deny
            .iter()
            .find(|entry| entry.covers(host, port))
            .map(|entry| entry.reason.as_str())
    }

    pub(crate) fn allowed(&self, host: &str, port: u16, default_port: u16) -> bool {
        permitted(&self.allow, host, port, default_port)
    }

    /// These lists with one or both replaced.
    pub(crate) fn replaced(
        &self,
        allow: Option<&BTreeSet<String>>,
        deny: Option<&BTreeMap<String, String>>,
    ) -> Result<Self> {
        let empty = (BTreeSet::new(), BTreeMap::new());
        let new = Self::parse(allow.unwrap_or(&empty.0), deny.unwrap_or(&empty.1))?;
        Ok(Self {
            allow: match allow {
                Some(_) => new.allow,
                None => self.allow.clone(),
            },
            deny: match deny {
                Some(_) => new.deny,
                None => self.deny.clone(),
            },
        })
    }
}

/// The answers of one run, each host asked about once.
#[derive(Default)]
pub(crate) struct Asked {
    answers: HashMap<(String, u16), Answer>,
}

impl Asked {
    pub(crate) fn known(&self, host: &str, port: u16) -> Option<&Answer> {
        self.answers.get(&(host.to_owned(), port))
    }

    /// Whether one more host may be asked about.
    pub(crate) fn may_ask(&self) -> bool {
        self.answers.len() < QUESTIONS
    }

    pub(crate) fn keep(&mut self, host: &str, port: u16, answer: Answer) {
        self.answers.insert((host.to_owned(), port), answer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(allow: &[&str], deny: &[(&str, &str)]) -> Lists {
        Lists::parse(
            &allow.iter().map(|entry| (*entry).to_owned()).collect(),
            &deny
                .iter()
                .map(|(entry, why)| ((*entry).to_owned(), (*why).to_owned()))
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn a_refusal_covers_every_port_unless_it_names_one() {
        let lists = lists(
            &["*.example.com", "example.com:22"],
            &[
                ("files.example.com", "use the archive"),
                ("*.ads.example.net", ""),
                ("example.org:8443", "the admin port"),
                ("*:25", "no mail from here"),
            ],
        );
        assert_eq!(
            lists.denied("files.example.com", 443),
            Some("use the archive")
        );
        assert_eq!(
            lists.denied("files.example.com", 8080),
            Some("use the archive")
        );
        assert_eq!(lists.denied("api.example.com", 443), None);
        assert_eq!(lists.denied("a.ads.example.net", 80), Some(""));
        // A pattern over subdomains leaves the name itself alone.
        assert_eq!(lists.denied("ads.example.net", 80), None);
        assert_eq!(lists.denied("example.org", 8443), Some("the admin port"));
        assert_eq!(lists.denied("example.org", 443), None);
        assert_eq!(
            lists.denied("smtp.example.com", 25),
            Some("no mail from here")
        );
        // An allow entry without a port stands for the usual one only.
        assert!(lists.allowed("api.example.com", 443, 443));
        assert!(!lists.allowed("api.example.com", 22, 443));
        assert!(lists.allowed("example.com", 22, 443));
    }

    #[test]
    fn everything_can_be_refused_at_once() {
        let lists = lists(&["example.com"], &[("*", "this run stays offline")]);
        assert_eq!(
            lists.denied("example.com", 443),
            Some("this run stays offline")
        );
    }

    #[test]
    fn entries_are_checked_for_form() {
        for good in [
            "example.com",
            "*.example.com",
            "example.com:22",
            "*",
            "*:22",
        ] {
            assert!(valid_deny_entry(good), "{good}");
        }
        for bad in [
            "",
            "com",
            "*.com",
            "10.0.0.1",
            "*:0",
            "*:022",
            "*:port",
            "*:70000",
            "**",
            "Example.com",
        ] {
            assert!(!valid_deny_entry(bad), "{bad}");
        }
        assert!(
            Lists::parse(
                &BTreeSet::new(),
                &[("*.com".to_owned(), String::new())].into()
            )
            .is_err()
        );
    }

    #[test]
    fn a_reason_is_one_printable_line() {
        assert_eq!(
            reason("  use\r\nthe \tmirror\u{0}\u{1b}[31m at mirror.example  "),
            "use the mirror [31m at mirror.example"
        );
        assert_eq!(reason(&"x".repeat(1000)).len(), REASON_LIMIT);
        assert_eq!(reason(&"я".repeat(1000)).chars().count(), REASON_LIMIT);
    }

    #[test]
    fn a_run_asks_about_a_limited_number_of_hosts() {
        let mut asked = Asked::default();
        for index in 0..QUESTIONS {
            assert!(asked.may_ask());
            asked.keep(&format!("h{index}.example.com"), 443, Answer::Deny(None));
        }
        assert!(!asked.may_ask());
        assert_eq!(
            asked.known("h0.example.com", 443),
            Some(&Answer::Deny(None))
        );
        assert_eq!(asked.known("h0.example.com", 80), None);
    }
}
