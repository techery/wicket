//! Exact SemVer 2.0.0 versions, as lockfiles pin them and Corepack installs
//! them. Parsing and ordering follow the `semver` crate, which this replaces,
//! so a version accepted or picked before is accepted or picked now.
use std::{cmp::Ordering, fmt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    // Empty when the version has none. Each is kept as written: parsing
    // admits a single spelling, so comparing and printing the text is
    // comparing and printing the identifiers.
    pre: String,
    build: String,
}

/// Why a string is not an exact version.
#[derive(Debug)]
pub struct Error(&'static str);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Error {}

impl Version {
    /// `major.minor.patch`, then an optional `-` and pre-release
    /// identifiers, then an optional `+` and build identifiers. Nothing
    /// around it, not even a space.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let (rest, build) = match text.split_once('+') {
            Some((rest, build)) => (rest, identifiers(build)?),
            None => (text, ""),
        };
        let (core, pre) = match rest.split_once('-') {
            Some((core, pre)) => (core, identifiers(pre)?),
            None => (rest, ""),
        };
        // A pre-release number is compared by value, so it has one spelling.
        if pre
            .split('.')
            .any(|part| number(part) && part.len() > 1 && part.starts_with('0'))
        {
            return Err(Error("a numeric pre-release identifier has a leading zero"));
        }
        let mut parts = core.split('.');
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error("expected major.minor.patch"));
        };
        Ok(Self {
            major: component(major)?,
            minor: component(minor)?,
            patch: component(patch)?,
            pre: pre.to_owned(),
            build: build.to_owned(),
        })
    }
}

fn number(part: &str) -> bool {
    part.bytes().all(|b| b.is_ascii_digit())
}

fn component(part: &str) -> Result<u64, Error> {
    if part.is_empty() || !number(part) {
        return Err(Error("expected major.minor.patch"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(Error("a version number has a leading zero"));
    }
    part.parse()
        .map_err(|_| Error("a version number exceeds 18446744073709551615"))
}

// Dot-separated, none of them empty, of ASCII letters, digits and hyphens.
fn identifiers(list: &str) -> Result<&str, Error> {
    if list.split('.').all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        Ok(list)
    } else {
        Err(Error(
            "a pre-release or build identifier is empty or has a character other than a letter, digit or hyphen",
        ))
    }
}

impl std::str::FromStr for Version {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::parse(text)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre)?;
        }
        if !self.build.is_empty() {
            write!(f, "+{}", self.build)?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| precedence(&self.pre, &other.pre))
            .then_with(|| tiebreak(&self.build, &other.build))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// The spec's precedence: a release ranks above its pre-releases, which
// compare identifier by identifier.
fn precedence(left: &str, right: &str) -> Ordering {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        // Without leading zeros, the longer number is the larger one.
        (false, false) => by_identifier(left, right, |a, b| {
            a.len().cmp(&b.len()).then_with(|| a.cmp(b))
        }),
    }
}

// The spec leaves build metadata out of precedence, but `semver` orders by
// it last, so that versions which differ only there are not equal. Its
// numbers may have leading zeros: they compare by value, and the longer
// spelling of one value ranks higher. An absent build ranks lowest.
fn tiebreak(left: &str, right: &str) -> Ordering {
    by_identifier(left, right, |a, b| {
        let (a_value, b_value) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
        a_value
            .len()
            .cmp(&b_value.len())
            .then_with(|| a_value.cmp(b_value))
            .then_with(|| a.len().cmp(&b.len()))
    })
}

// Numbers rank below words, which compare in ASCII order. When one list runs
// out first and all before were equal, the longer list ranks higher.
fn by_identifier(left: &str, right: &str, numbers: impl Fn(&str, &str) -> Ordering) -> Ordering {
    let mut right = right.split('.');
    for a in left.split('.') {
        let Some(b) = right.next() else {
            return Ordering::Greater;
        };
        let order = match (number(a), number(b)) {
            (true, true) => numbers(a, b),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => a.cmp(b),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    match right.next() {
        Some(_) => Ordering::Less,
        None => Ordering::Equal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The tables hold semver 1.0.28's own answers, taken from the crate
    // before this module replaced it.

    #[test]
    fn accepts_what_semver_accepts_and_prints_it_as_written() {
        for text in [
            "0.0.0",
            "1.2.3",
            "10.20.30",
            "4.9.2",
            "12.0.0",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-0.3.7",
            "1.0.0-x.7.z.92",
            "1.0.0-x-y-z.--",
            "1.0.0-0",
            "1.0.0--",
            "1.0.0--0",
            "1.0.0-0a",
            "1.0.0-00a",
            "1.0.0-0A.is.legal",
            "1.0.0-alpha0.valid",
            "1.0.0-alpha.0valid",
            "1.0.0+20130313144700",
            "1.0.0+001",
            "1.0.0+0.0.0",
            "1.0.0-alpha+001",
            "1.0.0-beta+exp.sha.5114f85",
            "1.0.0+21AF26D3----117B344092BD",
            "1.1.2-prerelease+meta",
            "1.1.2+meta-valid",
            "1.0.0-rc.1+build.1",
            "10.2.3-DEV-SNAPSHOT",
            "1.0.0-alpha-a.b-c-somethinglong+build.1-aef.1-its-okay",
            "1.2.3----RC-SNAPSHOT.12.9.1--.12+788",
            "1.0.0+0.build.1-rc.10000aaa-kk-0.1",
            "18446744073709551615.18446744073709551615.18446744073709551615",
        ] {
            let version = Version::parse(text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
            assert_eq!(version.to_string(), text);
        }
        let version = Version::parse("4.9.2-rc.1+b").unwrap();
        assert_eq!((version.major, version.minor, version.patch), (4, 9, 2));
    }

    #[test]
    fn rejects_what_semver_rejects() {
        for text in [
            "",
            " ",
            "1",
            "1.2",
            "1.2.3.4",
            "1..3",
            ".1.2",
            "1.2.",
            "01.1.1",
            "1.01.1",
            "1.1.01",
            "00.0.0",
            "0.0.00",
            "18446744073709551616.0.0",
            "0.18446744073709551616.0",
            "0.0.18446744073709551616",
            "v1.2.3",
            "=1.2.3",
            "^1.2.3",
            "1.2.x",
            "4.x",
            "latest",
            " 1.2.3",
            "1.2.3 ",
            "1.2.3\n",
            "1.2.3a",
            "1.2.3_4",
            "1-2.3.4",
            "+1.2.3",
            "１.2.3",
            "1.0.0-",
            "1.0.0+",
            "1.0.0-+",
            "1.0.0-+build",
            "1.0.0-.a",
            "1.0.0-a.",
            "1.0.0-alpha..1",
            "1.0.0+.a",
            "1.0.0+a.",
            "1.0.0+a..b",
            "1.2.3-0123",
            "1.2.3-00",
            "1.2.3-alpha.01",
            "1.0.0-alpha_beta",
            "1.2.3-α",
            "1.2.3+é",
            "1.2.3-a b",
            "1.2.3-a\0",
            "9.8.7+meta+meta",
            "9.8.7-whatever+meta+meta",
            "1.2-SNAPSHOT",
            "-1.0.3-gamma+b7718",
        ] {
            assert!(Version::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn orders_by_precedence_and_then_by_build_metadata_as_semver_does() {
        let v = |text: &str| Version::parse(text).unwrap();
        // Ascending: each one ranks below the next.
        let ascending = [
            "0.0.0",
            "0.0.1",
            "0.1.0",
            "1.0.0-0",
            "1.0.0-1",
            "1.0.0-99",
            "1.0.0-100",
            "1.0.0--",
            "1.0.0-A",
            "1.0.0-a",
            "1.0.0-a.b",
            "1.0.0-a-b",
            "1.0.0-alpha",
            "1.0.0-alpha+build",
            "1.0.0-alpha.1",
            "1.0.0-alpha.-",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0-rc.1+build.1",
            "1.0.0",
            "1.0.0+0",
            "1.0.0+00",
            "1.0.0+1",
            "1.0.0+01",
            "1.0.0+001",
            "1.0.0+2",
            "1.0.0+10",
            "1.0.0+10.a",
            "1.0.0+A",
            "1.0.0+a",
            "1.0.0+a.0",
            "1.0.0+a.b",
            "1.0.0+b",
            "1.0.1-rc.1",
            "1.0.1",
            "4.0.0-rc.1",
            "4.0.0",
            "4.9.2",
            "4.10.0",
            "18446744073709551615.0.0",
        ];
        for (i, left) in ascending.iter().enumerate() {
            for (j, right) in ascending.iter().enumerate() {
                assert_eq!(v(left).cmp(&v(right)), i.cmp(&j), "{left} and {right}");
                assert_eq!(v(left) == v(right), i == j, "{left} and {right}");
            }
        }
        for (left, right, order) in [
            ("1.0.0+build", "1.0.0-rc.1", Ordering::Greater),
            ("1.0.0-alpha+zzz", "1.0.0-alpha.1", Ordering::Less),
            ("1.0.0-rc.1+build.1", "1.0.0-rc.1+build.1", Ordering::Equal),
            ("1.0.0+a", "1.0.0+a", Ordering::Equal),
            ("1.0.0-beta.11", "1.0.0-beta.2", Ordering::Greater),
            ("1.0.0", "1.0.0+zzz", Ordering::Less),
            ("2.0.0", "10.0.0", Ordering::Less),
        ] {
            assert_eq!(v(left).cmp(&v(right)), order, "{left} and {right}");
        }
        // How Yarn picks the newest cached release.
        let newest = ["4.9.2", "4.10.0-rc.1", "4.10.0", "4.2.0"]
            .map(v)
            .into_iter()
            .max();
        assert_eq!(newest, Some(v("4.10.0")));
    }
}
