//! Patterns in `deny_read` and `deny_write`, for files that have a kind of
//! name and no fixed place: `**/*.pem`, `config/secrets/*.json`.
//!
//! A pattern is a path below the directory its rule belongs to, with
//! slashes between its parts. In a part, `*` stands for any run of
//! characters, `?` for one, and `[a-c]` or `[!a-c]` for one of a set. `**`
//! alone in a part stands for any number of directories, and at the end for
//! everything inside. Letters match in either case, as file names do on the
//! volumes macOS uses. What a pattern matches is denied with everything
//! under it.
//!
//! The kernel enforces a pattern as a regular expression anchored to the
//! directory, which reaches the profile as a parameter and never as text.
//! The same pattern is matched here for a trial run's copy, which leaves
//! the matching files out.
use anyhow::{Context, Result, bail, ensure};
use std::path::{Path, PathBuf};

// Punctuation a name in a pattern may hold. Each is written into the
// regular expression inside brackets, where none of these is special.
const PUNCTUATION: &[u8] = b" ._-+@,=~%#()!$&;:";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Token {
    Literal(u8),
    // `?`
    One,
    // `*`
    Run,
    // `[...]`: single characters and ranges, and whether it is `[!...]`.
    Set(bool, Vec<(u8, u8)>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    // `**`
    Directories,
    Name(Vec<Token>),
}

/// A pattern and the directory it is anchored to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Glob {
    pub base: PathBuf,
    pub pattern: String,
    parts: Vec<Part>,
}

/// Whether a rule's entry is a pattern and not a path.
pub fn is_pattern(entry: &Path) -> bool {
    entry
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|c| b"*?[]".contains(c))
}

fn name(text: &str) -> Result<Vec<Token>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let c = bytes[at];
        at += 1;
        match c {
            b'*' => {
                ensure!(
                    tokens.last() != Some(&Token::Run),
                    "** stands alone between slashes"
                );
                tokens.push(Token::Run);
            }
            b'?' => tokens.push(Token::One),
            b'[' => {
                let end = bytes[at..]
                    .iter()
                    .position(|c| *c == b']')
                    .context("a set of characters ends with ]")?;
                let mut inside = &bytes[at..at + end];
                at += end + 1;
                let negated = inside.first() == Some(&b'!');
                if negated {
                    inside = &inside[1..];
                }
                let mut items = Vec::new();
                let mut i = 0;
                while i < inside.len() {
                    let low = inside[i];
                    let single = low.is_ascii_alphanumeric() || low == b'.' || low == b'_';
                    ensure!(
                        single,
                        "a set holds letters, digits, dots, underscores and ranges such as a-z"
                    );
                    if inside.get(i + 1) == Some(&b'-') {
                        let high = *inside
                            .get(i + 2)
                            .context("a range in a set has two ends, as in a-z")?;
                        let same_kind = (low.is_ascii_digit() && high.is_ascii_digit())
                            || (low.is_ascii_lowercase() && high.is_ascii_lowercase())
                            || (low.is_ascii_uppercase() && high.is_ascii_uppercase());
                        ensure!(
                            same_kind && low <= high,
                            "a range in a set runs between two digits or two letters of one case"
                        );
                        items.push((low, high));
                        i += 3;
                    } else {
                        items.push((low, low));
                        i += 1;
                    }
                }
                ensure!(!items.is_empty(), "a set of characters is not empty");
                tokens.push(Token::Set(negated, items));
            }
            c if c.is_ascii_alphanumeric() || PUNCTUATION.contains(&c) => {
                tokens.push(Token::Literal(c));
            }
            c => bail!(
                "a pattern holds letters, digits, spaces and {:?}; {:?} is none of them",
                std::str::from_utf8(&PUNCTUATION[1..]).unwrap_or_default(),
                char::from(c)
            ),
        }
    }
    Ok(tokens)
}

impl Glob {
    /// `pattern` is relative to `base`, which is a canonical directory.
    pub fn new(base: PathBuf, pattern: &str) -> Result<Self> {
        ensure!(
            !pattern.is_empty() && pattern.len() <= 256 && pattern.is_ascii(),
            "a pattern is up to 256 ASCII characters"
        );
        ensure!(
            !pattern.starts_with('/'),
            "a pattern is relative to {}",
            base.display()
        );
        let mut parts = Vec::new();
        for part in pattern.split('/') {
            ensure!(
                !part.is_empty() && part != "." && part != "..",
                "a pattern has no empty part, no '.' and no '..'"
            );
            if part == "**" {
                ensure!(
                    parts.last() != Some(&Part::Directories),
                    "one ** is enough between slashes"
                );
                parts.push(Part::Directories);
            } else {
                parts.push(Part::Name(name(part)?));
            }
        }
        // A pattern of `**` alone would be the directory's whole content,
        // which a path says more plainly.
        ensure!(
            parts.iter().any(|part| matches!(part, Part::Name(_))),
            "a pattern names something besides **"
        );
        ensure!(parts.len() <= 16, "a pattern has up to 16 parts");
        Ok(Self {
            base,
            pattern: pattern.to_owned(),
            parts,
        })
    }

    /// The same pattern under another directory.
    pub fn rebased(&self, base: PathBuf) -> Self {
        Self {
            base,
            ..self.clone()
        }
    }
}

// One character as the kernel's expression spells it, in either case.
fn spelled(c: u8, out: &mut String) {
    if c.is_ascii_alphabetic() {
        out.push('[');
        out.push(char::from(c.to_ascii_lowercase()));
        out.push(char::from(c.to_ascii_uppercase()));
        out.push(']');
    } else if c.is_ascii_digit() {
        out.push(char::from(c));
    } else {
        out.push('[');
        out.push(char::from(c));
        out.push(']');
    }
}

fn expression(parts: &[Part], last: bool) -> String {
    let mut out = String::new();
    for (index, part) in parts.iter().enumerate() {
        match part {
            // At the end: something inside, at any depth. Elsewhere: any
            // number of directories, or none.
            Part::Directories if last && index + 1 == parts.len() => out.push_str("(/[^/]+)+"),
            Part::Directories => out.push_str("(/[^/]+)*"),
            Part::Name(tokens) => {
                out.push('/');
                // A name is never empty, whatever a lone `*` could match.
                let lone = tokens.as_slice() == [Token::Run];
                for token in tokens {
                    match token {
                        Token::Run if lone => out.push_str("[^/]+"),
                        Token::Run => out.push_str("[^/]*"),
                        Token::One => out.push_str("[^/]"),
                        Token::Literal(c) => spelled(*c, &mut out),
                        Token::Set(negated, items) => {
                            out.push('[');
                            if *negated {
                                out.push_str("^/");
                            }
                            for (low, high) in items {
                                for case in [u8::to_ascii_lowercase, u8::to_ascii_uppercase] {
                                    let (low, high) = (case(low), case(high));
                                    out.push(char::from(low));
                                    if low != high {
                                        out.push('-');
                                        out.push(char::from(high));
                                    }
                                    if !low.is_ascii_alphabetic() {
                                        break;
                                    }
                                }
                            }
                            out.push(']');
                        }
                    }
                }
            }
        }
    }
    out
}

impl Glob {
    /// What follows the directory in the kernel's expression for the
    /// entries this pattern matches and everything under them. It holds
    /// brackets, slashes, and the characters a pattern may: no quote and no
    /// backslash.
    pub fn matched(&self) -> String {
        format!("{}(/.*)?$", expression(&self.parts, true))
    }

    /// The same for each directory on the way to a match whose name the
    /// pattern fixes. Renaming one would move what it holds out from under
    /// the pattern, so these stay where they are.
    pub fn ancestors(&self) -> Vec<String> {
        (1..self.parts.len())
            .filter(|end| matches!(self.parts[end - 1], Part::Name(_)))
            .map(|end| format!("{}$", expression(&self.parts[..end], false)))
            .collect()
    }

    /// Whether `relative`, a path below the directory, is an entry this
    /// pattern matches.
    pub fn matches(&self, relative: &Path) -> bool {
        let names: Vec<&[u8]> = relative
            .iter()
            .map(|name| name.as_encoded_bytes())
            .collect();
        parts_match(&self.parts, &names)
    }
}

fn parts_match(parts: &[Part], names: &[&[u8]]) -> bool {
    match parts.split_first() {
        None => names.is_empty(),
        Some((Part::Directories, [])) => !names.is_empty(),
        Some((Part::Directories, rest)) => {
            (0..=names.len()).any(|skipped| parts_match(rest, &names[skipped..]))
        }
        Some((Part::Name(tokens), rest)) => names.split_first().is_some_and(|(first, more)| {
            !first.is_empty() && name_matches(tokens, first) && parts_match(rest, more)
        }),
    }
}

fn name_matches(tokens: &[Token], name: &[u8]) -> bool {
    match tokens.split_first() {
        None => name.is_empty(),
        Some((Token::Run, rest)) => {
            (0..=name.len()).any(|taken| name_matches(rest, &name[taken..]))
        }
        Some((token, rest)) => name.split_first().is_some_and(|(c, more)| {
            let fits = match token {
                Token::Literal(wanted) => c.eq_ignore_ascii_case(wanted),
                Token::One => true,
                Token::Set(negated, items) => {
                    let lower = c.to_ascii_lowercase();
                    let inside = items.iter().any(|(low, high)| {
                        (low.to_ascii_lowercase()..=high.to_ascii_lowercase()).contains(&lower)
                    });
                    inside != *negated
                }
                Token::Run => false,
            };
            fits && name_matches(rest, more)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glob(pattern: &str) -> Glob {
        Glob::new(PathBuf::from("/base"), pattern).unwrap()
    }

    #[test]
    fn a_pattern_matches_names_at_the_depth_it_says() {
        for (pattern, path, expected) in [
            ("*.pem", "key.pem", true),
            ("*.pem", "KEY.PEM", true),
            ("*.pem", "a/key.pem", false),
            ("*.pem", ".pem", true),
            ("**/*.pem", "key.pem", true),
            ("**/*.pem", "a/b/key.pem", true),
            ("**/*.pem", "a/b/key.pem.txt", false),
            ("config/secrets/*.json", "config/secrets/db.json", true),
            ("config/secrets/*.json", "config/secrets/a/db.json", false),
            ("config/secrets/*.json", "other/secrets/db.json", false),
            ("a/**/b", "a/b", true),
            ("a/**/b", "a/x/y/b", true),
            ("a/**/b", "a/x/y/c", false),
            ("a/**", "a/x", true),
            ("a/**", "a/x/y", true),
            // Everything inside, and not the directory itself.
            ("a/**", "a", false),
            ("*", "anything", true),
            ("*", "a/b", false),
            ("id_?sa", "id_rsa", true),
            ("id_?sa", "id_sa", false),
            ("key[0-9].txt", "key7.txt", true),
            ("key[0-9].txt", "keyx.txt", false),
            ("[!a-c]x", "dx", true),
            ("[!a-c]x", "Bx", false),
            ("[a-c.]x", ".x", true),
            ("my file (1).txt", "My File (1).txt", true),
            ("*.tar.gz", "a.tar.gz", true),
            ("*.tar.gz", "a.tar", false),
            ("a*b*c", "aXXbYYc", true),
            ("a*b*c", "ac", false),
        ] {
            assert_eq!(
                glob(pattern).matches(Path::new(path)),
                expected,
                "{pattern} against {path}"
            );
        }
    }

    #[test]
    fn the_kernels_expression_has_no_character_that_ends_a_string() {
        let all = glob("**/My dir (1)/a+b@c,d=e~f%g#h!i$j&k;l:m/[!a-c9]?*.x/**");
        assert_eq!(
            all.matched(),
            "(/[^/]+)*/[mM][yY][ ][dD][iI][rR][ ][(]1[)]/[aA][+][bB][@][cC][,][dD][=][eE][~][fF][%][gG][#][hH][!][iI][$][jJ][&][kK][;][lL][:][mM]/[^/a-cA-C9][^/][^/]*[.][xX](/[^/]+)+(/.*)?$"
        );
        for pattern in ["**/*.pem", "a/**/b", "x[a-z0-9._]y", "a/**"] {
            let expression = glob(pattern).matched();
            assert!(!expression.contains(['"', '\\']), "{expression}");
        }
        assert_eq!(glob("*").matched(), "/[^/]+(/.*)?$");
        assert_eq!(
            glob("**/*.pem").matched(),
            "(/[^/]+)*/[^/]*[.][pP][eE][mM](/.*)?$"
        );
        assert_eq!(glob("a/**").matched(), "/[aA](/[^/]+)+(/.*)?$");
    }

    #[test]
    fn directories_a_pattern_names_on_the_way_are_kept_in_place() {
        assert_eq!(
            glob("config/secrets/*.json").ancestors(),
            [
                "/[cC][oO][nN][fF][iI][gG]$",
                "/[cC][oO][nN][fF][iI][gG]/[sS][eE][cC][rR][eE][tT][sS]$"
            ]
        );
        // Any directory may hold a key, so none is pinned for it.
        assert!(glob("**/*.pem").ancestors().is_empty());
        assert_eq!(
            glob("**/private/*").ancestors(),
            ["(/[^/]+)*/[pP][rR][iI][vV][aA][tT][eE]$"]
        );
        assert_eq!(glob("a/**").ancestors(), ["/[aA]$"]);
    }

    #[test]
    fn a_pattern_is_checked_for_form() {
        let new = |pattern: &str| Glob::new(PathBuf::from("/base"), pattern);
        for bad in [
            "",
            "/abs/*.pem",
            "a//b*",
            "../*.pem",
            "a/./*",
            "**",
            "**/**/a*",
            "a**",
            "***",
            "a\"*",
            "a\\*",
            "a^*",
            "a{b,c}*",
            "a|b*",
            "[abc",
            "[]x",
            "[!]x",
            "[z-a]x",
            "[a-Z]x",
            "[a-]x",
            "[a/b]x",
            "naïve*",
        ] {
            assert!(new(bad).is_err(), "{bad:?}");
        }
        assert!(new(&"a/".repeat(16).trim_end_matches('/').replace('a', "a*")).is_ok());
        assert!(new("a*/".repeat(17).trim_end_matches('/')).is_err());
        assert!(is_pattern(Path::new("**/*.pem")));
        assert!(is_pattern(Path::new("a[1]")));
        assert!(!is_pattern(Path::new("config/secrets")));
    }
}
