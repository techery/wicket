//! What a masked credential looks like to the command. Usually the whole
//! value is the secret and the command holds one stand-in for it. Two kinds
//! of value are more than that:
//!
//! * A value with a secret inside it, such as a connection address with a
//!   password. A pattern says which parts are secret. The command is shown
//!   the value with a stand-in in place of each part, so whatever reads the
//!   rest of it still can.
//! * A signed token (JWT), which programs take apart before they send it.
//!   The command is shown a token of the same form: either an empty one, or
//!   the real one with the secret claims replaced and without its signature.
//!
//! In every case a stand-in is turned into what it stands for only in a
//! request to the credential's own hosts.
use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use regex_lite::Regex;
use serde_json::Value;

/// How a credential is shown when not all of its value is one secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mask {
    /// A pattern whose first group matches each secret part of the value.
    /// Everything else is shown to the command as it is.
    pub extract: Option<String>,
    /// The value is a signed token, and the command is shown one of the
    /// same form.
    pub jwt: bool,
    /// With `jwt`: the claims that are secret. Every other claim of the
    /// real token is shown. Without any, none of it is.
    pub claims: Vec<String>,
}

const PATTERN_LIMIT: usize = 512;

fn pattern(text: &str) -> Result<Regex> {
    ensure!(
        text.len() <= PATTERN_LIMIT,
        "an extract pattern is at most {PATTERN_LIMIT} bytes"
    );
    let pattern = Regex::new(text).map_err(|error| anyhow::anyhow!("{error}"))?;
    ensure!(
        pattern.captures_len() >= 2,
        "an extract pattern needs a group, in parentheses, around the secret part"
    );
    Ok(pattern)
}

impl Mask {
    /// Checks the form only. Whether the value fits is known at launch.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.extract.is_some() != self.jwt,
            "a mask has either an extract pattern or jwt = true"
        );
        ensure!(
            self.jwt || self.claims.is_empty(),
            "claims are those of a token: set jwt = true"
        );
        ensure!(
            self.claims.iter().all(|claim| !claim.is_empty()) && self.claims.len() <= 32,
            "claims are up to 32 names"
        );
        if let Some(text) = &self.extract {
            pattern(text)?;
        }
        Ok(())
    }
}

/// A stand-in the command holds, and what it stands for.
pub(crate) type Pair = (Vec<u8>, Vec<u8>);

/// What of a credential's value is secret.
pub(crate) enum Shape {
    /// All of it.
    Whole,
    /// The parts a pattern captures, each with a stand-in of its own, in
    /// the order they first appear in the value.
    Parts {
        pattern: Regex,
        stand_ins: Vec<String>,
    },
    /// A token. The command holds another token in its place, and a
    /// stand-in for each secret claim inside that one.
    Token { claims: Vec<(String, String)> },
}

// The secret parts of `value`, each once, in the order they appear, and the
// places they are at.
fn parts<'a>(pattern: &Regex, value: &'a str) -> (Vec<&'a str>, Vec<std::ops::Range<usize>>) {
    let (mut distinct, mut places) = (Vec::new(), Vec::new());
    for found in pattern.captures_iter(value) {
        let Some(part) = found.get(1).filter(|part| !part.as_str().is_empty()) else {
            continue;
        };
        if !distinct.contains(&part.as_str()) {
            distinct.push(part.as_str());
        }
        places.push(part.range());
    }
    (distinct, places)
}

// The three parts of a token, with the first two read.
struct Token<'a> {
    header: &'a str,
    payload: serde_json::Map<String, Value>,
    signature: &'a str,
}

fn token(value: &str) -> Option<Token<'_>> {
    let mut segments = value.split('.');
    let (header, payload, signature) = (segments.next()?, segments.next()?, segments.next()?);
    if segments.next().is_some() {
        return None;
    }
    let object =
        |segment: &str| match serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).ok()?) {
            Ok(Value::Object(fields)) => Some(fields),
            _ => None,
        };
    object(header)?;
    URL_SAFE_NO_PAD.decode(signature).ok()?;
    Some(Token {
        header,
        payload: object(payload)?,
        signature,
    })
}

fn segment(fields: &Value) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(fields)?))
}

impl Shape {
    /// The shape of `real` under `mask`, and what the command is shown in
    /// its place. `mint` makes a stand-in for a secret of the given length.
    pub(crate) fn new(
        mask: Option<&Mask>,
        real: &str,
        mint: &dyn Fn(usize) -> Result<String>,
    ) -> Result<(Self, String)> {
        let Some(mask) = mask else {
            return Ok((Self::Whole, mint(real.len())?));
        };
        mask.validate()?;
        if let Some(text) = &mask.extract {
            let pattern = pattern(text)?;
            let (distinct, places) = parts(&pattern, real);
            // A value the pattern finds nothing in would be shown whole.
            ensure!(
                !distinct.is_empty(),
                "the extract pattern matches nothing in the value, so there is nothing to mask"
            );
            let stand_ins = distinct
                .iter()
                .map(|part| mint(part.len()))
                .collect::<Result<Vec<_>>>()?;
            let mut shown = String::new();
            let mut at = 0;
            for place in places {
                let index = distinct
                    .iter()
                    .position(|part| *part == &real[place.clone()])
                    .context("a part of the value")?;
                shown.push_str(&real[at..place.start]);
                shown.push_str(&stand_ins[index]);
                at = place.end;
            }
            shown.push_str(&real[at..]);
            return Ok((Self::Parts { pattern, stand_ins }, shown));
        }
        let Some(real) = token(real) else {
            bail!("the value is not a token of three parts with a header and claims")
        };
        // A signature that is not one. Nothing that checks it accepts it.
        let filler = URL_SAFE_NO_PAD.encode(mint(real.signature.len().min(64))?);
        if mask.claims.is_empty() {
            // Nothing of the real token: a form to read and a far expiry,
            // for a program that looks before it sends.
            let header = segment(&serde_json::json!({"alg": "HS256", "typ": "JWT"}))?;
            let payload = segment(&serde_json::json!({
                "exp": 4_102_444_800u64,
                "sub": mint(0)?,
            }))?;
            let shown = format!("{header}.{payload}.{filler}");
            return Ok((Self::Token { claims: Vec::new() }, shown));
        }
        let mut payload = real.payload;
        let mut claims = Vec::new();
        for name in &mask.claims {
            if let Some(Value::String(secret)) = payload.get(name) {
                let stand_in = mint(secret.len())?;
                payload.insert(name.clone(), Value::String(stand_in.clone()));
                claims.push((name.clone(), stand_in));
            }
        }
        ensure!(
            !claims.is_empty(),
            "the token has none of the named claims as text, so there is nothing to mask"
        );
        let shown = format!(
            "{}.{}.{filler}",
            real.header,
            segment(&Value::Object(payload))?
        );
        Ok((Self::Token { claims }, shown))
    }

    /// Each stand-in the command holds with what it stands for in `real`,
    /// the value as it is now. `shown` is what `new` returned with the
    /// shape.
    pub(crate) fn pairs(&self, shown: &str, real: &str) -> Result<Vec<Pair>, &'static str> {
        let pair =
            |stand_in: &str, real: &str| (stand_in.as_bytes().to_vec(), real.as_bytes().to_vec());
        match self {
            Self::Whole => Ok(vec![pair(shown, real)]),
            Self::Parts { pattern, stand_ins } => {
                let (distinct, _) = parts(pattern, real);
                // A renewed value with other parts than the one the command
                // was shown: no stand-in can be told from another.
                if distinct.len() != stand_ins.len() {
                    return Err("was renewed with other secret parts than it started with");
                }
                Ok(stand_ins
                    .iter()
                    .zip(distinct)
                    .map(|(stand_in, part)| pair(stand_in, part))
                    .collect())
            }
            Self::Token { claims } => {
                let mut pairs = vec![pair(shown, real)];
                if claims.is_empty() {
                    return Ok(pairs);
                }
                let current = token(real).ok_or("was renewed with a value that is not a token")?;
                // A program may also send a claim by itself.
                for (name, stand_in) in claims {
                    if let Some(Value::String(secret)) = current.payload.get(name) {
                        pairs.push(pair(stand_in, secret));
                    }
                }
                Ok(pairs)
            }
        }
    }

    /// Every stand-in the command holds for this credential.
    pub(crate) fn stand_ins<'a>(&'a self, shown: &'a str) -> Vec<&'a str> {
        match self {
            Self::Whole => vec![shown],
            Self::Parts { stand_ins, .. } => stand_ins.iter().map(String::as_str).collect(),
            Self::Token { claims } => std::iter::once(shown)
                .chain(claims.iter().map(|(_, stand_in)| stand_in.as_str()))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    // Stand-ins that can be told apart and predicted.
    fn numbered() -> impl Fn(usize) -> Result<String> {
        let next = Cell::new(0);
        move |_| {
            next.set(next.get() + 1);
            Ok(format!("fake_value_{:02}", next.get()))
        }
    }

    fn text(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<(String, String)> {
        pairs
            .into_iter()
            .map(|(a, b)| (String::from_utf8(a).unwrap(), String::from_utf8(b).unwrap()))
            .collect()
    }

    fn jwt(header: &Value, payload: &Value) -> String {
        format!(
            "{}.{}.{}",
            segment(header).unwrap(),
            segment(payload).unwrap(),
            URL_SAFE_NO_PAD.encode(b"a real signature of some length")
        )
    }

    #[test]
    fn a_whole_value_has_one_stand_in() {
        let (shape, shown) = Shape::new(None, "s3cret", &numbered()).unwrap();
        assert_eq!(shown, "fake_value_01");
        assert_eq!(
            text(shape.pairs(&shown, "renewed").unwrap()),
            [("fake_value_01".to_owned(), "renewed".to_owned())]
        );
        assert_eq!(shape.stand_ins(&shown), ["fake_value_01"]);
    }

    #[test]
    fn the_parts_a_pattern_names_are_masked_and_the_rest_is_shown() {
        let mask = Mask {
            extract: Some("://[^:/@]+:([^@]+)@".into()),
            ..Mask::default()
        };
        let real = "postgres://app:hunter2@db.example.com:5432/app?fallback=postgres://app:hunter2@replica.example.com/app&other=mysql://ro:pa55@x.example.com/";
        let (shape, shown) = Shape::new(Some(&mask), real, &numbered()).unwrap();
        assert_eq!(
            shown,
            "postgres://app:fake_value_01@db.example.com:5432/app?fallback=postgres://app:fake_value_01@replica.example.com/app&other=mysql://ro:fake_value_02@x.example.com/"
        );
        assert_eq!(
            text(shape.pairs(&shown, real).unwrap()),
            [
                ("fake_value_01".to_owned(), "hunter2".to_owned()),
                ("fake_value_02".to_owned(), "pa55".to_owned()),
            ]
        );
        assert_eq!(shape.stand_ins(&shown), ["fake_value_01", "fake_value_02"]);
        // A renewed value keeps each stand-in for the part in its place.
        let renewed = real.replace("hunter2", "tr0ub4dor").replace("pa55", "w0rd");
        assert_eq!(
            text(shape.pairs(&shown, &renewed).unwrap()),
            [
                ("fake_value_01".to_owned(), "tr0ub4dor".to_owned()),
                ("fake_value_02".to_owned(), "w0rd".to_owned()),
            ]
        );
        assert!(
            shape
                .pairs(&shown, "postgres://db.example.com/app")
                .is_err()
        );
    }

    #[test]
    fn a_value_the_pattern_finds_nothing_in_is_refused() {
        let mask = |text: &str| Mask {
            extract: Some(text.into()),
            ..Mask::default()
        };
        // It would otherwise reach the command whole.
        assert!(Shape::new(Some(&mask("password=(\\w+)")), "token=abc", &numbered()).is_err());
        assert!(Shape::new(Some(&mask("token=()abc")), "token=abc", &numbered()).is_err());
        assert!(mask("no group").validate().is_err());
        assert!(mask("(unclosed").validate().is_err());
        assert!(
            mask(&format!("({})", "a".repeat(PATTERN_LIMIT)))
                .validate()
                .is_err()
        );
        assert!(mask("key=(.+)").validate().is_ok());
    }

    #[test]
    fn a_token_is_shown_as_an_empty_token_of_the_same_form() {
        let real = jwt(
            &serde_json::json!({"alg": "RS256", "kid": "k1"}),
            &serde_json::json!({"sub": "repo:acme/app", "aud": "sts", "exp": 1}),
        );
        let mask = Mask {
            jwt: true,
            ..Mask::default()
        };
        let (shape, shown) = Shape::new(Some(&mask), &real, &numbered()).unwrap();
        let fake = token(&shown).expect("three parts that read as a token");
        assert_eq!(
            URL_SAFE_NO_PAD.decode(fake.header).unwrap(),
            br#"{"alg":"HS256","typ":"JWT"}"#
        );
        assert_eq!(fake.payload["exp"], 4_102_444_800u64);
        // Nothing of the real one is in it.
        assert!(!shown.contains(real.split('.').nth(1).unwrap()));
        assert!(!fake.payload.contains_key("aud"));
        assert_eq!(
            text(shape.pairs(&shown, &real).unwrap()),
            [(shown.clone(), real.clone())]
        );
        assert!(Shape::new(Some(&mask), "not.a.token", &numbered()).is_err());
        assert!(Shape::new(Some(&mask), "plain", &numbered()).is_err());
    }

    #[test]
    fn named_claims_are_masked_and_the_others_are_shown() {
        let header = serde_json::json!({"alg": "RS256", "kid": "k1"});
        let real = jwt(
            &header,
            &serde_json::json!({"iss": "https://ci.example.com", "jti": "0123456789abcdef", "n": 7, "session": "s-9f8e7d6c5b4a"}),
        );
        let mask = Mask {
            jwt: true,
            claims: vec!["session".into(), "jti".into(), "n".into(), "absent".into()],
            ..Mask::default()
        };
        let (shape, shown) = Shape::new(Some(&mask), &real, &numbered()).unwrap();
        let fake = token(&shown).unwrap();
        assert_eq!(fake.header, segment(&header).unwrap());
        assert_eq!(fake.payload["iss"], "https://ci.example.com");
        // A claim that is not text is left alone.
        assert_eq!(fake.payload["n"], 7);
        assert_eq!(fake.payload["session"], "fake_value_02");
        assert_eq!(fake.payload["jti"], "fake_value_03");
        assert_ne!(fake.signature, token(&real).unwrap().signature);
        assert_eq!(
            text(shape.pairs(&shown, &real).unwrap()),
            [
                (shown.clone(), real.clone()),
                ("fake_value_02".to_owned(), "s-9f8e7d6c5b4a".to_owned()),
                ("fake_value_03".to_owned(), "0123456789abcdef".to_owned()),
            ]
        );
        assert_eq!(
            shape.stand_ins(&shown),
            [shown.as_str(), "fake_value_02", "fake_value_03"]
        );
        assert!(shape.pairs(&shown, "renewed as something else").is_err());
        // None of the named claims: the token would be shown whole.
        let other = Mask {
            jwt: true,
            claims: vec!["absent".into()],
            ..Mask::default()
        };
        assert!(Shape::new(Some(&other), &real, &numbered()).is_err());
    }

    #[test]
    fn a_mask_is_one_kind_or_the_other() {
        let both = Mask {
            extract: Some("(a)".into()),
            jwt: true,
            claims: Vec::new(),
        };
        assert!(both.validate().is_err());
        assert!(Mask::default().validate().is_err());
        let claims_without_token = Mask {
            extract: Some("(a)".into()),
            jwt: false,
            claims: vec!["sub".into()],
        };
        assert!(claims_without_token.validate().is_err());
    }
}
