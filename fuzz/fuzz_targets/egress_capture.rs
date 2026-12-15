#![no_main]
//! Token responses: the answers of an issuer that the proxy reads, keeping
//! each token and handing the command a stand-in. The issuer writes the
//! answer, and a command can have it echo values of its own.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use std::cell::Cell;
use wicket_egress::fuzzing::TokenIssuer;
use wicket_net::HostRule;

const FORM: &str = "application/x-www-form-urlencoded";
const KINDS: [Option<&str>; 4] = [
    None,
    Some("application/json"),
    Some(FORM),
    Some("Application/X-WWW-Form-Urlencoded; charset=utf-8"),
];

// A form value as text: `+` for a space and `%XX` for a byte. `None` for a
// value that is not encoded that way, which the proxy passes on as it is.
fn decoded(value: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let pair = [bytes.next()?, bytes.next()?];
                u8::from_str_radix(std::str::from_utf8(&pair).ok()?, 16).ok()?
            }
            other => other,
        });
    }
    String::from_utf8(out).ok()
}

// An answer of the kind an issuer gives, with a token where the fields say
// and a lifetime of any size, or any bytes at all.
fn answer(u: &mut Unstructured<'_>, fields: &[String], form: bool) -> Result<Vec<u8>> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for field in fields {
        if u.arbitrary()? {
            pairs.push((field.clone(), u.arbitrary()?));
        }
    }
    match u.int_in_range(0..=2)? {
        0 => pairs.push(("expires_in".into(), u.arbitrary::<u64>()?.to_string())),
        1 => pairs.push(("expires_in".into(), u.arbitrary()?)),
        _ => {}
    }
    if form {
        let text: Vec<String> = pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        return Ok(text.join("&").into_bytes());
    }
    let mut object = serde_json::Map::new();
    for (name, value) in pairs {
        // A lifetime is a number or a string of digits.
        let value = match value.parse::<u64>() {
            Ok(seconds) if name == "expires_in" && u.arbitrary()? => seconds.into(),
            _ => value.into(),
        };
        object.insert(name, value);
    }
    Ok(serde_json::Value::Object(object).to_string().into_bytes())
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let mut paths = Vec::new();
    for _ in 0..u.int_in_range(0..=1)? {
        paths.push(u.arbitrary::<String>()?);
    }
    let mut fields = Vec::new();
    for _ in 0..u.int_in_range(0..=2)? {
        fields.push(u.arbitrary::<String>()?);
    }
    let host = HostRule::parse("login.example.com").expect("a host rule");
    let audience = vec![HostRule::parse("api.example.com").expect("a host rule")];
    let Some(issuer) = TokenIssuer::new(host, &paths, &fields, audience) else {
        return Ok(());
    };
    if fields.is_empty() {
        fields = vec!["access_token".into(), "refresh_token".into()];
    }
    let kind = KINDS[u.choose_index(KINDS.len())?];
    let form = kind.is_some_and(|kind| kind.to_ascii_lowercase().starts_with(FORM));
    let body = match u.arbitrary()? {
        true => answer(&mut u, &fields, form)?,
        false => u.take_rest().to_vec(),
    };

    let next = Cell::new(0);
    let mint = || {
        next.set(next.get() + 1);
        Some(format!("fake_value_{}", next.get()))
    };
    let Some(out) = issuer.rewrite(&body, kind, &mint) else {
        return Ok(());
    };
    // What the command gets holds a stand-in in every field a token was in,
    // and the stand-in leads back to the token for the issuer's audience.
    if form {
        let text = String::from_utf8(out.clone()).expect("a form answer is text");
        for (name, value) in text.split('&').filter_map(|pair| pair.split_once('=')) {
            let token = decoded(value).is_some_and(|value| !value.is_empty());
            if token && fields.iter().any(|field| field == name) {
                assert!(value.starts_with("fake_value_"), "{name}={value}");
            }
        }
    } else {
        let object: serde_json::Value = serde_json::from_slice(&out).expect("JSON answer");
        for field in &fields {
            if let Some(value) = object[field].as_str().filter(|value| !value.is_empty()) {
                assert!(value.starts_with("fake_value_"), "{field}: {value}");
            }
        }
    }
    let pairs = issuer.pairs("api.example.com", 443);
    assert!(!pairs.is_empty());
    // The same answer again gives the same stand-ins, and no new tokens.
    assert_eq!(issuer.rewrite(&body, kind, &mint), Some(out));
    assert_eq!(issuer.pairs("api.example.com", 443), pairs);
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
