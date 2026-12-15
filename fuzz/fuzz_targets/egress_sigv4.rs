#![no_main]
//! AWS Signature Version 4 as the proxy reads and redoes it. The command signs
//! with a stand-in key pair; the proxy checks that signature over the request
//! as it arrived, and signs it again with the real pair.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use wicket_egress::{
    AwsKeys,
    fuzzing::{HeaderMap, HeaderName, HeaderValue, Uri, canonical, claim, resign, sign},
};

const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const STREAMING: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
const KEY: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOKEN: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
const DIGITS: &[u8] = b"0123456789";
const HEX: &[u8] = b"0123456789abcdef";
const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

fn word(u: &mut Unstructured<'_>, alphabet: &[u8], longest: usize) -> Result<String> {
    let mut out = String::new();
    for _ in 0..u.int_in_range(1..=longest)? {
        out.push(char::from(alphabet[u.choose_index(alphabet.len())?]));
    }
    Ok(out)
}

// The canonical form is one spelling of the target: only unreserved bytes
// and escapes in capitals, and S3's form read once more is itself.
fn canonical_target(uri: &Uri) {
    let (path, query) = canonical(uri, "s3");
    let mut rest = path.bytes().chain(query.bytes());
    while let Some(byte) = rest.next() {
        if byte == b'%' {
            let pair = [rest.next(), rest.next()];
            assert!(
                pair.iter()
                    .all(|b| b.is_some_and(|b| b"0123456789ABCDEF".contains(&b)))
            );
        } else {
            assert!(
                UNRESERVED.contains(&byte) || b"/=&".contains(&byte),
                "{path}?{query}"
            );
        }
    }
    if !uri.path().starts_with('/') {
        return;
    }
    let again = match query.is_empty() {
        true => path.clone(),
        false => format!("{path}?{query}"),
    };
    let again: Uri = again.parse().expect("a canonical target is a target");
    assert_eq!(canonical(&again, "s3"), (path, query));
}

fn keys(u: &mut Unstructured<'_>, prefix: &str) -> Result<AwsKeys> {
    Ok(AwsKeys {
        access_key: format!("{prefix}{}", word(u, KEY, 12)?),
        secret_key: u.arbitrary()?,
        session_token: match u.arbitrary()? {
            true => Some(word(u, TOKEN, 40)?),
            false => None,
        },
    })
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let method = ["GET", "PUT", "POST", "DELETE", "HEAD"][u.choose_index(5)?];
    let target: &str = u.arbitrary()?;
    let Ok(uri) = target.parse::<Uri>() else {
        return Ok(());
    };
    canonical_target(&uri);

    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("bucket.s3.example.com"));
    headers.insert("x-amz-date", HeaderValue::from_static("20250101T000000Z"));
    for _ in 0..u.int_in_range(0..=4)? {
        let name = HeaderName::from_bytes(word(&mut u, LOWER, 12)?.as_bytes());
        let value = HeaderValue::from_bytes(u.arbitrary()?);
        if let (Ok(name), Ok(value)) = (name, value) {
            headers.append(name, value);
        }
    }
    let stand_in = keys(&mut u, "AKIAFAKE")?;
    let real = keys(&mut u, "AKIAREAL")?;
    let payload = match u.int_in_range(0..=3)? {
        0 => "UNSIGNED-PAYLOAD".to_owned(),
        1 => EMPTY.to_owned(),
        2 => STREAMING.to_owned(),
        _ => word(&mut u, HEX, 64)?,
    };

    if u.arbitrary()? {
        // Whatever a command puts in `Authorization` next to the stand-in
        // key, nothing is signed with the real one unless the stand-in's
        // signature is reproduced.
        let value = format!(
            "{}{}{}",
            u.arbitrary::<&str>()?,
            stand_in.access_key,
            u.arbitrary::<&str>()?
        );
        let _ = claim(&value);
        let Ok(value) = HeaderValue::from_str(&value) else {
            return Ok(());
        };
        let mut original = headers;
        original.insert("authorization", value);
        let mut outgoing = original.clone();
        let result = resign(
            method,
            &uri,
            &original,
            &mut outgoing,
            &payload,
            &stand_in,
            &real,
        );
        assert_ne!(result, Ok(true));
        assert_eq!(outgoing.get("authorization"), original.get("authorization"));
        return Ok(());
    }

    // The client signs the host and a choice of the other headers, in an
    // order of its own.
    let mut names = vec!["host".to_owned()];
    for name in headers.keys() {
        if name != "host" && u.arbitrary()? {
            names.push(name.as_str().to_owned());
        }
    }
    let turn = u.choose_index(names.len())?;
    names.rotate_left(turn);
    let service = ["s3", "sts", "execute-api"][u.choose_index(3)?];
    let scope = format!(
        "{}/{}/{service}/aws4_request",
        word(&mut u, DIGITS, 8)?,
        word(&mut u, LOWER, 12)?
    );
    let value = sign(
        &stand_in,
        method,
        &uri,
        &headers,
        &scope,
        &names.join(";"),
        &payload,
    )
    .expect("a request with its date and every signed header can be signed");
    let mut original = headers;
    original.insert(
        "authorization",
        HeaderValue::from_str(&value).expect("a signature is header text"),
    );
    // What the proxy sends lacks the headers that end at the proxy.
    let mut outgoing = original.clone();
    let dropped = names[u.choose_index(names.len())?].clone();
    if dropped != "host" && dropped != "x-amz-date" && u.arbitrary()? {
        outgoing.remove(dropped.as_str());
    }
    let result = resign(
        method,
        &uri,
        &original,
        &mut outgoing,
        &payload,
        &stand_in,
        &real,
    );
    if payload == STREAMING {
        assert!(matches!(result, Err(why) if why.contains("signed chunks")));
        return Ok(());
    }
    assert_eq!(result, Ok(true), "{value}");
    // What leaves is exactly what a client holding the real pair would send.
    let sent = outgoing["authorization"].to_str().expect("text").to_owned();
    let signed = sent
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("signed header names");
    let mut bare = outgoing.clone();
    bare.remove("authorization");
    let direct = sign(&real, method, &uri, &bare, &scope, signed, &payload);
    assert_eq!(Some(sent.as_str()), direct.as_deref());
    match &real.session_token {
        Some(token) => assert_eq!(outgoing["x-amz-security-token"], token.as_str()),
        None => assert!(!outgoing.contains_key("x-amz-security-token")),
    }
    assert!(!sent.contains(&stand_in.access_key));
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
