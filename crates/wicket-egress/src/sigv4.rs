//! AWS Signature Version 4, applied by the launcher.
//!
//! An AWS client proves who it is by signing each request with a secret key.
//! The key is never sent, so it cannot be put into the request in transit the
//! way a bearer token can. The command therefore gets a stand-in key pair.
//! Its client signs with that pair, and the request is signed again here with
//! the real one, over the headers the client chose to sign.
//!
//! The client's signature is checked first, with the stand-in secret. A
//! request that this module reads differently from the client would leave
//! with a signature the server rejects; checking first turns that into a
//! local refusal that says so, and nothing is signed with the real key unless
//! the request is understood exactly as the client meant it.
//!
//! Not handled: uploads whose chunks are signed one by one, presigned URLs,
//! and the multi-region variant (SigV4A). Each is refused with its reason.
use hyper::{
    HeaderMap, Uri,
    header::{self, HeaderName, HeaderValue},
};
use ring::{digest, hmac};

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const CONTENT_SHA256: &str = "x-amz-content-sha256";
const SECURITY_TOKEN: &str = "x-amz-security-token";
const DATE: &str = "x-amz-date";

/// One AWS identity: what a client signs with.
pub(crate) use wicket_keyring::AwsKeys as Keys;

/// What became of a request on a host that has a signing identity.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Not signed with the stand-in pair: it leaves as the client wrote it.
    Untouched,
    /// Signed again with the real pair.
    Signed,
    /// Signed with the stand-in pair in a way that cannot be redone.
    Refused(&'static str),
}

/// A request as one side of the proxy sees it.
pub(crate) struct Sent<'a> {
    pub method: &'a str,
    pub uri: &'a Uri,
    pub headers: &'a HeaderMap,
}

// The parts of an `Authorization` header.
struct Claim<'a> {
    access_key: &'a str,
    // `date/region/service/aws4_request`
    scope: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    signed: Vec<&'a str>,
    signature: &'a str,
}

fn claim(value: &str) -> Option<Claim<'_>> {
    let rest = value.strip_prefix(ALGORITHM)?;
    let fields = rest.strip_prefix(' ')?;
    let (mut credential, mut signed, mut signature) = (None, None, None);
    for field in fields.split(',') {
        let (name, value) = field.trim().split_once('=')?;
        let slot = match name {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut signed,
            "Signature" => &mut signature,
            _ => return None,
        };
        // Each part once.
        if slot.replace(value).is_some() {
            return None;
        }
    }
    let (access_key, scope) = credential?.split_once('/')?;
    let parts: Vec<&str> = scope.split('/').collect();
    let &[date, region, service, "aws4_request"] = parts.as_slice() else {
        return None;
    };
    let signed: Vec<&str> = signed?.split(';').collect();
    let named = |name: &&str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let signature = signature?;
    let valid = !access_key.is_empty()
        && [date, region, service].iter().all(|part| !part.is_empty())
        && signed.iter().all(named)
        && signed.contains(&"host")
        && signature.len() == 64
        && signature.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then_some(Claim {
        access_key,
        scope,
        date,
        region,
        service,
        signed,
        signature,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The digest AWS expects for a body.
pub(crate) fn payload_hash(body: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, body).as_ref())
}

// AWS's own URI encoding: everything but letters, digits and `-._~`.
fn encode(input: &[u8], out: &mut String) {
    for &b in input {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

fn decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| input.get(at + 1..at + 3))
            .flatten()
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    out
}

// Each segment in canonical encoding, whatever spelling the client sent. S3
// signs the path as it is; every other service signs it encoded once more.
fn canonical_path(path: &str, service: &str) -> String {
    let mut once = String::new();
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            once.push('/');
        }
        encode(&decode(segment), &mut once);
    }
    if once.is_empty() {
        once.push('/');
    }
    if service.starts_with("s3") {
        return once;
    }
    let mut twice = String::new();
    for (index, segment) in once.split('/').enumerate() {
        if index > 0 {
            twice.push('/');
        }
        encode(segment.as_bytes(), &mut twice);
    }
    twice
}

fn canonical_query(query: Option<&str>) -> String {
    let mut pairs: Vec<(String, String)> = query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let (mut canonical_name, mut canonical_value) = (String::new(), String::new());
            encode(&decode(name), &mut canonical_name);
            encode(&decode(value), &mut canonical_value);
            (canonical_name, canonical_value)
        })
        .collect();
    pairs.sort();
    let pairs: Vec<String> = pairs
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    pairs.join("&")
}

// A header value without surrounding space and with inner runs of space
// reduced to one.
fn squeezed(value: &[u8], out: &mut Vec<u8>) {
    let mut pending = false;
    let mut any = false;
    for &b in value {
        if b == b' ' || b == b'\t' {
            pending = any;
        } else {
            if pending {
                out.push(b' ');
            }
            out.push(b);
            (pending, any) = (false, true);
        }
    }
}

// `None` when a header the signature names is not in the request.
fn canonical_headers(headers: &HeaderMap, signed: &[&str]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for name in signed {
        let mut values = headers.get_all(*name).iter().peekable();
        values.peek()?;
        out.extend_from_slice(name.as_bytes());
        out.push(b':');
        for (index, value) in values.enumerate() {
            if index > 0 {
                out.push(b',');
            }
            squeezed(value.as_bytes(), &mut out);
        }
        out.push(b'\n');
    }
    Some(out)
}

fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

// The signature for `sent` under `claim`'s scope, covering `signed`.
fn signature(
    sent: &Sent<'_>,
    claim: &Claim<'_>,
    signed: &[&str],
    payload: &str,
    secret: &str,
) -> Option<String> {
    let time = sent.headers.get(DATE)?.to_str().ok()?;
    let mut canonical = Vec::new();
    canonical.extend_from_slice(sent.method.as_bytes());
    canonical.push(b'\n');
    canonical.extend_from_slice(canonical_path(sent.uri.path(), claim.service).as_bytes());
    canonical.push(b'\n');
    canonical.extend_from_slice(canonical_query(sent.uri.query()).as_bytes());
    canonical.push(b'\n');
    canonical.extend_from_slice(&canonical_headers(sent.headers, signed)?);
    canonical.push(b'\n');
    canonical.extend_from_slice(signed.join(";").as_bytes());
    canonical.push(b'\n');
    canonical.extend_from_slice(payload.as_bytes());
    let to_sign = format!(
        "{ALGORITHM}\n{time}\n{}\n{}",
        claim.scope,
        payload_hash(&canonical)
    );
    let mut key = mac(format!("AWS4{secret}").as_bytes(), claim.date.as_bytes());
    for part in [claim.region, claim.service, "aws4_request"] {
        key = mac(&key, part.as_bytes());
    }
    Some(hex(&mac(&key, to_sign.as_bytes())))
}

fn authorization(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()
}

/// Whether the request is signed with the stand-in pair, or carries it in a
/// presigned URL.
pub(crate) fn applies(sent: &Sent<'_>, stand_in: &Keys) -> bool {
    let key = stand_in.access_key.as_str();
    authorization(sent.headers).is_some_and(|value| value.contains(key))
        || sent.uri.query().is_some_and(|query| query.contains(key))
}

/// The payload digest the client declared, when it declared one. Without it
/// the body itself has to be hashed.
pub(crate) fn declared_payload(headers: &HeaderMap) -> Option<&str> {
    headers.get(CONTENT_SHA256)?.to_str().ok()
}

/// Sign `outgoing` with the real pair if `original` was signed with the
/// stand-in pair.
///
/// `original` is the request as the command sent it. `outgoing` is what the
/// proxy is about to send: hop-by-hop headers gone, masked values replaced.
/// Its `Authorization` and session token are rewritten in place. `payload` is
/// the digest of the body, or the word the client declared in its place.
pub(crate) fn resign(
    original: &Sent<'_>,
    outgoing_uri: &Uri,
    outgoing: &mut HeaderMap,
    payload: &str,
    stand_in: &Keys,
    real: &Keys,
) -> Outcome {
    let Some(value) = authorization(original.headers) else {
        return match applies(original, stand_in) {
            true => Outcome::Refused(
                "a presigned URL made with the stand-in key cannot be signed again",
            ),
            false => Outcome::Untouched,
        };
    };
    if !value.contains(&stand_in.access_key) {
        return Outcome::Untouched;
    }
    let Some(claim) = claim(value).filter(|claim| claim.access_key == stand_in.access_key) else {
        return Outcome::Refused(
            "only AWS4-HMAC-SHA256 signatures in the Authorization header are signed again",
        );
    };
    // Each chunk of such an upload carries a signature chained to this one.
    if payload.starts_with("STREAMING-AWS4-") {
        return Outcome::Refused(
            "uploads with signed chunks are not signed again; \
             send the payload unsigned or with a trailing checksum",
        );
    }
    let theirs = signature(
        original,
        &claim,
        &claim.signed,
        payload,
        &stand_in.secret_key,
    );
    if theirs.as_deref() != Some(&claim.signature.to_ascii_lowercase()) {
        return Outcome::Refused(
            "the request's AWS signature could not be reproduced, so it was not signed again",
        );
    }

    // The session token, where the identity has one, is a signed header.
    if let Some(token) = &real.session_token {
        let Ok(mut value) = HeaderValue::from_str(token) else {
            return Outcome::Refused("the session token cannot be sent as a header");
        };
        value.set_sensitive(true);
        outgoing.insert(HeaderName::from_static(SECURITY_TOKEN), value);
    } else {
        outgoing.remove(SECURITY_TOKEN);
    }
    // The headers the client signed, less those that end at the proxy.
    let mut signed: Vec<&str> = claim
        .signed
        .iter()
        .copied()
        .filter(|name| outgoing.contains_key(*name))
        .collect();
    if real.session_token.is_some() && !signed.contains(&SECURITY_TOKEN) {
        signed.push(SECURITY_TOKEN);
    }
    signed.sort_unstable();
    let sent = Sent {
        method: original.method,
        uri: outgoing_uri,
        headers: outgoing,
    };
    let Some(ours) = signature(&sent, &claim, &signed, payload, &real.secret_key) else {
        return Outcome::Refused("the request cannot be signed without its date and host");
    };
    let rebuilt = format!(
        "{ALGORITHM} Credential={}/{}, SignedHeaders={}, Signature={ours}",
        real.access_key,
        claim.scope,
        signed.join(";")
    );
    let Ok(mut rebuilt) = HeaderValue::from_str(&rebuilt) else {
        return Outcome::Refused("the access key cannot be sent as a header");
    };
    rebuilt.set_sensitive(true);
    outgoing.insert(header::AUTHORIZATION, rebuilt);
    Outcome::Signed
}

// Reached from `crate::fuzzing`; these need the private items above.
#[cfg(feature = "fuzzing")]
pub(crate) mod fuzzing {
    use super::*;

    /// Whether an `Authorization` value reads as a signature this module redoes.
    pub fn claim(value: &str) -> bool {
        super::claim(value).is_some()
    }

    /// The canonical path and query that a signature for `service` covers.
    pub fn canonical(uri: &Uri, service: &str) -> (String, String) {
        (
            canonical_path(uri.path(), service),
            canonical_query(uri.query()),
        )
    }

    /// The `Authorization` a client holding `keys` sends, or `None` where this module cannot sign.
    pub fn sign(
        keys: &Keys,
        method: &str,
        uri: &Uri,
        headers: &HeaderMap,
        scope: &str,
        signed: &str,
        payload: &str,
    ) -> Option<String> {
        let credential = format!(
            "Credential={}/{scope}, SignedHeaders={signed}",
            keys.access_key
        );
        let draft = format!("{ALGORITHM} {credential}, Signature={}", "0".repeat(64));
        let claim = super::claim(&draft)?;
        let sent = Sent {
            method,
            uri,
            headers,
        };
        let value = signature(&sent, &claim, &claim.signed, payload, &keys.secret_key)?;
        Some(format!("{ALGORITHM} {credential}, Signature={value}"))
    }

    /// `resign` on one target: `Ok(true)` signed again, `Ok(false)` left alone, `Err` refused.
    pub fn resign(
        method: &str,
        uri: &Uri,
        original: &HeaderMap,
        outgoing: &mut HeaderMap,
        payload: &str,
        stand_in: &Keys,
        real: &Keys,
    ) -> Result<bool, &'static str> {
        let sent = Sent {
            method,
            uri,
            headers: original,
        };
        match super::resign(&sent, uri, outgoing, payload, stand_in, real) {
            Outcome::Signed => Ok(true),
            Outcome::Untouched => Ok(false),
            Outcome::Refused(why) => Err(why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    // Method, target, headers, the names signed, payload digest, signature.
    type Example<'a> = (
        &'a str,
        &'a str,
        Vec<(&'a str, &'a str)>,
        &'a str,
        &'a str,
        &'a str,
    );

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn keys(access_key: &str, secret_key: &str, token: Option<&str>) -> Keys {
        Keys {
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            session_token: token.map(str::to_owned),
        }
    }

    // What a client with `keys` would put in `Authorization`.
    fn signed_by(
        keys: &Keys,
        method: &str,
        uri: &Uri,
        map: &HeaderMap,
        scope: &str,
        names: &str,
        payload: &str,
    ) -> String {
        let draft = format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={names}, Signature={}",
            keys.access_key,
            "0".repeat(64)
        );
        let claim = claim(&draft).unwrap();
        let sent = Sent {
            method,
            uri,
            headers: map,
        };
        let value = signature(&sent, &claim, &claim.signed, payload, &keys.secret_key).unwrap();
        draft.replace(&"0".repeat(64), &value)
    }

    #[test]
    fn the_documented_examples_produce_their_documented_signatures() {
        // The example from the Signature Version 4 documentation.
        let iam = keys(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
        );
        let map = headers(&[
            ("host", "iam.amazonaws.com"),
            (
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            ("x-amz-date", "20150830T123600Z"),
        ]);
        let uri: Uri = "/?Action=ListUsers&Version=2010-05-08".parse().unwrap();
        let value = signed_by(
            &iam,
            "GET",
            &uri,
            &map,
            "20150830/us-east-1/iam/aws4_request",
            "content-type;host;x-amz-date",
            EMPTY,
        );
        assert!(
            value.ends_with("5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"),
            "{value}"
        );

        // The examples from the S3 documentation: a ranged read, a write to
        // a key with a character that must be escaped, and two listings.
        let s3 = keys(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
        );
        let scope = "20130524/us-east-1/s3/aws4_request";
        let host = ("host", "examplebucket.s3.amazonaws.com");
        let date = ("x-amz-date", "20130524T000000Z");
        let put = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";
        let cases: [Example<'_>; 4] = [
            (
                "GET",
                "/test.txt",
                vec![host, ("range", "bytes=0-9"), (CONTENT_SHA256, EMPTY), date],
                "host;range;x-amz-content-sha256;x-amz-date",
                EMPTY,
                "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            ),
            (
                "PUT",
                "/test$file.text",
                vec![
                    host,
                    ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                    (CONTENT_SHA256, put),
                    date,
                    ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ],
                "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
                put,
                "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
            ),
            (
                "GET",
                "/?lifecycle",
                vec![host, (CONTENT_SHA256, EMPTY), date],
                "host;x-amz-content-sha256;x-amz-date",
                EMPTY,
                "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
            ),
            (
                "GET",
                "/?max-keys=2&prefix=J",
                vec![host, (CONTENT_SHA256, EMPTY), date],
                "host;x-amz-content-sha256;x-amz-date",
                EMPTY,
                "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            ),
        ];
        for (method, target, pairs, names, payload, expected) in cases {
            let uri: Uri = target.parse().unwrap();
            let value = signed_by(&s3, method, &uri, &headers(&pairs), scope, names, payload);
            assert!(value.ends_with(expected), "{method} {target}: {value}");
        }
    }

    #[test]
    fn paths_queries_and_headers_are_reduced_to_one_spelling() {
        // However the client escaped a key, S3 signs one form of it.
        for wire in ["/a%20b/c%2fd/e~f", "/a%20b/c%2Fd/e%7Ef"] {
            assert_eq!(canonical_path(wire, "s3"), "/a%20b/c%2Fd/e~f");
        }
        assert_eq!(canonical_path("/a%20b", "execute-api"), "/a%2520b");
        assert_eq!(canonical_path("/", "s3"), "/");
        assert_eq!(canonical_path("", "sts"), "/");
        assert_eq!(canonical_path("/100%", "s3"), "/100%25");
        // Parameters sort by name, then value; a bare name has an empty value.
        assert_eq!(
            canonical_query(Some("b=2&a=%7e&a=1&c&d=x+y&e=%2f")),
            "a=1&a=~&b=2&c=&d=x%2By&e=%2F"
        );
        assert_eq!(canonical_query(None), "");
        let map = headers(&[
            ("x-amz-meta", "  a   b  "),
            ("host", "example.com"),
            ("x-amz-meta", "c"),
        ]);
        assert_eq!(
            canonical_headers(&map, &["host", "x-amz-meta"]).unwrap(),
            b"host:example.com\nx-amz-meta:a b,c\n"
        );
        assert!(canonical_headers(&map, &["host", "range"]).is_none());
    }

    #[test]
    fn only_well_formed_header_signatures_are_recognised() {
        let good = format!(
            "{ALGORITHM} Credential=AKIA/20250101/eu-west-1/s3/aws4_request,SignedHeaders=host;x-amz-date,Signature={}",
            "a".repeat(64)
        );
        let parsed = claim(&good).unwrap();
        assert_eq!(
            (parsed.access_key, parsed.region, parsed.service),
            ("AKIA", "eu-west-1", "s3")
        );
        assert_eq!(parsed.signed, ["host", "x-amz-date"]);
        for broken in [
            good.replace(ALGORITHM, "AWS4-ECDSA-P256-SHA256"),
            good.replace("aws4_request", "aws4"),
            good.replace("host;", ""),
            good.replace("x-amz-date", "X-Amz-Date"),
            good.replace(&"a".repeat(64), "abc"),
            good.replace("Credential=AKIA/", "Credential=/"),
            format!("{good},Signature={}", "b".repeat(64)),
            format!("{good},Extra=1"),
            good.replace(",SignedHeaders=host;x-amz-date", ""),
        ] {
            assert!(claim(&broken).is_none(), "{broken}");
        }
    }

    // A request as a client holding the stand-in pair would send it.
    fn from_client(stand_in: &Keys, extra: &[(&str, &str)], names: &str) -> (Uri, HeaderMap) {
        let uri: Uri = "/bucket/a%20key?versionId=1".parse().unwrap();
        let mut map = headers(&[
            ("host", "s3.corp.test"),
            ("x-amz-date", "20250101T000000Z"),
            (CONTENT_SHA256, "UNSIGNED-PAYLOAD"),
        ]);
        map.extend(headers(extra));
        let value = signed_by(
            stand_in,
            "PUT",
            &uri,
            &map,
            "20250101/us-east-1/s3/aws4_request",
            names,
            "UNSIGNED-PAYLOAD",
        );
        map.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        (uri, map)
    }

    fn outcome(
        uri: &Uri,
        original: &HeaderMap,
        outgoing: &mut HeaderMap,
        payload: &str,
        pair: (&Keys, &Keys),
    ) -> Outcome {
        let sent = Sent {
            method: "PUT",
            uri,
            headers: original,
        };
        resign(&sent, uri, outgoing, payload, pair.0, pair.1)
    }

    #[test]
    fn a_request_signed_with_the_stand_in_leaves_signed_with_the_real_pair() {
        let fake = keys(
            "AKIAFAKE00000000WXYZ",
            "fake_value_secret",
            Some("fake_value_token"),
        );
        let real = keys("AKIAREAL", "real/secret+key", Some("real-session-token"));
        let names =
            "connection;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
        let (uri, original) = from_client(
            &fake,
            &[
                ("x-amz-security-token", "fake_value_token"),
                ("connection", "keep-alive"),
                ("content-length", "3"),
            ],
            names,
        );
        // What the proxy sends: no hop-by-hop header.
        let mut outgoing = original.clone();
        outgoing.remove("connection");
        let result = outcome(
            &uri,
            &original,
            &mut outgoing,
            "UNSIGNED-PAYLOAD",
            (&fake, &real),
        );
        assert_eq!(result, Outcome::Signed);
        assert_eq!(outgoing["x-amz-security-token"], "real-session-token");
        let value = outgoing[header::AUTHORIZATION].to_str().unwrap().to_owned();
        assert!(value.contains("Credential=AKIAREAL/20250101/us-east-1/s3/aws4_request"));
        assert!(
            value.contains("SignedHeaders=content-length;host;x-amz-content-sha256;x-amz-date;x-amz-security-token,")
        );
        assert!(!value.contains("fake") && !value.contains("real/secret"));
        // It is exactly what a client holding the real pair would have sent.
        let mut expected = outgoing.clone();
        expected.remove(header::AUTHORIZATION);
        let direct = signed_by(
            &real,
            "PUT",
            &uri,
            &expected,
            "20250101/us-east-1/s3/aws4_request",
            "content-length;host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
            "UNSIGNED-PAYLOAD",
        );
        assert_eq!(value, direct);

        // Over HTTP/2 a request names its scheme and host in its target. The
        // signature covers the path and the query, which are the same.
        let whole: Uri = format!("https://s3.corp.test{uri}").parse().unwrap();
        let mut again = original.clone();
        again.remove("connection");
        assert_eq!(
            outcome(
                &whole,
                &original,
                &mut again,
                "UNSIGNED-PAYLOAD",
                (&fake, &real)
            ),
            Outcome::Signed
        );
        assert_eq!(again[header::AUTHORIZATION].to_str().unwrap(), value);

        // An identity without a token sends none, and one the client did not
        // send is added and signed.
        let plain = keys("AKIAREAL", "real/secret+key", None);
        let mut outgoing = original.clone();
        assert_eq!(
            outcome(
                &uri,
                &original,
                &mut outgoing,
                "UNSIGNED-PAYLOAD",
                (&fake, &plain)
            ),
            Outcome::Signed
        );
        assert!(!outgoing.contains_key("x-amz-security-token"));
        let bare = keys("AKIAFAKE00000000WXYZ", "fake_value_secret", None);
        let (uri, original) = from_client(&bare, &[], "host;x-amz-content-sha256;x-amz-date");
        let mut outgoing = original.clone();
        assert_eq!(
            outcome(
                &uri,
                &original,
                &mut outgoing,
                "UNSIGNED-PAYLOAD",
                (&bare, &real)
            ),
            Outcome::Signed
        );
        let value = outgoing[header::AUTHORIZATION].to_str().unwrap();
        assert!(
            value.contains("x-amz-date;x-amz-security-token,"),
            "{value}"
        );
    }

    #[test]
    fn what_cannot_be_reproduced_is_refused_and_other_keys_are_left_alone() {
        let fake = keys("AKIAFAKE00000000WXYZ", "fake_value_secret", None);
        let real = keys("AKIAREAL", "real/secret+key", None);
        let names = "host;x-amz-content-sha256;x-amz-date";
        let (uri, original) = from_client(&fake, &[], names);
        let refused = |original: &HeaderMap, uri: &Uri, payload: &str| {
            let mut outgoing = original.clone();
            let result = outcome(uri, original, &mut outgoing, payload, (&fake, &real));
            // Nothing was signed with the real key.
            assert_eq!(
                outgoing[header::AUTHORIZATION],
                original[header::AUTHORIZATION]
            );
            match result {
                Outcome::Refused(reason) => reason,
                other => panic!("{other:?}"),
            }
        };
        // A request changed after signing, or signed with another secret.
        let other: Uri = "/bucket/another".parse().unwrap();
        assert!(refused(&original, &other, "UNSIGNED-PAYLOAD").contains("could not be reproduced"));
        assert!(refused(&original, &uri, EMPTY).contains("could not be reproduced"));
        let mut altered = original.clone();
        altered.insert("x-amz-date", HeaderValue::from_static("20250101T000001Z"));
        assert!(refused(&altered, &uri, "UNSIGNED-PAYLOAD").contains("could not be reproduced"));
        let streaming = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
        assert!(refused(&original, &uri, streaming).contains("signed chunks"));
        let mut variant = original.clone();
        let value = original[header::AUTHORIZATION].to_str().unwrap();
        let value = value.replace(ALGORITHM, "AWS4-ECDSA-P256-SHA256");
        variant.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        assert!(refused(&variant, &uri, "UNSIGNED-PAYLOAD").contains("only AWS4-HMAC-SHA256"));

        // A presigned URL has no header to rewrite.
        let presigned: Uri = "/bucket/key?X-Amz-Credential=AKIAFAKE00000000WXYZ%2F20250101"
            .parse()
            .unwrap();
        let bare = headers(&[("host", "s3.corp.test")]);
        let sent = Sent {
            method: "GET",
            uri: &presigned,
            headers: &bare,
        };
        assert!(applies(&sent, &fake));
        let mut outgoing = bare.clone();
        assert!(matches!(
            resign(&sent, &presigned, &mut outgoing, EMPTY, &fake, &real),
            Outcome::Refused(reason) if reason.contains("presigned")
        ));

        // The command's own key, or no signature at all, is not this
        // module's business.
        let own = keys("AKIAOWNKEY", "own-secret", None);
        let (uri, theirs) = from_client(&own, &[], names);
        let mut outgoing = theirs.clone();
        assert_eq!(
            outcome(
                &uri,
                &theirs,
                &mut outgoing,
                "UNSIGNED-PAYLOAD",
                (&fake, &real)
            ),
            Outcome::Untouched
        );
        assert_eq!(outgoing, theirs);
        let mut anonymous = bare.clone();
        assert_eq!(
            outcome(&uri, &bare, &mut anonymous, EMPTY, (&fake, &real)),
            Outcome::Untouched
        );
    }
}
