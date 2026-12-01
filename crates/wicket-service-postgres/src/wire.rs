//! The part of the PostgreSQL wire protocol (3.0 and 3.2) that the service
//! reads and writes itself: the first packet of a connection and the messages
//! up to the first ReadyForQuery. Everything after that is relayed unread.
//!
//! Integers are big-endian. A message length counts itself but not the type
//! byte. A string ends with a zero byte.
//!
//! The readers take exactly one packet off the stream and keep no buffer, so
//! bytes a peer sent early are still in the stream when the relay takes over.
use std::{io, ops::RangeInclusive};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const SSL_REQUEST: u32 = 80_877_103;
pub(crate) const GSSENC_REQUEST: u32 = 80_877_104;
pub(crate) const CANCEL_REQUEST: u32 = 80_877_102;
pub(crate) const PROTOCOL_3_0: u32 = 0x0003_0000;
pub(crate) const PROTOCOL_3_2: u32 = 0x0003_0002;

/// PostgreSQL's own limit on the first packet of a connection.
pub(crate) const MAX_STARTUP: u32 = 10_000;
/// The largest message accepted from the server before the relay starts.
/// Authentication requests, parameters and errors are far smaller.
pub(crate) const MAX_MESSAGE: u32 = 64 * 1024;
/// A cancel key has 4 bytes in protocol 3.0 and up to 256 in 3.2.
pub(crate) const KEY_LENGTHS: RangeInclusive<usize> = 4..=256;

/// What a client sends to ask for TLS.
pub(crate) const SSL_REQUEST_PACKET: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

/// A packet that does not follow the protocol.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Malformed(pub(crate) &'static str);

impl From<Malformed> for io::Error {
    fn from(flaw: Malformed) -> Self {
        Self::new(io::ErrorKind::InvalidData, flaw.0)
    }
}

/// The fields of an ErrorResponse or NoticeResponse: a code and its text.
pub(crate) type Fields = Vec<(u8, String)>;

fn string(bytes: &[u8]) -> Result<(&[u8], &[u8]), Malformed> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Malformed("a string has no terminator"))?;
    Ok((&bytes[..end], &bytes[end + 1..]))
}

/// The first packet of a connection. It has a length but no type byte.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum First {
    SslRequest,
    GssEncRequest,
    Cancel {
        pid: u32,
        key: Vec<u8>,
    },
    /// `body` is the parameter list, still unparsed: its layout depends on
    /// the version.
    Startup {
        version: u32,
        body: Vec<u8>,
    },
}

/// `packet` is the first packet without its length field.
pub(crate) fn first(packet: &[u8]) -> Result<First, Malformed> {
    let (code, rest) = packet
        .split_first_chunk::<4>()
        .ok_or(Malformed("the first packet is too short"))?;
    match u32::from_be_bytes(*code) {
        SSL_REQUEST if rest.is_empty() => Ok(First::SslRequest),
        GSSENC_REQUEST if rest.is_empty() => Ok(First::GssEncRequest),
        SSL_REQUEST | GSSENC_REQUEST => Err(Malformed("an encryption request carries no data")),
        CANCEL_REQUEST => {
            let (pid, key) = rest
                .split_first_chunk::<4>()
                .ok_or(Malformed("a cancel request names no process"))?;
            if !KEY_LENGTHS.contains(&key.len()) {
                return Err(Malformed("a cancel key has 4 to 256 bytes"));
            }
            Ok(First::Cancel {
                pid: u32::from_be_bytes(*pid),
                key: key.to_vec(),
            })
        }
        version => Ok(First::Startup {
            version,
            body: rest.to_vec(),
        }),
    }
}

/// Reads the first packet and nothing after it. A length outside what
/// PostgreSQL accepts is refused before anything is allocated: the first
/// bytes of a TLS handshake, for one, read as a length of several hundred
/// megabytes.
pub(crate) async fn read_first<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<First> {
    let length = reader.read_u32().await?;
    if !(8..=MAX_STARTUP).contains(&length) {
        return Err(Malformed("the first packet has an impossible length").into());
    }
    let mut packet = vec![0; length as usize - 4];
    reader.read_exact(&mut packet).await?;
    Ok(first(&packet)?)
}

/// The name and value pairs of a StartupMessage, in the order sent.
pub(crate) fn parameters(mut body: &[u8]) -> Result<Vec<(String, String)>, Malformed> {
    let text = |bytes: &[u8]| {
        String::from_utf8(bytes.to_vec()).map_err(|_| Malformed("a parameter is not UTF-8"))
    };
    let mut found: Vec<(String, String)> = Vec::new();
    loop {
        let (name, rest) = string(body)?;
        if name.is_empty() {
            return if rest.is_empty() {
                Ok(found)
            } else {
                Err(Malformed("bytes follow the end of the parameters"))
            };
        }
        let (value, rest) = string(rest)?;
        let name = text(name)?;
        if found.iter().any(|(known, _)| *known == name) {
            return Err(Malformed("a parameter appears twice"));
        }
        found.push((name, text(value)?));
        body = rest;
    }
}

/// A message with a type byte, as either side sends after the first packet.
pub(crate) fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Reads one message and nothing after it. `limit` bounds the body.
pub(crate) async fn read_message<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    limit: u32,
) -> io::Result<(u8, Vec<u8>)> {
    let kind = reader.read_u8().await?;
    let length = reader.read_u32().await?;
    if length < 4 || length - 4 > limit {
        return Err(Malformed("a message has an impossible length").into());
    }
    let mut body = vec![0; length as usize - 4];
    reader.read_exact(&mut body).await?;
    Ok((kind, body))
}

fn strings<'a>(pairs: impl IntoIterator<Item = &'a str>) -> Vec<u8> {
    let mut out = Vec::new();
    for text in pairs {
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    }
    out
}

pub(crate) fn startup(version: u32, parameters: &[(&str, &str)]) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend(strings(
        parameters.iter().flat_map(|(name, value)| [*name, *value]),
    ));
    body.push(0);
    let mut out = (body.len() as u32 + 4).to_be_bytes().to_vec();
    out.extend(body);
    out
}

pub(crate) fn cancel_request(pid: u32, key: &[u8]) -> Vec<u8> {
    let mut out = (key.len() as u32 + 12).to_be_bytes().to_vec();
    out.extend_from_slice(&CANCEL_REQUEST.to_be_bytes());
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(key);
    out
}

/// PasswordMessage: the password in clear text, or its MD5 response.
pub(crate) fn password(secret: &[u8]) -> Vec<u8> {
    let mut body = secret.to_vec();
    body.push(0);
    message(b'p', &body)
}

/// SASLInitialResponse: the chosen mechanism and the client's first message.
pub(crate) fn sasl_initial(mechanism: &str, data: &[u8]) -> Vec<u8> {
    let mut body = strings([mechanism]);
    body.extend_from_slice(&(data.len() as u32).to_be_bytes());
    body.extend_from_slice(data);
    message(b'p', &body)
}

/// What a server asks for, or grants, in an `R` message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Authentication {
    Ok,
    CleartextPassword,
    Md5Password([u8; 4]),
    /// The SASL mechanisms on offer.
    Sasl(Vec<String>),
    SaslContinue(Vec<u8>),
    SaslFinal(Vec<u8>),
    /// Kerberos, GSSAPI, SSPI, or a request newer than this code.
    Unsupported(u32),
}

pub(crate) fn authentication(body: &[u8]) -> Result<Authentication, Malformed> {
    let (code, rest) = body
        .split_first_chunk::<4>()
        .ok_or(Malformed("an authentication request is too short"))?;
    match (u32::from_be_bytes(*code), rest) {
        (0, []) => Ok(Authentication::Ok),
        (3, []) => Ok(Authentication::CleartextPassword),
        (5, [a, b, c, d]) => Ok(Authentication::Md5Password([*a, *b, *c, *d])),
        (0 | 3 | 5, _) => Err(Malformed("an authentication request has the wrong length")),
        (10, mut list) => {
            let mut mechanisms = Vec::new();
            loop {
                let (name, rest) = string(list)?;
                if name.is_empty() {
                    return Ok(Authentication::Sasl(mechanisms));
                }
                mechanisms.push(String::from_utf8_lossy(name).into_owned());
                list = rest;
            }
        }
        (11, data) => Ok(Authentication::SaslContinue(data.to_vec())),
        (12, data) => Ok(Authentication::SaslFinal(data.to_vec())),
        (other, _) => Ok(Authentication::Unsupported(other)),
    }
}

pub(crate) fn authentication_message(request: &Authentication) -> Vec<u8> {
    let (code, data): (u32, Vec<u8>) = match request {
        Authentication::Ok => (0, Vec::new()),
        Authentication::CleartextPassword => (3, Vec::new()),
        Authentication::Md5Password(salt) => (5, salt.to_vec()),
        Authentication::Sasl(mechanisms) => {
            let mut list = strings(mechanisms.iter().map(String::as_str));
            list.push(0);
            (10, list)
        }
        Authentication::SaslContinue(data) => (11, data.clone()),
        Authentication::SaslFinal(data) => (12, data.clone()),
        Authentication::Unsupported(code) => (*code, Vec::new()),
    };
    let mut body = code.to_be_bytes().to_vec();
    body.extend(data);
    message(b'R', &body)
}

/// The body of an ErrorResponse or NoticeResponse.
pub(crate) fn error_fields(mut body: &[u8]) -> Result<Fields, Malformed> {
    let mut fields = Vec::new();
    loop {
        match body.split_first() {
            None => return Err(Malformed("an error has no terminator")),
            Some((0, _)) => return Ok(fields),
            Some((code, rest)) => {
                let (value, rest) = string(rest)?;
                fields.push((*code, String::from_utf8_lossy(value).into_owned()));
                body = rest;
            }
        }
    }
}

pub(crate) fn error_response<V: AsRef<str>>(fields: &[(u8, V)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (code, value) in fields {
        body.push(*code);
        body.extend(strings([value.as_ref()]));
    }
    body.push(0);
    message(b'E', &body)
}

/// A SQLSTATE: five digits or capital letters.
pub(crate) fn sqlstate(code: &str) -> bool {
    code.len() == 5
        && code
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

/// The body of BackendKeyData: the server process and its cancel key.
pub(crate) fn backend_key(body: &[u8]) -> Result<(u32, &[u8]), Malformed> {
    let (pid, key) = body
        .split_first_chunk::<4>()
        .ok_or(Malformed("the cancel key names no process"))?;
    if !KEY_LENGTHS.contains(&key.len()) {
        return Err(Malformed("a cancel key has 4 to 256 bytes"));
    }
    Ok((u32::from_be_bytes(*pid), key))
}

pub(crate) fn backend_key_data(pid: u32, key: &[u8]) -> Vec<u8> {
    let mut body = pid.to_be_bytes().to_vec();
    body.extend_from_slice(key);
    message(b'K', &body)
}

/// NegotiateProtocolVersion: the newest version on offer, and the protocol
/// options of the request that are not understood.
pub(crate) fn negotiate_protocol_version(newest: u32, unrecognized: &[&str]) -> Vec<u8> {
    let mut body = newest.to_be_bytes().to_vec();
    body.extend_from_slice(&(unrecognized.len() as u32).to_be_bytes());
    body.extend(strings(unrecognized.iter().copied()));
    message(b'v', &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn pairs<'a>(list: &[(&'a str, &'a str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    // What psql 18 sent to a PostgreSQL 18.1 server.
    const PSQL_STARTUP: &str = "00000037 00030000 7573657200 61707000 646174616261736500 \
        617070646200 6170706c69636174696f6e5f6e616d6500 7073716c00 00";

    #[test]
    fn a_captured_startup_packet_parses_and_is_rebuilt_byte_for_byte() {
        let packet = hex(PSQL_STARTUP);
        let First::Startup { version, body } = first(&packet[4..]).unwrap() else {
            panic!("not a startup packet");
        };
        assert_eq!(version, PROTOCOL_3_0);
        let expected = [
            ("user", "app"),
            ("database", "appdb"),
            ("application_name", "psql"),
        ];
        assert_eq!(parameters(&body).unwrap(), pairs(&expected));
        assert_eq!(startup(PROTOCOL_3_0, &expected), packet);
    }

    #[test]
    fn the_first_packet_is_classified_by_its_code_and_length() {
        assert_eq!(first(&hex("04d2162f")), Ok(First::SslRequest));
        assert_eq!(first(&SSL_REQUEST_PACKET[4..]), Ok(First::SslRequest));
        assert_eq!(first(&hex("04d21630")), Ok(First::GssEncRequest));
        assert!(first(&hex("04d2162f 00")).is_err());
        assert!(first(&hex("04d21630 00")).is_err());
        assert!(first(&hex("04d216")).is_err());

        // A cancel request carries a process id and a key of 4 to 256 bytes,
        // so the whole packet has 16 to 268 bytes.
        let short = cancel_request(125, &[1, 2, 3, 4]);
        assert_eq!(short, hex("00000010 04d2162e 0000007d 01020304"));
        assert_eq!(
            first(&short[4..]),
            Ok(First::Cancel {
                pid: 125,
                key: vec![1, 2, 3, 4]
            })
        );
        let long = cancel_request(7, &[9; 256]);
        assert_eq!(long.len(), 268);
        assert!(matches!(first(&long[4..]), Ok(First::Cancel { pid: 7, key }) if key.len() == 256));
        for key in [0, 3, 257] {
            assert!(
                first(&cancel_request(7, &vec![9; key])[4..]).is_err(),
                "{key}"
            );
        }
        assert!(first(&hex("04d2162e 0000")).is_err());

        // Anything else is a startup request for some version.
        assert_eq!(
            first(&hex("00030002 00")),
            Ok(First::Startup {
                version: PROTOCOL_3_2,
                body: vec![0]
            })
        );
        assert!(matches!(
            first(&hex("00020000 00")),
            Ok(First::Startup {
                version: 0x0002_0000,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn the_first_read_takes_one_packet_and_refuses_impossible_lengths() {
        // Two packets back to back: the second stays in the stream.
        let mut bytes = SSL_REQUEST_PACKET.to_vec();
        bytes.extend(hex(PSQL_STARTUP));
        bytes.extend(b"Q-later");
        let mut stream = bytes.as_slice();
        assert_eq!(read_first(&mut stream).await.unwrap(), First::SslRequest);
        assert!(matches!(
            read_first(&mut stream).await.unwrap(),
            First::Startup { .. }
        ));
        assert_eq!(stream, b"Q-later");

        // The largest packet PostgreSQL takes, and one byte more.
        let mut largest = MAX_STARTUP.to_be_bytes().to_vec();
        largest.extend(PROTOCOL_3_0.to_be_bytes());
        largest.resize(MAX_STARTUP as usize, b'x');
        assert!(read_first(&mut largest.as_slice()).await.is_ok());
        let mut over = (MAX_STARTUP + 1).to_be_bytes().to_vec();
        over.resize(MAX_STARTUP as usize + 1, b'x');
        let error = read_first(&mut over.as_slice()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        // A TLS ClientHello, a length below the minimum, and a short read.
        for bytes in [
            hex("16030100 f1010000"),
            hex("00000007 000300"),
            hex("00000000"),
        ] {
            let error = read_first(&mut bytes.as_slice()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{bytes:?}");
        }
        let error = read_first(&mut hex("00000010 0003").as_slice())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn startup_parameters_must_be_complete_distinct_and_text() {
        assert_eq!(parameters(b"\0"), Ok(Vec::new()));
        assert_eq!(
            parameters(b"user\0app\0options\0\0\0"),
            Ok(pairs(&[("user", "app"), ("options", "")]))
        );
        for (body, why) in [
            (&b""[..], "no terminator at all"),
            (b"user\0app\0", "no final terminator"),
            (b"user\0app", "an unterminated value"),
            (b"user\0", "a name without a value"),
            (b"user\0app\0\0x", "bytes after the terminator"),
            (b"user\0app\0user\0other\0\0", "a repeated name"),
            (b"user\0\xff\xfe\0\0", "a value that is not UTF-8"),
            (b"\xff\0app\0\0", "a name that is not UTF-8"),
        ] {
            assert!(parameters(body).is_err(), "{why}");
        }
    }

    #[test]
    fn server_messages_match_the_bytes_a_real_server_sent() {
        // AuthenticationCleartextPassword and AuthenticationOk.
        let cleartext = hex("52 00000008 00000003");
        assert_eq!(
            authentication_message(&Authentication::CleartextPassword),
            cleartext
        );
        assert_eq!(
            authentication(&cleartext[5..]),
            Ok(Authentication::CleartextPassword)
        );
        assert_eq!(
            authentication_message(&Authentication::Ok),
            hex("52 00000008 00000000")
        );

        // AuthenticationSASL without TLS: one mechanism and an empty name.
        let mut sasl = hex("52 00000017 0000000a");
        sasl.extend(b"SCRAM-SHA-256\0\0");
        let offered = Authentication::Sasl(vec!["SCRAM-SHA-256".into()]);
        assert_eq!(authentication(&sasl[5..]).as_ref(), Ok(&offered));
        assert_eq!(authentication_message(&offered), sasl);
        let both = Authentication::Sasl(vec!["SCRAM-SHA-256-PLUS".into(), "SCRAM-SHA-256".into()]);
        let bytes = authentication_message(&both);
        assert_eq!(authentication(&bytes[5..]), Ok(both));

        for request in [
            Authentication::Md5Password([0x65, 0x5f, 0x3c, 0x3f]),
            Authentication::SaslContinue(b"r=abc,s=AAAA,i=4096".to_vec()),
            Authentication::SaslFinal(b"v=AAAA".to_vec()),
            Authentication::Unsupported(7),
        ] {
            let bytes = authentication_message(&request);
            assert_eq!(authentication(&bytes[5..]), Ok(request));
        }
        for malformed in [
            "000000",
            "00000000 00",
            "00000003 00",
            "00000005 010203",
            "0000000a 5343",
        ] {
            assert!(authentication(&hex(malformed)).is_err(), "{malformed}");
        }

        // NegotiateProtocolVersion: the newest version in full, then names.
        let mut negotiate = hex("76 00000017 00030002 00000001");
        negotiate.extend(b"_pq_.bogus\0");
        assert_eq!(
            negotiate_protocol_version(PROTOCOL_3_2, &["_pq_.bogus"]),
            negotiate
        );

        // BackendKeyData with a 4-byte key (3.0) and a 32-byte key (3.2).
        let short = hex("4b 0000000c 0000007d 0a0b0c0d");
        assert_eq!(backend_key(&short[5..]), Ok((125, &[10u8, 11, 12, 13][..])));
        assert_eq!(backend_key_data(125, &[10, 11, 12, 13]), short);
        let long = backend_key_data(125, &[7; 32]);
        assert_eq!(long[..9], hex("4b 00000028 0000007d"));
        assert_eq!(backend_key(&long[5..]), Ok((125, &[7u8; 32][..])));
        assert!(backend_key(&hex("0000007d 0a0b0c")).is_err());
        assert!(backend_key(&[1; 4 + 257]).is_err());
        assert!(backend_key(&hex("0000")).is_err());

        // ReadyForQuery.
        assert_eq!(message(b'Z', b"I"), hex("5a 00000005 49"));
    }

    #[test]
    fn an_error_keeps_its_fields_through_parsing_and_rebuilding() {
        // What PostgreSQL 18.1 answered to a wrong password.
        let fields = [
            (b'S', "FATAL"),
            (b'V', "FATAL"),
            (b'C', "28P01"),
            (b'M', "password authentication failed for user \"app\""),
            (b'F', "auth.c"),
            (b'L', "317"),
            (b'R', "auth_failed"),
        ];
        let bytes = error_response(&fields);
        assert_eq!(bytes[..5], hex("45 00000063"));
        let parsed = error_fields(&bytes[5..]).unwrap();
        let expected: Fields = fields
            .iter()
            .map(|(code, value)| (*code, (*value).to_owned()))
            .collect();
        assert_eq!(parsed, expected);
        assert_eq!(error_response(&parsed), bytes);

        assert_eq!(error_fields(b"\0"), Ok(Vec::new()));
        assert!(error_fields(b"").is_err());
        assert!(error_fields(b"Mno terminator").is_err());
        assert!(error_fields(b"Mno final zero\0").is_err());

        for (code, valid) in [
            ("28P01", true),
            ("57014", true),
            ("2801", false),
            ("28p01", false),
            ("28P011", false),
            ("28 01", false),
        ] {
            assert_eq!(sqlstate(code), valid, "{code}");
        }
    }

    #[tokio::test]
    async fn a_message_read_stops_at_its_end_and_at_the_limit() {
        let mut bytes = message(b'S', b"TimeZone\0UTC\0");
        bytes.extend(message(b'Z', b"I"));
        let mut stream = bytes.as_slice();
        assert_eq!(
            read_message(&mut stream, MAX_MESSAGE).await.unwrap(),
            (b'S', b"TimeZone\0UTC\0".to_vec())
        );
        assert_eq!(stream, hex("5a 00000005 49"));

        let exact = message(b'N', &[b'x'; 16]);
        assert!(read_message(&mut exact.as_slice(), 16).await.is_ok());
        let error = read_message(&mut exact.as_slice(), 15).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // A length that does not even cover itself.
        let error = read_message(&mut hex("5a 00000003").as_slice(), 16)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn client_messages_have_the_documented_layout() {
        let mut expected = hex("70 0000000b");
        expected.extend(b"pencil\0");
        assert_eq!(password(b"pencil"), expected);

        let first = b"n,,n=,r=abc";
        let mut expected = hex("70 00000021");
        expected.extend(b"SCRAM-SHA-256\0");
        expected.extend(hex("0000000b"));
        expected.extend(first);
        assert_eq!(sasl_initial("SCRAM-SHA-256", first), expected);
    }
}
