#![no_main]
//! SCRAM-SHA-256 as the service speaks it. The client half answers a real
//! server that has proven nothing yet; the server half answers a command on
//! a loopback port. Each takes whatever the other side sends, and the two
//! halves agree with each other for any password, salt and nonces.
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use wicket_service_postgres::fuzzing::{ScramClient, ScramServer};

const NONCE: &str = "rOprNGfwEbeRWgbNEkqO";
// What RFC 5802 allows in a nonce: printable, without the comma that ends
// an attribute.
const PRINTABLE: &[u8] =
    b"!\"#$%&'()*+-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

fn nonce(u: &mut Unstructured<'_>) -> Result<String> {
    let mut out = String::new();
    for _ in 0..u.int_in_range(1..=24)? {
        out.push(char::from(PRINTABLE[u.choose_index(PRINTABLE.len())?]));
    }
    Ok(out)
}

// The client half against what any server may send first and last.
fn client(u: &mut Unstructured<'_>) -> Result<()> {
    let client = ScramClient::new(NONCE);
    let password: &[u8] = u.arbitrary()?;
    let server_first = match u.arbitrary()? {
        true => u.arbitrary::<String>()?,
        // A well-formed message, so the fuzzer reaches the key derivation.
        false => format!(
            "r={NONCE}{},s={},i={}{}",
            u.arbitrary::<&str>()?,
            BASE64.encode(u.arbitrary::<&[u8]>()?),
            u.int_in_range(0..=64)?,
            u.arbitrary::<&str>()?
        ),
    };
    if let Ok((reply, expected)) = client.respond(password, &server_first) {
        assert!(reply.starts_with(&format!("c=biws,r={NONCE}")), "{reply}");
        assert!(!expected.matches(u.arbitrary()?));
    }
    Ok(())
}

// The server half against what any client may send.
fn server(u: &mut Unstructured<'_>) -> Result<()> {
    let salt: &[u8] = u.arbitrary()?;
    let mut server = ScramServer::new(b"pencil", salt, 1, "server-nonce");
    let _ = server.first(u.arbitrary()?);
    assert_eq!(server.finish(u.arbitrary()?), None);
    Ok(())
}

// One exchange between the two halves.
fn exchange(u: &mut Unstructured<'_>) -> Result<()> {
    let password: &[u8] = u.arbitrary()?;
    let other: &[u8] = u.arbitrary()?;
    let mut salt = u.arbitrary::<Vec<u8>>()?;
    if salt.is_empty() {
        salt.push(0);
    }
    let iterations = u.int_in_range(1..=16)?;
    let client = ScramClient::new(&nonce(u)?);
    let mut server = ScramServer::new(password, &salt, iterations, &nonce(u)?);
    let server_first = server
        .first(&client.first())
        .expect("the server half takes the client half's first message");
    let (client_final, expected) = client
        .respond(password, &server_first)
        .expect("the client half takes the server half's first message");
    let server_final = server
        .finish(&client_final)
        .expect("the server half takes the proof of the right password");
    assert!(expected.matches(&server_final));
    // HMAC pads a short key with zero bytes, so a password and the same one
    // with zeros after it are one key. A password from the environment or
    // the keychain holds no zero byte.
    if other != password && !other.contains(&0) && !password.contains(&0) {
        let (wrong, expected) = client.respond(other, &server_first).expect("a reply");
        assert_eq!(server.finish(&wrong), None);
        assert!(!expected.matches(&server_final));
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let _ = match u.int_in_range(0..=2u8) {
        Ok(0) => client(&mut u),
        Ok(1) => server(&mut u),
        _ => exchange(&mut u),
    };
});
