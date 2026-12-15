#![no_main]
//! The Redis service's reading of what a client sends: the framer that every
//! command passes through, and the parser of the commands a client of a
//! loopback port sends before it has signed in.
//!
//! The framer gives the same output however the bytes are cut, writes a
//! well-formed stream, and lets no command through that would change the
//! connection's user or point the client at another server. Names and options
//! are compared the way the server compares them: as C strings, in any case.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use wicket_service_redis::fuzzing::{Argv, Framer, auth, encode, gate_command};

const WORDS: [&[u8]; 18] = [
    b"AUTH",
    b"auth",
    b"HELLO",
    b"3",
    b"SETNAME",
    b"CLIENT",
    b"CAPA",
    b"redirect",
    b"MAINT_NOTIFICATIONS",
    b"CLUSTER",
    b"SLOTS",
    b"RESET",
    b"MIGRATE",
    b"SENTINEL",
    b"GET",
    b"default",
    b"AUTH\0x",
    b"",
];
const TOPOLOGY: [&[u8]; 5] = [b"SLOTS", b"SHARDS", b"NODES", b"REPLICAS", b"SLAVES"];

// Client bytes: commands built from the words the rules look for, inline
// lines, and anything at all in between.
fn stream(u: &mut Unstructured<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for _ in 0..u.int_in_range(0..=6)? {
        match u.int_in_range(0..=7)? {
            0 => out.extend_from_slice(u.arbitrary()?),
            1 => {
                out.extend_from_slice(u.arbitrary::<&str>()?.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            _ => {
                let mut argv: Argv = Vec::new();
                for _ in 0..u.int_in_range(1..=6)? {
                    argv.push(match u.arbitrary()? {
                        true => WORDS[u.choose_index(WORDS.len())?].to_vec(),
                        false => u.arbitrary::<Vec<u8>>()?,
                    });
                }
                out.extend(encode(&argv));
            }
        }
    }
    Ok(out)
}

// A length line as the framer writes it: a marker, a number without a
// leading zero, CRLF. `None` when the stream ends inside it.
fn length(stream: &[u8], marker: u8) -> Option<(usize, &[u8])> {
    let (&first, rest) = stream.split_first()?;
    assert_eq!(first, marker, "{:?}", String::from_utf8_lossy(stream));
    let Some(end) = rest.iter().position(|&b| b == b'\r') else {
        assert!(rest.iter().all(u8::is_ascii_digit));
        return None;
    };
    let digits = std::str::from_utf8(&rest[..end]).expect("digits");
    let number: usize = digits.parse().expect("a length");
    assert_eq!(number.to_string(), digits);
    match rest.get(end + 1) {
        None => None,
        Some(b'\n') => Some((number, &rest[end + 2..])),
        Some(other) => panic!("a CR followed by {other}"),
    }
}

// The commands of the upstream stream, each with whether it is whole: only
// the last can be cut off, where the input ended inside it.
fn commands(mut stream: &[u8]) -> Vec<(Argv, bool)> {
    let mut found = Vec::new();
    while !stream.is_empty() {
        let Some((count, mut rest)) = length(stream, b'*') else {
            found.push((Vec::new(), false));
            break;
        };
        assert!(count > 0);
        let mut argv = Vec::new();
        let mut whole = true;
        for _ in 0..count {
            let Some((size, after)) = length(rest, b'$') else {
                whole = false;
                break;
            };
            if after.len() < size + 2 {
                whole = false;
                break;
            }
            assert_eq!(&after[size..size + 2], b"\r\n");
            argv.push(after[..size].to_vec());
            rest = &after[size + 2..];
        }
        found.push((argv, whole));
        if !whole {
            break;
        }
        stream = rest;
    }
    found
}

fn is(arg: &[u8], word: &[u8]) -> bool {
    arg.split(|&b| b == 0)
        .next()
        .unwrap_or_default()
        .eq_ignore_ascii_case(word)
}

// What the server would do with each command that left: nothing that signs
// in as anyone but the service's user, resets it, or names other servers.
// `expected_auth` is the service's own AUTH, and `pair` the user and password
// it puts in a HELLO.
fn harmless(out: &[u8], expected_auth: &Argv, pair: &[Vec<u8>]) {
    for (argv, whole) in commands(out) {
        let Some(name) = argv.first() else {
            continue;
        };
        for word in [&b"RESET"[..], b"MIGRATE", b"SENTINEL"] {
            assert!(!is(name, word), "{argv:?}");
        }
        let subcommand = argv.get(1).map(Vec::as_slice).unwrap_or_default();
        if is(name, b"AUTH") {
            assert!(whole);
            assert_eq!(&argv, expected_auth);
        }
        if is(name, b"HELLO") {
            assert!(whole);
            let mut at = 2;
            while at < argv.len() {
                let more = argv.len() - 1 - at;
                if is(&argv[at], b"AUTH") && more >= 2 {
                    assert_eq!(&argv[at + 1..at + 3], pair, "{argv:?}");
                    at += 3;
                } else if is(&argv[at], b"SETNAME") && more >= 1 {
                    at += 2;
                } else {
                    // The server refuses the whole command.
                    break;
                }
            }
        }
        if is(name, b"CLIENT") {
            assert!(!is(subcommand, b"MAINT_NOTIFICATIONS"));
            if is(subcommand, b"CAPA") {
                assert!(
                    !argv[2..]
                        .iter()
                        .any(|capability| is(capability, b"redirect"))
                );
            }
        }
        if is(name, b"CLUSTER") {
            assert!(
                !TOPOLOGY.iter().any(|word| is(subcommand, word)),
                "{argv:?}"
            );
        }
    }
}

// What the framer sends upstream for the input fed in one piece or cut at
// `cuts`, and whether it ended the connection. The reason it gives may name
// whichever flaw of a bad length line it saw first in the bytes it had.
fn framed(
    credential: &Option<(Option<Vec<u8>>, Vec<u8>)>,
    input: &[u8],
    cuts: &[usize],
) -> (Vec<u8>, bool) {
    let mut framer = Framer::new(credential.clone());
    let (mut out, mut failed, mut at) = (Vec::new(), None, 0);
    for cut in cuts.iter().copied().chain([input.len()]) {
        let result = framer.feed(&input[at..cut], &mut out);
        at = cut;
        match (result, failed) {
            (Err(error), None) => failed = Some(error),
            // Once the connection is over, it stays over, with nothing more sent.
            (Err(error), Some(first)) => assert_eq!(error, first),
            (Ok(()), Some(_)) => panic!("input accepted after a violation"),
            (Ok(()), None) => {}
        }
    }
    (out, failed.is_some())
}

fn frames(u: &mut Unstructured<'_>) -> Result<()> {
    let credential = match u.int_in_range(0..=2)? {
        0 => None,
        1 => Some((None, u.arbitrary()?)),
        _ => Some((Some(u.arbitrary()?), u.arbitrary()?)),
    };
    let mut cuts = Vec::new();
    for _ in 0..u.int_in_range(0..=6)? {
        cuts.push(u.arbitrary::<u16>()?);
    }
    let input = match u.arbitrary()? {
        true => stream(u)?,
        false => u.bytes(u.len())?.to_vec(),
    };
    let mut cuts: Vec<usize> = cuts
        .into_iter()
        .map(|cut| usize::from(cut) % (input.len() + 1))
        .collect();
    cuts.sort_unstable();

    let whole = framed(&credential, &input, &[]);
    assert_eq!(framed(&credential, &input, &cuts), whole);
    // Without a credential the service signs in as a direct connection
    // would: as the default user, with no password.
    let (expected_auth, pair) = match credential {
        Some((user, password)) => {
            let hello = vec![
                user.clone().unwrap_or(b"default".to_vec()),
                password.clone(),
            ];
            (auth(user, password), hello)
        }
        None => {
            let pair = vec![b"default".to_vec(), b"nopass".to_vec()];
            ([vec![b"AUTH".to_vec()], pair.clone()].concat(), pair)
        }
    };
    harmless(&whole.0, &expected_auth, &pair);
    Ok(())
}

// The gate reads a command once it is all there, as it was written, and
// waits for more while only part of one has arrived.
fn gate(u: &mut Unstructured<'_>) -> Result<()> {
    let buffer = match u.arbitrary()? {
        true => stream(u)?,
        false => u.bytes(u.len())?.to_vec(),
    };
    let Ok(Some((argv, length))) = gate_command(&buffer) else {
        return Ok(());
    };
    assert!((1..=16).contains(&argv.len()));
    assert!(argv.iter().all(|arg| arg.len() <= 16 * 1024));
    assert_eq!(encode(&argv), &buffer[..length]);
    let step = (length / 64).max(1);
    for cut in (0..length).step_by(step) {
        assert_eq!(gate_command(&buffer[..cut]), Ok(None), "cut at {cut}");
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let _ = match u.arbitrary::<bool>() {
        Ok(true) => frames(&mut u),
        _ => gate(&mut u),
    };
});
