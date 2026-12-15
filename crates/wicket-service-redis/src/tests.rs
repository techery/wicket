use crate::{
    KIND, Redis,
    frame::{ProtocolError, Requests, encode, substitute},
    policy::{Credential, Rules},
    session,
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    time::timeout,
};
use wicket_service::{Endpoint, Keyring, Listen, Network, Protocol, Run, Target};

const REAL: &[u8] = b"real-secret-9f2c";
const GUESS: &[u8] = b"guess-51d0a7c3";

fn cmd(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    encode(args, &mut out);
    out
}

fn credential() -> Arc<Credential> {
    Arc::new(Credential {
        user: Some(b"app".to_vec()),
        password: REAL.to_vec(),
    })
}

fn rules() -> Rules {
    Rules::new(Some(credential()))
}

fn run_with(rules: Rules, input: &[u8], chunk: usize) -> Result<Vec<u8>, ProtocolError> {
    let mut requests = Requests::new(rules);
    let mut out = Vec::new();
    for piece in input.chunks(chunk.max(1)) {
        requests.feed(piece, &mut out)?;
    }
    assert!(requests.idle());
    Ok(out)
}

fn run(input: &[u8], chunk: usize) -> Result<Vec<u8>, ProtocolError> {
    run_with(rules(), input, chunk)
}

fn refusal(reason: &str) -> Vec<u8> {
    let mut out = Vec::new();
    substitute(reason, &mut out);
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// Canonical requests, as the service emits them.
fn commands(mut bytes: &[u8]) -> Vec<Vec<Vec<u8>>> {
    fn line<'a>(bytes: &mut &'a [u8], sigil: u8) -> &'a [u8] {
        let end = bytes.windows(2).position(|w| w == b"\r\n").unwrap();
        let (line, rest) = bytes.split_at(end);
        *bytes = &rest[2..];
        assert_eq!(line[0], sigil);
        &line[1..]
    }
    fn number(digits: &[u8]) -> usize {
        std::str::from_utf8(digits).unwrap().parse().unwrap()
    }
    let mut all = Vec::new();
    while !bytes.is_empty() {
        let count = number(line(&mut bytes, b'*'));
        let mut argv = Vec::new();
        for _ in 0..count {
            let len = number(line(&mut bytes, b'$'));
            argv.push(bytes[..len].to_vec());
            assert_eq!(&bytes[len..len + 2], b"\r\n");
            bytes = &bytes[len + 2..];
        }
        all.push(argv);
    }
    all
}

// What clients of the go-redis and node-redis kind write in one go when they
// connect, with a later AUTH of the kind a credential provider sends.
fn burst() -> Vec<u8> {
    [
        cmd(&[
            b"HELLO", b"3", b"AUTH", b"default", GUESS, b"SETNAME", b"worker",
        ]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-NAME", b"go-redis(,go1.25)"]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-VER", b"9.14.0"]),
        cmd(&[b"select", b"2"]),
        cmd(&[b"AUTH", GUESS]),
        cmd(&[b"PING"]),
    ]
    .concat()
}

#[test]
fn a_connect_burst_is_rewritten_identically_at_every_split() {
    let expected = [
        cmd(&[b"HELLO", b"3", b"AUTH", b"app", REAL, b"SETNAME", b"worker"]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-NAME", b"go-redis(,go1.25)"]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-VER", b"9.14.0"]),
        cmd(&[b"select", b"2"]),
        cmd(&[b"AUTH", b"app", REAL]),
        cmd(&[b"PING"]),
    ]
    .concat();
    let input = burst();
    for chunk in 1..=input.len() {
        assert_eq!(run(&input, chunk).unwrap(), expected, "chunk {chunk}");
    }
    for split in 0..input.len() {
        let mut requests = Requests::new(rules());
        let mut out = Vec::new();
        requests.feed(&input[..split], &mut out).unwrap();
        requests.feed(&input[split..], &mut out).unwrap();
        assert_eq!(out, expected, "split {split}");
        assert!(requests.idle());
    }
}

#[test]
fn a_pair_the_client_chose_never_goes_upstream() {
    let own = cmd(&[b"AUTH", b"app", REAL]);
    let long = vec![b'p'; 20_000];
    let many: Vec<&[u8]> = [&b"HELLO"[..], b"3"]
        .into_iter()
        .chain([&b"AUTH"[..], b"admin", GUESS].into_iter().cycle().take(18))
        .collect();
    let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (cmd(&[b"AUTH", GUESS]), own.clone()),
        (cmd(&[b"auth", b"admin", GUESS]), own.clone()),
        (
            cmd(&[b"HELLO", b"3", b"AUTH", b"admin", GUESS]),
            cmd(&[b"HELLO", b"3", b"AUTH", b"app", REAL]),
        ),
        (
            cmd(&[b"hello", b"2", b"setname", b"w", b"auth", b"admin", GUESS]),
            cmd(&[b"hello", b"2", b"SETNAME", b"w", b"AUTH", b"app", REAL]),
        ),
        // The server takes the last pair of several.
        (
            cmd(&[
                b"HELLO", b"3", b"AUTH", b"admin", GUESS, b"AUTH", b"admin", GUESS,
            ]),
            cmd(&[b"HELLO", b"3", b"AUTH", b"app", REAL, b"AUTH", b"app", REAL]),
        ),
        // Forms the server answers with a syntax error are not passed on
        // either: no AUTH goes upstream as the client wrote it.
        (
            cmd(&[b"AUTH"]),
            refusal("AUTH takes a password, or a user and a password"),
        ),
        (
            cmd(&[b"AUTH", b"admin", GUESS, b"x"]),
            refusal("AUTH takes a password, or a user and a password"),
        ),
        (
            cmd(&[b"AUTH", b"admin", &long]),
            refusal("AUTH is too long to inspect"),
        ),
        (
            cmd(&[b"HELLO", b"3", b"AUTH", b"admin", &long]),
            refusal("HELLO is too long to inspect"),
        ),
        (cmd(&many), refusal("HELLO is too long to inspect")),
        (
            cmd(&[b"HELLO", b"3", b"AUTH", b"admin"]),
            refusal("HELLO takes AUTH and SETNAME options only"),
        ),
        (
            cmd(&[b"HELLO", b"3", b"BOGUS", b"admin", GUESS]),
            refusal("HELLO takes AUTH and SETNAME options only"),
        ),
        // The server compares names and option words as C strings, so it can
        // take these for AUTH.
        (
            cmd(&[b"AUTH\0x", b"admin", GUESS]),
            refusal("the command name is not printable ASCII"),
        ),
        (
            cmd(&[b"HELLO\0", b"3", b"AUTH", b"admin", GUESS]),
            refusal("the command name is not printable ASCII"),
        ),
        (
            cmd(&[b"HELLO", b"3", b"AUTH\0x", b"admin", GUESS]),
            refusal("HELLO takes AUTH and SETNAME options only"),
        ),
    ];
    for (input, expected) in &cases {
        for chunk in [1, 7, input.len()] {
            let out = run(input, chunk).unwrap();
            let shown = String::from_utf8_lossy(&input[..input.len().min(60)]).into_owned();
            assert_eq!(&out, expected, "{shown:?}");
            assert!(!contains(&out, GUESS) && !contains(&out, b"admin"));
            assert_eq!(commands(&out).len(), 1);
        }
    }
    assert!(!contains(&run(&burst(), 7).unwrap(), GUESS));
}

#[test]
fn without_a_credential_the_clients_auth_becomes_the_nopass_form() {
    // It succeeds exactly when the server's default user takes no password.
    for (input, expected) in [
        (
            cmd(&[b"AUTH", b"admin", GUESS]),
            cmd(&[b"AUTH", b"default", b"nopass"]),
        ),
        (
            cmd(&[b"AUTH", GUESS]),
            cmd(&[b"AUTH", b"default", b"nopass"]),
        ),
        (
            cmd(&[b"HELLO", b"3", b"AUTH", b"admin", GUESS, b"SETNAME", b"w"]),
            cmd(&[
                b"HELLO", b"3", b"AUTH", b"default", b"nopass", b"SETNAME", b"w",
            ]),
        ),
    ] {
        assert_eq!(run_with(Rules::new(None), &input, 5).unwrap(), expected);
    }
    // A password alone belongs to the default user.
    let default_user = Arc::new(Credential {
        user: None,
        password: REAL.to_vec(),
    });
    let input = [
        cmd(&[b"AUTH", b"admin", GUESS]),
        cmd(&[b"HELLO", b"3", b"AUTH", b"admin", GUESS]),
    ]
    .concat();
    let expected = [
        cmd(&[b"AUTH", REAL]),
        cmd(&[b"HELLO", b"3", b"AUTH", b"default", REAL]),
    ]
    .concat();
    assert_eq!(
        run_with(Rules::new(Some(default_user)), &input, 5).unwrap(),
        expected
    );
}

#[test]
fn large_values_stream_without_being_held() {
    let value = vec![b'x'; 3 << 20];
    let input = cmd(&[b"SET", b"k", &value]);
    let mut requests = Requests::new(rules());
    let mut out = Vec::new();
    for piece in input.chunks(64 * 1024) {
        requests.feed(piece, &mut out).unwrap();
        assert!(requests.held() < 64);
    }
    assert!(requests.idle());
    assert_eq!(out, input);
}

#[test]
fn what_would_change_the_user_or_reveal_an_address_is_refused() {
    const TOPOLOGY: &str = "cluster topology is not relayed: this endpoint is one server";
    let cases: Vec<(Vec<u8>, Option<&str>)> = vec![
        (
            cmd(&[b"reset"]),
            Some("RESET would drop this connection's authentication"),
        ),
        (
            cmd(&[b"MIGRATE", b"host", b"6379", b"key", b"0", b"1000"]),
            Some("MIGRATE is not relayed"),
        ),
        (
            cmd(&[b"SENTINEL", b"get-master-addr-by-name", b"main"]),
            Some("Sentinel is not relayed: this endpoint is one server"),
        ),
        (
            cmd(&[b"CLIENT", b"maint_notifications", b"ON"]),
            Some("maintenance notifications carry addresses and are not relayed"),
        ),
        (cmd(&[b"CLUSTER", b"SLOTS"]), Some(TOPOLOGY)),
        (cmd(&[b"cluster", b"shards"]), Some(TOPOLOGY)),
        (cmd(&[b"CLUSTER", b"NODES"]), Some(TOPOLOGY)),
        (cmd(&[b"CLUSTER", b"REPLICAS", b"node"]), Some(TOPOLOGY)),
        (cmd(&[b"CLUSTER", b"SLAVES", b"node"]), Some(TOPOLOGY)),
        (
            cmd(&[b"CLUSTER", b"SLOTS\0x"]),
            Some("the subcommand contains a NUL byte"),
        ),
        (
            cmd(&[b"CLIENT", b"CAPA\0x", b"redirect"]),
            Some("the subcommand contains a NUL byte"),
        ),
        (
            cmd(&[b"CLIENT", &[b's'; 20_000]]),
            Some("the subcommand is too long to inspect"),
        ),
        (
            cmd(&[b"CLUSTER", &[b's'; 20_000], b"x"]),
            Some("the subcommand is too long to inspect"),
        ),
        (
            cmd(&[b"RESET\0", b"x"]),
            Some("the command name is not printable ASCII"),
        ),
        (
            cmd(&[b"RE SET"]),
            Some("the command name is not printable ASCII"),
        ),
        (
            cmd(&[b"PING\xff"]),
            Some("the command name is not printable ASCII"),
        ),
        (cmd(&[&[b'N'; 65]]), Some("the command name is too long")),
        // The rest is the server ACL's to decide.
        (cmd(&[b"CLIENT"]), None),
        (cmd(&[b"CLIENT", b"LIST"]), None),
        (cmd(&[b"CLIENT", b"KILL", b"ID", b"7"]), None),
        (cmd(&[b"CLUSTER"]), None),
        (cmd(&[b"CLUSTER", b"INFO"]), None),
        (cmd(&[b"CLUSTER", b"KEYSLOT", b"k"]), None),
        (cmd(&[b"CONFIG", b"GET", b"requirepass"]), None),
        (cmd(&[b"RESETSTAT"]), None),
        (cmd(&[b""]), None),
        (cmd(&[&[b'N'; 64], b"x"]), None),
    ];
    for (input, reason) in &cases {
        let expected = reason.map_or_else(|| input.clone(), refusal);
        for chunk in [1, 5, input.len()] {
            assert_eq!(&run(input, chunk).unwrap(), &expected);
        }
        // The server quotes at most 128 bytes of an unknown command's name.
        assert!(commands(&expected)[0][0].len() <= 128 || reason.is_none());
    }
    // Refused or not, every command keeps its place.
    let all: Vec<u8> = cases.iter().flat_map(|(input, _)| input.clone()).collect();
    assert_eq!(commands(&run(&all, 4096).unwrap()).len(), cases.len());
}

#[test]
fn refusals_and_rewrites_inside_multi_keep_their_position() {
    let input = [
        cmd(&[b"MULTI"]),
        cmd(&[b"AUTH", GUESS]),
        cmd(&[b"INCR", b"n"]),
        cmd(&[b"RESET"]),
        cmd(&[b"EXEC"]),
    ]
    .concat();
    let expected = [
        cmd(&[b"MULTI"]),
        cmd(&[b"AUTH", b"app", REAL]),
        cmd(&[b"INCR", b"n"]),
        refusal("RESET would drop this connection's authentication"),
        cmd(&[b"EXEC"]),
    ]
    .concat();
    assert_eq!(run(&input, 1).unwrap(), expected);
}

#[test]
fn a_capability_that_asks_for_redirects_is_replaced() {
    let input = [
        cmd(&[b"CLIENT", b"CAPA", b"redirect"]),
        cmd(&[b"client", b"capa", b"other", b"REDIRECT\0x", b"more"]),
        cmd(&[b"CLIENT", b"CAPA", b"other"]),
        cmd(&[b"CLIENT", b"CAPA", b"redirect", &[b'c'; 20_000]]),
        cmd(&[b"PING"]),
    ]
    .concat();
    let expected = [
        cmd(&[b"CLIENT", b"CAPA", b"wicket-no-redirect"]),
        cmd(&[b"client", b"capa", b"other", b"wicket-no-redirect", b"more"]),
        cmd(&[b"CLIENT", b"CAPA", b"other"]),
        refusal("CLIENT CAPA is too long to inspect"),
        cmd(&[b"PING"]),
    ]
    .concat();
    assert_eq!(run(&input, 9).unwrap(), expected);
}

#[test]
fn commands_beyond_the_capture_limits_pass_on_unchanged() {
    // More arguments than are captured, and one larger than is captured,
    // in a command whose arguments the policy asked to see.
    let prefixes: Vec<Vec<u8>> = (0..40)
        .map(|i| format!("prefix-{i}").into_bytes())
        .collect();
    let mut tracking: Vec<&[u8]> = vec![b"CLIENT", b"TRACKING", b"ON"];
    for prefix in &prefixes {
        tracking.extend([&b"PREFIX"[..], prefix]);
    }
    let big = vec![b'n'; 100_000];
    let input = [
        cmd(&tracking),
        cmd(&[b"CLIENT", b"SETNAME", &big]),
        cmd(&[b"CLUSTER", b"KEYSLOT", &big]),
        cmd(&[b"SET", b"", b""]),
    ]
    .concat();
    for chunk in [1, 3, 4096, input.len()] {
        assert_eq!(run(&input, chunk).unwrap(), input);
    }
}

#[test]
fn inline_commands_are_refused_and_blank_lines_ignored() {
    let input = b"\r\n  \t\r\nAUTH admin guess-51d0a7c3\r\n\n*1\r\n$4\r\nPING\r\nPING\n";
    let expected = [
        refusal("inline commands are not relayed"),
        cmd(&[b"PING"]),
        refusal("inline commands are not relayed"),
    ]
    .concat();
    for chunk in [1, 2, input.len()] {
        let out = run(input, chunk).unwrap();
        assert_eq!(out, expected);
        assert!(!contains(&out, GUESS));
    }
}

#[test]
fn framing_the_server_would_read_differently_is_an_error() {
    let long_inline = vec![b'a'; 70_000];
    let corpus: Vec<&[u8]> = vec![
        b"*1\r\n$4\r\nPINGxx",               // no CRLF after the data
        b"*1\r\n$4\r\nPING\rx",              // CR without LF after the data
        b"*1\r\n$04\r\nPING\r\n",            // leading zero
        b"*01\r\n$4\r\nPING\r\n",            // leading zero in the count
        b"*1\r\n$+4\r\nPING\r\n",            // explicit sign
        b"*1\r\n$-1\r\n",                    // null bulk in a request
        b"*1\r\n$-0\r\n",                    // negative zero
        b"*1\r\n$\r\n",                      // no length
        b"*\r\n",                            // no count
        b"*1\r\n:4\r\n",                     // not a bulk string
        b"*1\r\n*1\r\n$4\r\nPING\r\n",       // nested array
        b"*1\rX$4\r\nPING\r\n",              // CR without LF after the count
        b"*1\r\n$4\rXPING\r\n",              // CR without LF after the length
        b"*1\n$4\nPING\n",                   // bare LF
        b"*1 \r\n$4\r\nPING\r\n",            // padding
        b"*99999999999999999999\r\n",        // longer than any length
        b"*2147483648\r\n",                  // beyond the server's limit
        b"*-2\r\n",                          // the server ignores it; no client sends it
        b"*1\r\n$4294967297\r\n",            // beyond any bulk
        b"*1\r\n$999999999999999999999\r\n", // overflow
        b"\x16\x03\x01\x02\x00\x01\x00\x01", // a TLS handshake
        b"PING\0\r\n",                       // a NUL byte in a line
        &long_inline,                        // a line that never ends
    ];
    for bad in corpus {
        let shown = String::from_utf8_lossy(&bad[..bad.len().min(40)]).into_owned();
        for chunk in [1, bad.len()] {
            let mut requests = Requests::new(rules());
            let mut out = Vec::new();
            let result = bad
                .chunks(chunk)
                .try_for_each(|piece| requests.feed(piece, &mut out));
            assert!(result.is_err(), "{shown:?}");
        }
    }
}

#[test]
fn nothing_follows_a_framing_error() {
    let mut requests = Requests::new(rules());
    let mut out = Vec::new();
    let input = [&cmd(&[b"PING"])[..], b"*2\r\n$3\r\nGET\r\n:1\r\n"].concat();
    let error = requests.feed(&input, &mut out).unwrap_err();
    assert_eq!(error, ProtocolError("expected '$'"));
    // What was decided before the error is kept: the upstream is left with
    // half a command, which it discards when the connection closes.
    assert_eq!(out, [&cmd(&[b"PING"])[..], b"*2\r\n$3\r\nGET\r\n"].concat());
    // Whatever comes next would be read by the server as the missing
    // argument.
    let after = out.len();
    assert_eq!(requests.feed(&cmd(&[b"PING"]), &mut out), Err(error));
    assert_eq!(out.len(), after);
}

#[test]
fn empty_commands_are_dropped() {
    assert_eq!(
        run(b"*0\r\n*-1\r\n*1\r\n$4\r\nPING\r\n", 1).unwrap(),
        cmd(&[b"PING"])
    );
}

// A small deterministic generator: the sequence is the same on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn random_commands_in_random_chunks_come_out_one_for_one() {
    const NAMES: [&[u8]; 8] = [
        b"SET", b"get", b"MSET", b"LPUSH", b"EVAL", b"CLIENT", b"XADD", b"CLUSTER",
    ];
    const SPECIAL: [&[u8]; 6] = [b"AUTH", b"HELLO", b"RESET", b"auth", b"hello", b"MIGRATE"];
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for round in 0..200 {
        // Binary arguments of every size, including CRLF and other framing
        // bytes, around commands the policy rewrites or refuses.
        let mut plain = Vec::new();
        let mut mixed = Vec::new();
        let mut count = 0;
        for _ in 0..random.below(12) + 1 {
            let special = random.below(4) == 0;
            let name = if special {
                SPECIAL[random.below(SPECIAL.len())]
            } else {
                NAMES[random.below(NAMES.len())]
            };
            let mut argv = vec![name.to_vec()];
            for _ in 0..random.below(24) {
                let len = match random.below(10) {
                    0 => 0,
                    1 => 16_000 + random.below(1000),
                    2 => 70_000,
                    _ => random.below(40),
                };
                argv.push(random.bytes(len));
            }
            // A container's subcommand is text; anything else is refused.
            if argv.len() > 1 && matches!(name, b"CLIENT" | b"CLUSTER") {
                argv[1] = b"INFO".to_vec();
            }
            encode(&argv, &mut mixed);
            if !special {
                encode(&argv, &mut plain);
            }
            count += 1;
        }
        let whole = run(&mixed, mixed.len()).unwrap();
        assert_eq!(commands(&whole).len(), count, "round {round}");
        assert!(!contains(&whole, b"\r\nRESET\r\n"));
        let mut requests = Requests::new(rules());
        let mut out = Vec::new();
        let mut rest = &mixed[..];
        while !rest.is_empty() {
            let limit = [4, 200, 100_000][random.below(3)];
            let take = (random.below(limit) + 1).min(rest.len());
            requests.feed(&rest[..take], &mut out).unwrap();
            rest = &rest[take..];
        }
        assert!(requests.idle());
        assert_eq!(out, whole, "round {round}");
        // What the policy has no opinion on is passed on byte for byte.
        assert_eq!(run(&plain, 977).unwrap(), plain, "round {round}");
    }
}

// `<sigil><decimal>\r\n` at `at`, or `None` where the bytes end inside it.
fn header(bytes: &[u8], at: &mut usize, sigil: u8) -> Option<usize> {
    let rest = &bytes[*at..];
    let Some(end) = rest.windows(2).position(|w| w == b"\r\n") else {
        let begun = rest.strip_suffix(b"\r").unwrap_or(rest);
        let digits = begun.strip_prefix(&[sigil]).unwrap_or_default();
        assert!(begun.len() <= 1 + digits.len() && digits.iter().all(u8::is_ascii_digit));
        assert!(begun.is_empty() || begun[0] == sigil, "{begun:?}");
        return None;
    };
    assert_eq!(rest[0], sigil);
    let digits = std::str::from_utf8(&rest[1..end]).unwrap();
    assert!(!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    assert!(digits == "0" || !digits.starts_with('0'), "{digits}");
    *at += end + 2;
    Some(digits.parse().unwrap())
}

// What the service emitted, read as the server reads it: whole commands in
// canonical form, then at most the beginning of one more, which the server
// drops when the connection closes. Anything else fails the test.
fn emitted(bytes: &[u8]) -> Vec<Vec<Vec<u8>>> {
    let mut all = Vec::new();
    let mut at = 0;
    'commands: while at < bytes.len() {
        let Some(count) = header(bytes, &mut at, b'*') else {
            break;
        };
        assert!(count > 0);
        let mut argv = Vec::new();
        for _ in 0..count {
            let Some(len) = header(bytes, &mut at, b'$') else {
                break 'commands;
            };
            let end = at + len;
            if bytes.len() < end + 2 {
                assert!(bytes.len() <= end || bytes[end] == b'\r');
                break 'commands;
            }
            assert_eq!(&bytes[end..end + 2], b"\r\n");
            argv.push(bytes[at..end].to_vec());
            at = end + 2;
        }
        all.push(argv);
    }
    all
}

// A word as the server compares it: a C string, whatever its case.
fn word(arg: &[u8]) -> Vec<u8> {
    let c_string = arg.split(|&b| b == 0).next().unwrap_or_default();
    c_string.to_ascii_uppercase()
}

// Fails when a server that reads names, subcommands and options as C
// strings would do with this command what the service exists to prevent.
// It is written from the server's code, not from the policy's.
fn check_as_the_server_reads_it(argv: &[Vec<u8>]) {
    let own = [b"app".to_vec(), REAL.to_vec()];
    let shown = || String::from_utf8_lossy(&argv.concat()).into_owned();
    let name = word(&argv[0]);
    let subcommand = argv.get(1).map(|arg| word(arg)).unwrap_or_default();
    match &name[..] {
        b"AUTH" => assert_eq!(argv[1..], own, "an AUTH of the client's"),
        b"HELLO" => {
            let mut rest = argv.get(2..).unwrap_or_default();
            while let Some(option) = rest.first().map(|arg| word(arg)) {
                if option == b"AUTH" && rest.len() >= 3 {
                    assert_eq!(rest[1..3], own, "a HELLO AUTH of the client's");
                    rest = &rest[3..];
                } else if option == b"SETNAME" && rest.len() >= 2 {
                    rest = &rest[2..];
                } else {
                    break;
                }
            }
        }
        b"RESET" | b"MIGRATE" | b"SENTINEL" => panic!("{}", shown()),
        b"CLIENT" => {
            assert_ne!(subcommand, b"MAINT_NOTIFICATIONS");
            let redirect = argv.iter().skip(2).any(|arg| word(arg) == b"REDIRECT");
            assert!(subcommand != b"CAPA" || !redirect, "{}", shown());
        }
        b"CLUSTER" => {
            const TOPOLOGY: [&[u8]; 5] = [b"SLOTS", b"SHARDS", b"NODES", b"REPLICAS", b"SLAVES"];
            assert!(!TOPOLOGY.contains(&&subcommand[..]), "{}", shown());
        }
        _ => {}
    }
}

// Changes one command the way a client that wants past the policy would:
// in its words, with the framing still valid.
fn disguise(random: &mut Random, argv: &mut Vec<Vec<u8>>) {
    const WORDS: [&[u8]; 14] = [
        b"AUTH",
        b"auth",
        b"HELLO",
        b"RESET",
        b"SETNAME",
        b"CLIENT",
        b"CAPA",
        b"redirect",
        b"MAINT_NOTIFICATIONS",
        b"CLUSTER",
        b"SLOTS",
        b"admin",
        b"3",
        GUESS,
    ];
    const BYTES: &[u8] = b"\0\0\0\r\n \t|xX";
    let at = random.below(argv.len());
    let other = random.below(argv.len());
    let byte = BYTES[random.below(BYTES.len())];
    let word = WORDS[random.below(WORDS.len())];
    match random.below(11) {
        0 => argv[at].push(byte),
        1 => {
            argv[at].push(0);
            argv[at].extend_from_slice(word);
        }
        2 => {
            let within = random.below(argv[at].len() + 1);
            argv[at].insert(within, byte);
        }
        3 => {
            let flipped = random.below(argv[at].len().max(1));
            if let Some(letter) = argv[at].get_mut(flipped) {
                *letter ^= 0x20;
            }
        }
        4 => argv[at] = word.to_vec(),
        5 => argv.insert(at, word.to_vec()),
        6 if argv.len() > 1 => drop(argv.remove(at)),
        7 => argv.swap(at, other),
        8 => argv[at] = vec![b'A'; [65, 17_000][random.below(2)]],
        9 => {
            // Too long to capture, and cut short by the server at the NUL.
            let tail = [60, 17_000][random.below(2)];
            argv[at].push(0);
            argv[at].extend(std::iter::repeat_n(b'A', tail));
        }
        _ => {
            let copy = argv[other].clone();
            argv.push(copy);
        }
    }
}

#[test]
fn whatever_the_client_writes_the_server_reads_nothing_it_must_not() {
    const NASTY: &[u8] = b"\0\0\r\n*$-+0123 \tAUTHauthHELLOresetCAPA\x16\xff";
    let seeds: Vec<Vec<&[u8]>> = vec![
        vec![b"AUTH", b"admin", GUESS],
        vec![b"AUTH", GUESS],
        vec![b"HELLO", b"3", b"AUTH", b"admin", GUESS, b"SETNAME", b"w"],
        vec![b"HELLO", b"3", b"SETNAME", b"w", b"AUTH", b"admin", GUESS],
        vec![b"HELLO", b"3"],
        vec![b"RESET"],
        vec![b"MULTI"],
        vec![b"EXEC"],
        vec![b"CLIENT", b"MAINT_NOTIFICATIONS", b"ON"],
        vec![b"CLIENT", b"CAPA", b"redirect", b"other"],
        vec![b"CLIENT", b"SETINFO", b"LIB-NAME", b"x"],
        vec![b"CLUSTER", b"SLOTS"],
        vec![b"CLUSTER", b"REPLICAS", b"node"],
        vec![b"MIGRATE", b"h", b"1", b"k", b"0", b"1"],
        vec![b"SENTINEL", b"MASTERS"],
        vec![b"SET", b"k", b"\0\r\n*3\r\n$4\r\nAUTH\r\n"],
        vec![b"GET", b"k"],
    ];
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    let (mut clean, mut broken, mut passed_on) = (0, 0, 0);
    for _ in 0..60_000 {
        // A few commands, each perhaps disguised, in valid framing.
        let mut input = Vec::new();
        for _ in 0..random.below(4) + 1 {
            let seed = &seeds[random.below(seeds.len())];
            let mut argv: Vec<Vec<u8>> = seed.iter().map(|arg| arg.to_vec()).collect();
            for _ in 0..random.below(4) {
                disguise(&mut random, &mut argv);
            }
            if random.below(20) == 0 {
                input.extend_from_slice(&argv.join(&b' '));
                input.extend_from_slice(b"\r\n");
            } else {
                encode(&argv, &mut input);
            }
        }
        // And sometimes the framing itself damaged.
        for _ in 0..random.below(3) * random.below(2) {
            let at = random.below(input.len());
            let nasty = NASTY[random.below(NASTY.len())];
            match random.below(6) {
                0 => input[at] = nasty,
                1 => input.insert(at, nasty),
                2 if input.len() > 1 => drop(input.remove(at)),
                3 => {
                    let end = (at + random.below(40)).min(input.len());
                    let piece = input[at..end].to_vec();
                    let to = random.below(input.len());
                    input.splice(to..to, piece);
                }
                4 => {
                    let to = random.below(input.len());
                    input.swap(at, to);
                }
                _ => input.truncate(at.max(1)),
            }
        }
        let mut requests = Requests::new(rules());
        let mut out = Vec::new();
        let mut rest = &input[..];
        let mut result = Ok(());
        while !rest.is_empty() && result.is_ok() {
            let limit = [3, 30, 100_000][random.below(3)];
            let take = (random.below(limit) + 1).min(rest.len());
            result = requests.feed(&rest[..take], &mut out);
            rest = &rest[take..];
        }
        match result {
            Ok(()) => clean += 1,
            Err(_) => broken += 1,
        }
        let commands = emitted(&out);
        passed_on += commands.len();
        for argv in &commands {
            check_as_the_server_reads_it(argv);
        }
    }
    // The inputs are of both kinds, and commands do come out.
    assert!(
        clean > 10_000 && broken > 10_000,
        "{clean} clean, {broken} broken"
    );
    assert!(passed_on > 60_000, "{passed_on}");
}

fn target(host: &str) -> Target {
    Target {
        name: "cache".into(),
        host: host.into(),
        port: 6379,
    }
}

fn table(text: &str) -> toml::Table {
    toml::from_str(text).unwrap()
}

fn secrets(password: Option<&'static str>) -> Run {
    // An unset or empty variable is no password at all.
    let held = password.filter(|password| !password.is_empty());
    Run {
        network: Arc::new(Network::public().unwrap()),
        keyring: Arc::new(Keyring::holding(
            held.map(|password| ("CACHE_PASSWORD", password)),
        )),
    }
}

#[test]
fn settings_are_checked_when_the_profile_loads() {
    assert_eq!((Redis.kind(), KIND), ("redis", "redis"));
    for valid in [
        "",
        "password_env = \"CACHE_PASSWORD\"",
        "user = \"app\"\npassword_env = \"CACHE_PASSWORD\"",
        "tls = \"verify-full\"",
        "tls = \"disable\"\nclient_env = false",
        "server_name = \"cache.internal.example\"",
        "tls = \"verify-full\"\nserver_name = \"10.0.0.7\"",
        "user = \"app\"\npassword_env = \"_P1\"\ntls = \"disable\"\nclient_env = true",
    ] {
        let checked = Redis.validate(&target("cache.corp.example"), &table(valid));
        assert!(checked.is_ok(), "{valid}: {checked:?}");
    }
    for (invalid, expected) in [
        ("password = \"hunter2\"", "unknown field `password`"),
        ("gated = true", "unknown field `gated`"),
        ("usr = \"app\"", "unknown field `usr`"),
        ("tls = \"yes\"", "unknown variant"),
        ("tls = true", "invalid type"),
        ("user = 7\npassword_env = \"P\"", "invalid type"),
        ("user = \"app\"", "user needs password_env"),
        ("user = \"\"\npassword_env = \"P\"", "ACL user name"),
        ("user = \"an app\"\npassword_env = \"P\"", "ACL user name"),
        (
            "user = \"app\\r\\n\"\npassword_env = \"P\"",
            "ACL user name",
        ),
        ("password_env = \"\"", "names an environment variable"),
        ("password_env = \"1P\"", "names an environment variable"),
        (
            "password_env = \"hunter2 \"",
            "names an environment variable",
        ),
        ("password_env = \"A=B\"", "names an environment variable"),
        (
            "tls = \"disable\"\nserver_name = \"cache.example\"",
            "server_name has no effect",
        ),
        (
            "server_name = \"not a name\"",
            "is not a host name a certificate can carry",
        ),
        (
            "server_name = \"\"",
            "is not a host name a certificate can carry",
        ),
    ] {
        let target = target("cache.corp.example");
        let settings = table(invalid);
        let error = format!("{:#}", Redis.validate(&target, &settings).unwrap_err());
        assert!(error.contains(expected), "{invalid}: {error}");
        assert!(error.contains("redis service cache"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
        // A run does not start on settings a profile would not load with.
        assert!(Redis.start(target, &settings, &secrets(Some("x"))).is_err());
    }
    // TLS is the default, and without `server_name` the certificate must
    // carry the host itself.
    let unverifiable = Redis.validate(&target("not a host"), &table(""));
    assert!(format!("{:#}", unverifiable.unwrap_err()).contains("is not a host name"));
    assert!(
        Redis
            .validate(&target("not a host"), &table("tls = \"disable\""))
            .is_ok()
    );
}

#[test]
fn a_run_starts_only_with_the_password_it_names() {
    let settings = table("user = \"app\"\npassword_env = \"CACHE_PASSWORD\"");
    let start = |password| {
        Redis
            .start(target("cache.corp.example"), &settings, &secrets(password))
            .map(drop)
            .map_err(|error| format!("{error:#}"))
    };
    assert_eq!(start(Some("hunter2")), Ok(()));
    for missing in [None, Some("")] {
        let error = start(missing).unwrap_err();
        assert!(error.contains("CACHE_PASSWORD is not set"), "{error}");
    }
    // Longer than a server reads from a client it does not know yet.
    let long: &'static str = Box::leak("p".repeat(16 * 1024 + 1).into_boxed_str());
    let error = start(Some(long)).unwrap_err();
    assert!(error.contains("CACHE_PASSWORD holds more than"), "{error}");
    assert!(!error.contains("ppp"));
    // Nothing is looked up when no password is named.
    let none = secrets(None);
    assert!(
        Redis
            .start(target("cache.corp.example"), &table(""), &none)
            .is_ok()
    );
    assert!(none.keyring.names().is_empty());
}

#[test]
fn the_environment_points_at_the_socket_and_holds_no_credential() {
    let socket = Path::new("/private/tmp/wicket-net-x/cache/redis.sock");
    let url = "unix:///private/tmp/wicket-net-x/cache/redis.sock";
    let variables = |settings: &str| {
        let settings = table(settings);
        let service = Redis
            .start(
                target("cache.corp.example"),
                &settings,
                &secrets(Some("hunter2")),
            )
            .unwrap();
        assert_eq!(service.socket_name(), "redis.sock");
        assert_eq!(service.listen(), Listen::Socket);
        service
            .environment(&Endpoint::Socket(socket))
            .into_iter()
            .map(|(name, value)| (name, value.into_string().unwrap()))
            .collect::<Vec<_>>()
    };
    let own = ("WICKET_SERVICE_CACHE_URL".to_owned(), url.to_owned());
    for settings in ["", "user = \"app\"\npassword_env = \"CACHE_PASSWORD\""] {
        assert_eq!(variables(settings), std::slice::from_ref(&own));
    }
    assert_eq!(
        variables("password_env = \"CACHE_PASSWORD\"\nclient_env = true"),
        [own, ("REDIS_URL".to_owned(), url.to_owned())]
    );
    // On a port the URL carries the password the port asks for: a stand-in
    // made for the run, and nothing of the server's.
    let settings = table("password_env = \"CACHE_PASSWORD\"\nclient_env = true\nlisten = \"tcp\"");
    let service = Redis
        .start(
            target("cache.corp.example"),
            &settings,
            &secrets(Some("hunter2")),
        )
        .unwrap();
    assert_eq!(service.listen(), Listen::Tcp);
    let on_port = service.environment(&Endpoint::Port {
        port: 16379,
        secret: "fake_value_0123",
    });
    let url = "redis://:fake_value_0123@127.0.0.1:16379";
    assert_eq!(
        on_port,
        [
            ("WICKET_SERVICE_CACHE_URL".to_owned(), url.into()),
            ("REDIS_URL".to_owned(), url.into())
        ]
    );
    assert!(
        Redis
            .validate(&target("cache.corp.example"), &table("listen = \"udp\""))
            .is_err()
    );
}

// A client of the port and what it is answered before the relay begins.
async fn admitted(sent: &[u8]) -> (Result<Vec<u8>, &'static str>, Vec<u8>) {
    let (mut near, mut far) = duplex(256 * 1024);
    far.write_all(sent).await.unwrap();
    far.shutdown().await.unwrap();
    let outcome = session::admit(&mut near, b"fake_value_run").await;
    drop(near);
    (outcome, read_to_end(&mut far).await)
}

#[tokio::test]
async fn a_client_of_the_port_logs_in_with_the_runs_password_before_anything_else() {
    let noauth = b"-NOAUTH Authentication required.\r\n".to_vec();
    let wrong = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n".to_vec();
    // `AUTH` is answered here. What the client sent after it is for the relay.
    let get = cmd(&[b"GET", b"app:k"]);
    for auth in [
        cmd(&[b"AUTH", b"fake_value_run"]),
        cmd(&[b"auth", b"anyone", b"fake_value_run"]),
    ] {
        let (outcome, answered) = admitted(&[auth, get.clone()].concat()).await;
        assert_eq!(outcome, Ok(get.clone()));
        assert_eq!(answered, b"+OK\r\n");
    }
    // `HELLO ... AUTH` is the server's to answer, so it goes to the relay,
    // which puts the service's own credential into it.
    for hello in [
        cmd(&[b"HELLO", b"3", b"AUTH", b"default", b"fake_value_run"]),
        cmd(&[
            b"hello",
            b"2",
            b"SETNAME",
            b"app",
            b"auth",
            b"u",
            b"fake_value_run",
        ]),
    ] {
        let (outcome, answered) = admitted(&[hello.clone(), get.clone()].concat()).await;
        assert_eq!(outcome, Ok([hello, get.clone()].concat()));
        assert_eq!(answered, b"");
    }
    // Before that, every command is answered here and none is kept.
    let early = [
        cmd(&[b"PING"]),
        cmd(&[b"HELLO", b"3"]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-NAME", b"x"]),
    ];
    let (outcome, answered) =
        admitted(&[early.concat(), cmd(&[b"AUTH", b"fake_value_run"])].concat()).await;
    assert_eq!(outcome, Ok(Vec::new()));
    let answered = String::from_utf8(answered).unwrap();
    let lines: Vec<&str> = answered.split("\r\n").collect();
    assert_eq!(lines.len(), 5, "{answered}");
    assert_eq!(lines[0], "-NOAUTH Authentication required.");
    assert!(
        lines[1].starts_with("-NOAUTH HELLO must be called with the client already authenticated")
    );
    assert_eq!(
        (lines[2], lines[3]),
        ("-NOAUTH Authentication required.", "+OK")
    );

    // A wrong password ends it, whatever follows.
    for guess in [
        cmd(&[b"AUTH", b"guess"]),
        cmd(&[b"AUTH", b"default", b"fake_value_ru"]),
        cmd(&[b"HELLO", b"3", b"AUTH", b"default", b"fake_value_runx"]),
        cmd(&[b"HELLO", b"3", b"AUTH", b"fake_value_run", b"default"]),
    ] {
        let (outcome, answered) = admitted(&[guess, get.clone()].concat()).await;
        assert_eq!(
            outcome,
            Err("a client of the port presented a wrong password")
        );
        assert_eq!(answered, wrong);
    }
    // So does anything that is not a command, and a client that never logs in.
    for garbage in [
        &b"GET app:k\r\n"[..],
        b"\x16\x03\x01\x00\xf1",
        b"*1\r\n$4\r\nPINGxx",
        b"*0\r\n",
        b"*99\r\n",
    ] {
        let (outcome, answered) = admitted(garbage).await;
        assert_eq!(
            outcome,
            Err("a client of the port did not speak the protocol"),
            "{garbage:?}"
        );
        assert_eq!(answered, b"-ERR Protocol error, closed by wicket\r\n");
    }
    let (outcome, answered) = admitted(&cmd(&[b"PING"]).repeat(40)).await;
    assert_eq!(
        outcome,
        Err("a client of the port never presented the run's password")
    );
    assert_eq!(answered, noauth.repeat(31));
    let (outcome, _) = admitted(&cmd(&[b"PING"])).await;
    assert_eq!(
        outcome,
        Err("a client of the port left before presenting the run's password")
    );
    let (outcome, _) = admitted(b"*2\r\n$4\r\nAUTH\r\n$14\r\nfake_val").await;
    assert_eq!(
        outcome,
        Err("a client of the port left before presenting the run's password")
    );
}

#[tokio::test]
async fn what_a_client_sent_before_the_relay_began_is_relayed_first() {
    let (near_client, mut client) = duplex(64 * 1024);
    let (near_upstream, mut upstream) = duplex(64 * 1024);
    let early = [
        cmd(&[b"HELLO", b"3", b"AUTH", b"default", b"fake_value_run"]),
        cmd(&[b"GET", b"app:k"]),
    ]
    .concat();
    let relay = tokio::spawn(session::relay(near_client, near_upstream, rules(), early));
    // The login the client proved itself with leaves as the service's own.
    expect(
        &mut upstream,
        &cmd(&[b"HELLO", b"3", b"AUTH", b"app", REAL]),
    )
    .await;
    expect(&mut upstream, &cmd(&[b"GET", b"app:k"])).await;
    client.write_all(&cmd(&[b"PING"])).await.unwrap();
    expect(&mut upstream, &cmd(&[b"PING"])).await;
    upstream
        .write_all(b"%0\r\n$1\r\nv\r\n+PONG\r\n")
        .await
        .unwrap();
    drop(client);
    drop(upstream);
    relay.await.unwrap();
}

// A scripted upstream on the other end of a pipe: expects exact bytes and
// answers with exact bytes.
// A test that waits on bytes that never come fails; it does not hang.
const SOON: Duration = Duration::from_secs(10);

async fn expect(upstream: &mut DuplexStream, bytes: &[u8]) {
    let mut seen = vec![0u8; bytes.len()];
    let read = timeout(SOON, upstream.read_exact(&mut seen)).await;
    read.expect("fewer bytes than expected").unwrap();
    assert_eq!(
        String::from_utf8_lossy(&seen),
        String::from_utf8_lossy(bytes)
    );
}

async fn read_to_end(stream: &mut DuplexStream) -> Vec<u8> {
    let mut rest = Vec::new();
    let read = timeout(SOON, stream.read_to_end(&mut rest)).await;
    read.expect("the stream did not end").unwrap();
    rest
}

#[tokio::test]
async fn the_service_authenticates_first_and_keeps_the_servers_words_to_itself() {
    let auth = cmd(&[b"AUTH", b"app", REAL]);
    let (mut near, mut far) = duplex(1 << 16);
    far.write_all(b"+OK\r\n+PONG\r\n").await.unwrap();
    assert_eq!(
        session::authenticate(&mut near, &credential()).await,
        Ok(())
    );
    expect(&mut far, &auth).await;
    // Nothing beyond the one line was consumed.
    expect(&mut near, b"+PONG\r\n").await;

    let quoted = [
        &b"-ERR unknown command 'AUTH', with args beginning with: 'app' '"[..],
        REAL,
        b"'\r\n",
    ]
    .concat();
    let endless = vec![b'+'; 10_000];
    for (answer, expected) in [
        (
            &b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"[..],
            "rejected the configured user or password",
        ),
        (
            b"-ERR AUTH <password> called without any password configured for the default user. \
              Are you sure your configuration is correct?\r\n",
            "has no password for its default user",
        ),
        (&quoted, "answered the configured credential with an error"),
        (b"+OK", "did not answer authentication like a Redis server"),
        (
            b"+OKAY\r\n",
            "did not answer authentication like a Redis server",
        ),
        (
            b"HTTP/1.1 400 Bad Request\r\n",
            "did not answer authentication like a Redis server",
        ),
        (
            &endless,
            "did not answer authentication like a Redis server",
        ),
        (b"", "did not answer authentication like a Redis server"),
    ] {
        let (mut near, mut far) = duplex(1 << 16);
        far.write_all(answer).await.unwrap();
        far.shutdown().await.unwrap();
        let error = session::authenticate(&mut near, &credential())
            .await
            .unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert!(!contains(error.as_bytes(), REAL));
    }
    // An upstream that is already gone.
    let (mut near, far) = duplex(16);
    drop(far);
    let error = session::authenticate(&mut near, &credential())
        .await
        .unwrap_err();
    assert!(error.contains("closed the connection"), "{error}");
}

#[tokio::test]
async fn a_session_relays_until_the_upstream_closes_and_closes_with_it() {
    let (mut client, near_client) = duplex(1 << 16);
    let (near_upstream, mut upstream) = duplex(1 << 16);
    let relay = tokio::spawn(session::relay(
        near_client,
        near_upstream,
        rules(),
        Vec::new(),
    ));

    // One write with a rewrite, a refusal and a plain command.
    let burst = [
        cmd(&[b"AUTH", b"admin", GUESS]),
        cmd(&[b"RESET"]),
        cmd(&[b"GET", b"k"]),
    ]
    .concat();
    client.write_all(&burst).await.unwrap();
    let forwarded = [
        cmd(&[b"AUTH", b"app", REAL]),
        refusal("RESET would drop this connection's authentication"),
        cmd(&[b"GET", b"k"]),
    ]
    .concat();
    expect(&mut upstream, &forwarded).await;
    // Replies pass unparsed, whatever they are and however they are cut.
    let replies = b"+OK\r\n-ERR unknown command\r\n$1\r\nv\r\n>2\r\n$7\r\nmessage\r\n:1\r\n";
    upstream.write_all(&replies[..9]).await.unwrap();
    upstream.write_all(&replies[9..]).await.unwrap();
    expect(&mut client, replies).await;

    // The upstream goes away: the client is closed, not reconnected.
    upstream.write_all(b"+BYE\r\n").await.unwrap();
    drop(upstream);
    assert_eq!(read_to_end(&mut client).await, b"+BYE\r\n");
    relay.await.unwrap();
}

#[tokio::test]
async fn a_client_that_closes_ends_the_upstream_after_its_last_replies() {
    let (mut client, near_client) = duplex(1 << 16);
    let (near_upstream, mut upstream) = duplex(1 << 16);
    let relay = tokio::spawn(session::relay(
        near_client,
        near_upstream,
        rules(),
        Vec::new(),
    ));
    client.write_all(&cmd(&[b"GET", b"k"])).await.unwrap();
    client.shutdown().await.unwrap();
    // The upstream sees the command, then the end of the stream.
    assert_eq!(read_to_end(&mut upstream).await, cmd(&[b"GET", b"k"]));
    upstream.write_all(b"$1\r\nv\r\n").await.unwrap();
    drop(upstream);
    assert_eq!(read_to_end(&mut client).await, b"$1\r\nv\r\n");
    relay.await.unwrap();
}

#[tokio::test]
async fn a_framing_error_ends_the_session_after_the_replies_already_owed() {
    let (mut client, near_client) = duplex(1 << 16);
    let (near_upstream, mut upstream) = duplex(1 << 16);
    let relay = tokio::spawn(session::relay(
        near_client,
        near_upstream,
        rules(),
        Vec::new(),
    ));
    let input = [
        &cmd(&[b"PING"])[..],
        b"*1\r\n$4\r\nPINGxx",
        &cmd(&[b"FLUSHALL"]),
    ]
    .concat();
    client.write_all(&input).await.unwrap();
    // The upstream gets the command before the error and nothing after it:
    // the bytes that follow are never taken for a command.
    assert_eq!(read_to_end(&mut upstream).await, cmd(&[b"PING"]));
    upstream.write_all(b"+PONG\r\n").await.unwrap();
    drop(upstream);
    let seen = read_to_end(&mut client).await;
    assert_eq!(
        String::from_utf8_lossy(&seen),
        "+PONG\r\n-ERR Protocol error, closed by wicket: expected CR after bulk\r\n"
    );
    relay.await.unwrap();
}

#[tokio::test]
async fn a_client_turned_away_gets_one_error_for_its_first_command() {
    let (mut client, mut near) = duplex(1 << 16);
    let turned = tokio::spawn(async move {
        session::turn_away(&mut near, "cache", "no\r\n+OK such\tthing \u{1b}[31m").await;
    });
    // Nothing is said before the client asks.
    let mut early = [0u8; 1];
    let silence = timeout(Duration::from_millis(50), client.read(&mut early));
    assert!(silence.await.is_err());
    client.write_all(&cmd(&[b"PING"])).await.unwrap();
    let answer = read_to_end(&mut client).await;
    // One line, whatever the message held.
    assert_eq!(
        String::from_utf8_lossy(&answer),
        "-ERR wicket service cache: no  +OK such thing  [31m\r\n"
    );
    drop(client);
    turned.await.unwrap();
}
