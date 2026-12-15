//! A minimal RESP client and a scripted server, for the tests only.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(20);

pub fn cmd(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Simple(String),
    Error(String),
    Integer(i64),
    Bulk(Vec<u8>),
    Null,
    Array(Vec<Reply>),
    /// RESP3 only.
    Map(Vec<(Reply, Reply)>),
}

impl Reply {
    pub fn ok() -> Self {
        Self::Simple("OK".into())
    }

    pub fn bulk(text: &str) -> Self {
        Self::Bulk(text.as_bytes().to_vec())
    }

    /// The text of an error reply.
    pub fn error(&self) -> &str {
        match self {
            Self::Error(text) => text,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    pub fn items(&self) -> &[Reply] {
        match self {
            Self::Array(items) => items,
            other => panic!("expected an array, got {other:?}"),
        }
    }

    /// A field of a map, or of the flat array RESP2 uses for one.
    pub fn field(&self, name: &str) -> Option<&Reply> {
        let name = Self::bulk(name);
        match self {
            Self::Map(pairs) => pairs.iter().find(|(key, _)| *key == name).map(|(_, v)| v),
            Self::Array(items) => items.chunks(2).find(|pair| pair[0] == name)?.get(1),
            _ => None,
        }
    }
}

/// Everything the clients of one test received, to search for secrets.
pub type Transcript = Arc<Mutex<Vec<u8>>>;

pub struct Client<S = UnixStream> {
    stream: S,
    buffer: Vec<u8>,
    transcript: Transcript,
}

impl Client<UnixStream> {
    pub fn unix(socket: &Path, transcript: &Transcript) -> Self {
        Self::connected(UnixStream::connect(socket).unwrap(), transcript)
    }

    /// Over a socket that is already connected, such as one of a pair.
    pub fn connected(stream: UnixStream, transcript: &Transcript) -> Self {
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        Self::over(stream, transcript)
    }
}

impl Client<TcpStream> {
    pub fn tcp(address: &str) -> Self {
        let stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        Self::over(stream, &Transcript::default())
    }
}

impl<S: Read + Write> Client<S> {
    fn over(stream: S, transcript: &Transcript) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            transcript: transcript.clone(),
        }
    }

    /// One write, however many commands it holds.
    pub fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    // False at the end of the stream.
    fn fill(&mut self) -> bool {
        let mut chunk = vec![0u8; 1 << 16];
        match self.stream.read(&mut chunk) {
            Ok(0) => false,
            Ok(n) => {
                self.buffer.extend_from_slice(&chunk[..n]);
                self.transcript
                    .lock()
                    .unwrap()
                    .extend_from_slice(&chunk[..n]);
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => false,
            Err(error) => panic!("no reply: {error}"),
        }
    }

    fn line(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|w| w == b"\r\n") {
                let line = self.buffer[..end].to_vec();
                self.buffer.drain(..end + 2);
                return Some(line);
            }
            if !self.fill() {
                return None;
            }
        }
    }

    fn exact(&mut self, len: usize) -> Option<Vec<u8>> {
        while self.buffer.len() < len + 2 {
            if !self.fill() {
                return None;
            }
        }
        let data = self.buffer[..len].to_vec();
        assert_eq!(&self.buffer[len..len + 2], b"\r\n");
        self.buffer.drain(..len + 2);
        Some(data)
    }

    /// The next reply, or `None` when the connection closed in its place.
    pub fn next_reply(&mut self) -> Option<Reply> {
        let line = self.line()?;
        let text = String::from_utf8_lossy(&line[1..]).into_owned();
        let count = || text.parse::<i64>().unwrap();
        Some(match line[0] {
            b'+' => Reply::Simple(text),
            b'-' => Reply::Error(text),
            b':' => Reply::Integer(count()),
            b'_' => Reply::Null,
            b'$' | b'*' if count() < 0 => Reply::Null,
            b'$' => Reply::Bulk(self.exact(count() as usize)?),
            b'*' => Reply::Array(self.many(count() as usize)?),
            b'%' => {
                let mut flat = self.many(2 * count() as usize)?.into_iter();
                let mut pairs = Vec::new();
                while let (Some(key), Some(value)) = (flat.next(), flat.next()) {
                    pairs.push((key, value));
                }
                Reply::Map(pairs)
            }
            other => panic!("unexpected reply type {:?}", other as char),
        })
    }

    fn many(&mut self, count: usize) -> Option<Vec<Reply>> {
        (0..count).map(|_| self.next_reply()).collect()
    }

    pub fn reply(&mut self) -> Reply {
        self.next_reply()
            .expect("the connection closed in place of a reply")
    }

    pub fn replies(&mut self, count: usize) -> Vec<Reply> {
        (0..count).map(|_| self.reply()).collect()
    }

    pub fn call(&mut self, args: &[&[u8]]) -> Reply {
        self.send(&cmd(args));
        self.reply()
    }

    /// True when the peer has closed and nothing is left to read.
    pub fn closed(&mut self) -> bool {
        self.buffer.is_empty() && !self.fill()
    }
}

/// Users of the scripted server: a name and its password. A user without a
/// password accepts any; such a default user needs no authentication at all.
pub type Users = &'static [(&'static str, Option<&'static str>)];

#[derive(Default)]
struct Shared {
    /// The commands of each connection, in the order accepted.
    connections: Vec<Vec<Vec<Vec<u8>>>>,
    /// Every byte received.
    raw: Vec<u8>,
    data: HashMap<Vec<u8>, Vec<u8>>,
}

/// A server that answers the way Redis does for the handful of commands the
/// tests use, and records what it was sent.
pub struct Fake {
    pub port: u16,
    shared: Arc<Mutex<Shared>>,
}

struct Connection {
    users: Users,
    user: Option<Vec<u8>>,
    /// Commands queued by MULTI, and whether one of them was in error.
    queued: Option<(Vec<Vec<Vec<u8>>>, bool)>,
    shared: Arc<Mutex<Shared>>,
}

fn bulk(data: &[u8]) -> Vec<u8> {
    [format!("${}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat()
}

fn error(text: &str) -> Vec<u8> {
    format!("-{text}\r\n").into_bytes()
}

// A request as the service must write it: canonical, or the test fails here.
fn request(buffer: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    fn line(buffer: &[u8], at: &mut usize, sigil: u8) -> Option<usize> {
        let end = *at + buffer[*at..].windows(2).position(|w| w == b"\r\n")?;
        assert_eq!(buffer[*at], sigil, "not a canonical request");
        let text = std::str::from_utf8(&buffer[*at + 1..end]).unwrap();
        assert!(text == "0" || !text.starts_with(['0', '+', '-']), "{text}");
        *at = end + 2;
        Some(text.parse().unwrap())
    }
    let mut at = 0;
    let count = line(buffer, &mut at, b'*')?;
    assert!(count > 0);
    let mut argv = Vec::new();
    for _ in 0..count {
        let len = line(buffer, &mut at, b'$')?;
        let data = buffer.get(at..at + len + 2)?;
        assert_eq!(&data[len..], b"\r\n", "not a canonical request");
        argv.push(data[..len].to_vec());
        at += len + 2;
    }
    Some((argv, at))
}

impl Connection {
    fn authenticate(&mut self, user: &[u8], password: &[u8]) -> bool {
        let known = self.users.iter().find(|(name, _)| name.as_bytes() == user);
        let accepted = known.is_some_and(|(_, expected)| {
            expected.is_none_or(|expected| expected.as_bytes() == password)
        });
        if accepted {
            self.user = Some(user.to_vec());
        }
        accepted
    }

    fn hello(&mut self, argv: &[Vec<u8>]) -> Vec<u8> {
        const WRONGPASS: &str = "WRONGPASS invalid username-password pair or user is disabled.";
        let version = argv.get(1).map_or(&b"2"[..], |v| v);
        if version != b"2" && version != b"3" {
            return error("NOPROTO unsupported protocol version");
        }
        let mut rest = argv.get(2..).unwrap_or_default();
        while let Some(option) = rest.first() {
            if option.eq_ignore_ascii_case(b"AUTH") && rest.len() >= 3 {
                if !self.authenticate(&rest[1], &rest[2]) {
                    return error(WRONGPASS);
                }
                rest = &rest[3..];
            } else if option.eq_ignore_ascii_case(b"SETNAME") && rest.len() >= 2 {
                rest = &rest[2..];
            } else {
                return error("ERR Syntax error in HELLO option");
            }
        }
        if self.user.is_none() {
            return error("NOAUTH HELLO must be called with the client already authenticated");
        }
        let fields = [bulk(b"server"), bulk(b"redis"), bulk(b"proto")].concat();
        if version == b"3" {
            [b"%2\r\n", &fields[..], b":3\r\n"].concat()
        } else {
            [b"*4\r\n", &fields[..], b":2\r\n"].concat()
        }
    }

    fn known(name: &[u8]) -> bool {
        const KNOWN: [&[u8]; 8] = [
            b"PING", b"ECHO", b"SET", b"GET", b"INCR", b"SELECT", b"CLIENT", b"ACL",
        ];
        KNOWN.contains(&name)
    }

    fn run(&mut self, name: &[u8], argv: &[Vec<u8>]) -> Vec<u8> {
        let mut shared = self.shared.lock().unwrap();
        match name {
            b"PING" => b"+PONG\r\n".to_vec(),
            b"ECHO" => bulk(&argv[1]),
            b"SELECT" | b"CLIENT" => b"+OK\r\n".to_vec(),
            b"ACL" => bulk(self.user.as_deref().unwrap_or_default()),
            b"SET" => {
                shared.data.insert(argv[1].clone(), argv[2].clone());
                b"+OK\r\n".to_vec()
            }
            b"GET" => match shared.data.get(&argv[1]) {
                Some(value) => bulk(value),
                None => b"$-1\r\n".to_vec(),
            },
            b"INCR" => {
                let value = shared.data.entry(argv[1].clone()).or_insert(b"0".to_vec());
                let next = String::from_utf8_lossy(value).parse::<i64>().unwrap() + 1;
                *value = next.to_string().into_bytes();
                format!(":{next}\r\n").into_bytes()
            }
            _ => unreachable!(),
        }
    }

    // The reply, and whether the server hangs up after it.
    fn answer(&mut self, argv: &[Vec<u8>]) -> (Vec<u8>, bool) {
        let name = argv[0].to_ascii_uppercase();
        let reply = match &name[..] {
            b"AUTH" => {
                let (user, password) = match argv {
                    [_, password] => (&b"default"[..], password),
                    [_, user, password] => (&user[..], password),
                    _ => return (error("ERR syntax error"), false),
                };
                if self.authenticate(user, password) {
                    b"+OK\r\n".to_vec()
                } else {
                    error("WRONGPASS invalid username-password pair or user is disabled.")
                }
            }
            b"HELLO" => self.hello(argv),
            _ if self.user.is_none() => error("NOAUTH Authentication required."),
            b"QUIT" => return (b"+OK\r\n".to_vec(), true),
            b"RESET" => {
                // As on a server whose default user is switched off.
                (self.user, self.queued) = (None, None);
                b"+RESET\r\n".to_vec()
            }
            b"MULTI" => {
                self.queued = Some((Vec::new(), false));
                b"+OK\r\n".to_vec()
            }
            b"EXEC" => match self.queued.take() {
                None => error("ERR EXEC without MULTI"),
                Some((_, true)) => {
                    error("EXECABORT Transaction discarded because of previous errors.")
                }
                Some((queued, false)) => {
                    let mut reply = format!("*{}\r\n", queued.len()).into_bytes();
                    for argv in queued {
                        reply.extend(self.run(&argv[0].to_ascii_uppercase(), &argv));
                    }
                    reply
                }
            },
            name if Self::known(name) => match &mut self.queued {
                Some((queued, _)) => {
                    queued.push(argv.to_vec());
                    b"+QUEUED\r\n".to_vec()
                }
                None => self.run(name, argv),
            },
            _ => {
                if let Some((_, failed)) = &mut self.queued {
                    *failed = true;
                }
                let shown = String::from_utf8_lossy(&argv[0]).replace(['\r', '\n'], " ");
                let shown: String = shown.chars().take(128).collect();
                error(&format!(
                    "ERR unknown command '{shown}', with args beginning with: "
                ))
            }
        };
        (reply, false)
    }

    fn serve(mut self, mut stream: TcpStream, index: usize) {
        let mut buffer = Vec::new();
        let mut chunk = vec![0u8; 1 << 16];
        loop {
            let n = match stream.read(&mut chunk) {
                Ok(n) if n > 0 => n,
                _ => return,
            };
            buffer.extend_from_slice(&chunk[..n]);
            self.shared
                .lock()
                .unwrap()
                .raw
                .extend_from_slice(&chunk[..n]);
            while let Some((argv, used)) = request(&buffer) {
                buffer.drain(..used);
                self.shared.lock().unwrap().connections[index].push(argv.clone());
                let (reply, close) = self.answer(&argv);
                if stream.write_all(&reply).is_err() {
                    return;
                }
                if close {
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
            }
        }
    }
}

impl Fake {
    pub fn start(users: Users) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Mutex::new(Shared::default()));
        let accepting = shared.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let index = {
                    let mut shared = accepting.lock().unwrap();
                    shared.connections.push(Vec::new());
                    shared.connections.len() - 1
                };
                let open = users.contains(&("default", None));
                let connection = Connection {
                    users,
                    user: open.then(|| b"default".to_vec()),
                    queued: None,
                    shared: accepting.clone(),
                };
                thread::spawn(move || connection.serve(stream, index));
            }
        });
        Self { port, shared }
    }

    /// The commands of each connection so far, as text.
    pub fn connections(&self) -> Vec<Vec<Vec<String>>> {
        let text = |arg: &Vec<u8>| String::from_utf8_lossy(arg).into_owned();
        let shared = self.shared.lock().unwrap();
        let connection = |commands: &Vec<Vec<Vec<u8>>>| {
            commands
                .iter()
                .map(|argv| argv.iter().map(text).collect())
                .collect()
        };
        shared.connections.iter().map(connection).collect()
    }

    /// Every byte received so far.
    pub fn received(&self) -> Vec<u8> {
        self.shared.lock().unwrap().raw.clone()
    }
}

/// Wait for something that happens shortly after a connection ends.
pub fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if check() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("never happened: {what}");
}
