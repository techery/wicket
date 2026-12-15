//! The service in front of the lab's PostgreSQL 18.1 server.
//!
//! The server asks for scram-sha-256 and offers TLS with a certificate for
//! `db.corp.test`, signed by the lab's own authority. It is reached through
//! a forwarded port on this machine. The client below is the sandboxed
//! command's side: it speaks to the service's Unix socket and never holds a
//! password.
//!
//! Start the lab with `python3 lab/lab.py up data`, then run
//! `cargo test -p wicket-service-postgres -- --ignored`.
use serde_json::Value;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use wicket_service::{Keyring, Network, Protocol, Relays, Run, Target};
use wicket_service_postgres::Postgres;

const PROTOCOL_3_0: u32 = 0x0003_0000;
const PROTOCOL_3_2: u32 = 0x0003_0002;

/// The variable the profiles below name. It exists only in the lookup the
/// service is given, not in this process's environment.
const VARIABLE: &str = "LAB_DB_PASSWORD";

/// What `lab.py info` says about the database.
struct Lab {
    ca: PathBuf,
    /// The forwarded port: `127.0.0.1:PORT`.
    address: String,
    server_name: String,
    database: String,
    user: String,
    password: String,
    ro_user: String,
    ro_password: String,
}

fn lab() -> Lab {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/lab.py");
    let output = Command::new("/usr/bin/python3")
        .arg("-I")
        .arg(&script)
        .arg("info")
        .output()
        .expect("run lab.py");
    assert!(
        output.status.success(),
        "lab.py info failed; is the lab up? {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: Value = serde_json::from_slice(&output.stdout).expect("JSON from lab.py info");
    let text = |value: &Value| value.as_str().expect("a string in lab.py info").to_owned();
    let db = &info["db"];
    Lab {
        ca: text(&info["ca"]).into(),
        address: text(&db["address"]),
        server_name: text(&db["server_name"]),
        database: text(&db["database"]),
        user: text(&db["user"]),
        password: text(&db["password"]),
        ro_user: text(&db["ro_user"]),
        ro_password: text(&db["ro_password"]),
    }
}

impl Lab {
    /// The profile's view of the network: the server's name is pinned to
    /// the forwarded port, and the lab's authority is trusted.
    fn network(&self) -> Network {
        Network::new(&wicket_net::Settings {
            resolve: [(self.server_name.clone(), self.address.clone())].into(),
            ca_files: [self.ca.clone()].into(),
            ..Default::default()
        })
        .unwrap()
    }

    /// `to = "db.corp.test:5432"`.
    fn by_name(&self) -> Target {
        Target {
            name: "db".into(),
            host: self.server_name.clone(),
            port: 5432,
        }
    }

    /// `to = "127.0.0.1:PORT"`: the address, with no name for a certificate.
    fn by_address(&self) -> Target {
        let (host, port) = self.address.rsplit_once(':').unwrap();
        Target {
            name: "db".into(),
            host: host.into(),
            port: port.parse().unwrap(),
        }
    }

    fn assert_absent(&self, bytes: &[u8]) {
        for secret in [&self.password, &self.ro_password] {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "a real password reached the client"
            );
        }
    }
}

/// One started service, as the launcher runs it.
struct Endpoint {
    relays: Option<Relays>,
    socket: PathBuf,
}

impl Endpoint {
    /// `settings` are the lines of `[services.db]` after the role and the
    /// password variable.
    fn start(target: Target, network: Network, user: &str, password: &str, settings: &str) -> Self {
        let table: toml::Table = toml::from_str(&format!(
            "user = \"{user}\"\npassword_env = \"{VARIABLE}\"\n{settings}\n"
        ))
        .unwrap();
        let run = Run {
            network: Arc::new(network),
            keyring: Arc::new(Keyring::holding([(VARIABLE, password)])),
        };
        Postgres.validate(&target, &table).unwrap();
        let service = Postgres.start(target, &table, &run).unwrap();
        let relays = Relays::start(vec![("db".into(), service)]).unwrap();
        let socket = relays.sockets["db"].clone();
        Self {
            relays: Some(relays),
            socket,
        }
    }

    /// The application role, by name, over verified TLS.
    fn app(lab: &Lab, settings: &str) -> Self {
        Self::start(
            lab.by_name(),
            lab.network(),
            &lab.user,
            &lab.password,
            settings,
        )
    }

    fn environment(&self) -> Vec<(String, OsString)> {
        self.relays.as_ref().unwrap().environment().to_vec()
    }

    /// Connections accepted, sessions that reached the server and ended,
    /// and connections that failed.
    fn totals(&self) -> (u64, u64, u64) {
        let activity = self.relays.as_ref().unwrap().activity()["db"];
        (activity.accepted, activity.connected, activity.failed)
    }

    /// Waits for the totals: a connection is counted when it has ended.
    fn settled(&self, expected: (u64, u64, u64)) {
        for _ in 0..500 {
            if self.totals() == expected {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(self.totals(), expected, "(accepted, connected, failed)");
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Some(relays) = self.relays.take() {
            relays.stop();
        }
    }
}

type Fields = BTreeMap<char, String>;
type Rows = Vec<Vec<Option<String>>>;

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend((body.len() as u32 + 4).to_be_bytes());
    out.extend(body);
    out
}

fn fields(body: &[u8]) -> Fields {
    body.split(|byte| *byte == 0)
        .filter(|field| !field.is_empty())
        .map(|field| {
            (
                char::from(field[0]),
                String::from_utf8_lossy(&field[1..]).into_owned(),
            )
        })
        .collect()
}

/// A session of the minimal client. No part of it can answer a request for
/// a password: being asked for one fails the test.
#[derive(Debug)]
struct Session {
    stream: UnixStream,
    /// Every byte received.
    seen: Vec<u8>,
    pid: u32,
    key: Vec<u8>,
    status: BTreeMap<String, String>,
}

/// A connection the service or the server refused.
#[derive(Debug)]
struct Refused {
    fields: Fields,
    seen: Vec<u8>,
}

impl Session {
    fn open(socket: &Path, version: u32, parameters: &[(&str, &str)]) -> Result<Self, Refused> {
        let stream = UnixStream::connect(socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut session = Self {
            stream,
            seen: Vec::new(),
            pid: 0,
            key: Vec::new(),
            status: BTreeMap::new(),
        };
        let mut body = version.to_be_bytes().to_vec();
        for (name, value) in parameters {
            body.extend(name.as_bytes());
            body.push(0);
            body.extend(value.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut packet = (body.len() as u32 + 4).to_be_bytes().to_vec();
        packet.extend(body);
        session.stream.write_all(&packet).unwrap();
        loop {
            let (kind, body) = session.read().expect("an answer to the startup packet");
            match kind {
                b'R' => assert_eq!(body, [0, 0, 0, 0], "the client was asked to sign in"),
                b'S' => {
                    let mut parts = body.split(|byte| *byte == 0);
                    let mut text = || String::from_utf8_lossy(parts.next().unwrap()).into_owned();
                    session.status.insert(text(), text());
                }
                b'K' => {
                    session.pid = u32::from_be_bytes(body[..4].try_into().unwrap());
                    session.key = body[4..].to_vec();
                }
                b'N' | b'v' => {}
                b'Z' => return Ok(session),
                b'E' => {
                    // An error at this point ends the connection.
                    let mut rest = Vec::new();
                    let _ = session.stream.read_to_end(&mut rest);
                    assert!(rest.is_empty(), "bytes after the error");
                    return Err(Refused {
                        fields: fields(&body),
                        seen: session.seen,
                    });
                }
                other => panic!("unexpected message {:?}", char::from(other)),
            }
        }
    }

    fn read(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        self.stream.read_exact(&mut head)?;
        let length = u32::from_be_bytes(head[1..].try_into().unwrap()) as usize;
        let mut body = vec![0; length - 4];
        self.stream.read_exact(&mut body)?;
        self.seen.extend(head);
        self.seen.extend(&body);
        Ok((head[0], body))
    }

    fn send_query(&mut self, sql: &str) {
        let body = [sql.as_bytes(), &[0]].concat();
        self.stream.write_all(&frame(b'Q', &body)).unwrap();
    }

    /// The rows of the running query as text, or the error that ended it.
    fn result(&mut self) -> Result<Rows, Fields> {
        let mut rows = Vec::new();
        let mut error = None;
        loop {
            let (kind, body) = self.read().expect("the rest of the result");
            match kind {
                b'D' => {
                    let mut row = Vec::new();
                    let mut rest = &body[2..];
                    while !rest.is_empty() {
                        let length = i32::from_be_bytes(rest[..4].try_into().unwrap());
                        rest = &rest[4..];
                        if length < 0 {
                            row.push(None);
                        } else {
                            let (value, after) = rest.split_at(length as usize);
                            row.push(Some(String::from_utf8_lossy(value).into_owned()));
                            rest = after;
                        }
                    }
                    rows.push(row);
                }
                b'E' => error = Some(fields(&body)),
                b'Z' => return error.map_or(Ok(rows), Err),
                _ => {}
            }
        }
    }

    fn query(&mut self, sql: &str) -> Result<Rows, Fields> {
        self.send_query(sql);
        self.result()
    }

    /// The single value a query returns.
    fn value(&mut self, sql: &str) -> String {
        let rows = self
            .query(sql)
            .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
        assert_eq!((rows.len(), rows[0].len()), (1, 1), "{sql}");
        rows[0][0].clone().expect("a value, not NULL")
    }

    /// Whether nothing arrives for `time`.
    fn quiet(&mut self, time: Duration) -> bool {
        self.stream.set_read_timeout(Some(time)).unwrap();
        let mut byte = [0u8; 1];
        let waited = self.stream.read(&mut byte);
        self.stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        matches!(waited, Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
    }
}

/// Sends a cancel request on a connection of its own and waits for the
/// hang-up that is its only answer.
fn cancel(socket: &Path, pid: u32, key: &[u8]) {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut packet = (key.len() as u32 + 12).to_be_bytes().to_vec();
    packet.extend(80_877_102u32.to_be_bytes());
    packet.extend(pid.to_be_bytes());
    packet.extend(key);
    stream.write_all(&packet).unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    assert!(answer.is_empty(), "a cancel request is never answered");
}

fn column(rows: Rows) -> Vec<String> {
    rows.into_iter()
        .map(|mut row| row.remove(0).unwrap())
        .collect()
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn a_query_runs_without_a_password_over_verified_tls() {
    let lab = lab();
    let endpoint = Endpoint::app(&lab, "databases = [\"appdb\"]");
    let mut session = Session::open(
        &endpoint.socket,
        PROTOCOL_3_0,
        &[
            ("user", &lab.user),
            ("database", &lab.database),
            ("application_name", "wicket-lab-test"),
        ],
    )
    .unwrap();
    assert!(session.status["server_version"].starts_with("18."));
    assert_eq!(session.status["application_name"], "wicket-lab-test");
    assert_eq!(session.status["session_authorization"], lab.user);

    let names = session.query("SELECT name FROM items ORDER BY id").unwrap();
    assert_eq!(column(names), ["one", "two"]);
    assert_eq!(session.value("SELECT current_user"), lab.user);
    assert_eq!(session.value("SELECT current_database()"), lab.database);
    // The process id the client was given is the server's.
    assert_eq!(
        session.value("SELECT pg_backend_pid()::text"),
        session.pid.to_string()
    );
    // The server's side of the connection is encrypted, although the client
    // spoke in the clear to a local socket.
    assert_eq!(
        session.value("SELECT ssl::text FROM pg_stat_ssl WHERE pid = pg_backend_pid()"),
        "true"
    );

    // The role's own rights apply: it may write. Nothing of it outlasts the
    // session.
    session.query("CREATE TEMP TABLE scratch (n int)").unwrap();
    session
        .query("INSERT INTO scratch VALUES (1), (2), (3)")
        .unwrap();
    assert_eq!(session.value("SELECT sum(n)::text FROM scratch"), "6");
    // A statement's error is the server's, and the session goes on.
    let error = session.query("SELECT * FROM no_such_table").unwrap_err();
    assert_eq!(error[&'C'], "42P01");
    assert_eq!(session.value("SELECT 1"), "1");

    lab.assert_absent(&session.seen);
    drop(session);
    endpoint.settled((1, 1, 0));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn the_read_only_role_cannot_insert() {
    let lab = lab();
    let endpoint = Endpoint::start(
        lab.by_name(),
        lab.network(),
        &lab.ro_user,
        &lab.ro_password,
        "",
    );
    let mut session = Session::open(
        &endpoint.socket,
        PROTOCOL_3_0,
        &[("user", &lab.ro_user), ("database", &lab.database)],
    )
    .unwrap();
    assert_eq!(session.value("SELECT current_user"), lab.ro_user);
    assert_eq!(session.value("SELECT count(*)::text FROM items"), "2");

    // The server refuses, and its error reaches the client as it is.
    let error = session
        .query("INSERT INTO items (name) VALUES ('three')")
        .unwrap_err();
    assert_eq!(error[&'C'], "42501");
    assert_eq!(error[&'M'], "permission denied for table items");
    let error = session.query("DELETE FROM items").unwrap_err();
    assert_eq!(error[&'C'], "42501");
    assert_eq!(session.value("SELECT count(*)::text FROM items"), "2");
    lab.assert_absent(&session.seen);

    // The service signs in as the role of its profile only.
    let refused = Session::open(
        &endpoint.socket,
        PROTOCOL_3_0,
        &[("user", &lab.user), ("database", &lab.database)],
    )
    .unwrap_err();
    assert_eq!(refused.fields[&'C'], "28000");
    assert!(
        refused.fields[&'M'].contains("connect as user \"app_ro\""),
        "{refused:?}"
    );
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn a_database_outside_the_list_is_refused_locally() {
    let lab = lab();
    let endpoint = Endpoint::app(&lab, "databases = [\"appdb\"]");
    for parameters in [
        &[("user", lab.user.as_str()), ("database", "otherdb")][..],
        // Without a name the role's name is the database, as on the server.
        &[("user", lab.user.as_str())],
        &[
            ("user", lab.user.as_str()),
            ("database", "appdb"),
            ("replication", "database"),
        ],
    ] {
        let refused = Session::open(&endpoint.socket, PROTOCOL_3_0, parameters).unwrap_err();
        assert_eq!(refused.fields[&'S'], "FATAL");
        assert_eq!(refused.fields[&'C'], "42501", "{parameters:?}");
        assert!(
            refused.fields[&'M'].starts_with("wicket service db: "),
            "{refused:?}"
        );
        lab.assert_absent(&refused.seen);
    }
    endpoint.settled((3, 0, 3));

    // The database exists, and the same role opens it where the profile
    // allows it: the refusal above was the service's.
    let endpoint = Endpoint::app(&lab, "databases = [\"appdb\", \"otherdb\"]");
    let mut session = Session::open(
        &endpoint.socket,
        PROTOCOL_3_0,
        &[("user", &lab.user), ("database", "otherdb")],
    )
    .unwrap();
    assert_eq!(session.value("SELECT current_database()"), "otherdb");

    // Without a list the server decides. It has no database "nowhere", and
    // over verified TLS its own error is shown.
    let endpoint = Endpoint::app(&lab, "");
    let refused = Session::open(
        &endpoint.socket,
        PROTOCOL_3_0,
        &[("user", &lab.user), ("database", "nowhere")],
    )
    .unwrap_err();
    assert_eq!(refused.fields[&'C'], "3D000");
    assert_eq!(refused.fields[&'M'], "database \"nowhere\" does not exist");
    endpoint.settled((1, 0, 1));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn a_wrong_real_password_yields_an_error_and_no_session() {
    let lab = lab();
    let parameters = [
        ("user", lab.user.as_str()),
        ("database", lab.database.as_str()),
    ];
    let wrong = "not-the-password";

    // Over verified TLS the server's words are passed on.
    let endpoint = Endpoint::start(lab.by_name(), lab.network(), &lab.user, wrong, "");
    let refused = Session::open(&endpoint.socket, PROTOCOL_3_0, &parameters).unwrap_err();
    assert_eq!(refused.fields[&'S'], "FATAL");
    assert_eq!(refused.fields[&'C'], "28P01");
    assert_eq!(
        refused.fields[&'M'],
        "password authentication failed for user \"app\""
    );
    assert!(
        !refused
            .seen
            .windows(wrong.len())
            .any(|w| w == wrong.as_bytes())
    );
    endpoint.settled((1, 0, 1));

    // Without TLS only the code is, under the service's own words.
    let endpoint = Endpoint::start(
        lab.by_address(),
        lab.network(),
        &lab.user,
        wrong,
        "tls = \"disable\"",
    );
    let refused = Session::open(&endpoint.socket, PROTOCOL_3_0, &parameters).unwrap_err();
    assert_eq!(refused.fields[&'C'], "28P01");
    assert!(
        refused.fields[&'M'].starts_with("wicket service db: the upstream server refused"),
        "{refused:?}"
    );
    endpoint.settled((1, 0, 1));

    // The read-only role's password does not open the application role.
    let endpoint = Endpoint::start(
        lab.by_name(),
        lab.network(),
        &lab.user,
        &lab.ro_password,
        "",
    );
    let refused = Session::open(&endpoint.socket, PROTOCOL_3_0, &parameters).unwrap_err();
    assert_eq!(refused.fields[&'C'], "28P01");
    lab.assert_absent(&refused.seen);
}

/// A long query is cancelled through the socket with the key the client was
/// given, and with nothing else.
fn cancels_a_long_query(endpoint: &Endpoint, lab: &Lab, version: u32) {
    let mut session = Session::open(
        &endpoint.socket,
        version,
        &[("user", &lab.user), ("database", &lab.database)],
    )
    .unwrap();
    let length = if version == PROTOCOL_3_2 { 32 } else { 4 };
    assert_eq!(session.key.len(), length);

    let started = Instant::now();
    session.send_query("SELECT pg_sleep(30)");
    // Give the statement time to start: a server ignores a cancel request
    // for a session that is idle.
    std::thread::sleep(Duration::from_millis(500));

    let mut wrong_key = session.key.clone();
    wrong_key[length - 1] ^= 1;
    cancel(&endpoint.socket, session.pid, &wrong_key);
    cancel(&endpoint.socket, session.pid + 1, &session.key);
    cancel(&endpoint.socket, session.pid, &session.key[..length - 1]);
    assert!(
        session.quiet(Duration::from_secs(2)),
        "a request without the right key had an effect"
    );

    cancel(&endpoint.socket, session.pid, &session.key);
    let error = session.result().unwrap_err();
    assert_eq!(error[&'C'], "57014");
    assert_eq!(error[&'M'], "canceling statement due to user request");
    assert!(started.elapsed() < Duration::from_secs(20));

    // Only the statement ended. The session, and its key, live on.
    assert_eq!(session.value("SELECT 1"), "1");
    session.send_query("SELECT pg_sleep(30)");
    std::thread::sleep(Duration::from_millis(500));
    cancel(&endpoint.socket, session.pid, &session.key);
    assert_eq!(session.result().unwrap_err()[&'C'], "57014");
    lab.assert_absent(&session.seen);

    // Once the session is over its key cancels nothing: the request is
    // dropped here.
    let (pid, key) = (session.pid, session.key.clone());
    let (accepted, connected, failed) = endpoint.totals();
    drop(session);
    endpoint.settled((accepted, connected + 1, failed));
    cancel(&endpoint.socket, pid, &key);
    endpoint.settled((accepted + 1, connected + 1, failed));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn a_long_query_is_cancelled_with_the_local_key_and_no_other() {
    let lab = lab();
    // Over TLS the cancel request travels inside TLS too.
    let endpoint = Endpoint::app(&lab, "");
    cancels_a_long_query(&endpoint, &lab, PROTOCOL_3_0);
    // Seven connections: one session; two requests that were passed on;
    // two with a wrong key and one for a session that was gone, which are
    // dropped and count as nothing; and one whose three-byte key is no
    // cancel request at all.
    endpoint.settled((7, 1, 1));
    // A client that speaks 3.2 holds a 32-byte key. The server's key has
    // four: the service speaks 3.0 to it. A key one byte short is still a
    // well-formed request here, and is dropped like the other wrong ones.
    cancels_a_long_query(&endpoint, &lab, PROTOCOL_3_2);
    endpoint.settled((14, 2, 1));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn without_tls_the_service_still_signs_in_and_cancels() {
    let lab = lab();
    let endpoint = Endpoint::start(
        lab.by_address(),
        Network::public().unwrap(),
        &lab.user,
        &lab.password,
        "tls = \"disable\"",
    );
    let mut session = Session::open(
        &endpoint.socket,
        PROTOCOL_3_0,
        &[("user", &lab.user), ("database", &lab.database)],
    )
    .unwrap();
    let names = session.query("SELECT name FROM items ORDER BY id").unwrap();
    assert_eq!(column(names), ["one", "two"]);
    assert_eq!(
        session.value("SELECT ssl::text FROM pg_stat_ssl WHERE pid = pg_backend_pid()"),
        "false"
    );
    lab.assert_absent(&session.seen);
    drop(session);
    cancels_a_long_query(&endpoint, &lab, PROTOCOL_3_0);
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn the_certificate_must_name_the_server_and_come_from_a_trusted_authority() {
    let lab = lab();
    let parameters = [
        ("user", lab.user.as_str()),
        ("database", lab.database.as_str()),
    ];
    let trusting = || {
        Network::new(&wicket_net::Settings {
            ca_files: [lab.ca.clone()].into(),
            ..Default::default()
        })
        .unwrap()
    };

    // By address, `server_name` says what the certificate must say. Without
    // it the address itself must be in the certificate, and the lab's
    // certificate also carries 127.0.0.1.
    for settings in ["server_name = \"db.corp.test\"", ""] {
        let endpoint = Endpoint::start(
            lab.by_address(),
            trusting(),
            &lab.user,
            &lab.password,
            settings,
        );
        let mut session = Session::open(&endpoint.socket, PROTOCOL_3_0, &parameters).unwrap();
        assert_eq!(
            session.value("SELECT ssl::text FROM pg_stat_ssl WHERE pid = pg_backend_pid()"),
            "true"
        );
    }

    // (target, network, settings, what the client is told)
    for (target, network, settings, expected) in [
        // A name and an address the certificate does not carry.
        (
            lab.by_address(),
            trusting(),
            "server_name = \"other.corp.test\"",
            "certificate is for another name",
        ),
        (
            lab.by_address(),
            trusting(),
            "server_name = \"127.0.0.2\"",
            "certificate is for another name",
        ),
        // The right name, without the lab's authority among the trusted.
        (
            lab.by_address(),
            Network::public().unwrap(),
            "server_name = \"db.corp.test\"",
            "not signed by an authority this run trusts",
        ),
    ] {
        let endpoint = Endpoint::start(target, network, &lab.user, &lab.password, settings);
        let refused = Session::open(&endpoint.socket, PROTOCOL_3_0, &parameters).unwrap_err();
        assert_eq!(refused.fields[&'C'], "08001", "{refused:?}");
        assert!(refused.fields[&'M'].contains(expected), "{refused:?}");
        lab.assert_absent(&refused.seen);
        endpoint.settled((1, 0, 1));
    }
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn the_real_password_never_appears_in_what_the_client_receives() {
    let lab = lab();
    let endpoint = Endpoint::app(&lab, "databases = [\"appdb\"]\nclient_env = true");

    // What the launcher would export to the command.
    let exported: BTreeMap<String, String> = endpoint
        .environment()
        .into_iter()
        .map(|(name, value)| (name, value.into_string().unwrap()))
        .collect();
    let directory = endpoint.socket.parent().unwrap().to_str().unwrap();
    let url =
        format!("postgresql://app@localhost/appdb?host={directory}&port=5432&sslmode=disable");
    assert_eq!(exported["WICKET_SERVICE_DB_URL"], url);
    assert_eq!(exported["DATABASE_URL"], url);
    assert_eq!(exported["PGHOST"], directory);
    assert_eq!(exported["PGPORT"], "5432");
    assert_eq!(exported["PGUSER"], "app");
    assert_eq!(exported["PGDATABASE"], "appdb");
    assert_eq!(exported["PGSSLMODE"], "disable");
    assert_eq!(exported.len(), 7);
    assert!(endpoint.socket.ends_with("db/.s.PGSQL.5432"));
    let mut received = Vec::new();
    for (name, value) in &exported {
        received.extend(name.as_bytes());
        received.extend(value.as_bytes());
    }

    // A session that asks about itself, fails a statement and is cancelled.
    let parameters = [("user", "app"), ("database", "appdb")];
    let mut session = Session::open(&endpoint.socket, PROTOCOL_3_2, &parameters).unwrap();
    for sql in [
        "SELECT name FROM items ORDER BY id",
        "SELECT * FROM pg_stat_activity WHERE pid = pg_backend_pid()",
        "SELECT * FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
        "SELECT name, setting FROM pg_settings",
        "SELECT rolname, rolpassword FROM pg_roles",
        "SHOW password_encryption",
    ] {
        session
            .query(sql)
            .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
    }
    // A plain role cannot read the stored verifiers either.
    let error = session.query("SELECT * FROM pg_authid").unwrap_err();
    assert_eq!(error[&'C'], "42501");
    session.send_query("SELECT pg_sleep(30)");
    std::thread::sleep(Duration::from_millis(500));
    cancel(&endpoint.socket, session.pid, &session.key);
    assert_eq!(session.result().unwrap_err()[&'C'], "57014");
    received.extend(&session.seen);
    drop(session);

    // Every way of being refused.
    for parameters in [
        &[("user", "postgres"), ("database", "appdb")][..],
        &[("user", "app"), ("database", "otherdb")],
        &[
            ("user", "app"),
            ("database", "appdb"),
            ("replication", "true"),
        ],
        &[("database", "appdb")],
    ] {
        let refused = Session::open(&endpoint.socket, PROTOCOL_3_0, parameters).unwrap_err();
        received.extend(refused.seen);
    }
    let wrong = Endpoint::start(lab.by_name(), lab.network(), "app", "wrong", "");
    let refused = Session::open(&wrong.socket, PROTOCOL_3_0, &parameters).unwrap_err();
    received.extend(refused.seen);

    assert!(received.len() > 10_000);
    lab.assert_absent(&received);
}
