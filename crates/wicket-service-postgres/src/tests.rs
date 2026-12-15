//! The service between a scripted client on a socket pair and a scripted
//! server on a loopback port, in one process.
use crate::{
    KIND, Postgres,
    config::Settings,
    fake::{
        Auth, Event, Fake, Finish, Identity, PASSWORD, SERVER_WORDS, Script, Ssl, identity,
        identity_as,
    },
    md5, scram,
    session::Endpoint,
    wire::{self, Authentication},
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    task::JoinHandle,
    time::timeout,
};
use wicket_service::{
    Keyring, Listen, Network, Outcome, Peer, Protocol, Run, Service, Sessions, Target,
};

/// The name the server's certificate carries in these tests.
const NAME: &str = "db.corp.test";

/// Long enough for anything here, short enough to fail a test that hangs.
const PATIENCE: Duration = Duration::from_secs(10);

fn run(network: Network) -> Run {
    Run {
        network: Arc::new(network),
        keyring: Arc::new(Keyring::holding([("APP_DB_PASSWORD", PASSWORD)])),
    }
}

fn table(extra: &str) -> toml::Table {
    toml::from_str(&format!(
        "user = \"app\"\npassword_env = \"APP_DB_PASSWORD\"\n{extra}\n"
    ))
    .unwrap()
}

/// A network that trusts `authority` and finds `NAME` at the fake server.
fn pinned(fake: &Fake, authority: &Path) -> Network {
    Network::new(&wicket_net::Settings {
        resolve: [(NAME.to_owned(), fake.address.to_string())].into(),
        ca_files: [authority.to_owned()].into(),
        ..Default::default()
    })
    .unwrap()
}

struct Bench {
    fake: Fake,
    endpoint: Arc<Endpoint>,
    sessions: Sessions,
}

impl Bench {
    fn new(fake: Fake, target: Target, network: Network, extra: &str) -> Self {
        let settings = Settings::parse(&target, &table(extra)).unwrap();
        let endpoint = Endpoint::new(target, settings, &run(network)).unwrap();
        Self {
            fake,
            endpoint: Arc::new(endpoint),
            sessions: Sessions::new(8),
        }
    }

    /// A server without TLS, reached by its address.
    async fn plain(script: Script, extra: &str) -> Self {
        let fake = Fake::start(script).await;
        let target = Target {
            name: "db".into(),
            host: fake.address.ip().to_string(),
            port: fake.address.port(),
        };
        let extra = format!("tls = \"disable\"\n{extra}");
        Self::new(fake, target, Network::public().unwrap(), &extra)
    }

    /// A server with TLS, reached by name. The profile trusts `trusted`.
    async fn secure(script: Script, trusted: &Identity, extra: &str) -> Self {
        let fake = Fake::start(script).await;
        let target = Target {
            name: "db".into(),
            host: NAME.into(),
            port: 5432,
        };
        let network = pinned(&fake, &trusted.authority);
        Self::new(fake, target, network, extra)
    }

    fn connect(&self) -> (Client, JoinHandle<Outcome>) {
        self.connect_as(Peer::Command)
    }

    /// A connection as the service is told about it: through the run's
    /// socket, or to a port, where the client has yet to prove itself.
    fn connect_as(&self, peer: Peer) -> (Client, JoinHandle<Outcome>) {
        let (near, far) = UnixStream::pair().unwrap();
        let serving = self
            .endpoint
            .clone()
            .serve(Box::new(far), peer, self.sessions.clone());
        let client = Client {
            stream: near,
            seen: Vec::new(),
        };
        (client, tokio::spawn(serving))
    }

    /// One attempt to connect: what the client got, and how it ended.
    async fn attempt(&self, version: u32, parameters: &[(&str, &str)]) -> Attempt {
        let (mut client, outcome) = self.connect();
        let result = client.start(version, parameters).await;
        Attempt {
            result,
            client,
            outcome,
        }
    }

    /// An attempt that must fail: the error's code and message, after the
    /// connection has ended as failed.
    async fn refused(&self, parameters: &[(&str, &str)]) -> (String, String) {
        let attempt = self.attempt(wire::PROTOCOL_3_0, parameters).await;
        let fields = attempt.result.expect_err("the connection was accepted");
        assert!(matches!(done(attempt.outcome).await, Outcome::Failed(_)));
        assert!(!contains(&attempt.client.seen, PASSWORD.as_bytes()));
        assert_eq!(field(&fields, b'S'), "FATAL");
        (field(&fields, b'C'), field(&fields, b'M'))
    }

    /// Sends a cancel request the way a client does and waits for the
    /// hang-up that is its only answer.
    async fn cancel(&self, pid: u32, key: &[u8]) -> Outcome {
        self.cancel_as(Peer::Command, pid, key).await
    }

    async fn cancel_as(&self, peer: Peer, pid: u32, key: &[u8]) -> Outcome {
        let (mut client, outcome) = self.connect_as(peer);
        client.send(&wire::cancel_request(pid, key)).await;
        assert_eq!(client.message().await, None);
        done(outcome).await
    }

    fn cancels(&self) -> Vec<Event> {
        let mut events = self.fake.events();
        events.retain(|event| matches!(event, Event::Cancel { .. }));
        events
    }
}

struct Attempt {
    result: Result<Welcome, wire::Fields>,
    client: Client,
    outcome: JoinHandle<Outcome>,
}

async fn done(outcome: JoinHandle<Outcome>) -> Outcome {
    timeout(PATIENCE, outcome)
        .await
        .expect("the service still holds the connection")
        .unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn field(fields: &wire::Fields, code: u8) -> String {
    fields
        .iter()
        .find(|(known, _)| *known == code)
        .map(|(_, value)| value.clone())
        .unwrap_or_default()
}

/// A client on the sandbox side of the socket.
struct Client {
    stream: UnixStream,
    /// Every byte the service sent it.
    seen: Vec<u8>,
}

/// What a client holds once its session is ready.
#[derive(Debug)]
struct Welcome {
    /// The types of the messages received, in order.
    kinds: String,
    pid: u32,
    key: Vec<u8>,
    status: Vec<(String, String)>,
    notices: Vec<String>,
    negotiated: Option<Vec<u8>>,
}

impl Client {
    async fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    /// The single byte that answers a request for encryption.
    async fn byte(&mut self) -> u8 {
        let byte = timeout(PATIENCE, self.stream.read_u8())
            .await
            .unwrap()
            .unwrap();
        self.seen.push(byte);
        byte
    }

    /// The next message, or `None` once the service has hung up.
    async fn message(&mut self) -> Option<(u8, Vec<u8>)> {
        let read = wire::read_message(&mut self.stream, wire::MAX_MESSAGE);
        let (kind, body) = timeout(PATIENCE, read)
            .await
            .expect("the service sent nothing and did not hang up")
            .ok()?;
        self.seen.extend(wire::message(kind, &body));
        Some((kind, body))
    }

    /// Reads up to the first ReadyForQuery, or to the error that ends the
    /// connection. A client here never has to authenticate.
    async fn welcome(&mut self) -> Result<Welcome, wire::Fields> {
        let mut welcome = Welcome {
            kinds: String::new(),
            pid: 0,
            key: Vec::new(),
            status: Vec::new(),
            notices: Vec::new(),
            negotiated: None,
        };
        loop {
            let (kind, body) = self
                .message()
                .await
                .expect("the service hung up without a word");
            welcome.kinds.push(char::from(kind));
            match kind {
                b'R' => assert_eq!(body, [0, 0, 0, 0], "the client was asked to sign in"),
                b'S' => {
                    let mut parts = body.split(|byte| *byte == 0);
                    let mut text = || String::from_utf8(parts.next().unwrap().to_vec()).unwrap();
                    welcome.status.push((text(), text()));
                }
                b'K' => {
                    let (pid, key) = wire::backend_key(&body).unwrap();
                    (welcome.pid, welcome.key) = (pid, key.to_vec());
                }
                b'N' => {
                    let notice = wire::error_fields(&body).unwrap();
                    welcome.notices.push(field(&notice, b'M'));
                }
                b'v' => welcome.negotiated = Some(body),
                b'Z' => return Ok(welcome),
                b'E' => {
                    assert_eq!(self.message().await, None, "an error ends the connection");
                    return Err(wire::error_fields(&body).unwrap());
                }
                other => panic!("unexpected message {:?}", char::from(other)),
            }
        }
    }

    async fn start(
        &mut self,
        version: u32,
        parameters: &[(&str, &str)],
    ) -> Result<Welcome, wire::Fields> {
        self.send(&wire::startup(version, parameters)).await;
        self.welcome().await
    }

    /// Signs in to a port as a driver does, by SCRAM. `Ok` once the service
    /// has shown that it holds the password too; the error is the refusal.
    async fn prove(&mut self, password: &str) -> Result<(), wire::Fields> {
        let (kind, body) = self.message().await.expect("no request to sign in");
        assert_eq!(kind, b'R');
        assert_eq!(
            wire::authentication(&body).unwrap(),
            Authentication::Sasl(vec![scram::MECHANISM.to_owned()])
        );
        let client = scram::Client::new().unwrap();
        self.send(&wire::sasl_initial(
            scram::MECHANISM,
            client.first().as_bytes(),
        ))
        .await;
        let (_, body) = self.message().await.expect("no challenge");
        let Authentication::SaslContinue(challenge) = wire::authentication(&body).unwrap() else {
            panic!("not a challenge");
        };
        let challenge = std::str::from_utf8(&challenge).unwrap();
        let Ok((reply, expected)) = client.respond(password.as_bytes(), challenge) else {
            panic!("the challenge was not accepted");
        };
        self.send(&wire::message(b'p', reply.as_bytes())).await;
        let (kind, body) = self.message().await.expect("no verdict");
        if kind == b'E' {
            assert_eq!(self.message().await, None, "an error ends the connection");
            return Err(wire::error_fields(&body).unwrap());
        }
        let Authentication::SaslFinal(signature) = wire::authentication(&body).unwrap() else {
            panic!("not a signature");
        };
        // The service proved in turn that it holds the same password.
        assert!(expected.matches(std::str::from_utf8(&signature).unwrap()));
        Ok(())
    }

    /// Runs one query against the fake server, which echoes it.
    async fn query(&mut self, sql: &str) {
        self.send(&wire::message(b'Q', format!("{sql}\0").as_bytes()))
            .await;
        let echo = format!("ECHO {sql}\0").into_bytes();
        assert_eq!(self.message().await, Some((b'C', echo)));
        assert_eq!(self.message().await, Some((b'Z', b"I".to_vec())));
    }
}

const APP: &[(&str, &str)] = &[("user", "app"), ("database", "appdb")];

fn startup_events(events: &[Event]) -> Vec<&Event> {
    events
        .iter()
        .filter(|event| matches!(event, Event::Startup { .. }))
        .collect()
}

#[tokio::test]
async fn what_a_client_sends_early_reaches_the_server_after_the_sign_in() {
    let bench = Bench::plain(Script::new(Auth::Scram), "").await;
    let (mut client, outcome) = bench.connect();
    // The startup packet and two queries in one write, before any answer.
    let mut bytes = wire::startup(
        wire::PROTOCOL_3_0,
        &[
            ("user", "app"),
            ("database", "appdb"),
            ("application_name", "psql"),
            ("options", "-c statement_timeout=5s"),
        ],
    );
    bytes.extend(wire::message(b'Q', b"SELECT 1\0"));
    bytes.extend(wire::message(b'Q', b"SELECT 2\0"));
    client.send(&bytes).await;

    let welcome = client.welcome().await.unwrap();
    assert_eq!(welcome.kinds, "RSSKZ");
    assert_eq!(
        welcome.status,
        [
            ("server_version".to_owned(), "18.1 (fake)".to_owned()),
            ("client_encoding".to_owned(), "UTF8".to_owned())
        ]
    );
    for sql in ["SELECT 1", "SELECT 2"] {
        let echo = format!("ECHO {sql}\0").into_bytes();
        assert_eq!(client.message().await, Some((b'C', echo)));
        assert_eq!(client.message().await, Some((b'Z', b"I".to_vec())));
    }
    // The relay keeps working in both directions.
    client.query("SELECT 3").await;

    let events = bench.fake.events();
    assert_eq!(
        events[0],
        Event::Startup {
            version: wire::PROTOCOL_3_0,
            parameters: vec![
                ("user".into(), "app".into()),
                ("database".into(), "appdb".into()),
                ("application_name".into(), "psql".into()),
                ("options".into(), "-c statement_timeout=5s".into()),
            ],
            tls: false,
            alpn: None,
        }
    );
    assert!(matches!(
        &events[1],
        Event::SaslInitial { mechanism, first }
            if mechanism == "SCRAM-SHA-256" && first.starts_with("n,,n=,r=")
    ));
    assert_eq!(
        events[2..],
        [
            Event::Proof,
            Event::Query("SELECT 1".into()),
            Event::Query("SELECT 2".into()),
            Event::Query("SELECT 3".into()),
        ]
    );

    assert!(!contains(&client.seen, PASSWORD.as_bytes()));
    drop(client);
    assert_eq!(done(outcome).await, Outcome::Connected);
}

#[tokio::test]
async fn data_after_the_answer_to_the_tls_request_ends_the_connection() {
    let trusted = identity(NAME);
    let mut script = Script::new(Auth::Cleartext).with_tls(&trusted);
    script.ssl = Ssl::Chatter;
    let bench = Bench::secure(script, &trusted, "").await;
    let attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let fields = attempt.result.unwrap_err();
    assert_eq!(field(&fields, b'C'), "08001");
    assert_eq!(
        field(&fields, b'M'),
        "wicket service db: the upstream server sent data before the TLS handshake"
    );
    assert!(matches!(done(attempt.outcome).await, Outcome::Failed(_)));
    // Nothing followed the request for TLS: no startup packet, no password.
    assert_eq!(bench.fake.events(), [Event::SslRequest]);
    // What the server slipped in is not shown to the client.
    assert!(!contains(&attempt.client.seen, SERVER_WORDS.as_bytes()));
}

#[tokio::test]
async fn a_server_that_cannot_sign_for_the_password_is_refused() {
    // A signature that is not the password's.
    let bench = Bench::plain(Script::new(Auth::ScramForged), "").await;
    let attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let fields = attempt.result.unwrap_err();
    assert_eq!(field(&fields, b'C'), "28000");
    assert!(
        field(&fields, b'M').contains("did not prove that it knows the password"),
        "{fields:?}"
    );
    // The client was never told it is in, though the server said so.
    assert_eq!(attempt.client.seen[0], b'E');
    assert!(matches!(done(attempt.outcome).await, Outcome::Failed(_)));
    assert_eq!(bench.endpoint.live_sessions(), 0);

    // No signature at all, straight to "accepted".
    let bench = Bench::plain(Script::new(Auth::ScramUnsigned), "").await;
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "08P01");
    assert!(
        message.contains("did not follow the PostgreSQL protocol"),
        "{message}"
    );
    assert_eq!(bench.endpoint.live_sessions(), 0);
}

#[tokio::test]
async fn an_iteration_count_above_the_cap_ends_the_sign_in_before_any_proof() {
    for count in [100_001, u32::MAX, 0] {
        let bench = Bench::plain(Script::new(Auth::ScramIterations(count)), "").await;
        let (code, message) = bench.refused(APP).await;
        assert_eq!(code, "28000");
        assert!(
            message.contains(&format!("asks for {count} SCRAM iterations")),
            "{message}"
        );
        // The server got the client's nonce and nothing made from the
        // password.
        let events = bench.fake.events();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(matches!(events[1], Event::SaslInitial { .. }));
    }
    // A count within the cap is answered.
    let bench = Bench::plain(Script::new(Auth::ScramIterations(4097)), "").await;
    bench.refused(APP).await;
    assert_eq!(
        bench
            .fake
            .seen(1, |event| *event == Event::Proof)
            .await
            .len(),
        3
    );
}

#[tokio::test]
async fn each_client_gets_a_key_of_its_own_and_only_that_key_cancels() {
    let script = Script::new(Auth::Scram);
    let (pid, real) = (script.pid, script.key.clone());
    let bench = Bench::plain(script, "").await;

    // A 3.0 client gets four bytes, a 3.2 client thirty-two. Both get the
    // server's process id, and neither gets the server's key.
    let mut old = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let first = old.result.unwrap();
    let mut new = bench.attempt(wire::PROTOCOL_3_2, APP).await;
    let second = new.result.unwrap();
    assert_eq!((first.pid, second.pid), (pid, pid));
    assert_eq!((first.key.len(), second.key.len()), (4, 32));
    assert_ne!(first.key, real);
    assert!(!contains(&second.key, &real));
    assert_eq!(second.negotiated, None);
    assert_eq!(bench.endpoint.live_sessions(), 2);
    // The server is always spoken to in 3.0.
    for event in startup_events(&bench.fake.events()) {
        assert!(matches!(event, Event::Startup { version, .. } if *version == wire::PROTOCOL_3_0));
    }

    // Keys nobody was given: the server's own, a guess, another process
    // id, part of a longer key, a key with something appended.
    for (pid, key) in [
        (pid, real.clone()),
        (pid, vec![0; 4]),
        (pid + 1, first.key.clone()),
        (pid, second.key[..4].to_vec()),
        (pid, [first.key.as_slice(), &[0]].concat()),
    ] {
        assert_eq!(bench.cancel(pid, &key).await, Outcome::Ignored, "{key:?}");
    }
    assert_eq!(bench.cancels(), []);

    // Each client's key reaches the server as the server's key.
    let expected = Event::Cancel {
        pid,
        key: real.clone(),
        tls: false,
    };
    assert_eq!(bench.cancel(pid, &first.key).await, Outcome::Handled);
    assert_eq!(bench.cancels(), std::slice::from_ref(&expected));
    assert_eq!(bench.cancel(pid, &second.key).await, Outcome::Handled);
    assert_eq!(bench.cancels(), [expected.clone(), expected.clone()]);

    // A cancel request may come after a declined request for TLS.
    let (mut client, outcome) = bench.connect();
    client.send(&wire::SSL_REQUEST_PACKET).await;
    assert_eq!(client.byte().await, b'N');
    client.send(&wire::cancel_request(pid, &second.key)).await;
    assert_eq!(client.message().await, None);
    assert_eq!(done(outcome).await, Outcome::Handled);
    assert_eq!(bench.cancels().len(), 3);

    // The sessions were not disturbed, and a key dies with its session.
    old.client.query("SELECT 1").await;
    new.client.query("SELECT 2").await;
    drop(old.client);
    assert_eq!(done(old.outcome).await, Outcome::Connected);
    assert_eq!(bench.endpoint.live_sessions(), 1);
    assert_eq!(bench.cancel(pid, &first.key).await, Outcome::Ignored);
    assert_eq!(bench.cancel(pid, &second.key).await, Outcome::Handled);
    assert_eq!(bench.cancels().len(), 4);
    drop(new.client);
    assert_eq!(done(new.outcome).await, Outcome::Connected);
    assert_eq!(bench.endpoint.live_sessions(), 0);
    assert_eq!(bench.cancel(pid, &second.key).await, Outcome::Ignored);
}

#[tokio::test]
async fn what_a_server_says_on_the_side_is_passed_on_and_its_key_never_is() {
    // A notice and a protocol negotiation before the sign-in, a notice
    // after it, and a key as long as protocol 3.2 allows.
    let mut script = Script::new(Auth::Scram);
    script.talkative = true;
    script.key = vec![9; 32];
    let (pid, real) = (script.pid, script.key.clone());
    let bench = Bench::plain(script, "").await;
    let attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let welcome = attempt.result.unwrap();

    // The notices arrive once the client is in, in the order sent. The
    // negotiation was between the service and the server: this client
    // asked for nothing that needs one.
    assert_eq!(welcome.kinds, "RNSSNKZ");
    assert_eq!(welcome.notices, ["before the sign-in", "after the sign-in"]);
    assert_eq!(welcome.negotiated, None);

    // A 3.0 client can only hold four bytes, whatever the server's key.
    assert_eq!(welcome.key.len(), 4);
    assert!(!contains(&attempt.client.seen, &real));
    assert_eq!(bench.cancel(pid, &welcome.key).await, Outcome::Handled);
    assert_eq!(
        bench.cancels(),
        [Event::Cancel {
            pid,
            key: real,
            tls: false
        }]
    );
}

#[tokio::test]
async fn the_role_the_database_and_replication_are_checked_before_the_server_hears_of_it() {
    let bench = Bench::plain(
        Script::new(Auth::Scram),
        "databases = [\"appdb\", \"reports\"]",
    )
    .await;

    // Another role, and the error says which one to use.
    let (code, message) = bench
        .refused(&[("user", "postgres"), ("database", "appdb")])
        .await;
    assert_eq!(code, "28000");
    assert_eq!(
        message,
        "wicket service db: this service signs in as \"app\"; \
         connect as user \"app\", not \"postgres\""
    );

    // A database that is not listed. Without a name the role's own name
    // counts, as on a real server.
    for parameters in [
        &[("user", "app"), ("database", "otherdb")][..],
        &[("user", "app")],
        &[("user", "app"), ("database", "")],
        &[("user", "app"), ("database", "APPDB")],
    ] {
        let (code, message) = bench.refused(parameters).await;
        assert_eq!(code, "42501", "{parameters:?}");
        assert!(
            message.contains("is not allowed; the profile allows \"appdb\", \"reports\""),
            "{message}"
        );
    }

    // Replication in any spelling, also the one that turns it off.
    for value in ["true", "database", "false", ""] {
        let (code, message) = bench
            .refused(&[
                ("user", "app"),
                ("database", "appdb"),
                ("replication", value),
            ])
            .await;
        assert_eq!(code, "42501", "{value}");
        assert!(message.contains("replication connections are not allowed"));
    }

    // None of this opened a connection to the server or took a slot.
    assert_eq!(bench.fake.events(), []);
    for _ in 0..8 {
        assert!(bench.sessions.try_acquire().is_some());
    }

    // Both listed databases are served, under the configured role.
    for database in ["appdb", "reports"] {
        let attempt = bench
            .attempt(
                wire::PROTOCOL_3_0,
                &[("user", "app"), ("database", database)],
            )
            .await;
        attempt.result.unwrap();
    }
    let events = bench.fake.events();
    let asked: Vec<Vec<(&str, &str)>> = events
        .iter()
        .filter_map(|event| match event {
            Event::Startup { parameters, .. } => Some(
                parameters
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect(),
            ),
            _ => None,
        })
        .collect();
    assert_eq!(
        asked,
        [
            [("user", "app"), ("database", "appdb")],
            [("user", "app"), ("database", "reports")]
        ]
    );
}

#[tokio::test]
async fn without_a_list_any_database_is_passed_on_and_the_default_is_made_explicit() {
    let bench = Bench::plain(Script::new(Auth::Scram), "").await;
    bench
        .attempt(
            wire::PROTOCOL_3_0,
            &[("user", "app"), ("database", "anything")],
        )
        .await
        .result
        .unwrap();
    bench
        .attempt(wire::PROTOCOL_3_0, &[("user", "app")])
        .await
        .result
        .unwrap();
    let events = bench.fake.events();
    let databases: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            Event::Startup { parameters, .. } => Some(parameters[1].1.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(databases, ["anything", "app"]);
    // Replication stays refused without a list too.
    let (code, _) = bench
        .refused(&[("user", "app"), ("replication", "true")])
        .await;
    assert_eq!(code, "42501");
}

#[tokio::test]
async fn at_the_limit_a_session_is_refused_and_a_cancel_request_still_passes() {
    let script = Script::new(Auth::Scram);
    let pid = script.pid;
    let mut bench = Bench::plain(script, "").await;
    bench.sessions = Sessions::new(1);

    let mut held = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let welcome = held.result.unwrap();
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "53300");
    assert_eq!(
        message,
        "wicket service db: too many connections through this service"
    );
    // The refused client never reached the server.
    assert_eq!(startup_events(&bench.fake.events()).len(), 1);

    // A cancel request needs no slot.
    assert_eq!(bench.cancel(pid, &welcome.key).await, Outcome::Handled);
    assert_eq!(bench.cancels().len(), 1);

    // The slot comes back when the session ends, also for a session that
    // failed upstream.
    held.client.query("SELECT 1").await;
    drop(held.client);
    assert_eq!(done(held.outcome).await, Outcome::Connected);
    bench.attempt(wire::PROTOCOL_3_0, APP).await.result.unwrap();

    let mut bench = Bench::plain(Script::new(Auth::Refuse), "").await;
    bench.sessions = Sessions::new(1);
    for _ in 0..3 {
        let (code, _) = bench.refused(APP).await;
        assert_eq!(code, "28P01");
    }
    assert!(bench.sessions.try_acquire().is_some());
}

#[tokio::test]
async fn over_tls_the_server_is_verified_before_the_password_is_sent() {
    let trusted = identity(NAME);
    let script = Script::new(Auth::Cleartext).with_tls(&trusted);
    let (pid, real) = (script.pid, script.key.clone());
    let bench = Bench::secure(script, &trusted, "").await;

    let mut attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let welcome = attempt.result.unwrap();
    attempt.client.query("SELECT 1").await;
    let events = bench.fake.events();
    assert_eq!(events[0], Event::SslRequest);
    assert!(matches!(
        &events[1],
        Event::Startup { tls: true, alpn: Some(alpn), .. } if alpn == b"postgresql"
    ));
    // The password in clear text, inside TLS.
    assert_eq!(events[2], Event::Password(PASSWORD.as_bytes().to_vec()));
    assert!(!contains(&attempt.client.seen, PASSWORD.as_bytes()));

    // A cancel request is protected the way its session is.
    assert_eq!(bench.cancel(pid, &welcome.key).await, Outcome::Handled);
    assert_eq!(
        bench.cancels(),
        [Event::Cancel {
            pid,
            key: real,
            tls: true
        }]
    );
    let requests = bench.fake.events();
    assert_eq!(
        requests
            .iter()
            .filter(|event| **event == Event::SslRequest)
            .count(),
        2
    );

    // When the client hangs up, the server's side is closed in order: it
    // sees the end of the TLS session, not a broken connection.
    drop(attempt.client);
    assert_eq!(done(attempt.outcome).await, Outcome::Connected);
    let closed = |event: &Event| matches!(event, Event::Closed { .. });
    let events = bench.fake.seen(1, closed).await;
    assert!(
        events.contains(&Event::Closed { orderly: true }),
        "{events:?}"
    );

    // SCRAM over TLS: the plain mechanism, though the server lists the
    // channel-binding one first.
    let bench = Bench::secure(Script::new(Auth::Scram).with_tls(&trusted), &trusted, "").await;
    bench.attempt(wire::PROTOCOL_3_0, APP).await.result.unwrap();
    assert!(bench.fake.events().iter().any(|event| matches!(
        event,
        Event::SaslInitial { mechanism, first } if mechanism == "SCRAM-SHA-256" && first.starts_with("n,,")
    )));
}

#[tokio::test]
async fn a_server_without_tls_or_with_the_wrong_certificate_gets_nothing() {
    let trusted = identity(NAME);

    // "No TLS here": no fallback to an unprotected connection.
    let bench = Bench::secure(Script::new(Auth::Cleartext), &trusted, "").await;
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "08001");
    assert!(message.contains("does not offer TLS"), "{message}");
    assert_eq!(bench.fake.events(), [Event::SslRequest]);

    // An error message in place of the answer is not passed on: the server
    // has not shown who it is.
    let mut script = Script::new(Auth::Cleartext).with_tls(&trusted);
    script.ssl = Ssl::Complain;
    let bench = Bench::secure(script, &trusted, "").await;
    let attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let fields = attempt.result.unwrap_err();
    assert_eq!(field(&fields, b'C'), "08001");
    assert!(field(&fields, b'M').contains("did not answer the request for TLS"));
    assert!(!contains(&attempt.client.seen, SERVER_WORDS.as_bytes()));
    assert_eq!(bench.fake.events(), [Event::SslRequest]);

    // A certificate for the right name from an authority the profile does
    // not trust, and one that borrows a trusted authority's name.
    let known = identity_as(NAME, "the profile's authority");
    let impostor = identity_as(NAME, "the profile's authority");
    for (presented, trusted) in [(identity(NAME), &trusted), (impostor, &known)] {
        let script = Script::new(Auth::Cleartext).with_tls(&presented);
        let bench = Bench::secure(script, trusted, "").await;
        let (code, message) = bench.refused(APP).await;
        assert_eq!(code, "08001");
        assert!(
            message.contains("not signed by an authority this run trusts"),
            "{message}"
        );
        assert_eq!(bench.fake.events(), [Event::SslRequest]);
    }

    // A trusted certificate for another name.
    let other = identity("other.corp.test");
    let bench = Bench::secure(Script::new(Auth::Cleartext).with_tls(&other), &other, "").await;
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "08001");
    assert!(
        message.contains("certificate is for another name"),
        "{message}"
    );
    assert_eq!(bench.fake.events(), [Event::SslRequest]);

    // `server_name` says which name to expect instead of the target's.
    let bench = Bench::secure(
        Script::new(Auth::Cleartext).with_tls(&other),
        &other,
        "server_name = \"other.corp.test\"",
    )
    .await;
    bench.attempt(wire::PROTOCOL_3_0, APP).await.result.unwrap();
}

#[tokio::test]
async fn the_password_in_clear_text_needs_tls_and_other_methods_do_not() {
    // Without TLS a request for the password itself is refused unanswered.
    let bench = Bench::plain(Script::new(Auth::Cleartext), "").await;
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "28000");
    assert!(message.contains("in clear text"), "{message}");
    assert_eq!(bench.fake.events().len(), 1);

    // MD5 sends a salted hash.
    let bench = Bench::plain(Script::new(Auth::Md5), "").await;
    bench.attempt(wire::PROTOCOL_3_0, APP).await.result.unwrap();
    let expected = md5::response("app", PASSWORD.as_bytes(), [0x65, 0x5f, 0x3c, 0x3f]);
    assert_eq!(
        bench.fake.events()[1],
        Event::Password(expected.into_bytes())
    );

    // A server that asks for nothing gets nothing.
    let bench = Bench::plain(Script::new(Auth::Trust), "").await;
    bench.attempt(wire::PROTOCOL_3_0, APP).await.result.unwrap();
    assert_eq!(bench.fake.events().len(), 1);

    // GSSAPI and its relatives are not spoken.
    let bench = Bench::plain(Script::new(Auth::Gss), "").await;
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "28000");
    assert!(message.contains("GSSAPI"), "{message}");
}

#[tokio::test]
async fn a_server_error_is_passed_on_in_full_only_from_a_verified_server() {
    let trusted = identity(NAME);
    let wrong_password = "password authentication failed for user \"app\"";

    // Verified: what a client shows, without the server's source location.
    let bench = Bench::secure(Script::new(Auth::Refuse).with_tls(&trusted), &trusted, "").await;
    let attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    assert_eq!(
        attempt.result.unwrap_err(),
        [
            (b'S', "FATAL".to_owned()),
            (b'V', "FATAL".to_owned()),
            (b'C', "28P01".to_owned()),
            (b'M', wrong_password.to_owned()),
            (b'D', SERVER_WORDS.to_owned()),
        ]
    );
    assert!(matches!(done(attempt.outcome).await, Outcome::Failed(_)));

    // Also for an error that follows the accepted sign-in. The client sees
    // the error alone, not the acceptance before it.
    let mut script = Script::new(Auth::Cleartext).with_tls(&trusted);
    script.finish = Finish::NoDatabase;
    let bench = Bench::secure(script, &trusted, "").await;
    let attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    let fields = attempt.result.unwrap_err();
    assert_eq!(field(&fields, b'C'), "3D000");
    assert_eq!(field(&fields, b'M'), "database \"missing\" does not exist");
    assert_eq!(attempt.client.seen[0], b'E');
    assert!(matches!(done(attempt.outcome).await, Outcome::Failed(_)));

    // Unverified: the code, and words of the service's own.
    for (auth, finish, code) in [
        (Auth::Refuse, Finish::Ready, "28P01"),
        (Auth::Trust, Finish::NoDatabase, "3D000"),
    ] {
        let mut script = Script::new(auth);
        script.finish = finish;
        let bench = Bench::plain(script, "").await;
        let attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
        let fields = attempt.result.unwrap_err();
        assert_eq!(field(&fields, b'C'), code);
        assert!(
            field(&fields, b'M').starts_with(&format!(
                "wicket service db: the upstream server refused the connection (SQLSTATE {code})"
            )),
            "{fields:?}"
        );
        assert_eq!(fields.len(), 4);
        assert!(!contains(&attempt.client.seen, SERVER_WORDS.as_bytes()));
        assert!(!contains(&attempt.client.seen, wrong_password.as_bytes()));
        assert!(matches!(done(attempt.outcome).await, Outcome::Failed(_)));
    }
}

#[tokio::test]
async fn requests_for_encryption_and_newer_protocols_are_settled_locally() {
    let bench = Bench::plain(Script::new(Auth::Scram), "").await;

    // Encryption is declined, and the client carries on.
    let (mut client, outcome) = bench.connect();
    client
        .send(&[&[0u8, 0, 0, 8][..], &wire::GSSENC_REQUEST.to_be_bytes()].concat())
        .await;
    assert_eq!(client.byte().await, b'N');
    client.send(&wire::SSL_REQUEST_PACKET).await;
    assert_eq!(client.byte().await, b'N');
    client.start(wire::PROTOCOL_3_0, APP).await.unwrap();
    client.query("SELECT 1").await;
    drop(client);
    assert_eq!(done(outcome).await, Outcome::Connected);
    // The server was not asked for either: its own TLS is the profile's
    // business, and GSSAPI is never requested.
    assert!(!bench.fake.events().contains(&Event::SslRequest));

    // A version from the future and protocol options: the client is told
    // what it gets before anything else, and the server sees none of it.
    let (mut client, outcome) = bench.connect();
    let welcome = client
        .start(
            0x0003_0009,
            &[("user", "app"), ("_pq_.bogus", "on"), ("database", "appdb")],
        )
        .await
        .unwrap();
    assert_eq!(welcome.kinds, "vRSSKZ");
    let expected = wire::negotiate_protocol_version(wire::PROTOCOL_3_2, &["_pq_.bogus"]);
    assert_eq!(welcome.negotiated.unwrap(), expected[5..]);
    assert_eq!(welcome.key.len(), 32);
    drop(client);
    assert_eq!(done(outcome).await, Outcome::Connected);
    let events = bench.fake.events();
    assert_eq!(
        *startup_events(&events)[1],
        Event::Startup {
            version: wire::PROTOCOL_3_0,
            parameters: vec![
                ("user".into(), "app".into()),
                ("database".into(), "appdb".into())
            ],
            tls: false,
            alpn: None,
        }
    );

    // Versions that cannot be served, and packets that are not PostgreSQL.
    for version in [0x0002_0000, 0x0003_0001, 0x0004_0000] {
        let attempt = bench.attempt(version, APP).await;
        let fields = attempt.result.unwrap_err();
        assert_eq!(field(&fields, b'C'), "0A000");
        assert!(matches!(done(attempt.outcome).await, Outcome::Failed(_)));
    }
    for garbage in [
        &[0x16, 3, 1, 0, 0xf1, 1, 0, 0][..],
        b"GET / HTTP/1.1\r\n\r\n",
        &[0, 0, 0, 4],
    ] {
        let (mut client, outcome) = bench.connect();
        client.send(garbage).await;
        assert_eq!(client.message().await, None);
        assert!(matches!(done(outcome).await, Outcome::Failed(_)));
    }
    assert_eq!(startup_events(&bench.fake.events()).len(), 2);
}

#[tokio::test]
async fn a_peer_that_stalls_is_dropped_at_the_deadline() {
    let patience = Duration::from_millis(300);
    let build = |fake: Fake| {
        let target = Target {
            name: "db".into(),
            host: fake.address.ip().to_string(),
            port: fake.address.port(),
        };
        let settings = Settings::parse(&target, &table("tls = \"disable\"")).unwrap();
        let endpoint = Endpoint::new(target, settings, &run(Network::public().unwrap())).unwrap();
        Bench {
            fake,
            endpoint: Arc::new(endpoint.with_deadline(patience)),
            sessions: Sessions::new(1),
        }
    };

    // A client that connects and says nothing, or stops halfway.
    let bench = build(Fake::start(Script::new(Auth::Scram)).await);
    for opening in [&b""[..], &[0, 0, 0, 80, 0, 3]] {
        let started = std::time::Instant::now();
        let (mut client, outcome) = bench.connect();
        client.send(opening).await;
        assert_eq!(client.message().await, None);
        assert!(matches!(done(outcome).await, Outcome::Failed(_)));
        assert!(started.elapsed() >= patience);
        assert!(started.elapsed() < patience * 10);
    }
    assert_eq!(bench.fake.events(), []);

    // A server that takes the startup packet and never answers. The client
    // is told, and the slot is free again.
    let bench = build(Fake::start(Script::new(Auth::Stall)).await);
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "08001");
    assert!(
        message.contains("did not complete the sign-in in time"),
        "{message}"
    );
    assert!(bench.sessions.try_acquire().is_some());

    // The deadline ends with the sign-in: an idle session stays.
    let bench = build(Fake::start(Script::new(Auth::Scram)).await);
    let mut attempt = bench.attempt(wire::PROTOCOL_3_0, APP).await;
    attempt.result.unwrap();
    tokio::time::sleep(patience * 2).await;
    attempt.client.query("SELECT 1").await;
}

#[tokio::test]
async fn an_unreachable_server_is_reported_without_a_session() {
    // A port nothing listens on.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let fake = Fake::start(Script::new(Auth::Scram)).await;
    let target = Target {
        name: "db".into(),
        host: address.ip().to_string(),
        port: address.port(),
    };
    let bench = Bench::new(
        fake,
        target,
        Network::public().unwrap(),
        "tls = \"disable\"",
    );
    let (code, message) = bench.refused(APP).await;
    assert_eq!(code, "08001");
    assert_eq!(
        message,
        format!("wicket service db: cannot connect to {address}")
    );
}

#[test]
fn the_password_is_read_when_the_service_starts_and_must_be_usable() {
    let target = || Target {
        name: "db".into(),
        host: NAME.into(),
        port: 6432,
    };
    // An unset or empty variable is no password at all.
    let secrets = |value: Option<&'static str>| Run {
        network: Arc::new(Network::public().unwrap()),
        keyring: Arc::new(Keyring::holding(
            value
                .filter(|value| !value.is_empty())
                .map(|value| ("APP_DB_PASSWORD", value)),
        )),
    };
    assert_eq!(Postgres.kind(), KIND);
    assert_eq!(KIND, "postgres");

    // Checking the settings reads no secret, so it passes without one.
    Postgres.validate(&target(), &table("")).unwrap();
    assert!(
        Postgres
            .validate(&target(), &table("password = \"x\""))
            .is_err()
    );
    assert!(
        Postgres
            .start(target(), &table("password = \"x\""), &secrets(Some("x")))
            .is_err()
    );

    let service = Postgres
        .start(
            target(),
            &table("client_env = true"),
            &secrets(Some("s3cret")),
        )
        .unwrap();
    assert_eq!(service.socket_name(), ".s.PGSQL.6432");
    let socket = Path::new("/private/tmp/wicket-net-x/db/.s.PGSQL.6432");
    let exported = service.environment(&wicket_service::Endpoint::Socket(socket));
    assert_eq!(service.listen(), Listen::Socket);
    assert_eq!(exported[0].0, "WICKET_SERVICE_DB_URL");
    assert!(
        exported
            .iter()
            .any(|(name, value)| name == "PGPORT" && value == "6432")
    );
    for (name, value) in &exported {
        assert!(!value.to_string_lossy().contains("s3cret"), "{name}");
    }

    // (the variable's value, what the error says)
    for (value, expected) in [
        (None, "is not set in the environment"),
        (Some(""), "is not set in the environment"),
        (Some("pässword"), "characters outside ASCII"),
        (Some("pass\0word"), "characters outside ASCII"),
    ] {
        let error = Postgres
            .start(target(), &table(""), &secrets(value))
            .err()
            .expect("the service started");
        let message = format!("{error:#}");
        assert!(message.contains(expected), "{message}");
        assert!(message.contains("service db"), "{message}");
        assert!(message.contains("APP_DB_PASSWORD"), "{message}");
        // The error names the variable, never its value.
        assert!(value.is_none_or(|value| value.is_empty() || !message.contains(value)));
    }
}

/// What the run was given for a port, in these tests.
const STAND_IN: &str = "fake_value_0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn on_a_port_a_client_shows_the_runs_password_before_the_server_hears_of_it() {
    let bench = Bench::plain(Script::new(Auth::Scram), "listen = \"tcp\"").await;
    let port = || Peer::Unproven(STAND_IN.into());
    let start = |parameters: &'static [(&'static str, &'static str)]| {
        let (mut client, outcome) = bench.connect_as(port());
        async move {
            client
                .send(&wire::startup(wire::PROTOCOL_3_0, parameters))
                .await;
            (client, outcome)
        }
    };

    // The command proves itself, and from there all is as on the socket.
    let (mut client, outcome) = start(APP).await;
    client.prove(STAND_IN).await.unwrap();
    let welcome = client.welcome().await.unwrap();
    assert!(welcome.kinds.starts_with('R') && welcome.kinds.ends_with('Z'));
    client.query("SELECT 1").await;
    // Each password stayed on its own side.
    assert!(!contains(&client.seen, PASSWORD.as_bytes()));
    assert!(!format!("{:?}", bench.fake.events()).contains(STAND_IN));
    let (pid, key) = (welcome.pid, welcome.key.clone());

    // A cancel request carries its own proof, its key, on a port as well.
    assert_eq!(
        bench.cancel_as(port(), pid, &[0; 4]).await,
        Outcome::Ignored
    );
    assert_eq!(bench.cancel_as(port(), pid, &key).await, Outcome::Handled);
    assert_eq!(bench.cancels().len(), 1);
    drop(client);
    assert_eq!(done(outcome).await, Outcome::Connected);
    let heard = bench.fake.events().len();

    // Another process of the machine guesses. It is refused in the words a
    // server uses.
    let (mut stranger, outcome) = start(APP).await;
    let refused = stranger.prove("a-guess").await.unwrap_err();
    assert_eq!(field(&refused, b'C'), "28P01");
    assert!(field(&refused, b'M').contains("password authentication failed"));
    assert!(matches!(done(outcome).await, Outcome::Failed(why) if why.contains("password")));

    // It is not told which role this service has before it has proven
    // itself: asking for another role gets the same request to sign in.
    let (mut stranger, outcome) = start(&[("user", "postgres")]).await;
    let (kind, body) = stranger.message().await.unwrap();
    assert_eq!(kind, b'R');
    assert!(matches!(
        wire::authentication(&body).unwrap(),
        Authentication::Sasl(_)
    ));
    // And anything but a sign-in message ends it.
    stranger.send(&wire::message(b'Q', b"SELECT 1\0")).await;
    let (kind, body) = stranger.message().await.unwrap();
    assert_eq!(kind, b'E');
    assert_eq!(field(&wire::error_fields(&body).unwrap(), b'C'), "08P01");
    assert!(matches!(done(outcome).await, Outcome::Failed(_)));
    // The password itself, sent as one would to a server that asks for it
    // in the clear, is no sign-in either.
    let (mut stranger, outcome) = start(APP).await;
    stranger.message().await.unwrap();
    stranger.send(&wire::password(STAND_IN.as_bytes())).await;
    let (kind, _) = stranger.message().await.unwrap();
    assert_eq!(kind, b'E');
    assert!(matches!(done(outcome).await, Outcome::Failed(_)));

    // None of this reached the server.
    assert_eq!(bench.fake.events().len(), heard);

    // Once proven, a client is checked against the profile as usual.
    let (mut client, outcome) = start(&[("user", "postgres")]).await;
    client.prove(STAND_IN).await.unwrap();
    let refused = client.welcome().await.unwrap_err();
    assert_eq!(field(&refused, b'C'), "28000");
    assert!(matches!(done(outcome).await, Outcome::Failed(_)));
    assert_eq!(bench.fake.events().len(), heard);
}

#[test]
fn a_port_gives_the_command_an_address_and_the_password_it_asks_for() {
    let target = Target {
        name: "db".into(),
        host: NAME.into(),
        port: 5432,
    };
    let run = run(Network::public().unwrap());
    let settings = table("client_env = true\nlisten = \"tcp\"\ndatabases = [\"appdb\"]");
    let service = Postgres.start(target, &settings, &run).unwrap();
    assert_eq!(service.listen(), Listen::Tcp);
    let exported: std::collections::BTreeMap<String, String> = service
        .environment(&wicket_service::Endpoint::Port {
            port: 15432,
            secret: STAND_IN,
        })
        .into_iter()
        .map(|(name, value)| (name, value.into_string().unwrap()))
        .collect();
    let url = format!("postgresql://app:{STAND_IN}@127.0.0.1:15432/appdb?sslmode=disable");
    assert_eq!(exported["WICKET_SERVICE_DB_URL"], url);
    assert_eq!(exported["DATABASE_URL"], url);
    assert_eq!(
        exported["WICKET_SERVICE_DB_JDBC_URL"],
        format!(
            "jdbc:postgresql://127.0.0.1:15432/appdb?user=app&password={STAND_IN}&sslmode=disable"
        )
    );
    assert_eq!(
        (exported["PGHOST"].as_str(), exported["PGPORT"].as_str()),
        ("127.0.0.1", "15432")
    );
    assert_eq!(exported["PGPASSWORD"], STAND_IN);
    assert_eq!(
        (exported["PGUSER"].as_str(), exported["PGSSLMODE"].as_str()),
        ("app", "disable")
    );
    // The password of the real role is in none of them.
    assert!(exported.values().all(|value| !value.contains(PASSWORD)));
    let refused = Postgres.validate(
        &Target {
            name: "db".into(),
            host: NAME.into(),
            port: 5432,
        },
        &table("listen = \"0.0.0.0\""),
    );
    assert!(refused.is_err());
}
