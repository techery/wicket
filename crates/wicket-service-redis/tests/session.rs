//! Sessions through the listener a run uses, against a scripted server.
mod common;

use common::{Client, Fake, Reply, Transcript, Users, cmd, contains, eventually};
use std::{os::unix::net::UnixStream, path::PathBuf, sync::Arc};
use wicket_service::{
    Activity, Keyring, Network, Outcome, Peer, Protocol, Relays, Run, Service, Sessions, Target,
};
use wicket_service_redis::Redis;

const REAL: &str = "real-secret-9f2c";
const ADMIN: &str = "admin-secret-77aa";
const GUESS: &str = "guess-51d0a7c3";
const USERS: Users = &[("app", Some(REAL)), ("admin", Some(ADMIN))];
const APP: &str = "user = \"app\"\npassword_env = \"CACHE_PASSWORD\"";

struct Started {
    fake: Fake,
    relays: Relays,
    socket: PathBuf,
    transcript: Transcript,
}

fn service(port: u16, settings: &str, password: &'static str) -> Arc<dyn Service> {
    let target = Target {
        name: "cache".into(),
        host: "127.0.0.1".into(),
        port,
    };
    let run = Run {
        network: Arc::new(Network::public().unwrap()),
        keyring: Arc::new(Keyring::holding([("CACHE_PASSWORD", password)])),
    };
    // The scripted server speaks no TLS, and a profile has to say so.
    let settings = format!("{settings}\ntls = \"disable\"");
    let settings: toml::Table = toml::from_str(&settings).unwrap();
    Redis.start(target, &settings, &run).unwrap()
}

fn start_at(port: u16, settings: &str, password: &'static str) -> (Relays, PathBuf) {
    let service = service(port, settings, password);
    let relays = Relays::start(vec![("cache".into(), service)]).unwrap();
    let socket = relays.sockets["cache"].clone();
    (relays, socket)
}

fn start(users: Users, settings: &str, password: &'static str) -> Started {
    let fake = Fake::start(users);
    let (relays, socket) = start_at(fake.port, settings, password);
    Started {
        fake,
        relays,
        socket,
        transcript: Transcript::default(),
    }
}

impl Started {
    fn client(&self) -> Client {
        Client::unix(&self.socket, &self.transcript)
    }

    fn activity(&self) -> (u64, u64, u64) {
        let Activity {
            accepted,
            connected,
            failed,
        } = self.relays.activity()["cache"];
        (accepted, connected, failed)
    }

    /// Checks what crossed each side, then ends the run.
    fn finish(self) {
        let received = self.transcript.lock().unwrap().clone();
        for secret in [REAL, ADMIN] {
            assert!(
                !contains(&received, secret.as_bytes()),
                "a client saw {secret}"
            );
        }
        let upstream = self.fake.received();
        for foreign in [ADMIN, GUESS] {
            assert!(
                !contains(&upstream, foreign.as_bytes()),
                "the server saw {foreign}"
            );
        }
        self.relays.stop();
    }
}

fn texts(command: &[&str]) -> Vec<String> {
    command.iter().map(|arg| (*arg).to_owned()).collect()
}

fn refused(reply: &Reply, reason: &str) {
    let text = reply.error();
    assert!(
        text.starts_with("ERR unknown command '(refused by wicket: ") && text.contains(reason),
        "{text}"
    );
}

#[test]
fn a_command_runs_as_the_services_user_without_presenting_anything() {
    let run = start(USERS, APP, REAL);
    assert!(run.socket.ends_with("cache/redis.sock"));
    let url = format!("unix://{}", run.socket.display());
    assert_eq!(
        run.relays.environment(),
        [("WICKET_SERVICE_CACHE_URL".to_owned(), url.into())]
    );

    let mut client = run.client();
    assert_eq!(client.call(&[b"PING"]), Reply::Simple("PONG".into()));
    assert_eq!(client.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("app"));
    assert_eq!(client.call(&[b"SET", b"k", b"v"]), Reply::ok());
    assert_eq!(client.call(&[b"GET", b"k"]), Reply::bulk("v"));
    // A value far larger than any buffer of the service.
    let big: Vec<u8> = (0..5 << 20).map(|i| (i * 31 % 251) as u8).collect();
    assert_eq!(client.call(&[b"SET", b"big", &big]), Reply::ok());
    assert_eq!(client.call(&[b"GET", b"big"]), Reply::Bulk(big));
    drop(client);

    // The service's own AUTH came first, on the one upstream connection.
    let connections = run.fake.connections();
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0][0], texts(&["AUTH", "app", REAL]));
    assert_eq!(connections[0][1], texts(&["PING"]));
    assert_eq!(connections[0].len(), 7);
    eventually("the session is counted", || run.activity() == (1, 1, 0));
    run.finish();
}

#[test]
fn the_clients_own_credentials_are_replaced_in_place() {
    let run = start(USERS, APP, REAL);
    let mut client = run.client();
    // Not a guess, and not even another user's real password, changes who
    // the connection is.
    for password in [GUESS, ADMIN] {
        let password = password.as_bytes();
        assert_eq!(client.call(&[b"AUTH", b"admin", password]), Reply::ok());
        assert_eq!(client.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("app"));
        assert_eq!(client.call(&[b"AUTH", password]), Reply::ok());
        let hello = client.call(&[b"HELLO", b"3", b"AUTH", b"admin", password]);
        assert_eq!(hello.field("proto"), Some(&Reply::Integer(3)), "{hello:?}");
        assert_eq!(client.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("app"));
    }
    // Names the server could take for AUTH by reading them as C strings.
    refused(
        &client.call(&[b"AUTH\0x", b"admin", ADMIN.as_bytes()]),
        "not printable ASCII",
    );
    refused(
        &client.call(&[b"HELLO", b"3", b"AUTH\0", b"admin", ADMIN.as_bytes()]),
        "AUTH and SETNAME options only",
    );
    assert_eq!(client.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("app"));
    drop(client);

    let connections = run.fake.connections();
    let own = texts(&["AUTH", "app", REAL]);
    let hello = texts(&["HELLO", "3", "AUTH", "app", REAL]);
    let whoami = texts(&["ACL", "WHOAMI"]);
    let round = [&own, &whoami, &own, &hello, &whoami];
    let expected: Vec<&Vec<String>> = [&own].into_iter().chain(round).chain(round).collect();
    assert_eq!(connections[0].iter().take(11).collect::<Vec<_>>(), expected);
    run.finish();
}

#[test]
fn refused_commands_are_answered_by_the_server_in_their_position() {
    let run = start(USERS, APP, REAL);
    let mut client = run.client();
    let burst = [
        cmd(&[b"RESET"]),
        cmd(&[b"CLIENT", b"MAINT_NOTIFICATIONS", b"ON"]),
        cmd(&[b"MIGRATE", b"elsewhere", b"6379", b"k", b"0", b"1000"]),
        cmd(&[b"SENTINEL", b"MASTERS"]),
        cmd(&[b"CLUSTER", b"SLOTS"]),
        b"PING\r\n".to_vec(),
        cmd(&[b"CLIENT", b"CAPA", b"redirect"]),
        cmd(&[b"MULTI"]),
        cmd(&[b"INCR", b"n"]),
        cmd(&[b"RESET"]),
        cmd(&[b"EXEC"]),
        cmd(&[b"ACL", b"WHOAMI"]),
    ]
    .concat();
    client.send(&burst);
    let replies = client.replies(12);
    for (reply, reason) in replies.iter().zip([
        "RESET would drop",
        "maintenance notifications",
        "MIGRATE is not relayed",
        "Sentinel is not relayed",
        "cluster topology is not relayed",
        "inline commands are not relayed",
    ]) {
        refused(reply, reason);
    }
    assert_eq!(replies[6], Reply::ok());
    assert_eq!(replies[7], Reply::ok());
    assert_eq!(replies[8], Reply::Simple("QUEUED".into()));
    refused(&replies[9], "RESET would drop");
    assert!(replies[10].error().starts_with("EXECABORT"));
    // The scripted server implements RESET: had one arrived, the connection
    // would no longer be the service's user.
    assert_eq!(replies[11], Reply::bulk("app"));
    drop(client);

    let commands = &run.fake.connections()[0];
    assert_eq!(commands.len(), 13);
    assert!(commands.iter().all(|argv| argv[0] != "RESET"));
    assert_eq!(
        commands[7],
        texts(&["CLIENT", "CAPA", "wicket-no-redirect"])
    );
    run.finish();
}

#[test]
fn a_pipelined_burst_gets_its_replies_in_order() {
    let run = start(USERS, APP, REAL);
    let mut client = run.client();
    let guess = GUESS.as_bytes();
    let burst = [
        cmd(&[
            b"HELLO", b"3", b"AUTH", b"default", guess, b"SETNAME", b"w1",
        ]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-NAME", b"go-redis(,go1.25.0)"]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-VER", b"9.14.0"]),
        cmd(&[b"SELECT", b"2"]),
        cmd(&[b"PING"]),
    ]
    .concat();
    client.send(&burst);
    let replies = client.replies(5);
    assert_eq!(replies[0].field("proto"), Some(&Reply::Integer(3)));
    assert_eq!(replies[1..4], [Reply::ok(), Reply::ok(), Reply::ok()]);
    assert_eq!(replies[4], Reply::Simple("PONG".into()));
    drop(client);
    assert_eq!(
        run.fake.connections()[0],
        [
            texts(&["AUTH", "app", REAL]),
            texts(&["HELLO", "3", "AUTH", "app", REAL, "SETNAME", "w1"]),
            texts(&["CLIENT", "SETINFO", "LIB-NAME", "go-redis(,go1.25.0)"]),
            texts(&["CLIENT", "SETINFO", "LIB-VER", "9.14.0"]),
            texts(&["SELECT", "2"]),
            texts(&["PING"]),
        ]
    );
    run.finish();
}

#[test]
fn a_rejected_credential_is_reported_on_the_first_command_without_it() {
    const WRONG: &str = "wrong-secret-0b1c";
    let run = start(USERS, APP, WRONG);
    let mut client = run.client();
    client.send(&[cmd(&[b"PING"]), cmd(&[b"GET", b"k"])].concat());
    let reply = client.reply();
    assert_eq!(
        reply.error(),
        "ERR wicket service cache: the upstream server rejected the configured user or password"
    );
    assert!(client.closed());
    drop(client);
    // Nothing of the client's reached the server.
    assert_eq!(run.fake.connections(), [[texts(&["AUTH", "app", WRONG])]]);
    assert!(!contains(&run.transcript.lock().unwrap(), WRONG.as_bytes()));
    eventually("the failure is counted", || run.activity() == (1, 0, 1));
    run.finish();
}

#[test]
fn an_unreachable_upstream_is_reported_on_the_first_command() {
    let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    let (relays, socket) = start_at(port, APP, REAL);
    let mut client = Client::unix(&socket, &Transcript::default());
    assert_eq!(
        client.call(&[b"PING"]).error(),
        "ERR wicket service cache: cannot connect to the upstream server"
    );
    assert!(client.closed());
    relays.stop();
}

#[test]
fn at_the_session_limit_a_client_is_told_and_closed() {
    // The service on a socket pair, with a limit of one session.
    let fake = Fake::start(USERS);
    let service = service(fake.port, APP, REAL);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let sessions = Sessions::new(1);
    let transcript = Transcript::default();
    let connect = || {
        let (near, far) = UnixStream::pair().unwrap();
        far.set_nonblocking(true).unwrap();
        let _context = runtime.enter();
        let far = tokio::net::UnixStream::from_std(far).unwrap();
        let serving = service
            .clone()
            .serve(Box::new(far), Peer::Command, sessions.clone());
        let outcome = runtime.spawn(serving);
        (Client::connected(near, &transcript), outcome)
    };
    let pong = Reply::Simple("PONG".into());

    let (mut first, first_outcome) = connect();
    assert_eq!(first.call(&[b"PING"]), pong);
    let (mut second, second_outcome) = connect();
    second.send(&[cmd(&[b"PING"]), cmd(&[b"GET", b"k"])].concat());
    assert_eq!(
        second.reply().error(),
        "ERR wicket service cache: max number of clients reached"
    );
    assert!(second.closed());
    drop(second);
    assert_eq!(
        runtime.block_on(second_outcome).unwrap(),
        Outcome::Failed("max number of clients reached".into())
    );
    // It never reached the server.
    assert_eq!(fake.connections().len(), 1);

    // The slot comes back when its session ends.
    assert_eq!(first.call(&[b"PING"]), pong);
    drop(first);
    assert_eq!(runtime.block_on(first_outcome).unwrap(), Outcome::Connected);
    let (mut third, third_outcome) = connect();
    assert_eq!(third.call(&[b"PING"]), pong);
    drop(third);
    assert_eq!(runtime.block_on(third_outcome).unwrap(), Outcome::Connected);
    assert_eq!(fake.connections().len(), 2);
}

#[test]
fn the_client_is_closed_with_the_upstream_and_never_reconnected() {
    let run = start(USERS, APP, REAL);
    let mut client = run.client();
    assert_eq!(client.call(&[b"SELECT", b"3"]), Reply::ok());
    // The server hangs up. A new upstream connection would be on database
    // 0 without the client knowing.
    assert_eq!(client.call(&[b"QUIT"]), Reply::ok());
    assert!(client.closed());
    assert_eq!(run.fake.connections().len(), 1);
    // Each new client connection is a new upstream connection.
    assert_eq!(run.client().call(&[b"PING"]), Reply::Simple("PONG".into()));
    assert_eq!(run.fake.connections().len(), 2);
    run.finish();
}

#[test]
fn a_framing_error_ends_the_connection_and_nothing_after_it_is_forwarded() {
    let run = start(USERS, APP, REAL);
    let mut client = run.client();
    client.send(
        &[
            &cmd(&[b"PING"])[..],
            b"*1\r\n$4\r\nPINGxx",
            &cmd(&[b"SET", b"k", b"v"]),
        ]
        .concat(),
    );
    assert_eq!(client.reply(), Reply::Simple("PONG".into()));
    assert_eq!(
        client.reply().error(),
        "ERR Protocol error, closed by wicket: expected CR after bulk"
    );
    assert!(client.closed());
    assert_eq!(
        run.fake.connections(),
        [[texts(&["AUTH", "app", REAL]), texts(&["PING"])]]
    );
    // A TLS handshake on the plain socket is closed, not left waiting.
    let mut client = run.client();
    client.send(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03");
    assert!(
        client
            .reply()
            .error()
            .contains("binary data in place of a command")
    );
    assert!(client.closed());
    run.finish();
}

#[test]
fn without_a_credential_the_server_alone_decides_who_the_client_is() {
    // A default user that needs no password: nothing is sent ahead of the
    // client, and its AUTH becomes the form that succeeds on such a server.
    let run = start(&[("default", None), ("admin", Some(ADMIN))], "", REAL);
    let mut client = run.client();
    assert_eq!(client.call(&[b"PING"]), Reply::Simple("PONG".into()));
    assert_eq!(
        client.call(&[b"AUTH", b"admin", ADMIN.as_bytes()]),
        Reply::ok()
    );
    assert_eq!(client.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("default"));
    drop(client);
    assert_eq!(
        run.fake.connections()[0],
        [
            texts(&["PING"]),
            texts(&["AUTH", "default", "nopass"]),
            texts(&["ACL", "WHOAMI"]),
        ]
    );
    run.finish();

    // A server that wants a password the service does not have: its errors
    // pass through, and no pair of the client's gets it past them.
    let run = start(USERS, "", REAL);
    let mut client = run.client();
    assert!(client.call(&[b"PING"]).error().starts_with("NOAUTH"));
    let own = client.call(&[b"AUTH", b"admin", ADMIN.as_bytes()]);
    assert!(own.error().starts_with("WRONGPASS"));
    assert!(client.call(&[b"PING"]).error().starts_with("NOAUTH"));
    run.finish();
}

#[test]
fn on_a_port_nothing_reaches_the_server_for_a_client_without_the_runs_password() {
    let fake = Fake::start(USERS);
    let service = service(
        fake.port,
        &format!("{APP}\nclient_env = true\nlisten = \"tcp\""),
        REAL,
    );
    let relays = Relays::start(vec![("cache".into(), service)]).unwrap();
    assert!(relays.sockets.is_empty());
    let address = format!("127.0.0.1:{}", relays.ports["cache"]);
    // The command is told where the port is and what to present there.
    let url = relays
        .environment()
        .iter()
        .find(|(name, _)| name == "REDIS_URL")
        .map(|(_, value)| value.to_str().unwrap().to_owned())
        .unwrap();
    let secret = url
        .strip_prefix("redis://:")
        .and_then(|rest| rest.strip_suffix(&format!("@{address}")))
        .unwrap()
        .to_owned();
    assert!(secret.starts_with("fake_value_"), "{url}");

    // Another process of this machine: it reaches the port, and that is all.
    let mut stranger = Client::tcp(&address);
    assert_eq!(
        stranger.call(&[b"GET", b"app:k"]).error(),
        "NOAUTH Authentication required."
    );
    assert!(
        stranger
            .call(&[b"HELLO", b"3"])
            .error()
            .starts_with("NOAUTH HELLO must be called")
    );
    // It knows the real password of a real user, and that is no use here.
    assert!(
        stranger
            .call(&[b"AUTH", b"admin", ADMIN.as_bytes()])
            .error()
            .starts_with("WRONGPASS")
    );
    assert!(stranger.closed());
    let mut guesser = Client::tcp(&address);
    assert!(
        guesser
            .call(&[b"HELLO", b"3", b"AUTH", b"default", GUESS.as_bytes()])
            .error()
            .starts_with("WRONGPASS")
    );
    assert!(guesser.closed());
    eventually("the strangers are counted", || {
        relays.activity()["cache"].failed == 2
    });
    // The server never heard of either of them.
    assert!(fake.connections().is_empty(), "{:?}", fake.connections());

    // The command logs in with the stand-in and is the service's user.
    let mut command = Client::tcp(&address);
    assert_eq!(command.call(&[b"AUTH", secret.as_bytes()]), Reply::ok());
    assert_eq!(command.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("app"));
    assert_eq!(command.call(&[b"SET", b"app:k", b"v"]), Reply::ok());
    // Once in, it is treated as on the socket: another login changes nothing.
    assert_eq!(
        command.call(&[b"AUTH", b"admin", ADMIN.as_bytes()]),
        Reply::ok()
    );
    assert_eq!(command.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("app"));
    drop(command);
    // A client that selects the protocol and logs in at once.
    let mut modern = Client::tcp(&address);
    let hello = modern.call(&[b"HELLO", b"3", b"AUTH", b"default", secret.as_bytes()]);
    assert!(hello.field("proto").is_some(), "{hello:?}");
    assert_eq!(modern.call(&[b"ACL", b"WHOAMI"]), Reply::bulk("app"));
    drop(modern);
    eventually("the sessions are counted", || {
        relays.activity()["cache"].connected == 2
    });
    let seen = fake.connections();
    assert_eq!(seen.len(), 2);
    // The stand-in stayed here: the server saw the service's own login.
    assert!(!contains(&fake.received(), secret.as_bytes()));
    assert_eq!(seen[0][0], ["AUTH", "app", REAL]);
    assert_eq!(seen[1][1], ["HELLO", "3", "AUTH", "app", REAL]);
    relays.stop();
}
