//! Against the Redis 7.2.4 of the Docker lab: `python3 lab/lab.py up data`.
//!
//! Its users: `default` is off; `app` may use keys and channels under
//! `app:` without the admin, dangerous and scripting commands; `admin` may do
//! anything. The service is configured as `app`.
mod common;

use common::{Client, Reply, Transcript, cmd, contains, eventually};
use std::{
    net::TcpStream,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, OnceLock},
};
use wicket_net::Settings;
use wicket_service::{Keyring, Network, Protocol, Relays, Run, Target};
use wicket_service_redis::Redis;

struct Lab {
    ca: PathBuf,
    address: String,
    tls_address: String,
    server_name: String,
    user: String,
    password: String,
    admin_password: String,
}

fn lab() -> &'static Lab {
    static LAB: OnceLock<Lab> = OnceLock::new();
    LAB.get_or_init(|| {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/lab.py");
        let output = Command::new("/usr/bin/python3")
            .arg("-I")
            .arg(script)
            .arg("info")
            .output()
            .expect("run lab/lab.py info");
        assert!(output.status.success(), "lab/lab.py info failed");
        let info: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let text = |value: &serde_json::Value| {
            let text = value.as_str();
            text.expect("the lab is not up: python3 lab/lab.py up data")
                .to_owned()
        };
        let cache = &info["cache"];
        Lab {
            ca: text(&info["ca"]).into(),
            address: text(&cache["address"]),
            tls_address: text(&cache["tls_address"]),
            server_name: text(&cache["server_name"]),
            user: text(&cache["user"]),
            password: text(&cache["password"]),
            admin_password: text(&cache["admin_password"]),
        }
    })
}

fn port(address: &str) -> u16 {
    address.rsplit_once(':').unwrap().1.parse().unwrap()
}

/// One service for one test, as a run starts it.
struct Cache {
    relays: Option<Relays>,
    socket: PathBuf,
    transcript: Transcript,
}

impl Cache {
    fn start(settings: &str, host: &str, port: u16, network: &Settings, password: &str) -> Self {
        let target = Target {
            name: "cache".into(),
            host: host.into(),
            port,
        };
        let run = Run {
            network: Arc::new(Network::new(network).unwrap()),
            keyring: Arc::new(Keyring::holding([("LAB_CACHE_PASSWORD", password)])),
        };
        // The lab's plain port needs the profile to say that it is plain.
        let settings = match settings.contains("tls") {
            true => settings.to_owned(),
            false => format!("{settings}\ntls = \"disable\""),
        };
        let settings: toml::Table = toml::from_str(&settings).unwrap();
        Redis.validate(&target, &settings).unwrap();
        let service = Redis.start(target, &settings, &run).unwrap();
        let relays = Relays::start(vec![("cache".into(), service)]).unwrap();
        Self {
            socket: relays.sockets["cache"].clone(),
            relays: Some(relays),
            transcript: Transcript::default(),
        }
    }

    /// The server's name pinned to the lab's forwarded port, as a profile
    /// for the lab does it.
    fn pinned(address: &str) -> Settings {
        Settings {
            resolve: [(lab().server_name.clone(), address.to_owned())].into(),
            ..Settings::default()
        }
    }

    fn settings(more: &str) -> String {
        let user = &lab().user;
        format!("user = \"{user}\"\npassword_env = \"LAB_CACHE_PASSWORD\"\n{more}")
    }

    /// The plain port, as the lab's `app` user.
    fn plain() -> Self {
        let lab = lab();
        let network = Self::pinned(&lab.address);
        Self::start(
            &Self::settings(""),
            &lab.server_name,
            6379,
            &network,
            &lab.password,
        )
    }

    fn client(&self) -> Client {
        Client::unix(&self.socket, &self.transcript)
    }

    fn activity(&self) -> (u64, u64, u64) {
        let activity = self.relays.as_ref().unwrap().activity()["cache"];
        (activity.accepted, activity.connected, activity.failed)
    }
}

impl Drop for Cache {
    // Whatever a test did, no client may have been sent a real password.
    fn drop(&mut self) {
        if let Some(relays) = self.relays.take() {
            relays.stop();
        }
        let received = self.transcript.lock().unwrap();
        let lab = lab();
        let leaked = [&lab.password, &lab.admin_password]
            .iter()
            .any(|secret| contains(&received, secret.as_bytes()));
        if leaked && !std::thread::panicking() {
            panic!("a client received a real password");
        }
    }
}

/// A connection straight to the server, outside the service.
fn direct(user: &str, password: &str) -> Client<TcpStream> {
    let mut client = Client::tcp(&lab().address);
    let reply = client.call(&[b"AUTH", user.as_bytes(), password.as_bytes()]);
    assert_eq!(reply, Reply::ok());
    client
}

fn admin() -> Client<TcpStream> {
    direct("admin", &lab().admin_password)
}

/// A key the `app` user may touch, of this test alone.
fn key(test: &str) -> Vec<u8> {
    format!("app:wicket-test:{}:{test}", std::process::id()).into_bytes()
}

fn whoami<S: std::io::Read + std::io::Write>(client: &mut Client<S>) -> Reply {
    client.call(&[b"ACL", b"WHOAMI"])
}

fn refused(reply: &Reply, reason: &str) {
    let text = reply.error();
    assert!(
        text.starts_with("ERR unknown command '(refused by wicket: ") && text.contains(reason),
        "{text}"
    );
}

// Failed logins the server has logged for a user name.
fn failed_logins(admin: &mut Client<TcpStream>, user: &str) -> i64 {
    let log = admin.call(&[b"ACL", b"LOG", b"1000"]);
    let failed = |entry: &&Reply| {
        entry.field("reason") == Some(&Reply::bulk("auth"))
            && entry.field("username") == Some(&Reply::bulk(user))
    };
    let count = |entry: &Reply| match entry.field("count") {
        Some(Reply::Integer(count)) => *count,
        other => panic!("an ACL LOG entry without a count: {other:?}"),
    };
    log.items().iter().filter(failed).map(count).sum()
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn commands_run_as_the_services_user_with_no_auth_from_the_client() {
    let cache = Cache::plain();
    let mut client = cache.client();
    let key = key("plain");
    assert_eq!(whoami(&mut client), Reply::bulk("app"));
    assert_eq!(
        client.call(&[b"SET", &key, b"v", b"EX", b"300"]),
        Reply::ok()
    );
    assert_eq!(client.call(&[b"GET", &key]), Reply::bulk("v"));
    assert_eq!(client.call(&[b"DEL", &key]), Reply::Integer(1));
    // What the user may not do is the server's to say, and its error passes
    // through.
    assert_eq!(
        client.call(&[b"GET", b"other:k"]).error(),
        "NOPERM No permissions to access a key"
    );
    let denied = client.call(&[b"CONFIG", b"GET", b"requirepass"]);
    assert!(denied.error().starts_with("NOPERM"), "{denied:?}");
    drop(client);
    eventually("the session is counted", || cache.activity() == (1, 1, 0));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn the_clients_own_credentials_never_reach_the_server_or_change_the_user() {
    let lab = lab();
    let mut admin = admin();
    let (seen, unseen) = (
        format!("wicket-direct-{}", std::process::id()),
        format!("wicket-relayed-{}", std::process::id()),
    );
    // A failed login leaves a trace on the server, and the user as it was.
    let mut outside = direct(&lab.user, &lab.password);
    let failed = outside.call(&[b"AUTH", seen.as_bytes(), b"guess"]);
    assert!(failed.error().starts_with("WRONGPASS"));
    assert_eq!(whoami(&mut outside), Reply::bulk("app"));
    assert_eq!(failed_logins(&mut admin, &seen), 1);
    let before = failed_logins(&mut admin, "admin");

    let cache = Cache::plain();
    let mut client = cache.client();
    let real = lab.admin_password.as_bytes();
    // A guess is not passed on, so nothing fails and nothing is logged.
    assert_eq!(
        client.call(&[b"AUTH", unseen.as_bytes(), b"guess"]),
        Reply::ok()
    );
    assert_eq!(whoami(&mut client), Reply::bulk("app"));
    // Nor is another user's real password: passed on, it would make the
    // connection `admin`.
    assert_eq!(client.call(&[b"AUTH", b"admin", real]), Reply::ok());
    assert_eq!(whoami(&mut client), Reply::bulk("app"));
    assert_eq!(client.call(&[b"AUTH", b"anything"]), Reply::ok());
    for password in [&b"x"[..], real] {
        let hello = client.call(&[b"HELLO", b"3", b"AUTH", b"admin", password]);
        assert_eq!(hello.field("proto"), Some(&Reply::Integer(3)), "{hello:?}");
        assert_eq!(whoami(&mut client), Reply::bulk("app"));
    }
    let hello = client.call(&[b"HELLO", b"2", b"AUTH", unseen.as_bytes(), b"guess"]);
    assert_eq!(hello.field("proto"), Some(&Reply::Integer(2)), "{hello:?}");

    // The server compares names as C strings and takes some of these for
    // AUTH and HELLO … AUTH. None goes through.
    let disguised: Vec<u8> = (0..2000)
        .flat_map(|i| cmd(&[format!("AUTH\0{i}").as_bytes(), b"admin", real]))
        .collect();
    client.send(&disguised);
    for reply in client.replies(2000) {
        refused(&reply, "the command name is not printable ASCII");
    }
    let hello = client.call(&[b"HELLO", b"3", b"AUTH\0x", b"admin", real]);
    refused(&hello, "HELLO takes AUTH and SETNAME options only");
    assert_eq!(whoami(&mut client), Reply::bulk("app"));

    assert_eq!(failed_logins(&mut admin, &unseen), 0);
    assert_eq!(failed_logins(&mut admin, "admin"), before);
}

// Ways of writing "log in as admin" that the server itself accepts.
fn disguises(password: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let auth = cmd(&[b"AUTH", b"admin", password]);
    let hello = cmd(&[b"HELLO", b"3", b"AUTH", b"admin", password]);
    let len = password.len().to_string();
    vec![
        ("as it is", auth.clone()),
        ("lower case", cmd(&[b"auth", b"admin", password])),
        ("mixed case", cmd(&[b"aUtH", b"admin", password])),
        ("inline", [b"AUTH admin ", password, b"\r\n"].concat()),
        (
            "inline, quoted",
            [b"\"AUTH\" 'admin' \"", password, b"\"\n"].concat(),
        ),
        (
            "inline, after blank lines",
            [b"\r\n \t\r\nauth admin ", password, b"\n"].concat(),
        ),
        ("after empty arrays", [b"*0\r\n*-1\r\n", &auth[..]].concat()),
        (
            "behind a bulk without its CRLF",
            [b"*2\r\n$4\r\nECHO\r\n$1\r\naXX", &auth[..]].concat(),
        ),
        (
            "behind a count without its LF",
            [b"*1\rX$4\r\nPING\r\n", &auth[..]].concat(),
        ),
        (
            "with lengths without their LF",
            [
                b"*3\rX$4\rXAUTH\r\n$5\rXadmin\r\n$",
                len.as_bytes(),
                b"\rX",
                password,
                b"\r\n",
            ]
            .concat(),
        ),
        (
            "inside a transaction",
            [cmd(&[b"MULTI"]), auth.clone(), cmd(&[b"EXEC"])].concat(),
        ),
        ("after RESET", [cmd(&[b"RESET"]), auth].concat()),
        ("HELLO", hello.clone()),
        (
            "HELLO, lower case",
            cmd(&[b"hello", b"2", b"auth", b"admin", password]),
        ),
        (
            "HELLO, after SETNAME",
            cmd(&[
                b"HELLO", b"3", b"SETNAME", b"x", b"AUTH", b"admin", password,
            ]),
        ),
        (
            "HELLO, as the last of two pairs",
            cmd(&[
                b"HELLO", b"3", b"AUTH", b"app", b"x", b"AUTH", b"admin", password,
            ]),
        ),
        (
            "HELLO, with a NUL byte in the option",
            cmd(&[b"HELLO", b"3", b"AUTH\0", b"admin", password]),
        ),
        ("HELLO, after RESET", [cmd(&[b"RESET"]), hello].concat()),
    ]
}

// Who the connection is after `payload`, or `None` when it was closed over
// it. QUIT is answered and then ends the stream, so the replies can be read
// without knowing how many the payload earns.
fn user_after<S: std::io::Read + std::io::Write>(
    mut client: Client<S>,
    payload: &[u8],
) -> Option<Reply> {
    client.send(&[payload, &cmd(&[b"ACL", b"WHOAMI"]), &cmd(&[b"QUIT"])].concat());
    let mut replies = Vec::new();
    while let Some(reply) = client.next_reply() {
        replies.push(reply);
    }
    match &replies[..] {
        [.., who, quit] if *quit == Reply::ok() => Some(who.clone()),
        _ => None,
    }
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn no_disguise_gets_another_users_password_to_the_server() {
    let lab = lab();
    let cache = Cache::plain();
    let (mut direct, mut relayed, mut closed) = (0, 0, 0);
    let disguises = disguises(lab.admin_password.as_bytes());
    for (disguise, payload) in &disguises {
        // Sent straight to the server, each of these logs in as admin.
        let outside = user_after(Client::tcp(&lab.address), payload);
        direct += usize::from(outside == Some(Reply::bulk("admin")));
        // Through the service the connection stays what it was, or ends.
        match user_after(cache.client(), payload) {
            None => closed += 1,
            Some(user) => {
                assert_eq!(user, Reply::bulk("app"), "{disguise}");
                relayed += 1;
            }
        }
    }
    assert_eq!(
        direct,
        disguises.len(),
        "the server no longer accepts a disguise"
    );
    // Only what the framer does not accept ends the connection.
    assert_eq!((relayed, closed), (disguises.len() - 3, 3));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn reset_and_its_kind_are_refused_and_the_connection_stays_the_services_user() {
    let cache = Cache::plain();
    let mut client = cache.client();
    let counter = key("counter");
    refused(&client.call(&[b"RESET"]), "RESET would drop");
    assert_eq!(whoami(&mut client), Reply::bulk("app"));

    // Inside a transaction the server counts the refusal as a command in
    // error and discards the transaction.
    let transaction = [
        cmd(&[b"MULTI"]),
        cmd(&[b"INCR", &counter]),
        cmd(&[b"RESET"]),
        cmd(&[b"EXEC"]),
        cmd(&[b"EXISTS", &counter]),
    ]
    .concat();
    client.send(&transaction);
    let replies = client.replies(5);
    assert_eq!(replies[0], Reply::ok());
    assert_eq!(replies[1], Reply::Simple("QUEUED".into()));
    assert_eq!(
        replies[2].error(),
        "ERR unknown command '(refused by wicket: RESET would drop this connection's \
         authentication)', with args beginning with: "
    );
    assert_eq!(
        replies[3].error(),
        "EXECABORT Transaction discarded because of previous errors."
    );
    assert_eq!(replies[4], Reply::Integer(0));

    let burst = [
        cmd(&[b"CLIENT", b"MAINT_NOTIFICATIONS", b"ON"]),
        cmd(&[b"CLUSTER", b"SLOTS"]),
        cmd(&[b"SENTINEL", b"MASTERS"]),
        cmd(&[b"MIGRATE", b"elsewhere", b"6379", &counter, b"0", b"1000"]),
        b"PING\r\n".to_vec(),
        cmd(&[b"PING"]),
    ]
    .concat();
    client.send(&burst);
    let replies = client.replies(6);
    for (reply, reason) in replies.iter().zip([
        "maintenance notifications",
        "cluster topology is not relayed",
        "Sentinel is not relayed",
        "MIGRATE is not relayed",
        "inline commands are not relayed",
    ]) {
        refused(reply, reason);
    }
    assert_eq!(replies[5], Reply::Simple("PONG".into()));
    assert_eq!(whoami(&mut client), Reply::bulk("app"));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn a_pipelined_burst_gets_its_replies_in_order() {
    let cache = Cache::plain();
    let mut client = cache.client();
    let burst = [
        cmd(&[
            b"HELLO",
            b"3",
            b"AUTH",
            b"default",
            b"guess",
            b"SETNAME",
            b"wicket-test",
        ]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-NAME", b"wicket-test"]),
        cmd(&[b"CLIENT", b"SETINFO", b"LIB-VER", b"1.0"]),
        cmd(&[b"SELECT", b"1"]),
        cmd(&[b"PING"]),
    ]
    .concat();
    client.send(&burst);
    let replies = client.replies(5);
    assert_eq!(replies[0].field("proto"), Some(&Reply::Integer(3)));
    assert_eq!(replies[0].field("server"), Some(&Reply::bulk("redis")));
    assert_eq!(replies[1..4], [Reply::ok(), Reply::ok(), Reply::ok()]);
    assert_eq!(replies[4], Reply::Simple("PONG".into()));
    assert_eq!(whoami(&mut client), Reply::bulk("app"));
    assert_eq!(
        client.call(&[b"CLIENT", b"GETNAME"]),
        Reply::bulk("wicket-test")
    );
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn a_five_megabyte_value_round_trips() {
    let cache = Cache::plain();
    let mut client = cache.client();
    let key = key("large");
    let value: Vec<u8> = (0..5usize << 20).map(|i| (i * 31 % 251) as u8).collect();
    assert_eq!(
        client.call(&[b"SET", &key, &value, b"EX", b"300"]),
        Reply::ok()
    );
    assert_eq!(client.call(&[b"STRLEN", &key]), Reply::Integer(5 << 20));
    assert_eq!(client.call(&[b"GET", &key]), Reply::Bulk(value));
    assert_eq!(client.call(&[b"DEL", &key]), Reply::Integer(1));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn tls_upstream_is_verified_against_the_runs_authorities() {
    let lab = lab();
    let with_authority = |address: &str| Settings {
        ca_files: [lab.ca.clone()].into(),
        ..Cache::pinned(address)
    };
    let tls = Cache::settings("tls = \"verify-full\"");

    // By name, with the name pinned to the forwarded port.
    let network = with_authority(&lab.tls_address);
    let cache = Cache::start(&tls, &lab.server_name, 6380, &network, &lab.password);
    let mut client = cache.client();
    assert_eq!(whoami(&mut client), Reply::bulk("app"));
    let key = key("tls");
    assert_eq!(
        client.call(&[b"SET", &key, b"v", b"EX", b"300"]),
        Reply::ok()
    );
    assert_eq!(client.call(&[b"GET", &key]), Reply::bulk("v"));
    assert_eq!(client.call(&[b"DEL", &key]), Reply::Integer(1));

    // By address, with the name the certificate carries.
    let named = Cache::settings(&format!(
        "tls = \"verify-full\"\nserver_name = \"{}\"",
        lab.server_name
    ));
    let tls_port = port(&lab.tls_address);
    let cache = Cache::start(
        &named,
        "127.0.0.1",
        tls_port,
        &with_authority(&lab.tls_address),
        &lab.password,
    );
    assert_eq!(whoami(&mut cache.client()), Reply::bulk("app"));

    // Without the lab's authority, or for another name, there is no session
    // and the password is not sent.
    let other = Cache::settings("tls = \"verify-full\"\nserver_name = \"other.corp.test\"");
    for (settings, network, reason) in [
        (
            &tls,
            Cache::pinned(&lab.tls_address),
            "certificate is not signed by an authority this run trusts",
        ),
        (
            &other,
            with_authority(&lab.tls_address),
            "certificate is for another name",
        ),
    ] {
        let cache = Cache::start(settings, &lab.server_name, 6380, &network, &lab.password);
        let mut client = cache.client();
        let expected = format!("ERR wicket service cache: the upstream server's {reason}");
        assert_eq!(client.call(&[b"PING"]).error(), expected);
        assert!(client.closed());
        drop(client);
        eventually("the failure is counted", || cache.activity() == (1, 0, 1));
    }

    // TLS left out of the settings: the server does not answer in the
    // clear, and the client is told so.
    let cache = Cache::start(
        &Cache::settings(""),
        &lab.server_name,
        6380,
        &Cache::pinned(&lab.tls_address),
        "not-the-password",
    );
    let mut client = cache.client();
    let reply = client.call(&[b"PING"]);
    assert!(
        reply
            .error()
            .starts_with("ERR wicket service cache: the upstream"),
        "{reply:?}"
    );
    assert!(client.closed());
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn a_wrong_password_is_reported_on_the_first_command_and_not_revealed() {
    let lab = lab();
    let wrong = format!("wrong-{}-secret", std::process::id());
    let network = Cache::pinned(&lab.address);
    let cache = Cache::start(
        &Cache::settings(""),
        &lab.server_name,
        6379,
        &network,
        &wrong,
    );
    let mut client = cache.client();
    client.send(&[cmd(&[b"PING"]), cmd(&[b"GET", b"app:k"])].concat());
    assert_eq!(
        client.reply().error(),
        "ERR wicket service cache: the upstream server rejected the configured user or password"
    );
    assert!(client.closed());
    drop(client);
    assert!(!contains(
        &cache.transcript.lock().unwrap(),
        wrong.as_bytes()
    ));
    eventually("the failure is counted", || cache.activity() == (1, 0, 1));
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn without_a_credential_no_pair_of_the_clients_authenticates() {
    // The lab's default user is off, so a service with no credential leaves
    // the connection unauthenticated, and it stays so: the client's AUTH
    // goes out as `AUTH default nopass`, which this server rejects, even
    // when the client presents a real user's real password.
    let lab = lab();
    let network = Cache::pinned(&lab.address);
    let cache = Cache::start("", &lab.server_name, 6379, &network, "unused");
    let mut client = cache.client();
    assert_eq!(
        client.call(&[b"PING"]).error(),
        "NOAUTH Authentication required."
    );
    let own = client.call(&[b"AUTH", lab.user.as_bytes(), lab.password.as_bytes()]);
    assert!(own.error().starts_with("WRONGPASS"), "{own:?}");
    let hello = client.call(&[
        b"HELLO",
        b"3",
        b"AUTH",
        b"admin",
        lab.admin_password.as_bytes(),
    ]);
    assert!(hello.error().starts_with("WRONGPASS"), "{hello:?}");
    assert_eq!(
        whoami(&mut client).error(),
        "NOAUTH Authentication required."
    );
}

#[test]
#[ignore = "requires the Docker lab: python3 lab/lab.py up data"]
fn the_server_behaves_as_the_service_assumes() {
    let lab = lab();
    let mut server = direct(&lab.user, &lab.password);

    // A failed AUTH leaves the user as it was.
    for pair in [[&b"app"[..], b"wrong"], [b"default", b"nopass"]] {
        let failed = server.call(&[b"AUTH", pair[0], pair[1]]);
        assert!(failed.error().starts_with("WRONGPASS"), "{failed:?}");
        assert_eq!(whoami(&mut server), Reply::bulk("app"));
    }

    // It is laxer than the service's framer: it does not look at the two
    // bytes after a bulk, nor at the byte after the CR of a length line.
    server.send(b"*1\r\n$4\r\nPINGxx*1\rX$4\rXPING\r\n");
    let pong = Reply::Simple("PONG".into());
    assert_eq!(server.replies(2), [pong.clone(), pong.clone()]);
    // An inline command runs.
    server.send(b"PING\r\n");
    assert_eq!(server.reply(), pong);

    // It finds a command by comparing C strings, so a name with a NUL byte
    // can run as the command before the NUL. Whether one does depends on a
    // hash seeded when the server started, about one in 256.
    let names: Vec<u8> = (0..4000)
        .flat_map(|i| cmd(&[format!("PING\0{i}").as_bytes()]))
        .collect();
    server.send(&names);
    let replies = server.replies(4000);
    let ran = replies.iter().filter(|reply| **reply == pong).count();
    assert!(ran > 0 && ran < 200, "{ran} of 4000 ran as PING");
    assert!(
        replies
            .iter()
            .all(|reply| *reply == pong || reply.error().starts_with("ERR unknown command 'PING'"))
    );

    // Redis 7.2.4 answers a failing AUTH only when it is the first command
    // of a read: here the second command gets no reply at all. A client that
    // pipelines a failing AUTH loses step with or without the service, which
    // sends one command for each of the client's and adds no reply.
    let burst = [
        cmd(&[b"ECHO", b"1"]),
        cmd(&[b"AUTH", b"app", b"wrong"]),
        cmd(&[b"ECHO", b"2"]),
        cmd(&[b"ECHO", b"3"]),
    ]
    .concat();
    server.send(&burst);
    let echoed = [Reply::bulk("1"), Reply::bulk("2"), Reply::bulk("3")];
    assert_eq!(
        server.replies(3),
        echoed,
        "this server answers a failing pipelined AUTH"
    );
    assert_eq!(whoami(&mut server), Reply::bulk("app"));

    // RESET drops the connection to the default user, which is off here and
    // unrestricted on a stock server.
    assert_eq!(server.call(&[b"RESET"]), Reply::Simple("RESET".into()));
    assert_eq!(
        whoami(&mut server).error(),
        "NOAUTH Authentication required."
    );

    // Before authentication it reads no more than ten arguments.
    let mut unknown = Client::tcp(&lab.address);
    let reply = unknown.call(&[&b"PING"[..]; 11]);
    assert_eq!(
        reply.error(),
        "ERR Protocol error: unauthenticated multibulk length"
    );
    assert!(unknown.closed());
}
