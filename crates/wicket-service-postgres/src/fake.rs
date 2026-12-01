//! A scripted stand-in for the real server, for the in-process tests. It
//! follows the protocol where the script says nothing else, and records
//! what reached it.
use crate::{
    md5, scram,
    wire::{self, Authentication, First},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    },
};
use wicket_service::Io;

/// The role's password on the fake server.
pub(crate) const PASSWORD: &str = "correct-horse-battery-staple";

/// Text only the server knows. A test looks for it in what the client got.
pub(crate) const SERVER_WORDS: &str = "the server's own words";

/// How the server answers a request for TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ssl {
    Accept,
    Decline,
    /// Accepts, and sends more before the handshake.
    Chatter,
    /// Answers with an error message instead.
    Complain,
}

/// How the server has the client sign in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Auth {
    Trust,
    Cleartext,
    Md5,
    Scram,
    /// Asks for this many rounds and waits for the proof.
    ScramIterations(u32),
    /// Checks the proof, answers with a signature it made up, and carries
    /// on as if all were well.
    ScramForged,
    /// Checks the proof and accepts without signing anything.
    ScramUnsigned,
    Gss,
    /// Refuses the role, as for a wrong password.
    Refuse,
    /// Reads the startup packet and never answers.
    Stall,
}

/// What follows a successful sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Finish {
    Ready,
    /// The database does not exist: an error after AuthenticationOk.
    NoDatabase,
}

#[derive(Clone)]
pub(crate) struct Script {
    pub(crate) tls: Option<TlsAcceptor>,
    pub(crate) ssl: Ssl,
    pub(crate) auth: Auth,
    pub(crate) finish: Finish,
    pub(crate) pid: u32,
    pub(crate) key: Vec<u8>,
    /// Also sends what a server may send on the side: a notice and a
    /// protocol negotiation before it asks the client to sign in, and a
    /// notice among the parameters after.
    pub(crate) talkative: bool,
}

impl Script {
    pub(crate) fn new(auth: Auth) -> Self {
        Self {
            tls: None,
            ssl: Ssl::Decline,
            auth,
            finish: Finish::Ready,
            pid: 4242,
            key: vec![0xde, 0xad, 0xbe, 0xef],
            talkative: false,
        }
    }

    pub(crate) fn with_tls(mut self, identity: &Identity) -> Self {
        self.tls = Some(identity.acceptor.clone());
        self.ssl = Ssl::Accept;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    SslRequest,
    Startup {
        version: u32,
        parameters: Vec<(String, String)>,
        tls: bool,
        alpn: Option<Vec<u8>>,
    },
    /// A PasswordMessage, as sent.
    Password(Vec<u8>),
    SaslInitial {
        mechanism: String,
        first: String,
    },
    /// The client's final SCRAM message arrived.
    Proof,
    Cancel {
        pid: u32,
        key: Vec<u8>,
        tls: bool,
    },
    Query(String),
    /// A session ended. `orderly` when the peer closed its side properly:
    /// over TLS that takes a closing alert, not just a closed socket.
    Closed {
        orderly: bool,
    },
}

type Events = Arc<Mutex<Vec<Event>>>;

/// A server certificate and a file with the authority that vouches for it.
pub(crate) struct Identity {
    pub(crate) acceptor: TlsAcceptor,
    pub(crate) authority: PathBuf,
    _directory: tempfile::TempDir,
}

/// A fresh self-signed certificate for `name`, issued under a subject of
/// its own.
pub(crate) fn identity(name: &str) -> Identity {
    static ISSUED: AtomicUsize = AtomicUsize::new(0);
    let subject = format!("test authority {}", ISSUED.fetch_add(1, Ordering::Relaxed));
    identity_as(name, &subject)
}

/// A fresh self-signed certificate for `name` that calls itself `subject`.
pub(crate) fn identity_as(name: &str, subject: &str) -> Identity {
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, subject);
    let cert = params.self_signed(&key_pair).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"postgresql".to_vec()];
    let directory = tempfile::tempdir().unwrap();
    let authority = directory.path().join("authority.pem");
    std::fs::write(&authority, cert.pem()).unwrap();
    Identity {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        authority,
        _directory: directory,
    }
}

pub(crate) struct Fake {
    pub(crate) address: SocketAddr,
    events: Events,
    accepting: JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Fake {
    pub(crate) async fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let events = Events::default();
        let record = events.clone();
        let accepting = tokio::spawn(async move {
            while let Ok((peer, _)) = listener.accept().await {
                // A connection ends when its script does, or when the peer
                // breaks the protocol or hangs up.
                tokio::spawn(connection(peer, script.clone(), record.clone()));
            }
        });
        Self {
            address,
            events,
            accepting,
        }
    }

    pub(crate) fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    /// The events, once `count` of them satisfy `wanted`.
    pub(crate) async fn seen(&self, count: usize, wanted: impl Fn(&Event) -> bool) -> Vec<Event> {
        for _ in 0..500 {
            let events = self.events();
            if events.iter().filter(|event| wanted(event)).count() >= count {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the server never saw it: {:?}", self.events());
    }
}

fn fatal(code: &str, message: &str) -> Vec<u8> {
    wire::error_response(&[
        (b'S', "FATAL"),
        (b'V', "FATAL"),
        (b'C', code),
        (b'M', message),
        (b'D', SERVER_WORDS),
        (b'F', "auth.c"),
        (b'L', "317"),
        (b'R', "auth_failed"),
    ])
}

/// Keeps the connection open until the peer closes it.
async fn hold(mut stream: Box<dyn Io>) -> io::Result<()> {
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.map(drop)
}

async fn connection(peer: TcpStream, script: Script, events: Events) -> io::Result<()> {
    let record = |event: Event| events.lock().unwrap().push(event);
    let mut stream: Box<dyn Io> = Box::new(peer);
    let (mut tls, mut alpn) = (false, None);
    let (version, body) = loop {
        match wire::read_first(&mut stream).await? {
            First::SslRequest => {
                record(Event::SslRequest);
                match script.ssl {
                    Ssl::Decline => stream.write_all(b"N").await?,
                    Ssl::Complain => {
                        stream.write_all(&fatal("XX000", SERVER_WORDS)).await?;
                        return hold(stream).await;
                    }
                    Ssl::Chatter => {
                        let mut bytes = b"S".to_vec();
                        bytes.extend(fatal("XX000", SERVER_WORDS));
                        stream.write_all(&bytes).await?;
                        return hold(stream).await;
                    }
                    Ssl::Accept => {
                        let acceptor = script.tls.clone().expect("a certificate to present");
                        stream.write_all(b"S").await?;
                        let accepted = acceptor.accept(stream).await?;
                        alpn = accepted.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                        tls = true;
                        stream = Box::new(accepted);
                    }
                }
            }
            First::GssEncRequest => stream.write_all(b"N").await?,
            First::Cancel { pid, key } => {
                record(Event::Cancel { pid, key, tls });
                return Ok(());
            }
            First::Startup { version, body } => break (version, body),
        }
    };
    let parameters = wire::parameters(&body)?;
    let user = parameters
        .iter()
        .find(|(name, _)| name == "user")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    record(Event::Startup {
        version,
        parameters,
        tls,
        alpn,
    });

    let refuse = fatal(
        "28P01",
        &format!("password authentication failed for user \"{user}\""),
    );
    let ask = |request: Authentication| wire::authentication_message(&request);
    let notice = |text: &str| {
        let mut bytes = wire::error_response(&[(b'S', "NOTICE"), (b'C', "00000"), (b'M', text)]);
        bytes[0] = b'N';
        bytes
    };
    if script.talkative {
        let mut aside = notice("before the sign-in");
        aside.extend(wire::negotiate_protocol_version(wire::PROTOCOL_3_0, &[]));
        stream.write_all(&aside).await?;
    }
    match script.auth {
        Auth::Trust => {}
        Auth::Stall => return hold(stream).await,
        Auth::Refuse => return stream.write_all(&refuse).await,
        Auth::Gss => {
            stream
                .write_all(&ask(Authentication::Unsupported(7)))
                .await?;
            return hold(stream).await;
        }
        Auth::Cleartext | Auth::Md5 => {
            let salt = [0x65, 0x5f, 0x3c, 0x3f];
            let (request, expected) = if script.auth == Auth::Md5 {
                (
                    Authentication::Md5Password(salt),
                    md5::response(&user, PASSWORD.as_bytes(), salt),
                )
            } else {
                (Authentication::CleartextPassword, PASSWORD.to_owned())
            };
            stream.write_all(&ask(request)).await?;
            let (_, mut answer) = wire::read_message(&mut stream, wire::MAX_MESSAGE).await?;
            answer.pop();
            record(Event::Password(answer.clone()));
            if answer != expected.as_bytes() {
                return stream.write_all(&refuse).await;
            }
        }
        Auth::Scram | Auth::ScramIterations(_) | Auth::ScramForged | Auth::ScramUnsigned => {
            // Over TLS a real server also offers the variant with channel
            // binding, and lists it first.
            let mut mechanisms = vec![scram::MECHANISM.to_owned()];
            if tls {
                mechanisms.insert(0, format!("{}-PLUS", scram::MECHANISM));
            }
            stream
                .write_all(&ask(Authentication::Sasl(mechanisms)))
                .await?;
            let (_, initial) = wire::read_message(&mut stream, wire::MAX_MESSAGE).await?;
            let end = initial.iter().position(|byte| *byte == 0).unwrap();
            let mechanism = String::from_utf8_lossy(&initial[..end]).into_owned();
            let first = String::from_utf8_lossy(&initial[end + 5..]).into_owned();
            record(Event::SaslInitial {
                mechanism,
                first: first.clone(),
            });

            let salt = b"0123456789abcdef";
            let mut server = scram::Server::new(PASSWORD.as_bytes(), salt, 4096, "SERVER");
            let server_first = match script.auth {
                // Only the number matters: no client gets as far as a proof
                // this server could check.
                Auth::ScramIterations(count) => {
                    let nonce = first.rsplit_once("r=").unwrap().1;
                    format!("r={nonce}SERVER,s={},i={count}", BASE64.encode(salt))
                }
                _ => server.first(&first).unwrap(),
            };
            let challenge = Authentication::SaslContinue(server_first.into_bytes());
            stream.write_all(&ask(challenge)).await?;
            let (_, proof) = wire::read_message(&mut stream, wire::MAX_MESSAGE).await?;
            record(Event::Proof);
            let Some(signature) = server.finish(&String::from_utf8_lossy(&proof)) else {
                return stream.write_all(&refuse).await;
            };
            let signature = match script.auth {
                Auth::ScramForged => Some(format!("v={}", BASE64.encode([7u8; 32]))),
                Auth::ScramUnsigned => None,
                _ => Some(signature),
            };
            if let Some(signature) = signature {
                let last = Authentication::SaslFinal(signature.into_bytes());
                stream.write_all(&ask(last)).await?;
            }
        }
    }

    let mut welcome = ask(Authentication::Ok);
    if script.finish == Finish::NoDatabase {
        welcome.extend(fatal("3D000", "database \"missing\" does not exist"));
        return stream.write_all(&welcome).await;
    }
    welcome.extend(wire::message(b'S', b"server_version\x0018.1 (fake)\0"));
    welcome.extend(wire::message(b'S', b"client_encoding\0UTF8\0"));
    if script.talkative {
        welcome.extend(notice("after the sign-in"));
    }
    welcome.extend(wire::backend_key_data(script.pid, &script.key));
    welcome.extend(wire::message(b'Z', b"I"));
    stream.write_all(&welcome).await?;

    // Every query is answered with a command tag that repeats it.
    loop {
        let mut kind = [0u8; 1];
        let orderly = match stream.read(&mut kind).await {
            Ok(0) => Some(true),
            Ok(_) => None,
            Err(_) => Some(false),
        };
        if let Some(orderly) = orderly {
            record(Event::Closed { orderly });
            return Ok(());
        }
        let mut message = (&kind[..]).chain(&mut stream);
        let (kind, mut body) = wire::read_message(&mut message, wire::MAX_MESSAGE).await?;
        if kind != b'Q' {
            return Ok(());
        }
        body.pop();
        let sql = String::from_utf8_lossy(&body).into_owned();
        record(Event::Query(sql.clone()));
        let mut reply = wire::message(b'C', format!("ECHO {sql}\0").as_bytes());
        reply.extend(wire::message(b'Z', b"I"));
        stream.write_all(&reply).await?;
    }
}
