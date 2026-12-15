//! HTTP/2 through a host whose TLS the proxy opens, between a real HTTP/2
//! client and a real HTTP/2 server in one process. This is the path gRPC
//! takes: a streamed body one way, messages and trailers the other.
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Request, Response, Version,
    body::{Bytes, Frame, Incoming},
    header::{self, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{
            CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject,
        },
    },
};
use wicket_egress::{Config, Egress, HeaderEdits, Keyring, Mask, Tokens};
use wicket_net::{Network, Settings};

const HOST: &str = "grpc.example.test";
const REAL: &str = "real-token-0123456789abcdef";
/// The path whose answer the test feeds frame by frame.
const FEED: &str = "/acme.Feed/Watch";

/// A body that is the frames it is sent, as they are sent.
struct Fed(mpsc::UnboundedReceiver<Frame<Bytes>>);

impl Fed {
    fn of(frames: impl IntoIterator<Item = Frame<Bytes>>) -> Self {
        let (feed, fed) = mpsc::unbounded_channel();
        for frame in frames {
            feed.send(frame).unwrap();
        }
        Self(fed)
    }
}

impl hyper::body::Body for Fed {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

/// A gRPC message: one byte of flags, four of length, and the payload.
fn message(payload: &[u8]) -> Vec<u8> {
    let mut framed = vec![0];
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    framed
}

/// One request, as the server received it.
struct Seen {
    version: Version,
    target: String,
    headers: HeaderMap,
    body: Bytes,
}

#[derive(Default)]
struct Server {
    seen: Mutex<Vec<Seen>>,
    connections: AtomicUsize,
    /// What `FEED` answers with, once.
    feed: Mutex<Option<mpsc::UnboundedReceiver<Frame<Bytes>>>>,
}

/// The server's answer. A gRPC call gets a message and trailers, anything
/// else a plain body. Both hold what was sent as authorization, which is
/// the real credential: a host that echoes what it was given.
async fn answer(
    request: Request<Incoming>,
    server: Arc<Server>,
) -> Result<Response<Fed>, Infallible> {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let sent = parts.headers.get(header::AUTHORIZATION).cloned();
    let grpc = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind == "application/grpc");
    let target = parts.uri.path().to_owned();
    server.seen.lock().unwrap().push(Seen {
        version: parts.version,
        target: target.clone(),
        headers: parts.headers,
        body,
    });
    let said = sent
        .as_ref()
        .map(|value| value.as_bytes().to_vec())
        .unwrap_or_default();
    let fed = server.feed.lock().unwrap().take();
    let (kind, body) = match fed {
        Some(fed) if target == FEED => ("application/grpc", Fed(fed)),
        _ if grpc => {
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
            let frames = [
                Frame::data(message(&said).into()),
                Frame::trailers(trailers),
            ];
            ("application/grpc", Fed::of(frames))
        }
        _ => ("text/plain", Fed::of([Frame::data(said.into())])),
    };
    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    if let Some(sent) = sent {
        response.headers_mut().insert("x-seen", sent);
    }
    Ok(response)
}

/// Serves each connection in the protocol its handshake settled on.
async fn serve(listener: TcpListener, config: Arc<ServerConfig>, server: Arc<Server>) {
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let (config, server) = (config.clone(), server.clone());
        tokio::spawn(async move {
            let Ok(tls) = TlsAcceptor::from(config).accept(tcp).await else {
                return;
            };
            server.connections.fetch_add(1, Relaxed);
            let http2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            let service = service_fn(move |request| answer(request, server.clone()));
            let io = TokioIo::new(tls);
            if http2 {
                let http = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                let _ = http.serve_connection(io, service).await;
            } else {
                let http = hyper::server::conn::http1::Builder::new();
                let _ = http.serve_connection(io, service).await;
            }
        });
    }
}

/// An authority, and the server's identity under it, speaking `offer`.
fn certificates(dir: &Path, offer: &[&[u8]]) -> (PathBuf, Arc<ServerConfig>) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test authority");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let authority_key = rcgen::KeyPair::generate().unwrap();
    let authority = params.self_signed(&authority_key).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![HOST.to_owned()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = params.signed_by(&key, &authority, &authority_key).unwrap();
    let file = dir.join("authority.pem");
    std::fs::write(&file, authority.pem()).unwrap();
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    config.alpn_protocols = offer.iter().map(|protocol| protocol.to_vec()).collect();
    (file, Arc::new(config))
}

/// What a profile may say besides its hosts and rules: further
/// credentials, each with its real value, how some of them are shown, and
/// headers to set or remove.
#[derive(Default)]
struct More {
    credentials: Vec<(&'static str, &'static str)>,
    masks: BTreeMap<String, Mask>,
    headers: BTreeMap<String, HeaderEdits>,
}

/// One proxy in front of one server.
struct Stand {
    egress: Egress,
    server: Arc<Server>,
    serving: JoinHandle<()>,
    /// What a client presents to the proxy, and what it trusts.
    login: String,
    trusted: PathBuf,
    stand_in: String,
    _dir: tempfile::TempDir,
}

fn variable(egress: &Egress, name: &str) -> String {
    let prefix = format!("{name}=");
    egress
        .environment()
        .into_iter()
        .find_map(|entry| entry.to_str()?.strip_prefix(&prefix).map(str::to_owned))
        .unwrap()
}

impl Stand {
    /// `speaks` is what the server offers. `rules`, if any, limit the host.
    async fn new(speaks: &[&[u8]], rules: &[&str]) -> Self {
        Self::with(speaks, rules, false).await
    }

    /// The same, with the host as one that issues tokens if `issuer`.
    async fn with(speaks: &[&[u8]], rules: &[&str], issuer: bool) -> Self {
        Self::built(speaks, rules, issuer, More::default()).await
    }

    /// The same, with what a profile may say besides.
    async fn built(speaks: &[&[u8]], rules: &[&str], issuer: bool, more: More) -> Self {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let (authority, config) = certificates(dir.path(), speaks);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = Arc::new(Server::default());
        let serving = tokio::spawn(serve(listener, config, server.clone()));
        let network = Network::new(&Settings {
            resolve: [(HOST.to_owned(), address.to_string())].into(),
            ca_files: [authority].into(),
            ..Default::default()
        })
        .unwrap();
        let hosts: BTreeSet<String> = [HOST.to_owned()].into();
        let ruled: BTreeMap<String, Vec<String>> = match rules {
            [] => BTreeMap::new(),
            rules => [(
                HOST.to_owned(),
                rules.iter().map(|rule| (*rule).to_owned()).collect(),
            )]
            .into(),
        };
        let issuers: BTreeMap<String, Tokens> = match issuer {
            true => [(HOST.to_owned(), Tokens::default())].into(),
            false => BTreeMap::new(),
        };
        let egress = Egress::start_on(
            &tokio::runtime::Handle::current(),
            Config {
                allow: &hosts,
                deny: &BTreeMap::new(),
                ask: None,
                read_only: &BTreeSet::new(),
                rules: &ruled,
                credentials: &std::iter::once("API_TOKEN")
                    .chain(more.credentials.iter().map(|(name, _)| *name))
                    .map(|name| (name.to_owned(), hosts.clone()))
                    .collect(),
                masks: &more.masks,
                headers: &more.headers,
                aws: None,
                tokens: &issuers,
                network: Arc::new(network),
                keyring: &Keyring::holding(
                    std::iter::once(("API_TOKEN", REAL)).chain(more.credentials.iter().copied()),
                ),
                scratch: dir.path(),
                report: Arc::new(|_| {}),
                decider: None,
                events: None,
            },
        )
        .unwrap();
        let proxy = variable(&egress, "HTTPS_PROXY");
        let login = proxy
            .strip_prefix("http://")
            .and_then(|rest| rest.split_once('@'))
            .map(|(login, _)| STANDARD.encode(login))
            .unwrap();
        Self {
            stand_in: variable(&egress, "API_TOKEN"),
            trusted: PathBuf::from(variable(&egress, "NODE_EXTRA_CA_CERTS")),
            login,
            server,
            serving,
            egress,
            _dir: dir,
        }
    }

    /// A tunnel to the host, as a client opens one: sign in to the proxy,
    /// then TLS, offering `offer`. Returns the stream and the protocol the
    /// proxy chose.
    async fn tunnel(&self, offer: &[&[u8]]) -> (TlsStream<TcpStream>, Option<Vec<u8>>) {
        let mut tcp = TcpStream::connect(("127.0.0.1", self.egress.port))
            .await
            .unwrap();
        let head = format!(
            "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\nProxy-Authorization: Basic {}\r\n\r\n",
            self.login
        );
        tcp.write_all(head.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        while !reply.ends_with(b"\r\n\r\n") {
            reply.push(tcp.read_u8().await.unwrap());
        }
        assert!(reply.starts_with(b"HTTP/1.1 200"), "{reply:?}");
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(&self.trusted).unwrap() {
            roots.add(certificate.unwrap()).unwrap();
        }
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = offer.iter().map(|protocol| protocol.to_vec()).collect();
        let name = ServerName::try_from(HOST).unwrap();
        let tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .unwrap();
        let chosen = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        (tls, chosen)
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Vec<Seen>> {
        self.server.seen.lock().unwrap()
    }

    /// How many connections the server has accepted.
    fn connections(&self) -> usize {
        self.server.connections.load(Relaxed)
    }
}

type Http2 = hyper::client::conn::http2::SendRequest<Full<Bytes>>;
type Http1 = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

async fn http2(tls: TlsStream<TcpStream>) -> Http2 {
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(connection);
    sender
}

async fn http1(tls: TlsStream<TcpStream>) -> Http1 {
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);
    sender
}

fn post(path: &str, kind: &'static str, token: &str, body: Vec<u8>) -> Request<Full<Bytes>> {
    Request::post(format!("https://{HOST}{path}"))
        .header(header::CONTENT_TYPE, kind)
        .header(header::TE, "trailers")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn get(path: &str, token: &str) -> Request<Full<Bytes>> {
    Request::get(path)
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Full::new(Bytes::new()))
        .unwrap()
}

/// The next `length` bytes of an answer, which must arrive without anything
/// more being sent.
async fn read(body: &mut Incoming, length: usize) -> Vec<u8> {
    let mut read = Vec::new();
    while read.len() < length {
        let frame = timeout(Duration::from_secs(5), body.frame())
            .await
            .unwrap_or_else(|_| panic!("held back after {} of {length} bytes", read.len()))
            .expect("the answer ended")
            .unwrap();
        read.extend_from_slice(&frame.into_data().expect("not data"));
    }
    read
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grpc_call_travels_as_http2_with_its_credential_in_the_header_only() {
    let stand = Stand::new(&[b"h2", b"http/1.1"], &[]).await;
    let (tls, chosen) = stand.tunnel(&[b"h2", b"http/1.1"]).await;
    assert_eq!(chosen.as_deref(), Some(&b"h2"[..]));
    let mut client = http2(tls).await;
    let fake = &stand.stand_in;
    assert!(fake.starts_with("fake_value_"));
    let hidden = "*".repeat(REAL.len());

    // A message that happens to hold the stand-in.
    let sent = message(fake.as_bytes());
    let call = post("/acme.Billing/Get", "application/grpc", fake, sent.clone());
    let response = client.send_request(call).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.version(), Version::HTTP_2);
    // The server echoed the credential in a header. It is the stand-in again.
    assert_eq!(
        response.headers()["x-seen"].to_str().unwrap(),
        format!("Bearer {fake}")
    );
    let collected = response.into_body().collect().await.unwrap();
    // The trailers, where gRPC puts the outcome of a call, came through.
    assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
    // The server echoed the credential in its message too. There it is
    // covered by filler of the same length, so the message still is as long
    // as it says.
    assert_eq!(
        collected.to_bytes(),
        message(format!("Bearer {hidden}").as_bytes())
    );
    {
        let seen = stand.seen();
        let call = seen.last().unwrap();
        assert_eq!(call.version, Version::HTTP_2);
        assert_eq!(call.target, "/acme.Billing/Get");
        // The header carried the real value, and the request said that it
        // takes trailers.
        assert_eq!(
            call.headers[header::AUTHORIZATION].to_str().unwrap(),
            format!("Bearer {REAL}")
        );
        assert_eq!(call.headers[header::TE], "trailers");
        // The message arrived byte for byte: a value of another length
        // inside it would have made its length a lie.
        assert_eq!(call.body, sent);
        // Messages come back uncompressed, so that they can be searched.
        assert_eq!(call.headers["grpc-accept-encoding"], "identity");
        assert!(!call.headers.contains_key("proxy-authorization"));
        assert!(!call.headers.contains_key(header::HOST));
    }

    // Anything that is not gRPC is handled as over HTTP/1.1: the stand-in is
    // replaced in the body too, and comes back in place of the real value.
    let body = format!("{{\"key\":\"{fake}\"}}").into_bytes();
    let plain = post("/echo", "application/json", fake, body);
    let response = client.send_request(plain).await.unwrap();
    let answered = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(answered, format!("Bearer {fake}"));
    {
        let seen = stand.seen();
        let call = seen.last().unwrap();
        assert_eq!(call.body, format!("{{\"key\":\"{REAL}\"}}"));
        assert_eq!(call.headers[header::ACCEPT_ENCODING], "identity");
    }

    // Many calls at once share one connection to the server: the one that
    // was opened to learn what the server speaks.
    let before = stand.seen().len();
    let calls: Vec<_> = (0..8)
        .map(|n| {
            let mut client = client.clone();
            let path = format!("/acme.Billing/Call{n}");
            let call = post(&path, "application/grpc", fake, message(b""));
            tokio::spawn(async move { client.send_request(call).await.unwrap().status() })
        })
        .collect();
    for call in calls {
        assert_eq!(call.await.unwrap(), 200);
    }
    assert_eq!(stand.seen().len(), before + 8);
    assert_eq!(stand.connections(), 1);

    // A client that does not speak HTTP/2 is served as before, by the same
    // proxy and the same server, and costs the server one connection.
    let (tls, chosen) = stand.tunnel(&[b"http/1.1"]).await;
    assert_eq!(chosen.as_deref(), Some(&b"http/1.1"[..]));
    let mut old = http1(tls).await;
    let response = old.send_request(get("/old", fake)).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(stand.seen().last().unwrap().version, Version::HTTP_11);
    assert_eq!(stand.connections(), 2);
    // So is one that names no protocol at all.
    let (tls, chosen) = stand.tunnel(&[]).await;
    assert_eq!(chosen, None);
    let mut older = http1(tls).await;
    let response = older.send_request(get("/older", fake)).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(stand.connections(), 3);
    stand.egress.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_is_offered_only_where_the_server_speaks_it() {
    let stand = Stand::new(&[b"http/1.1"], &[]).await;
    // The client would take HTTP/2. The server has none, so neither has
    // the proxy, and the client falls back as it would without a proxy.
    let (tls, chosen) = stand.tunnel(&[b"h2", b"http/1.1"]).await;
    assert_eq!(chosen.as_deref(), Some(&b"http/1.1"[..]));
    let mut client = http1(tls).await;
    let request = get("/plain", &stand.stand_in);
    let response = client.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    {
        let seen = stand.seen();
        let call = seen.last().unwrap();
        assert_eq!(call.version, Version::HTTP_11);
        assert_eq!(
            call.headers[header::AUTHORIZATION].to_str().unwrap(),
            format!("Bearer {REAL}")
        );
    }
    // The connection that asked the server what it speaks carried the
    // request.
    assert_eq!(stand.connections(), 1);
    stand.egress.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_rules_name_grpc_methods_and_a_refusal_is_a_grpc_status() {
    let rules = ["POST /acme.Billing/Get", "POST /acme.Billing/List*"];
    let stand = Stand::new(&[b"h2", b"http/1.1"], &rules).await;
    let (tls, _) = stand.tunnel(&[b"h2"]).await;
    let mut client = http2(tls).await;
    let fake = &stand.stand_in;
    for (method, allowed) in [
        ("/acme.Billing/Get", true),
        ("/acme.Billing/ListInvoices", true),
        ("/acme.Billing/Delete", false),
        ("/acme.Admin/Get", false),
    ] {
        let call = post(method, "application/grpc", fake, message(b""));
        let response = client.send_request(call).await.unwrap();
        // A gRPC client reads the outcome of a call from its status, so
        // that is where the refusal is: PERMISSION_DENIED, with the reason.
        assert_eq!(response.status(), 200, "{method}");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/grpc");
        let status = response.headers().get("grpc-status").cloned();
        let reason = response.headers().get("grpc-message").cloned();
        let collected = response.into_body().collect().await.unwrap();
        if allowed {
            let trailers = collected.trailers().unwrap();
            assert_eq!(trailers["grpc-status"], "0", "{method}");
            continue;
        }
        assert_eq!(status.unwrap(), "7", "{method}");
        let reason = reason.unwrap();
        let reason = reason.to_str().unwrap();
        assert!(reason.starts_with(&format!("wicket: {HOST} ")), "{reason}");
        assert!(collected.to_bytes().is_empty());
    }
    // Only what the rules allow reached the server.
    let reached: Vec<String> = stand
        .seen()
        .iter()
        .map(|call| call.target.clone())
        .collect();
    assert_eq!(reached, ["/acme.Billing/Get", "/acme.Billing/ListInvoices"]);

    // A request that is not gRPC is refused as HTTP says it.
    let plain = post("/acme.Billing/Delete", "application/json", fake, Vec::new());
    let response = client.send_request(plain).await.unwrap();
    assert_eq!(response.status(), 403);
    assert!(!response.headers().contains_key("grpc-status"));
    stand.egress.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_on_a_stream_is_passed_on_when_it_ends() {
    let stand = Stand::new(&[b"h2"], &[]).await;
    let (feed, fed) = mpsc::unbounded_channel();
    *stand.server.feed.lock().unwrap() = Some(fed);
    let (tls, _) = stand.tunnel(&[b"h2"]).await;
    let mut client = http2(tls).await;
    let fake = &stand.stand_in;
    let call = post(FEED, "application/grpc", fake, message(b""));
    let response = client.send_request(call).await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();

    // A message that ends as the real value begins. Had it gone on, the
    // value might have followed, but a message is a whole: its reader has
    // it now, not when the next one comes.
    let first = message(&[b"event ", &REAL.as_bytes()[..6]].concat());
    feed.send(Frame::data(first.clone().into())).unwrap();
    assert_eq!(read(&mut body, first.len()).await, first);

    // A message that arrives in two parts, split inside the value. What
    // may be the start of the value waits for the rest of its message.
    let second = message(format!("token {REAL} end").as_bytes());
    let (head, tail) = second.split_at(5 + 6 + 10);
    feed.send(Frame::data(Bytes::copy_from_slice(head)))
        .unwrap();
    let mut got = read(&mut body, head.len() - 10).await;
    assert_eq!(got, &head[..head.len() - 10]);
    feed.send(Frame::data(Bytes::copy_from_slice(tail)))
        .unwrap();
    got.extend(read(&mut body, second.len() - got.len()).await);
    let hidden = "*".repeat(REAL.len());
    assert_eq!(got, message(format!("token {hidden} end").as_bytes()));

    // What the server says in the trailers is searched too. They have no
    // lengths to keep, so there the stand-in comes back.
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("16"));
    let complaint = format!("no access for {REAL}");
    trailers.insert("grpc-message", HeaderValue::from_str(&complaint).unwrap());
    feed.send(Frame::trailers(trailers)).unwrap();
    drop(feed);
    let rest = body.collect().await.unwrap();
    let trailers = rest.trailers().unwrap();
    assert_eq!(trailers["grpc-status"], "16");
    assert_eq!(
        trailers["grpc-message"].to_str().unwrap(),
        format!("no access for {fake}")
    );
    stand.egress.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grpc_client_is_told_when_the_server_cannot_be_reached() {
    let mut stand = Stand::new(&[b"h2"], &[]).await;
    // The server goes away, and its port with it.
    stand.serving.abort();
    let _ = (&mut stand.serving).await;
    // A gRPC client speaks nothing but HTTP/2. It is offered that, though
    // the server could not be asked, so that it can be told what happened
    // in place of a handshake that fails without a word.
    let (tls, chosen) = stand.tunnel(&[b"h2"]).await;
    assert_eq!(chosen.as_deref(), Some(&b"h2"[..]));
    let mut client = http2(tls).await;
    let call = post(
        "/acme.Billing/Get",
        "application/grpc",
        &stand.stand_in,
        message(b""),
    );
    let response = client.send_request(call).await.unwrap();
    assert_eq!(response.status(), 200);
    // UNAVAILABLE.
    assert_eq!(response.headers()["grpc-status"], "14");
    assert_eq!(
        response.headers()["grpc-message"],
        "wicket: upstream unavailable"
    );

    // A client with HTTP/1.1 to fall back on gets that, which every server
    // takes, and hears the same as HTTP says it.
    let (tls, chosen) = stand.tunnel(&[b"h2", b"http/1.1"]).await;
    assert_eq!(chosen.as_deref(), Some(&b"http/1.1"[..]));
    let mut old = http1(tls).await;
    let request = get("/plain", &stand.stand_in);
    let response = old.send_request(request).await.unwrap();
    assert_eq!(response.status(), 502);
    assert!(!response.headers().contains_key("grpc-status"));
    stand.egress.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grpc_answer_from_a_host_that_issues_tokens_is_passed_on_whole() {
    // Every answer of this host is read for tokens. A gRPC answer cannot
    // hold one that could be replaced, and it ends in trailers that reading
    // it whole would drop.
    let stand = Stand::with(&[b"h2"], &[], true).await;
    let (tls, _) = stand.tunnel(&[b"h2"]).await;
    let mut client = http2(tls).await;
    let fake = &stand.stand_in;
    let call = post("/acme.Billing/Get", "application/grpc", fake, message(b""));
    let response = client.send_request(call).await.unwrap();
    assert_eq!(response.status(), 200);
    let collected = response.into_body().collect().await.unwrap();
    assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
    let hidden = "*".repeat(REAL.len());
    assert_eq!(
        collected.to_bytes(),
        message(format!("Bearer {hidden}").as_bytes())
    );
    stand.egress.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_sets_and_removes_headers_and_signs_the_command_in_without_its_help() {
    const KEY: &str = "service-key-0123456789abcdef";
    let edits = HeaderEdits {
        set: [
            ("Authorization", "Bearer {SERVICE_KEY}"),
            ("X-Team", "payments"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into(),
        remove: ["Cookie".to_owned()].into(),
        strip_response: ["X-Seen".to_owned()].into(),
    };
    let more = More {
        credentials: vec![("SERVICE_KEY", KEY)],
        headers: [(HOST.to_owned(), edits)].into(),
        ..More::default()
    };
    let stand = Stand::built(&[b"h2", b"http/1.1"], &[], false, more).await;
    let held = variable(&stand.egress, "SERVICE_KEY");
    assert_ne!(held, KEY);
    for offer in [&b"http/1.1"[..], b"h2"] {
        let (tls, chosen) = stand.tunnel(&[offer]).await;
        assert_eq!(chosen.as_deref(), Some(offer));
        // The command sends what it likes. It was told nothing of the key.
        let mut request = match offer {
            b"h2" => Request::get(format!("https://{HOST}/plain")),
            _ => Request::get("/plain").header(header::HOST, HOST),
        }
        .header(header::AUTHORIZATION, "Bearer mine")
        .header(header::COOKIE, "session=1")
        .header("x-kept", "as sent")
        .body(Full::new(Bytes::new()))
        .unwrap();
        request
            .headers_mut()
            .append(header::COOKIE, HeaderValue::from_static("other=2"));
        let response = match offer {
            b"h2" => http2(tls).await.send_request(request).await.unwrap(),
            _ => http1(tls).await.send_request(request).await.unwrap(),
        };
        assert_eq!(response.status(), 200);
        // The host names what it saw in a header, which the profile strips.
        assert!(!response.headers().contains_key("x-seen"));
        // And echoes it in the body, where the real key is covered again.
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, format!("Bearer {held}").as_bytes());
        let seen = stand.seen();
        let call = seen.last().unwrap();
        assert_eq!(
            call.headers[header::AUTHORIZATION].to_str().unwrap(),
            format!("Bearer {KEY}")
        );
        assert_eq!(call.headers["x-team"], "payments");
        assert_eq!(call.headers["x-kept"], "as sent");
        assert!(!call.headers.contains_key(header::COOKIE));
    }
    let activity = stand.egress.activity();
    assert_eq!(activity["applied"]["SERVICE_KEY"], 2, "{activity}");
    stand.egress.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_inside_a_value_and_the_claims_of_a_token_are_masked_alone() {
    const ADDRESS: &str = "https://svc:pass-0123456789abcdef@grpc.example.test/db";
    let part = |fields: serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(fields.to_string())
    };
    let token: &'static str = Box::leak(
        format!(
            "{}.{}.{}",
            part(serde_json::json!({"alg": "RS256", "kid": "k1"})),
            part(
                serde_json::json!({"iss": "https://ci.example.test", "jti": "jti-0123456789abcdef"})
            ),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
        )
        .into_boxed_str(),
    );
    let more = More {
        credentials: vec![("SERVICE_URL", ADDRESS), ("ID_TOKEN", token)],
        masks: [
            (
                "SERVICE_URL".to_owned(),
                Mask {
                    extract: Some("://[^:/@]+:([^@]+)@".into()),
                    ..Mask::default()
                },
            ),
            (
                "ID_TOKEN".to_owned(),
                Mask {
                    jwt: true,
                    claims: vec!["jti".into()],
                    ..Mask::default()
                },
            ),
        ]
        .into(),
        ..More::default()
    };
    let stand = Stand::built(&[b"http/1.1"], &[], false, more).await;
    // The address is shown with its password replaced and nothing else.
    let address = variable(&stand.egress, "SERVICE_URL");
    let (before, rest) = address.split_once("svc:").unwrap();
    let (password, after) = rest.split_once('@').unwrap();
    assert_eq!((before, after), ("https://", "grpc.example.test/db"));
    assert!(password.starts_with("fake_value_"), "{address}");
    // The token is shown as itself, less the one claim and the signature.
    let shown = variable(&stand.egress, "ID_TOKEN");
    let segments: Vec<&str> = shown.split('.').collect();
    assert_eq!(segments[0], token.split('.').next().unwrap());
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(segments[1])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["iss"], "https://ci.example.test");
    let jti = claims["jti"].as_str().unwrap();
    assert!(jti.starts_with("fake_value_"), "{claims}");
    assert_ne!(segments[2], token.split('.').nth(2).unwrap());

    let (tls, _) = stand.tunnel(&[b"http/1.1"]).await;
    let mut client = http1(tls).await;
    let basic = format!("Basic {}", STANDARD.encode(format!("svc:{password}")));
    let request = Request::get("/plain")
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, basic)
        .header("x-token", &shown)
        .header("x-jti", jti)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    response.into_body().collect().await.unwrap();
    {
        let seen = stand.seen();
        let call = seen.last().unwrap();
        assert_eq!(
            call.headers[header::AUTHORIZATION].to_str().unwrap(),
            format!("Basic {}", STANDARD.encode("svc:pass-0123456789abcdef"))
        );
        assert_eq!(call.headers["x-token"], token);
        assert_eq!(call.headers["x-jti"], "jti-0123456789abcdef");
    }
    // A host that says the token back gets it covered by the one the
    // command holds.
    let request = Request::get("/plain")
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, format!("Bearer {shown}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    client.ready().await.unwrap();
    let response = client.send_request(request).await.unwrap();
    assert_eq!(response.headers()["x-seen"], format!("Bearer {shown}"));
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, format!("Bearer {shown}").as_bytes());
    let activity = stand.egress.activity();
    assert_eq!(activity["applied"]["SERVICE_URL"], 1, "{activity}");
    assert_eq!(activity["applied"]["ID_TOKEN"], 2, "{activity}");
    stand.egress.stop();
}
