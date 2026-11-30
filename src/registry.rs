//! A per-run HTTP origin gateway. No CONNECT, absolute request targets,
//! redirects, client-selected DNS, or opaque tunnels to shared CDN addresses.
use std::{
    collections::BTreeSet,
    convert::Infallible,
    fs,
    net::{IpAddr, SocketAddr},
    os::unix::net::UnixListener,
    path::PathBuf,
    sync::Arc,
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{self, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    net::{TcpStream, lookup_host},
    runtime,
    sync::{Semaphore, oneshot},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

const REGISTRY: &str = "registry.npmjs.org";
type Body = BoxBody<Bytes, hyper::Error>;

pub struct Broker {
    // Kept outside the writable project and child scratch.
    _dir: tempfile::TempDir,
    pub socket: PathBuf,
    pub adapter: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

pub(crate) fn public_tls() -> TlsConnector {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

impl Broker {
    pub fn start(dir: tempfile::TempDir) -> Result<Self> {
        Self::start_with(dir, None)
    }
    pub fn restricted(dir: tempfile::TempDir, paths: BTreeSet<String>) -> Result<Self> {
        Self::start_with(dir, Some(Arc::new(paths)))
    }
    fn start_with(dir: tempfile::TempDir, paths: Option<Arc<BTreeSet<String>>>) -> Result<Self> {
        let socket = dir.path().join("registry.sock");
        let adapter = dir.path().join("transport.cjs");
        fs::write(&adapter, include_bytes!("registry.cjs"))?;
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let runtime = runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let listener = {
            let _enter = runtime.enter();
            tokio::net::UnixListener::from_std(listener)?
        };
        let tls = public_tls();
        let (stop, mut stopped) = oneshot::channel();
        let worker = thread::Builder::new().name("wicket-registry".into()).spawn(move || {
            runtime.block_on(async {
                let permits = Arc::new(Semaphore::new(32));
                loop {
                    tokio::select! {
                        _ = &mut stopped => break,
                        accepted = listener.accept() => {
                            let Ok((socket, _)) = accepted else { break };
                            let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                            let tls = tls.clone();
                            let paths=paths.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let service = service_fn(move |req| serve(req, tls.clone(),paths.clone()));
                                let mut http = hyper::server::conn::http1::Builder::new();
                                http.keep_alive(false).max_buf_size(32 * 1024)
                                    .timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10));
                                let _ = timeout(Duration::from_secs(300),
                                    http.serve_connection(TokioIo::new(socket), service)).await;
                            });
                        }
                    }
                }
            });
            // Drop active transfers on cancellation, including stalled clients.
            runtime.shutdown_timeout(Duration::from_millis(100));
        })?;
        Ok(Self {
            _dir: dir,
            socket,
            adapter,
            stop: Some(stop),
            worker: Some(worker),
        })
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn permitted<B>(req: &Request<B>) -> bool {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host_ok = hosts
        .next()
        .is_some_and(|h| h.as_bytes().eq_ignore_ascii_case(REGISTRY.as_bytes()))
        && hosts.next().is_none();
    host_ok
        && matches!(*req.method(), Method::GET | Method::HEAD | Method::POST)
        && req.uri().scheme().is_none()
        && req.uri().authority().is_none()
        && req.uri().path().starts_with('/')
        && !req.uri().path().starts_with("//")
        && !req.uri().path().contains('\\')
        && !req.headers().contains_key(header::UPGRADE)
}

fn reply(status: StatusCode, message: &'static str) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::from_static(message.as_bytes()))
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    response
}

async fn serve(
    req: Request<Incoming>,
    tls: TlsConnector,
    paths: Option<Arc<BTreeSet<String>>>,
) -> Result<Response<Body>, Infallible> {
    if !permitted(&req)
        || paths.as_ref().is_some_and(|paths| {
            req.method() != Method::GET || !paths.contains(&req.uri().to_string())
        })
    {
        return Ok(reply(
            StatusCode::FORBIDDEN,
            "wicket: only the HTTPS npm registry is allowed\n",
        ));
    }
    let response = match forward(req, tls).await {
        Ok(response) => response,
        Err(error) => {
            eprintln!("wicket: registry connection: {error:#}");
            reply(
                StatusCode::BAD_GATEWAY,
                "wicket: upstream registry unavailable\n",
            )
        }
    };
    Ok(response)
}

// A local DNS override must not turn the trusted broker into a LAN client.
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99))))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && a != 0x3fff
        }
    }
}

async fn connect() -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = lookup_host(("registry.npmjs.org.", 443))
        .await?
        .filter(|a| public_ip(a.ip()))
        .collect();
    ensure!(!addrs.is_empty(), "registry DNS returned no public address");
    let mut last = None;
    for address in addrs {
        match timeout(Duration::from_secs(3), TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last = Some(error),
            Err(_) => {}
        }
    }
    Err(anyhow!("registry TCP connection failed: {last:?}"))
}

#[cfg(test)]
pub(crate) static UPSTREAM_REQUESTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub(crate) async fn forward<B>(req: Request<B>, tls: TlsConnector) -> Result<Response<Body>>
where
    B: hyper::body::Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    #[cfg(test)]
    UPSTREAM_REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (mut sender, connection) = timeout(Duration::from_secs(20), async {
        let stream = connect().await?;
        let tls = tls
            .connect(ServerName::try_from(REGISTRY)?, stream)
            .await
            .context("registry TLS")?;
        Ok::<_, anyhow::Error>(hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?)
    })
    .await??;
    tokio::spawn(connection);
    let (parts, body) = req.into_parts();
    let mut outgoing = Request::new(body);
    *outgoing.uri_mut() = parts.uri;
    *outgoing.method_mut() = parts.method;
    outgoing
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static(REGISTRY));
    for key in [
        header::ACCEPT,
        header::ACCEPT_ENCODING,
        header::CONTENT_TYPE,
        header::CONTENT_ENCODING,
        header::AUTHORIZATION,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::USER_AGENT,
    ] {
        if let Some(value) = parts.headers.get(&key) {
            outgoing.headers_mut().insert(key, value.clone());
        }
    }
    let response = sender.send_request(outgoing).await?;
    let (parts, body) = response.into_parts();
    let mut response = Response::new(body.boxed());
    *response.status_mut() = parts.status;
    for key in [
        header::CONTENT_TYPE,
        header::CONTENT_ENCODING,
        header::CONTENT_LENGTH,
        header::ETAG,
        header::LAST_MODIFIED,
        header::CACHE_CONTROL,
        header::LOCATION,
        header::RETRY_AFTER,
    ] {
        if let Some(value) = parts.headers.get(&key) {
            response.headers_mut().insert(key, value.clone());
        }
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, uri: &str, host: &str) -> Request<()> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host)
            .body(())
            .unwrap()
    }

    #[test]
    fn accepts_registry_metadata_tarballs_and_audit() {
        for (method, path) in [
            ("GET", "/@scope%2fpkg"),
            ("HEAD", "/pkg/-/pkg-1.0.tgz"),
            ("POST", "/-/npm/v1/security/advisories/bulk"),
        ] {
            assert!(permitted(&request(method, path, "REGISTRY.NPMJS.ORG")));
        }
    }

    #[test]
    fn only_origin_form_and_a_single_exact_host_are_accepted() {
        for (method, uri, host) in [
            ("GET", "/", "example.org"),
            ("GET", "/", "registry.npmjs.org.example.org"),
            ("GET", "/", "127.0.0.1"),
            ("GET", "/", "registry.npmjs.org:8080"),
            ("CONNECT", "registry.npmjs.org:443", REGISTRY),
            ("GET", "https://example.org/pkg", REGISTRY),
            ("GET", "//example.org/pkg", REGISTRY),
        ] {
            assert!(
                !permitted(&request(method, uri, host)),
                "{method} {uri} {host}"
            );
        }
        let mut req = request("GET", "/", REGISTRY);
        req.headers_mut()
            .append(header::HOST, HeaderValue::from_static(REGISTRY));
        assert!(!permitted(&req));
        let mut upgrade = request("GET", "/", REGISTRY);
        upgrade
            .headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(!permitted(&upgrade));
    }

    #[test]
    fn upstream_addresses_must_be_public() {
        for addr in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "2002::1",
            "2001:db8::1",
        ] {
            assert!(!public_ip(addr.parse().unwrap()), "{addr}");
        }
        for addr in ["104.16.24.34", "2606:4700::6810:1822"] {
            assert!(public_ip(addr.parse().unwrap()));
        }
    }
}
