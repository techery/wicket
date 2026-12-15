//! A per-run HTTP origin gateway. No CONNECT, absolute request targets,
//! redirects, client-selected DNS, or opaque tunnels to shared CDN addresses.
//! The registry is reached the way the account's network settings say:
//! through the organisation's proxy and with its certificate authorities,
//! where there are any.
use std::{
    collections::BTreeSet, convert::Infallible, fs, os::unix::net::UnixListener, path::PathBuf,
    sync::Arc, thread, time::Duration,
};

use anyhow::{Context, Result};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{self, HeaderValue},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    runtime,
    sync::{Semaphore, oneshot},
    time::timeout,
};
use tokio_rustls::rustls::pki_types::ServerName;
use wicket_net::Network;

const REGISTRY: &str = "registry.npmjs.org";
type Body = BoxBody<Bytes, hyper::Error>;

pub struct Broker {
    // Kept outside the writable project and child scratch.
    _dir: wicket_fs::TempDir,
    pub socket: PathBuf,
    pub adapter: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Broker {
    pub fn start(dir: wicket_fs::TempDir, network: Arc<Network>) -> Result<Self> {
        Self::start_with(dir, None, network)
    }
    pub fn restricted(
        dir: wicket_fs::TempDir,
        paths: BTreeSet<String>,
        network: Arc<Network>,
    ) -> Result<Self> {
        Self::start_with(dir, Some(Arc::new(paths)), network)
    }
    fn start_with(
        dir: wicket_fs::TempDir,
        paths: Option<Arc<BTreeSet<String>>>,
        network: Arc<Network>,
    ) -> Result<Self> {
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
                            let network = network.clone();
                            let paths=paths.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let service = service_fn(move |req| serve(req, network.clone(),paths.clone()));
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
    // An install reads with GET and HEAD. Its only POSTs are the audit calls.
    let method_ok = match *req.method() {
        Method::GET | Method::HEAD => true,
        Method::POST => req.uri().path().starts_with("/-/npm/v1/security/"),
        _ => false,
    };
    host_ok
        && method_ok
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
    network: Arc<Network>,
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
    let response = match forward(req, &network).await {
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

#[cfg(test)]
pub(crate) static UPSTREAM_REQUESTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub(crate) async fn forward<B>(req: Request<B>, network: &Network) -> Result<Response<Body>>
where
    B: hyper::body::Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    #[cfg(test)]
    UPSTREAM_REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (mut sender, connection) = timeout(Duration::from_secs(20), async {
        // The address rules, the forward proxy and the certificate
        // authorities are the network's, as for everything else.
        let stream = network.dial(REGISTRY, 443).await?;
        let tls = network
            .tls()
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
            ("POST", "/-/npm/v1/tokens", REGISTRY),
            ("POST", "/-/v1/login", REGISTRY),
            ("PUT", "/pkg", REGISTRY),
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
        use wicket_net::public_ip;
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
