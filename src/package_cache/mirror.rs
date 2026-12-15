// Only the clean bootstrap can use this listener. It serves the exact public
// names and digest-pinned archives in the lock. No client headers go upstream.
use super::{Pin, storage};
use crate::registry::forward;
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::{Method, Request, Response, StatusCode, body::Bytes, header, service::service_fn};
use hyper_util::rt::TokioIo;
use ring::digest::{SHA512, digest};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    io::{ErrorKind, Read, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{runtime, sync::Semaphore, time::timeout};
use wicket_net::Network;

const MAX: usize = 128 * 1024 * 1024;
struct Mirror {
    prefix: String,
    routes: BTreeMap<String, Option<String>>,
    archives: PathBuf,
    network: Arc<Network>,
}
impl Mirror {
    async fn get(&self, name: &str) -> Result<Bytes> {
        let expected = self.routes.get(name).context("unknown registry path")?;
        cached_get(
            name,
            expected.as_deref(),
            &self.archives,
            &self.network,
            true,
        )
        .await
    }
}

pub(super) fn archive_file(archives: &std::path::Path, name: &str, hash: &str) -> PathBuf {
    archives.join(crate::hex::encode(digest(
        &SHA512,
        format!("{name} {hash}").as_bytes(),
    )))
}

pub(super) async fn cached_get(
    name: &str,
    expected: Option<&str>,
    archives: &std::path::Path,
    network: &Network,
    online: bool,
) -> Result<Bytes> {
    let file = expected.map(|hash| archive_file(archives, name, hash));
    if let (Some(path), Some(hash)) = (&file, expected) {
        match storage::regular_file(path) {
            Ok(file) if file.metadata()?.len() <= MAX as u64 => {
                let mut data = Vec::new();
                file.take(MAX as u64 + 1).read_to_end(&mut data)?;
                if data.len() <= MAX && crate::hex::encode(digest(&SHA512, &data)) == hash {
                    return Ok(data.into());
                }
            }
            Ok(_) => (),
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(online, "public archive absent or invalid in offline cache");
    let req = Request::get(name).body(Empty::<Bytes>::new())?;
    let response = forward(req, network).await?;
    ensure!(
        response.status() == StatusCode::OK,
        "public registry returned {}",
        response.status()
    );
    let bytes = Limited::new(response.into_body(), MAX)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_bytes();
    if let (Some(path), Some(hash)) = (file, expected) {
        ensure!(
            crate::hex::encode(digest(&SHA512, &bytes)) == hash,
            "public archive does not match lockfile SHA-512"
        );
        let mut tmp = wicket_fs::NamedTempFile::new_in(archives)?;
        tmp.write_all(&bytes)?;
        tmp.persist(path)?;
    }
    Ok(bytes)
}
async fn respond(
    req: Request<hyper::body::Incoming>,
    mirror: Arc<Mirror>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path();
    let name = path
        .strip_prefix(&mirror.prefix)
        .unwrap_or("")
        .replace("%2f", "/")
        .replace("%2F", "/");
    let (status, body) = if req.uri().query().is_some() || !mirror.routes.contains_key(&name) {
        (StatusCode::NOT_FOUND, Bytes::new())
    } else if req.method() == Method::HEAD {
        (StatusCode::OK, Bytes::new())
    } else if req.method() != Method::GET {
        (StatusCode::METHOD_NOT_ALLOWED, Bytes::new())
    } else {
        match mirror.get(&name).await {
            Ok(bytes) => (StatusCode::OK, bytes),
            Err(e) => {
                eprintln!("wicket: public cache: {e:#}");
                (StatusCode::BAD_GATEWAY, Bytes::new())
            }
        }
    };
    let mime = if path.ends_with(".tgz") {
        "application/octet-stream"
    } else {
        "application/json"
    };
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static(mime));
    Ok(response)
}

async fn serve_loop(
    listener: std::net::TcpListener,
    mirror: Arc<Mirror>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let limit = Arc::new(Semaphore::new(4));
    loop {
        let permit = tokio::select! {
            _ = &mut stop => break,
            permit = limit.clone().acquire_owned() => permit?,
        };
        let (socket, _) = tokio::select! {
            _ = &mut stop => break,
            pair = listener.accept() => pair?,
        };
        let mirror = mirror.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req| respond(req, mirror.clone()));
            let mut http = hyper::server::conn::http1::Builder::new();
            http.keep_alive(false).max_buf_size(32 * 1024);
            let _ = timeout(
                Duration::from_secs(90),
                http.serve_connection(TokioIo::new(socket), service),
            )
            .await;
        });
    }
    Ok(())
}
pub(super) fn bootstrap<F>(
    pins: &[Pin],
    cache: PathBuf,
    network: Arc<Network>,
    run: F,
) -> Result<()>
where
    F: FnOnce(u16, &str) -> Result<()> + Send,
{
    let archives = cache.join("archives");
    storage::private_dir(&archives)?;
    let mut routes = BTreeMap::new();
    for p in pins {
        routes.insert(format!("/{}", p.name), None);
        routes.insert(p.archive.clone(), Some(p.hash.clone()));
    }
    use ring::rand::{SecureRandom, SystemRandom};
    let mut token = [0u8; 16];
    SystemRandom::new()
        .fill(&mut token)
        .map_err(|_| anyhow::anyhow!("mirror nonce unavailable"))?;
    let prefix = format!("/{}", crate::hex::encode(token));
    let mirror = Arc::new(Mirror {
        prefix: prefix.clone(),
        routes,
        archives,
        network,
    });
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let rt = runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || rt.block_on(serve_loop(listener, mirror, stopped)));
        let result = run(port, &prefix);
        drop(stop);
        worker
            .join()
            .ok()
            .context("public mirror worker panicked")??;
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn offline_archive_reads_require_a_regular_cache_entry() {
        let temp = tempfile::tempdir().unwrap();
        let bytes = b"test archive";
        let hash = crate::hex::encode(digest(&SHA512, bytes));
        let archive = "/pkg/-/pkg-1.0.0.tgz";
        let object = archive_file(temp.path(), archive, &hash);
        let other = temp.path().join("other");
        fs::write(&other, bytes).unwrap();
        symlink(&other, &object).unwrap();

        let rt = runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let network = Network::public().unwrap();
        let read = || {
            rt.block_on(cached_get(
                archive,
                Some(&hash),
                temp.path(),
                &network,
                false,
            ))
        };
        assert!(read().is_err());
        fs::remove_file(&object).unwrap();
        fs::create_dir(&object).unwrap();
        assert!(read().is_err());
        fs::remove_dir(&object).unwrap();
        fs::write(object, bytes).unwrap();
        assert_eq!(&read().unwrap()[..], bytes);
    }
}
