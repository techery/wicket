//! One validated, pinned tarball from the organisation's registry, fetched by
//! the launcher. The project never receives the bearer credential or a live
//! registry transport.
//!
//! The registry is reached like everything else the launcher connects to:
//! through the account's network settings, with their forward proxy, pins
//! and certificate authorities, to which the registry's own `ca_file` is
//! added.
use super::{Pin, storage};
use crate::permissions::Registry;
use anyhow::{Context, Result, anyhow, ensure};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    Request, StatusCode,
    body::Bytes,
    header::{self, HeaderValue},
};
use hyper_util::rt::TokioIo;
use ring::digest::{SHA512, digest};
use std::{io::Write, path::Path, time::Duration};
use tokio_rustls::rustls::pki_types::ServerName;
use wicket_net::Network;

const LIMIT: usize = 128 * 1024 * 1024;

// `https://host[:port][/prefix]`, as a profile holds it after validation.
fn origin(base_url: &str) -> Result<(&str, &str, u16, &str)> {
    let rest = base_url
        .strip_prefix("https://")
        .context("registry requires https")?;
    let (authority, prefix) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().context("registry port")?),
        None => (authority, 443),
    };
    Ok((authority, host, port, prefix))
}

async fn get(
    network: &Network,
    registry: &Registry,
    token: Option<&str>,
    archive: &str,
) -> Result<(StatusCode, Bytes)> {
    let (authority, host, port, prefix) = origin(&registry.base_url)?;
    // The profile names this destination outright, as it names a service.
    let stream = network.dial_named(host, port).await?;
    let tls = network
        .tls_for(host)
        .connect(ServerName::try_from(host.to_owned())?, stream)
        .await
        .context("registry TLS")?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(connection);
    let mut request = Request::get(format!("{prefix}{archive}"))
        .header(header::HOST, authority)
        .header(header::ACCEPT, "*/*")
        .body(Empty::<Bytes>::new())?;
    if let Some(token) = token {
        ensure!(
            !token.is_empty() && token.len() <= 8192 && token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid registry bearer credential"
        );
        let mut value = HeaderValue::from_str(&format!("Bearer {token}"))?;
        value.set_sensitive(true);
        request.headers_mut().insert(header::AUTHORIZATION, value);
    }
    // A redirect is an answer like any other: it is not followed.
    let response = sender.send_request(request).await?;
    let status = response.status();
    let body = Limited::new(response.into_body(), LIMIT)
        .collect()
        .await
        .map_err(|_| anyhow!("the registry's answer is larger than 128 MiB or was cut short"))?
        .to_bytes();
    Ok((status, body))
}

pub(super) async fn fetch(
    network: &Network,
    registry: &Registry,
    token: Option<&str>,
    pin: &Pin,
    dest: &Path,
) -> Result<()> {
    let answered = tokio::time::timeout(
        Duration::from_secs(90),
        get(network, registry, token, &pin.archive),
    )
    .await
    .map_err(|_| anyhow!("the registry did not answer within 90 seconds"))?;
    let (status, body) =
        answered.with_context(|| format!("registry GET for {}@{}", pin.name, pin.version))?;
    ensure!(
        status == StatusCode::OK,
        "registry GET rejected for {}@{} (HTTP {})",
        pin.name,
        pin.version,
        status.as_u16()
    );
    ensure!(
        crate::hex::encode(digest(&SHA512, &body)) == pin.hash,
        "corporate archive failed SHA-512 verification"
    );
    let mut tmp = wicket_fs::NamedTempFile::new_in(dest.parent().context("cache bucket")?)?;
    tmp.write_all(&body)?;
    tmp.flush()?;
    debug_assert_eq!(storage::sha512_file(tmp.path())?, pin.hash);
    tmp.persist_noclobber(dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registry_address_is_a_host_an_optional_port_and_an_optional_prefix() {
        assert_eq!(
            origin("https://packages.corp:8443/repository/npm").unwrap(),
            (
                "packages.corp:8443",
                "packages.corp",
                8443,
                "/repository/npm"
            )
        );
        assert_eq!(
            origin("https://packages.corp").unwrap(),
            ("packages.corp", "packages.corp", 443, "")
        );
        assert!(origin("http://packages.corp").is_err());
        assert!(origin("https://packages.corp:port").is_err());
    }
}
