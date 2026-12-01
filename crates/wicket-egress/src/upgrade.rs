//! WebSocket on a host whose TLS the proxy opens. The handshake is an
//! ordinary inspected request: the host's rules decide whether it may happen,
//! and stand-ins in its headers and query are replaced. Once both sides agree
//! on `101` the bytes pass as they are, so a stand-in inside a later message
//! leaves as the stand-in.
use super::{
    Outgoing, Proxy, Pump, authority_header, copy_headers, empty, substitute_headers, text,
    tls_upstream, upstream_target,
};
use base64::Engine as _;
use hyper::{
    Method, Request, Response, StatusCode, Version,
    body::Incoming,
    header::{self, HeaderMap, HeaderValue},
};
use hyper_util::rt::TokioIo;
use std::sync::{Arc, atomic::Ordering::Relaxed};

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// Every comma-separated token of every instance of `name`, lowercased.
fn tokens(headers: &HeaderMap, name: header::HeaderName) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|v| v.to_str().unwrap_or("\u{0}").split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

// RFC 6455 section 4.2.1, plus what keeps the boundary between HTTP and the
// new protocol unambiguous. Returns the client's key.
fn handshake<B>(request: &Request<B>) -> Result<String, (StatusCode, &'static str)> {
    let h = request.headers();
    let bad = StatusCode::BAD_REQUEST;
    if tokens(h, header::UPGRADE) != ["websocket"] {
        return Err((
            StatusCode::NOT_IMPLEMENTED,
            "wicket: only Upgrade: websocket is relayed\n",
        ));
    }
    if request.method() != Method::GET || request.version() != Version::HTTP_11 {
        return Err((bad, "wicket: a WebSocket handshake is GET over HTTP/1.1\n"));
    }
    if !tokens(h, header::CONNECTION).iter().any(|t| t == "upgrade") {
        return Err((bad, "wicket: Upgrade without Connection: upgrade\n"));
    }
    // No body: bytes after the head belong to the new protocol or to nothing.
    let length = h.get(header::CONTENT_LENGTH).map(|v| v.as_bytes());
    if h.contains_key(header::TRANSFER_ENCODING) || length.is_some_and(|l| l != b"0") {
        return Err((bad, "wicket: a WebSocket handshake has no body\n"));
    }
    if h.get(header::SEC_WEBSOCKET_VERSION).map(|v| v.as_bytes()) != Some(b"13") {
        return Err((bad, "wicket: Sec-WebSocket-Version must be 13\n"));
    }
    let key = h
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .filter(|k| {
            base64::engine::general_purpose::STANDARD
                .decode(k)
                .is_ok_and(|raw| raw.len() == 16)
        })
        .ok_or((bad, "wicket: missing or malformed Sec-WebSocket-Key\n"))?;
    Ok(key.to_owned())
}

fn accept(key: &str) -> String {
    let mut sha1 = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    sha1.update(key.as_bytes());
    sha1.update(GUID);
    base64::engine::general_purpose::STANDARD.encode(sha1.finish())
}

pub(super) async fn relay(
    mut request: Request<Incoming>,
    host: Arc<str>,
    port: u16,
    proxy: Arc<Proxy>,
    pump: Pump,
) -> Response<Outgoing> {
    let key = match handshake(&request) {
        Ok(key) => key,
        Err((status, message)) => return text(status, message.into()),
    };
    // Long-lived sockets get their own limit, so they cannot crowd out
    // ordinary requests.
    let Ok(permit) = proxy.upgrades.clone().try_acquire_owned() else {
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "wicket: too many open WebSockets\n".into(),
        );
    };
    let pairs = proxy.pairs(&host, port);
    // Taken before the request is dismantled. Resolves once our 101 is sent.
    let client_side = hyper::upgrade::on(&mut request);
    let (parts, _) = request.into_parts();
    let mut outgoing = Request::new(empty());
    *outgoing.method_mut() = Method::GET;
    *outgoing.uri_mut() = upstream_target(&parts.uri, &pairs);
    copy_headers(&parts.headers, outgoing.headers_mut());
    substitute_headers(outgoing.headers_mut(), &pairs);
    let headers = outgoing.headers_mut();
    // Rebuilt, not copied: no hop-by-hop names of the client's choosing.
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.remove(header::CONTENT_LENGTH);
    if let Some(value) = authority_header(&host, port) {
        headers.insert(header::HOST, value);
    }
    // A connection of its own: a 101 consumes it.
    let unavailable = || {
        text(
            StatusCode::BAD_GATEWAY,
            "wicket: upstream unavailable\n".into(),
        )
    };
    // A WebSocket handshake is HTTP/1.1.
    let tls = match tls_upstream(&proxy, &host, port, &[]).await {
        Ok(tls) => tls,
        Err(error) => {
            proxy.failure(&format!("egress: {error:#}"));
            return unavailable();
        }
    };
    let Ok((mut sender, connection)) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls)).await
    else {
        return unavailable();
    };
    tokio::spawn(connection.with_upgrades());
    let mut response = match sender.send_request(outgoing).await {
        Ok(response) => response,
        Err(error) => {
            eprintln!("wicket: egress to {host}: {error}");
            return unavailable();
        }
    };
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        // Refused or ignored: an ordinary response. Both sides stay HTTP and
        // the client's next bytes are parsed as its next request.
        let (parts, body) = response.into_parts();
        let mut reply = Response::new(http_body_util::BodyExt::boxed(body));
        *reply.status_mut() = parts.status;
        copy_headers(&parts.headers, reply.headers_mut());
        return reply;
    }
    let agreed = tokens(response.headers(), header::UPGRADE) == ["websocket"]
        && response
            .headers()
            .get(header::SEC_WEBSOCKET_ACCEPT)
            .map(|v| v.as_bytes())
            == Some(accept(&key).as_bytes());
    if !agreed {
        return text(
            StatusCode::BAD_GATEWAY,
            "wicket: upstream answered 101 without a valid WebSocket accept\n".into(),
        );
    }
    let server_side = hyper::upgrade::on(&mut response);
    let mut reply = Response::new(empty());
    *reply.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    copy_headers(response.headers(), reply.headers_mut());
    // A server that repeats a real value, such as a subprotocol that carries
    // the token, is shown to the client as repeating the stand-in. That is
    // also the only value the client offered, so it accepts the answer.
    let back: Vec<_> = pairs
        .iter()
        .map(|(stand_in, real)| (real.clone(), stand_in.clone()))
        .collect();
    substitute_headers(reply.headers_mut(), &back);
    let headers = reply.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    proxy.tally.upgraded.fetch_add(1, Relaxed);
    let job = async move {
        let _permit = permit;
        let (Ok(client), Ok(server)) = tokio::join!(client_side, server_side) else {
            return;
        };
        let (mut client, mut server) = (TokioIo::new(client), TokioIo::new(server));
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    };
    if let Ok(mut slot) = pump.lock() {
        *slot = Some(Box::pin(job));
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(
        change: impl FnOnce(hyper::http::request::Builder) -> hyper::http::request::Builder,
    ) -> Request<()> {
        let builder = Request::builder()
            .method(Method::GET)
            .uri("/ws")
            .header(header::HOST, "api.example.com")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==");
        change(builder).body(()).unwrap()
    }

    #[test]
    fn accept_matches_the_rfc_6455_example() {
        assert_eq!(
            accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn only_a_complete_bodiless_websocket_handshake_is_taken() {
        let upgrade = |b: hyper::http::request::Builder| {
            b.header(header::UPGRADE, "WebSocket")
                .header(header::CONNECTION, "keep-alive, Upgrade")
        };
        assert_eq!(
            handshake(&request(upgrade)).unwrap(),
            "dGhlIHNhbXBsZSBub25jZQ=="
        );
        let refused: [(
            &dyn Fn(hyper::http::request::Builder) -> hyper::http::request::Builder,
            StatusCode,
        ); 6] = [
            (
                &|b| {
                    b.header(header::UPGRADE, "h2c")
                        .header(header::CONNECTION, "Upgrade")
                },
                StatusCode::NOT_IMPLEMENTED,
            ),
            (
                &|b| {
                    b.header(header::UPGRADE, "websocket, h2c")
                        .header(header::CONNECTION, "Upgrade")
                },
                StatusCode::NOT_IMPLEMENTED,
            ),
            (
                &|b| b.header(header::UPGRADE, "websocket"),
                StatusCode::BAD_REQUEST,
            ),
            (
                &|b| upgrade(b).method(Method::POST),
                StatusCode::BAD_REQUEST,
            ),
            (
                &|b| upgrade(b).header(header::CONTENT_LENGTH, "5"),
                StatusCode::BAD_REQUEST,
            ),
            (
                &|b| upgrade(b).header(header::TRANSFER_ENCODING, "chunked"),
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (change, status) in refused {
            assert_eq!(handshake(&request(change)).unwrap_err().0, status);
        }
        let old = Request::builder()
            .uri("/ws")
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(header::SEC_WEBSOCKET_VERSION, "8")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        assert!(handshake(&old).is_err());
        let short = Request::builder()
            .uri("/ws")
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, "c2hvcnQ=")
            .body(())
            .unwrap();
        assert!(handshake(&short).is_err());
    }
}
