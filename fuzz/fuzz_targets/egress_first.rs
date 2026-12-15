#![no_main]
//! The first request head of a proxy connection, and the host names the proxy
//! takes from a request line. The sandboxed command writes all of them.
use libfuzzer_sys::fuzz_target;
use wicket_egress::fuzzing::{Destination, Uri, authority, first, plain_target};
use wicket_net::canonical_host;

// A destination the proxy acts on is a host in the one spelling it has, at a
// port that exists. Anything else could name one host to the check and
// another to the resolver.
fn checked((host, port): &Destination) {
    assert_ne!(*port, 0);
    assert_eq!(canonical_host(host).as_deref(), Some(host.as_str()));
}

fuzz_target!(|data: &[u8]| {
    if let Some((connect, login)) = first(data) {
        if let Some(destination) = &connect {
            checked(destination);
        }
        if let Some(login) = login {
            assert_eq!(login.trim(), login);
        }
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(destination) = authority(text, 443) {
        checked(&destination);
        if !text.contains(':') {
            assert_eq!(destination.1, 443);
        }
    }
    if let Ok(uri) = text.parse::<Uri>()
        && let Some(destination) = plain_target(&uri)
    {
        checked(&destination);
        assert_eq!(uri.scheme_str(), Some("http"));
    }
});
