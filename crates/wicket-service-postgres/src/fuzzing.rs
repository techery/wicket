//! The parsers that read what a client or a server sends, opened to the fuzz
//! targets in `fuzz/`. This is not an API: each item is a thin wrapper over a
//! private one and changes with it.
use crate::wire;
use std::{
    future::Future,
    io,
    pin::pin,
    task::{Context, Poll, Waker},
};

pub use crate::scram::fuzzing::{ScramClient, ScramExpected, ScramServer};

/// The longest first packet a client may send, its length field included.
pub const MAX_STARTUP: u32 = wire::MAX_STARTUP;
/// The longest message body read from a server before the relay starts.
pub const MAX_MESSAGE: u32 = wire::MAX_MESSAGE;

/// The first packet of a connection, as `wire::First` classifies it.
#[derive(Debug, PartialEq, Eq)]
pub enum First {
    SslRequest,
    GssEncRequest,
    Cancel { pid: u32, key: Vec<u8> },
    Startup { version: u32, body: Vec<u8> },
}

impl From<wire::First> for First {
    fn from(first: wire::First) -> Self {
        match first {
            wire::First::SslRequest => Self::SslRequest,
            wire::First::GssEncRequest => Self::GssEncRequest,
            wire::First::Cancel { pid, key } => Self::Cancel { pid, key },
            wire::First::Startup { version, body } => Self::Startup { version, body },
        }
    }
}

// A read from a slice never waits, so one poll finishes it.
fn at_once<T>(future: impl Future<Output = T>) -> T {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => unreachable!("a read from a slice does not wait"),
    }
}

/// The first packet of a connection, given without its length field.
pub fn first(packet: &[u8]) -> Result<First, &'static str> {
    wire::first(packet).map(First::from).map_err(|flaw| flaw.0)
}

/// Reads the first packet off `stream`, and says how many bytes it left there.
pub fn read_first(mut stream: &[u8]) -> (Result<First, io::ErrorKind>, usize) {
    let read = at_once(wire::read_first(&mut stream));
    (
        read.map(First::from).map_err(|error| error.kind()),
        stream.len(),
    )
}

/// Reads one typed message off `stream`, and says how many bytes it left there.
pub fn read_message(
    mut stream: &[u8],
    limit: u32,
) -> (Result<(u8, Vec<u8>), io::ErrorKind>, usize) {
    let read = at_once(wire::read_message(&mut stream, limit));
    (read.map_err(|error| error.kind()), stream.len())
}

/// The name and value pairs of a StartupMessage body.
pub fn parameters(body: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    wire::parameters(body).map_err(|flaw| flaw.0)
}

/// A StartupMessage with its length field.
pub fn startup(version: u32, parameters: &[(&str, &str)]) -> Vec<u8> {
    wire::startup(version, parameters)
}

/// A CancelRequest with its length field.
pub fn cancel_request(pid: u32, key: &[u8]) -> Vec<u8> {
    wire::cancel_request(pid, key)
}

/// The `R` message that says what the body of an authentication request was read as.
pub fn authentication(body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let request = wire::authentication(body).map_err(|flaw| flaw.0)?;
    Ok(wire::authentication_message(&request))
}

/// The fields of an ErrorResponse or NoticeResponse body.
pub fn error_fields(body: &[u8]) -> Result<Vec<(u8, String)>, &'static str> {
    wire::error_fields(body).map_err(|flaw| flaw.0)
}

/// An ErrorResponse with these fields.
pub fn error_response(fields: &[(u8, String)]) -> Vec<u8> {
    wire::error_response(fields)
}

/// The server process and cancel key of a BackendKeyData body.
pub fn backend_key(body: &[u8]) -> Result<(u32, Vec<u8>), &'static str> {
    wire::backend_key(body)
        .map(|(pid, key)| (pid, key.to_vec()))
        .map_err(|flaw| flaw.0)
}

/// A BackendKeyData message.
pub fn backend_key_data(pid: u32, key: &[u8]) -> Vec<u8> {
    wire::backend_key_data(pid, key)
}
