//! The parsers that read what a client sends, opened to the fuzz targets in
//! `fuzz/`. This is not an API: each item is a thin wrapper over a private one
//! and changes with it.
use crate::{
    frame::{self, Requests},
    policy::{Credential, Rules},
};
use std::sync::Arc;

pub use crate::session::fuzzing::{Argv, gate_command};

/// The framer of one connection's client-to-server half, under the service's own rules.
pub struct Framer(Requests<Rules>);

impl Framer {
    /// Rules that present `user` and `password`, or the default user's empty pair when `None`.
    pub fn new(credential: Option<(Option<Vec<u8>>, Vec<u8>)>) -> Self {
        let credential = credential.map(|(user, password)| Arc::new(Credential { user, password }));
        Self(Requests::new(Rules::new(credential)))
    }

    /// Takes the next client bytes and appends what goes upstream; `Err` ends the connection.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
        self.0.feed(input, out).map_err(|error| error.0)
    }
}

/// A request in the canonical encoding written upstream.
pub fn encode(argv: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::encode(argv, &mut out);
    out
}

/// The command the service sends upstream for a credential before it relays anything.
pub fn auth(user: Option<Vec<u8>>, password: Vec<u8>) -> Argv {
    Credential { user, password }.auth()
}
