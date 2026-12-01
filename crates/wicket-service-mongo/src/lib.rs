//! MongoDB service: reserved for the authenticating proxy.
//!
//! The proxy will authenticate each upstream connection itself and present the
//! deployment as one local endpoint, so the command holds no credential.
//!
//! Nothing is implemented yet. The crate exists so that builds can already
//! select the service, and the launcher refuses the kind until it is.

/// The value of `kind` in a profile.
pub const KIND: &str = "mongodb";
