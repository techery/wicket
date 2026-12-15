//! PostgreSQL service: the launcher signs in to the real server, so the
//! command inside the sandbox never holds the password.
//!
//! The command connects to a Unix socket that belongs to its run and is not
//! asked for a password there. The service reads the startup request,
//! checks it against the profile, connects to the real server, signs in as
//! the configured role and then relays bytes both ways. SQL is not
//! inspected: what the role may do is for the database to decide.
//!
//! ```toml
//! [services.db]
//! kind = "postgres"
//! to = "db.corp.example:5432"
//! user = "app"                       # the role to sign in as
//! password_env = "APP_DB_PASSWORD"   # read outside the sandbox
//! databases = ["appdb"]              # optional: the databases allowed
//! tls = "verify-full"                # default; or "disable"
//! server_name = "db.corp.example"    # optional: the certificate's name
//! client_env = true                  # optional: also export PGHOST etc.
//! ```
//!
//! * A client must ask for the configured role. With `databases`, it may
//!   only open one of those. Replication connections are refused.
//! * `tls = "verify-full"` requires TLS and a certificate for the server's
//!   name, verified against the public authorities and the profile's own.
//!   A server that does not offer TLS is refused: there is no fallback.
//! * The service signs in with SCRAM-SHA-256, where the server has to prove
//!   that it knows the password too, with MD5, or with the password itself
//!   when the connection has TLS. GSSAPI, SSPI and Kerberos are refused.
//! * When the server refuses the connection, the client is shown the
//!   server's error as it was sent only if TLS has verified the server.
//!   Without TLS it gets the error code under a message of the service's.
//! * A client's cancel key is a random stand-in. A cancel request reaches
//!   the server, with the real key, only for a session of this service.
//! * The command always receives `WICKET_SERVICE_<NAME>_URL`. With
//!   `client_env` it also receives `PGHOST`, `PGPORT`, `PGUSER`,
//!   `PGDATABASE`, `PGSSLMODE` and `DATABASE_URL`.
mod cancel;
mod config;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod md5;
mod scram;
mod session;
mod upstream;
mod wire;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
use std::sync::Arc;
use wicket_service::{Protocol, Run, Service, Target};

/// The value of `kind` in a profile.
pub const KIND: &str = "postgres";

/// The `postgres` kind of service.
pub struct Postgres;

impl Protocol for Postgres {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn validate(&self, target: &Target, settings: &toml::Table) -> Result<()> {
        config::Settings::parse(target, settings).map(drop)
    }

    fn start(&self, target: Target, settings: &toml::Table, run: &Run) -> Result<Arc<dyn Service>> {
        let settings = config::Settings::parse(&target, settings)?;
        let name = target.name.clone();
        let endpoint = session::Endpoint::new(target, settings, run)
            .with_context(|| format!("service {name}"))?;
        Ok(Arc::new(endpoint))
    }
}
