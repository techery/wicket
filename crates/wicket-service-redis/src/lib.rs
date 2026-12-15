//! Redis and Valkey service: the command connects without the password.
//!
//! The command inside the sandbox reaches a per-run Unix socket. For each
//! connection the service opens one upstream connection, authenticates it
//! with a credential the command never holds, and relays.
//!
//! The relay reads every client command for as long as the session lasts. A
//! server's access control cannot restrict AUTH, HELLO or RESET, so a relay
//! that stepped aside after authenticating would let the command try other
//! users' passwords, or become the server's default user. Each client
//! command instead becomes exactly one upstream command in the same position:
//!
//! * passed on as written;
//! * replaced: the client's own `AUTH` and `HELLO … AUTH` carry the service's
//!   credential in place of whatever the client presented;
//! * refused, by sending a command no server implements, so the server
//!   answers an error in that position: RESET, MIGRATE, Sentinel and cluster
//!   topology commands, maintenance notifications, and inline commands.
//!
//! Replies are relayed unparsed and keep their order by construction. What
//! the user may do with keys and commands is the server ACL's to decide.
//!
//! Settings of a `kind = "redis"` service, all optional:
//!
//! * `user` and `password_env`: the ACL user, and the name of the credential
//!   that is its password. The launcher holds it outside the sandbox.
//!   Without `user` the password belongs to the server's default user.
//! * `tls`: `"verify-full"` by default, which is TLS from the first byte with
//!   a certificate verified for `server_name` or else the host. A server
//!   without TLS needs `tls = "disable"`: the password then travels in the
//!   clear, so that is for a server on this machine or behind a tunnel.
//! * `client_env`: also export `REDIS_URL`.
//! * `listen`: `"socket"` by default. `"tcp"` is a loopback port for clients
//!   that cannot use a socket.
//!
//! The socket takes no credential: its directory is private to the run. A
//! loopback port is open to every process on the machine, so there the
//! client first logs in with a password made for the run, which the URL the
//! command is given carries. Until it has, the service answers by itself:
//! none of the client's commands reaches the server, and no connection to
//! the server is opened for it.
mod frame;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod policy;
mod session;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use policy::{Credential, Rules};
use serde::Deserialize;
use std::{ffi::OsString, sync::Arc, time::Duration};
use wicket_service::{
    BoxFuture, Endpoint, Io, Listen, Network, Outcome, Peer, Protocol, Run, Service, Sessions,
    Target, Tls, Transport,
};

/// The value of `kind` in a profile.
pub const KIND: &str = "redis";

/// Dialing, the TLS handshake and authentication together.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a client of the port may take to present the run's password.
const GATE: Duration = Duration::from_secs(10);
/// A server reads no longer argument from a client it has not authenticated.
const MAX_PASSWORD: usize = 16 * 1024;

/// A relay that authenticates to a Redis or Valkey server for the command.
pub struct Redis;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    user: Option<String>,
    password_env: Option<String>,
    #[serde(default)]
    tls: Tls,
    server_name: Option<String>,
    #[serde(default)]
    client_env: bool,
    #[serde(default)]
    listen: Listen,
}

impl Settings {
    fn parse(target: &Target, settings: &toml::Table) -> Result<(Self, Transport)> {
        let name = &target.name;
        let parsed: Self = settings
            .clone()
            .try_into()
            .with_context(|| format!("settings of redis service {name}"))?;
        if let Some(user) = &parsed.user {
            ensure!(
                !user.is_empty() && !user.chars().any(|c| c.is_whitespace() || c.is_control()),
                "redis service {name}: user is an ACL user name without spaces, not {user:?}"
            );
            ensure!(
                parsed.password_env.is_some(),
                "redis service {name}: user needs password_env, the variable that holds its password"
            );
        }
        if let Some(variable) = &parsed.password_env {
            let named = !variable.is_empty()
                && !variable.starts_with(|c: char| c.is_ascii_digit())
                && variable
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_');
            // The value is not quoted back: it may be the password itself,
            // put here by mistake.
            ensure!(
                named,
                "redis service {name}: password_env names an environment variable \
                 (letters, digits and underscores) that holds the password"
            );
        }
        let transport = Transport::new(target, parsed.tls, parsed.server_name.as_deref())
            .with_context(|| format!("redis service {name}"))?;
        Ok((parsed, transport))
    }
}

struct RedisService {
    target: Target,
    transport: Transport,
    network: Arc<Network>,
    user: Option<Vec<u8>>,
    // Asked for at each new session, so a renewed password is used at once.
    password: Option<wicket_service::Credential<String>>,
    client_env: bool,
    listen: Listen,
}

impl Protocol for Redis {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn validate(&self, target: &Target, settings: &toml::Table) -> Result<()> {
        Settings::parse(target, settings).map(drop)
    }

    fn start(&self, target: Target, settings: &toml::Table, run: &Run) -> Result<Arc<dyn Service>> {
        let (settings, transport) = Settings::parse(&target, settings)?;
        let name = &target.name;
        let password = settings
            .password_env
            .as_deref()
            .map(|variable| {
                let password = run
                    .keyring
                    .text(variable)
                    .with_context(|| format!("redis service {name}: its password"))?;
                ensure!(
                    password.get()?.len() <= MAX_PASSWORD,
                    "redis service {name}: {variable} holds more than the {MAX_PASSWORD} bytes \
                     a server reads before authentication"
                );
                Ok(password)
            })
            .transpose()?;
        Ok(Arc::new(RedisService {
            transport,
            client_env: settings.client_env,
            listen: settings.listen,
            network: run.network.clone(),
            user: settings.user.map(String::into_bytes),
            password,
            target,
        }))
    }
}

// Why a client is turned away: what it is told, and what only whoever
// started the run is told besides.
struct Refused {
    told: &'static str,
    why: Option<String>,
}

impl From<&'static str> for Refused {
    fn from(told: &'static str) -> Self {
        Self { told, why: None }
    }
}

impl RedisService {
    // What this session presents upstream: the password as it is now.
    fn credential(&self) -> Result<Option<Arc<Credential>>, &'static str> {
        let Some(password) = &self.password else {
            return Ok(None);
        };
        let password = password
            .get()
            .ok()
            .filter(|password| password.len() <= MAX_PASSWORD)
            .ok_or("the password for the upstream server is not available")?;
        Ok(Some(Arc::new(Credential {
            user: self.user.clone(),
            password: password.as_bytes().to_vec(),
        })))
    }

    /// An authenticated connection to the server, or why there is none.
    ///
    /// The reason is told to the client, so it is one of a fixed set of
    /// sentences: never the credential, and never the server's own words,
    /// which may quote it.
    async fn open(&self, credential: Option<&Credential>) -> Result<Box<dyn Io>, Refused> {
        let tcp = self
            .transport
            .dial(&self.network)
            .await
            .map_err(|why| Refused {
                told: "cannot connect to the upstream server",
                why: Some(why),
            })?;
        // Redis has no STARTTLS: the handshake is the first thing sent.
        let mut upstream: Box<dyn Io> = match self.transport.secure(&self.network, tcp, &[]).await?
        {
            Ok(secured) => secured.stream,
            Err(plain) => Box::new(plain),
        };
        if let Some(credential) = credential {
            session::authenticate(&mut *upstream, credential).await?;
        }
        Ok(upstream)
    }
}

impl Service for RedisService {
    fn socket_name(&self) -> String {
        "redis.sock".into()
    }

    fn listen(&self) -> Listen {
        self.listen
    }

    fn environment(&self, endpoint: &Endpoint<'_>) -> Vec<(String, OsString)> {
        let url = match endpoint {
            Endpoint::Socket(socket) => {
                let mut url = OsString::from("unix://");
                url.push(socket);
                url
            }
            // The password is the run's stand-in, which the port asks for.
            Endpoint::Port { port, secret } => format!("redis://:{secret}@127.0.0.1:{port}").into(),
        };
        let own = format!(
            "WICKET_SERVICE_{}_URL",
            self.target.name.to_ascii_uppercase()
        );
        let mut variables = vec![(own, url.clone())];
        if self.client_env {
            variables.push(("REDIS_URL".into(), url));
        }
        variables
    }

    fn serve(
        self: Arc<Self>,
        mut client: Box<dyn Io>,
        peer: Peer,
        sessions: Sessions,
    ) -> BoxFuture<'static, Outcome> {
        Box::pin(async move {
            let name = &self.target.name;
            // A client of the port proves itself before anything is done
            // for it: before a session is counted, and before the server
            // hears of it.
            let mut early = Vec::new();
            if let Peer::Unproven(secret) = &peer {
                let admitted = session::admit(&mut *client, secret.as_bytes());
                match tokio::time::timeout(GATE, admitted).await {
                    Ok(Ok(sent)) => early = sent,
                    Ok(Err(reason)) => return Outcome::Failed(reason.into()),
                    Err(_) => {
                        let reason =
                            "a client of the port did not present the run's password in time";
                        return Outcome::Failed(reason.into());
                    }
                }
            }
            let Some(session) = sessions.try_acquire() else {
                // The server's own words for this, which connection pools
                // know.
                let reason = "max number of clients reached";
                session::turn_away(&mut *client, name, reason).await;
                return Outcome::Failed(reason.into());
            };
            let opened = async {
                let credential = self.credential()?;
                let upstream = self.open(credential.as_deref());
                let upstream = tokio::time::timeout(HANDSHAKE, upstream)
                    .await
                    .unwrap_or(Err("the upstream server did not answer in time".into()))?;
                Ok::<_, Refused>((upstream, credential))
            };
            match opened.await {
                Ok((upstream, credential)) => {
                    session::relay(client, upstream, Rules::new(credential), early).await;
                    drop(session);
                    Outcome::Connected
                }
                Err(refused) => {
                    drop(session);
                    session::turn_away(&mut *client, name, refused.told).await;
                    Outcome::Failed(match refused.why {
                        Some(why) => format!("{}: {why}", refused.told),
                        None => refused.told.into(),
                    })
                }
            }
        })
    }
}
