//! Named grants come only from the account's policy directory. An optional
//! OpenSSH trust anchor authenticates the same bounded bytes that we parse.
//!
//! A profile has three parts, told apart by who may set them:
//!
//! * [`Grants`]: what a run may reach. A project may ask for any of it in
//!   `.wicket.toml`, and a request can hold nothing else.
//! * [`Machine`]: how this machine's network is laid out and whom it trusts.
//! * [`Identities`]: what the launcher holds, where it comes from, and what
//!   it does with it for the command.
//!
//! The last two are the account's alone. In a profile file all three sit at
//! the top level. The split is in the types: a project file that carries one
//! of the account's keys does not parse, so no list of checks has to
//! remember each key.
pub(crate) mod protocols;

use crate::config;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
pub use wicket_keyring::Program;
use wicket_net::hostname;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub principal: String,
}

/// What a run may reach. Nothing here names a credential's source, a program
/// to run, or how the network is laid out.
#[derive(Clone, Default, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Grants {
    // Omit the default to preserve digests of existing project requests.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub gradle_in_process: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub gradle_test_workers: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub private_ipc: bool,
    // Listen on any local port, on any address, and connect to any port of
    // this machine's loopback. The plain switch; listen_local and
    // connect_local below name single ports.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub local_binding: bool,
    pub listen_local: BTreeSet<u16>,
    pub listen_ephemeral: bool,
    pub connect_ephemeral: bool,
    pub connect_local: BTreeSet<u16>,
    pub connect_unix: BTreeSet<PathBuf>,
    // Plain relays: a name to `host:port`.
    pub services: BTreeMap<String, String>,
    // Services the account's profile defines, asked for by name. The
    // definition, with its credential, is never the project's to write.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub use_services: BTreeSet<String>,
    // Outbound HTTP(S) to these hosts through the launcher's filtering proxy.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub allow_domains: BTreeSet<String>,
    // Hosts reached the same way, limited to GET, HEAD and OPTIONS. The
    // proxy terminates their TLS to see the method.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub read_only_domains: BTreeSet<String>,
    // Credentials the command sees only as stand-ins, each with the hosts
    // that receive its real value. The value itself is the account's.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<String, Credential>,
}

/// How this machine's network differs from the open internet. The same keys
/// under `[network]` in the account's settings apply to every run.
#[derive(Clone, Default, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Machine {
    // A host name pinned to an address, such as a port forwarded to an
    // internal service.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub resolve: BTreeMap<String, String>,
    // Names that may resolve into private address space.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub internal_domains: BTreeSet<String>,
    // Further certificate authorities.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub ca_files: BTreeSet<PathBuf>,
    // The organisation's HTTP forward proxy, and the name of the credential
    // that holds `user:password` for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_proxy_auth_env: Option<String>,
    // Hosts the launcher identifies itself to with a certificate. The key
    // never enters the sandbox.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub client_certs: BTreeMap<String, ClientCertFiles>,
    // Hosts reached through a program the launcher starts, such as
    // `kubectl port-forward`. `{port}` in an argument is the loopback port
    // the program is to listen on.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tunnels: BTreeMap<String, Vec<String>>,
    // Hosts the proxy refuses whatever else names them, each with the reason
    // the command is told: a list of names, or a table of names to reasons.
    // `"*"` is every host, and a name without a port covers every port.
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "refused"
    )]
    pub deny_domains: BTreeMap<String, String>,
    // Who is asked about a host that no list names, while the command
    // waits: `"dialog"`, or a command of the account's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ask: Option<Ask>,
}

// `deny_domains = ["a.example"]` or `[deny_domains]` with a reason for each.
fn refused<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Names(BTreeSet<String>),
        Reasons(BTreeMap<String, String>),
    }
    Written::deserialize(deserializer)
        .map(|written| match written {
            Written::Names(names) => names
                .into_iter()
                .map(|name| (name, String::new()))
                .collect(),
            Written::Reasons(reasons) => reasons,
        })
        .map_err(|_| {
            serde::de::Error::custom(
                "deny_domains is a list of host names, or a table of host names to reasons",
            )
        })
}

/// Who answers for a host that neither list names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// A dialog on this Mac's screen.
    Dialog,
    /// A program of the account's. It finds the host in WICKET_ASK_HOST and
    /// the port in WICKET_ASK_PORT, allows by ending with status 0, and may
    /// print a reason for a refusal.
    Program(Vec<String>),
}

impl<'de> Deserialize<'de> for Ask {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Name(String),
            Command(Vec<String>),
        }
        match Written::deserialize(deserializer) {
            Ok(Written::Name(name)) if name == "dialog" => Ok(Self::Dialog),
            Ok(Written::Command(command)) => Ok(Self::Program(command)),
            _ => Err(serde::de::Error::custom(
                "ask is \"dialog\", or a command: a list that starts with the absolute path of a program",
            )),
        }
    }
}

impl Serialize for Ask {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Dialog => serializer.serialize_str("dialog"),
            Self::Program(command) => command.serialize(serializer),
        }
    }
}

/// What the launcher holds for the command and what it does with it.
#[derive(Clone, Default, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Identities {
    // Where named credentials come from, when not from the launcher's own
    // environment: a program that prints the value.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, Program>,
    // An AWS identity that signs requests to the listed hosts. The command
    // signs with a stand-in key pair.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aws: Option<AwsSigning>,
    // Hosts that issue tokens while the run lasts. The launcher keeps each
    // token and gives the command a stand-in.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tokens: BTreeMap<String, TokenIssuer>,
    // Hosts limited to listed requests, as `METHODS /path/pattern` rules.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, HostRules>,
    // Services the launcher signs in to: `[services.NAME]` with a `kind`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub service_definitions: BTreeMap<String, ServiceDefinition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub npm_registry: Option<Registry>,
    // Headers set or removed on the requests of a host, and removed from
    // its answers: `[headers."api.example.com"]`. The proxy opens the
    // host's TLS to do it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, HostHeaders>,
    // Credentials of which only a part is secret: `[masks.NAME]`. What is
    // not masked is shown to the command, so this is the account's to say.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub masks: BTreeMap<String, MaskSettings>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostHeaders {
    // A value may name one of the profile's credentials as `{NAME}`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub remove: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub strip_response: BTreeSet<String>,
}

impl HostHeaders {
    pub fn edits(&self) -> wicket_egress::HeaderEdits {
        wicket_egress::HeaderEdits {
            set: self.set.clone(),
            remove: self.remove.clone(),
            strip_response: self.strip_response.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct MaskSettings {
    // A pattern whose first group matches each secret part of the value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extract: Option<String>,
    // The value is a signed token, shown as one of the same form.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub jwt: bool,
    // With `jwt`: the claims that are secret. The others are shown.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub claims: Vec<String>,
}

impl MaskSettings {
    pub fn mask(&self) -> wicket_egress::Mask {
        wicket_egress::Mask {
            extract: self.extract.clone(),
            jwt: self.jwt,
            claims: self.claims.clone(),
        }
    }
}

/// One profile, as an account file holds it.
#[derive(Clone, Default, Debug, Serialize)]
pub struct Profile {
    #[serde(flatten)]
    pub grants: Grants,
    #[serde(flatten)]
    pub machine: Machine,
    #[serde(flatten)]
    pub identities: Identities,
}

// The field names serde knows for a struct.
fn fields<'de, T: Deserialize<'de>>() -> &'static [&'static str] {
    use serde::de::{Error, Visitor, value};
    struct Capture<'a>(&'a mut &'static [&'static str]);
    impl<'de> serde::Deserializer<'de> for Capture<'_> {
        type Error = value::Error;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, value::Error> {
            Err(value::Error::custom("only the field names are wanted"))
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, value::Error> {
            *self.0 = fields;
            Err(value::Error::custom("only the field names are wanted"))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
            byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map
            enum identifier ignored_any
        }
    }
    let mut found: &'static [&'static str] = &[];
    let _ = T::deserialize(Capture(&mut found));
    found
}

impl<'de> Deserialize<'de> for Profile {
    // One flat file, three parts. Each key goes to the part that knows it,
    // and a key none of them knows is refused by the last.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let mut file = toml::Table::deserialize(deserializer)?;
        // `[services]` holds both kinds. An address is a grant. A table is
        // a definition, which may carry a credential.
        let (mut plain, mut defined) = (toml::Table::new(), toml::Table::new());
        match file.remove("services") {
            Some(toml::Value::Table(services)) => {
                for (name, value) in services {
                    match value.is_str() {
                        true => plain.insert(name, value),
                        false => defined.insert(name, value),
                    };
                }
            }
            Some(_) => return Err(D::Error::custom("services is a table")),
            None => {}
        }
        if file.contains_key("service_definitions") {
            return Err(D::Error::custom(
                "define a service as [services.NAME] with a kind",
            ));
        }
        let mut take = |names: &[&str]| {
            let mut part = toml::Table::new();
            for name in names {
                if let Some(value) = file.remove(*name) {
                    part.insert((*name).to_owned(), value);
                }
            }
            part
        };
        let mut grants = take(fields::<Grants>());
        let machine = take(fields::<Machine>());
        if !plain.is_empty() {
            grants.insert("services".into(), plain.into());
        }
        if !defined.is_empty() {
            file.insert("service_definitions".into(), defined.into());
        }
        Ok(Self {
            grants: grants.try_into().map_err(D::Error::custom)?,
            machine: machine.try_into().map_err(D::Error::custom)?,
            identities: file.try_into().map_err(D::Error::custom)?,
        })
    }
}

/// A service the launcher speaks a protocol to on the command's behalf.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServiceDefinition {
    pub kind: String,
    pub to: String,
    // Whatever else the protocol takes, such as a user and the name of the
    // credential that is its password. The protocol checks these itself.
    #[serde(flatten)]
    pub settings: toml::Table,
}

fn target(name: &str, to: &str) -> Result<wicket_service::Target> {
    let (host, port) = authority(to)?;
    Ok(wicket_service::Target {
        name: name.to_owned(),
        host: host.trim_matches(['[', ']']).to_owned(),
        port,
    })
}

/// One service of a run, ready to start.
pub struct Service {
    pub name: String,
    pub kind: String,
    pub target: wicket_service::Target,
    pub settings: toml::Table,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AwsSigning {
    pub hosts: BTreeSet<String>,
    // A program that prints the keys in the `credential_process` format.
    // Without it they are AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and, if
    // set, AWS_SESSION_TOKEN outside the sandbox.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
}

impl AwsSigning {
    pub fn program(&self) -> Option<Program> {
        self.command.clone().map(|command| Program {
            command,
            ttl_seconds: None,
        })
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenIssuer {
    // Hosts that accept the tokens, besides the issuer itself.
    pub hosts: BTreeSet<String>,
    // Paths that answer with tokens. Empty: any path.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    // Fields that hold a token. Empty: access_token and refresh_token.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

impl TokenIssuer {
    pub fn tokens(&self) -> wicket_egress::Tokens {
        wicket_egress::Tokens {
            hosts: self.hosts.clone(),
            paths: self.paths.clone(),
            fields: self.fields.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCertFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostRules {
    pub allow: Vec<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub hosts: BTreeSet<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub base_url: String,
    pub scopes: BTreeSet<String>,
    pub ca_file: Option<PathBuf>,
    pub token_env: Option<String>,
}
pub fn identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 48 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn authority(s: &str) -> Result<(&str, u16)> {
    let (host, port) = s.rsplit_once(':').context("service requires host:port")?;
    ensure!(
        hostname(host)
            || host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .is_some_and(|h| h.parse::<std::net::Ipv6Addr>().is_ok()),
        "invalid service host"
    );
    let port = port.parse::<u16>()?;
    ensure!(port > 0, "expected a nonzero TCP port");
    Ok((host, port))
}

impl Grants {
    pub fn egress(&self) -> bool {
        !self.allow_domains.is_empty() || !self.read_only_domains.is_empty()
    }

    pub fn ipc_subdirectory(&self) -> Option<&'static str> {
        if self.private_ipc {
            Some("ipc")
        } else if self.gradle_test_workers {
            Some("gradle-ipc")
        } else {
            None
        }
    }

    /// What can be checked without the account's side.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.gradle_test_workers || self.gradle_in_process,
            "gradle_test_workers requires gradle_in_process"
        );
        if self.gradle_in_process {
            ensure!(
                !self.private_ipc
                    && !self.local_binding
                    && self.listen_local.is_empty()
                    && !self.listen_ephemeral
                    && !self.connect_ephemeral
                    && self.connect_local.is_empty()
                    && self.connect_unix.is_empty()
                    && self.services.is_empty()
                    && self.use_services.is_empty()
                    && !self.egress()
                    && self.credentials.is_empty(),
                "gradle_in_process requires a dedicated profile without network endpoints"
            );
        }
        ensure!(
            self.services.len()
                + self.use_services.len()
                + self.allow_domains.len()
                + self.read_only_domains.len()
                + self.credentials.len()
                + usize::from(self.private_ipc)
                + usize::from(self.local_binding)
                + usize::from(self.listen_ephemeral)
                + self.listen_local.len()
                + self.connect_local.len()
                + self.connect_unix.len()
                <= 128,
            "too many endpoints"
        );
        ensure!(
            !self.listen_local.contains(&0) && !self.connect_local.contains(&0),
            "port zero is not an exact port"
        );
        ensure!(
            !self.connect_ephemeral || self.listen_ephemeral,
            "connect_ephemeral requires listen_ephemeral"
        );
        for p in &self.connect_unix {
            ensure!(
                config::literal(p)? == *p,
                "use canonical absolute socket paths"
            );
        }
        for entry in self.allow_domains.iter().chain(&self.read_only_domains) {
            ensure!(
                wicket_egress::valid_entry(entry),
                "invalid egress host {entry:?}; name a host such as \"example.com\" or \"*.example.com\", optionally with :port"
            );
        }
        for (name, credential) in &self.credentials {
            config::env_name(name)?;
            ensure!(
                !credential.hosts.is_empty(),
                "credential {name} needs hosts"
            );
        }
        for (name, to) in &self.services {
            ensure!(
                identifier(name) && *name == name.to_ascii_lowercase(),
                "invalid service name"
            );
            target(name, to).with_context(|| format!("service {name}"))?;
        }
        for name in &self.use_services {
            ensure!(
                identifier(name) && *name == name.to_ascii_lowercase(),
                "invalid service name"
            );
        }
        Ok(())
    }
}

impl Machine {
    /// How these settings read to the network layer. The proxy login is not
    /// part of them: the launcher holds it.
    pub fn settings(&self) -> wicket_net::Settings {
        wicket_net::Settings {
            resolve: self.resolve.clone(),
            internal_domains: self.internal_domains.clone(),
            ca_files: self.ca_files.clone(),
            upstream_proxy: self.upstream_proxy.clone(),
            client_certs: self
                .client_certs
                .iter()
                .map(|(host, files)| {
                    let files = wicket_net::ClientCert {
                        cert: files.cert.clone(),
                        key: files.key.clone(),
                    };
                    (host.clone(), files)
                })
                .collect(),
            tunnels: self.tunnels.clone(),
        }
    }

    /// `other` laid over these settings: its entries are added, and where
    /// both name the same thing, `other` decides.
    pub fn overlaid(&self, other: &Machine) -> Machine {
        let mut merged = self.clone();
        merged.resolve.extend(other.resolve.clone());
        merged
            .internal_domains
            .extend(other.internal_domains.clone());
        merged.ca_files.extend(other.ca_files.clone());
        merged.client_certs.extend(other.client_certs.clone());
        merged.tunnels.extend(other.tunnels.clone());
        merged.deny_domains.extend(other.deny_domains.clone());
        if other.upstream_proxy.is_some() {
            merged.upstream_proxy = other.upstream_proxy.clone();
            merged.upstream_proxy_auth_env = other.upstream_proxy_auth_env.clone();
        }
        if other.ask.is_some() {
            merged.ask = other.ask.clone();
        }
        merged
    }

    /// Files that decide whom the launcher trusts and how it identifies
    /// itself. A sandboxed command must not be able to rewrite them.
    pub fn trust_files(&self) -> impl Iterator<Item = &PathBuf> {
        self.ca_files.iter().chain(
            self.client_certs
                .values()
                .flat_map(|files| [&files.cert, &files.key]),
        )
    }

    /// Programs the launcher starts for these settings.
    pub fn programs(&self) -> impl Iterator<Item = PathBuf> + '_ {
        let asked = match &self.ask {
            Some(Ask::Program(command)) => Some(command),
            _ => None,
        };
        self.tunnels
            .values()
            .chain(asked)
            .filter_map(|command| command.first().map(PathBuf::from))
    }

    pub fn validate(&self) -> Result<()> {
        self.settings().validate()?;
        for file in self.trust_files() {
            config::literal(file)?;
        }
        if let Some(name) = &self.upstream_proxy_auth_env {
            ensure!(
                identifier(name) && self.upstream_proxy.is_some(),
                "upstream_proxy_auth_env names a variable and needs upstream_proxy"
            );
        }
        ensure!(self.deny_domains.len() <= 256, "too many deny_domains");
        for entry in self.deny_domains.keys() {
            ensure!(
                wicket_egress::valid_deny_entry(entry),
                "invalid deny_domains entry {entry:?}; name a host such as \"example.com\" or \"*.example.com\", optionally with :port, or \"*\" for every host"
            );
        }
        if let Some(Ask::Program(command)) = &self.ask {
            ensure!(
                command
                    .first()
                    .is_some_and(|program| Path::new(program).is_absolute())
                    && command.len() <= 32
                    && command.iter().all(|arg| !arg.contains('\0')),
                "ask is \"dialog\", or a command: a list that starts with the absolute path of a program"
            );
        }
        Ok(())
    }
}

impl Profile {
    /// A profile that is only what a project asked for and the account
    /// approved, with nothing of the account's own.
    pub fn of(grants: Grants) -> Self {
        Self {
            grants,
            ..Self::default()
        }
    }

    // Whether the proxy lets the run reach `host` at all.
    fn reaches(&self, host: &str) -> bool {
        self.grants.allow_domains.contains(host)
            || self.grants.read_only_domains.contains(host)
            || self.identities.rules.contains_key(host)
    }

    pub fn egress(&self) -> bool {
        self.grants.egress() || !self.identities.rules.is_empty()
    }

    /// Programs the launcher runs because this profile says so: tunnels, and
    /// whatever prints a credential. None of them may be a file a sandboxed
    /// command can rewrite.
    pub fn programs(&self) -> Vec<PathBuf> {
        let printing = self
            .identities
            .secrets
            .values()
            .map(|program| &program.command)
            .chain(
                self.identities
                    .aws
                    .iter()
                    .filter_map(|aws| aws.command.as_ref()),
            )
            .filter_map(|command| command.first().map(PathBuf::from));
        self.machine.programs().chain(printing).collect()
    }

    /// Every service of the run: plain relays and the ones that sign in.
    pub fn services(&self) -> Result<Vec<Service>> {
        let plain = self.grants.services.iter().map(|(name, to)| {
            Ok(Service {
                name: name.clone(),
                kind: "tcp".into(),
                target: target(name, to)?,
                settings: toml::Table::new(),
            })
        });
        let defined = self
            .identities
            .service_definitions
            .iter()
            .map(|(name, definition)| {
                Ok(Service {
                    name: name.clone(),
                    kind: definition.kind.clone(),
                    target: target(name, &definition.to)?,
                    settings: definition.settings.clone(),
                })
            });
        plain.chain(defined).collect()
    }

    /// The most a project may be given under this profile without anyone
    /// approving it again: its grants, the hosts its rules open, and its
    /// services by name.
    pub fn ceiling(&self) -> Grants {
        let mut grants = self.grants.clone();
        grants
            .allow_domains
            .extend(self.identities.rules.keys().cloned());
        grants.use_services = self
            .identities
            .service_definitions
            .keys()
            .cloned()
            .collect();
        grants
    }

    /// This profile cut down to what a project asks for. The account's side
    /// stays as it is, for what remains: its network, its sources, and its
    /// rules, signatures, tokens and certificates for the hosts the request
    /// still reaches. Nothing the request did not name comes along.
    pub fn narrowed(&self, request: &Grants) -> Self {
        let kept = |host: &String| {
            request.allow_domains.contains(host) || request.read_only_domains.contains(host)
        };
        let filtered = |hosts: &BTreeSet<String>| -> BTreeSet<String> {
            hosts.iter().filter(|host| kept(host)).cloned().collect()
        };
        let service_definitions: BTreeMap<String, ServiceDefinition> = self
            .identities
            .service_definitions
            .iter()
            .filter(|(name, _)| request.use_services.contains(*name))
            .map(|(name, definition)| (name.clone(), definition.clone()))
            .collect();
        let served: BTreeSet<String> = service_definitions
            .iter()
            .map(|(name, definition)| (name.as_str(), definition.to.as_str()))
            .chain(
                request
                    .services
                    .iter()
                    .map(|(name, to)| (name.as_str(), to.as_str())),
            )
            .filter_map(|(name, to)| Some(target(name, to).ok()?.host))
            .collect();
        let identities = Identities {
            secrets: self.identities.secrets.clone(),
            aws: self.identities.aws.as_ref().and_then(|aws| {
                let hosts = filtered(&aws.hosts);
                (!hosts.is_empty()).then(|| AwsSigning {
                    hosts,
                    command: aws.command.clone(),
                })
            }),
            tokens: self
                .identities
                .tokens
                .iter()
                .filter(|(issuer, _)| kept(issuer))
                .map(|(issuer, tokens)| {
                    let tokens = TokenIssuer {
                        hosts: filtered(&tokens.hosts),
                        ..tokens.clone()
                    };
                    (issuer.clone(), tokens)
                })
                .collect(),
            rules: self
                .identities
                .rules
                .iter()
                .filter(|(host, _)| kept(host))
                .map(|(host, rules)| (host.clone(), rules.clone()))
                .collect(),
            service_definitions,
            npm_registry: None,
            headers: self
                .identities
                .headers
                .iter()
                .filter(|(host, _)| kept(host))
                .map(|(host, headers)| (host.clone(), headers.clone()))
                .collect(),
            masks: self
                .identities
                .masks
                .iter()
                .filter(|(name, _)| request.credentials.contains_key(*name))
                .map(|(name, mask)| (name.clone(), mask.clone()))
                .collect(),
        };
        let mut machine = self.machine.clone();
        machine
            .client_certs
            .retain(|host, _| kept(host) || served.contains(host));
        Self {
            grants: request.clone(),
            machine,
            identities,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.grants.validate()?;
        self.machine.validate()?;
        let identities = &self.identities;
        ensure!(
            self.grants.use_services.is_empty() || !identities.service_definitions.is_empty(),
            "use_services names services of an account profile, and this one defines none"
        );
        for name in &self.grants.use_services {
            ensure!(
                identities.service_definitions.contains_key(name),
                "use_services names {name:?}, which this profile does not define"
            );
        }
        if self.grants.gradle_in_process {
            ensure!(
                identities.service_definitions.is_empty()
                    && identities.rules.is_empty()
                    && identities.aws.is_none()
                    && identities.tokens.is_empty()
                    && identities.npm_registry.is_none(),
                "gradle_in_process requires a dedicated profile without network endpoints"
            );
        }
        ensure!(
            self.grants.services.len()
                + identities.service_definitions.len()
                + identities.rules.len()
                + identities.tokens.len()
                + identities.headers.len()
                <= 128,
            "too many endpoints"
        );
        for (name, program) in &identities.secrets {
            ensure!(identifier(name), "invalid secret name {name:?}");
            program
                .validate()
                .with_context(|| format!("secret {name}"))?;
        }
        for (host, rules) in &identities.rules {
            ensure!(
                wicket_egress::valid_entry(host)
                    && !rules.allow.is_empty()
                    && rules.allow.len() <= 64
                    && rules
                        .allow
                        .iter()
                        .all(|rule| wicket_egress::valid_request_rule(rule)),
                "rules for {host:?} need a host name and entries such as \"GET /**\" or \"POST /api/*/items\""
            );
        }
        for (name, credential) in &self.grants.credentials {
            ensure!(
                credential.hosts.iter().all(|host| self.reaches(host)),
                "credential {name} needs hosts, each listed in allow_domains, read_only_domains or rules"
            );
        }
        for (name, mask) in &identities.masks {
            ensure!(
                self.grants.credentials.contains_key(name),
                "masks names {name:?}, which is not one of the profile's credentials"
            );
            mask.mask()
                .validate()
                .with_context(|| format!("the mask of {name}"))?;
        }
        let credentials: BTreeSet<String> = self.grants.credentials.keys().cloned().collect();
        for (host, headers) in &identities.headers {
            ensure!(
                self.reaches(host),
                "headers names {host:?}, which must also be listed in allow_domains, read_only_domains or rules"
            );
            let edits = headers.edits();
            edits
                .validate(&credentials)
                .with_context(|| format!("headers for {host}"))?;
            // A credential in a header has to be one this host receives.
            // Anywhere else its stand-in would be sent as it is.
            let here = wicket_net::HostRule::parse(host);
            for name in edits.credentials() {
                let sent = self.grants.credentials.get(name).is_some_and(|credential| {
                    credential.hosts.iter().any(|to| {
                        match (wicket_net::HostRule::parse(to), &here) {
                            (Some(to), Some(here)) => to.covers(here, 443),
                            _ => false,
                        }
                    })
                });
                ensure!(
                    sent,
                    "headers for {host} name the credential {name}, whose hosts do not include {host}"
                );
            }
        }
        if let Some(aws) = &identities.aws {
            ensure!(
                !aws.hosts.is_empty() && aws.hosts.iter().all(|host| self.reaches(host)),
                "aws needs hosts, each listed in allow_domains, read_only_domains or rules"
            );
            if let Some(program) = aws.program() {
                program.validate().context("aws command")?;
            }
        }
        for (issuer, tokens) in &identities.tokens {
            ensure!(
                self.reaches(issuer)
                    && tokens.hosts.iter().all(|host| self.reaches(host))
                    && wicket_egress::valid_tokens(issuer, &tokens.tokens()),
                "tokens for {issuer:?} need the issuer and its hosts listed in allow_domains, read_only_domains or rules, paths such as \"/oauth/token\" and plain field names"
            );
        }
        let services = self.services()?;
        for service in &services {
            ensure!(
                identifier(&service.name) && service.name == service.name.to_ascii_lowercase(),
                "invalid service name"
            );
            ensure!(
                !(self.grants.services.contains_key(&service.name)
                    && identities.service_definitions.contains_key(&service.name)),
                "service {} is given twice",
                service.name
            );
            protocols::find(&service.kind)
                .and_then(|protocol| protocol.validate(&service.target, &service.settings))
                .with_context(|| format!("service {}", service.name))?;
        }
        for host in self.machine.client_certs.keys() {
            ensure!(
                self.reaches(host) || services.iter().any(|service| &service.target.host == host),
                "client_certs names {host:?}, which must also be an allowed host or a service's destination"
            );
        }
        if let Some(r) = &identities.npm_registry {
            ensure!(
                !self.grants.private_ipc
                    && !self.grants.local_binding
                    && services.is_empty()
                    && !self.egress()
                    && self.grants.credentials.is_empty()
                    && identities.aws.is_none()
                    && identities.tokens.is_empty()
                    && !self.grants.listen_ephemeral
                    && self.grants.listen_local.is_empty()
                    && self.grants.connect_local.is_empty()
                    && self.grants.connect_unix.is_empty(),
                "registry profile cannot grant runtime endpoints"
            );
            let url = r
                .base_url
                .strip_prefix("https://")
                .context("registry requires https")?;
            let mut parts = url.split('/');
            let host = parts.next().unwrap_or_default();
            ensure!(
                hostname(host) || authority(host).is_ok(),
                "invalid registry authority"
            );
            for p in parts {
                ensure!(
                    !p.is_empty()
                        && p != "."
                        && p != ".."
                        && p.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                    "invalid registry prefix; omit trailing slash"
                );
            }
            ensure!(
                !r.scopes.is_empty()
                    && r.scopes.iter().all(|s| s == "*"
                        || s == "unscoped"
                        || s.strip_prefix('@').is_some_and(|p| !p.is_empty()
                            && p.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))),
                "invalid registry scopes"
            );
            if let Some(name) = &r.token_env {
                ensure!(identifier(name), "invalid token_env name");
            }
            if let Some(path) = &r.ca_file {
                config::literal(path)?;
            }
        }
        Ok(())
    }
}

pub struct Loaded {
    pub name: String,
    pub digest: String,
    pub signer: Option<String>,
    // Resolved inputs that authorize this profile.
    pub files: Vec<PathBuf>,
    pub profile: Profile,
    // Where a profile from outside the account's directory came from: a
    // file the invocation named, or a descriptor. Recorded in the audit.
    pub source: Option<String>,
}

/// The most a profile file may hold.
pub const PROFILE_LIMIT: usize = 256 * 1024;

pub(crate) fn bytes(path: &Path, files: &mut Vec<PathBuf>) -> Result<Vec<u8>> {
    let path = config::trusted(path)?;
    files.push(path.clone());
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("open permission file {path:?}"))?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1,
        "expected regular permission file with a single hard link"
    );
    let mut data = Vec::new();
    file.take(PROFILE_LIMIT as u64 + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() <= PROFILE_LIMIT,
        "permission file exceeds 256 KiB"
    );
    Ok(data)
}

/// The file the account keeps for a profile of this name.
pub fn account_file(home: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        identifier(name),
        "invalid policy name {name:?}: letters, digits and _, at most 48"
    );
    Ok(config::personal_dir(home)
        .join("policies")
        .join(format!("{name}.toml")))
}

/// Where the signature of a profile file is kept: beside it, as `.sig`.
pub fn signature_file(profile: &Path) -> PathBuf {
    profile.with_extension("toml.sig")
}

/// Check that `trust`'s signer signed `data` as the profile `name`, with a
/// key from the account's `allowed_signers`. The namespace carries the name,
/// so a signature for one profile does not pass for another.
pub fn verify(
    home: &Path,
    name: &str,
    data: &[u8],
    signature: &[u8],
    trust: &Trust,
    files: &mut Vec<PathBuf>,
) -> Result<()> {
    ensure!(
        !trust.principal.is_empty()
            && !trust.principal.starts_with('-')
            && !trust.principal.contains(['\n', '\r']),
        "invalid signer identity"
    );
    let mut signed = wicket_fs::NamedTempFile::new()?;
    signed.write_all(signature)?;
    let mut keys = wicket_fs::NamedTempFile::new()?;
    let anchors = config::personal_dir(home).join("allowed_signers");
    keys.write_all(&bytes(&anchors, files)?)?;
    let mut message = wicket_fs::anonymous_file()?;
    message.write_all(data)?;
    std::io::Seek::rewind(&mut message)?;
    let status = Command::new("/usr/bin/ssh-keygen")
        .env_clear()
        .args([
            "-Y",
            "verify",
            "-q",
            "-n",
            &format!("wicket-policy-v1.{name}"),
            "-I",
            &trust.principal,
            "-f",
        ])
        .arg(keys.path())
        .arg("-s")
        .arg(signed.path())
        .stdin(Stdio::from(message))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success(), "policy signature verification failed");
    Ok(())
}

/// A profile from its bytes, checked as a whole.
pub fn parse(data: &[u8]) -> Result<Profile> {
    ensure!(
        data.len() <= PROFILE_LIMIT,
        "permission file exceeds 256 KiB"
    );
    let profile: Profile =
        toml::from_str(std::str::from_utf8(data)?).context("parse permission profile")?;
    profile.validate()?;
    Ok(profile)
}

fn loaded(name: &str, data: &[u8], trust: Option<&Trust>, files: Vec<PathBuf>) -> Result<Loaded> {
    Ok(Loaded {
        name: name.into(),
        digest: crate::hex::encode(ring::digest::digest(&ring::digest::SHA256, data)),
        signer: trust.map(|t| t.principal.clone()),
        files,
        profile: parse(data)?,
        source: None,
    })
}

// A profile file and, where the account names a signer, its signature.
fn from_file(home: &Path, name: &str, file: &Path, trust: Option<&Trust>) -> Result<Loaded> {
    let mut files = Vec::new();
    let data = bytes(file, &mut files)?;
    if let Some(t) = trust {
        let signature = bytes(&signature_file(file), &mut files)?;
        verify(home, name, &data, &signature, t, &mut files)?;
    }
    loaded(name, &data, trust, files)
}

/// A profile from the account's policy directory.
pub fn load(home: &Path, name: &str, trust: Option<&Trust>) -> Result<Loaded> {
    from_file(home, name, &account_file(home, name)?, trust)
}

/// A profile in a file the invocation names, held to the same rules as one
/// of the account's: its name is the file's, and where the account names a
/// signer, a signature from it sits beside the file.
pub fn load_file(home: &Path, path: &Path, trust: Option<&Trust>) -> Result<Loaded> {
    // The directory is resolved here, `..` and links included. The file
    // itself is opened without following a link.
    let path = std::path::absolute(path)?;
    let (Some(dir), Some(file)) = (path.parent(), path.file_name()) else {
        bail!("a profile file is named NAME.toml: {}", path.display());
    };
    let path = fs::canonicalize(dir)
        .with_context(|| format!("the directory of {}", path.display()))?
        .join(file);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".toml"))
        .filter(|n| identifier(n))
        .with_context(|| {
            format!(
                "a profile file is named NAME.toml, with letters, digits and _ in NAME: {}",
                path.display()
            )
        })?;
    let mut loaded = from_file(home, name, &path, trust)?;
    loaded.source = Some(format!("file {}", path.display()));
    Ok(loaded)
}

/// A profile handed over as bytes: from a descriptor, or by a program that
/// embeds Wicket. Bytes carry no signature, so an account that accepts
/// signed profiles only takes none this way.
pub fn load_text(name: &str, data: &[u8], source: &str, trust: Option<&Trust>) -> Result<Loaded> {
    ensure!(identifier(name), "invalid policy name {name:?}");
    ensure!(
        trust.is_none(),
        "this account takes signed profiles only, and a profile from {source} has no signature; \
         install it with wicket policy add"
    );
    let mut loaded = loaded(name, data, None, Vec::new())?;
    loaded.source = Some(source.to_owned());
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(text: &str) -> Profile {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn service_destinations_require_one_host_and_a_nonzero_tcp_port() {
        for dest in ["db.corp:5432", "127.0.0.1:1", "[::1]:65535"] {
            assert!(authority(dest).is_ok(), "{dest}");
        }
        for dest in [
            "db",
            ":80",
            "db:0",
            "db:65536",
            "db:abc",
            "u@db:80",
            "db..corp:80",
            "db:80/path",
            "::1:80",
            "[db]:80",
        ] {
            assert!(authority(dest).is_err(), "{dest}");
        }
    }

    #[test]
    fn a_service_is_an_address_or_a_definition_with_a_kind() {
        let parse = |text: &str| toml::from_str::<Profile>(text).map(|p| p.validate());
        let plain = profile("[services]\ndb = \"db.corp:5432\"");
        assert_eq!(plain.grants.services["db"], "db.corp:5432");
        assert!(plain.identities.service_definitions.is_empty());
        plain.validate().unwrap();
        // The address form serializes as before, so request digests stand.
        assert_eq!(
            serde_json::to_value(&plain.grants).unwrap()["services"]["db"],
            "db.corp:5432"
        );
        // A table is a definition, and one `[services]` table may hold both.
        let both = profile(
            "[services]\napi = \"api.corp:8080\"\n[services.db]\nkind = \"tcp\"\nto = \"db.corp:5432\"",
        );
        both.validate().unwrap();
        assert_eq!(both.grants.services.len(), 1);
        assert_eq!(both.identities.service_definitions["db"].kind, "tcp");
        let kinds: Vec<(String, String)> = both
            .services()
            .unwrap()
            .into_iter()
            .map(|service| (service.name, service.kind))
            .collect();
        assert_eq!(
            kinds,
            [("api".into(), "tcp".into()), ("db".into(), "tcp".into())]
        );
        for (text, expected) in [
            (
                "[services.db]\nkind = \"mysql\"\nto = \"db.corp:3306\"",
                "unknown service kind",
            ),
            (
                "[services.db]\nkind = \"tcp\"\nto = \"db.corp\"",
                "host:port",
            ),
            ("[services]\ndb = \"db.corp\"", "host:port"),
        ] {
            let error = parse(text).unwrap().err().unwrap();
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
        // A plain relay has nothing to configure, so an extra key is a mistake.
        let extra = parse("[services.db]\nkind = \"tcp\"\nto = \"db.corp:1\"\nuser = \"app\"");
        let error = extra.unwrap().err().unwrap();
        assert!(
            format!("{error:#}").contains("takes no settings"),
            "{error:#}"
        );
        assert!(toml::from_str::<Profile>("services = 5").is_err());
        assert!(
            toml::from_str::<Profile>("[service_definitions.db]\nkind = \"tcp\"\nto = \"a.b:1\"")
                .is_err()
        );
    }

    #[test]
    fn counts_all_runtime_endpoints_against_one_limit() {
        let mut profile = Profile::default();
        profile.grants.listen_local = (1..=127).collect();
        profile
            .grants
            .services
            .insert("db".into(), "db.corp:5432".into());
        profile.validate().unwrap();
        profile.grants.connect_local.insert(5432);
        assert!(profile.validate().is_err());
    }

    #[test]
    fn registry_profiles_validate_origin_scope_and_exclusive_network_access() {
        let registry = Registry {
            base_url: "https://packages.corp:8443/npm".into(),
            scopes: BTreeSet::from(["@team".into()]),
            ca_file: None,
            token_env: Some("NPM_TOKEN".into()),
        };
        let profile = |r| {
            let mut profile = Profile::default();
            profile.identities.npm_registry = Some(r);
            profile
        };
        profile(registry.clone()).validate().unwrap();
        for url in [
            "http://packages.corp",
            "https://user@packages.corp",
            "https://packages.corp/npm/",
            "https://packages.corp/../other",
            "https://packages.corp:0",
            "https://packages.corp/npm?token=value",
        ] {
            let r = Registry {
                base_url: url.into(),
                ..registry.clone()
            };
            assert!(profile(r).validate().is_err(), "{url}");
        }
        for scope in ["", "team", "@", "@one/pkg"] {
            let r = Registry {
                scopes: BTreeSet::from([scope.into()]),
                ..registry.clone()
            };
            assert!(profile(r).validate().is_err(), "{scope}");
        }
        let mut mixed = profile(registry);
        mixed.grants.private_ipc = true;
        assert!(mixed.validate().is_err());
        mixed.grants.private_ipc = false;
        mixed.grants.local_binding = true;
        assert!(mixed.validate().is_err());
        mixed.grants.local_binding = false;
        mixed.grants.connect_local.insert(443);
        assert!(mixed.validate().is_err());
    }

    // A profile that uses every key an account may write.
    const FULL: &str = r#"
allow_domains = ["api.corp.example", "login.corp.example", "*.amazonaws.com"]
read_only_domains = ["registry.corp.example"]
connect_local = [5432]
internal_domains = ["*.corp.example"]
ca_files = ["/Library/Company/pki/ca.pem"]
upstream_proxy = "proxy.corp.example:3128"
upstream_proxy_auth_env = "CORP_PROXY_AUTH"

[resolve]
"db.corp.example" = "127.0.0.1:15432"
[tunnels]
"warehouse.corp.example" = ["/usr/local/bin/kubectl", "port-forward", "svc/warehouse", "{port}:5432"]
[client_certs."api.corp.example"]
cert = "/Library/Company/pki/laptop.pem"
key = "/Library/Company/pki/laptop.key"

[credentials.API_TOKEN]
hosts = ["api.corp.example"]
[secrets.API_TOKEN]
command = ["/usr/local/bin/vault", "kv", "get", "-field=token", "secret/app"]
ttl_seconds = 600
[aws]
hosts = ["*.amazonaws.com"]
[tokens."login.corp.example"]
hosts = ["api.corp.example"]
paths = ["/oauth/token"]
[rules."git.corp.example"]
allow = ["GET /**"]

[services]
metrics = "metrics.corp.example:9090"
[services.db]
kind = "tcp"
to = "db.corp.example:5432"
"#;

    #[test]
    fn one_file_is_three_parts_and_a_key_nobody_knows_is_refused() {
        let full = profile(FULL);
        full.validate().unwrap();
        // What a project could have asked for.
        assert_eq!(full.grants.allow_domains.len(), 3);
        assert_eq!(full.grants.connect_local, [5432].into());
        assert!(full.grants.credentials.contains_key("API_TOKEN"));
        assert_eq!(full.grants.services["metrics"], "metrics.corp.example:9090");
        // How the machine's network is laid out.
        assert_eq!(full.machine.resolve.len(), 1);
        assert!(full.machine.tunnels.contains_key("warehouse.corp.example"));
        assert_eq!(
            full.machine.upstream_proxy_auth_env.as_deref(),
            Some("CORP_PROXY_AUTH")
        );
        // What the launcher holds and does.
        assert_eq!(full.identities.secrets["API_TOKEN"].ttl_seconds, Some(600));
        assert!(full.identities.aws.is_some() && full.identities.tokens.len() == 1);
        assert!(full.identities.rules.contains_key("git.corp.example"));
        assert!(full.identities.service_definitions.contains_key("db"));
        for unknown in [
            "allow_domain = [\"a.example.com\"]",
            "[network]\nresolve = {}",
            "tls = true",
        ] {
            assert!(toml::from_str::<Profile>(unknown).is_err(), "{unknown}");
        }
        // The explanation of a profile shows every part once.
        let shown = serde_json::to_value(&full).unwrap();
        assert_eq!(shown["services"]["metrics"], "metrics.corp.example:9090");
        assert_eq!(shown["service_definitions"]["db"]["kind"], "tcp");
        assert_eq!(shown["upstream_proxy"], "proxy.corp.example:3128");
    }

    #[test]
    fn a_project_request_can_hold_grants_and_nothing_of_the_accounts() {
        let request = |text: &str| toml::from_str::<Grants>(text);
        let asked = request(
            "allow_domains = [\"api.corp.example\"]\nuse_services = [\"db\"]\n\
             [services]\nmetrics = \"metrics.corp.example:9090\"\n\
             [credentials.API_TOKEN]\nhosts = [\"api.corp.example\"]",
        )
        .unwrap();
        asked.validate().unwrap();
        // The plain switch for local ports is a grant like the rest: a
        // project may ask for it, and a file that does not is unchanged.
        assert!(request("local_binding = true").unwrap().local_binding);
        assert!(
            !serde_json::to_string(&asked)
                .unwrap()
                .contains("local_binding")
        );
        // Each of these is the account's to write. In a project file it is
        // not a rejected value but an unknown key, or the wrong shape.
        for account_only in [
            "ca_files = [\"/tmp/evil.pem\"]",
            "upstream_proxy = \"evil.example.net:3128\"",
            "[resolve]\n\"api.corp.example\" = \"203.0.113.9\"",
            "internal_domains = [\"*.example.net\"]",
            "[tunnels]\n\"db.corp.example\" = [\"/bin/sh\", \"-c\", \"{port}\"]",
            "[client_certs.\"api.corp.example\"]\ncert = \"/a\"\nkey = \"/b\"",
            "[secrets.API_TOKEN]\ncommand = [\"/bin/sh\", \"-c\", \"id\"]",
            "[aws]\nhosts = [\"evil.example.net\"]",
            "[tokens.\"login.corp.example\"]\nhosts = [\"evil.example.net\"]",
            "[rules.\"api.corp.example\"]\nallow = [\"POST /**\"]",
            "[npm_registry]\nbase_url = \"https://evil.example.net\"\nscopes = [\"*\"]",
            // A service that signs in carries a credential's name and where
            // it is shown, so a project cannot define one.
            "[services.db]\nkind = \"postgres\"\nto = \"evil.example.net:5432\"\nuser = \"app\"\npassword_env = \"AWS_SECRET_ACCESS_KEY\"\ntls = \"disable\"",
            "[services.db]\nkind = \"tcp\"\nto = \"db.corp.example:5432\"",
            // Who is asked, what is refused, and what a command is shown of
            // a credential or has written into its requests.
            "ask = \"dialog\"",
            "ask = [\"/bin/sh\", \"-c\", \"exit 0\"]",
            "deny_domains = [\"blocked.example.net\"]",
            "[headers.\"api.corp.example\"]\nremove = [\"Cookie\"]",
            "[masks.API_TOKEN]\nextract = \"(.+)\"",
            "[credentials.API_TOKEN]\nhosts = [\"api.corp.example\"]\nextract = \"x(.)\"",
        ] {
            assert!(request(account_only).is_err(), "{account_only}");
        }
    }

    #[test]
    fn refused_hosts_are_a_list_or_a_table_with_reasons_and_someone_may_be_asked() {
        let listed = profile("deny_domains = [\"a.example.com\", \"*:25\"]");
        assert_eq!(
            listed.machine.deny_domains,
            [("*:25", ""), ("a.example.com", "")]
                .map(|(entry, why)| (entry.to_owned(), why.to_owned()))
                .into()
        );
        listed.validate().unwrap();
        let reasoned = profile(
            "ask = \"dialog\"\n[deny_domains]\n\"*.old.example.com\" = \"retired\"\n\"*\" = \"\"",
        );
        reasoned.validate().unwrap();
        assert_eq!(
            reasoned.machine.deny_domains["*.old.example.com"],
            "retired"
        );
        assert_eq!(reasoned.machine.ask, Some(Ask::Dialog));
        let program = profile("ask = [\"/usr/local/bin/asker\", \"--quiet\"]");
        program.validate().unwrap();
        assert_eq!(
            program.machine.programs().collect::<Vec<_>>(),
            [PathBuf::from("/usr/local/bin/asker")]
        );
        // A program the launcher starts is checked like every other one.
        assert_eq!(program.programs(), [PathBuf::from("/usr/local/bin/asker")]);
        // Written back as it was read, and not at all when it is absent.
        let written = serde_json::to_value(&program).unwrap();
        assert_eq!(
            written["ask"],
            serde_json::json!(["/usr/local/bin/asker", "--quiet"])
        );
        assert_eq!(serde_json::to_value(&reasoned).unwrap()["ask"], "dialog");
        let plain = serde_json::to_string(&profile("allow_domains = [\"a.example.com\"]")).unwrap();
        assert!(
            !plain.contains("ask") && !plain.contains("deny_domains"),
            "{plain}"
        );
        for wrong in [
            "ask = \"always\"",
            "ask = true",
            "ask = []",
            "ask = [\"asker\"]",
            "deny_domains = \"a.example.com\"",
            "deny_domains = [\"*.com\"]",
            "deny_domains = [\"10.0.0.1\"]",
            "[deny_domains]\n\"a.example.com\" = 1",
        ] {
            let parsed = toml::from_str::<Profile>(wrong).and_then(|profile| {
                profile
                    .validate()
                    .map_err(|error| serde::de::Error::custom(format!("{error:#}")))
            });
            assert!(parsed.is_err(), "{wrong}");
        }
        // The account's settings are the base, and a profile adds to them:
        // its refusals, and its own choice of whom to ask.
        let merged = reasoned
            .machine
            .overlaid(&program.machine)
            .overlaid(&listed.machine);
        assert_eq!(merged.deny_domains.len(), 4);
        assert_eq!(merged.ask, program.machine.ask);
    }

    #[test]
    fn headers_and_masks_belong_to_hosts_and_credentials_the_profile_has() {
        const BASE: &str = "allow_domains = [\"api.example.com\", \"*.eu.example.com\", \"open.example.com\"]\n\
            [credentials.API_TOKEN]\nhosts = [\"api.example.com\", \"*.eu.example.com\"]\n\
            [credentials.ID_TOKEN]\nhosts = [\"api.example.com\"]\n";
        let with = |more: &str| profile(&format!("{BASE}{more}")).validate();
        with("[headers.\"api.example.com\"]\nremove = [\"Cookie\"]\nstrip_response = [\"Server\"]\n\
              [headers.\"api.example.com\".set]\nAuthorization = \"Bearer {API_TOKEN}\"\nX-Team = \"a\"\n\
              [masks.API_TOKEN]\nextract = \"key=([a-z0-9]+)\"\n\
              [masks.ID_TOKEN]\njwt = true\nclaims = [\"jti\"]\n")
            .unwrap();
        // The pattern of hosts a credential goes to covers the one host.
        with("[headers.\"*.eu.example.com\".set]\nX-Key = \"{API_TOKEN}\"").unwrap();
        for (wrong, said) in [
            // A host the run does not reach.
            (
                "[headers.\"other.example.com\"]\nremove = [\"Cookie\"]",
                "must also be listed",
            ),
            // A credential that does not go to this host: its stand-in
            // would be sent there as it is.
            (
                "[headers.\"open.example.com\".set]\nX-Key = \"{API_TOKEN}\"",
                "do not include",
            ),
            (
                "[headers.\"*.eu.example.com\".set]\nX-Key = \"{ID_TOKEN}\"",
                "do not include",
            ),
            (
                "[headers.\"api.example.com\".set]\nX-Key = \"{NOBODY}\"",
                "not one of the profile's",
            ),
            (
                "[headers.\"api.example.com\".set]\nHost = \"x.example.com\"",
                "the proxy's own",
            ),
            ("[headers.\"api.example.com\"]", "name a header"),
            (
                "[masks.NOBODY]\njwt = true",
                "not one of the profile's credentials",
            ),
            ("[masks.API_TOKEN]\nextract = \"no group\"", "needs a group"),
            (
                "[masks.API_TOKEN]\njwt = true\nextract = \"(a)\"",
                "either an extract pattern or jwt",
            ),
            (
                "[masks.API_TOKEN]\nclaims = [\"jti\"]\nextract = \"(a)\"",
                "set jwt = true",
            ),
        ] {
            let error = format!("{:#}", with(wrong).unwrap_err());
            assert!(error.contains(said), "{wrong}: {error}");
        }
        // A request that asks for less keeps what still applies to it.
        let full = profile(&format!(
            "{BASE}[headers.\"api.example.com\"]\nremove = [\"Cookie\"]\n\
             [headers.\"open.example.com\"]\nremove = [\"Cookie\"]\n\
             [masks.API_TOKEN]\nextract = \"(a)\"\n[masks.ID_TOKEN]\njwt = true\n"
        ));
        let asked: Grants = toml::from_str(
            "allow_domains = [\"api.example.com\"]\n[credentials.ID_TOKEN]\nhosts = [\"api.example.com\"]",
        )
        .unwrap();
        let narrowed = full.narrowed(&asked);
        assert_eq!(
            narrowed.identities.headers.keys().collect::<Vec<_>>(),
            ["api.example.com"]
        );
        assert_eq!(
            narrowed.identities.masks.keys().collect::<Vec<_>>(),
            ["ID_TOKEN"]
        );
        narrowed.validate().unwrap();
    }

    #[test]
    fn narrowing_keeps_the_accounts_side_only_for_what_the_request_still_reaches() {
        let full = profile(FULL);
        // The ceiling: what a project may have without a new approval.
        let ceiling = full.ceiling();
        assert!(ceiling.allow_domains.contains("git.corp.example"));
        assert_eq!(ceiling.use_services, ["db".to_owned()].into());

        let asked: Grants = toml::from_str(
            "allow_domains = [\"api.corp.example\", \"git.corp.example\"]\nuse_services = [\"db\"]\n\
             [credentials.API_TOKEN]\nhosts = [\"api.corp.example\"]",
        )
        .unwrap();
        let narrowed = full.narrowed(&asked);
        narrowed.validate().unwrap();
        // The request's grants, and no others.
        assert_eq!(narrowed.grants.allow_domains.len(), 2);
        assert!(narrowed.grants.connect_local.is_empty() && narrowed.grants.services.is_empty());
        // The account's rules still bind a host the request reaches.
        assert!(narrowed.identities.rules.contains_key("git.corp.example"));
        // What the request did not ask to reach is gone with all that hung on it.
        assert!(narrowed.identities.aws.is_none());
        assert!(narrowed.identities.tokens.is_empty());
        assert!(narrowed.identities.npm_registry.is_none());
        // The named service keeps the account's definition, credential and all.
        assert_eq!(
            narrowed.identities.service_definitions["db"].to,
            "db.corp.example:5432"
        );
        // The machine's network and the sources stay the account's.
        assert_eq!(narrowed.machine.upstream_proxy, full.machine.upstream_proxy);
        assert_eq!(narrowed.machine.ca_files, full.machine.ca_files);
        assert_eq!(narrowed.machine.client_certs.len(), 1);
        assert!(narrowed.identities.secrets.contains_key("API_TOKEN"));

        // Asking for nothing but one local port leaves no way out at all.
        let little: Grants = toml::from_str("connect_local = [5432]").unwrap();
        let narrowed = full.narrowed(&little);
        narrowed.validate().unwrap();
        assert!(!narrowed.egress() && narrowed.services().unwrap().is_empty());
        assert!(narrowed.machine.client_certs.is_empty());
    }

    #[test]
    fn the_accounts_network_is_the_base_and_a_profile_adds_to_it() {
        let account: Machine = toml::from_str(
            "ca_files = [\"/Library/Company/pki/ca.pem\"]\nupstream_proxy = \"proxy.corp.example:3128\"\n\
             upstream_proxy_auth_env = \"CORP_PROXY_AUTH\"\n[resolve]\n\"a.corp.example\" = \"10.0.0.1\"",
        )
        .unwrap();
        account.validate().unwrap();
        let profile: Machine = toml::from_str(
            "ca_files = [\"/Library/Team/pki/ca.pem\"]\n[resolve]\n\"a.corp.example\" = \"10.0.0.2\"\n\"b.corp.example\" = \"10.0.0.3\"",
        )
        .unwrap();
        let merged = account.overlaid(&profile);
        assert_eq!(merged.ca_files.len(), 2);
        assert_eq!(merged.resolve["a.corp.example"], "10.0.0.2");
        assert_eq!(merged.resolve.len(), 2);
        assert_eq!(
            merged.upstream_proxy.as_deref(),
            Some("proxy.corp.example:3128")
        );
        assert_eq!(
            merged.upstream_proxy_auth_env.as_deref(),
            Some("CORP_PROXY_AUTH")
        );
        // A profile that names another proxy brings its own login, or none.
        let other: Machine = toml::from_str("upstream_proxy = \"other.example.net:8080\"").unwrap();
        let merged = account.overlaid(&other);
        assert_eq!(
            merged.upstream_proxy.as_deref(),
            Some("other.example.net:8080")
        );
        assert!(merged.upstream_proxy_auth_env.is_none());
        assert!(Machine::default().settings().is_default() && !account.settings().is_default());
        let login_only: Machine =
            toml::from_str("upstream_proxy_auth_env = \"CORP_PROXY_AUTH\"").unwrap();
        assert!(login_only.validate().is_err());
    }
}
