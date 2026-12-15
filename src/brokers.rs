//! What the launcher does on the network for one run: the proxy and the
//! service endpoints, started and stopped together. They share one runtime,
//! one keyring for their credentials, one view of the network, and one list
//! of what they refused.
use crate::{
    config::Effective,
    permissions::{Profile, protocols},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use wicket_egress::Egress;
use wicket_keyring::Keyring;
use wicket_net::Network;
use wicket_service::Relays;

/// How this run reaches the network, and where its credentials come from.
/// Everything the launcher connects to goes through `network`: the brokers
/// of a run, and the steps that fetch packages before it.
#[derive(Clone)]
pub struct Base {
    pub network: Arc<Network>,
    pub keyring: Arc<Keyring>,
}

impl Base {
    pub fn of(plan: &Effective) -> Result<Self> {
        Self::with(&plan.machine, &plan.secrets)
    }

    pub fn with(
        machine: &crate::permissions::Machine,
        secrets: &BTreeMap<String, crate::permissions::Program>,
    ) -> Result<Self> {
        let keyring = Arc::new(Keyring::new(secrets.clone()));
        let network = Network::new(&machine.settings())?;
        let network = match &machine.upstream_proxy_auth_env {
            Some(name) => {
                let login = keyring
                    .text(name)
                    .context("the login for the upstream proxy")?;
                let shaped = |pair: &str| pair.contains(':') && !pair.contains(['\r', '\n']);
                ensure!(
                    shaped(&login.get()?),
                    "{name} must hold user:password for the upstream proxy"
                );
                // Asked for at each connection, so a renewed login is used
                // at once.
                network.with_proxy_login(Arc::new(move || {
                    let pair = login.get().ok()?;
                    shaped(&pair).then(|| pair.as_ref().clone())
                }))
            }
            None => network,
        };
        Ok(Self {
            network: Arc::new(network),
            keyring,
        })
    }
}

/// What the brokers refused or could not do. Each line is shown at once and
/// kept for the audit record. No line holds a credential.
#[derive(Default)]
pub struct Notes {
    lines: Mutex<Vec<String>>,
    // Where a line is shown, in place of standard error.
    shown: Option<wicket_egress::Report>,
}

/// What decides about a host besides the profile's own lists.
#[derive(Default)]
pub struct Doors {
    /// Hosts refused whatever else names them, with the reasons.
    pub deny: BTreeMap<String, String>,
    /// Asked about a host that no list names.
    pub ask: Option<wicket_egress::Ask>,
    /// Whoever started the run sends lists while it runs, so the proxy
    /// starts even with none.
    pub controlled: bool,
    /// Decides hosts no list names and the requests the proxy reads.
    pub decider: Option<Arc<dyn wicket_egress::Decide>>,
    /// Told each decision of the proxy's.
    pub events: Option<wicket_egress::Events>,
    /// Where the brokers' notes go. Shared with what started before them,
    /// such as the decider's channel.
    pub notes: Arc<Notes>,
}

impl Notes {
    /// Notes shown by `shown` rather than on standard error.
    pub fn shown_by(shown: wicket_egress::Report) -> Self {
        Self {
            lines: Mutex::default(),
            shown: Some(shown),
        }
    }

    pub fn add(&self, line: &str) {
        match &self.shown {
            Some(shown) => shown(line),
            None => eprintln!("wicket: {line}"),
        }
        if let Ok(mut lines) = self.lines.lock() {
            if lines.len() < 512 {
                lines.push(line.to_owned());
            }
        }
    }
}

pub struct Brokers {
    runtime: tokio::runtime::Runtime,
    pub base: Base,
    pub egress: Option<Egress>,
    pub relays: Option<Relays>,
    pub notes: Arc<Notes>,
}

impl Brokers {
    /// Start what `profile` asks for. Credentials are fetched now, so one
    /// that is missing fails the launch and not a request an hour in.
    pub fn start(profile: &Profile, base: Base, doors: Doors, scratch: &Path) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("wicket-broker")
            .enable_all()
            .build()?;
        let notes = doors.notes.clone();
        let services = profile.services()?;
        let relays = if services.is_empty() {
            None
        } else {
            let run = wicket_service::Run {
                network: base.network.clone(),
                keyring: base.keyring.clone(),
            };
            let mut started = Vec::new();
            for service in services {
                let name = service.name.clone();
                let service = protocols::find(&service.kind)?
                    .start(service.target, &service.settings, &run)
                    .with_context(|| format!("service {name}"))?;
                started.push((name, service));
            }
            let sink = notes.clone();
            let report: wicket_service::Report = Arc::new(move |service, reason| {
                sink.add(&format!("service {service}: {reason}"));
            });
            Some(Relays::start_on(runtime.handle(), started, report)?)
        };
        let egress = if profile.egress()
            || doors.ask.is_some()
            || doors.controlled
            || doors.decider.is_some()
        {
            let credentials = profile
                .grants
                .credentials
                .iter()
                .map(|(name, credential)| (name.clone(), credential.hosts.clone()))
                .collect();
            let rules = profile
                .identities
                .rules
                .iter()
                .map(|(host, rules)| (host.clone(), rules.allow.clone()))
                .collect();
            let tokens = profile
                .identities
                .tokens
                .iter()
                .map(|(issuer, tokens)| (issuer.clone(), tokens.tokens()))
                .collect();
            let masks = profile
                .identities
                .masks
                .iter()
                .map(|(name, mask)| (name.clone(), mask.mask()))
                .collect();
            let headers = profile
                .identities
                .headers
                .iter()
                .map(|(host, headers)| (host.clone(), headers.edits()))
                .collect();
            let aws = profile.identities.aws.as_ref();
            let program = aws.and_then(|aws| aws.program());
            let sink = notes.clone();
            Some(Egress::start_on(
                runtime.handle(),
                wicket_egress::Config {
                    allow: &profile.grants.allow_domains,
                    deny: &doors.deny,
                    ask: doors.ask,
                    read_only: &profile.grants.read_only_domains,
                    rules: &rules,
                    credentials: &credentials,
                    masks: &masks,
                    headers: &headers,
                    aws: aws.map(|aws| wicket_egress::Aws {
                        hosts: &aws.hosts,
                        program: program.as_ref(),
                    }),
                    tokens: &tokens,
                    network: base.network.clone(),
                    keyring: &base.keyring,
                    scratch,
                    report: Arc::new(move |line| sink.add(line)),
                    decider: doors.decider,
                    events: doors.events,
                },
            )?)
        } else {
            None
        };
        Ok(Self {
            runtime,
            base,
            egress,
            relays,
            notes,
        })
    }

    /// The socket of each service, by the service's name.
    pub fn service_sockets(&self) -> BTreeMap<String, PathBuf> {
        self.relays
            .as_ref()
            .map(|relays| relays.sockets.clone())
            .unwrap_or_default()
    }

    /// The loopback port of each service that listens on one. A client of
    /// such a port first presents a password made for the run.
    pub fn service_ports(&self) -> BTreeMap<String, u16> {
        self.relays
            .as_ref()
            .map(|relays| relays.ports.clone())
            .unwrap_or_default()
    }

    /// Every Unix socket the command may connect to.
    pub fn sockets(&self) -> BTreeMap<String, PathBuf> {
        let mut sockets = self.service_sockets();
        for socket in self.egress.iter().flat_map(|egress| egress.sockets()) {
            // Not a service name: those have no space.
            let name = socket.file_name().unwrap_or_default().to_string_lossy();
            sockets.insert(format!("tunnel to {name}"), socket.clone());
        }
        sockets
    }

    /// What the brokers ask the command to be told. Never a real credential.
    pub fn environment(&self) -> Vec<OsString> {
        let mut environment = self
            .egress
            .as_ref()
            .map(Egress::environment)
            .unwrap_or_default();
        let services = self.relays.iter().flat_map(|relays| relays.environment());
        for (name, value) in services {
            let mut entry = OsString::from(format!("{name}="));
            entry.push(value);
            environment.push(entry);
        }
        environment
    }

    /// What happened, for the audit record.
    pub fn activity(&self) -> serde_json::Value {
        let services: BTreeMap<String, serde_json::Value> = self
            .relays
            .iter()
            .flat_map(|relays| relays.activity())
            .map(|(name, a)| {
                let counts = serde_json::json!({
                    "accepted": a.accepted, "connected": a.connected, "failed": a.failed,
                });
                (name, counts)
            })
            .collect();
        serde_json::json!({
            "egress": self.egress.as_ref().map(Egress::activity),
            "services": services,
            "notes": self.notes.lines.lock().map(|lines| lines.clone()).unwrap_or_default(),
        })
    }

    pub fn stop(self) {
        if let Some(egress) = self.egress {
            egress.stop();
        }
        if let Some(relays) = self.relays {
            relays.stop();
        }
        self.runtime.shutdown_timeout(Duration::from_secs(1));
    }
}
