//! A request describes an upper bound. Authority comes from a matching external
//! receipt or an account-selected (optionally signed) profile.
use crate::{audit, config, permissions::Grants};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Serialize)]
pub struct Request {
    #[serde(serialize_with = "serialize_path")]
    pub file: PathBuf,
    pub command: String,
    pub permissions: Grants,
    pub sha256: String,
    pub approval: Option<String>,
    pub missing: BTreeSet<String>,
}

fn serialize_path<S: serde::Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    audit::path(path).serialize(serializer)
}

fn capabilities(profile: &Grants) -> BTreeSet<String> {
    let mut values = BTreeSet::new();
    if profile.private_ipc {
        values.insert("private_ipc (per-run Unix sockets)".into());
    }
    if profile.local_binding {
        values.insert(
            "local_binding (listen on any local port, connect to any loopback port)".into(),
        );
    }
    if profile.gradle_test_workers {
        values.insert("gradle_test_workers (per-run Unix sockets)".into());
    }
    if profile.gradle_in_process {
        values.insert("gradle_in_process (reserve IPv4 UDP ports)".into());
    }
    if profile.listen_ephemeral {
        values.insert("listen_ephemeral".into());
    }
    if profile.connect_ephemeral {
        values.insert("connect_ephemeral".into());
    }
    for port in &profile.listen_local {
        values.insert(format!("listen_local {port}"));
    }
    for port in &profile.connect_local {
        values.insert(format!("connect_local {port}"));
    }
    for path in &profile.connect_unix {
        values.insert(format!("connect_unix {path:?}"));
    }
    for entry in &profile.allow_domains {
        values.insert(format!("allow_domain {entry}"));
    }
    for entry in &profile.read_only_domains {
        values.insert(format!("read_only_domain {entry}"));
    }
    for (name, credential) in &profile.credentials {
        for host in &credential.hosts {
            values.insert(format!("credential {name} for {host}"));
        }
    }
    for (name, to) in &profile.services {
        values.insert(format!("service {name} {to}"));
    }
    for name in &profile.use_services {
        values.insert(format!(
            "use_service {name} (as the account profile defines it)"
        ));
    }
    values
}

impl Request {
    /// `permissions` is all a project file can say: the type holds grants
    /// and nothing of the account's.
    pub fn new(file: PathBuf, command: String, permissions: Grants) -> Result<Self> {
        permissions.validate()?;
        for (name, credential) in &permissions.credentials {
            ensure!(
                credential.hosts.iter().all(|host| {
                    permissions.allow_domains.contains(host)
                        || permissions.read_only_domains.contains(host)
                }),
                "credential {name} needs hosts, each listed in allow_domains or read_only_domains"
            );
        }
        let missing = capabilities(&permissions);
        ensure!(!missing.is_empty(), "empty endpoint request");
        let sha256 = audit::sha256(&serde_json::to_vec(&(
            audit::path(&file),
            &command,
            &permissions,
        ))?);
        Ok(Self {
            file,
            command,
            permissions,
            sha256,
            approval: None,
            missing,
        })
    }

    pub fn check(&mut self, source: String, ceiling: &Grants) {
        self.missing = capabilities(&self.permissions)
            .difference(&capabilities(ceiling))
            .cloned()
            .collect();
        if self.missing.is_empty() {
            self.approval = Some(source);
        }
    }

    pub fn description(&self) -> String {
        format!(
            "request in {:?} for {:?}: {}; missing {:?}; review with wicket explain --json; request SHA256 {}",
            self.file,
            self.command,
            serde_json::to_string(&self.permissions).unwrap_or_default(),
            self.missing,
            self.sha256
        )
    }

    pub fn receipt(&self, home: &Path) -> Result<PathBuf> {
        let key = audit::sha256(&serde_json::to_vec(&(
            audit::path(&self.file),
            &self.command,
        ))?);
        config::trusted(
            &config::personal_dir(home)
                .join("approvals")
                .join(format!("{key}.toml")),
        )
    }

    pub fn check_receipt(&mut self, home: &Path) -> Result<()> {
        if let Some(approved) = config::read::<Grants>(&self.receipt(home)?)? {
            approved.validate()?;
            self.check("account receipt".into(), &approved);
        }
        Ok(())
    }

    pub fn approve(&self, home: &Path, expected: &str) -> Result<PathBuf> {
        ensure!(
            self.sha256 == expected,
            "request changed; review the new request before approval"
        );
        let file = self.receipt(home)?;
        let parent = file.parent().context("missing approvals directory")?;
        fs::create_dir_all(parent)?;
        let mut tmp = wicket_fs::NamedTempFile::new_in(parent)?;
        tmp.write_all(toml::to_string(&self.permissions)?.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&file)?;
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plain_switch_for_local_ports_is_granted_only_by_a_profile_that_has_it() {
        let asked = Grants {
            local_binding: true,
            ..Grants::default()
        };
        // Single ports, however many, are not the switch.
        let ports = Grants {
            listen_local: [5173].into(),
            connect_local: [5432].into(),
            ..Grants::default()
        };
        let mut req =
            Request::new("project/.wicket.toml".into(), "test".into(), asked.clone()).unwrap();
        req.check("ports".into(), &ports);
        assert!(req.approval.is_none());
        assert!(
            req.missing
                .iter()
                .any(|missing| missing.starts_with("local_binding "))
        );
        req.check("open".into(), &asked);
        assert_eq!(req.approval.as_deref(), Some("open"));
    }

    #[test]
    fn private_ipc_is_explicit_and_independent_of_host_endpoints() {
        let local = Grants {
            connect_local: [5432].into(),
            ..Grants::default()
        };
        let ipc = Grants {
            private_ipc: true,
            ..Grants::default()
        };
        let mut req =
            Request::new("project/.wicket.toml".into(), "test".into(), ipc.clone()).unwrap();
        req.check("local service".into(), &local);
        assert!(req.approval.is_none());
        req.check("local workers".into(), &ipc);
        assert!(req.missing.is_empty());
        assert!(
            Grants {
                gradle_in_process: true,
                ..ipc
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn private_workers_require_a_separate_approval_and_exclude_tcp() {
        let assembly = Grants {
            gradle_in_process: true,
            ..Default::default()
        };
        let workers = Grants {
            gradle_test_workers: true,
            ..assembly.clone()
        };
        let mut req = Request::new(
            "project/.wicket.toml".into(),
            "./gradlew test".into(),
            workers.clone(),
        )
        .unwrap();
        req.check("assembly".into(), &assembly);
        assert!(req.approval.is_none());
        assert_eq!(req.missing.len(), 1);
        req.check("tests".into(), &workers);
        assert!(req.missing.is_empty());
        assert!(
            Grants {
                gradle_test_workers: true,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Grants {
                connect_local: [5432].into(),
                ..workers
            }
            .validate()
            .is_err()
        );
        assert!(
            serde_json::to_value(&assembly)
                .unwrap()
                .get("gradle_test_workers")
                .is_none()
        );
    }

    #[test]
    fn gradle_port_reservation_requires_its_own_approval() {
        let grant = Grants {
            gradle_in_process: true,
            ..Default::default()
        };
        let mut req = Request::new(
            "project/.wicket.toml".into(),
            "gradle assemble".into(),
            grant.clone(),
        )
        .unwrap();
        req.check("ordinary profile".into(), &Grants::default());
        assert!(req.approval.is_none());
        req.check("gradle profile".into(), &grant);
        assert!(req.missing.is_empty());
        assert_eq!(req.approval.as_deref(), Some("gradle profile"));
    }
}
