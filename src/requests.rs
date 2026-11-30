//! A request describes an upper bound. Authority comes from a matching external
//! receipt or an account-selected (optionally signed) profile.
use crate::{audit, config, permissions::Profile};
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
    pub permissions: Profile,
    pub sha256: String,
    pub approval: Option<String>,
    pub missing: BTreeSet<String>,
}

fn serialize_path<S: serde::Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    audit::path(path).serialize(serializer)
}

fn capabilities(profile: &Profile) -> BTreeSet<String> {
    let mut values = BTreeSet::new();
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
    for (name, dest) in &profile.services {
        values.insert(format!("service {name} {dest}"));
    }
    values
}

impl Request {
    pub fn new(file: PathBuf, command: String, permissions: Profile) -> Result<Self> {
        permissions.validate()?;
        ensure!(
            permissions.npm_registry.is_none(),
            "private registry credentials require an account-selected profile"
        );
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

    pub fn check(&mut self, source: String, ceiling: &Profile) {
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

    fn receipt(&self, home: &Path) -> Result<PathBuf> {
        let key = audit::sha256(&serde_json::to_vec(&(
            audit::path(&self.file),
            &self.command,
        ))?);
        config::literal(
            &config::personal_dir(home)
                .join("approvals")
                .join(format!("{key}.toml")),
        )
    }

    pub fn check_receipt(&mut self, home: &Path) -> Result<()> {
        if let Some(profile) = config::read::<Profile>(&self.receipt(home)?)? {
            profile.validate()?;
            self.check("account receipt".into(), &profile);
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
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(toml::to_string(&self.permissions)?.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&file)?;
        Ok(file)
    }
}
