//! The installer and the preview validate the same bytes and report the same issue.
use super::{Pin, STANDARD};
use crate::package_cache::{diagnostic::Diagnostic, semver};
use anyhow::Result;
use base64::Engine;
use serde::Deserialize;
use std::collections::BTreeMap;

fn lock_issue(code: &'static str, action: &'static str) -> Diagnostic {
    Diagnostic::at("package-lock.json", code, action)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lock {
    lockfile_version: u32,
    packages: Option<BTreeMap<String, Entry>>,
}
#[derive(Deserialize)]
struct Entry {
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default, rename = "inBundle")]
    in_bundle: bool,
}

impl Entry {
    fn pin(
        self,
        registry: Option<&crate::permissions::Registry>,
        prefix: &str,
    ) -> Result<Pin, Diagnostic> {
        if self.link {
            return Err(lock_issue(
                "workspace_link",
                "Strict npm ci cannot install local workspace links; select a package with its own registry-backed lockfile.",
            ));
        }
        let resolved = self.resolved.as_deref().ok_or_else(|| lock_issue("missing_resolved", "Regenerate the lockfile with a pinned HTTPS tarball URL from the selected registry."))?;
        if resolved.starts_with("git+")
            || resolved.starts_with("git:")
            || resolved.starts_with("git@")
            || resolved.starts_with("github:")
        {
            return Err(lock_issue(
                "git_source",
                "Use a reviewed registry release of this Git dependency for strict npm ci.",
            ));
        }
        let archive = resolved.strip_prefix(prefix).ok_or_else(|| lock_issue("registry_mismatch", "Check the selected registry profile and the locked origin; use the approved registry for this dependency."))?;
        let invalid_archive = || {
            lock_issue(
                "invalid_tarball",
                "Resolve this dependency to its canonical registry tarball for the locked name and version.",
            )
        };
        let (name, file) = archive.split_once("/-/").ok_or_else(invalid_archive)?;
        let bare = crate::package_cache::package_name(name).map_err(|_| invalid_archive())?;
        if let Some(r) = registry {
            let scope = name.split_once('/').map_or("unscoped", |(s, _)| s);
            if !r.scopes.contains("*") && !r.scopes.contains(scope) {
                return Err(lock_issue(
                    "scope_denied",
                    "Request approval for the package scope in the selected registry profile.",
                ));
            }
        }
        let version = self
            .version
            .filter(|v| semver::Version::parse(v).is_ok())
            .ok_or_else(|| {
                lock_issue(
                    "invalid_version",
                    "Lock an exact semver release of this package.",
                )
            })?;
        if file != format!("{bare}-{version}.tgz") {
            return Err(invalid_archive());
        }
        let sri = self.integrity.as_deref().and_then(|v| v.strip_prefix("sha512-"))
            .ok_or_else(|| lock_issue("missing_sha512", "Regenerate the lockfile using a trusted registry that supplies SHA-512 integrity."))?;
        let bytes = STANDARD
            .decode(sri)
            .ok()
            .filter(|v| v.len() == 64)
            .ok_or_else(|| {
                lock_issue(
                    "invalid_sha512",
                    "Refresh the invalid SHA-512 integrity from the approved registry.",
                )
            })?;
        Ok(Pin {
            name: name.into(),
            version,
            explicit_public_url: true,
            archive: format!("/{archive}"),
            hash: crate::hex::encode(bytes),
        })
    }
}

pub(super) fn pins_for(
    input: &[u8],
    registry: Option<&crate::permissions::Registry>,
) -> Result<Vec<Pin>> {
    let lock: Lock = serde_json::from_slice(input).map_err(|_| {
        lock_issue(
            "invalid_lockfile",
            "Check the JSON and npm lockfile field types.",
        )
    })?;
    if !matches!(lock.lockfile_version, 2 | 3) {
        return Err(lock_issue("lockfile_version", "Generate an npm lockfile v2 or v3.").into());
    }
    let packages = lock
        .packages
        .filter(|p| p.contains_key(""))
        .ok_or_else(|| {
            lock_issue(
                "missing_root",
                "Regenerate the lockfile with a root entry in packages.",
            )
        })?;
    if packages.len() > 16000 {
        return Err(lock_issue(
            "entry_limit",
            "Strict npm supports up to 16000 lock entries including the root.",
        )
        .into());
    }
    let prefix = format!(
        "{}/",
        registry.map_or("https://registry.npmjs.org", |r| r.base_url.as_str())
    );
    let mut unique = BTreeMap::new();
    for (location, entry) in packages {
        if location.is_empty() {
            continue;
        }
        let at_entry = |mut problem: Diagnostic| {
            problem.entry = Some(location.clone());
            problem
        };
        // A bundled dependency arrives inside its parent's verified tarball.
        if entry.in_bundle && entry.resolved.is_none() && !entry.link {
            continue;
        }
        let pin = entry.pin(registry, &prefix).map_err(at_entry)?;
        if unique
            .get(&pin.archive)
            .is_some_and(|old: &Pin| old.hash != pin.hash)
        {
            return Err(at_entry(lock_issue(
                "conflicting_integrity",
                "Reconcile the different SHA-512 values recorded for this archive.",
            ))
            .into());
        }
        unique.insert(pin.archive.clone(), pin);
    }
    Ok(unique.into_values().collect())
}
