//! Warm only explicitly pinned public tarballs. npm's pacote consumes content
//! by integrity from a fresh, private cacache during the offline install.
use super::{Pin, mirror, origins, storage};
use crate::config;
use anyhow::{Context, Result, ensure};
use base64::engine::general_purpose::STANDARD;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

mod lock;
use super::diagnostic::Diagnostic;
use lock::pins_for;

pub struct Plan {
    corporate: Option<crate::permissions::Registry>,
    pins: Vec<Pin>,
    cache: PathBuf,
    // How this machine reaches the registry, and where the registry's
    // credential comes from.
    base: crate::brokers::Base,
}
impl Plan {
    pub fn new(home: &Path, plan: &config::Effective) -> Result<Self> {
        if plan.cwd != plan.root {
            return Err(Diagnostic::discovery(
                "install_root",
                "Run strict npm ci from the configured project root.",
            )
            .into());
        }
        let read = |name| {
            origins::read_file(&plan.root.join(name), plan, 16 << 20).with_context(|| {
                Diagnostic::at(
                    name,
                    "lockfile_unreadable",
                    "Check the file permissions, project read policy and the 16 MiB size limit.",
                )
            })
        };
        if read("npm-shrinkwrap.json")?.is_some() {
            return Err(Diagnostic::at("npm-shrinkwrap.json", "shrinkwrap_precedence", "npm gives shrinkwrap precedence. Strict mode requires a project using package-lock.json.").into());
        }
        let bytes = read("package-lock.json")?.ok_or_else(|| {
            Diagnostic::at(
                "package-lock.json",
                "missing_lockfile",
                "Create package-lock.json with npm at the project root.",
            )
        })?;
        let corporate = plan
            .policy
            .as_ref()
            .and_then(|p| p.profile.identities.npm_registry.clone());
        if let Some(ca) = corporate.as_ref().and_then(|r| r.ca_file.as_deref()) {
            ensure!(
                !crate::policy::contains(&plan.root, ca)? && ca.is_file(),
                "corporate CA must be a trusted file outside the project"
            );
        }
        let pins = pins_for(&bytes, corporate.as_ref())?;
        if corporate.is_none() {
            origins::check(
                home,
                plan,
                pins.iter().map(|p| (p.name.as_str(), true)),
                origins::Manager::Npm,
            )?;
        }
        // The registry's own authority is trusted for what this plan
        // fetches, next to the account's.
        let mut machine = plan.machine.clone();
        machine
            .ca_files
            .extend(corporate.as_ref().and_then(|r| r.ca_file.clone()));
        let base = crate::brokers::Base::with(&machine, &plan.secrets)?;
        // Share only verified compressed archives with the pnpm mirror.
        Ok(Self {
            corporate,
            pins,
            cache: config::literal(&super::root(home).join("pnpm-v2/archives"))?,
            base,
        })
    }

    pub fn archive_count(&self) -> usize {
        self.pins.len()
    }

    pub fn prepare(&self, scratch: &Path, online: bool) -> Result<()> {
        if self.pins.is_empty() {
            return Ok(());
        }
        if let Some(registry) = &self.corporate {
            ensure!(
                online,
                "private registry archives require an online preparation phase"
            );
            // The registry's credential is the account's like any other: a
            // variable, or what a program prints.
            let token = registry
                .token_env
                .as_deref()
                .map(|name| self.base.keyring.text(name)?.get())
                .transpose()
                .context("the registry credential")?;
            let token = token.as_deref().map(String::as_str);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            return rt.block_on(async {
                for p in &self.pins {
                    let dest = content_file(scratch, p)?;
                    if !dest.exists() {
                        super::corporate::fetch(&self.base.network, registry, token, p, &dest)
                            .await?;
                    }
                }
                Ok(())
            });
        }
        let base = self
            .cache
            .parent()
            .and_then(Path::parent)
            .context("cache root")?;
        ensure!(online || base.is_dir(), "strict npm offline cache miss");
        let _lock = storage::lock(base, online)?;
        if online {
            storage::private_dir(&self.cache)?;
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let network = &self.base.network;
        rt.block_on(async {
            for p in &self.pins {
                tokio::time::timeout(
                    Duration::from_secs(90),
                    mirror::cached_get(&p.archive, Some(&p.hash), &self.cache, network, online),
                )
                .await?
                .with_context(|| format!("prepare {}@{}", p.name, p.version))?;
                let dest = content_file(scratch, p)?;
                if !dest.exists() {
                    storage::clone_file(
                        &mirror::archive_file(&self.cache, &p.archive, &p.hash),
                        &dest,
                    )?;
                }
            }
            Ok(())
        })
    }
}

fn content_file(scratch: &Path, p: &Pin) -> Result<PathBuf> {
    let bucket = scratch
        .join("npm-cache/_cacache/content-v2/sha512")
        .join(&p.hash[..2])
        .join(&p.hash[2..4]);
    storage::private_dir(&bucket)?;
    Ok(bucket.join(&p.hash[4..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pins(input: &[u8]) -> Result<Vec<Pin>> {
        pins_for(input, None)
    }
    use base64::Engine;
    use ring::digest::{SHA512, digest};
    use serde_json::json;
    use std::fs;

    #[test]
    fn strict_pins_reject_other_origins_paths_digests_and_links() {
        let url = "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz";
        let valid = json!({"resolved":url,"version":"1.0.0","integrity":format!("sha512-{}",STANDARD.encode([1u8;64]))});
        let parse = |entry| {
            pins(
                &serde_json::to_vec(
                    &json!({"lockfileVersion":3,"packages":{"":{},"node_modules/alias":entry}}),
                )
                .unwrap(),
            )
        };
        assert_eq!(parse(valid.clone()).unwrap()[0].name, "@scope/pkg");
        for (key, value) in [
            ("link", json!(true)),
            ("integrity", json!("sha512-AQ==")),
            ("resolved", json!(url.replace("npmjs.org", "example.org"))),
            ("resolved", json!(url.replace("@scope/pkg", "../pkg"))),
        ] {
            let mut bad = valid.clone();
            bad[key] = value;
            assert!(parse(bad).is_err());
        }
    }
    #[test]
    fn bundled_dependencies_need_no_archive_of_their_own() {
        let url = "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz";
        let lock = json!({"lockfileVersion":3,"packages":{"":{},
            "node_modules/pkg":{"resolved":url,"version":"1.0.0","integrity":format!("sha512-{}",STANDARD.encode([1u8;64]))},
            "node_modules/pkg/node_modules/inner":{"version":"2.0.0","inBundle":true},
            "node_modules/loose":{"version":"3.0.0"}}});
        let mut lock = lock;
        assert!(pins(&serde_json::to_vec(&lock).unwrap()).is_err());
        lock["packages"]
            .as_object_mut()
            .unwrap()
            .remove("node_modules/loose");
        let found = pins(&serde_json::to_vec(&lock).unwrap()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "pkg");
    }
    #[test]
    fn offline_projects_use_independent_verified_bytes_and_ignore_interrupted_stages() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("cache");
        let archives = base.join("pnpm-v2/archives");
        fs::create_dir_all(&archives).unwrap();
        let bytes = b"fixture archive bytes";
        let hash = crate::hex::encode(digest(&SHA512, bytes));
        let archive = "/pkg/-/pkg-1.0.0.tgz";
        let master = mirror::archive_file(&archives, archive, &hash);
        let plan = Plan {
            pins: vec![Pin {
                name: "pkg".into(),
                version: "1.0.0".into(),
                explicit_public_url: true,
                archive: archive.into(),
                hash: hash.clone(),
            }],
            corporate: None,
            cache: archives.clone(),
            base: crate::brokers::Base {
                network: std::sync::Arc::new(wicket_net::Network::public().unwrap()),
                keyring: std::sync::Arc::new(wicket_keyring::Keyring::new(Default::default())),
            },
        };
        let warm = tempfile::NamedTempFile::new_in(archives).unwrap();
        fs::write(warm.path(), b"partial").unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        assert!(plan.prepare(&a, false).is_err());
        fs::write(warm.path(), bytes).unwrap();
        warm.persist(&master).unwrap();
        let object = Path::new("npm-cache/_cacache/content-v2/sha512")
            .join(&hash[..2])
            .join(&hash[2..4])
            .join(&hash[4..]);
        plan.prepare(&a, false).unwrap();
        fs::write(a.join(&object), b"project-local").unwrap();
        plan.prepare(&b, false).unwrap();
        assert_eq!(fs::read(b.join(&object)).unwrap(), bytes);
        fs::write(master, b"damaged").unwrap();
        assert!(plan.prepare(&tmp.path().join("c"), false).is_err());
    }
}
