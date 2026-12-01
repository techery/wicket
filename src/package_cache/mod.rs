//! Public pnpm seeds. Only the isolated bootstrap ever populates a seed.
//! Project processes receive disposable, independently writable clones.
mod corporate;
pub(crate) mod diagnostic;
mod mirror;
pub mod npm;
mod origins;
pub(crate) mod storage;
pub mod yarn;

use crate::{config, node::executable, policy, process};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{SHA512, digest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, json};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub fn root(home: &Path) -> PathBuf {
    home.join("Library/Caches/wicket")
}

#[derive(Deserialize)]
struct Lock {
    #[serde(rename = "lockfileVersion")]
    version: String,
    #[serde(default)]
    packages: BTreeMap<String, Package>,
}
#[derive(Deserialize)]
struct Package {
    resolution: Resolution,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolution {
    integrity: String,
    tarball: Option<String>,
}

#[derive(Clone, Serialize)]
struct Pin {
    name: String,
    version: String,
    #[serde(skip)]
    explicit_public_url: bool,
    archive: String,
    hash: String,
}

fn package_name(name: &str) -> Result<&str> {
    let valid = |s: &str| {
        !s.is_empty()
            && !s.starts_with(['.', '-'])
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    Ok(match name.split_once('/') {
        Some((scope, bare)) if scope.strip_prefix('@').is_some_and(valid) && valid(bare) => bare,
        None if valid(name) => name,
        _ => bail!("unsupported registry package name"),
    })
}
fn pins(bytes: &[u8]) -> Result<Vec<Pin>> {
    let lock: Lock = yaml_serde::from_slice(bytes).context("parse pnpm-lock.yaml")?;
    ensure!(lock.version == "9.0", "expected pnpm lockfileVersion 9.0");
    ensure!(lock.packages.len() <= 16000, "too many locked packages");
    lock.packages
        .into_iter()
        .map(|(id, pkg)| {
            let (name, version) = id
                .rsplit_once('@')
                .context("expected a versioned registry package")?;
            let bare = package_name(name)?;
            semver::Version::parse(version).context("expected exact semver in pnpm package key")?;
            let archive = format!("/{name}/-/{bare}-{version}.tgz");
            let explicit_public_url = pkg.resolution.tarball.is_some();
            if let Some(url) = pkg.resolution.tarball {
                ensure!(
                    url == format!("https://registry.npmjs.org{archive}"),
                    "unsupported tarball origin or path for {id}"
                );
            }
            let hash = STANDARD.decode(
                pkg.resolution
                    .integrity
                    .strip_prefix("sha512-")
                    .context("public cache requires SHA-512 integrity")?,
            )?;
            ensure!(hash.len() == 64, "invalid SHA-512 digest for {id}");
            Ok(Pin {
                name: name.into(),
                version: version.into(),
                explicit_public_url,
                archive,
                hash: crate::hex::encode(hash),
            })
        })
        .collect()
}

pub fn binary(home: &Path) -> Result<PathBuf> {
    let base = home.join(".local/share/mise/installs/pnpm");
    let path = env::var_os("PATH").unwrap_or_default();
    for dir in env::split_paths(&path).chain([base.join("latest")]) {
        if dir.parent() != Some(&base) {
            continue;
        }
        let Ok(dir) = policy::canonical(&dir) else {
            continue;
        };
        let bin = dir.join("pnpm");
        if dir.parent() == Some(&base)
            && dir
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|v| semver::Version::parse(v).ok())
                .is_some_and(|v| v.major == 12)
            && executable(&bin)
            && policy::canonical(&bin)? == bin
        {
            return Ok(bin);
        }
    }
    bail!("--pnpm-cache requires a standalone pnpm 12 installation in mise")
}

pub struct Plan {
    pins: Vec<Pin>,
    cache: PathBuf,
    seed: PathBuf,
    // How this machine reaches the registry.
    network: std::sync::Arc<wicket_net::Network>,
}
impl Plan {
    pub fn new(home: &Path, plan: &config::Effective, bin: &Path) -> Result<Self> {
        let pins = pins(&origins::lockfile(plan, "pnpm-lock.yaml")?)?;
        origins::check(
            home,
            plan,
            pins.iter()
                .map(|pin| (pin.name.as_str(), pin.explicit_public_url)),
            origins::Manager::Pnpm,
        )?;
        let m = bin.metadata()?;
        let key = serde_json::to_vec(&(&pins, bin, m.dev(), m.ino(), m.mtime(), m.mtime_nsec()))?;
        let cache = config::literal(&root(home).join("pnpm-v2"))?;
        let seed = cache
            .join("seeds")
            .join(crate::hex::encode(digest(&SHA512, &key)));
        Ok(Self {
            pins,
            cache,
            seed,
            network: crate::brokers::Base::of(plan)?.network,
        })
    }
    pub fn prepare(&self, scratch: &Path, pm: &Path, online: bool) -> Result<()> {
        let base = self.cache.parent().context("cache root")?;
        ensure!(
            online || base.exists(),
            "pnpm seed absent in offline mode; warm with --npm-registry-only"
        );
        let _lock = storage::lock(base, online)?;
        let hit = self.seed.is_dir();
        if !hit {
            ensure!(
                online,
                "pnpm seed absent in offline mode; warm it once with --npm-registry-only --pnpm-cache"
            );
            storage::private_dir(&self.cache)?;
            let seeds = self.seed.parent().context("seed parent")?;
            storage::private_dir(seeds)?;
            let work = tempfile::Builder::new()
                .prefix("wicket-pnpm-warm-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in("/private/tmp")?;
            self.synthetic_project(work.path())?;
            let cache = self.cache.clone();
            mirror::bootstrap(&self.pins, cache, self.network.clone(), |port, prefix| {
                hydrate(work.path(), pm, port, prefix)
            })?;
            storage::publish_dir(&self.seed, |stage| {
                storage::seal(work.path(), stage, &self.cache)
            })?;
        }
        let counts = storage::materialize(&self.seed, &self.cache, scratch)?;
        eprintln!(
            "wicket: pnpm seed {}; {} APFS clones, {} byte copies",
            if hit { "hit" } else { "warmed" },
            counts.0,
            counts.1
        );
        Ok(())
    }

    fn synthetic_project(&self, dir: &Path) -> Result<()> {
        let (mut manifest, mut deps, mut packages, mut snapshots) =
            (Map::new(), Map::new(), Map::new(), Map::new());
        for (i, p) in self.pins.iter().enumerate() {
            let alias = format!("seed-{i}");
            let key = format!("{}@{}", p.name, p.version);
            let spec = format!("npm:{key}");
            manifest.insert(alias.clone(), json!(spec));
            deps.insert(alias, json!({"specifier":spec,"version":key}));
            let sri = format!("sha512-{}", STANDARD.encode(crate::hex::decode(&p.hash)?));
            packages.insert(key.clone(), json!({"resolution":{"integrity":sri}}));
            snapshots.insert(key, json!({}));
        }
        fs::write(
            dir.join("package.json"),
            serde_json::to_vec(
                &json!({"name":"wicket-public-seed","private":true,"dependencies":manifest}),
            )?,
        )?;
        let lock = json!({"lockfileVersion":"9.0","settings":{"autoInstallPeers":true,"excludeLinksFromLockfile":false},
            "importers":{".":{"dependencies":deps}},"packages":packages,"snapshots":snapshots});
        fs::write(dir.join("pnpm-lock.yaml"), yaml_serde::to_string(&lock)?)?;
        Ok(())
    }
}

fn hydrate(work: &Path, pm: &Path, port: u16, prefix: &str) -> Result<()> {
    // The child queries getcwd before parsing --dir. launch() enters the real
    // project only after the bootstrap and its broker have exited.
    env::set_current_dir(work)?;
    let dirs = ["home", "tmp", "run", "store", "metadata"];
    for dir in dirs {
        storage::private_dir(&work.join(dir))?;
    }
    let mut args = policy::arguments(
        work,
        work,
        &[pm.parent().context("pnpm directory")?.to_owned()],
        &config::Limits {
            writes: vec![work.to_owned()],
            ..Default::default()
        },
        policy::Network::SeedMirror(port),
    );
    args.push(pm.as_os_str().into());
    args.push("--dir".into());
    args.push(work.as_os_str().into());
    args.extend(
        [
            "install",
            "--frozen-lockfile",
            "--ignore-scripts",
            "--ignore-pnpmfile",
            "--registry",
        ]
        .map(OsString::from),
    );
    args.push(format!("http://127.0.0.1:{port}{prefix}/").into());
    let mut vars = vec![
        "PATH=/usr/bin:/bin".into(),
        "CI=true".into(),
        "PNPM_CONFIG_FETCH_RETRIES=0".into(),
        "LANG=en_US.UTF-8".into(),
        "PNPM_CONFIG_PACKAGE_IMPORT_METHOD=clone-or-copy".into(),
    ];
    for (key, dir) in [
        ("HOME", "home"),
        ("TMPDIR", "tmp"),
        ("XDG_RUNTIME_DIR", "run"),
        ("PNPM_CONFIG_CACHE_DIR", "metadata"),
        ("PNPM_CONFIG_STORE_DIR", "store"),
    ] {
        let mut binding = OsString::from(format!("{key}="));
        binding.push(work.join(dir));
        vars.push(binding);
    }
    ensure!(
        process::run(args, vars)? == 0,
        "pnpm public seed bootstrap failed"
    );
    Ok(())
}

pub fn manage(home: &Path, prune: bool) -> Result<()> {
    let base = config::literal(&root(home))?;
    let dir = base.join("pnpm-v2");
    let yarn = base.join("yarn-v1");
    if !base.is_dir() {
        println!("package cache empty");
        return Ok(());
    }
    let _lock = storage::lock(&base, prune)?;
    if prune {
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        if yarn.exists() {
            fs::remove_dir_all(yarn)?;
        }
        println!("Cleared wicket pnpm and Yarn caches");
    } else {
        let count = |name: &str| -> Result<usize> {
            let path = dir.join(name);
            if !path.exists() {
                return Ok(0);
            }
            Ok(fs::read_dir(path)?
                .collect::<std::io::Result<Vec<_>>>()?
                .len())
        };
        let yarn_count = if yarn.is_dir() {
            fs::read_dir(&yarn)?
                .collect::<std::io::Result<Vec<_>>>()?
                .len()
        } else {
            0
        };
        println!("{}: {} Yarn ZIP objects", yarn.display(), yarn_count);
        println!(
            "{}\n{} public archives, {} pnpm seeds",
            dir.display(),
            count("archives")?,
            count("seeds")?
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(key: &str, res: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"lockfileVersion":"9.0","packages":{key:{"resolution":res}}}))
            .unwrap()
    }
    use serde_json::Value;
    #[test]
    fn only_pinned_public_archives_are_eligible() {
        let sri = format!("sha512-{}", STANDARD.encode([8u8; 64]));
        assert_eq!(
            pins(&lock("@scope/pkg@1.0.0", json!({"integrity":sri}))).unwrap()[0].archive,
            "/@scope/pkg/-/pkg-1.0.0.tgz"
        );
        for (id, res) in [
            ("pkg@latest", json!({"integrity":sri})),
            ("../bad@1.0.0", json!({"integrity":sri})),
            ("pkg@1.0.0", json!({"integrity":"sha512-AQ=="})),
            (
                "pkg@1.0.0",
                json!({"integrity":sri,"tarball":"https://private.example/pkg.tgz"}),
            ),
            ("pkg@1.0.0", json!({"directory":"../private"})),
        ] {
            assert!(pins(&lock(id, res)).is_err());
        }
    }

    #[test]
    fn lockfile_access_respects_local_denials_and_hardlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let lock = root.join("pnpm-lock.yaml");
        fs::write(&lock, b"lockfileVersion: '9.0'").unwrap();
        let bin = std::env::current_exe().unwrap();
        let mut plan = config::Effective::baseline(root.clone(), root.clone());
        plan.limits.deny_read.insert(lock.clone());
        assert!(Plan::new(&root, &plan, &bin).is_err());
        plan.limits.deny_read.clear();
        fs::hard_link(&lock, root.join("alias")).unwrap();
        assert!(Plan::new(&root, &plan, &bin).is_err());
    }

    #[test]
    fn prune_only_clears_the_managed_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let dir = root(&home);
        fs::create_dir_all(dir.join("pnpm-v2")).unwrap();
        fs::write(dir.join("pnpm-v2/test"), b"x").unwrap();
        fs::write(dir.join("other"), b"y").unwrap();
        manage(&home, true).unwrap();
        assert!(!dir.join("pnpm-v2").exists());
        assert_eq!(fs::read(dir.join("other")).unwrap(), b"y");
    }
}
