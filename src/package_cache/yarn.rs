//! Yarn's lock checksum identifies its normalized ZIP, not the registry tarball.
//! Only a clean Yarn invocation can populate the public cache.
use super::{origins, storage};
use crate::{
    config::{self, Effective},
    policy, process,
    registry::Broker,
};
use anyhow::{Context, Result, ensure};
use ring::digest::{SHA512, digest};
use serde::Deserialize;
use serde_json::{Map, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub struct Yarn {
    pub script: PathBuf,
    pub version: semver::Version,
}

impl Yarn {
    pub fn discover(home: &Path, plan: &Effective) -> Result<Self> {
        let base = config::literal(&home.join(".cache/node/corepack/v1/yarn"))?;
        let mut pin = None;
        for dir in plan
            .cwd
            .ancestors()
            .take_while(|dir| dir.starts_with(&plan.root))
        {
            if let Some(data) =
                origins::read_file(&dir.join("package.json"), plan, 4 * 1024 * 1024)?
            {
                let manifest: serde_json::Value =
                    serde_json::from_slice(&data).context("invalid package.json")?;
                if let Some(pm) = manifest.get("packageManager") {
                    pin = Some(
                        pm.as_str()
                            .and_then(|s| s.strip_prefix("yarn@"))
                            .context("project does not pin Yarn")?
                            .to_owned(),
                    );
                    break;
                }
            }
        }
        let version = if let Some(pin) = &pin {
            semver::Version::parse(pin.split('+').next().unwrap_or(pin))
                .context("packageManager must pin an exact Yarn version")?
        } else {
            fs::read_dir(&base)
                .context("install Yarn with corepack yarn@4.9.2 --version")?
                .filter_map(|e| {
                    semver::Version::parse(e.ok()?.file_name().to_str()?)
                        .ok()
                        .filter(|v| v.major == 4)
                })
                .max()
                .context("no cached Yarn 4 runtime; use corepack yarn@4.9.2 --version")?
        };
        ensure!(version.major == 4, "this cache supports Yarn 4");
        let dir = base.join(version.to_string());
        let script = config::literal(&dir.join("yarn.js"))?;
        ensure!(
            script.is_file(),
            "missing cached Yarn {version}; run corepack yarn@{version} --version"
        );
        if let Some(hash) = pin
            .as_deref()
            .and_then(|s| s.split_once('+'))
            .map(|(_, h)| h)
        {
            if let Some(expected) = hash.strip_prefix("sha512.") {
                ensure!(
                    storage::sha512_file(&script)? == expected,
                    "Yarn binary checksum differs from packageManager"
                );
            }
            let receipt: serde_json::Value =
                serde_json::from_reader(fs::File::open(config::literal(&dir.join(".corepack"))?)?)?;
            ensure!(
                receipt["hash"].as_str() == Some(hash),
                "Yarn runtime integrity pin disagrees with Corepack receipt"
            );
        }
        Ok(Self { script, version })
    }
    pub fn link(&self, bin: &Path) -> Result<()> {
        std::os::unix::fs::symlink(&self.script, bin.join("wicket-yarn.cjs"))?;
        let path = bin.join("yarn");
        fs::write(
            &path,
            b"#!/bin/sh\nexec node \"${0%/*}/wicket-yarn.cjs\" \"$@\"\n",
        )?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct Entry {
    resolution: String,
    checksum: Option<String>,
}
struct Zip {
    name: String,
    version: String,
    hash: String,
    object: PathBuf,
}
pub struct Plan {
    packages: Vec<Zip>,
    cache: PathBuf,
    format: String,
    // How this machine reaches the registry.
    network: std::sync::Arc<wicket_net::Network>,
}
impl Plan {
    pub fn new(home: &Path, policy: &Effective, yarn: &Yarn) -> Result<Self> {
        let bytes = origins::lockfile(policy, "yarn.lock")?;
        let mut doc: BTreeMap<String, yaml_serde::Value> =
            yaml_serde::from_slice(&bytes).context("invalid Yarn 4 lockfile")?;
        let meta = doc
            .remove("__metadata")
            .context("expected Yarn 4 lockfile")?;
        ensure!(
            meta["version"].as_u64() == Some(8),
            "unsupported Yarn lockfile version"
        );
        let format = meta["cacheKey"]
            .as_str()
            .context("missing Yarn cache key")?
            .to_owned();
        ensure!(
            format == "10"
                || format
                    .strip_prefix("10c")
                    .is_some_and(|v| v.len() == 1 && v.as_bytes()[0].is_ascii_digit()),
            "unsupported Yarn ZIP cache format"
        );
        ensure!(doc.len() <= 16000, "too many Yarn lock entries");
        let cache = config::literal(&super::root(home).join("yarn-v1"))?;
        let mut distinct = BTreeMap::new();
        for value in doc.into_values() {
            let entry: Entry = yaml_serde::from_value(value).context("invalid Yarn locator")?;
            // References such as patch: can contain an embedded locator.
            let start = usize::from(entry.resolution.starts_with('@'));
            let split = entry.resolution[start..]
                .find('@')
                .context("invalid Yarn locator")?
                + start;
            let (name, reference) = entry.resolution.split_at(split);
            super::package_name(name)?;
            let reference = &reference[1..];
            if ["workspace:", "patch:", "portal:", "link:", "file:"]
                .iter()
                .any(|scheme| reference.starts_with(scheme))
            {
                // Yarn materializes these only inside the offline project. The
                // underlying npm entry of a patch has its own lock checksum.
                continue;
            }
            let version = reference
                .strip_prefix("npm:")
                .context("unsupported remote Yarn locator in public cache")?;
            semver::Version::parse(version).context(
                "expected exact npm version; custom tarballs cannot enter the public cache",
            )?;
            let checksum = entry.checksum.context("missing Yarn ZIP checksum")?;
            let (key, hash) = checksum
                .split_once('/')
                .context("invalid Yarn ZIP checksum")?;
            ensure!(
                key == format && hash.len() == 128 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                "unsupported Yarn checksum or compression"
            );
            let id = crate::hex::encode(digest(
                &SHA512,
                format!("{} {} {}", yarn.version, entry.resolution, checksum).as_bytes(),
            ));
            let pin = Zip {
                name: name.into(),
                version: version.into(),
                hash: hash.to_owned(),
                object: cache.join(id),
            };
            if let Some(old) = distinct.insert(entry.resolution, pin) {
                ensure!(old.hash == hash, "conflicting Yarn checksums");
            }
        }
        let packages: Vec<_> = distinct.into_values().collect();
        origins::check(
            home,
            policy,
            packages.iter().map(|p| (p.name.as_str(), false)),
            origins::Manager::Yarn,
        )?;
        Ok(Self {
            packages,
            cache,
            format,
            network: crate::brokers::Base::of(policy)?.network,
        })
    }

    pub fn prepare(&self, scratch: &Path, yarn: &Yarn, node: &Path, online: bool) -> Result<()> {
        let base = self.cache.parent().context("cache root")?;
        if self.packages.is_empty() {
            return Ok(());
        }
        ensure!(
            online || base.is_dir(),
            "Yarn public cache miss in offline mode"
        );
        let _lock = storage::lock(base, online)?;
        let mut missing = Vec::new();
        for p in &self.packages {
            if !p.object.is_dir() {
                missing.push(p);
            }
        }
        if !missing.is_empty() {
            ensure!(online, "Yarn public cache miss in offline mode");
            storage::private_dir(&self.cache)?;
            let work = tempfile::Builder::new()
                .prefix("wicket-yarn-warm-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in("/private/tmp")?;
            self.hydrate(work.path(), &missing, yarn, node)?;
            let zips = work.path().join("global/cache");
            let mut verified = BTreeMap::new();
            for item in fs::read_dir(zips)? {
                let file = item?;
                ensure!(
                    file.file_type()?.is_file()
                        && file.path().extension().is_some_and(|ext| ext == "zip"),
                    "unexpected output in Yarn cache"
                );
                verified.insert(storage::sha512_file(&file.path())?, file.path());
            }
            let ready = missing
                .iter()
                .map(|p| {
                    let file = verified
                        .get(&p.hash)
                        .context("Yarn ZIP failed lockfile integrity check")?;
                    Ok((p, file))
                })
                .collect::<Result<Vec<_>>>()?;
            for (p, file) in ready {
                storage::publish_dir(&p.object, |stage| {
                    storage::clone_file(file, &stage.join(file.file_name().context("ZIP name")?))?;
                    Ok(())
                })?;
            }
        }
        let dest = scratch.join("yarn-global/cache");
        storage::private_dir(&dest)?;
        let mut clones = 0;
        for p in &self.packages {
            let files = fs::read_dir(&p.object)?.collect::<std::io::Result<Vec<_>>>()?;
            ensure!(
                files.len() == 1 && files[0].file_type()?.is_file(),
                "damaged Yarn cache entry"
            );
            let zip = &files[0];
            let local = dest.join(zip.file_name());
            clones += usize::from(storage::clone_file(&zip.path(), &local)?);
            ensure!(
                storage::sha512_file(&local)? == p.hash,
                "damaged Yarn cache ZIP; use wicket cache prune"
            );
        }
        eprintln!(
            "wicket: Yarn ZIPs: {} hits, {} warmed, {} APFS clones",
            self.packages.len() - missing.len(),
            missing.len(),
            clones
        );
        Ok(())
    }

    fn hydrate(&self, work: &Path, missing: &[&Zip], yarn: &Yarn, node: &Path) -> Result<()> {
        let mut dependencies = Map::new();
        let mut lock = Map::new();
        let mut routes = BTreeSet::new();
        lock.insert(
            "__metadata".into(),
            json!({"version":8,"cacheKey":self.format}),
        );
        for (index, p) in missing.iter().enumerate() {
            let id = format!("{}@{}", p.name, p.version);
            let alias = format!("seed-{index}");
            let range = format!("npm:{id}");
            dependencies.insert(alias.clone(), json!(range));
            lock.insert(format!("{alias}@{range}"),json!({"version":p.version,"resolution":format!("{}@npm:{}",p.name,p.version),"checksum":format!("{}/{}",self.format,p.hash),"languageName":"node","linkType":"hard"}));
            let bare = super::package_name(&p.name)?;
            routes.insert(format!("/{}/-/{bare}-{}.tgz", p.name, p.version));
        }
        lock.insert("wicket-seed@workspace:.".into(),json!({"version":"0.0.0-use.local","resolution":"wicket-seed@workspace:.","dependencies":dependencies,"languageName":"unknown","linkType":"soft"}));
        fs::write(
            work.join("package.json"),
            serde_json::to_vec(
                &json!({"name":"wicket-seed","private":true,"dependencies":dependencies}),
            )?,
        )?;
        fs::write(work.join("yarn.lock"), yaml_serde::to_string(&lock)?)?;
        fs::write(
            work.join(".yarnrc.yml"),
            format!(
                "npmRegistryServer: https://registry.npmjs.org\nenableTelemetry: false\nenableScripts: false\nenableGlobalCache: true\nglobalFolder: ./global\ncompressionLevel: {}\n",
                self.format.strip_prefix("10c").unwrap_or("mixed")
            ),
        )?;
        let ipc = tempfile::Builder::new()
            .prefix("wicket-yarn-ipc-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")?;
        let broker = Broker::restricted(ipc, routes, self.network.clone())?;
        let reads = vec![node.to_owned(), yarn.script.clone(), broker.adapter.clone()];
        let mut args = policy::arguments(
            work,
            work,
            &reads,
            &config::Limits {
                writes: vec![work.to_owned()],
                ..Default::default()
            },
            policy::Network::Registry(&broker.socket),
        );
        args.extend([node.as_os_str(), yarn.script.as_os_str()].map(OsString::from));
        args.extend(["install", "--mode=skip-build"].map(OsString::from));
        let home = work.join("home");
        let tmp = work.join("tmp");
        fs::create_dir(&home)?;
        fs::create_dir(&tmp)?;
        let vars = [
            ("HOME", home),
            ("TMPDIR", tmp),
            ("WICKET_REGISTRY_SOCKET", broker.socket.clone()),
        ];
        let mut env = vec![
            "PATH=/usr/bin:/bin".into(),
            "LANG=en_US.UTF-8".into(),
            "YARN_HTTP_RETRY=0".into(),
            "YARN_ENABLE_IMMUTABLE_INSTALLS=false".into(),
            format!("NODE_OPTIONS=--require={}", broker.adapter.display()).into(),
        ];
        for (key, p) in vars {
            let mut v = OsString::from(format!("{key}="));
            v.push(p);
            env.push(v);
        }
        std::env::set_current_dir(work)?;
        ensure!(
            process::run(args, env)? == 0,
            "Yarn public cache bootstrap failed"
        );
        Ok(())
    }
}
