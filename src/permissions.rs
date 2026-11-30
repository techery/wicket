//! Named grants come only from the account's policy directory. An optional
//! OpenSSH trust anchor authenticates the same bounded bytes that we parse.
mod relays;
pub use relays::Relays;

use crate::config;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub principal: String,
}

#[derive(Clone, Default, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub listen_local: BTreeSet<u16>,
    pub listen_ephemeral: bool,
    pub connect_ephemeral: bool,
    pub connect_local: BTreeSet<u16>,
    pub connect_unix: BTreeSet<PathBuf>,
    pub services: BTreeMap<String, String>,
    pub npm_registry: Option<Registry>,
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
fn hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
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
impl Profile {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.services.len()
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
        for (name, dest) in &self.services {
            ensure!(
                identifier(name) && *name == name.to_ascii_lowercase(),
                "invalid service name"
            );
            authority(dest)?;
        }
        if let Some(r) = &self.npm_registry {
            ensure!(
                self.services.is_empty()
                    && !self.listen_ephemeral
                    && self.listen_local.is_empty()
                    && self.connect_local.is_empty()
                    && self.connect_unix.is_empty(),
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
    pub profile: Profile,
}

fn bytes(path: &Path) -> Result<Vec<u8>> {
    let path = config::literal(path)?;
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
    file.take(262145).read_to_end(&mut data)?;
    ensure!(data.len() <= 262144, "permission file exceeds 256 KiB");
    Ok(data)
}
pub fn load(home: &Path, name: &str, trust: Option<&Trust>) -> Result<Loaded> {
    ensure!(identifier(name), "invalid policy name");
    let dir = config::personal_dir(home);
    let file = dir.join("policies").join(format!("{name}.toml"));
    let data = bytes(&file)?;
    if let Some(t) = trust {
        ensure!(
            !t.principal.is_empty()
                && !t.principal.starts_with('-')
                && !t.principal.contains(['\n', '\r']),
            "invalid signer identity"
        );
        let mut signed = tempfile::NamedTempFile::new()?;
        signed.write_all(&bytes(&file.with_extension("toml.sig"))?)?;
        let mut keys = tempfile::NamedTempFile::new()?;
        keys.write_all(&bytes(&dir.join("allowed_signers"))?)?;
        let mut message = tempfile::tempfile()?;
        message.write_all(&data)?;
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
                &t.principal,
                "-f",
            ])
            .arg(keys.path())
            .arg("-s")
            .arg(signed.path())
            .stdin(Stdio::from(message))
            .status()?;
        ensure!(status.success(), "policy signature verification failed");
    }
    let profile: Profile =
        toml::from_str(std::str::from_utf8(&data)?).context("parse permission profile")?;
    profile.validate()?;
    Ok(Loaded {
        name: name.into(),
        digest: crate::hex::encode(ring::digest::digest(&ring::digest::SHA256, &data)),
        signer: trust.map(|t| t.principal.clone()),
        profile,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn counts_all_runtime_endpoints_against_one_limit() {
        let mut profile = Profile {
            listen_local: (1..=127).collect(),
            ..Profile::default()
        };
        profile.services.insert("db".into(), "db.corp:5432".into());
        profile.validate().unwrap();
        profile.connect_local.insert(5432);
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
        let profile = |r| Profile {
            npm_registry: Some(r),
            ..Profile::default()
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
        mixed.connect_local.insert(443);
        assert!(mixed.validate().is_err());
    }
}
