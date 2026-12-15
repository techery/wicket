//! Pick the install mode before discovering toolchains or warming any cache.
use crate::config::{Access, Effective};
use crate::options::Options;
use anyhow::{Result, ensure};
use std::{ffi::OsString, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Install {
    Command,
    Npm,
    Pnpm,
    Yarn,
}

pub(super) fn discover(workspace: &crate::config::Workspace, cli: &mut Options) -> Result<()> {
    use crate::package_cache::diagnostic::Diagnostic;
    for dir in workspace
        .cwd
        .ancestors()
        .take_while(|p| p.starts_with(&workspace.root))
    {
        let mut found = None;
        for (name, manager, verb, mode) in [
            ("package-lock.json", "npm", "ci", Install::Npm),
            ("npm-shrinkwrap.json", "npm", "ci", Install::Npm),
            ("pnpm-lock.yaml", "pnpm", "install", Install::Pnpm),
            ("yarn.lock", "yarn", "install", Install::Yarn),
        ] {
            if !dir.join(name).try_exists()? {
                continue;
            }
            let recipe = (manager, verb, mode);
            if found.is_some_and(|previous| previous != recipe) {
                return Err(Diagnostic::discovery(
                    "ambiguous_lockfiles",
                    "Multiple managers have lockfiles here. Specify the intended install command and cache mode.",
                ).into());
            }
            found = Some(recipe);
        }
        if let Some((manager, verb, mode)) = found {
            cli.strict_npm = mode == Install::Npm;
            cli.pnpm_cache = mode == Install::Pnpm;
            cli.yarn_cache = mode == Install::Yarn;
            cli.command = vec![manager.into(), verb.into()];
            return Ok(());
        }
    }
    Err(Diagnostic::discovery(
        "no_lockfile",
        "Run from the package root containing an npm, pnpm or Yarn lockfile.",
    )
    .into())
}

impl Install {
    pub(super) fn recipe(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Npm => Some(("npm", "--strict-npm")),
            Self::Pnpm => Some(("pnpm", "--pnpm-cache")),
            Self::Yarn => Some(("yarn", "--yarn-cache")),
            Self::Command => None,
        }
    }
    pub(super) fn select(cli: &Options, plan: &Effective) -> Result<Self> {
        let corporate_registry = plan
            .policy
            .as_ref()
            .is_some_and(|p| p.profile.identities.npm_registry.is_some());
        let strict_npm = cli.strict_npm || plan.strict_npm;
        if plan.policy.is_some() {
            ensure!(
                !cli.pnpm_cache && !cli.yarn_cache,
                "named policies cannot warm public pnpm/Yarn caches"
            );
            ensure!(
                corporate_registry || !strict_npm,
                "strict npm requires a registry grant, not a runtime profile"
            );
        }
        if strict_npm || corporate_registry {
            ensure!(
                !cli.network && !cli.pnpm_cache && !cli.yarn_cache,
                "strict npm ci conflicts with the requested mode"
            );
            ensure!(
                matches!(cli.command.as_slice(), [manager, verb, ..] if manager == "npm" && verb == "ci"),
                "--strict-npm requires -- npm ci"
            );
            for arg in &cli.command[2..] {
                ensure!(
                    matches!(
                        arg.to_str(),
                        Some(
                            "--ignore-scripts"
                                | "--offline"
                                | "--no-audit"
                                | "--no-fund"
                                | "--foreground-scripts"
                                | "--legacy-peer-deps"
                                | "--omit=dev"
                                | "--include=dev"
                        )
                    ),
                    "unsupported strict npm ci option: {arg:?}"
                );
            }
            return Ok(Self::Npm);
        }
        let yarn_install = Path::new(&cli.command[0]) == Path::new("yarn")
            && cli.command.get(1).is_none_or(|s| s == "install");
        let mode = if cli.pnpm_cache {
            ensure!(
                cli.command[0] == "pnpm"
                    && cli
                        .command
                        .get(1)
                        .is_some_and(|s| s == "install" || s == "i"),
                "--pnpm-cache requires -- pnpm install [OPTIONS]"
            );
            Self::Pnpm
        } else if cli.yarn_cache
            || (yarn_install
                && [plan.network, plan.requested_network].contains(&Access::NpmRegistryOnly))
        {
            ensure!(yarn_install, "--yarn-cache requires -- yarn install");
            Self::Yarn
        } else {
            return Ok(Self::Command);
        };
        for option in cli.command.iter().skip(2) {
            ensure!(
                matches!(
                    option.to_str(),
                    Some(
                        "--ignore-scripts"
                            | "--offline"
                            | "--frozen-lockfile"
                            | "--prod"
                            | "--production"
                            | "--dev"
                            | "--no-optional"
                            | "--ignore-pnpmfile"
                            | "--immutable"
                            | "--immutable-cache"
                            | "--inline-builds"
                            | "--mode=skip-build"
                            | "--json"
                    )
                ),
                "unsupported option for public cache install; registry and workspace selection must be resolved before warming"
            );
        }

        Ok(mode)
    }

    pub(super) fn fetch_online(self, network: Access, command: &[OsString]) -> bool {
        self != Self::Command
            && network != Access::Off
            && !command.iter().skip(2).any(|s| s == "--offline")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(args: &[&str]) -> Options {
        match crate::options::parse(args.iter().map(OsString::from)).unwrap() {
            crate::options::Parsed::Run(options) => *options,
            other => panic!("not a run: {other:?}"),
        }
    }

    #[test]
    fn discovery_uses_the_nearest_lock_within_the_project_boundary() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("workspace");
        let cwd = root.join("component");
        std::fs::create_dir_all(&cwd).unwrap();
        let workspace = crate::config::Workspace {
            root: root.clone(),
            cwd: cwd.clone(),
        };
        let mut cli = given(&["--install"]);
        std::fs::write(tmp.path().join("package-lock.json"), "{}").unwrap();
        assert!(discover(&workspace, &mut cli).is_err());
        std::fs::write(root.join("yarn.lock"), "").unwrap();
        discover(&workspace, &mut cli).unwrap();
        assert_eq!(cli.command, ["yarn", "install"]);
        assert!(cli.yarn_cache);
        std::fs::write(cwd.join("pnpm-lock.yaml"), "").unwrap();
        discover(&workspace, &mut cli).unwrap();
        assert_eq!(cli.command, ["pnpm", "install"]);
        assert!(cli.pnpm_cache && !cli.yarn_cache);
    }

    #[test]
    fn manager_offline_flag_restricts_the_fetch_phase() {
        for (flag, manager, verb, expected) in [
            ("--pnpm-cache", "pnpm", "i", Install::Pnpm),
            ("--strict-npm", "npm", "ci", Install::Npm),
        ] {
            let mut cli = given(&[flag, "--", manager, verb]);
            let mut plan = Effective::baseline("/project".into(), "/project".into());
            plan.network = Access::NpmRegistryOnly;
            let install = Install::select(&cli, &plan).unwrap();
            assert_eq!(install, expected);
            assert!(install.fetch_online(plan.network, &cli.command));
            assert!(!install.fetch_online(Access::Off, &cli.command));
            cli.command.push("--offline".into());
            assert_eq!(Install::select(&cli, &plan).unwrap(), expected);
            assert!(!install.fetch_online(plan.network, &cli.command));
        }
    }
}
