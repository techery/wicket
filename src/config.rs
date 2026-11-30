//! Trusted account settings select capabilities. Directory settings intersect them.
use crate::policy;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    #[default]
    Off,
    NpmRegistryOnly,
    #[serde(skip)]
    Profile,
    Full,
}
impl Access {
    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::NpmRegistryOnly => "npm-registry-only",
            Self::Profile => "profile",
            Self::Full => "full",
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Files {
    deny_read: Vec<PathBuf>,
    deny_write: Vec<PathBuf>,
    write_only: Option<Vec<PathBuf>>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Rule {
    policy: Option<String>,
    network: Option<Access>,
    deny_read: Vec<PathBuf>,
    deny_write: Vec<PathBuf>,
    write_only: Option<Vec<PathBuf>>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Local {
    requests: BTreeMap<String, crate::permissions::Profile>,
    defaults: Rule,
    files: Files,
    commands: BTreeMap<String, Rule>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Project {
    read: Vec<PathBuf>,
    files: Files,
    commands: BTreeMap<String, Rule>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Shell {
    strict_npm_ci: bool,
    wrap: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Personal {
    policy_trust: Option<crate::permissions::Trust>,
    defaults: Rule,
    shell: Shell,
    commands: BTreeMap<String, Rule>,
    projects: BTreeMap<PathBuf, Project>,
}

pub fn personal_dir(home: &Path) -> PathBuf {
    home.join(".config/wicket")
}
pub fn shim_dir(home: &Path) -> PathBuf {
    home.join(".local/share/wicket/shims")
}

pub(crate) fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    read_text(path)?
        .map(|text| toml::from_str(&text).with_context(|| format!("parse {}", path.display())))
        .transpose()
}

pub(crate) fn read_text(path: &Path) -> Result<Option<String>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1,
        "expected a regular configuration file without hard links: {}",
        path.display()
    );
    let mut s = String::new();
    const MAX: u64 = 256 * 1024;
    file.by_ref()
        .take(MAX + 1)
        .read_to_string(&mut s)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        s.len() <= MAX as usize,
        "config exceeds 256 KiB: {}",
        path.display()
    );
    Ok(Some(s))
}

// Existing path components must have fixed identities. An absent final tree
// is valid: install tools commonly create node_modules for the first time.
pub fn literal(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute() && !path.components().any(|p| p == Component::ParentDir),
        "expected an absolute literal path without '..': {}",
        path.display()
    );
    let mut existing = None;
    for part in path.ancestors() {
        match fs::symlink_metadata(part) {
            Ok(m) => {
                ensure!(
                    !m.is_symlink(),
                    "symlink in policy path: {}",
                    part.display()
                );
                existing.get_or_insert(part);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e).with_context(|| format!("inspect {}", part.display())),
        }
    }
    let prefix = existing.context("no existing ancestor for policy path")?;
    let mut resolved = policy::canonical(prefix)?;
    resolved.extend(path.strip_prefix(prefix)?.components());
    Ok(resolved)
}

impl Personal {
    pub fn load(home: &Path) -> Result<Self> {
        let path = literal(&personal_dir(home).join("config.toml"))?;
        let mut config: Self = read(&path)?.unwrap_or_default();
        for (key, project) in std::mem::take(&mut config.projects) {
            let physical = literal(&key)?;
            ensure!(
                config.projects.insert(physical, project).is_none(),
                "duplicate personal project: {}",
                key.display()
            );
        }
        for name in &config.shell.wrap {
            ensure!(
                !name.is_empty()
                    && name != "wicket"
                    && !name.starts_with(['.', '-'])
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
                "invalid wrapper name {name:?} in {}",
                path.display()
            );
        }
        Ok(config)
    }
    pub fn requires_signer(&self) -> bool {
        self.policy_trust.is_some()
    }
    pub fn wrappers(&self) -> &[String] {
        &self.shell.wrap
    }
}

#[derive(Debug, Default)]
pub struct Limits {
    pub writes: Vec<PathBuf>,
    pub deny_read: BTreeSet<PathBuf>,
    pub deny_write: BTreeSet<PathBuf>,
}

pub struct Effective {
    pub root: PathBuf,
    pub cwd: PathBuf,
    pub limits: Limits,
    pub reads: Vec<PathBuf>,
    pub network: Access,
    pub requested_network: Access,
    command_network: Option<Access>,
    pub policy_name: Option<String>,
    pub request: Option<crate::requests::Request>,
    pub policy: Option<crate::permissions::Loaded>,
    pub strict_npm: bool,
    pub trace: Vec<String>,
}

fn relative(base: &Path, value: &Path) -> Result<PathBuf> {
    ensure!(
        !value.as_os_str().is_empty()
            && !value.is_absolute()
            && value
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir)),
        "expected literal path relative to {}: {}",
        base.display(),
        value.display()
    );
    ensure!(
        !value
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|c| b"*?[]".contains(c)),
        "globs are unsupported; specify a literal directory or file: {value:?}"
    );
    literal(&base.join(value))
}

impl Effective {
    pub fn permits_receipts(&self) -> bool {
        self.policy_name.is_none()
            && !matches!(
                self.command_network,
                Some(Access::Off | Access::NpmRegistryOnly)
            )
    }
    pub fn baseline(root: PathBuf, cwd: PathBuf) -> Self {
        Self {
            limits: Limits {
                writes: vec![root.clone()],
                ..Default::default()
            },
            root,
            cwd,
            reads: Vec::new(),
            network: Access::Off,
            requested_network: Access::Off,
            command_network: None,
            policy: None,
            policy_name: None,
            request: None,
            strict_npm: false,
            trace: Vec::new(),
        }
    }

    fn files(
        &mut self,
        base: &Path,
        read: &[PathBuf],
        write: &[PathBuf],
        only: Option<&[PathBuf]>,
    ) -> Result<()> {
        for p in read {
            self.limits.deny_read.insert(relative(base, p)?);
        }
        for p in write {
            self.limits.deny_write.insert(relative(base, p)?);
        }
        if let Some(paths) = only {
            let mut intersection = BTreeSet::new();
            for p in paths {
                let bound = relative(base, p)?;
                for old in &self.limits.writes {
                    if bound.starts_with(old) {
                        intersection.insert(bound.clone());
                    } else if old.starts_with(&bound) {
                        intersection.insert(old.clone());
                    }
                }
            }
            self.limits.writes = intersection.into_iter().collect();
        }
        Ok(())
    }
    fn apply(&mut self, rule: &Rule, base: &Path, local: bool, label: &str) -> Result<()> {
        if let Some(name) = &rule.policy {
            ensure!(
                !local && rule.network.is_none(),
                "only personal rules may select a policy, separately from network"
            );
            self.network = Access::Profile;
            self.policy_name = Some(name.clone());
            self.trace
                .push(format!("  {label}: selected policy {name}"));
        }
        if let Some(access) = rule.network {
            self.network =
                if local && self.network == Access::Profile && access == Access::NpmRegistryOnly {
                    Access::Off
                } else if local {
                    self.network.min(access)
                } else {
                    self.policy_name = None;
                    access
                };
            self.trace.push(format!(
                "  {label}: requested {}, effective {}",
                access.name(),
                self.network.name()
            ));
        }
        self.files(
            base,
            &rule.deny_read,
            &rule.deny_write,
            rule.write_only.as_deref(),
        )?;
        self.note_files(
            label,
            &rule.deny_read,
            &rule.deny_write,
            rule.write_only.as_deref(),
        );
        Ok(())
    }
    fn note_files(
        &mut self,
        label: &str,
        read: &[PathBuf],
        write: &[PathBuf],
        only: Option<&[PathBuf]>,
    ) {
        if !read.is_empty() || !write.is_empty() || only.is_some() {
            self.trace.push(format!(
                "  {label}: deny_read={read:?} deny_write={write:?} write_only={only:?}"
            ));
        }
    }
    fn layer(
        &mut self,
        base: &Path,
        files: &Files,
        cmds: &BTreeMap<String, Rule>,
        command: &[OsString],
        local: bool,
    ) -> Result<()> {
        self.files(
            base,
            &files.deny_read,
            &files.deny_write,
            files.write_only.as_deref(),
        )?;
        self.note_files(
            "files",
            &files.deny_read,
            &files.deny_write,
            files.write_only.as_deref(),
        );
        self.commands(base, cmds, command, local)
    }
    fn commands(
        &mut self,
        base: &Path,
        cmds: &BTreeMap<String, Rule>,
        command: &[OsString],
        local: bool,
    ) -> Result<()> {
        let keys = matching_keys(cmds, command)?;
        for key in &keys {
            if let Some(rule) = cmds.get(key) {
                self.apply(rule, base, local, key)?;
                if !local && (rule.network.is_some() || rule.policy.is_some()) {
                    self.command_network = rule.network;
                }
            }
        }
        Ok(())
    }
}

fn matching_keys<T>(rules: &BTreeMap<String, T>, command: &[OsString]) -> Result<Vec<String>> {
    for key in rules.keys() {
        let parts: Vec<_> = key.split(' ').collect();
        ensure!(
            (parts.len() <= 2
                || (parts.len() == 3
                    && matches!(parts[0], "npm" | "pnpm" | "yarn")
                    && parts[1] == "run"))
                && parts.iter().enumerate().all(|(index, s)| !s.is_empty()
                    && !s.starts_with('-')
                    && s.bytes().all(|c| c.is_ascii_alphanumeric()
                        || b"-_.".contains(&c)
                        || (index == 2 && c == b':'))),
            "invalid command selector {key:?}"
        );
    }
    let Some(program) = command[0].to_str() else {
        return Ok(vec![]);
    };
    let keys = if rules
        .keys()
        .any(|k| k.split_once(' ').is_some_and(|(p, _)| p == program))
    {
        let scripts = rules.keys().any(|key| {
            key.strip_prefix(program)
                .is_some_and(|rest| rest.starts_with(" run "))
        });
        keys(command, scripts)?
    } else {
        vec![program.to_owned()]
    };
    Ok(keys)
}

fn npm_positional<'a>(
    args: &mut std::slice::Iter<'a, OsString>,
    options_ended: &mut bool,
) -> Result<Option<&'a str>> {
    while let Some(arg) = args.next() {
        let Some(s) = arg.to_str() else {
            return Ok(None);
        };
        if *options_ended || !s.starts_with('-') {
            return Ok(Some(s));
        }
        match s {
            "--" => *options_ended = true,
            "--prefix" | "--workspace" | "-w" | "--registry" | "--userconfig" => {
                ensure!(args.next().is_some(), "missing argument for npm {s}");
            }
            "--global" | "-g" | "--offline" | "--ignore-scripts" | "--no-audit" | "--no-fund"
            | "--silent" | "-s" | "--verbose" | "--workspaces" => {}
            _ if s.starts_with("--") && s.contains('=') => {}
            _ if args.len() == 0 => return Ok(None),
            _ => bail!(
                "cannot resolve npm command selector after {s:?}; put the command and script name first"
            ),
        }
    }
    Ok(None)
}

fn keys(command: &[OsString], match_scripts: bool) -> Result<Vec<String>> {
    let Some(program) = command[0].to_str() else {
        return Ok(vec![]);
    };
    if program.contains('/') {
        return Ok(vec![]);
    }
    let mut keys = vec![program.to_owned()];
    let mut args = command[1..].iter();
    let mut options_ended = false;
    let subcommand = if program == "npm" {
        npm_positional(&mut args, &mut options_ended)?
    } else if program == "yarn" && command.len() == 1 {
        Some("install")
    } else {
        args.next().and_then(|s| s.to_str())
    };
    if let Some(arg) = subcommand {
        let verb = match (program, arg) {
            (
                "npm",
                "i" | "add" | "in" | "ins" | "inst" | "insta" | "instal" | "isnt" | "isnta"
                | "isntal" | "isntall",
            ) => "install",
            ("npm", "clean-install" | "ic" | "install-clean" | "isntall-clean") => "ci",
            ("npm", "run-script" | "rum" | "urn") => "run",
            ("npm", "t" | "tst") => "test",
            _ => arg,
        };
        // Existing policies may select one of these spellings explicitly.
        if matches!(
            (program, arg),
            ("npm", "run-script" | "rum" | "urn" | "t" | "tst")
        ) {
            keys.push(format!("{program} {arg}"));
        }
        keys.push(format!("{program} {verb}"));
        if match_scripts && verb == "run" && matches!(program, "npm" | "pnpm" | "yarn") {
            let script = if program == "npm" {
                npm_positional(&mut args, &mut options_ended)?
            } else {
                args.next().and_then(|s| s.to_str())
            };
            if let Some(script) = script {
                keys.push(format!("{program} run {script}"));
            }
        }
    }
    Ok(keys)
}

#[cfg(test)]
pub fn resolve(
    home: &Path,
    invocation: &Path,
    explicit: Option<&Path>,
    command: &[OsString],
    requested: Option<Access>,
) -> Result<Effective> {
    let personal = Personal::load(home)?;
    let workspace = Workspace::new(&personal, invocation, explicit)?;
    resolve_named(home, &personal, workspace, command, requested, None)
}

pub struct Workspace {
    pub root: PathBuf,
    pub cwd: PathBuf,
}

impl Workspace {
    pub fn new(personal: &Personal, invocation: &Path, explicit: Option<&Path>) -> Result<Self> {
        let explicit = explicit.map(policy::canonical).transpose()?;
        let invocation = policy::canonical(invocation)?;
        let cwd = match &explicit {
            Some(root) if !invocation.starts_with(root) => root.clone(),
            _ => invocation,
        };
        let root = explicit.unwrap_or_else(|| {
            cwd.ancestors()
                .find(|dir| personal.projects.contains_key(*dir))
                .unwrap_or(&cwd)
                .to_owned()
        });
        Ok(Self { root, cwd })
    }
}

pub fn resolve_named(
    home: &Path,
    global: &Personal,
    workspace: Workspace,
    command: &[OsString],
    requested: Option<Access>,
    named: Option<&str>,
) -> Result<Effective> {
    let file = personal_dir(home).join("config.toml");
    let Workspace { root, cwd } = workspace;
    let mut scopes: Vec<_> = cwd.ancestors().collect();
    scopes.reverse();
    let mut result = Effective::baseline(root.clone(), cwd.clone());
    if global.shell.strict_npm_ci && command.first().is_some_and(|s| s == "npm") {
        result.strict_npm = keys(command, false)?.iter().any(|k| k == "npm ci");
        if result.strict_npm {
            result
                .trace
                .push("personal shell.strict_npm_ci = true".into());
        }
    }
    result.trace.push(format!(
        "personal {}{}",
        file.display(),
        if file.exists() { "" } else { " (absent)" }
    ));
    result
        .apply(&global.defaults, &root, false, "defaults")
        .with_context(|| file.display().to_string())?;
    result
        .commands(&root, &global.commands, command, false)
        .with_context(|| file.display().to_string())?;
    for &dir in &scopes {
        if let Some(p) = global.projects.get(dir) {
            result
                .trace
                .push(format!("personal project {}", dir.display()));
            for read in &p.read {
                let read = literal(read)?;
                fs::metadata(&read).with_context(|| format!("personal read grant {read:?}"))?;
                result.trace.push(format!("  personal read: {read:?}"));
                result.reads.push(read);
            }
            result.layer(dir, &p.files, &p.commands, command, false)?;
        }
    }
    if let Some(name) = named {
        result.network = Access::Profile;
        result.policy_name = Some(name.to_owned());
        result.trace.push(format!("CLI: selected policy {name}"));
    }
    if let Some(name) = &result.policy_name {
        ensure!(
            requested.is_none_or(|r| r == Access::Off),
            "selected policy cannot be combined with an unrestricted or public registry grant"
        );
        result.policy = Some(crate::permissions::load(
            home,
            name,
            global.policy_trust.as_ref(),
        )?);
    }
    let mut layers = Vec::new();
    for dir in scopes {
        if dir == home || home.starts_with(dir) || Path::new("/private/tmp").starts_with(dir) {
            continue;
        }
        let path = dir.join(".wicket.toml");
        if let Some(mut local) = read::<Local>(&path)? {
            if !local.requests.is_empty() {
                for selector in matching_keys(&local.requests, command)? {
                    if let Some(profile) = local.requests.remove(&selector) {
                        ensure!(
                            result.request.is_none(),
                            "multiple matching endpoint requests; keep one per command"
                        );
                        result.request = Some(crate::requests::Request::new(
                            path.clone(),
                            selector,
                            profile,
                        )?);
                    }
                }
            }
            layers.push((dir, path, local));
        }
    }
    let local_approval = global.policy_trust.is_none() && result.permits_receipts();
    if let Some(req) = &mut result.request {
        ensure!(
            requested.is_none_or(|a| a == Access::Off),
            "project requests conflict with explicit broad network flags"
        );
        if let Some(policy) = &result.policy {
            ensure!(
                policy.profile.npm_registry.is_none(),
                "runtime request conflicts with registry profile"
            );
            req.check(format!("profile {}", policy.name), &policy.profile);
        } else if local_approval {
            req.check_receipt(home)?;
        }
        result.trace.push(req.description());
        if req.approval.is_some() {
            result.network = Access::Profile;
            if let Some(policy) = &mut result.policy {
                policy.profile = req.permissions.clone();
            } else {
                result.policy = Some(crate::permissions::Loaded {
                    name: "project_request".into(),
                    digest: req.sha256.clone(),
                    signer: None,
                    profile: req.permissions.clone(),
                });
            }
        } else {
            result.network = Access::Off;
        }
    }
    if let Some(access) = requested {
        result.network = access;
        result.trace.push(format!("CLI: {}", access.name()));
    }
    result.requested_network = result.network;
    for (dir, path, local) in layers {
        result.trace.push(format!("directory {}", path.display()));
        result
            .apply(&local.defaults, dir, true, "defaults")
            .with_context(|| path.display().to_string())?;
        result
            .layer(dir, &local.files, &local.commands, command, true)
            .with_context(|| path.display().to_string())?;
        result.limits.deny_write.insert(path);
    }
    let cache = crate::package_cache::root(home);
    result.limits.deny_read.insert(cache.clone());
    result
        .limits
        .deny_write
        .insert(home.join(".cache/node/corepack/v1/yarn"));
    for sensitive in [personal_dir(home), shim_dir(home), cache] {
        // Check existing ancestors by inode too (APFS alternate path spellings).
        for p in sensitive.ancestors() {
            if p.exists() && policy::contains(&root, p)? {
                bail!(
                    "project contains trusted settings or shims: {}",
                    sensitive.display()
                );
            }
        }
        if sensitive.exists() && policy::contains(&sensitive, &root)? {
            bail!("project inside trusted settings or shims");
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_script_rules_apply_after_global_options_and_to_run_aliases() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let project = home.join("project");
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join(".wicket.toml"),
            "[commands.'npm run dev']\nnetwork='off'\nwrite_only=[]\n",
        )
        .unwrap();
        for args in [
            vec!["npm", "run", "dev", "--", "--silent"],
            vec!["npm", "--workspace", "web", "run", "--silent", "dev"],
            vec!["npm", "--workspace=web", "run-script", "dev"],
            vec!["npm", "run", "--", "dev"],
        ] {
            let args: Vec<_> = args.into_iter().map(OsString::from).collect();
            let plan = resolve(&home, &project, None, &args, Some(Access::Full)).unwrap();
            assert_eq!(plan.network, Access::Off, "{args:?}");
            assert!(plan.limits.writes.is_empty(), "{args:?}");
        }
        let args = ["npm", "run", "build", "--", "dev"].map(OsString::from);
        let plan = resolve(&home, &project, None, &args, Some(Access::Full)).unwrap();
        assert_eq!(plan.network, Access::Full);
        assert_eq!(plan.limits.writes, [project]);
    }

    #[test]
    fn receipt_is_bound_to_command_checkout_and_reviewed_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let project = home.join("one");
        let other = home.join("two");
        for dir in [&project, &other] {
            fs::create_dir(dir).unwrap();
        }
        let file = project.join(".wicket.toml");
        let declaration = "[requests.'npm test']\nlisten_ephemeral=true\nconnect_ephemeral=true";
        fs::write(&file, declaration).unwrap();
        let cmd = ["npm", "test"].map(OsString::from);
        let resolve_at = |dir: &Path| resolve(&home, dir, None, &cmd, None).unwrap();
        let pending = resolve_at(&project).request.unwrap();
        assert!(pending.approval.is_none());
        assert!(pending.approve(&home, "outdated").is_err());
        pending.approve(&home, &pending.sha256).unwrap();
        assert_eq!(resolve_at(&project).network, Access::Profile);
        fs::write(other.join(".wicket.toml"), declaration).unwrap();
        assert!(resolve_at(&other).request.unwrap().approval.is_none());
        fs::write(&file, declaration.replace("npm test", "npm run dev")).unwrap();
        let dev = resolve(
            &home,
            &project,
            None,
            &["npm", "run", "dev"].map(OsString::from),
            None,
        )
        .unwrap();
        assert!(dev.request.unwrap().approval.is_none());
        fs::write(&file, format!("{declaration}\nconnect_local=[5432]")).unwrap();
        let expanded = resolve_at(&project).request.unwrap();
        assert_eq!(
            expanded.missing,
            BTreeSet::from(["connect_local 5432".into()])
        );
        assert!(expanded.approve(&home, &pending.sha256).is_err());
        fs::write(&file, "[requests.'npm test']\nlisten_ephemeral=true").unwrap();
        let narrowed = resolve_at(&project);
        assert_eq!(narrowed.network, Access::Profile);
        assert!(!narrowed.policy.unwrap().profile.connect_ephemeral);
        fs::write(&file, format!("{declaration}\n[defaults]\nnetwork='off'")).unwrap();
        assert_eq!(resolve_at(&project).network, Access::Off);
        fs::write(&file, declaration).unwrap();
        let trusted = personal_dir(&home).join("config.toml");
        fs::write(&trusted, "[commands.'npm test']\nnetwork='off'").unwrap();
        assert!(resolve_at(&project).request.unwrap().approval.is_none());
        fs::write(&trusted, "[policy_trust]\nprincipal='team'").unwrap();
        assert!(resolve_at(&project).request.unwrap().approval.is_none());
    }

    #[test]
    fn guide_examples_resolve_dev_build_and_test_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let project = home.join("repo");
        let settings = personal_dir(&home);
        fs::create_dir(&project).unwrap();
        fs::create_dir_all(settings.join("policies")).unwrap();
        let guide = include_str!("../docs/agent-guide.md");
        let mut examples = guide
            .split("```toml\n")
            .skip(1)
            .map(|block| block.split_once("\n```").unwrap().0);
        fs::write(project.join(".wicket.toml"), examples.next().unwrap()).unwrap();
        let personal = examples
            .next()
            .unwrap()
            .replace("/Users/me/work/shop", project.to_str().unwrap());
        fs::write(settings.join("config.toml"), personal).unwrap();
        fs::write(
            settings.join("policies/web_dev.toml"),
            examples.next().unwrap(),
        )
        .unwrap();
        let dev = resolve(
            &home,
            &project,
            None,
            &["npm", "run", "dev"].map(OsString::from),
            None,
        )
        .unwrap();
        assert_eq!(dev.network, Access::Profile);
        assert_eq!(
            dev.policy.unwrap().profile.listen_local,
            BTreeSet::from([5173])
        );
        let build = resolve(
            &home,
            &project,
            None,
            &["npm", "run", "build"].map(OsString::from),
            None,
        )
        .unwrap();
        assert_eq!(build.network, Access::Off);
        assert_eq!(
            build.limits.writes,
            [
                project.join("dist"),
                project.join("node_modules/.vite-temp")
            ]
        );
        let test = resolve(
            &home,
            &project,
            None,
            &["npm", "test"].map(OsString::from),
            Some(Access::Full),
        )
        .unwrap();
        assert_eq!(test.network, Access::Off);
        assert!(test.limits.deny_read.contains(&project.join(".npmrc")));
    }

    #[test]
    fn trusted_scope_inherits_without_changing_workdir_and_children_only_restrict() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let root = home.join("repo");
        let cwd = root.join("packages/web");
        let sdk = home.join("sdk");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&sdk).unwrap();
        fs::create_dir_all(personal_dir(&home)).unwrap();
        fs::write(personal_dir(&home).join("config.toml"), format!(
            "[commands.'npm ci']\nnetwork='npm-registry-only'\n[projects.{root:?}]\nread=[{sdk:?}]"
        )).unwrap();
        fs::write(
            root.join(".wicket.toml"),
            "[files]\nwrite_only=['packages/web/out']\ndeny_read=['secrets']",
        )
        .unwrap();
        fs::write(
            cwd.join(".wicket.toml"),
            "[commands.'npm ci']\nnetwork='full'\nwrite_only=['out/tmp','etc']",
        )
        .unwrap();
        let cmd = ["npm", "--prefix", ".", "ic"].map(OsString::from);
        let result = resolve(&home, &cwd, None, &cmd, None).unwrap();
        assert_eq!(result.cwd, cwd);
        assert_eq!(result.root, root);
        assert_eq!(result.reads, [sdk]);
        assert_eq!(result.network, Access::NpmRegistryOnly);
        assert_eq!(result.limits.writes, [cwd.join("out/tmp")]);
        assert!(result.limits.deny_read.contains(&root.join("secrets")));
        assert_eq!(
            resolve(&home, &cwd, None, &cmd, Some(Access::Off))
                .unwrap()
                .network,
            Access::Off
        );
    }

    #[test]
    fn untrusted_folder_cannot_grant_itself_a_parent_or_external_read() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let cwd = home.join("repo/app");
        fs::create_dir_all(&cwd).unwrap();
        let local = home.join("repo/.wicket.toml");
        fs::write(&local, "[defaults]\nnetwork='full'").unwrap();
        let cmd = ["true".into()];
        let result = resolve(&home, &cwd, None, &cmd, None).unwrap();
        assert_eq!(result.root, cwd);
        assert_eq!(result.network, Access::Off);
        for data in [
            "[files]\nread=['/etc']",
            "[files]\nwrite_only=['../x']",
            "[files]\ndeny_read=['private/**']",
            "[files]\ndeny_read=wrong",
        ] {
            fs::write(&local, data).unwrap();
            let error = resolve(&home, &cwd, None, &cmd, None).err().unwrap();
            assert!(format!("{error:#}").contains(local.to_str().unwrap()));
        }
    }

    #[test]
    fn apfs_data_and_public_spellings_select_the_same_personal_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let home = policy::canonical(tmp.path()).unwrap();
        let root = home.join("repo");
        let cwd = root.join("src");
        fs::create_dir_all(&cwd).unwrap();
        let alias = Path::new("/System/Volumes/Data").join(root.strip_prefix("/").unwrap());
        // A caller can put TMPDIR on a different volume with no Data firmlink.
        if !alias.exists() {
            return;
        }
        fs::create_dir_all(personal_dir(&home)).unwrap();
        let file = personal_dir(&home).join("config.toml");
        for (key, launch) in [(&alias, cwd.clone()), (&root, alias.join("src"))] {
            fs::write(
                &file,
                format!("[projects.{key:?}.files]\ndeny_read=['secret']"),
            )
            .unwrap();
            let result = resolve(&home, &launch, None, &["true".into()], None).unwrap();
            assert_eq!(result.root, root);
            assert_eq!(result.cwd, cwd);
            assert!(result.limits.deny_read.contains(&root.join("secret")));
        }
    }

    #[test]
    fn symlinked_config_or_path_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let project = home.join("repo");
        fs::create_dir(&project).unwrap();
        let policy = project.join(".wicket.toml");
        let cmd = ["true".into()];
        std::os::unix::fs::symlink(home.join("missing"), &policy).unwrap();
        assert!(resolve(&home, &project, None, &cmd, None).is_err());
        fs::remove_file(&policy).unwrap();
        fs::write(&policy, "[files]\nwrite_only=['output']").unwrap();
        std::os::unix::fs::symlink(&home, project.join("output")).unwrap();
        assert!(resolve(&home, &project, None, &cmd, None).is_err());
    }
}

#[cfg(test)]
mod strict_shell_tests {
    use super::*;
    #[test]
    fn personal_setting_applies_to_npm_ci_and_local_rules_can_still_close_network() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let p = home.join("project");
        fs::create_dir_all(personal_dir(&home)).unwrap();
        fs::create_dir(&p).unwrap();
        fs::write(
            personal_dir(&home).join("config.toml"),
            "[shell]\nstrict_npm_ci=true\n[commands.'npm ci']\nnetwork='npm-registry-only'",
        )
        .unwrap();
        fs::write(p.join(".wicket.toml"), "[defaults]\nnetwork='off'").unwrap();
        for (verb, strict) in [
            ("ci", true),
            ("ic", true),
            ("install", false),
            ("test", false),
        ] {
            let plan = resolve(&home, &p, None, &["npm".into(), verb.into()], None).unwrap();
            assert_eq!(plan.strict_npm, strict);
            assert_eq!(plan.network, Access::Off);
        }
    }
}
