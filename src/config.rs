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
    // What the project asks to reach. The type holds nothing else, so a
    // project file cannot carry the account's keys.
    requests: BTreeMap<String, crate::permissions::Grants>,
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

// Standing equivalents of --env, --apple-clt and --toolchain. A PATH wrapper
// cannot take launcher options, so the account settings carry them.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Sandbox {
    pass_env: Vec<String>,
    apple_clt: bool,
    toolchains: Vec<PathBuf>,
    git_write: bool,
    allow_pty: bool,
    allow_local_binding: bool,
    allow_apple_events: bool,
    allow_trust_service: bool,
    report_denials: bool,
    live_denials: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Personal {
    // The resolved settings file, which may sit behind a dotfile symlink.
    #[serde(skip)]
    source: PathBuf,
    sandbox: Sandbox,
    policy_trust: Option<crate::permissions::Trust>,
    // How this machine reaches the network, for every run: the proxy and
    // the services of a profile, and the steps that fetch packages.
    network: crate::permissions::Machine,
    // Where named credentials come from, for every profile.
    secrets: BTreeMap<String, crate::permissions::Program>,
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

// Account settings often sit behind a dotfile manager's symlinks. Resolve the
// links once and use the physical location. Callers confirm with `outside`
// that it is not somewhere the sandboxed command can write.
pub fn trusted(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute() && !path.components().any(|p| p == Component::ParentDir),
        "expected an absolute settings path without '..': {}",
        path.display()
    );
    for part in path.ancestors() {
        match fs::symlink_metadata(part) {
            Ok(_) => {
                let mut resolved = policy::canonical(part)?;
                resolved.extend(path.strip_prefix(part)?.components());
                return Ok(resolved);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e).with_context(|| format!("inspect {}", part.display())),
        }
    }
    bail!("no existing ancestor for settings path")
}

/// A program the launcher runs outside the sandbox must not be one the
/// sandboxed command can replace. Tools are often installed as links, so
/// the file the name leads to is the one that is checked.
fn outside_program(root: &Path, program: &Path) -> Result<()> {
    let resolved = fs::canonicalize(program)
        .with_context(|| format!("a program the settings name: {}", program.display()))?;
    outside(root, &resolved)
}

pub fn outside(root: &Path, file: &Path) -> Result<()> {
    ensure!(
        !file.starts_with(root) && !(file.exists() && policy::contains(root, file)?),
        "project contains trusted settings or shims: {}",
        file.display()
    );
    Ok(())
}

// Values the launcher sets itself, and loader variables, are never forwarded.
pub fn env_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && !matches!(name, "HOME" | "CFFIXED_USER_HOME" | "TMPDIR" | "PATH")
            && !name.starts_with("WICKET_")
            && !name.starts_with("DYLD_"),
        "cannot pass environment variable {name:?} to the command"
    );
    Ok(())
}

impl Personal {
    pub fn load(home: &Path) -> Result<Self> {
        let path = trusted(&personal_dir(home).join("config.toml"))?;
        let mut config: Self = read(&path)?.unwrap_or_default();
        for name in &config.sandbox.pass_env {
            env_name(name).with_context(|| path.display().to_string())?;
        }
        for prefix in &config.sandbox.toolchains {
            ensure!(
                prefix.is_absolute(),
                "expected an absolute toolchain prefix in {}: {}",
                path.display(),
                prefix.display()
            );
        }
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
        config.source = path;
        Ok(config)
    }
    pub fn requires_signer(&self) -> bool {
        self.policy_trust.is_some()
    }
    /// The signer whose signature every profile has to carry, if any.
    pub fn policy_trust(&self) -> Option<&crate::permissions::Trust> {
        self.policy_trust.as_ref()
    }
    /// How this machine reaches the network, for every run.
    pub fn network(&self) -> &crate::permissions::Machine {
        &self.network
    }
    /// Where named credentials come from, for every profile.
    pub fn secrets(&self) -> &BTreeMap<String, crate::permissions::Program> {
        &self.secrets
    }
    pub fn wrappers(&self) -> &[String] {
        &self.shell.wrap
    }
}

#[derive(Debug, Default)]
pub struct Limits {
    pub list_dirs: Vec<PathBuf>,
    pub writes: Vec<PathBuf>,
    pub deny_read: BTreeSet<PathBuf>,
    pub deny_write: BTreeSet<PathBuf>,
    // The same by pattern, for files with a kind of name and no fixed place.
    pub deny_read_globs: BTreeSet<crate::glob::Glob>,
    pub deny_write_globs: BTreeSet<crate::glob::Glob>,
    // Let Git record work in the project repository. Hooks, configuration and
    // redirects stay fixed.
    pub git_write: bool,
    // Let the command create pseudo-terminals. It cannot open existing ones.
    pub allow_pty: bool,
    // Let the command listen on any local port, on any address, and connect
    // to any port of this machine's loopback. The plain switch: a profile's
    // listen_local and connect_local name single ports instead.
    pub allow_local_binding: bool,
    // Let the command send Apple Events and ask Launch Services to open
    // files and applications. What it opens runs outside the sandbox.
    pub allow_apple_events: bool,
    // Let the command ask the system's trust service about a certificate
    // in a run held to named hosts. General network access includes it.
    pub allow_trust_service: bool,
    // Marker attached to kernel denials for the optional report.
    pub denial_tag: Option<String>,
}

pub struct Effective {
    pub root: PathBuf,
    pub cwd: PathBuf,
    pub limits: Limits,
    pub reads: Vec<PathBuf>,
    pub network: Access,
    pub requested_network: Access,
    command_network: Option<Access>,
    // Whether an account rule said what network this command gets.
    network_chosen: bool,
    pub policy_name: Option<String>,
    pub request: Option<crate::requests::Request>,
    pub policy: Option<crate::permissions::Loaded>,
    // The account's network settings with the selected profile's laid over
    // them, and every program that prints a credential.
    pub machine: crate::permissions::Machine,
    pub secrets: BTreeMap<String, crate::permissions::Program>,
    pub strict_npm: bool,
    pub pass_env: Vec<String>,
    pub apple_clt: bool,
    pub toolchains: Vec<PathBuf>,
    pub report_denials: bool,
    // Print each denial as it happens, and not only the list at the end.
    pub live_denials: bool,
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
        "write_only takes directories and files, and deny_read and deny_write also patterns: {value:?}"
    );
    literal(&base.join(value))
}

// An entry of deny_read or deny_write: a path, or a pattern for names.
enum Denied {
    Path(PathBuf),
    Pattern(crate::glob::Glob),
}

fn denied(base: &Path, value: &Path) -> Result<Denied> {
    if !crate::glob::is_pattern(value) {
        return relative(base, value).map(Denied::Path);
    }
    let pattern = value
        .to_str()
        .with_context(|| format!("a pattern is text: {value:?}"))?;
    crate::glob::Glob::new(literal(base)?, pattern)
        .map(Denied::Pattern)
        .with_context(|| format!("pattern {pattern:?}"))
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
            network_chosen: false,
            policy: None,
            policy_name: None,
            request: None,
            machine: Default::default(),
            secrets: BTreeMap::new(),
            strict_npm: false,
            pass_env: Vec::new(),
            apple_clt: false,
            toolchains: Vec::new(),
            report_denials: false,
            live_denials: false,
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
            match denied(base, p)? {
                Denied::Path(path) => self.limits.deny_read.insert(path),
                Denied::Pattern(glob) => self.limits.deny_read_globs.insert(glob),
            };
        }
        for p in write {
            match denied(base, p)? {
                Denied::Path(path) => self.limits.deny_write.insert(path),
                Denied::Pattern(glob) => self.limits.deny_write_globs.insert(glob),
            };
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
        if !local && (rule.policy.is_some() || rule.network.is_some()) {
            self.network_chosen = true;
        }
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
        let keys = matching_keys(cmds, command, local)?;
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

// Directory rules only narrow, so they also apply to a tool started by path
// (`/bin/sh`, `./node_modules/.bin/vite`). Account rules and project requests
// can grant, and they match the bare command name only.
fn matching_keys<T>(
    rules: &BTreeMap<String, T>,
    command: &[OsString],
    by_name: bool,
) -> Result<Vec<String>> {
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
    let program = if by_name {
        Path::new(program)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(program)
    } else {
        program
    };
    let keys = if rules
        .keys()
        .any(|k| k.split_once(' ').is_some_and(|(p, _)| p == program))
    {
        let scripts = rules.keys().any(|key| {
            key.strip_prefix(program)
                .is_some_and(|rest| rest.starts_with(" run "))
        });
        keys(program, &command[1..], scripts)?
    } else {
        vec![program.to_owned()]
    };
    Ok(keys)
}

fn positional<'a>(
    program: &str,
    args: &mut std::slice::Iter<'a, OsString>,
    options_ended: &mut bool,
) -> Result<Option<&'a str>> {
    let (valued, plain): (&[&str], &[&str]) = if program == "pnpm" {
        (
            &[
                "--filter",
                "-F",
                "--filter-prod",
                "--dir",
                "-C",
                "--reporter",
                "--loglevel",
            ],
            &[
                "--recursive",
                "-r",
                "--workspace-root",
                "-w",
                "--offline",
                "--ignore-scripts",
                "--silent",
                "-s",
                "--frozen-lockfile",
                "--parallel",
                "--stream",
                "--if-present",
            ],
        )
    } else {
        (
            &[
                "--prefix",
                "--workspace",
                "-w",
                "--registry",
                "--userconfig",
            ],
            &[
                "--global",
                "-g",
                "--offline",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--silent",
                "-s",
                "--verbose",
                "--workspaces",
            ],
        )
    };
    while let Some(arg) = args.next() {
        let Some(s) = arg.to_str() else {
            return Ok(None);
        };
        if *options_ended || !s.starts_with('-') {
            return Ok(Some(s));
        }
        match s {
            "--" => *options_ended = true,
            _ if valued.contains(&s) => {
                ensure!(args.next().is_some(), "missing argument for {program} {s}");
            }
            _ if plain.contains(&s) => {}
            _ if s.starts_with("--") && s.contains('=') => {}
            _ if args.len() == 0 => return Ok(None),
            _ => bail!(
                "cannot resolve {program} command selector after {s:?}; put the command and script name first"
            ),
        }
    }
    Ok(None)
}

fn keys(program: &str, rest: &[OsString], match_scripts: bool) -> Result<Vec<String>> {
    if program.contains('/') {
        return Ok(vec![]);
    }
    let mut keys = vec![program.to_owned()];
    let mut args = rest.iter();
    let mut options_ended = false;
    let subcommand = if matches!(program, "npm" | "pnpm") {
        positional(program, &mut args, &mut options_ended)?
    } else if program == "yarn" && rest.is_empty() {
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
            let script = if matches!(program, "npm" | "pnpm") {
                positional(program, &mut args, &mut options_ended)?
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
    resolve_named(home, &personal, workspace, command, requested, None, false)
}

/// A profile the invocation selects over the account's rules.
#[derive(Clone, Copy)]
pub enum Chosen<'a> {
    /// One of the account's, by name.
    Named(&'a str),
    /// A file elsewhere, outside the project.
    File(&'a Path),
    /// Bytes from a descriptor, or from a program that embeds Wicket.
    Text {
        name: &'a str,
        data: &'a [u8],
        source: &'a str,
    },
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
    chosen: Option<Chosen<'_>>,
    // The invocation has someone to ask about hosts, or sends lists of
    // them while the command runs.
    open_ended: bool,
) -> Result<Effective> {
    let file = personal_dir(home).join("config.toml");
    let Workspace { root, cwd } = workspace;
    let mut scopes: Vec<_> = cwd.ancestors().collect();
    scopes.reverse();
    let mut result = Effective::baseline(root.clone(), cwd.clone());
    if global.shell.strict_npm_ci && command.first().is_some_and(|s| s == "npm") {
        result.strict_npm = keys("npm", &command[1..], false)?
            .iter()
            .any(|k| k == "npm ci");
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
    let settings = trusted(&personal_dir(home))?;
    if !global.source.as_os_str().is_empty() {
        outside(&root, &global.source)?;
    }
    result.pass_env = global.sandbox.pass_env.clone();
    result.apple_clt = global.sandbox.apple_clt;
    result.toolchains = global.sandbox.toolchains.clone();
    result.limits.git_write = global.sandbox.git_write;
    result.limits.allow_pty = global.sandbox.allow_pty;
    result.limits.allow_local_binding = global.sandbox.allow_local_binding;
    result.limits.allow_apple_events = global.sandbox.allow_apple_events;
    result.limits.allow_trust_service = global.sandbox.allow_trust_service;
    result.report_denials = global.sandbox.report_denials;
    result.live_denials = global.sandbox.live_denials;
    if !result.pass_env.is_empty()
        || result.apple_clt
        || !result.toolchains.is_empty()
        || result.limits.git_write
    {
        result.trace.push(format!(
            "  sandbox: pass_env={:?} apple_clt={} toolchains={:?} git_write={}",
            result.pass_env, result.apple_clt, result.toolchains, result.limits.git_write
        ));
    }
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
    let trust = global.policy_trust.as_ref();
    let external = match chosen {
        Some(Chosen::Named(name)) => {
            result.policy_name = Some(name.to_owned());
            result.trace.push(format!("CLI: selected policy {name}"));
            None
        }
        Some(Chosen::File(path)) => {
            let loaded = crate::permissions::load_file(home, path, trust)?;
            result.trace.push(format!("CLI: policy file {path:?}"));
            Some(loaded)
        }
        Some(Chosen::Text { name, data, source }) => {
            let loaded = crate::permissions::load_text(name, data, source, trust)?;
            result
                .trace
                .push(format!("CLI: policy {name} from {source}"));
            Some(loaded)
        }
        None => None,
    };
    if chosen.is_some() {
        result.network = Access::Profile;
    }
    if external.is_some() {
        // The invocation's profile replaces one an account rule named.
        result.policy_name = None;
    }
    let loaded = match (external, &result.policy_name) {
        (Some(loaded), _) => Some(loaded),
        (None, Some(name)) => Some(crate::permissions::load(home, name, trust)?),
        (None, None) => None,
    };
    if let Some(loaded) = loaded {
        ensure!(
            requested.is_none_or(|r| r == Access::Off),
            "selected policy cannot be combined with an unrestricted or public registry grant"
        );
        for file in loaded
            .files
            .iter()
            .chain(loaded.profile.machine.trust_files())
        {
            outside(&root, file).context(
                "a profile and the files that vouch for it lie outside the project, where the command cannot change them",
            )?;
        }
        for program in loaded.profile.programs() {
            outside_program(&root, &program)?;
        }
        result.policy = Some(loaded);
    }
    let mut layers = Vec::new();
    for dir in scopes {
        if dir == home || home.starts_with(dir) || Path::new("/private/tmp").starts_with(dir) {
            continue;
        }
        let path = dir.join(".wicket.toml");
        if let Some(mut local) = read::<Local>(&path)? {
            if !local.requests.is_empty() {
                for selector in matching_keys(&local.requests, command, false)? {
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
                policy.profile.identities.npm_registry.is_none(),
                "runtime request conflicts with registry profile"
            );
            req.check(
                format!("profile {}", policy.name),
                &policy.profile.ceiling(),
            );
        } else if local_approval {
            outside(&root, &req.receipt(home)?)?;
            req.check_receipt(home)?;
        }
        result.trace.push(req.description());
        if req.approval.is_some() {
            result.network = Access::Profile;
            if let Some(policy) = &mut result.policy {
                // The request's grants, with the account's side kept for
                // what they still reach.
                policy.profile = policy.profile.narrowed(&req.permissions);
            } else {
                // Such a service is defined by a profile, with its
                // credential. An approval alone has nothing to start.
                ensure!(
                    req.permissions.use_services.is_empty(),
                    "the request uses services {:?}, which an account profile defines: select that profile with --policy",
                    req.permissions.use_services
                );
                result.policy = Some(crate::permissions::Loaded {
                    name: "project_request".into(),
                    digest: req.sha256.clone(),
                    signer: None,
                    files: Vec::new(),
                    profile: crate::permissions::Profile::of(req.permissions.clone()),
                    source: None,
                });
            }
        } else {
            result.network = Access::Off;
        }
    }
    // A run whose hosts are decided while it runs goes through the proxy
    // from an empty profile: nothing is reachable until it is allowed. The
    // invocation asks for that over the account's rules, as --network does.
    // The account's own `ask` applies where no rule chose a network.
    let asking = open_ended || (global.network.ask.is_some() && !result.network_chosen);
    if asking && requested.is_none() && result.policy.is_none() && result.request.is_none() {
        result.network = Access::Profile;
        result.policy = Some(crate::permissions::Loaded {
            name: "open".into(),
            digest: crate::hex::encode(ring::digest::digest(&ring::digest::SHA256, b"")),
            signer: None,
            files: Vec::new(),
            profile: crate::permissions::Profile::default(),
            source: None,
        });
        result
            .trace
            .push("no profile: hosts are decided while the command runs".into());
    }
    if let Some(access) = requested {
        result.network = access;
        result.trace.push(format!("CLI: {}", access.name()));
    }
    result.requested_network = result.network;
    // The account's network is the base for whatever the launcher connects
    // to. A selected profile adds to it.
    global
        .network
        .validate()
        .context("[network] in the account settings")?;
    for (name, program) in &global.secrets {
        ensure!(
            crate::permissions::identifier(name),
            "invalid secret name {name:?}"
        );
        program
            .validate()
            .with_context(|| format!("secret {name} in the account settings"))?;
    }
    for file in global.network.trust_files() {
        outside(&root, &literal(file)?)?;
    }
    let printing = global
        .secrets
        .values()
        .filter_map(|program| program.command.first().map(PathBuf::from));
    for program in global.network.programs().chain(printing) {
        outside_program(&root, &program)?;
    }
    result.machine = global.network.clone();
    result.secrets = global.secrets.clone();
    if let Some(policy) = &result.policy {
        result.machine = result.machine.overlaid(&policy.profile.machine);
        result
            .secrets
            .extend(policy.profile.identities.secrets.clone());
    }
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
    for sensitive in [personal_dir(home), settings, shim_dir(home), cache] {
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
        assert!(!narrowed.policy.unwrap().profile.grants.connect_ephemeral);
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
            dev.policy.unwrap().profile.grants.listen_local,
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
    fn documentation_examples_load_in_the_file_their_first_line_names() {
        // A reader copies an example into the file it names, so each one has
        // to load there as written.
        let pages = [
            ("README.md", include_str!("../README.md")),
            ("docs/network.md", include_str!("../docs/network.md")),
            ("docs/jvm.md", include_str!("../docs/jvm.md")),
        ];
        for (page, text) in pages {
            let examples: Vec<&str> = text
                .split("```toml\n")
                .skip(1)
                .map(|block| block.split_once("\n```").unwrap().0)
                .collect();
            assert!(!examples.is_empty(), "{page} has no TOML examples");
            for example in examples {
                let tmp = tempfile::tempdir().unwrap();
                let home = tmp.path().canonicalize().unwrap();
                let project = home.join("repo");
                let settings = personal_dir(&home);
                fs::create_dir_all(settings.join("policies")).unwrap();
                fs::create_dir(&project).unwrap();
                let first = example.lines().next().unwrap_or_default();
                let loaded = || -> Result<()> {
                    match first.strip_prefix("# ") {
                        Some("~/.config/wicket/config.toml") => {
                            fs::write(settings.join("config.toml"), example)?;
                            let personal = Personal::load(&home)?;
                            personal.network.validate()?;
                            for program in personal.secrets.values() {
                                program.validate()?;
                            }
                        }
                        Some(".wicket.toml") => {
                            fs::write(project.join(".wicket.toml"), example)?;
                            let commands = example.lines().filter_map(|line| {
                                line.strip_prefix("[commands.\"")?.strip_suffix("\"]")
                            });
                            for command in std::iter::once("true").chain(commands) {
                                let args: Vec<OsString> =
                                    command.split_whitespace().map(OsString::from).collect();
                                resolve(&home, &project, None, &args, None)?;
                            }
                        }
                        Some(path) => {
                            let name = path
                                .strip_prefix("~/.config/wicket/policies/")
                                .and_then(|file| file.strip_suffix(".toml"))
                                .with_context(|| format!("{path} is not a settings file"))?;
                            let file = settings.join("policies").join(format!("{name}.toml"));
                            fs::write(file, example)?;
                            crate::permissions::load(&home, name, None)?;
                        }
                        None => bail!("the first line should name the file the example belongs in"),
                    }
                    Ok(())
                };
                if let Err(e) = loaded() {
                    panic!("an example in {page} does not load: {e:#}\n{example}");
                }
            }
        }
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
            "[files]\nwrite_only=['private/**']",
            "[files]\ndeny_read=['../private/**']",
            "[files]\ndeny_read=wrong",
        ] {
            fs::write(&local, data).unwrap();
            let error = resolve(&home, &cwd, None, &cmd, None).err().unwrap();
            assert!(format!("{error:#}").contains(local.to_str().unwrap()));
        }
        // A pattern narrows like a path does, so a folder may write one.
        fs::write(&local, "[files]\ndeny_read=['private/**']").unwrap();
        let narrowed = resolve(&home, &cwd, None, &cmd, None).unwrap();
        assert_eq!(narrowed.limits.deny_read_globs.len(), 1);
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
    fn directory_rules_follow_a_tool_started_by_path_and_pnpm_options() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let project = home.join("project");
        fs::create_dir_all(personal_dir(&home)).unwrap();
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join(".wicket.toml"),
            "[commands.sh]\nwrite_only=[]\n[commands.'pnpm run build']\nwrite_only=[]\n",
        )
        .unwrap();
        fs::write(
            personal_dir(&home).join("config.toml"),
            "[commands.sh]\nnetwork='full'\n",
        )
        .unwrap();
        let plan = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(OsString::from).collect();
            resolve(&home, &project, None, &args, None).unwrap()
        };
        let named = plan(&["sh", "-c", "true"]);
        assert!(named.limits.writes.is_empty());
        assert_eq!(named.network, Access::Full);
        // The directory narrowing applies; the account grant does not.
        let by_path = plan(&["/bin/sh", "-c", "true"]);
        assert!(by_path.limits.writes.is_empty());
        assert_eq!(by_path.network, Access::Off);
        for args in [
            &["pnpm", "--filter", "web", "run", "build"][..],
            &["pnpm", "-r", "run", "build"],
            &["./node_modules/.bin/pnpm", "run", "build"],
        ] {
            assert!(plan(args).limits.writes.is_empty(), "{args:?}");
        }
        assert_eq!(
            plan(&["pnpm", "run", "test"]).limits.writes,
            std::slice::from_ref(&project)
        );
    }

    #[test]
    fn linked_account_settings_load_unless_they_resolve_into_the_project() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let dotfiles = home.join("dotfiles");
        let project = home.join("project");
        fs::create_dir_all(dotfiles.join("config/wicket")).unwrap();
        fs::create_dir(&project).unwrap();
        fs::write(
            dotfiles.join("config/wicket/shared.toml"),
            "[defaults]\nnetwork='full'\n[sandbox]\npass_env=['NODE_ENV']\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(dotfiles.join("config"), home.join(".config")).unwrap();
        std::os::unix::fs::symlink("shared.toml", personal_dir(&home).join("config.toml")).unwrap();
        let cmd = ["true".into()];
        let plan = resolve(&home, &project, None, &cmd, None).unwrap();
        assert_eq!(plan.network, Access::Full);
        assert_eq!(plan.pass_env, ["NODE_ENV"]);
        let error = resolve(&home, &dotfiles, None, &cmd, None).err().unwrap();
        assert!(format!("{error:#}").contains("project contains trusted settings"));
        for name in [
            "PATH",
            "WICKET_LISTEN_FD",
            "DYLD_INSERT_LIBRARIES",
            "1A",
            "A B",
            "",
        ] {
            assert!(env_name(name).is_err(), "{name}");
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
    fn a_run_whose_hosts_are_decided_later_starts_from_an_empty_profile() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let (open, closed) = (home.join("open"), home.join("closed"));
        fs::create_dir_all(personal_dir(&home).join("policies")).unwrap();
        fs::create_dir(&open).unwrap();
        fs::create_dir(&closed).unwrap();
        fs::write(closed.join(".wicket.toml"), "[defaults]\nnetwork='off'").unwrap();
        fs::write(
            personal_dir(&home).join("policies/api.toml"),
            "allow_domains = [\"api.example.com\"]",
        )
        .unwrap();
        let settings = personal_dir(&home).join("config.toml");
        let plan = |settings_text: &str,
                    dir: &Path,
                    command: &str,
                    requested,
                    named: Option<&str>,
                    open_ended| {
            fs::write(&settings, settings_text).unwrap();
            let personal = Personal::load(&home).unwrap();
            let workspace = Workspace::new(&personal, dir, None).unwrap();
            resolve_named(
                &home,
                &personal,
                workspace,
                &[command.into()],
                requested,
                named.map(Chosen::Named),
                open_ended,
            )
            .unwrap()
        };
        let opened = |plan: &Effective| {
            plan.network == Access::Profile
                && plan.policy.as_ref().is_some_and(|loaded| {
                    loaded.name == "open" && !loaded.profile.egress() && loaded.signer.is_none()
                })
        };
        const ASKING: &str = "[network]\nask = \"dialog\"\n";
        // Nothing asks and nothing is sent: a run without a profile is offline.
        let offline = plan("", &open, "tool", None, None, false);
        assert!(offline.network == Access::Off && offline.policy.is_none());
        // The invocation asks, or the account's settings do.
        assert!(opened(&plan("", &open, "tool", None, None, true)));
        assert!(opened(&plan(ASKING, &open, "tool", None, None, false)));
        // A network the invocation names stays what it names.
        for requested in [Access::Off, Access::Full, Access::NpmRegistryOnly] {
            let named = plan(ASKING, &open, "tool", Some(requested), None, false);
            assert!(named.network == requested && named.policy.is_none());
        }
        // A rule of the account's that chose a network for the command is
        // left alone by the account's own `ask`, and gives way to the
        // invocation, as it does to --network.
        let ruled = format!("{ASKING}[commands.tool]\nnetwork = \"off\"\n");
        let kept = plan(&ruled, &open, "tool", None, None, false);
        assert!(kept.network == Access::Off && kept.policy.is_none());
        assert!(opened(&plan(&ruled, &open, "other", None, None, false)));
        assert!(opened(&plan(&ruled, &open, "tool", None, None, true)));
        // A selected profile is the profile, and whoever is asked adds to it.
        let profiled = plan(ASKING, &open, "tool", None, Some("api"), true);
        assert_eq!(profiled.policy.as_ref().unwrap().name, "api");
        assert_eq!(profiled.machine.ask, Some(crate::permissions::Ask::Dialog));
        // A directory that closes the network closes this as well.
        for (settings_text, open_ended) in [("", true), (ASKING, false)] {
            let narrowed = plan(settings_text, &closed, "tool", None, None, open_ended);
            assert_eq!(narrowed.network, Access::Off);
        }
    }

    #[test]
    fn deny_lists_take_paths_and_patterns_and_write_only_takes_paths() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let p = home.join("project");
        fs::create_dir_all(p.join("sub")).unwrap();
        fs::write(
            p.join(".wicket.toml"),
            "[files]\ndeny_read = ['secrets', '**/*.pem']\ndeny_write = ['dist/*.map']\n\
             [commands.tool]\ndeny_read = ['*.key']",
        )
        .unwrap();
        fs::write(
            p.join("sub/.wicket.toml"),
            "[files]\ndeny_read = ['*.env.local']",
        )
        .unwrap();
        let plan = resolve(&home, &p.join("sub"), None, &["tool".into()], None).unwrap();
        assert!(plan.limits.deny_read.contains(&p.join("secrets")));
        let patterns = |globs: &BTreeSet<crate::glob::Glob>| -> Vec<(PathBuf, String)> {
            globs
                .iter()
                .map(|glob| (glob.base.clone(), glob.pattern.clone()))
                .collect()
        };
        // Each pattern is anchored to the directory of the file it is in.
        assert_eq!(
            patterns(&plan.limits.deny_read_globs),
            [
                (p.clone(), "**/*.pem".to_owned()),
                (p.clone(), "*.key".to_owned()),
                (p.join("sub"), "*.env.local".to_owned()),
            ]
        );
        assert_eq!(
            patterns(&plan.limits.deny_write_globs),
            [(p.clone(), "dist/*.map".to_owned())]
        );
        fs::write(p.join(".wicket.toml"), "[files]\nwrite_only = ['out/*']").unwrap();
        let error = resolve(&home, &p, None, &["tool".into()], None)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("write_only takes directories and files"));
    }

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
