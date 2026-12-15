mod gradle;
mod install;
use install::Install;

use crate::{
    config::{self, Access},
    node::{Node, executable},
    options::{self, Options, Parsed},
    policy::{self, Network},
    process,
    registry::Broker,
};
use anyhow::{Context, Result, ensure};
use nix::unistd::{Uid, User};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

pub fn run() -> Result<u8> {
    let mut args: Vec<OsString> = env::args_os().collect();
    let invocation = Path::new(&args[0]);
    let name = invocation.file_name().unwrap_or_default().to_owned();
    let shim = name != "wicket";
    if !shim && crate::trial::is_helper(&args) {
        return crate::trial::helper(args.into_iter().skip(2));
    }
    let explain = !shim && args.get(1).is_some_and(|s| s == "explain");
    if !shim && args.get(1).is_some_and(|s| s == "approve") {
        if matches!(&args[2..], [arg] if arg == "-h" || arg == "--help") {
            println!("Usage: wicket approve REQUEST_SHA256 -- PROGRAM ...");
            return Ok(0);
        }
        ensure!(!Uid::effective().is_root(), "approve as the account owner");
        let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
        approve(&user.dir, &env::current_dir()?, &args[2..])?;
        return Ok(0);
    }
    if !shim && args.get(1).is_some_and(|s| s == "doctor") {
        ensure!(!Uid::effective().is_root(), "run wicket as a regular user");
        let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
        return match args.get(2).and_then(|s| s.to_str()) {
            Some("vite") => crate::doctor::run(&args[3..], &user.dir),
            None => crate::doctor::general(&policy::canonical(&user.dir)?),
            Some("-h" | "--help") => {
                print!("{}", crate::doctor::HELP);
                Ok(0)
            }
            Some(_) => anyhow::bail!("usage: wicket doctor [vite [--port N] [--root DIR]]"),
        };
    }
    if !shim && args.get(1).is_some_and(|s| s == "policy") {
        ensure!(
            !Uid::effective().is_root(),
            "manage profiles as the account owner"
        );
        let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
        return crate::policy_admin::run(&policy::canonical(&user.dir)?, &args[2..]);
    }
    if !shim && args.get(1).is_some_and(|s| s == "learn") {
        ensure!(!Uid::effective().is_root(), "run wicket as a regular user");
        let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
        return crate::learn::run(&policy::canonical(&user.dir)?, &args[2..]);
    }
    if !shim && args.get(1).is_some_and(|s| s == "guide") {
        let content = match &args[2..] {
            [] => include_str!("../docs/agent-guide.md"),
            [arg] if arg == "--help" || arg == "-h" => {
                "Usage: wicket guide\nPrint a Markdown guide for configuring wicket for a project.\n"
            }
            _ => anyhow::bail!("usage: wicket guide"),
        };
        std::io::Write::write_all(&mut std::io::stdout().lock(), content.as_bytes())?;
        return Ok(0);
    }
    if !shim && args[1..] == ["shell", "init"] {
        print!("{}", include_str!("../shell/init.sh"));
        return Ok(0);
    }
    if !shim && args.get(1).is_some_and(|arg| arg == "setup") {
        let Some(setup) = crate::shell::Setup::parse(&args[2..])? else {
            return Ok(0);
        };
        ensure!(
            !Uid::effective().is_root(),
            "run wicket setup as the account owner"
        );
        let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
        setup.install(
            &policy::canonical(&user.dir)?,
            env::var_os("ZDOTDIR").as_deref(),
        )?;
        return Ok(0);
    }
    let cache_info = !shim && args[1..] == ["cache", "info"];
    let cache_prune = !shim && args[1..] == ["cache", "prune"];
    let sync = !shim && args[1..] == ["shell", "sync"];
    let inspect = !shim && args.get(1).is_some_and(|s| s == "inspect-secrets");
    if inspect {
        ensure!(args.len() <= 3, "usage: wicket inspect-secrets [DIR]");
        let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
        crate::inspect::run(
            args.get(2).map(Path::new).unwrap_or(Path::new(".")),
            &user.dir,
        )?;
        return Ok(0);
    }
    if shim {
        args.splice(1..1, ["--".into(), name.clone()]);
    } else if explain {
        args.remove(1);
    }
    let cli = if sync || cache_info || cache_prune {
        None
    } else {
        match options::parse(args.into_iter().skip(1))? {
            Parsed::Run(given) => Some(*given),
            Parsed::Help => {
                print!("{}", options::HELP);
                return Ok(0);
            }
            Parsed::Version => {
                println!("wicket {}", env!("CARGO_PKG_VERSION"));
                return Ok(0);
            }
        }
    };
    ensure!(!Uid::effective().is_root(), "run wicket as a regular user");
    let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
    let home = policy::canonical(&user.dir)?;
    if cache_info || cache_prune {
        crate::package_cache::manage(&home, cache_prune)?;
        return Ok(0);
    }
    if sync {
        crate::shell::sync(&home)?;
        return Ok(0);
    }
    let cli = cli.context("missing command")?;
    if shim {
        ensure!(
            config::Personal::load(&home)?
                .wrappers()
                .iter()
                .any(|n| Some(n.as_str()) == name.to_str()),
            "disabled wicket wrapper {name:?}; run wicket shell sync"
        );
    }
    if cli.check {
        ensure!(!explain, "explain requires a command");
        check(cli, &home)
    } else {
        launch(cli, &home, explain)
    }
}

fn approve(home: &Path, cwd: &Path, args: &[OsString]) -> Result<()> {
    ensure!(
        args.len() >= 3 && args[1] == "--",
        "usage: wicket approve REQUEST_SHA256 -- PROGRAM ..."
    );
    let expected = args[0]
        .to_str()
        .and_then(|value| options::policy_digest(value).ok())
        .context("expected the reviewed request SHA256")?;
    let personal = config::Personal::load(home)?;
    ensure!(
        !personal.requires_signer(),
        "a signed account profile must authorize this request"
    );
    let workspace = config::Workspace::new(&personal, cwd, None)?;
    let plan = config::resolve_named(home, &personal, workspace, &args[2..], None, None, false)?;
    ensure!(
        plan.permits_receipts(),
        "a trusted command rule controls network access; review the account configuration"
    );
    let request = plan.request.context("no matching project request")?;
    let receipt = request.approve(home, &expected)?;
    println!(
        "Approved {:?} for {:?}\nReceipt: {receipt:?}",
        request.command, request.file
    );
    Ok(())
}

fn private_directory(prefix: &str) -> Result<wicket_fs::TempDir> {
    Ok(wicket_fs::TempDir::new_in("/private/tmp", prefix)?)
}

fn check(cli: Options, home: &Path) -> Result<u8> {
    seatbelt_check(cli, home)?;
    println!("Seatbelt check passed: project read/write allowed, external canary read denied.");
    Ok(0)
}

/// Run a disposable command that must read and write its project and be
/// refused a file outside it.
pub(crate) fn seatbelt_check(mut cli: Options, home: &Path) -> Result<()> {
    cli.check = true;
    let dir = private_directory("wicket-check-")?;
    let project = dir.path().join("project");
    cli.project = Some(project.clone());
    fs::create_dir(&project)?;
    let canary = dir.path().join("private");
    fs::write(&canary, "private")?;
    fs::write(project.join("visible"), "visible")?;
    cli.command = [
        "/bin/sh",
        "-c",
        r#"test "$(cat visible)" = visible && echo ok > output && ! cat "$1" > probe.out 2> probe.err"#,
        "wicket-check",
    ]
    .map(OsString::from)
    .to_vec();
    cli.command.push(canary.into());
    let code = launch(cli, home, false)?;
    ensure!(
        code == 0,
        "Seatbelt self-check failed (child status {code})"
    );
    let denial = fs::read_to_string(project.join("probe.err"))?;
    ensure!(
        fs::read(project.join("output"))? == b"ok\n"
            && fs::metadata(project.join("probe.out"))?.len() == 0
            && (denial.contains("Operation not permitted") || denial.contains("Permission denied")),
        "unexpected Seatbelt response to external read: {denial}"
    );
    Ok(())
}

// Two receivers of the proxy's decisions as one.
fn both(
    first: Option<wicket_egress::Events>,
    second: wicket_egress::Events,
) -> wicket_egress::Events {
    match first {
        Some(first) => std::sync::Arc::new(move |event: &wicket_egress::Event| {
            first(event);
            second(event);
        }),
        None => second,
    }
}

fn binding(key: &str, value: &OsStr) -> OsString {
    let mut entry = OsString::from(key);
    entry.push("=");
    entry.push(value);
    entry
}

// Terminal and CI hints carry no credentials and tools expect them.
const DEFAULT_ENV: [&str; 5] = ["TERM", "COLORTERM", "NO_COLOR", "FORCE_COLOR", "CI"];

// Names from --env and the account's [sandbox] pass_env, plus the defaults.
// A value is fixed only by an explicit --env NAME=VALUE.
fn forwarded_env(
    cli: &Options,
    plan: &config::Effective,
) -> Result<std::collections::BTreeMap<String, Option<OsString>>> {
    let mut vars = std::collections::BTreeMap::new();
    for name in DEFAULT_ENV
        .into_iter()
        .chain(plan.pass_env.iter().map(String::as_str))
    {
        vars.insert(name.to_owned(), None);
    }
    for entry in &cli.env {
        let bytes = entry.as_encoded_bytes();
        let (name, value) = match bytes.iter().position(|b| *b == b'=') {
            Some(at) => (&bytes[..at], Some(&bytes[at + 1..])),
            None => (bytes, None),
        };
        let name = std::str::from_utf8(name)
            .ok()
            .context("invalid --env name")?;
        config::env_name(name)?;
        use std::os::unix::ffi::OsStrExt;
        vars.insert(
            name.to_owned(),
            value.map(|v| OsStr::from_bytes(v).to_owned()),
        );
    }
    Ok(vars)
}

// A Homebrew prefix also holds service configuration and data (etc, var).
// Expose the installed software and the CA bundles its tools read, no more.
fn toolchain_reads(prefix: &Path) -> Vec<PathBuf> {
    if !prefix.join("Cellar").is_dir() {
        return vec![prefix.to_owned()];
    }
    [
        "bin",
        "sbin",
        "Cellar",
        "opt",
        "lib",
        "libexec",
        "share",
        "include",
        "Frameworks",
        "etc/openssl@3",
        "etc/ca-certificates",
    ]
    .into_iter()
    .map(|name| prefix.join(name))
    .filter(|dir| dir.is_dir() && policy::canonical(dir).is_ok_and(|real| real == *dir))
    .collect()
}

/// What a program that embeds Wicket adds to a run besides its options:
/// code of its own that decides, and handles on what goes on.
#[derive(Default)]
pub(crate) struct Hooks {
    /// Decides hosts no list names and the requests the proxy reads.
    pub decider: Option<std::sync::Arc<dyn wicket_egress::Decide>>,
    /// Told each decision of the proxy's.
    pub events: Option<wicket_egress::Events>,
    /// Asked about a host no list names, in place of a dialog.
    pub ask: Option<wicket_egress::Ask>,
    /// Receives the proxy's controller once the proxy runs, so the lists
    /// can be replaced while the command runs.
    pub controller: Option<std::sync::Arc<std::sync::Mutex<Option<wicket_egress::Controller>>>>,
    /// The run takes new lists while it runs, as with `--control-fd`: it
    /// gets a proxy even with no host listed.
    pub controlled: bool,
    /// Receives the policy preview in place of standard output.
    pub preview: Option<std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>>,
    /// Set when a program embeds the launcher: its working directory, its
    /// signals and its standard streams stay its own.
    pub embedded: Option<process::Embedded>,
    /// Shown what the proxy and the services refused or could not do, in
    /// place of standard error.
    pub notes: Option<wicket_egress::Report>,
    /// Receives what the sandbox denied, in place of the list on standard
    /// error. The run reports denials when this is set.
    pub denials: Option<crate::denials::Seen>,
    /// Receives the project root the run resolved.
    pub project: Option<std::sync::Arc<std::sync::Mutex<Option<PathBuf>>>>,
}

impl Hooks {
    // Whether hosts are decided while the command runs.
    fn open_ended(&self) -> bool {
        self.decider.is_some() || self.ask.is_some() || self.controlled
    }
}

fn launch(cli: Options, home: &Path, explain: bool) -> Result<u8> {
    launch_with(cli, home, explain, Hooks::default())
}

pub(crate) fn launch_with(cli: Options, home: &Path, explain: bool, hooks: Hooks) -> Result<u8> {
    use crate::package_cache::diagnostic::Diagnostic;
    let json = explain && cli.json;
    let discovery = cli.install;
    let result = launch_inner(cli, home, explain, hooks);
    if let (true, Err(error)) = (json, &result) {
        let fallback = Diagnostic::discovery(
            "preflight_failed",
            "Review the CLI error on stderr for toolchain or project policy details.",
        );
        let issue = error.downcast_ref::<Diagnostic>();
        if let Some(diagnostic) = issue.or(discovery.then_some(&fallback)) {
            println!(
                "{}",
                serde_json::json!({
                    "schema": 1, "compatibility": {"status": "blocked", "diagnostic": diagnostic}
                })
            );
            if issue.is_some() {
                return Ok(2);
            }
        }
    }
    result
}

fn launch_inner(mut cli: Options, home: &Path, explain: bool, hooks: Hooks) -> Result<u8> {
    ensure!(!cli.install || explain, "--install requires wicket explain");
    ensure!(!cli.json || explain, "--json requires wicket explain");
    let personal = if cli.check {
        config::Personal::default()
    } else {
        config::Personal::load(home)?
    };
    let invocation = match &cli.directory {
        Some(dir) => std::path::absolute(dir)?,
        None => env::current_dir()?,
    };
    let workspace = config::Workspace::new(&personal, &invocation, cli.project.as_deref())?;
    if cli.install {
        install::discover(&workspace, &mut cli)?;
    }
    let audit_dir = cli
        .audit_dir
        .as_deref()
        .map(|dir| crate::audit::destination(dir, &workspace.root, cli.audit_job.as_deref()))
        .transpose()?;
    let audit = audit_dir
        .as_deref()
        .filter(|_| !explain)
        .map(|dir| crate::audit::Audit::open(dir, cli.audit_job.as_deref()))
        .transpose()?;
    let requested = if cli.network {
        Some(Access::Full)
    } else if cli.npm_registry_only {
        Some(Access::NpmRegistryOnly)
    } else if cli.offline {
        Some(Access::Off)
    } else {
        None
    };
    // A profile from a descriptor is read at once, before anything is
    // started that could inherit the descriptor.
    if let Some(fd) = cli.policy_fd.take() {
        let data = crate::control::read_all(fd, "--policy-fd", crate::permissions::PROFILE_LIMIT)?;
        cli.policy_text = Some(options::PolicyText {
            name: "external".into(),
            data,
            source: format!("descriptor {fd}"),
        });
    }
    let chosen = match (&cli.policy, &cli.policy_file, &cli.policy_text) {
        (Some(name), _, _) => Some(config::Chosen::Named(name)),
        (None, Some(path), _) => Some(config::Chosen::File(path)),
        (None, None, Some(text)) => Some(config::Chosen::Text {
            name: &text.name,
            data: &text.data,
            source: &text.source,
        }),
        (None, None, None) => None,
    };
    let plan = if cli.check {
        Ok(config::Effective::baseline(workspace.root, workspace.cwd))
    } else {
        config::resolve_named(
            home,
            &personal,
            workspace,
            &cli.command,
            requested,
            chosen,
            cli.ask || cli.control_fd.is_some() || cli.decider_fd.is_some() || hooks.open_ended(),
        )
    };
    let result = plan.and_then(|mut plan| {
        if let Some(dir) = audit_dir {
            plan.limits.deny_read.insert(dir);
        }
        execute(&cli, home, explain, audit.as_ref(), plan, hooks)
    });
    if let Some(audit) = audit {
        audit.event(
            "finish",
            serde_json::json!({
                "status": result.as_ref().copied().unwrap_or(2),
                "outcome": if result.is_ok() { "completed" } else { "launcher_error" }
            }),
        )?;
    }
    result
}

fn execute(
    cli: &Options,
    home: &Path,
    explain: bool,
    audit: Option<&crate::audit::Audit>,
    mut plan: config::Effective,
    hooks: Hooks,
) -> Result<u8> {
    if let Some(req) = &plan.request {
        ensure!(
            explain || req.approval.is_some(),
            "{}; approve the reviewed digest or update the trusted profile",
            req.description()
        );
    }
    if cli.require_signed_policy {
        ensure!(
            plan.policy.as_ref().is_some_and(|p| p.signer.is_some()),
            "a verified named policy is required"
        );
    }
    let corp = plan
        .policy
        .as_ref()
        .and_then(|p| p.profile.identities.npm_registry.as_ref());
    let install = Install::select(cli, &plan)?;
    let strict_npm = install == Install::Npm;
    let cache_yarn = install == Install::Yarn;
    let npm_plan = if strict_npm {
        Some(crate::package_cache::npm::Plan::new(home, &plan)?)
    } else {
        None
    };
    let project = &plan.root;
    let mut bins = Vec::new();
    let mut reads = plan.reads.clone();
    let forwarded = forwarded_env(cli, &plan)?;
    plan.limits.git_write |= cli.git_write;
    plan.limits.allow_pty |= cli.allow_pty;
    plan.limits.allow_local_binding |= cli.allow_local_binding;
    plan.limits.allow_apple_events |= cli.allow_apple_events;
    plan.limits.allow_trust_service |= cli.allow_trust_service;
    let live_denials = (cli.live_denials || plan.live_denials) && !explain;
    let report_denials = ((cli.report_denials || plan.report_denials || hooks.denials.is_some())
        && !explain)
        || live_denials;
    if let Some(sink) = &hooks.project {
        if let Ok(mut sink) = sink.lock() {
            *sink = Some(plan.root.clone());
        }
    }
    // The dialog, unless the account or the profile says whom to ask.
    if cli.ask && plan.machine.ask.is_none() {
        plan.machine.ask = Some(crate::permissions::Ask::Dialog);
    }
    let about = crate::ask::About::new(&cli.command[0], &plan.root);
    let account_toolchains = plan.toolchains.clone();
    for (source, input) in cli
        .toolchain
        .iter()
        .map(|p| ("CLI", p))
        .chain(account_toolchains.iter().map(|p| ("account", p)))
    {
        let prefix = policy::canonical(input)?;
        let bin = prefix.join("bin");
        ensure!(
            bin.is_dir(),
            "missing toolchain bin directory at {}",
            bin.display()
        );
        let granted = toolchain_reads(&prefix);
        plan.trace
            .push(format!("{source} toolchain: {prefix:?}, read {granted:?}"));
        bins.push(bin);
        reads.extend(granted);
    }
    let developer = Path::new("/Library/Developer/CommandLineTools");
    let apple_clt = cli.apple_clt || plan.apple_clt;
    let apple_sdk = if apple_clt {
        let sdk_root = developer.join("SDKs");
        let sdk = policy::canonical(&sdk_root.join("MacOSX.sdk"))?;
        let tools = developer.join("usr");
        ensure!(
            sdk.is_dir()
                && sdk.starts_with(&sdk_root)
                && tools.join("bin").is_dir()
                && policy::canonical(&tools)? == tools,
            "expected Apple Command Line Tools and a macOS SDK under {developer:?}"
        );
        bins.push(tools.join("bin"));
        reads.extend([tools, sdk.clone()]);
        plan.trace.push(format!(
            "CLI Apple Command Line Tools: {developer:?}, SDK {sdk:?}"
        ));
        Some(sdk)
    } else {
        None
    };
    for path in &cli.read {
        let read = policy::canonical(path)?;
        plan.trace.push(format!("CLI read: {read:?}"));
        reads.push(read);
    }
    let program = Path::new(&cli.command[0]);
    let gradle_in_process = plan.network == Access::Profile
        && plan
            .policy
            .as_ref()
            .is_some_and(|p| p.profile.grants.gradle_in_process);
    ensure!(
        !gradle_in_process || gradle::launcher(program),
        "gradle_in_process requires gradle or gradlew as the command"
    );
    let android_sdk = cli
        .android_sdk
        .as_deref()
        .map(policy::canonical)
        .transpose()?;
    if let Some(sdk) = &android_sdk {
        ensure!(
            gradle_in_process,
            "--android-sdk requires the gradle_in_process profile"
        );
        plan.limits.list_dirs = gradle::sdk_directories(sdk)?;
        policy::validate(
            project,
            home,
            &policy::canonical(&env::current_exe()?)?,
            &plan.limits.list_dirs,
        )?;
    }
    let is_yarn = program == Path::new("yarn");
    let cached_pnpm = if install == Install::Pnpm {
        let pm = crate::package_cache::binary(home)?;
        reads.push(pm.parent().context("pnpm directory")?.to_owned());
        Some((crate::package_cache::Plan::new(home, &plan, &pm)?, pm))
    } else {
        None
    };
    let auto = if !cli.check
        && cli.toolchain.is_empty()
        && matches!(
            program.file_name().and_then(OsStr::to_str),
            Some("node" | "npm" | "npx" | "yarn" | "pnpm" | "sh" | "bash" | "zsh")
        ) {
        Node::discover(
            home,
            env::split_paths(&env::var_os("PATH").unwrap_or_default()),
        )
    } else {
        None
    };
    if let Some(node) = &auto {
        plan.trace.push(format!(
            "discovered Node: {:?}, npm: {:?}",
            node.binary, node.npm
        ));
        reads.extend([node.binary.clone(), node.npm.clone()]);
    }
    let yarn = if is_yarn && (cli.toolchain.is_empty() || cache_yarn) {
        Some(crate::package_cache::yarn::Yarn::discover(home, &plan)?)
    } else {
        None
    };
    if let Some(yarn) = &yarn {
        reads.push(yarn.script.clone());
    }
    let yarn_plan = if cache_yarn {
        Some(crate::package_cache::yarn::Plan::new(
            home,
            &plan,
            yarn.as_ref().context("Yarn runtime unavailable")?,
        )?)
    } else {
        None
    };
    policy::validate(
        project,
        home,
        &policy::canonical(&env::current_exe()?)?,
        &reads,
    )?;

    let fetch_online = install.fetch_online(plan.network, &cli.command);
    let project_offline = install != Install::Command;
    let runtime_network = if project_offline {
        Access::Off
    } else {
        plan.network
    };
    if audit.is_some() || explain || cli.expect_policy_sha256.is_some() {
        let binary_hash = match audit {
            Some(audit) => std::borrow::Cow::Borrowed(audit.binary_hash.as_str()),
            None => std::borrow::Cow::Owned(crate::audit::binary_sha256()?),
        };
        let profile = plan.policy.as_ref();
        let fetch = match (project_offline, fetch_online) {
            (false, _) => "none",
            (true, false) => "offline",
            (true, true) => corp.map_or("https://registry.npmjs.org", |r| r.base_url.as_str()),
        };
        let mut resolved = serde_json::json!({
            "project": crate::audit::path(project),
            "cwd": crate::audit::path(&plan.cwd),
            "program": crate::audit::path(program),
            "trial": cli.trial,
            "read": crate::audit::paths(&reads),
            "apple_clt": apple_clt,
            "git_write": plan.limits.git_write,
            "allow_pty": plan.limits.allow_pty,
            "env": forwarded.keys().collect::<Vec<_>>(),
            "list_directories": crate::audit::paths(&plan.limits.list_dirs),
            "write": crate::audit::paths(&plan.limits.writes),
            "deny_read": crate::audit::paths(&plan.limits.deny_read),
            "deny_write": crate::audit::paths(&plan.limits.deny_write),
            "runtime_network": runtime_network.name(),
            "fetch": fetch,
            "strict_npm": strict_npm,
            "pnpm_cache": install == Install::Pnpm,
            "yarn_cache": cache_yarn,
            "profile": profile.map(|p| &p.name),
            "project_request": plan.request,
            "stdio_metadata": "regular files attached to inherited standard streams",
            "profile_sha256": profile.map(|p| &p.digest),
            "verified_principal": profile.and_then(|p| p.signer.as_ref()),
            "permissions": profile.map(|p| &p.profile),
            "network": &plan.machine,
            "credential_programs": &plan.secrets,
            "connect_local": &cli.connect_local,
            "binary_sha256": binary_hash,
        });
        // Named only when granted, so a policy without it keeps its digest.
        if let Some(source) = profile.and_then(|p| p.source.as_ref()) {
            resolved["profile_source"] = source.as_str().into();
        }
        if plan.limits.allow_local_binding {
            resolved["allow_local_binding"] = true.into();
        }
        if plan.limits.allow_apple_events {
            resolved["allow_apple_events"] = true.into();
        }
        if plan.limits.allow_trust_service {
            resolved["allow_trust_service"] = true.into();
        }
        if cli.control_fd.is_some() || hooks.controlled {
            resolved["controlled"] = true.into();
        }
        if cli.decider_fd.is_some() || hooks.decider.is_some() {
            resolved["decided"] = true.into();
        }
        for (key, globs) in [
            ("deny_read_patterns", &plan.limits.deny_read_globs),
            ("deny_write_patterns", &plan.limits.deny_write_globs),
        ] {
            if !globs.is_empty() {
                resolved[key] = globs
                    .iter()
                    .map(|glob| {
                        serde_json::json!({
                            "under": crate::audit::path(&glob.base),
                            "pattern": glob.pattern,
                        })
                    })
                    .collect();
            }
        }
        let digest = crate::audit::sha256(&serde_json::to_vec(&resolved)?);
        let record = serde_json::json!({"policy_sha256": digest, "resolved": resolved});
        if let Some(audit) = audit {
            audit.event("policy", record.clone())?;
        }
        if let Some(expected) = &cli.expect_policy_sha256 {
            ensure!(
                digest == *expected,
                "resolved policy changed: expected {expected}, got {digest}; review wicket explain --json"
            );
        }
        if cli.json {
            let mut preview = record;
            preview["schema"] = 1.into();
            if let Some((manager, flag)) = install.recipe() {
                preview["compatibility"] = serde_json::json!({
                    "status": "inputs_validated", "manager": manager, "mode_flag":flag,
                    "command": cli.command.iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>()
                });
                if let Some(np) = &npm_plan {
                    preview["compatibility"]["archives"] = np.archive_count().into();
                }
            }
            preview["request_pending"] = plan
                .request
                .as_ref()
                .is_some_and(|r| r.approval.is_none())
                .into();
            preview["trace"] = serde_json::to_value(&plan.trace)?;
            let reason = match install {
                Install::Npm => "strict npm ci runs lifecycle scripts offline",
                Install::Pnpm => "pnpm uses a private copy of its prepared store",
                Install::Yarn => "Yarn uses verified ZIPs with runtime network disabled",
                Install::Command => "the command inherits the resolved network policy",
            };
            preview["runtime_reason"] = reason.into();
            preview["active_runtime_endpoints"] = if runtime_network == Access::Profile {
                serde_json::to_value(profile.map(|p| &p.profile))?
            } else {
                serde_json::Value::Null
            };
            match &hooks.preview {
                Some(sink) => {
                    if let Ok(mut sink) = sink.lock() {
                        *sink = Some(preview);
                    }
                }
                None => {
                    serde_json::to_writer_pretty(std::io::stdout().lock(), &preview)?;
                    println!();
                }
            }
            return Ok(0);
        }
        if explain {
            println!("Resolved policy SHA-256: {digest}");
        }
    }
    if explain {
        if gradle_in_process {
            println!(
                "Gradle single-process build: reserve IPv4 UDP ports; UDP traffic and TCP are denied"
            );
            if !plan.limits.list_dirs.is_empty() {
                println!("list SDK directories: {:?}", plan.limits.list_dirs);
            }
        }
        if let Some(p) = &plan.policy {
            println!(
                "policy {} SHA-256 {} signer {:?}",
                p.name, p.digest, p.signer
            );
            if let Some(source) = &p.source {
                println!("policy from {source}");
            }
            if plan.network == Access::Profile {
                println!(
                    "configured permissions: {}",
                    serde_json::to_string(&p.profile)?
                );
            }
        }
        if cli.trial && !project_offline && plan.network != Access::Off {
            println!("external service and database changes survive the trial");
        }
        println!("cwd: {:?}\nproject: {:?}", plan.cwd, project);
        println!(
            "environment passed when set: {:?}",
            forwarded.keys().collect::<Vec<_>>()
        );
        if let Some(pm) = &yarn {
            println!("Yarn {}: {}", pm.version, pm.script.display());
        }
        let fetch_network = match (project_offline, fetch_online) {
            (false, _) => "no separate fetch phase",
            (true, false) if corp.is_some() => "off (private archives are per-run)",
            (true, false) => "off (verified cache only)",
            (true, _) => corp.map_or("HTTPS registry.npmjs.org:443 (public packages only)", |r| {
                r.base_url.as_str()
            }),
        };
        println!("fetch network: {fetch_network}");
        println!("command and children network: {}", runtime_network.name());
        println!(
            "working tree: {}",
            if cli.trial {
                "disposable copy; original project inaccessible"
            } else {
                "original project"
            }
        );
        if let Some((manager, flag)) = install.recipe() {
            println!(
                "Install inputs validated: {manager} ({flag}); command: {:?}",
                cli.command
            );
        }
        if let Some(np) = &npm_plan {
            println!(
                "npm ci: {} pinned archives; SHA-512 checked when preparing installation",
                np.archive_count()
            );
        }
        for line in &plan.trace {
            println!("{line}");
        }
        println!("network: {}", runtime_network.name());
        if cli.trial {
            let relative: Vec<_> = plan
                .limits
                .writes
                .iter()
                .map(|path| {
                    if path == project {
                        Path::new(".")
                    } else {
                        path.strip_prefix(project).unwrap_or(path)
                    }
                })
                .collect();
            println!("writable paths in disposable copy (relative): {relative:?}");
        } else {
            println!("project write: {:?}", plan.limits.writes);
        }
        println!(
            "extra read: {:?}\ndeny read/write: {:?}\ndeny write: {:?}",
            reads, plan.limits.deny_read, plan.limits.deny_write
        );
        for (label, globs) in [
            ("deny read/write by pattern", &plan.limits.deny_read_globs),
            ("deny write by pattern", &plan.limits.deny_write_globs),
        ] {
            for glob in globs {
                println!("{label}: {} under {:?}", glob.pattern, glob.base);
            }
        }
        if runtime_network == Access::Profile {
            for (entry, why) in &plan.machine.deny_domains {
                match why.is_empty() {
                    true => println!("refused host: {entry}"),
                    false => println!("refused host: {entry} ({why})"),
                }
            }
            match &plan.machine.ask {
                Some(crate::permissions::Ask::Dialog) => {
                    println!("a host that no list names: asked about in a dialog")
                }
                Some(crate::permissions::Ask::Program(command)) => {
                    println!("a host that no list names: {:?} is asked", command[0])
                }
                None => {}
            }
            if cli.control_fd.is_some() {
                println!("lists of hosts: replaced by lines on the control descriptor");
            }
            if cli.decider_fd.is_some() {
                println!(
                    "a decider on its descriptor: judges each request the proxy reads, and hosts no list names if it asks for them"
                );
            }
        }
        if plan.limits.allow_apple_events {
            println!(
                "Apple Events and opening applications: allowed; what is opened runs outside the sandbox"
            );
        }
        if plan.limits.allow_trust_service {
            println!(
                "system trust service: open; it makes requests of its own for a certificate it is shown"
            );
        }
        println!(
            "built-in: OS runtime + private scratch; dotenv denied; .git and .wicket.toml write denied"
        );
        return Ok(0);
    }
    // Taken before anything is started, so nothing inherits them.
    let control = cli.control_fd.map(crate::control::open).transpose()?;
    let events_file = cli
        .events_fd
        .map(|fd| crate::control::take(fd, "--events-fd", crate::control::Access::Write))
        .transpose()?;
    let decider_socket = cli
        .decider_fd
        .map(|fd| {
            let file = crate::control::take(fd, "--decider-fd", crate::control::Access::Both)?;
            Ok::<_, anyhow::Error>(std::os::unix::net::UnixStream::from(
                std::os::fd::OwnedFd::from(file),
            ))
        })
        .transpose()?;
    let report = cli
        .trial_json
        .as_ref()
        .map(std::path::absolute)
        .transpose()?;
    if let Some(file) = &report {
        ensure!(
            file.parent().is_some_and(Path::is_dir)
                && fs::symlink_metadata(file)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "trial report requires a new file in an existing directory: {file:?}"
        );
    }
    let trial = if cli.trial {
        Some(crate::trial::Trial::new(&plan)?)
    } else {
        None
    };
    if let Some(t) = &trial {
        t.relocate(&mut plan)?;
    }
    let project = &plan.root;
    let scratch = private_directory("wicket-")?;
    let private_home = scratch.path().join("home");
    let private_tmp = scratch.path().join("tmp");
    fs::create_dir(&private_home)?;
    fs::create_dir(&private_tmp)?;
    if let Some(node) = &auto {
        let bin = scratch.path().join("bin");
        node.link_commands(&bin)?;
        bins.push(bin);
    }
    if let Some(pm) = &yarn {
        let bin = scratch.path().join("yarn-bin");
        fs::create_dir(&bin)?;
        pm.link(&bin)?;
        bins.insert(0, bin);
    }
    bins.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from));
    let path_env = env::join_paths(&bins).context("invalid colon in toolchain PATH")?;
    let direct = cli.command[0].as_encoded_bytes().contains(&b'/');
    let command = if let Some((_, pm)) = &cached_pnpm {
        Some(pm.clone())
    } else if direct {
        Some(plan.cwd.join(program))
    } else {
        bins.iter()
            .map(|dir| dir.join(program))
            .find(|p| executable(p))
    };
    let Some(command) = command else {
        let here = env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .map(|dir| dir.join(program))
            .find(|path| !direct && executable(path));
        match here {
            Some(found) => eprintln!(
                "wicket: cannot find {program:?} on the sandbox's PATH; on this Mac it is {}: grant its installation with --toolchain PREFIX, or one directory of it with --read",
                found.display()
            ),
            None => eprintln!("wicket: cannot find {program:?} on sandbox PATH (see --toolchain)"),
        }
        if let Some(t) = trial {
            t.finish(&plan, 127, cli.trial_full, report.as_deref())?;
        }
        return Ok(127);
    };
    if project_offline {
        if let Some(a) = audit {
            a.event(
                "prepare_install",
                serde_json::json!({"online":fetch_online}),
            )?;
        }
    }
    if let Some((cache, pm)) = &cached_pnpm {
        cache.prepare(scratch.path(), pm, fetch_online)?;
    }
    if let (Some(yp), Some(yarn)) = (&yarn_plan, &yarn) {
        let node = bins
            .iter()
            .map(|b| b.join("node"))
            .find(|p| executable(p))
            .context("cannot find Node for Yarn")?
            .canonicalize()?;
        yp.prepare(scratch.path(), yarn, &node, fetch_online)?;
    }
    if let Some(np) = &npm_plan {
        np.prepare(scratch.path(), fetch_online)?;
    }
    // A program that embeds the launcher keeps its working directory: the
    // command is started in the project's by `env -C` inside the sandbox.
    if hooks.embedded.is_none() {
        env::set_current_dir(&plan.cwd).context("enter project directory")?;
    }
    ensure!(
        cli.connect_local.is_empty() || plan.network == Access::Full,
        "--connect-local goes with general network access; a profile lists its own ports in connect_local"
    );
    let broker = if !project_offline && plan.network == Access::NpmRegistryOnly {
        Some(Broker::start(
            private_directory("wicket-registry-")?,
            crate::brokers::Base::of(&plan)?.network,
        )?)
    } else {
        None
    };
    let runtime_profile = plan
        .policy
        .as_ref()
        .filter(|_| !project_offline && plan.network == Access::Profile);
    let notes = std::sync::Arc::new(match hooks.notes.clone() {
        Some(shown) => crate::brokers::Notes::shown_by(shown),
        None => crate::brokers::Notes::default(),
    });
    // The decider is greeted before anything starts: its hello may hold the
    // run's lists, and the command is not to start without them.
    let remote = match decider_socket {
        Some(socket) if runtime_profile.is_some() => {
            let sink = notes.clone();
            let (remote, hello) = wicket_egress::Remote::start(
                socket,
                std::sync::Arc::new(move |line| sink.add(line)),
            )
            .context("--decider-fd")?;
            Some((remote, hello))
        }
        Some(_) => {
            eprintln!("wicket: --decider-fd is not read: this run has no network for it to decide");
            None
        }
        None => None,
    };
    let (mut events, mut event_lines) = (hooks.events.clone(), None);
    if let Some(file) = events_file {
        let (lines, writer) = crate::control::EventLines::start(file);
        events = Some(both(events, lines));
        event_lines = Some(writer);
    }
    // The hosts refused because no list names them, for the hint at the end
    // of a run on the command line.
    let unlisted = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    if hooks.embedded.is_none() {
        let seen = unlisted.clone();
        let collect: wicket_egress::Events =
            std::sync::Arc::new(move |event: &wicket_egress::Event| {
                if !event.allowed && event.by == "unlisted" {
                    if let Ok(mut seen) = seen.lock() {
                        seen.insert(match event.port {
                            443 => event.host.clone(),
                            port => format!("{}:{port}", event.host),
                        });
                    }
                }
            });
        events = Some(both(events, collect));
    }
    let decider: Option<std::sync::Arc<dyn wicket_egress::Decide>> = match &remote {
        Some((remote, _)) => Some(remote.clone()),
        None => hooks.decider.clone(),
    };
    // The proxy and the services of the run, with one keyring and one view
    // of the network between them.
    let brokers = runtime_profile
        .map(|p| {
            let base = crate::brokers::Base::of(&plan)?;
            let doors = crate::brokers::Doors {
                deny: plan.machine.deny_domains.clone(),
                ask: hooks.ask.clone().or_else(|| {
                    plan.machine
                        .ask
                        .as_ref()
                        .map(|how| crate::ask::asker(how, about.clone()))
                }),
                controlled: control.is_some() || hooks.controlled,
                decider,
                events,
                notes: notes.clone(),
            };
            crate::brokers::Brokers::start(&p.profile, base, doors, scratch.path())
        })
        .transpose()?;
    if let Some(egress) = brokers.as_ref().and_then(|b| b.egress.as_ref()) {
        if let Some((remote, hello)) = &remote {
            if hello.allow.is_some() || hello.deny.is_some() {
                egress
                    .controller()
                    .update(hello.allow.as_ref(), hello.deny.as_ref())
                    .context("the lists in the decider's hello")?;
                notes.add(&format!(
                    "decider: lists from its hello (allow_domains: {}, deny_domains: {})",
                    hello
                        .allow
                        .as_ref()
                        .map_or("as before".into(), |a| a.len().to_string()),
                    hello
                        .deny
                        .as_ref()
                        .map_or("as before".into(), |d| d.len().to_string()),
                ));
            }
            let lists = egress.controller();
            remote.serve(Box::new(move |allow, deny| lists.update(allow, deny)));
        }
        if let Some(slot) = &hooks.controller {
            if let Ok(mut slot) = slot.lock() {
                *slot = Some(egress.controller());
            }
        }
    }
    if let Some(channel) = control {
        match brokers.as_ref().and_then(|b| Some((b.egress.as_ref()?, b))) {
            Some((egress, brokers)) => {
                let (lists, notes) = (egress.controller(), brokers.notes.clone());
                crate::control::watch(
                    channel,
                    move |update| {
                        lists.update(update.allow_domains.as_ref(), update.deny_domains.as_ref())
                    },
                    move |line| notes.add(line),
                );
            }
            // An install that runs offline, or a rule of the directory.
            None => eprintln!(
                "wicket: --control-fd is not read: this run has no network for lists to open"
            ),
        }
    }
    let service_sockets = brokers
        .as_ref()
        .map(|b| b.service_sockets())
        .unwrap_or_default();
    let service_ports = brokers
        .as_ref()
        .map(|b| b.service_ports())
        .unwrap_or_default();
    // Every Unix socket of the launcher's that the command may connect to.
    let sockets = brokers.as_ref().map(|b| b.sockets()).unwrap_or_default();
    let mut listeners = Vec::new();
    let mut ephemeral_port = None;
    let mut endpoints = runtime_profile.map(|p| p.profile.grants.clone());
    if let Some(p) = endpoints.as_mut() {
        // The only route to the allowed hosts is the proxy's loopback port.
        if let Some(proxy) = brokers.as_ref().and_then(|b| b.egress.as_ref()) {
            p.connect_local.insert(proxy.port);
        }
        // A service that listens on a port, for a client without sockets.
        p.connect_local.extend(service_ports.values());
        for port in &p.listen_local {
            listeners.push(
                std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, *port))
                    .with_context(|| format!("bind 127.0.0.1:{port}"))?,
            );
        }
        if p.listen_ephemeral {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
            let port = listener.local_addr()?.port();
            p.listen_local.insert(port);
            if p.connect_ephemeral {
                p.connect_local.insert(port);
            }
            listeners.push(listener);
            ephemeral_port = Some(port);
        }
    }
    let network = match (&broker, endpoints.as_ref()) {
        (Some(broker), _) => {
            reads.push(broker.adapter.clone());
            Network::Registry(&broker.socket)
        }
        (None, Some(policy)) => Network::Endpoints(policy, &sockets),
        (None, None) if !project_offline && plan.network == Access::Full => {
            Network::Unrestricted(&cli.connect_local)
        }
        _ => Network::Offline,
    };
    let ipc_dir = runtime_profile
        .and_then(|p| p.profile.grants.ipc_subdirectory())
        .map(|dir| scratch.path().join(dir));
    if let Some(dir) = &ipc_dir {
        fs::create_dir(dir)?;
    }
    let worker_agent = runtime_profile
        .filter(|p| p.profile.grants.gradle_test_workers)
        .map(|_| gradle::agent_argument(scratch.path()));
    let monitor = if report_denials {
        match crate::denials::Monitor::start(live_denials) {
            Ok(monitor) => Some(monitor),
            Err(error) => {
                eprintln!("wicket: denial report unavailable: {error:#}");
                None
            }
        }
    } else {
        None
    };
    let mut limits = std::mem::take(&mut plan.limits);
    limits.denial_tag = monitor.as_ref().map(|m| m.tag.clone());
    let mut args = policy::arguments(project, scratch.path(), &reads, &limits, network);
    plan.limits = limits;
    if hooks.embedded.is_some() {
        // The launcher's working directory is the embedding program's, so
        // the command enters the project's itself.
        args.extend([
            "/usr/bin/env".into(),
            "-C".into(),
            plan.cwd.clone().into_os_string(),
            "--".into(),
        ]);
    }
    if worker_agent.is_some() {
        args.extend(gradle::worker_launcher(scratch.path())?);
    }
    args.push(command.as_os_str().into());
    if gradle_in_process {
        args.extend(gradle::arguments(worker_agent.as_deref()));
        let init = scratch.path().join("wicket-javac.gradle");
        fs::write(&init, include_str!("app/gradle-init.gradle"))?;
        args.extend(["--init-script".into(), init.into_os_string()]);
    }
    if cache_yarn && cli.command.len() == 1 {
        args.push("install".into());
    }
    args.extend_from_slice(&cli.command[1..]);
    if strict_npm {
        args.extend(
            [
                "--offline",
                "--no-audit",
                "--no-fund",
                "--foreground-scripts",
                "--cache",
            ]
            .map(OsString::from),
        );
        args.push(scratch.path().join("npm-cache").into());
    }
    if cache_yarn {
        args.push("--immutable".into());
    }
    if cached_pnpm.is_some() {
        args.extend(["--frozen-lockfile", "--offline"].map(OsString::from));
    }
    let mut environment = vec![
        binding("HOME", private_home.as_os_str()),
        // Foundation takes the home directory from the account's record and
        // not from HOME, unless this variable names another.
        binding("CFFIXED_USER_HOME", private_home.as_os_str()),
        binding("TMPDIR", private_tmp.join("").as_os_str()),
        binding("PATH", &path_env),
        "LANG=en_US.UTF-8".into(),
    ];
    if let Some(sdk) = &apple_sdk {
        environment.extend([
            binding("DEVELOPER_DIR", developer.as_os_str()),
            binding("SDKROOT", sdk.as_os_str()),
        ]);
    }
    if let Some(dir) = ipc_dir.as_ref().filter(|_| worker_agent.is_none()) {
        environment.push(binding("WICKET_IPC_DIR", dir.as_os_str()));
    }
    if gradle::launcher(program) {
        // Gradle 9.5+ can select loopback without inspecting the host's interfaces.
        environment.push("GRADLE_DAEMON_BIND_ADDRESS=127.0.0.1".into());
    }
    if gradle_in_process {
        environment.extend(gradle::environment(&private_home, &private_tmp));
        if let Some(agent) = &worker_agent {
            environment.push(binding("GRADLE_OPTS", agent));
            environment.push(binding("WICKET_GRADLE_AGENT", agent));
        }
        if let Some(root) = &android_sdk {
            environment.push(binding("ANDROID_HOME", root.as_os_str()));
        }
    }
    if is_yarn {
        environment.extend(
            ["YARN_ENABLE_TELEMETRY=0", "YARN_ENABLE_GLOBAL_CACHE=false"].map(OsString::from),
        );
    }
    if cache_yarn {
        environment.extend(
            [
                "YARN_ENABLE_NETWORK=false",
                "YARN_ENABLE_MIRROR=true",
                "YARN_CHECKSUM_BEHAVIOR=throw",
                "YARN_IGNORE_PATH=true",
            ]
            .map(OsString::from),
        );
        environment.push(binding(
            "YARN_GLOBAL_FOLDER",
            scratch.path().join("yarn-global").as_os_str(),
        ));
    }
    if cached_pnpm.is_some() {
        for (key, path) in [
            ("XDG_RUNTIME_DIR", scratch.path().to_owned()),
            ("PNPM_CONFIG_STORE_DIR", scratch.path().join("store")),
            ("PNPM_CONFIG_CACHE_DIR", scratch.path().join("metadata")),
        ] {
            environment.push(binding(key, path.as_os_str()));
        }
        environment.push("PNPM_CONFIG_PACKAGE_IMPORT_METHOD=clone-or-copy".into());
        environment.push("PNPM_CONFIG_SIDE_EFFECTS_CACHE=false".into());
    }
    if let Some(broker) = &broker {
        environment.push(binding("WICKET_REGISTRY_SOCKET", broker.socket.as_os_str()));
        let mut preload = OsString::from("NODE_OPTIONS=--require=");
        preload.push(&broker.adapter);
        environment.push(preload);
    }
    // What the proxy and each service ask the command to be told: the
    // proxy's address, a host directory, a connection URL. Never a real
    // credential.
    if let Some(brokers) = &brokers {
        environment.extend(brokers.environment());
    }
    // Maven takes its proxy from its own settings and from nowhere else.
    // The private home has none, so it gets one that names the run's proxy.
    if let Some(egress) = brokers.as_ref().and_then(|b| b.egress.as_ref()) {
        let maven = private_home.join(".m2");
        fs::create_dir(&maven)?;
        fs::write(maven.join("settings.xml"), egress.maven_settings())?;
    }
    for (name, path) in &service_sockets {
        environment.push(binding(
            &format!("WICKET_SERVICE_{}", name.to_ascii_uppercase()),
            path.as_os_str(),
        ));
    }
    for (name, port) in &service_ports {
        environment.push(binding(
            &format!("WICKET_SERVICE_{}", name.to_ascii_uppercase()),
            OsStr::new(&format!("127.0.0.1:{port}")),
        ));
    }
    if !listeners.is_empty() {
        if listeners.len() == 1 {
            environment.push("WICKET_LISTEN_FD=3".into());
        }
        for (index, socket) in listeners.iter().enumerate() {
            let port = socket.local_addr()?.port();
            environment.push(format!("WICKET_LISTEN_FD_{port}={}", 3 + index).into());
        }
        if let Some(port) = ephemeral_port {
            environment.push(format!("WICKET_EPHEMERAL_PORT={port}").into());
        }
        let dest = scratch.path().join("listen.cjs");
        fs::write(&dest, include_bytes!("listen.cjs"))?;
        environment.push(format!("NODE_OPTIONS=--require={}", dest.display()).into());
    }
    // Credentials the launcher applies itself stay out of the sandbox, even
    // when the account forwards a variable of that name. The keyring knows
    // every name it was asked for.
    let held = brokers
        .as_ref()
        .map(|b| b.base.keyring.names())
        .unwrap_or_default();
    for (name, fixed) in &forwarded {
        // The launcher's own settings win over a forwarded variable.
        let prefix = format!("{name}=");
        let own = environment
            .iter_mut()
            .find(|entry| entry.as_encoded_bytes().starts_with(prefix.as_bytes()));
        if let Some(own) = own {
            // GODEBUG is a list. The account's settings follow the
            // launcher's, and the later of two settings is the one Go takes.
            // JAVA_TOOL_OPTIONS is one too, with spaces between.
            let between = match name.as_str() {
                "GODEBUG" => Some(","),
                "JAVA_TOOL_OPTIONS" => Some(" "),
                _ => None,
            };
            if let Some(between) = between {
                if let Some(value) = fixed.clone().or_else(|| env::var_os(name)) {
                    own.push(between);
                    own.push(value);
                }
            }
            continue;
        }
        if held.contains(name) {
            eprintln!("wicket: {name} is not forwarded: the launcher holds it for this run");
            continue;
        }
        if let Some(value) = fixed.clone().or_else(|| env::var_os(name)) {
            environment.push(binding(name, &value));
        }
    }
    if let Some(a) = audit {
        a.event(
            "launch",
            serde_json::json!({"executable":crate::audit::path(&command),"relay_sockets":service_sockets,"relay_ports":service_ports,"ephemeral_port":ephemeral_port}),
        )?;
    }
    let status = process::run_listeners(args, environment, &listeners, hooks.embedded.as_ref())?;
    drop(listeners);
    if let Some(a) = audit {
        let activity = brokers.as_ref().map(|b| b.activity());
        let part = |name: &str| activity.as_ref().map(|a| a[name].clone());
        a.event(
            "child_exit",
            serde_json::json!({
                "status": status,
                "egress_activity": part("egress"),
                "relay_activity": part("services"),
                "broker_notes": part("notes"),
            }),
        )?;
    }
    if let Some(monitor) = monitor {
        let denials = monitor.finish();
        match &hooks.denials {
            Some(sink) => {
                if let Ok(mut sink) = sink.lock() {
                    *sink = denials.clone();
                }
            }
            None => crate::denials::print(&denials, live_denials),
        }
        if let Some(a) = audit {
            a.event("denials", serde_json::json!(denials))?;
        }
    }
    if let Some((remote, _)) = &remote {
        remote.close();
    }
    if let Some(brokers) = brokers {
        brokers.stop();
    }
    if let Some(lines) = event_lines {
        let dropped = lines.finish();
        if dropped > 0 {
            eprintln!("wicket: {dropped} event lines were dropped: their reader fell behind");
        }
    }
    let unlisted = unlisted.lock().map(|u| u.clone()).unwrap_or_default();
    if !unlisted.is_empty() {
        let names: Vec<String> = unlisted.into_iter().collect();
        eprintln!(
            "wicket: refused because no list names them: {}. Name them in allow_domains of a profile, \
             ask about them with --ask, or see all a command reaches with wicket learn",
            names.join(", ")
        );
    }
    drop(broker);
    if let Some(t) = trial {
        t.finish(&plan, status, cli.trial_full, report.as_deref())?;
    }
    let location = scratch.path().to_owned();
    if let Err(error) = scratch.close() {
        eprintln!("wicket: could not remove {}: {error}", location.display());
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approval_command_never_executes_its_arguments() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let project = home.join("project");
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join(".wicket.toml"),
            "[requests.touch]\nlisten_local=[5173]",
        )
        .unwrap();
        let command = ["touch", "unexpected"].map(OsString::from);
        let request = config::resolve(&home, &project, None, &command, None)
            .unwrap()
            .request
            .unwrap();
        let mut args = vec![OsString::from("0".repeat(64)), "--".into()];
        args.extend(command.clone());
        assert!(approve(&home, &project, &args).is_err());
        args[0] = request.sha256.into();
        approve(&home, &project, &args).unwrap();
        let approved = config::resolve(&home, &project, None, &command, None).unwrap();
        assert_eq!(
            approved.request.unwrap().approval.as_deref(),
            Some("account receipt")
        );
        assert!(!project.join("unexpected").exists());
    }
}

#[cfg(test)]
#[test]
fn permissions_end_to_end() {
    // Spawn each invocation in its own process: production launch changes cwd.
    // Inject only the test account root, without touching real personal settings.
    if let Ok(root) = env::var("WICKET_FIXTURE_ACCOUNT") {
        let args: Vec<String> =
            serde_json::from_str(&env::var("WICKET_FIXTURE_ARGS").unwrap()).unwrap();
        let explain = env::var_os("WICKET_FIXTURE_PREVIEW").is_some();
        let launched =
            options::parse(args.into_iter().skip(1).map(OsString::from)).and_then(|parsed| {
                match parsed {
                    Parsed::Run(cli) => launch(*cli, Path::new(&root), explain),
                    Parsed::Help | Parsed::Version => Ok(0),
                }
            });
        match launched {
            Ok(code) => std::process::exit(code.into()),
            Err(e) => {
                eprintln!("wicket: {e:#}");
                std::process::exit(2)
            }
        }
    }
    run_fixture("permissions.py");
}

#[cfg(test)]
#[test]
#[ignore = "requires Docker; see lab/README.md"]
fn lab_end_to_end() {
    run_fixture("lab.py");
}

#[cfg(test)]
#[test]
#[ignore = "requires a Gradle distribution and JDK; see tests/README.md"]
fn gradle_build_end_to_end() {
    run_toolchain_fixture("gradle.py");
}

#[cfg(test)]
#[test]
#[ignore = "requires JDK 24+, a Gradle distribution ZIP and JUnit; see tests/README.md"]
fn gradle_workers_end_to_end() {
    run_toolchain_fixture("gradle_workers.py");
}

#[cfg(test)]
#[test]
#[ignore = "requires selected local development toolchains; see tests/README.md"]
fn devtools_end_to_end() {
    run_toolchain_fixture("devtools.py");
}

#[cfg(test)]
fn run_toolchain_fixture(file: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(file);
    let status = std::process::Command::new("/usr/bin/python3")
        .arg("-IS")
        .arg(path)
        .arg(env::current_exe().unwrap())
        .status()
        .unwrap();
    assert!(status.success());
}

#[cfg(test)]
#[test]
#[ignore = "requires Vite, Playwright and matching Chromium; see README"]
fn vite_browser_end_to_end() {
    run_fixture("vite_browser.py");
}

#[cfg(test)]
fn run_fixture(file: &str) {
    let home = User::from_uid(Uid::current()).unwrap().unwrap().dir;
    let node = Node::discover(
        &home,
        env::split_paths(&env::var_os("PATH").unwrap_or_default()),
    )
    .expect("test requires the supported Node toolchain");
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(file);
    let status = std::process::Command::new("/usr/bin/python3")
        .args(["-IS"])
        .arg(script)
        .arg(env::current_exe().unwrap())
        .arg(node.binary.parent().unwrap().parent().unwrap())
        .status()
        .unwrap();
    assert!(status.success());
}
