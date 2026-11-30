mod install;
use install::Install;

use crate::{
    config::{self, Access},
    node::{Node, executable},
    policy::{self, Network},
    process,
    registry::Broker,
};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use nix::unistd::{Uid, User};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Run a command under macOS Seatbelt",
    after_help = "wicket approve SHA256 -- PROGRAM ...     Approve a reviewed project request for this checkout\nwicket doctor vite [--port N]             Check HTTP, WebSocket and file watching\nwicket guide                              Print the project configuration guide for coding agents\nwicket explain --install [--json]           Discover the installer and validate its inputs\nwicket explain [--json] [OPTIONS] -- PROGRAM ...   Show the resolved policy\nwicket setup [--shell bash|zsh|both]      Configure interactive shell startup\nwicket shell sync                        Update PATH wrappers from personal config\nwicket shell init                        Print Bash/Zsh PATH integration\nwicket cache info | cache prune           Inspect or clear public package caches\nwicket inspect-secrets [DIR]              Suggest deny_read rules from project filenames"
)]
struct Cli {
    /// Project root for filesystem rules (keeps the current directory when inside)
    #[arg(long, value_name = "DIR")]
    project: Option<PathBuf>,
    /// Read a runtime installation and add its bin/ to PATH (repeatable)
    #[arg(long, value_name = "PREFIX")]
    toolchain: Vec<PathBuf>,
    /// Grant read-only access to a file or directory (repeatable)
    #[arg(long, value_name = "PATH")]
    read: Vec<PathBuf>,
    /// Allow outbound TCP/UDP and DNS for the command and its children
    #[arg(long)]
    network: bool,
    /// Allow npm HTTPS requests to registry.npmjs.org only
    #[arg(long, conflicts_with = "network")]
    npm_registry_only: bool,
    /// Explicitly disable the network, including trusted command defaults
    #[arg(long, conflicts_with_all = ["network", "npm_registry_only"])]
    offline: bool,
    /// Use the account's named permission profile
    #[arg(long, value_name="NAME", conflicts_with_all=["network","npm_registry_only","pnpm_cache","yarn_cache"])]
    policy: Option<String>,
    /// Fail unless the selected profile has a verified signer
    #[arg(long)]
    require_signed_policy: bool,
    /// Write launch and completion records to a private directory outside the project
    #[arg(long, value_name = "DIR")]
    audit_dir: Option<PathBuf>,
    /// Correlate the audit with a non-secret CI job identifier
    #[arg(long, requires = "audit_dir")]
    audit_job: Option<String>,
    /// Install from a private clone of the public pnpm 12 store (requires a lockfile)
    #[arg(long)]
    pnpm_cache: bool,
    /// Install from isolated public Yarn ZIPs, checked against yarn.lock
    #[arg(long, conflicts_with = "pnpm_cache")]
    yarn_cache: bool,
    /// Fetch SHA-512-pinned tarballs before running npm ci and its hooks offline
    #[arg(long, conflicts_with_all = ["network", "pnpm_cache", "yarn_cache"])]
    strict_npm: bool,
    /// Discover the install command from the nearest project lockfile (explain only)
    #[arg(long, conflicts_with_all = ["command", "strict_npm", "pnpm_cache", "yarn_cache", "network"])]
    install: bool,
    /// Print a machine-readable policy preview (explain only)
    #[arg(long)]
    json: bool,
    /// Require the locally resolved policy digest before preparing caches or starting a command
    #[arg(long, value_name = "HEX", value_parser = parse_policy_digest)]
    expect_policy_sha256: Option<String>,
    /// Run in a disposable project copy and report file changes
    #[arg(long)]
    trial: bool,
    /// List every changed dependency path in the trial summary
    #[arg(long, requires = "trial")]
    trial_full: bool,
    /// Atomically publish the full trial report to a new JSON file
    #[arg(long, requires = "trial", value_name = "FILE")]
    trial_json: Option<PathBuf>,
    /// Verify Seatbelt enforcement with disposable files
    #[arg(long, exclusive = true)]
    check: bool,
    /// Program and arguments, passed directly without shell expansion
    #[arg(trailing_var_arg = true, num_args = 1.., required_unless_present_any = ["check", "install"])]
    command: Vec<OsString>,
}

fn parse_policy_digest(value: &str) -> Result<String, String> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err("expected 64 hexadecimal digits".into())
    }
}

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
        ensure!(
            args.get(2).is_some_and(|s| s == "vite"),
            "usage: wicket doctor vite [--port N] [--root DIR]"
        );
        let user = User::from_uid(Uid::current())?.context("cannot resolve account home")?;
        return crate::doctor::run(&args[3..], &user.dir);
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
        let setup = crate::shell::Setup::parse_from(&args[1..]);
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
        Some(Cli::parse_from(args))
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
        .and_then(|value| parse_policy_digest(value).ok())
        .context("expected the reviewed request SHA256")?;
    let personal = config::Personal::load(home)?;
    ensure!(
        !personal.requires_signer(),
        "a signed account profile must authorize this request"
    );
    let workspace = config::Workspace::new(&personal, cwd, None)?;
    let plan = config::resolve_named(home, &personal, workspace, &args[2..], None, None)?;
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

fn private_directory(prefix: &str) -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix(prefix)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")?)
}

fn check(mut cli: Cli, home: &Path) -> Result<u8> {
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
    println!("Seatbelt check passed: project read/write allowed, external canary read denied.");
    Ok(0)
}

fn binding(key: &str, value: &OsStr) -> OsString {
    let mut entry = OsString::from(key);
    entry.push("=");
    entry.push(value);
    entry
}

fn launch(cli: Cli, home: &Path, explain: bool) -> Result<u8> {
    use crate::package_cache::diagnostic::Diagnostic;
    let json = explain && cli.json;
    let discovery = cli.install;
    let result = launch_inner(cli, home, explain);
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

fn launch_inner(mut cli: Cli, home: &Path, explain: bool) -> Result<u8> {
    ensure!(!cli.install || explain, "--install requires wicket explain");
    ensure!(!cli.json || explain, "--json requires wicket explain");
    let personal = if cli.check {
        config::Personal::default()
    } else {
        config::Personal::load(home)?
    };
    let workspace =
        config::Workspace::new(&personal, &env::current_dir()?, cli.project.as_deref())?;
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
    let plan = if cli.check {
        Ok(config::Effective::baseline(workspace.root, workspace.cwd))
    } else {
        config::resolve_named(
            home,
            &personal,
            workspace,
            &cli.command,
            requested,
            cli.policy.as_deref(),
        )
    };
    let result = plan.and_then(|mut plan| {
        if let Some(dir) = audit_dir {
            plan.limits.deny_read.insert(dir);
        }
        execute(&cli, home, explain, audit.as_ref(), plan)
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
    cli: &Cli,
    home: &Path,
    explain: bool,
    audit: Option<&crate::audit::Audit>,
    mut plan: config::Effective,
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
        .and_then(|p| p.profile.npm_registry.as_ref());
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
    for input in &cli.toolchain {
        let prefix = policy::canonical(input)?;
        let bin = prefix.join("bin");
        ensure!(
            bin.is_dir(),
            "missing toolchain bin directory at {}",
            bin.display()
        );
        plan.trace.push(format!("CLI toolchain: {prefix:?}"));
        bins.push(bin);
        reads.push(prefix);
    }
    for path in &cli.read {
        let read = policy::canonical(path)?;
        plan.trace.push(format!("CLI read: {read:?}"));
        reads.push(read);
    }
    let program = Path::new(&cli.command[0]);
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
        let resolved = serde_json::json!({
            "project": crate::audit::path(project),
            "cwd": crate::audit::path(&plan.cwd),
            "program": crate::audit::path(program),
            "trial": cli.trial,
            "read": crate::audit::paths(&reads),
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
            "binary_sha256": binary_hash,
        });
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
            serde_json::to_writer_pretty(std::io::stdout().lock(), &preview)?;
            println!();
            return Ok(0);
        }
        if explain {
            println!("Resolved policy SHA-256: {digest}");
        }
    }
    if explain {
        if let Some(p) = &plan.policy {
            println!(
                "policy {} SHA-256 {} signer {:?}",
                p.name, p.digest, p.signer
            );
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
        println!(
            "built-in: OS runtime + private scratch; dotenv denied; .git and .wicket.toml write denied"
        );
        return Ok(0);
    }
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
        eprintln!("wicket: cannot find {program:?} on sandbox PATH (see --toolchain)");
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
    env::set_current_dir(&plan.cwd).context("enter project directory")?;
    let broker = if !project_offline && plan.network == Access::NpmRegistryOnly {
        Some(Broker::start(private_directory("wicket-registry-")?)?)
    } else {
        None
    };
    let runtime_profile = plan
        .policy
        .as_ref()
        .filter(|_| !project_offline && plan.network == Access::Profile);
    let relays = runtime_profile
        .filter(|p| !p.profile.services.is_empty())
        .map(|p| crate::permissions::Relays::start(&p.profile.services))
        .transpose()?;
    let empty = std::collections::BTreeMap::new();
    let sockets = relays.as_ref().map_or(&empty, |r| &r.sockets);
    let mut listeners = Vec::new();
    let mut ephemeral_port = None;
    let mut endpoints = runtime_profile.map(|p| p.profile.clone());
    if let Some(p) = endpoints.as_mut() {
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
        (None, Some(policy)) => Network::Endpoints(policy, sockets),
        (None, None) if !project_offline && plan.network == Access::Full => Network::Unrestricted,
        _ => Network::Offline,
    };
    let mut args = policy::arguments(project, scratch.path(), &reads, &plan.limits, network);
    args.push(command.as_os_str().into());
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
        binding("TMPDIR", private_tmp.join("").as_os_str()),
        binding("PATH", &path_env),
        "LANG=en_US.UTF-8".into(),
    ];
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
    for (name, path) in sockets {
        environment.push(binding(
            &format!("WICKET_SERVICE_{}", name.to_ascii_uppercase()),
            path.as_os_str(),
        ));
    }
    if !listeners.is_empty() {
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
    if let Some(a) = audit {
        a.event(
            "launch",
            serde_json::json!({"executable":crate::audit::path(&command),"relay_sockets":sockets,"ephemeral_port":ephemeral_port}),
        )?;
    }
    let status = process::run_listeners(args, environment, &listeners)?;
    drop(listeners);
    if let Some(a) = audit {
        a.event("child_exit", serde_json::json!({"status":status,"relay_activity":relays.as_ref().map(|r|r.activity())}))?;
    }
    if let Some(relays) = relays {
        relays.stop();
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

    #[test]
    fn preserves_child_options_and_literal_arguments() {
        let cli = Cli::try_parse_from([
            "wicket",
            "--network",
            "--",
            "npm",
            "--help",
            "a b",
            "",
            "--network",
        ])
        .unwrap();
        assert!(cli.network);
        assert_eq!(cli.command, ["npm", "--help", "a b", "", "--network"]);
        assert!(Cli::try_parse_from(["wicket", "--unknown"]).is_err());
    }

    #[test]
    fn check_needs_no_command_and_cannot_change_permissions() {
        assert!(Cli::try_parse_from(["wicket", "--check"]).unwrap().check);
        assert!(Cli::try_parse_from(["wicket", "--check", "--network"]).is_err());
        assert!(Cli::try_parse_from(["wicket"]).is_err());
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
        let cli = Cli::parse_from(args);
        let explain = env::var_os("WICKET_FIXTURE_PREVIEW").is_some();
        match launch(cli, Path::new(&root), explain) {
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
