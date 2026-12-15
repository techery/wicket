use crate::node::Node;
use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

pub const HELP: &str = "\
Check this Mac, the account's settings and its profiles

Usage: wicket doctor
       wicket doctor vite [--port N] [--root DIR]

Without a subcommand: Seatbelt enforces a disposable project, the account's
settings and [network] load, every profile in the policy directory loads
(and verifies, where the account names a signer), denial reports can be
read, and the shell wrappers match the settings. The status is 1 when
anything failed.
";

// One line of the report.
fn line(ok: Option<bool>, what: &str, said: &str) {
    let mark = match ok {
        Some(true) => "ok  ",
        Some(false) => "FAIL",
        None => "note",
    };
    println!("{mark}  {what}: {said}");
}

/// `wicket doctor`: what a first run, or a broken one, depends on.
pub fn general(home: &Path) -> Result<u8> {
    let mut failed = false;
    let mut check = |ok: bool, what: &str, said: &str| {
        failed |= !ok;
        line(Some(ok), what, said);
    };
    let exe = env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    println!("wicket {} at {exe}", env!("CARGO_PKG_VERSION"));
    let sandbox = Path::new("/usr/bin/sandbox-exec");
    check(
        sandbox.exists(),
        "sandbox-exec",
        &sandbox.display().to_string(),
    );
    match crate::app::seatbelt_check(crate::options::Options::default(), home) {
        Ok(()) => check(
            true,
            "Seatbelt",
            "a project is writable and a file outside it is not",
        ),
        Err(error) => check(false, "Seatbelt", &format!("{error:#}")),
    }
    let settings = crate::config::personal_dir(home).join("config.toml");
    let personal = match crate::config::Personal::load(home) {
        Ok(personal) => {
            let shown = match settings.exists() {
                true => settings.display().to_string(),
                false => format!("{} (absent: the defaults apply)", settings.display()),
            };
            check(true, "account settings", &shown);
            Some(personal)
        }
        Err(error) => {
            check(false, "account settings", &format!("{error:#}"));
            None
        }
    };
    if let Some(personal) = &personal {
        match crate::brokers::Base::with(personal.network(), personal.secrets()) {
            Ok(base) => {
                let route = match personal.network().upstream_proxy.as_deref() {
                    Some(proxy) => format!("through the forward proxy {proxy}"),
                    None => "direct".into(),
                };
                drop(base);
                check(true, "network settings", &route);
            }
            Err(error) => check(false, "network settings", &format!("{error:#}")),
        }
        match personal.policy_trust() {
            Some(trust) => {
                let anchors = crate::config::personal_dir(home).join("allowed_signers");
                check(
                    anchors.is_file(),
                    "signed profiles",
                    &format!(
                        "every profile is to be signed by {} with a key in {}",
                        trust.principal,
                        anchors.display()
                    ),
                );
            }
            None => line(
                None,
                "signed profiles",
                "not required ([policy_trust] is not set)",
            ),
        }
        let names = crate::policy_admin::names(home).unwrap_or_default();
        if names.is_empty() {
            line(
                None,
                "profiles",
                "none yet; wicket learn or wicket policy add makes one",
            );
        }
        for name in names {
            let said = crate::policy_admin::status(home, personal, &name);
            check(
                !said.starts_with("does not load"),
                &format!("profile {name}"),
                &said,
            );
        }
        let wrapped = personal.wrappers();
        let shims = crate::config::shim_dir(home);
        let missing: Vec<&String> = wrapped
            .iter()
            .filter(|name| !shims.join(name.as_str()).exists())
            .collect();
        match (wrapped.is_empty(), missing.is_empty()) {
            (true, _) => line(None, "shell wrappers", "none ([shell] wrap is empty)"),
            (false, true) => check(true, "shell wrappers", &wrapped.join(", ")),
            (false, false) => check(
                false,
                "shell wrappers",
                &format!("{missing:?} have no wrapper yet; run wicket shell sync"),
            ),
        }
    }
    match crate::denials::Monitor::start(false) {
        Ok(monitor) => {
            drop(monitor.finish());
            check(true, "denial reports", "the unified log can be read");
        }
        Err(error) => check(false, "denial reports", &format!("{error:#}")),
    }
    match Node::discover(
        home,
        env::split_paths(&env::var_os("PATH").unwrap_or_default()),
    ) {
        Some(node) => line(
            None,
            "Node",
            &format!("found for npm and npx: {}", node.binary.display()),
        ),
        None => line(
            None,
            "Node",
            "none found in mise or nvm; npm needs --toolchain",
        ),
    }
    Ok(u8::from(failed))
}

const VITE_HELP: &str = "\
Probe a running IPv4 loopback Vite server from its served root

Usage: wicket doctor vite [--port N] [--root DIR]

Options:
      --port N    HTTP and WebSocket port of the running server [default: 5173]
      --root DIR  Vite root in which to create and remove one temporary HTML probe [default: .]
  -h, --help      Print help
";

struct Vite {
    port: u16,
    root: PathBuf,
}

// `None` when the help was asked for and printed.
fn vite_options(args: &[OsString]) -> Result<Option<Vite>> {
    use lexopt::Arg::{Long, Short};
    let mut vite = Vite {
        port: 5173,
        root: PathBuf::from("."),
    };
    let mut parser = lexopt::Parser::from_args(args.iter().cloned());
    while let Some(arg) = parser.next()? {
        match arg {
            Long("port") => {
                let value = parser.value()?;
                vite.port = value
                    .to_str()
                    .and_then(|port| port.parse().ok())
                    .filter(|port| *port > 0)
                    .with_context(|| {
                        format!("--port takes a port from 1 to 65535, got {value:?}")
                    })?;
            }
            Long("root") => vite.root = parser.value()?.into(),
            Long("help") | Short('h') => {
                print!("{VITE_HELP}");
                return Ok(None);
            }
            other => return Err(other.unexpected().into()),
        }
    }
    Ok(Some(vite))
}

pub fn run(args: &[OsString], home: &Path) -> Result<u8> {
    let Some(cli) = vite_options(args)? else {
        return Ok(0);
    };
    let root = crate::policy::canonical(&cli.root)?;
    ensure!(
        root.is_dir() && !crate::policy::contains(&root, home)?,
        "select a dedicated Vite project root"
    );
    let node = Node::discover(
        home,
        env::split_paths(&env::var_os("PATH").unwrap_or_default()),
    )
    .context(
        "doctor vite needs a Node installation from mise or nvm with built-in fetch and WebSocket",
    )?;
    let probe = wicket_fs::NamedTempFile::with_suffix_in(root, "wicket-doctor-", ".html")?;
    // The helper modifies only the already-open file, even if the working tree changes.
    let status = Command::new(node.binary)
        .env_clear()
        .current_dir("/")
        .args(["--no-warnings", "-e", include_str!("doctor-vite.cjs"), "--"])
        .arg(cli.port.to_string())
        .arg(probe.path().file_name().context("missing probe filename")?)
        .stdin(probe.reopen()?)
        .status()?;
    Ok(status.code().and_then(|n| n.try_into().ok()).unwrap_or(1))
}
