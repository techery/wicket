use crate::node::Node;
use anyhow::{Context, Result, ensure};
use clap::Parser;
use std::{env, ffi::OsString, path::Path, process::Command};

#[derive(Parser)]
#[command(
    name = "wicket doctor vite",
    about = "Probe a running IPv4 loopback Vite server from its served root"
)]
struct Vite {
    /// HTTP and WebSocket port of the running server
    #[arg(long, default_value = "5173", value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
    /// Vite root in which to create and remove one temporary HTML probe
    #[arg(long, default_value = ".")]
    root: std::path::PathBuf,
}

pub fn run(args: &[OsString], home: &Path) -> Result<u8> {
    let cli = Vite::parse_from(
        std::iter::once(OsString::from("wicket doctor vite")).chain(args.iter().cloned()),
    );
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
    let probe = tempfile::Builder::new()
        .prefix("wicket-doctor-")
        .suffix(".html")
        .tempfile_in(root)?;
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
