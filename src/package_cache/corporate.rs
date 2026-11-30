//! Host-side HTTPS GET of one validated, pinned tarball. The project never
//! receives the bearer credential, curl config, or a live registry transport.
use super::{Pin, storage};
use crate::permissions::Registry;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{Seek, Write},
    path::Path,
    process::{Command, Stdio},
};
pub(super) fn fetch(registry: &Registry, pin: &Pin, dest: &Path) -> Result<()> {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_clear().current_dir("/").args([
        "--disable",
        "--silent",
        "--fail",
        "--proto",
        "=https",
        "--noproxy",
        "*",
        "--tlsv1.2",
        "--max-time",
        "90",
        "--max-filesize",
        "134217728",
        "--write-out",
        "%{http_code}",
    ]);
    if let Some(ca) = &registry.ca_file {
        cmd.arg("--cacert").arg(ca);
    }
    if let Some(key) = &registry.token_env {
        let token =
            std::env::var(key).with_context(|| format!("missing registry credential {key}"))?;
        ensure!(
            !token.is_empty() && token.len() <= 8192 && token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid registry bearer credential"
        );
        // Keep secrets out of argv, project scratch, audit and child environment.
        cmd.args(["--header", "@-"]);
        // An anonymous temporary file has no pathname accessible to children.
        let mut header = tempfile::tempfile()?;
        writeln!(header, "Authorization: Bearer {token}")?;
        header.rewind()?;
        cmd.stdin(Stdio::from(header));
    } else {
        cmd.stdin(Stdio::null());
    }
    let tmp = tempfile::NamedTempFile::new_in(dest.parent().context("cache bucket")?)?;
    let output = cmd
        .arg("--output")
        .arg(tmp.path())
        .arg("--url")
        .arg(format!("{}{}", registry.base_url, pin.archive))
        .output()?;
    ensure!(
        output.status.success() && output.stdout == b"200",
        "registry GET rejected for {}@{} (curl {:?}, HTTP {})",
        pin.name,
        pin.version,
        output.status.code(),
        String::from_utf8_lossy(&output.stdout)
    );
    ensure!(
        fs::metadata(tmp.path())?.len() <= 134217728
            && storage::sha512_file(tmp.path())? == pin.hash,
        "corporate archive failed SHA-512 verification"
    );
    tmp.persist_noclobber(dest)?;
    Ok(())
}
