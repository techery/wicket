//! Per-invocation JSONL. The sandbox does not inherit this file descriptor.
use crate::config;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
pub struct Audit {
    file: File,
    pub binary_hash: String,
}
pub fn sha256(data: &[u8]) -> String {
    crate::hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}
pub fn path(p: &Path) -> Value {
    use std::os::unix::ffi::OsStrExt;
    p.to_str().map_or_else(
        || json!({"unix_hex":crate::hex::encode(p.as_os_str().as_bytes())}),
        |s| json!(s),
    )
}
pub fn paths<'a>(items: impl IntoIterator<Item = &'a PathBuf>) -> Vec<Value> {
    items.into_iter().map(|p| path(p)).collect()
}
pub fn destination(path: &Path, project: &Path, job: Option<&str>) -> Result<PathBuf> {
    let dir = config::literal(&std::path::absolute(path)?)?;
    let m = dir
        .metadata()
        .context("create the audit directory with mode 0700 first")?;
    ensure!(
        m.is_dir() && m.uid() == nix::unistd::Uid::current().as_raw() && m.mode() & 0o077 == 0,
        "audit directory must be private and owned by this account"
    );
    ensure!(
        !crate::policy::contains(project, &dir)? && !crate::policy::contains(&dir, project)?,
        "audit directory and project must be disjoint"
    );
    if let Some(job) = job {
        ensure!(
            !job.is_empty()
                && job.len() <= 128
                && job
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-_.:".contains(&b)),
            "invalid audit job label"
        );
    }
    Ok(dir)
}

pub fn binary_sha256() -> Result<String> {
    let mut exe = File::open(std::env::current_exe()?)?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 65536];
    loop {
        let n = exe.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(crate::hex::encode(hash.finish()))
}

impl Audit {
    pub fn open(dir: &Path, job: Option<&str>) -> Result<Self> {
        let binary_hash = binary_sha256()?;
        let tmp = tempfile::Builder::new()
            .prefix("run-")
            .suffix(".jsonl")
            .tempfile_in(dir)?;
        write_event(
            tmp.as_file(),
            "start",
            json!({
                "run": tmp.path().file_name().and_then(|s| s.to_str()),
                "job": job,
                "pid": std::process::id(),
                "version": env!("CARGO_PKG_VERSION"),
                "binary_sha256": binary_hash
            }),
        )?;
        let (file, _) = tmp.keep()?;
        Ok(Self { file, binary_hash })
    }

    pub fn event(&self, kind: &str, data: Value) -> Result<()> {
        write_event(&self.file, kind, data)
    }
}

fn write_event(mut file: &File, kind: &str, data: Value) -> Result<()> {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let mut line = serde_json::to_vec(&json!({"schema":1,"event":kind,"unix_ms":ms,"data":data}))?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.sync_data()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_audit_directory_containing_or_equal_to_project_before_creating_log() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let nested = dir.join("project");
        fs::create_dir(&nested).unwrap();
        for project in [&dir, &nested] {
            let err = destination(&dir, project, None).expect_err("overlapping audit dir");
            assert!(err.to_string().contains("must be disjoint"));
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        }
    }
}
