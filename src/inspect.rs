//! Inspect only entry names and metadata. Directory fds keep traversal rooted
//! even if another process replaces a directory with a symlink during a scan.
use crate::policy;
use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, open, openat, statat};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    os::{fd::AsFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
};

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
#[derive(Default)]
struct Findings {
    protected: BTreeSet<PathBuf>,
    candidates: BTreeSet<String>,
    review: BTreeSet<PathBuf>,
}
fn scan(fd: impl AsFd, relative: &Path, found: &mut Findings) -> Result<()> {
    for entry in Dir::read_from(&fd)? {
        let entry = entry?;
        let name = entry.file_name();
        let lower = name.to_bytes().to_ascii_lowercase();
        if matches!(lower.as_slice(), b"." | b".." | b".git" | b"node_modules") {
            continue;
        }
        let path = relative.join(OsStr::from_bytes(name.to_bytes()));
        if lower == b".env" || lower.starts_with(b".env.") {
            found.protected.insert(path);
            continue;
        }
        let stat = statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = FileType::from_raw_mode(stat.st_mode);
        let sensitive = matches!(
            lower.as_slice(),
            b".npmrc"
                | b".netrc"
                | b".pypirc"
                | b".aws"
                | b".ssh"
                | b".kube"
                | b"credentials.json"
                | b"service-account.json"
                | b"id_rsa"
                | b"id_ed25519"
        ) || [b".pem".as_slice(), b".key", b".p12", b".pfx"]
            .iter()
            .any(|suffix| lower.ends_with(suffix));
        if sensitive {
            let literal = kind == FileType::Directory
                || (kind == FileType::RegularFile && stat.st_nlink == 1);
            if let Some(s) = path
                .to_str()
                .filter(|s| literal && !s.contains(['*', '?', '[', ']']))
            {
                found.candidates.insert(s.into());
            } else {
                found.review.insert(path);
            }
        } else if kind == FileType::Directory {
            scan(openat(&fd, name, DIR, Mode::empty())?, &path, found)
                .with_context(|| format!("inspect {path:?}"))?;
        }
    }
    Ok(())
}
pub fn run(path: &Path, home: &Path) -> Result<()> {
    let root = policy::canonical(path)?;
    ensure!(
        !policy::contains(&root, home)?,
        "select a project directory inside or outside your home"
    );
    let mut found = Findings::default();
    scan(open(root, DIR, Mode::empty())?, Path::new(""), &mut found)?;
    for path in found.protected {
        println!("# Already protected by Seatbelt: {path:?}");
    }
    for path in found.review {
        println!("# Review manually (link, special file or unsupported literal): {path:?}");
    }
    println!(
        "[files]\ndeny_read = {}",
        toml::Value::try_from(found.candidates)?
    );
    Ok(())
}
