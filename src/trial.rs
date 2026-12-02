//! The copier and the reporter both run under Seatbelt. Untrusted directory
//! entries never cause the host-side launcher to open project files.
use crate::{
    config::{Effective, Limits},
    package_cache::storage::clone_file,
    policy, process,
};
use anyhow::{Context, Result, ensure};
use ring::digest::{Context as Hash, SHA256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::{OsStr, OsString},
    fs,
    io::Read,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
};
use tempfile::TempDir;

const HELPER: &str = "--internal-trial-helper";
// Marks where the helper's denied paths end and its patterns begin. No
// path is spelled this way: the paths are absolute.
const PATTERNS: &str = "--patterns";
type Manifest = BTreeMap<String, String>;

pub fn is_helper(args: &[OsString]) -> bool {
    args.get(1).is_some_and(|a| a == HELPER)
        && env::var_os("WICKET_TRIAL_HELPER").as_deref() == Some(OsStr::new("1"))
}

pub struct Trial {
    dir: TempDir,
}
impl Trial {
    pub fn new(plan: &Effective) -> Result<Self> {
        let t = Self {
            dir: tempfile::Builder::new()
                .prefix("wicket-trial-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in("/private/tmp")?,
        };
        fs::create_dir(t.tree())?;
        t.helper(plan, "snapshot", &[])?;
        Ok(t)
    }
    fn tree(&self) -> PathBuf {
        self.dir.path().join("project")
    }
    fn helper(&self, plan: &Effective, phase: &str, options: &[OsString]) -> Result<()> {
        let exe = policy::canonical(&env::current_exe()?)?;
        let limits = Limits {
            deny_read: plan.limits.deny_read.clone(),
            deny_read_globs: plan.limits.deny_read_globs.clone(),
            ..Default::default()
        };
        let mut args = policy::arguments(
            &plan.root,
            self.dir.path(),
            std::slice::from_ref(&exe),
            &limits,
            policy::Network::Offline,
        );
        args.extend([
            exe.into(),
            HELPER.into(),
            phase.into(),
            plan.root.clone().into(),
            self.dir.path().into(),
        ]);
        args.extend_from_slice(options);
        args.extend(limits.deny_read.into_iter().map(OsString::from));
        // Then the patterns, each as its directory and its text.
        args.push(PATTERNS.into());
        for glob in limits.deny_read_globs {
            args.extend([glob.base.into_os_string(), glob.pattern.into()]);
        }
        ensure!(
            process::run(args, vec!["WICKET_TRIAL_HELPER=1".into()])? == 0,
            "trial {phase} failed"
        );
        Ok(())
    }
    pub fn finish(
        self,
        plan: &Effective,
        status: u8,
        full: bool,
        output: Option<&Path>,
    ) -> Result<()> {
        let opts = [
            status.to_string().into(),
            if full { "full" } else { "summary" }.into(),
            if output.is_some() { "json" } else { "text" }.into(),
        ];
        let report = self.helper(plan, "report", &opts).and_then(|()| {
            if let Some(path) = output {
                let mut dest = tempfile::NamedTempFile::new_in(
                    path.parent().context("missing report directory")?,
                )?;
                std::io::copy(
                    &mut fs::File::open(self.dir.path().join("report.json"))?,
                    dest.as_file_mut(),
                )?;
                dest.persist_noclobber(path)
                    .context("publish trial report")?;
            }
            Ok(())
        });
        env::set_current_dir("/")?;
        let path = self.dir.path().to_owned();
        self.dir
            .close()
            .with_context(|| format!("remove trial copy {path:?}"))?;
        report
    }
    pub fn relocate(&self, plan: &mut Effective) -> Result<()> {
        let old = &plan.root;
        let new = self.tree();
        let relocate = |p: &Path| -> PathBuf {
            if let Ok(rest) = p.strip_prefix(old) {
                new.join(rest)
            } else if old.starts_with(p) {
                new.clone()
            } else {
                p.to_owned()
            }
        };
        plan.cwd = relocate(&plan.cwd);
        plan.limits.writes = plan.limits.writes.iter().map(|p| relocate(p)).collect();
        for denied in [&mut plan.limits.deny_read, &mut plan.limits.deny_write] {
            denied.extend(denied.clone().iter().map(|p| relocate(p)));
        }
        for denied in [
            &mut plan.limits.deny_read_globs,
            &mut plan.limits.deny_write_globs,
        ] {
            for glob in denied.clone() {
                // A pattern is relative to its directory. One anchored
                // above the project would mean something else in the copy.
                ensure!(
                    glob.base.starts_with(old),
                    "--trial cannot carry the pattern {:?} of {:?} into the copy: write it in the project's own settings",
                    glob.pattern,
                    glob.base
                );
                denied.insert(glob.rebased(relocate(&glob.base)));
            }
        }
        plan.limits.deny_read.insert(old.clone());
        plan.root = new;
        Ok(())
    }
}

fn hidden(name: &OsStr) -> bool {
    let n = name.as_bytes();
    policy::protected_name(n)
        || n.eq_ignore_ascii_case(b".git")
        || n.eq_ignore_ascii_case(b".wicket.toml")
}
fn fingerprint(file: &Path) -> Result<String> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(file)?;
    ensure!(file.metadata()?.is_file(), "expected regular file");
    let mut hash = Hash::new(&SHA256);
    let mut buf = [0; 32768];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(crate::hex::encode(hash.finish()))
}

// What a snapshot leaves out: the denied paths, and what the denied
// patterns match.
struct Denied {
    paths: BTreeSet<PathBuf>,
    patterns: Vec<crate::glob::Glob>,
}

impl Denied {
    fn covers(&self, path: &Path) -> bool {
        self.paths.iter().any(|d| path.starts_with(d))
            || self.patterns.iter().any(|glob| {
                path.strip_prefix(&glob.base)
                    .is_ok_and(|below| glob.matches(below))
            })
    }
}

fn walk(
    root: &Path,
    rel: &Path,
    dest: Option<&Path>,
    denied: &Denied,
    files: &mut Manifest,
) -> Result<()> {
    for e in fs::read_dir(root.join(rel))? {
        let e = e?;
        let path = e.path();
        if hidden(&e.file_name()) || denied.covers(&path) {
            continue;
        }
        let rel = rel.join(e.file_name());
        let target = dest.map(|d| d.join(&rel));
        let meta = fs::symlink_metadata(&path)?;
        let mode = meta.mode() & 0o777;
        let value = if meta.is_symlink() {
            let link = fs::read_link(&path)?;
            if let Some(t) = target {
                symlink(&link, t)?;
            }
            format!("link {}", crate::hex::encode(link.as_os_str().as_bytes()))
        } else if meta.is_dir() {
            if let Some(t) = &target {
                fs::create_dir(t)?;
            }
            walk(root, &rel, dest, denied, files)?;
            if let Some(t) = target {
                fs::set_permissions(t, fs::Permissions::from_mode(mode))?;
            }
            format!("dir {mode:o}")
        } else if meta.is_file() {
            if let Some(t) = &target {
                ensure!(
                    meta.nlink() == 1,
                    "cannot snapshot multiply linked file {rel:?}"
                );
                clone_file(&path, t).with_context(|| format!("clone {rel:?}"))?;
            }
            format!(
                "file {mode:o} {}",
                fingerprint(target.as_deref().unwrap_or(&path))?
            )
        } else {
            ensure!(dest.is_none(), "cannot snapshot special file {rel:?}");
            format!("special {}", meta.mode())
        };
        files.insert(crate::hex::encode(rel.as_os_str().as_bytes()), value);
    }
    Ok(())
}

pub fn helper(mut args: impl Iterator<Item = OsString>) -> Result<u8> {
    let phase = args.next().context("missing phase")?;
    let root: PathBuf = args.next().context("missing source")?.into();
    let dir: PathBuf = args.next().context("missing control directory")?.into();
    let (mut status, mut full, mut json) = (0u8, false, false);
    if phase == "report" {
        status = args
            .next()
            .and_then(|s| s.to_str()?.parse().ok())
            .context("missing exit code")?;
        full = args.next().is_some_and(|a| a == "full");
        json = args.next().is_some_and(|a| a == "json");
    }
    let mut denied = Denied {
        paths: BTreeSet::new(),
        patterns: Vec::new(),
    };
    for path in args.by_ref() {
        if path == PATTERNS {
            break;
        }
        denied.paths.insert(path.into());
    }
    while let (Some(base), Some(pattern)) = (args.next(), args.next()) {
        let pattern = pattern.to_str().context("a pattern is text")?.to_owned();
        denied
            .patterns
            .push(crate::glob::Glob::new(base.into(), &pattern)?);
    }
    let before = dir.join("before.json");
    let mut files = Manifest::new();
    let dest = dir.join("project");
    if phase == "snapshot" {
        walk(&root, Path::new(""), Some(&dest), &denied, &mut files)?;
        serde_json::to_writer(fs::File::create_new(before)?, &files)?;
    } else {
        ensure!(phase == "report", "unknown trial phase");
        walk(&root, Path::new(""), None, &denied, &mut files)?;
        let previous: Manifest = serde_json::from_reader(fs::File::open(before)?)?;
        let paths: BTreeSet<_> = previous.keys().chain(files.keys()).collect();
        let mut count = 0;
        let mut dependencies = 0;
        let mut changes = Vec::new();
        for key in paths {
            let change = match (previous.get(key), files.get(key)) {
                (None, Some(_)) => "A",
                (Some(_), None) => "D",
                (Some(a), Some(b)) if a != b => "M",
                _ => continue,
            };
            let path = OsString::from_vec(crate::hex::decode(key)?);
            let dependency = Path::new(&path)
                .iter()
                .any(|c| c.as_bytes().eq_ignore_ascii_case(b"node_modules"));
            if dependency {
                dependencies += 1;
            }
            if full || !dependency {
                eprintln!("{change} {path:?}");
            }
            if json {
                let mut item = serde_json::json!({"status":change, "path":path.to_string_lossy()});
                if path.to_str().is_none() {
                    item["path_hex"] = key.clone().into();
                }
                changes.push(item);
            }
            count += 1;
        }
        if !full && dependencies > 0 {
            eprintln!("node_modules: {dependencies} changed paths (use --trial-full to list)");
        }
        eprintln!("wicket: trial: {count} changed paths; command exit {status}");
        if json {
            let report = serde_json::json!({
                "schema_version": 1,
                "exit_code": status,
                "changed_paths": count,
                "dependency_paths": dependencies,
                "changes": changes,
            });
            serde_json::to_writer_pretty(fs::File::create_new(dir.join("report.json"))?, &report)?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_and_report_preserve_multiline_names_and_skip_denied_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("original");
        let control = tmp.path().join("control");
        let copy = control.join("project");
        fs::create_dir(&source).unwrap();
        fs::create_dir_all(&copy).unwrap();
        let name = "file with\nnewline";
        let denied = source.join("private");
        fs::write(source.join(name), b"before").unwrap();
        fs::write(&denied, b"private").unwrap();
        fs::write(source.join(".Env.Test"), b"private").unwrap();
        symlink("absent", source.join("link")).unwrap();

        let args = [
            "snapshot".into(),
            source.into_os_string(),
            control.clone().into_os_string(),
            denied.into_os_string(),
        ];
        helper(args.into_iter()).unwrap();
        assert!(!copy.join("private").exists());
        assert!(!copy.join(".Env.Test").exists());
        assert_eq!(
            fs::read_link(copy.join("link")).unwrap(),
            Path::new("absent")
        );
        fs::write(copy.join(name), b"after").unwrap();
        fs::remove_file(copy.join("link")).unwrap();
        fs::create_dir(copy.join("node_modules")).unwrap();

        let args = [
            "report".into(),
            copy.into_os_string(),
            control.clone().into_os_string(),
            "7".into(),
            "summary".into(),
            "json".into(),
        ];
        helper(args.into_iter()).unwrap();
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(control.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["exit_code"], 7);
        assert_eq!(report["changed_paths"], 3);
        assert_eq!(report["dependency_paths"], 1);
        let changes = report["changes"].as_array().unwrap();
        assert!(
            changes
                .iter()
                .any(|c| c["status"] == "M" && c["path"] == name)
        );
        assert!(
            changes
                .iter()
                .any(|c| c["status"] == "D" && c["path"] == "link")
        );
        assert!(
            changes
                .iter()
                .any(|c| c["status"] == "A" && c["path"] == "node_modules")
        );
    }
}
