use anyhow::{Context, Result, ensure};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const NETWORK: &str = r#"
(allow network-outbound (remote tcp) (remote udp)
    (literal "/private/var/run/mDNSResponder"))
(allow mach-lookup (global-name "com.apple.SystemConfiguration.DNSConfiguration"))
(allow file-read* (literal "/private/etc/hosts") (literal "/private/etc/resolv.conf")
    (literal "/private/var/run/resolv.conf"))
"#;

// Keep these rules last. Other grants can overlap them. Match components
// case-insensitively on both case-sensitive and case-insensitive volumes.
const PROTECTED: &str = r##"
(deny file-read* file-map-executable process-exec file-write*
    (regex #"/[.][eE][nN][vV]([.][^/]*)?(/|$)"))
(deny file-write* (regex #"/[.][gG][iI][tT](/|$)")
    (regex #"/[.][wW][iI][cC][kK][eE][tT][.][tT][oO][mM][lL]$"))
"##;

pub fn canonical(path: &Path) -> Result<PathBuf> {
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    if let Ok(suffix) = resolved.strip_prefix("/System/Volumes/Data") {
        let public = Path::new("/").join(suffix);
        let actual = fs::metadata(&resolved)?;
        if fs::metadata(&public).is_ok_and(|m| (m.dev(), m.ino()) == (actual.dev(), actual.ino())) {
            return Ok(public);
        }
    }
    Ok(resolved)
}

// Compare filesystem identities. Textual prefixes alone miss case aliases
// and firmlinks on APFS. All inputs exist when we validate the grants.
pub fn contains(root: &Path, path: &Path) -> Result<bool> {
    let root = fs::metadata(root)?;
    for ancestor in path.ancestors() {
        let entry = fs::metadata(ancestor)?;
        if (entry.dev(), entry.ino()) == (root.dev(), root.ino()) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn validate(project: &Path, home: &Path, binary: &Path, grants: &[PathBuf]) -> Result<()> {
    ensure!(project.is_dir(), "--project requires a directory");
    let data_home = Path::new("/System/Volumes/Data").join(home.strip_prefix("/")?);
    for path in std::iter::once(project).chain(grants.iter().map(PathBuf::as_path)) {
        ensure!(
            !contains(path, home)? && !(data_home.exists() && contains(path, &data_home)?),
            "refusing to expose the home directory through {}",
            path.display()
        );
    }
    ensure!(
        !contains(project, binary)?,
        "choose a project separate from the wicket executable"
    );
    ensure!(
        !contains(project, Path::new("/private/tmp"))?,
        "choose a dedicated project directory"
    );
    for path in grants {
        ensure!(
            !contains(project, path)? && !contains(path, project)?,
            "read-only grant overlaps writable project: {}",
            path.display()
        );
    }
    Ok(())
}

fn parameter(args: &mut Vec<OsString>, key: &str, value: &Path) {
    let mut binding = OsString::from(format!("{key}="));
    binding.push(value);
    args.extend([OsString::from("-D"), binding]);
}

pub enum Network<'a> {
    Offline,
    Endpoints(
        &'a crate::permissions::Profile,
        &'a std::collections::BTreeMap<String, PathBuf>,
    ),
    Unrestricted,
    Registry(&'a Path),
    SeedMirror(u16),
}

pub fn arguments(
    project: &Path,
    scratch: &Path,
    grants: &[PathBuf],
    limits: &crate::config::Limits,
    network: Network<'_>,
) -> Vec<OsString> {
    let mut args = Vec::new();
    parameter(&mut args, "PROJECT", project);
    parameter(&mut args, "SCRATCH", scratch);
    let mut profile = String::from(include_str!("../base.sb"));
    // Node inspects inherited regular streams with fstat during startup.
    // Grant metadata for the exact file only, before explicit file denials.
    use std::os::{fd::AsFd, unix::ffi::OsStrExt};
    let (stdin, stdout, stderr) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
    for (key, fd) in [
        ("STDIN_FILE", stdin.as_fd()),
        ("STDOUT_FILE", stdout.as_fd()),
        ("STDERR_FILE", stderr.as_fd()),
    ] {
        if rustix::fs::fstat(fd).is_ok_and(|s| {
            rustix::fs::FileType::from_raw_mode(s.st_mode) == rustix::fs::FileType::RegularFile
        }) {
            if let Ok(path) = rustix::fs::getpath(fd) {
                parameter(
                    &mut args,
                    key,
                    Path::new(std::ffi::OsStr::from_bytes(path.to_bytes())),
                );
                profile.push_str(&format!(
                    "\n(allow file-read-metadata (literal (param \"{key}\")))"
                ));
            }
        }
    }
    match network {
        Network::Offline => {}
        Network::Endpoints(p, relays) => {
            for port in &p.listen_local {
                profile.push_str(&format!(
                    "\n(allow network-inbound (local tcp \"localhost:{port}\"))"
                ));
            }
            // Some Seatbelt versions also match INADDR_ANY for local localhost.
            // Only the launcher binds TCP listeners; explicitly deny new binds.
            profile.push_str("\n(deny network-bind)");
            for port in &p.connect_local {
                profile.push_str(&format!(
                    "\n(allow network-outbound (remote tcp \"localhost:{port}\"))"
                ));
            }
            for (i, path) in p.connect_unix.iter().chain(relays.values()).enumerate() {
                let key = format!("SOCKET_{i}");
                parameter(&mut args, &key, path);
                profile.push_str(&format!(
                    "\n(allow network-outbound (literal (param \"{key}\")))"
                ));
            }
        }
        Network::SeedMirror(port) => profile.push_str(&format!(
            "\n(allow network-outbound (remote tcp \"localhost:{port}\"))\n"
        )),
        Network::Unrestricted => profile.push_str(NETWORK),
        Network::Registry(socket) => {
            parameter(&mut args, "REGISTRY_SOCKET", socket);
            profile.push_str("\n(allow network-outbound (literal (param \"REGISTRY_SOCKET\")))\n");
        }
    }
    for (i, path) in grants.iter().enumerate() {
        let key = format!("READ_{i}");
        parameter(&mut args, &key, path);
        let filter = if path.is_dir() { "subpath" } else { "literal" };
        profile.push_str(&format!(
            "\n(allow file-read* file-map-executable process-exec ({filter} (param \"{key}\")))\n\
             (allow file-read-metadata (path-ancestors (param \"{key}\")))\n"
        ));
    }
    for (i, path) in limits.writes.iter().enumerate() {
        let key = format!("WRITE_{i}");
        parameter(&mut args, &key, path);
        profile.push_str(&format!(
            "\n(allow file-write* (subpath (param \"{key}\")))"
        ));
    }
    // A read-denied entry must also resist rename, including a rename of
    // any writable ancestor. Apply denies after every grant.
    let mut pinned = std::collections::BTreeSet::new();
    for (paths, ops, prefix) in [
        (
            &limits.deny_read,
            "file-read* file-map-executable process-exec file-write*",
            "R",
        ),
        (&limits.deny_write, "file-write*", "W"),
    ] {
        for (i, path) in paths.iter().enumerate() {
            let key = format!("DENY_{prefix}_{i}");
            parameter(&mut args, &key, path);
            profile.push_str(&format!("\n(deny {ops} (subpath (param \"{key}\")))"));
            pinned.extend(
                path.ancestors()
                    .skip(1)
                    .take_while(|p| p.starts_with(project)),
            );
        }
    }
    for (i, path) in pinned.into_iter().enumerate() {
        let key = format!("PIN_{i}");
        parameter(&mut args, &key, path);
        profile.push_str(&format!(
            "\n(deny file-write-unlink (literal (param \"{key}\")))"
        ));
    }
    profile.push_str(PROTECTED);
    args.extend(["-p".into(), profile.into()]);
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_are_data_even_with_quotes_newlines_and_brackets() {
        let odd = PathBuf::from("/a/[b]\"\n(test)");
        let args = arguments(
            Path::new("/project"),
            Path::new("/scratch"),
            std::slice::from_ref(&odd),
            &crate::config::Limits::default(),
            Network::Offline,
        );
        let profile = args.last().unwrap().to_str().unwrap();
        assert!(args.contains(&OsString::from(format!("READ_0={}", odd.display()))));
        assert!(!profile.contains(odd.to_str().unwrap()));
        assert!(!profile.contains("(remote tcp)"));
        assert!(profile.ends_with(PROTECTED));
    }

    #[test]
    fn the_cache_bootstrap_grants_only_the_mirror_tcp_port() {
        let args = arguments(
            Path::new("/project"),
            Path::new("/scratch"),
            &[],
            &crate::config::Limits::default(),
            Network::SeedMirror(39451),
        );
        let profile = args.last().unwrap().to_str().unwrap();
        let network: Vec<_> = profile
            .lines()
            .filter(|line| line.contains("network-outbound"))
            .collect();
        assert_eq!(
            network,
            [r#"(allow network-outbound (remote tcp "localhost:39451"))"#]
        );
    }

    #[test]
    fn contains_compares_components_and_inodes() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("one");
        let b = dir.path().join("one-two");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&a, &alias).unwrap();
        assert!(contains(&a, &alias).unwrap());
        assert!(!contains(&a, &b).unwrap());
    }
}
