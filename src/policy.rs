use anyhow::{Context, Result, ensure};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

// General network access is the network outside this machine. Whatever
// listens on loopback is not part of it: databases without a password,
// debugging ports, and the proxies other runs hold credentials behind. A
// loopback port is a grant of its own. Port 53 stays open for a local
// resolver.
const NETWORK: &str = r#"
(allow network-outbound (remote tcp) (remote udp)
    (literal "/private/var/run/mDNSResponder"))
(deny network-outbound (remote tcp "localhost:*") (remote udp "localhost:*"))
(allow network-outbound (remote tcp "localhost:53") (remote udp "localhost:53"))
(allow mach-lookup (global-name "com.apple.SystemConfiguration.DNSConfiguration"))
(allow file-read* (literal "/private/etc/hosts") (literal "/private/etc/resolv.conf")
    (literal "/private/var/run/resolv.conf"))
; Go, .NET, Swift and current pip verify TLS through the system's trust
; service and have no other way. It fetches addresses a certificate names,
; from outside the sandbox, which adds nothing to general network access. It
; stays closed where a run is held to named hosts.
(allow mach-lookup (global-name "com.apple.trustd.agent"))
"#;

// The plain switch for local ports. Seatbelt can name a port and not an
// address, so a server that binds every interface can be reached from the
// network this machine is on. The interface list is what such a server reads
// to say where it listens.
const LOCAL_BINDING: &str = r#"
(allow network-bind (local ip "*:*"))
(allow network-inbound (local ip "*:*"))
(allow network-outbound (remote ip "localhost:*"))
(allow sysctl-read (sysctl-name-prefix "net.routetable"))
"#;

// The system's trust service, for a run held to named hosts. Programs that
// verify certificates through it and through nothing else (built with a Go
// before 1.27, .NET, pip's default) cannot reach an allowed host without it.
// The service fetches addresses that a certificate names, from outside the
// sandbox, so a server the command reaches can make this machine connect
// somewhere the lists do not name. It verifies against the system's
// authorities, which do not include the one a run makes for opened hosts.
const TRUST_SERVICE: &str = r#"
(allow mach-lookup (global-name "com.apple.trustd.agent"))
"#;

// What `open`, `osascript` and a URL handler need: to send Apple Events and
// to ask Launch Services to open something. Whatever is opened that way is
// started by the system, outside this sandbox, with the account's full
// access. The switch is for a command that is trusted that far. The last
// two services are where macOS looks up, and asks for, a person's consent
// to one application controlling another.
const APPLE_EVENTS: &str = r#"
(allow appleevent-send)
(allow lsopen)
(allow mach-lookup
    (global-name "com.apple.coreservices.appleevents")
    (global-name "com.apple.CoreServices.coreservicesd")
    (global-name "com.apple.coreservices.quarantine-resolver")
    (global-name "com.apple.coreservices.launchservicesd")
    (global-name "com.apple.lsd.mapdb")
    (global-name "com.apple.lsd.modifydb")
    (global-name "com.apple.tccd")
    (global-name "com.apple.tccd.system"))
"#;

// Match one path component case-insensitively: APFS volumes are usually
// case-insensitive and a rule that misses `.VSCode` protects nothing.
fn component(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            c if c.is_ascii_alphabetic() => {
                format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase())
            }
            '.' => "[.]".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

// Files and directories another program runs or trusts later, outside the
// sandbox: editor tasks and settings, agent commands and hooks, MCP server
// lists, shell startup files, Git configuration. A sandboxed command has no
// reason to write them, at any depth of the project.
const TRUSTED_FILES: [&str; 11] = [
    ".gitconfig",
    ".gitmodules",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".profile",
    ".ripgreprc",
    ".mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
];
const TRUSTED_DIRS: [&str; 6] = [
    ".vscode",
    ".idea",
    ".claude/commands",
    ".claude/agents",
    ".claude/skills",
    ".claude/hooks",
];

// What Git needs to record work: object and ref storage, the index, and the
// state files of an operation in progress. Everything else under `.git` stays
// read-only, in the repository and in its submodule repositories.
const GIT_STORES: &str = "objects|refs|logs|rebase-merge|rebase-apply|sequencer|reftable";
const GIT_STATE: &str = "index|sharedindex[.][0-9a-f]+|index[.]stash[.][0-9]+|HEAD|ORIG_HEAD|FETCH_HEAD|MERGE_HEAD|MERGE_MSG|MERGE_MODE|MERGE_AUTOSTASH|AUTO_MERGE|CHERRY_PICK_HEAD|REVERT_HEAD|REBASE_HEAD|BISECT_[A-Z_]+|COMMIT_EDITMSG|TAG_EDITMSG|SQUASH_MSG|NOTES_MERGE_[A-Z_]+|packed-refs|shallow|gc[.]pid|gc[.]log|info/refs[^/]*";
// Entries Git executes or follows to another location. `objects/info` sits
// inside a writable store, so these are denied again by name.
const GIT_FIXED: [&str; 10] = [
    "config",
    "config.worktree",
    "commondir",
    "gitdir",
    "hooks",
    "remotes",
    "branches",
    "info/attributes",
    "objects/info/alternates",
    "objects/info/http-alternates",
];

// Keep these rules last. Other grants can overlap them. `message` tags the
// denials for the optional report.
fn protected(git_write: bool, message: &str) -> String {
    let names = |list: &[&str]| {
        list.iter()
            .map(|n| component(n))
            .collect::<Vec<_>>()
            .join("|")
    };
    let git = component(".git");
    let git_rules = if git_write {
        let repo = format!("/{git}(/{}/[^/]+)*", component("modules"));
        format!(
            r##"(deny file-write*
    (require-all (regex #"/{git}(/|$)")
                 (require-not (regex #"{repo}/({GIT_STORES})(/|$)"))
                 (require-not (regex #"{repo}/({GIT_STATE})([.]lock|[.]new)?$"))
                 (require-not (subpath (param "SCRATCH"))))
    (regex #"/[.][wW][iI][cC][kK][eE][tT][.][tT][oO][mM][lL]$"){message})
(deny file-write*
    (require-all (regex #"{repo}/({fixed})(/|$)")
                 (require-not (subpath (param "SCRATCH")))){message})"##,
            fixed = names(&GIT_FIXED),
        )
    } else {
        format!(
            r##"(deny file-write*
    (require-all (regex #"/{git}(/|$)")
                 (require-not (subpath (param "SCRATCH"))))
    (regex #"/[.][wW][iI][cC][kK][eE][tT][.][tT][oO][mM][lL]$"){message})"##
        )
    };
    format!(
        r##"
(deny file-read* file-map-executable process-exec file-write*
    (require-all
        (regex #"/[.][eE][nN][vV]([rR][cC]|[.][^/]*)?(/|$)")
        (require-not (regex #"/[.][eE][nN][vV][.]([eE][xX][aA][mM][pP][lL][eE]|[sS][aA][mM][pP][lL][eE]|[tT][eE][mM][pP][lL][aA][tT][eE])$"))){message})
; Repositories in the disposable scratch space (temporary test repositories,
; package manager caches) cannot outlive the run, so they stay writable.
{git_rules}
(deny file-write*
    (require-all (regex #"/({files})$")
                 (require-not (subpath (param "SCRATCH")))){message})
(deny file-write*
    (require-all (regex #"/({dirs})(/|$)")
                 (require-not (subpath (param "SCRATCH")))){message})
"##,
        files = names(&TRUSTED_FILES),
        dirs = names(&TRUSTED_DIRS),
    )
}

/// Entry names the built-in rules hide: dotenv files and direnv's `.envrc`.
/// Committed templates such as `.env.example` stay visible. Keep this in step
/// with the first rule in `protected`.
pub fn protected_name(name: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower == b".env" || lower == b".envrc" || lower.starts_with(b".env."))
        && !matches!(
            lower.as_slice(),
            b".env.example" | b".env.sample" | b".env.template"
        )
}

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
        &'a crate::permissions::Grants,
        &'a std::collections::BTreeMap<String, PathBuf>,
    ),
    // The loopback ports the command may connect to besides.
    Unrestricted(&'a [u16]),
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
    let message = match &limits.denial_tag {
        Some(tag) => {
            profile = profile.replacen(
                "(deny default)",
                &format!("(deny default (with message \"{tag}\"))"),
                1,
            );
            format!(" (with message \"{tag}\")")
        }
        None => String::new(),
    };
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
    // A command that already holds the terminal may also name it as /dev/tty.
    // Headless runs get no path to a terminal they were not given.
    use std::io::IsTerminal;
    if stdin.is_terminal() || stdout.is_terminal() || stderr.is_terminal() {
        profile
            .push_str("\n(allow file-read-data file-write-data file-ioctl (literal \"/dev/tty\"))");
        // TIOCSTI would type into the terminal the user's shell reads next.
        profile.push_str("\n(deny file-ioctl (ioctl-command #x80017472))");
    }
    if limits.allow_pty {
        // The kernel attaches this extension to a terminal the process
        // allocates itself, so other terminals of the account stay closed.
        // TIOCSTI stays denied: it would type into a terminal's input.
        profile.push_str(
            r##"
(allow pseudo-tty)
(allow file-read* file-write* file-ioctl (literal "/dev/ptmx"))
(allow file-read* file-write* file-ioctl
    (require-all (regex #"^/dev/ttys[0-9]+$") (extension "com.apple.sandbox.pty")))
(deny file-ioctl (ioctl-command #x80017472))"##,
        );
    }
    let local_binding = limits.allow_local_binding
        || matches!(&network, Network::Endpoints(p, _) if p.local_binding);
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
            if p.gradle_in_process {
                // Gradle reserves a wildcard UDP socket even with a private cache.
                // Binding alone confers neither send nor receive on Darwin.
                profile.push_str(
                    r#"
(allow network-bind (local udp4 "localhost:*"))"#,
                );
            }
            if let Some(dir) = p.ipc_subdirectory() {
                parameter(&mut args, "PRIVATE_IPC", &scratch.join(dir));
                profile.push_str(
                    r#"
(allow network-bind network-outbound (subpath (param "PRIVATE_IPC")))"#,
                );
            }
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
        Network::Unrestricted(local) => {
            profile.push_str(NETWORK);
            for port in local {
                profile.push_str(&format!(
                    "(allow network-outbound (remote tcp \"localhost:{port}\"))\n"
                ));
            }
        }
        Network::Registry(socket) => {
            parameter(&mut args, "REGISTRY_SOCKET", socket);
            profile.push_str("\n(allow network-outbound (literal (param \"REGISTRY_SOCKET\")))\n");
        }
    }
    // After every rule above: the last match decides.
    if local_binding {
        profile.push_str(LOCAL_BINDING);
    }
    if limits.allow_apple_events {
        profile.push_str(APPLE_EVENTS);
    }
    if limits.allow_trust_service {
        profile.push_str(TRUST_SERVICE);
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
    // AGP indexes packages by listing these exact directories. A directory
    // replaced with a regular file must not become readable.
    for (i, dir) in limits.list_dirs.iter().enumerate() {
        let key = format!("LIST_{i}");
        parameter(&mut args, &key, dir);
        profile.push_str(&format!(
            "\n(allow file-read-data (require-all (vnode-type DIRECTORY) (literal (param \"{key}\"))))\n\
             (allow file-read-metadata (literal (param \"{key}\")) (path-ancestors (param \"{key}\")))"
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
            profile.push_str(&format!(
                "\n(deny {ops} (subpath (param \"{key}\")){message})"
            ));
            pinned.extend(
                path.ancestors()
                    .skip(1)
                    .take_while(|p| p.starts_with(project)),
            );
        }
    }
    // The same by pattern. The directory a pattern is anchored to is a
    // parameter, quoted by the profile itself, and what follows it is made
    // of brackets and the few characters a pattern may hold.
    for (globs, ops, prefix) in [
        (
            &limits.deny_read_globs,
            "file-read* file-map-executable process-exec file-write*",
            "R",
        ),
        (&limits.deny_write_globs, "file-write*", "W"),
    ] {
        for (i, glob) in globs.iter().enumerate() {
            let key = format!("GLOB_{prefix}_{i}");
            parameter(&mut args, &key, &glob.base);
            let under = |tail: &str| {
                format!("(regex (string-append \"^\" (regex-quote (param \"{key}\")) \"{tail}\"))")
            };
            profile.push_str(&format!(
                "\n(deny {ops} {}{message})",
                under(&glob.matched())
            ));
            // A directory the pattern names on the way cannot be renamed
            // from under it either.
            for ancestor in glob.ancestors() {
                profile.push_str(&format!(
                    "\n(deny file-write-unlink (require-all (vnode-type DIRECTORY) {}))",
                    under(&ancestor)
                ));
            }
            pinned.extend(glob.base.ancestors().take_while(|p| p.starts_with(project)));
        }
    }
    for (i, path) in pinned.into_iter().enumerate() {
        let key = format!("PIN_{i}");
        parameter(&mut args, &key, path);
        profile.push_str(&format!(
            "\n(deny file-write-unlink (literal (param \"{key}\")))"
        ));
    }
    profile.push_str(&protected(limits.git_write, &message));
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
        assert!(profile.ends_with(&protected(false, "")));
        assert!(profile.starts_with("(version 1)\n(deny default)\n"));
    }

    #[test]
    fn a_pattern_reaches_the_profile_as_a_parameter_and_an_expression_of_plain_characters() {
        let odd = PathBuf::from("/project/my \"app\"");
        let mut limits = crate::config::Limits::default();
        limits
            .deny_read_globs
            .insert(crate::glob::Glob::new(odd.clone(), "secrets/*.json").unwrap());
        limits
            .deny_write_globs
            .insert(crate::glob::Glob::new(odd.clone(), "**/*.lock").unwrap());
        let args = arguments(
            Path::new("/project"),
            Path::new("/scratch"),
            &[],
            &limits,
            Network::Offline,
        );
        let profile = args.last().unwrap().to_str().unwrap();
        // The directory is data. Only its name as a parameter is in the text.
        assert!(args.contains(&OsString::from(format!("GLOB_R_0={}", odd.display()))));
        assert!(!profile.contains("my \\\"app") && !profile.contains("my \"app"));
        assert!(profile.contains(
            r#"(deny file-read* file-map-executable process-exec file-write* (regex (string-append "^" (regex-quote (param "GLOB_R_0")) "/[sS][eE][cC][rR][eE][tT][sS]/[^/]*[.][jJ][sS][oO][nN](/.*)?$")))"#
        ));
        // The directory the pattern names on the way stays in place.
        assert!(profile.contains(
            r#"(deny file-write-unlink (require-all (vnode-type DIRECTORY) (regex (string-append "^" (regex-quote (param "GLOB_R_0")) "/[sS][eE][cC][rR][eE][tT][sS]$"))))"#
        ));
        assert!(profile.contains(
            r#"(deny file-write* (regex (string-append "^" (regex-quote (param "GLOB_W_0")) "(/[^/]+)*/[^/]*[.][lL][oO][cC][kK](/.*)?$")))"#
        ));
        // So do the pattern's own directory and those above it in the project.
        for pinned in ["/project/my \"app\"", "/project"] {
            assert!(
                args.iter().any(|arg| arg.to_str().is_some_and(
                    |arg| arg.starts_with("PIN_") && arg.ends_with(&format!("={pinned}"))
                )),
                "{pinned}"
            );
        }
        // The built-in rules still have the last word.
        assert!(profile.ends_with(&protected(false, "")));
    }

    #[test]
    fn apple_events_are_allowed_by_their_switch_alone() {
        let profile = |limits: &crate::config::Limits| {
            let args = arguments(
                Path::new("/project"),
                Path::new("/scratch"),
                &[],
                limits,
                Network::Offline,
            );
            args.last().unwrap().to_str().unwrap().to_owned()
        };
        let closed = profile(&crate::config::Limits::default());
        assert!(!closed.contains("appleevent-send") && !closed.contains("lsopen"));
        let open = profile(&crate::config::Limits {
            allow_apple_events: true,
            ..Default::default()
        });
        assert!(open.contains("(allow appleevent-send)\n(allow lsopen)"));
    }

    #[test]
    fn the_trust_service_is_open_with_general_network_access_or_by_its_switch() {
        let profile = |limits: &crate::config::Limits, network: Network<'_>| {
            let args = arguments(
                Path::new("/project"),
                Path::new("/scratch"),
                &[],
                limits,
                network,
            );
            args.last().unwrap().to_str().unwrap().to_owned()
        };
        const SERVICE: &str = r#"(allow mach-lookup (global-name "com.apple.trustd.agent"))"#;
        let closed = crate::config::Limits::default();
        let open = crate::config::Limits {
            allow_trust_service: true,
            ..Default::default()
        };
        let grants = crate::permissions::Grants::default();
        let sockets = std::collections::BTreeMap::new();
        assert!(!profile(&closed, Network::Offline).contains(SERVICE));
        assert!(!profile(&closed, Network::Endpoints(&grants, &sockets)).contains(SERVICE));
        assert!(profile(&closed, Network::Unrestricted(&[])).contains(SERVICE));
        assert!(profile(&open, Network::Endpoints(&grants, &sockets)).contains(SERVICE));
    }

    #[test]
    fn general_network_access_leaves_loopback_to_explicit_ports() {
        let args = arguments(
            Path::new("/project"),
            Path::new("/scratch"),
            &[],
            &crate::config::Limits::default(),
            Network::Unrestricted(&[5432]),
        );
        let profile = args.last().unwrap().to_str().unwrap();
        let rules: Vec<_> = profile
            .lines()
            .filter(|line| line.contains("network-outbound"))
            .collect();
        // The last matching rule decides, so the order is the meaning.
        assert_eq!(
            rules,
            [
                "(allow network-outbound (remote tcp) (remote udp)",
                r#"(deny network-outbound (remote tcp "localhost:*") (remote udp "localhost:*"))"#,
                r#"(allow network-outbound (remote tcp "localhost:53") (remote udp "localhost:53"))"#,
                r#"(allow network-outbound (remote tcp "localhost:5432"))"#,
            ]
        );
    }

    #[test]
    fn the_plain_switch_for_local_ports_follows_every_other_network_rule() {
        let open = crate::config::Limits {
            allow_local_binding: true,
            ..Default::default()
        };
        let closed = crate::config::Limits::default();
        let ports = crate::permissions::Grants {
            listen_local: [5173].into(),
            ..Default::default()
        };
        let granted = crate::permissions::Grants {
            local_binding: true,
            ..Default::default()
        };
        let none = std::collections::BTreeMap::new();
        let profile = |limits: &crate::config::Limits, network: Network<'_>| {
            let args = arguments(
                Path::new("/project"),
                Path::new("/scratch"),
                &[],
                limits,
                network,
            );
            args.last().unwrap().to_str().unwrap().to_owned()
        };
        // From a flag or the account's settings in any mode, or from the
        // profile of the run.
        for text in [
            profile(&open, Network::Offline),
            profile(&open, Network::Unrestricted(&[])),
            profile(&open, Network::Endpoints(&ports, &none)),
            profile(&closed, Network::Endpoints(&granted, &none)),
        ] {
            let at = text.find(LOCAL_BINDING.trim()).expect("the switch's rules");
            // The last matching rule decides, so nothing that closes a port
            // may follow.
            assert!(!text[at..].contains("(deny network-"), "{text}");
        }
        // The modes that close binding and loopback do so before it.
        let fenced = profile(&open, Network::Endpoints(&ports, &none));
        assert!(fenced.find("(deny network-bind)") < fenced.find(LOCAL_BINDING.trim()));
        let general = profile(&open, Network::Unrestricted(&[]));
        assert!(
            general
                .find(r#"(deny network-outbound (remote tcp "localhost:*")"#)
                .is_some()
        );
        for text in [
            profile(&closed, Network::Offline),
            profile(&closed, Network::Unrestricted(&[])),
            profile(&closed, Network::Endpoints(&ports, &none)),
        ] {
            assert!(!text.contains(r#"network-bind (local ip"#), "{text}");
            assert!(!text.contains("net.routetable"), "{text}");
        }
        // The trust service goes with general network access and with
        // nothing else: it reaches the network from outside the sandbox.
        let trust = "com.apple.trustd.agent";
        assert!(profile(&closed, Network::Unrestricted(&[])).contains(trust));
        assert!(!profile(&closed, Network::Offline).contains(trust));
        assert!(!profile(&open, Network::Endpoints(&ports, &none)).contains(trust));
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
    fn denial_tag_marks_denies_and_git_write_keeps_executable_entries_fixed() {
        let limits = crate::config::Limits {
            denial_tag: Some("WICKET_00_DENY".into()),
            git_write: true,
            deny_read: [PathBuf::from("/project/secret")].into(),
            ..Default::default()
        };
        let args = arguments(
            Path::new("/project"),
            Path::new("/scratch"),
            &[],
            &limits,
            Network::Offline,
        );
        let profile = args.last().unwrap().to_str().unwrap();
        assert!(profile.contains("(deny default (with message \"WICKET_00_DENY\"))"));
        // 1 default + 1 explicit path + 5 built-in rules carry the marker.
        assert_eq!(
            profile.matches("(with message \"WICKET_00_DENY\")").count(),
            7
        );
        let rule = protected(true, "");
        assert!(rule.contains("[hH][oO][oO][kK][sS]"));
        assert!(rule.contains("[cC][oO][mM][mM][oO][nN][dD][iI][rR]"));
        assert!(!protected(false, "").contains("[cC][oO][mM][mM][oO][nN][dD][iI][rR]"));
        // sandbox-exec rejects long string literals; stay well under the limit.
        for line in rule.lines().filter(|l| l.contains("regex")) {
            assert!(line.len() < 900, "{}", line.len());
        }
    }

    #[test]
    fn dotenv_templates_stay_visible_and_direnv_files_are_hidden() {
        for name in [
            ".env",
            ".ENV.local",
            ".envrc",
            ".EnvRc",
            ".env.example.local",
        ] {
            assert!(protected_name(name.as_bytes()), "{name}");
        }
        for name in [
            ".env.example",
            ".Env.Sample",
            ".env.template",
            ".environment",
            "env",
        ] {
            assert!(!protected_name(name.as_bytes()), "{name}");
        }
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
