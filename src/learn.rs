//! `wicket learn`: run a command once with the network open through the
//! proxy, note every host it reaches and every file the sandbox refuses it,
//! and suggest the profile and the grants it would need. The account's
//! `deny_domains` still hold, and the files stay as closed as ever: only the
//! network is opened, and only by name, through the proxy.
use crate::{
    app::{self, Hooks},
    options::{self, Parsed},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use wicket_egress::{Decide, Question, Verdict};

pub const HELP: &str = "\
Run a command once with the network open, and suggest a profile for it

Usage: wicket learn [--save NAME [--replace]] [OPTIONS] -- PROGRAM [ARGS]...

Every host the command reaches is allowed and noted, apart from the
account's deny_domains. Files stay as closed as in any run; what the sandbox
refused is listed after the run. The suggestion names the hosts in a profile
and the paths for --read. With --save NAME the profile is written to the
account's policy directory, for wicket --policy NAME.

Options are those of wicket itself (see wicket --help), except the ones that
choose the network: --network, --offline, --npm-registry-only, --ask,
--decider-fd and the install modes.
";

/// Allows everything it is asked about, and keeps what it was asked.
#[derive(Default)]
struct Recorder {
    hosts: Mutex<BTreeSet<(String, u16)>>,
}

impl Decide for Recorder {
    fn connections(&self) -> bool {
        true
    }
    fn decide(&self, question: &Question) -> Verdict {
        if question.is_connection() {
            if let Ok(mut hosts) = self.hosts.lock() {
                hosts.insert((question.host.clone(), question.port));
            }
        }
        Verdict::allow()
    }
}

/// What the run suggests.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Suggestion {
    /// Entries for `allow_domains`: a name for port 443, `name:port` else.
    pub hosts: Vec<String>,
    /// Paths the command was refused reading, for `--read`.
    pub reads: Vec<PathBuf>,
    /// Paths that hold credentials, refused and better left so.
    pub kept_closed: Vec<PathBuf>,
    /// Where it was refused writing, outside what any flag can open.
    pub writes: Vec<PathBuf>,
}

// What every program that uses the system's frameworks looks at, and no
// tool needs: preferences and time zones, read when they are there.
fn probe(path: &Path) -> bool {
    let text = path.to_string_lossy();
    text.contains("/Library/Preferences/.GlobalPreferences")
        || text.contains("/Library/Preferences/ByHost/.GlobalPreferences")
        || text.starts_with("/private/var/db/timezone")
}

// Places that hold credentials: a suggestion never opens them.
fn holds_credentials(path: &Path, home: &Path) -> bool {
    const UNDER_HOME: [&str; 10] = [
        ".ssh",
        ".aws",
        ".gnupg",
        ".config/gh",
        ".config/gcloud",
        ".kube",
        ".docker",
        ".netrc",
        ".npmrc",
        "Library/Keychains",
    ];
    UNDER_HOME
        .iter()
        .any(|dir| path.starts_with(home.join(dir)))
        || ["/private/etc/master.passwd", "/etc/master.passwd"]
            .iter()
            .any(|file| path == Path::new(file))
        || path.file_name().is_some_and(|name| {
            let name = name.to_string_lossy();
            name == ".env" || name.starts_with(".env.")
        })
}

/// The suggestion from the hosts reached and the sandbox's refusals.
pub fn suggest(
    hosts: &BTreeSet<(String, u16)>,
    denials: &[(String, usize)],
    project: &Path,
    home: &Path,
) -> Suggestion {
    let mut suggestion = Suggestion {
        hosts: hosts
            .iter()
            .map(|(host, port)| match port {
                443 => host.clone(),
                port => format!("{host}:{port}"),
            })
            .collect(),
        ..Suggestion::default()
    };
    let (mut reads, mut closed, mut writes) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for (entry, _) in denials {
        // "file-read-data /path/to/file (program)"
        let Some((operation, rest)) = entry.split_once(' ') else {
            continue;
        };
        let path = rest.rsplit_once(" (").map_or(rest, |(path, _)| path);
        let path = PathBuf::from(path);
        if !path.is_absolute() || path.starts_with(project) || probe(&path) {
            continue;
        }
        if holds_credentials(&path, home) {
            closed.insert(path);
        } else if operation.starts_with("file-read") || operation == "process-exec" {
            reads.insert(path);
        } else if operation.starts_with("file-write") {
            writes.insert(path);
        }
    }
    suggestion.reads = reads.into_iter().collect();
    suggestion.kept_closed = closed.into_iter().collect();
    suggestion.writes = writes.into_iter().collect();
    suggestion
}

/// The profile file the suggestion makes.
pub fn profile_text(suggestion: &Suggestion, command: &str) -> String {
    // One line of a comment, whatever the command holds.
    let named: String = command
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(160)
        .collect();
    let mut text = format!("# Suggested by wicket learn for: {named}\n");
    if suggestion.hosts.is_empty() {
        text.push_str("allow_domains = []\n");
    } else {
        text.push_str("allow_domains = [\n");
        for host in &suggestion.hosts {
            text.push_str(&format!("  \"{host}\",\n"));
        }
        text.push_str("]\n");
    }
    text
}

// `--save NAME` and `--replace`, taken out of the arguments before the
// command.
fn own_options(args: &[OsString]) -> Result<(Option<String>, bool, Vec<OsString>)> {
    let (mut save, mut replace, mut rest) = (None, false, Vec::new());
    let mut words = args.iter();
    while let Some(word) = words.next() {
        match word.to_str() {
            Some("--save") => {
                let name = words.next().context("--save takes a profile name")?;
                save = Some(name.to_str().context("a profile name is text")?.to_owned());
            }
            Some(value) if value.starts_with("--save=") => {
                save = Some(value["--save=".len()..].to_owned());
            }
            Some("--replace") => replace = true,
            Some("--") => {
                rest.push(word.clone());
                rest.extend(words.cloned());
                break;
            }
            _ => rest.push(word.clone()),
        }
    }
    Ok((save, replace, rest))
}

/// `wicket learn ...`, with the arguments after `learn`.
pub fn run(home: &Path, args: &[OsString]) -> Result<u8> {
    if matches!(
        args.first().and_then(|a| a.to_str()),
        Some("-h" | "--help") | None
    ) {
        print!("{HELP}");
        return Ok(0);
    }
    let (save, replace, rest) = own_options(args)?;
    let mut cli = match options::parse(rest)? {
        Parsed::Run(given) => *given,
        Parsed::Help | Parsed::Version => {
            print!("{HELP}");
            return Ok(0);
        }
    };
    let choosing = [
        (cli.network, "--network"),
        (cli.offline, "--offline"),
        (cli.npm_registry_only, "--npm-registry-only"),
        (cli.ask, "--ask"),
        (cli.decider_fd.is_some(), "--decider-fd"),
        (
            cli.strict_npm || cli.pnpm_cache || cli.yarn_cache || cli.install,
            "an install mode",
        ),
        (cli.require_signed_policy, "--require-signed-policy"),
        (cli.check, "--check"),
    ];
    if let Some((_, option)) = choosing.iter().find(|(given, _)| *given) {
        bail!("wicket learn opens the network itself and takes no {option}");
    }
    let file = save
        .as_deref()
        .map(|name| crate::permissions::account_file(home, name))
        .transpose()?;
    if let Some(file) = &file {
        ensure!(
            replace || !file.exists(),
            "the account has a profile named {}; add --replace to write over it",
            save.as_deref().unwrap_or_default()
        );
        ensure!(
            !crate::config::Personal::load(home)?.requires_signer(),
            "this account takes signed profiles only: print the suggestion without --save, then sign it"
        );
    }
    cli.report_denials = true;
    // Hosts a profile already names never reach the recorder.
    let profiled = cli.policy.is_some() || cli.policy_file.is_some() || cli.policy_fd.is_some();
    let command = cli
        .command
        .iter()
        .map(|part| part.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    eprintln!(
        "wicket learn: {command} may reach any host this run, apart from the account's deny_domains"
    );
    let recorder = Arc::new(Recorder::default());
    let denials = Arc::new(Mutex::new(Vec::new()));
    let project = Arc::new(Mutex::new(None));
    let hooks = Hooks {
        decider: Some(recorder.clone()),
        denials: Some(denials.clone()),
        project: Some(project.clone()),
        ..Hooks::default()
    };
    let status = app::launch_with(cli, home, false, hooks)?;
    let hosts = recorder.hosts.lock().map(|h| h.clone()).unwrap_or_default();
    let denials = denials.lock().map(|d| d.clone()).unwrap_or_default();
    let project = project
        .lock()
        .ok()
        .and_then(|p| p.clone())
        .unwrap_or_default();
    let suggestion = suggest(&hosts, &denials, &project, home);
    let text = profile_text(&suggestion, &command);
    println!();
    println!("wicket learn: the command exited with status {status}");
    match &file {
        Some(file) => {
            crate::policy_admin::write_profile(file, text.as_bytes())?;
            println!(
                "Wrote {}; use it with: wicket --policy {} -- {command}",
                file.display(),
                save.unwrap_or_default()
            );
        }
        None if profiled => {
            println!("The hosts it reached that its profile does not name:\n");
            print!("{text}");
        }
        None => {
            println!(
                "A profile with the hosts it reached (~/.config/wicket/policies/NAME.toml):\n"
            );
            print!("{text}");
        }
    }
    if !suggestion.reads.is_empty() {
        println!("\nIt was refused reading these, which --read would grant (review each):");
        for path in &suggestion.reads {
            println!("  --read {}", path.display());
        }
    }
    if !suggestion.kept_closed.is_empty() {
        println!("\nIt was refused these, which hold credentials and are best left closed:");
        for path in &suggestion.kept_closed {
            println!("  {}", path.display());
        }
    }
    if !suggestion.writes.is_empty() {
        println!("\nIt was refused writing outside the project here:");
        for path in &suggestion.writes {
            println!("  {}", path.display());
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suggestion_names_hosts_and_reads_and_keeps_credentials_closed() {
        let home = Path::new("/Users/me");
        let project = Path::new("/Users/me/src/app");
        let hosts: BTreeSet<(String, u16)> = [
            ("registry.npmjs.org".to_owned(), 443),
            ("github.com".to_owned(), 22),
        ]
        .into();
        let denials = [
            (
                "file-read-data /opt/homebrew/Cellar/node/22/bin/node (sh)",
                1,
            ),
            ("file-read-data /Users/me/.ssh/id_ed25519 (git)", 2),
            ("file-read-metadata /Users/me/src/app/.git/config (git)", 1),
            ("file-write-create /Users/me/.cache/tool/x (tool)", 1),
            ("file-read-data /Users/me/src/other/.env.local (node)", 1),
            ("network-outbound 1.2.3.4:443 (curl)", 1),
            ("file-read-data /private/var/db/timezone/zoneinfo (date)", 1),
            ("file-read-data /private/etc/master.passwd (cat)", 1),
        ]
        .map(|(entry, count)| (entry.to_owned(), count));
        let suggestion = suggest(&hosts, &denials, project, home);
        assert_eq!(suggestion.hosts, ["github.com:22", "registry.npmjs.org"]);
        assert_eq!(
            suggestion.reads,
            [PathBuf::from("/opt/homebrew/Cellar/node/22/bin/node")]
        );
        assert_eq!(
            suggestion.kept_closed,
            [
                PathBuf::from("/Users/me/.ssh/id_ed25519"),
                PathBuf::from("/Users/me/src/other/.env.local"),
                PathBuf::from("/private/etc/master.passwd"),
            ]
        );
        assert_eq!(
            suggestion.writes,
            [PathBuf::from("/Users/me/.cache/tool/x")]
        );
        let text = profile_text(&suggestion, "sh -c 'npm ci\nrm -rf x'");
        assert_eq!(text.lines().filter(|l| l.starts_with('#')).count(), 1);
        let profile = crate::permissions::parse(text.as_bytes()).unwrap();
        assert_eq!(profile.grants.allow_domains.len(), 2);
    }

    #[test]
    fn learning_takes_its_own_options_before_the_command_only() {
        let args: Vec<OsString> = [
            "--save", "npm", "--read", "/opt", "--", "npm", "--save", "x",
        ]
        .map(OsString::from)
        .into();
        let (save, replace, rest) = own_options(&args).unwrap();
        assert_eq!(save.as_deref(), Some("npm"));
        assert!(!replace);
        assert_eq!(rest, ["--read", "/opt", "--", "npm", "--save", "x"]);
    }
}
