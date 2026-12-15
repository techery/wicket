//! The options of one run, as the command line or a program that embeds
//! Wicket gives them. Parsing is done here by hand: the options are long
//! names only, and a table of conflicts says which of them exclude each
//! other, so the rules sit in one place instead of in attributes.
use anyhow::{Result, bail, ensure};
use std::{collections::BTreeSet, ffi::OsString, path::PathBuf};

/// What one run of a command is given besides the account's settings.
#[derive(Debug, Default, Clone)]
pub struct Options {
    /// The directory the command runs in, where the launcher's own is not
    /// it: a program that embeds Wicket keeps its working directory.
    pub directory: Option<PathBuf>,
    /// Project root for filesystem rules (keeps the current directory when inside).
    pub project: Option<PathBuf>,
    /// Runtime installations whose `bin/` is put on PATH and whose files are read.
    pub toolchain: Vec<PathBuf>,
    pub apple_clt: bool,
    pub read: Vec<PathBuf>,
    pub git_write: bool,
    pub allow_pty: bool,
    pub allow_local_binding: bool,
    pub allow_apple_events: bool,
    pub allow_trust_service: bool,
    pub report_denials: bool,
    pub live_denials: bool,
    /// `NAME` passes a variable of this environment, `NAME=VALUE` sets one.
    pub env: Vec<OsString>,
    pub android_sdk: Option<PathBuf>,
    pub network: bool,
    pub connect_local: Vec<u16>,
    pub npm_registry_only: bool,
    pub offline: bool,
    /// A profile from the account's policy directory, by name.
    pub policy: Option<String>,
    /// A profile from a file elsewhere, outside the project.
    pub policy_file: Option<PathBuf>,
    /// A profile read from a descriptor the launcher was started with.
    pub policy_fd: Option<i32>,
    /// A profile handed over as bytes: what `policy_fd` held, or what a
    /// program that embeds Wicket gave.
    pub policy_text: Option<PolicyText>,
    pub ask: bool,
    pub control_fd: Option<i32>,
    /// A socket to a program that decides connections and requests.
    pub decider_fd: Option<i32>,
    /// A descriptor that receives one JSON line for each decision.
    pub events_fd: Option<i32>,
    pub require_signed_policy: bool,
    pub audit_dir: Option<PathBuf>,
    pub audit_job: Option<String>,
    pub pnpm_cache: bool,
    pub yarn_cache: bool,
    pub strict_npm: bool,
    pub install: bool,
    pub json: bool,
    pub expect_policy_sha256: Option<String>,
    pub trial: bool,
    pub trial_full: bool,
    pub trial_json: Option<PathBuf>,
    pub check: bool,
    /// Program and arguments, passed directly without shell expansion.
    pub command: Vec<OsString>,
}

/// A profile as bytes, with the name it goes by and where it came from.
#[derive(Debug, Clone)]
pub struct PolicyText {
    pub name: String,
    pub data: Vec<u8>,
    pub source: String,
}

/// What the command line asked for.
#[derive(Debug)]
pub enum Parsed {
    Run(Box<Options>),
    Help,
    Version,
}

pub const HELP: &str = "\
Run a command under macOS Seatbelt

Usage: wicket [OPTIONS] [--] PROGRAM [ARGS]...
       wicket SUBCOMMAND ...

Arguments:
  PROGRAM [ARGS]...  Program and arguments, passed directly without shell expansion

Files and tools:
      --project DIR            Project root for filesystem rules (keeps the current directory when inside)
      --toolchain PREFIX       Read a runtime installation and add its bin/ to PATH (repeatable)
      --apple-clt              Use the installed Apple Command Line Tools and their default macOS SDK
      --read PATH              Grant read-only access to a file or directory (repeatable)
      --git-write              Let Git commit in the project repository; hooks and config stay read-only
      --allow-pty              Let the command allocate pseudo-terminals of its own (expect, script, tmux)
      --allow-local-binding    Let the command listen on any local port and connect to this machine's own ports
      --allow-apple-events     Let the command send Apple Events and open files and applications, which then run outside the sandbox
      --allow-trust-service    Let the command verify certificates through the system's trust service where it reaches named hosts only
      --env NAME[=VALUE]       Pass a variable from this environment, or set NAME=VALUE, for the command (repeatable)
      --android-sdk DIR        List an Android SDK and its platforms/build-tools folders for Gradle; grant version contents with --read

Network:
      --network                Allow outbound TCP/UDP and DNS beyond this machine for the command and its children
      --connect-local PORT     With --network, also let the command connect to this loopback TCP port (repeatable)
      --npm-registry-only      Allow npm HTTPS requests to registry.npmjs.org only
      --offline                Explicitly disable the network, including trusted command defaults
      --policy NAME            Use the account's named permission profile
      --policy-file PATH       Use the permission profile in this file, which must lie outside the project
      --policy-fd FD           Read the permission profile from this descriptor
      --ask                    Ask in a dialog before the command reaches a host that no list names
      --control-fd FD          Read new allow_domains and deny_domains for the run from this descriptor, one JSON object per line
      --decider-fd FD          Put connections to unlisted hosts and the requests the proxy reads to a decider on this socket
      --events-fd FD           Write one JSON line for each connection and request the proxy decides to this descriptor
      --require-signed-policy  Fail unless the selected profile has a verified signer

Installs:
      --pnpm-cache             Install from a private clone of the public pnpm 12 store (requires a lockfile)
      --yarn-cache             Install from isolated public Yarn ZIPs, checked against yarn.lock
      --strict-npm             Fetch SHA-512-pinned tarballs before running npm ci and its hooks offline
      --install                Discover the install command from the nearest project lockfile (explain only)

Records and checks:
      --report-denials         After the run, list the operations the sandbox denied
      --live-denials           Print each operation the sandbox denies as it happens
      --audit-dir DIR          Write launch and completion records to a private directory outside the project
      --audit-job ID           Correlate the audit with a non-secret CI job identifier
      --json                   Print a machine-readable policy preview (explain only)
      --expect-policy-sha256 HEX
                               Require the locally resolved policy digest before preparing caches or starting a command
      --trial                  Run in a disposable project copy and report file changes
      --trial-full             List every changed dependency path in the trial summary
      --trial-json FILE        Atomically publish the full trial report to a new JSON file
      --check                  Verify Seatbelt enforcement with disposable files
  -h, --help                   Print help
  -V, --version                Print version

Subcommands:
  wicket approve SHA256 -- PROGRAM ...             Approve a reviewed project request for this checkout
  wicket explain [--json] [OPTIONS] -- PROGRAM ...  Show the resolved policy
  wicket explain --install [--json]                Discover the installer and validate its inputs
  wicket learn [--save NAME] [OPTIONS] -- PROGRAM ...  Run once with open egress and suggest a profile
  wicket policy list | show | check | add | update | remove   Manage the account's permission profiles
  wicket doctor [vite [--port N]]                  Check this Mac, the account settings and the profiles
  wicket guide                                     Print the project configuration guide for coding agents
  wicket setup [--shell bash|zsh|both]             Configure interactive shell startup
  wicket shell sync                                Update PATH wrappers from personal config
  wicket shell init                                Print Bash/Zsh PATH integration
  wicket cache info | cache prune                  Inspect or clear public package caches
  wicket inspect-secrets [DIR]                     Suggest deny_read rules from project filenames
";

// Which options exclude which. Each pair is checked in both directions,
// so it is written once.
const CONFLICTS: &[(&str, &[&str])] = &[
    ("npm-registry-only", &["network"]),
    ("offline", &["network", "npm-registry-only"]),
    (
        "policy",
        &[
            "network",
            "npm-registry-only",
            "pnpm-cache",
            "yarn-cache",
            "policy-file",
            "policy-fd",
        ],
    ),
    (
        "policy-file",
        &[
            "network",
            "npm-registry-only",
            "pnpm-cache",
            "yarn-cache",
            "policy-fd",
        ],
    ),
    (
        "policy-fd",
        &["network", "npm-registry-only", "pnpm-cache", "yarn-cache"],
    ),
    ("ask", OPEN_ENDED),
    ("control-fd", OPEN_ENDED),
    ("decider-fd", OPEN_ENDED),
    (
        "require-signed-policy",
        &["ask", "control-fd", "decider-fd", "policy-fd"],
    ),
    ("yarn-cache", &["pnpm-cache"]),
    ("strict-npm", &["network", "pnpm-cache", "yarn-cache"]),
    (
        "install",
        &["strict-npm", "pnpm-cache", "yarn-cache", "network"],
    ),
];

// A run whose hosts are decided while it runs goes through the proxy, which
// these modes do without.
const OPEN_ENDED: &[&str] = &[
    "network",
    "npm-registry-only",
    "offline",
    "strict-npm",
    "pnpm-cache",
    "yarn-cache",
    "install",
];

// Options that mean nothing without another.
const REQUIRES: &[(&str, &str)] = &[
    ("audit-job", "audit-dir"),
    ("trial-full", "trial"),
    ("trial-json", "trial"),
];

fn digest(value: &str) -> Result<String> {
    ensure!(
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected 64 hexadecimal digits, got {value:?}"
    );
    Ok(value.to_ascii_lowercase())
}

pub(crate) fn policy_digest(value: &str) -> Result<String> {
    digest(value)
}

fn text(value: OsString, option: &str) -> Result<String> {
    value
        .into_string()
        .map_err(|value| anyhow::anyhow!("--{option} takes text, got {value:?}"))
}

fn number<T: std::str::FromStr>(value: OsString, option: &str) -> Result<T> {
    let value = text(value, option)?;
    value
        .parse()
        .map_err(|_| anyhow::anyhow!("--{option} takes a number, got {value:?}"))
}

fn port(value: OsString, option: &str) -> Result<u16> {
    let port: u16 = number(value, option)?;
    ensure!(port > 0, "--{option} takes a port from 1 to 65535");
    Ok(port)
}

/// Parse the arguments after the program's own name.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Parsed> {
    use lexopt::Arg::{Long, Short, Value};
    let mut parser = lexopt::Parser::from_args(args);
    let mut o = Options::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while let Some(arg) = parser.next()? {
        let name = match &arg {
            Long(name) => (*name).to_owned(),
            Short('h') => return Ok(Parsed::Help),
            Short('V') => return Ok(Parsed::Version),
            Short(other) => bail!("unexpected option -{other}; see wicket --help"),
            Value(first) => {
                o.command.push(first.clone());
                o.command.extend(parser.raw_args()?);
                break;
            }
        };
        let repeatable = matches!(
            name.as_str(),
            "toolchain" | "read" | "env" | "connect-local"
        );
        ensure!(
            seen.insert(name.clone()) || repeatable,
            "--{name} is given more than once"
        );
        match name.as_str() {
            "help" => return Ok(Parsed::Help),
            "version" => return Ok(Parsed::Version),
            "project" => o.project = Some(parser.value()?.into()),
            "toolchain" => o.toolchain.push(parser.value()?.into()),
            "apple-clt" => o.apple_clt = true,
            "read" => o.read.push(parser.value()?.into()),
            "git-write" => o.git_write = true,
            "allow-pty" => o.allow_pty = true,
            "allow-local-binding" => o.allow_local_binding = true,
            "allow-apple-events" => o.allow_apple_events = true,
            "allow-trust-service" => o.allow_trust_service = true,
            "report-denials" => o.report_denials = true,
            "live-denials" => o.live_denials = true,
            "env" => o.env.push(parser.value()?),
            "android-sdk" => o.android_sdk = Some(parser.value()?.into()),
            "network" => o.network = true,
            "connect-local" => o.connect_local.push(port(parser.value()?, &name)?),
            "npm-registry-only" => o.npm_registry_only = true,
            "offline" => o.offline = true,
            "policy" => o.policy = Some(text(parser.value()?, &name)?),
            "policy-file" => o.policy_file = Some(parser.value()?.into()),
            "policy-fd" => o.policy_fd = Some(number(parser.value()?, &name)?),
            "ask" => o.ask = true,
            "control-fd" => o.control_fd = Some(number(parser.value()?, &name)?),
            "decider-fd" => o.decider_fd = Some(number(parser.value()?, &name)?),
            "events-fd" => o.events_fd = Some(number(parser.value()?, &name)?),
            "require-signed-policy" => o.require_signed_policy = true,
            "audit-dir" => o.audit_dir = Some(parser.value()?.into()),
            "audit-job" => o.audit_job = Some(text(parser.value()?, &name)?),
            "pnpm-cache" => o.pnpm_cache = true,
            "yarn-cache" => o.yarn_cache = true,
            "strict-npm" => o.strict_npm = true,
            "install" => o.install = true,
            "json" => o.json = true,
            "expect-policy-sha256" => {
                o.expect_policy_sha256 = Some(digest(&text(parser.value()?, &name)?)?)
            }
            "trial" => o.trial = true,
            "trial-full" => o.trial_full = true,
            "trial-json" => o.trial_json = Some(parser.value()?.into()),
            "check" => o.check = true,
            _ => bail!("unexpected option --{name}; see wicket --help"),
        }
    }
    check(&seen, &o)?;
    Ok(Parsed::Run(Box::new(o)))
}

// The rules between options, once all of them are known.
fn check(seen: &BTreeSet<String>, o: &Options) -> Result<()> {
    if o.check {
        ensure!(
            seen.len() == 1 && o.command.is_empty(),
            "--check cannot be used with other options or a command"
        );
        return Ok(());
    }
    for (option, others) in CONFLICTS {
        for other in *others {
            ensure!(
                !(seen.contains(*option) && seen.contains(*other)),
                "--{option} cannot be used with --{other}"
            );
        }
    }
    ensure!(
        !(o.install && !o.command.is_empty()),
        "--install cannot be used with a command: it finds the command itself"
    );
    for (option, needed) in REQUIRES {
        ensure!(
            !seen.contains(*option) || seen.contains(*needed),
            "--{option} requires --{needed}"
        );
    }
    ensure!(
        o.install || !o.command.is_empty(),
        "a command is required: wicket [OPTIONS] -- PROGRAM [ARGS]..."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<Options> {
        match parse(args.iter().map(OsString::from))? {
            Parsed::Run(options) => Ok(*options),
            other => bail!("not a run: {other:?}"),
        }
    }

    #[test]
    fn the_command_keeps_its_own_options_and_literal_arguments() {
        let o = run(&["--network", "--", "npm", "--help", "a b", "", "--network"]).unwrap();
        assert!(o.network);
        assert_eq!(o.command, ["npm", "--help", "a b", "", "--network"]);
        // The first argument that is not an option starts the command.
        let o = run(&["--read", "/opt/x", "npm", "--offline", "-h"]).unwrap();
        assert_eq!(o.read, [PathBuf::from("/opt/x")]);
        assert!(!o.offline);
        assert_eq!(o.command, ["npm", "--offline", "-h"]);
        assert!(run(&["--unknown", "--", "true"]).is_err());
        assert!(run(&["-x", "--", "true"]).is_err());
    }

    #[test]
    fn values_come_after_a_space_or_an_equals_sign_and_are_checked() {
        let o = run(&[
            "--env=A=1",
            "--env",
            "B",
            "--connect-local=8080",
            "--network",
            "--connect-local",
            "9090",
            "--",
            "true",
        ])
        .unwrap();
        assert_eq!(o.env, ["A=1", "B"]);
        assert_eq!(o.connect_local, [8080, 9090]);
        for bad in [
            &["--connect-local", "0", "--network", "--", "true"][..],
            &["--connect-local", "70000", "--network", "--", "true"],
            &["--control-fd", "three", "--", "true"],
            &["--expect-policy-sha256", "abc", "--", "true"],
            // A switch takes no value.
            &["--network=yes", "--", "true"],
            // An option that takes one cannot end the line without it.
            &["--policy"],
        ] {
            assert!(run(bad).is_err(), "{bad:?}");
        }
        let o = run(&["--expect-policy-sha256", &"AB".repeat(32), "--", "true"]).unwrap();
        assert_eq!(o.expect_policy_sha256, Some("ab".repeat(32)));
    }

    #[test]
    fn only_lists_may_be_given_more_than_once() {
        assert!(run(&["--read", "/a", "--read", "/b", "--", "true"]).is_ok());
        let error = run(&["--project", "/a", "--project", "/b", "--", "true"]).unwrap_err();
        assert!(error.to_string().contains("more than once"), "{error}");
        assert!(run(&["--network", "--network", "--", "true"]).is_err());
    }

    #[test]
    fn options_that_exclude_each_other_are_refused_in_either_order() {
        for (a, b) in [
            ("--network", "--offline"),
            ("--policy=x", "--network"),
            ("--policy=x", "--policy-file=/p.toml"),
            ("--policy-fd=3", "--policy-file=/p.toml"),
            ("--ask", "--offline"),
            ("--decider-fd=3", "--strict-npm"),
            ("--require-signed-policy", "--control-fd=3"),
            ("--require-signed-policy", "--decider-fd=3"),
            ("--require-signed-policy", "--policy-fd=3"),
            ("--yarn-cache", "--pnpm-cache"),
        ] {
            for (first, second) in [(a, b), (b, a)] {
                let error = run(&[first, second, "--", "true"]).unwrap_err();
                assert!(
                    error.to_string().contains("cannot be used with"),
                    "{first} {second}: {error}"
                );
            }
        }
        let error = run(&["--audit-job", "7", "--", "true"]).unwrap_err();
        assert_eq!(error.to_string(), "--audit-job requires --audit-dir");
        assert!(run(&["--trial-full", "--", "true"]).is_err());
        assert!(run(&["--trial", "--trial-full", "--", "true"]).is_ok());
    }

    #[test]
    fn check_and_install_stand_alone_and_everything_else_needs_a_command() {
        assert!(run(&["--check"]).unwrap().check);
        assert!(run(&["--check", "--network"]).is_err());
        assert!(run(&["--check", "--", "true"]).is_err());
        assert!(run(&[]).is_err());
        assert!(run(&["--network"]).is_err());
        assert!(run(&["--install"]).unwrap().install);
        assert!(run(&["--install", "--json"]).is_ok());
        assert!(run(&["--install", "--", "npm", "ci"]).is_err());
    }

    #[test]
    fn help_and_version_are_answered_before_anything_is_checked() {
        for args in [
            &["--help"][..],
            &["-h"],
            &["--network", "--offline", "--help"],
        ] {
            assert!(matches!(
                parse(args.iter().map(OsString::from)).unwrap(),
                Parsed::Help
            ));
        }
        assert!(matches!(
            parse(["-V"].map(OsString::from)).unwrap(),
            Parsed::Version
        ));
        // Every option the help names is one the parser takes.
        for line in HELP.lines() {
            let Some(rest) = line.trim_start().strip_prefix("--") else {
                continue;
            };
            let name = rest.split([' ', '=']).next().unwrap();
            let error = run(&[&format!("--{name}")]).err().map(|e| e.to_string());
            assert!(
                !error.is_some_and(|e| e.contains("unexpected option")),
                "--{name} is in the help but not parsed"
            );
        }
    }
}
