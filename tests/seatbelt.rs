//! These tests require a real macOS host that permits starting Seatbelt.
#![cfg(target_os = "macos")]

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const WICKET: &str = env!("CARGO_BIN_EXE_wicket");

fn run(project: &Path, args: &[&str]) -> Output {
    Command::new(WICKET)
        .current_dir(project)
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> Vec<u8> {
    assert!(output.status.success(), "{output:?}");
    output.stdout
}

#[test]
fn guide_is_available_without_loading_or_running_the_project() {
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join(".wicket.toml"), "invalid [").unwrap();
    let guide = run(project.path(), &["guide"]);
    assert!(guide.stderr.is_empty());
    assert_eq!(success(guide), include_bytes!("../docs/agent-guide.md"));
    for args in [&["--help"][..], &["guide", "--help"], &["guide", "-h"]] {
        let help = success(run(project.path(), args));
        assert!(String::from_utf8(help).unwrap().contains("wicket guide"));
    }
    let invalid = run(project.path(), &["guide", "--", "touch", "unexpected"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(!project.path().join("unexpected").exists());
}

#[test]
fn forwarded_variables_standard_stream_paths_and_account_lookup_work() {
    let project = tempfile::tempdir().unwrap();
    let wicket = |args: &[&str]| {
        Command::new(WICKET)
            .current_dir(project.path())
            .env("NODE_ENV", "production")
            .env("CI", "1")
            .env("SECRET_TOKEN", "hidden")
            .args(args)
            .output()
            .unwrap()
    };
    let output = wicket(&[
        "--offline",
        "--env",
        "NODE_ENV",
        "--env",
        "MODE=a=b",
        "--",
        "sh",
        "-c",
        r#"
        test "$NODE_ENV" = production && test "$MODE" = a=b && test "$CI" = 1 &&
        test -z "${SECRET_TOKEN:-}" &&
        echo out > /dev/stdout && echo err > /dev/stderr &&
        test -n "$(/usr/bin/id -un)" &&
        echo A=1 > .env.example && cat .env.example &&
        ! (echo x > .envrc) 2>/dev/null &&
        ! (echo x > /dev/tty) 2>/dev/null
    "#,
    ]);
    assert_eq!(output.stderr, b"err\n", "{output:?}");
    assert_eq!(success(output), b"out\nA=1\n");
    for reserved in [
        "PATH",
        "HOME=/elsewhere",
        "CFFIXED_USER_HOME=/elsewhere",
        "WICKET_LISTEN_FD=9",
        "DYLD_INSERT_LIBRARIES",
    ] {
        let refused = wicket(&["--offline", "--env", reserved, "--", "true"]);
        assert_eq!(refused.status.code(), Some(2), "{reserved}");
    }
}

#[test]
fn the_directories_a_command_is_told_of_are_the_runs_own() {
    let project = tempfile::tempdir().unwrap();
    // The system can name the account's own temporary and cache directories
    // under /var/folders, and Foundation and the compilers ask it before
    // they look at TMPDIR or HOME. A command may not touch those, so what it
    // is told has to be the directories of its run, or nothing.
    success(run(
        project.path(),
        &[
            "--offline",
            "--",
            "sh",
            "-c",
            r#"
        test "$CFFIXED_USER_HOME" = "$HOME" &&
        test "$(/usr/bin/getconf DARWIN_USER_TEMP_DIR)" = "$TMPDIR" &&
        ! /usr/bin/getconf DARWIN_USER_CACHE_DIR 2>/dev/null &&
        echo x > "$TMPDIR/probe" && echo x > "$HOME/probe"
    "#,
        ],
    ));
}

#[test]
fn files_other_tools_trust_are_read_only_and_git_write_keeps_hooks_fixed() {
    let fixture = tempfile::tempdir().unwrap();
    let project = fixture.path().join("project");
    for dir in [
        ".git/hooks",
        ".git/objects/info",
        ".git/refs",
        ".vscode",
        "sub",
    ] {
        fs::create_dir_all(project.join(dir)).unwrap();
    }
    fs::write(project.join(".git/config"), "[core]\n").unwrap();
    fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let attempts = r#"
        for target in .vscode/tasks.json .idea/run.xml .claude/settings.json \
            .claude/settings.local.json .claude/commands/a.md .claude/hooks/h.sh \
            .mcp.json .gitmodules .zshrc sub/.VSCode/tasks.json sub/.MCP.json "$@"; do
            mkdir -p "$(dirname "$target")" 2>/dev/null
            if (echo x >> "$target") 2>/dev/null; then echo "wrote $target"; fi
        done
        if mv .git moved 2>/dev/null; then echo "renamed .git"; fi
        mkdir -p .claude && echo note > .claude/notes.md && echo x > source.js &&
        echo x > "$HOME/.zshrc" && echo x > .git/index 2>/dev/null; echo "index $?"
        echo x > .git/objects/blob 2>/dev/null; echo "objects $?"
    "#;
    let git = [
        ".git/hooks/pre-commit",
        ".git/config",
        ".git/commondir",
        ".git/info/attributes",
        ".git/objects/info/alternates",
        ".git/objects/info/ALTERNATES",
        ".git/modules/dep/config",
        ".git/unknown",
    ];
    let mut args = vec!["--offline", "--", "sh", "-c", attempts, "probe"];
    args.extend(git);
    let closed = String::from_utf8(success(run(&project, &args))).unwrap();
    assert_eq!(closed, "index 1\nobjects 1\n");
    args.insert(1, "--git-write");
    let open = String::from_utf8(success(run(&project, &args))).unwrap();
    assert_eq!(open, "index 0\nobjects 0\n");
    assert_eq!(fs::read(project.join(".git/config")).unwrap(), b"[core]\n");
    assert!(project.join(".claude/notes.md").exists() && !project.join(".mcp.json").exists());
}

#[test]
fn denial_report_names_the_blocked_operation() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    let output = run(
        project.path(),
        &[
            "--offline",
            "--report-denials",
            "--",
            "sh",
            "-c",
            r#"! cat "$1" 2>/dev/null"#,
            "probe",
            outside.path().to_str().unwrap(),
        ],
    );
    let report = String::from_utf8(output.stderr.clone()).unwrap();
    success(output);
    let path = outside.path().canonicalize().unwrap();
    assert!(
        report.contains(&format!("file-read-data {} (cat)", path.display())),
        "{report}"
    );
}

#[test]
fn pty_grant_covers_terminals_the_command_allocates_and_no_others() {
    let project = tempfile::tempdir().unwrap();
    // The marker is computed, so an echoed command line cannot contain it.
    let spawn = r#"spawn /bin/sh -c "test -t 0 && echo pty-\$((40+2))"; expect eof"#;
    let without = run(
        project.path(),
        &["--offline", "--", "/usr/bin/expect", "-c", spawn],
    );
    assert!(!String::from_utf8_lossy(&without.stdout).contains("pty-42"));
    let with = success(run(
        project.path(),
        &[
            "--offline",
            "--allow-pty",
            "--",
            "/usr/bin/expect",
            "-c",
            spawn,
        ],
    ));
    assert!(String::from_utf8_lossy(&with).contains("pty-42"));
    // Typing into a terminal's input queue stays denied on the new terminal.
    let inject = r#"spawn /usr/bin/perl -e "my \$c=\"Z\"; print defined(ioctl(STDIN,0x80017472,\$c)) ? \"INJECTED\" : \"tiocsti-denied\", \"\\n\""; expect eof"#;
    let injected = success(run(
        project.path(),
        &[
            "--offline",
            "--allow-pty",
            "--",
            "/usr/bin/expect",
            "-c",
            inject,
        ],
    ));
    assert!(String::from_utf8_lossy(&injected).contains("tiocsti-denied"));
    // A terminal that already exists outside the sandbox cannot be opened.
    let foreign = nix::pty::openpty(None, None).unwrap();
    let name = nix::unistd::ttyname(&foreign.slave).unwrap();
    let probe = format!(
        "(echo intruder > '{}') 2>/dev/null && echo opened || echo denied",
        name.display()
    );
    let outcome = success(run(
        project.path(),
        &["--offline", "--allow-pty", "--", "/bin/sh", "-c", &probe],
    ));
    assert_eq!(outcome, b"denied\n");
}

#[test]
fn general_network_access_does_not_include_this_machines_own_ports() {
    let project = tempfile::tempdir_in("/private/tmp").unwrap();
    // Something that listens on loopback, as a database or another run's
    // proxy would.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let knock = ["/usr/bin/nc", "-z", "-G", "3", "127.0.0.1", port.as_str()];
    let with = |flags: &[&str]| {
        let args: Vec<&str> = flags.iter().chain(&["--"]).chain(&knock).copied().collect();
        run(project.path(), &args)
    };
    assert!(!with(&[]).status.success());
    // The network beyond this machine is one grant, and a local port another.
    let general = with(&["--network"]);
    assert!(!general.status.success(), "{general:?}");
    success(with(&["--network", "--connect-local", &port]));
    // The flag is for general access: a profile lists its own ports.
    let alone = with(&["--connect-local", &port]);
    assert!(!alone.status.success());
    assert!(
        String::from_utf8_lossy(&alone.stderr)
            .contains("--connect-local goes with general network access"),
        "{alone:?}"
    );
}

#[test]
fn the_plain_switch_lets_a_command_listen_and_reach_this_machines_ports() {
    let project = tempfile::tempdir_in("/private/tmp").unwrap();
    // Something that listens on loopback already, as a local database does.
    let theirs = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let theirs = (theirs.local_addr().unwrap().port().to_string(), theirs);
    // A port for the command's own listener.
    let own = {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        free.local_addr().unwrap().port()
    };
    // The command listens, connects to itself, then to the other listener.
    let script = format!(
        "/usr/bin/nc -l 127.0.0.1 {own} >/dev/null & sleep 1; \
         /usr/bin/nc -z -G 3 127.0.0.1 {own} && /usr/bin/nc -z -G 3 127.0.0.1 {}",
        theirs.0
    );
    let with = |flags: &[&str]| {
        let args: Vec<&str> = flags
            .iter()
            .copied()
            .chain(["--", "sh", "-c", script.as_str()])
            .collect();
        run(project.path(), &args)
    };
    // Neither mode opens a local port by itself.
    assert!(!with(&["--offline"]).status.success());
    assert!(!with(&["--network"]).status.success());
    // The switch does, whatever the mode.
    success(with(&["--offline", "--allow-local-binding"]));
    success(with(&["--network", "--allow-local-binding"]));
    // The resolved policy names it, and only when it is on.
    let resolved = |flags: &[&str]| {
        let args: Vec<&str> = ["explain", "--json"]
            .into_iter()
            .chain(flags.iter().copied())
            .chain(["--", "true"])
            .collect();
        let preview: serde_json::Value =
            serde_json::from_slice(&success(run(project.path(), &args))).unwrap();
        preview["resolved"].clone()
    };
    assert_eq!(
        resolved(&["--offline", "--allow-local-binding"])["allow_local_binding"],
        true
    );
    assert!(
        resolved(&["--offline"])
            .get("allow_local_binding")
            .is_none()
    );
}

#[test]
fn real_kernel_canary() {
    success(Command::new(WICKET).arg("--check").output().unwrap());
}

#[test]
fn only_gradle_launchers_receive_the_fixed_loopback_address() {
    let project = tempfile::tempdir().unwrap();
    let script = project.path().join("gradlew");
    fs::write(
        &script,
        "#!/bin/sh\nexec /usr/bin/printenv GRADLE_DAEMON_BIND_ADDRESS\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["gradlew", "gradle", "another-tool"] {
        let exe = project.path().join(name);
        if exe != script {
            fs::copy(&script, &exe).unwrap();
        }
        let output = Command::new(WICKET)
            .current_dir(project.path())
            .env("GRADLE_DAEMON_BIND_ADDRESS", "192.0.2.1")
            .args(["--offline", "--"])
            .arg(&exe)
            .output()
            .unwrap();
        if name == "another-tool" {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
        } else {
            assert_eq!(success(output), b"127.0.0.1\n");
        }
    }
}

#[test]
fn protected_names_override_project_and_read_grants() {
    let fixture = tempfile::tempdir().unwrap();
    let project = fixture.path().join("project (a) [b]");
    let shared = fixture.path().join("explicit read");
    fs::create_dir_all(project.join("nested")).unwrap();
    fs::create_dir_all(project.join(".git/hooks")).unwrap();
    fs::create_dir(&shared).unwrap();
    fs::write(shared.join("ordinary"), b"visible").unwrap();
    fs::write(shared.join(".env.production"), b"private").unwrap();
    fs::write(project.join("nested/.EnV.local"), b"private").unwrap();
    symlink(project.join("nested/.EnV.local"), project.join("link")).unwrap();
    let output = run(
        &project,
        &[
            "--read",
            shared.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            r#"
        test "$(cat "$1/ordinary")" = visible &&
        ! cat "$1/.env.production" &&
        ! cat nested/.EnV.local && ! cat link &&
        ! (echo x > nested/.EnV.local) &&
        ! (echo x > nested/.envrc) &&
        ! (echo x > .git/hooks/pre-commit) &&
        ! (echo x > nested/.GiT) &&
        mkdir -p "$HOME/.cache/fixture" &&
        echo marker > "$HOME/.cache/fixture/.git" &&
        mkdir -p "$HOME/tmp/.git" &&
        echo x > "$HOME/tmp/.git/config" &&
        ! (echo x > "$HOME/.cache/fixture/.env") &&
        echo ok > normal
    "#,
            "test",
            shared.to_str().unwrap(),
        ],
    );
    success(output);
    assert_eq!(fs::read(project.join("normal")).unwrap(), b"ok\n");
    assert_eq!(
        fs::read(project.join("nested/.EnV.local")).unwrap(),
        b"private"
    );
}

#[test]
fn pipeline_stdin_stdout_and_non_utf8_argv_survive() {
    let project = tempfile::tempdir().unwrap();
    let mut child = Command::new(WICKET)
        .current_dir(project.path())
        .args(["--", "/bin/sh", "-c", r#"cat && printf '%s' "$1""#, "test"])
        .arg(OsStr::from_bytes(b"'$\xff *"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"pipe\n").unwrap();
    assert_eq!(
        success(child.wait_with_output().unwrap()),
        b"pipe\n'$\xff *"
    );
}

#[test]
fn status_and_invalid_grants_are_reported() {
    let fixture = tempfile::tempdir().unwrap();
    let dir = fixture.path();
    assert_eq!(
        run(dir, &["--", "sh", "-c", "exit 37"]).status.code(),
        Some(37)
    );
    assert_eq!(
        run(dir, &["--", "missing-wicket-command"]).status.code(),
        Some(127)
    );
    assert_eq!(
        run(dir, &["--read", ".", "--", "true"]).status.code(),
        Some(2)
    );
    assert_eq!(
        run(dir, &["--project", "/", "--", "true"]).status.code(),
        Some(2)
    );
}

#[test]
fn headless_cancellation_returns_child_status_and_removes_private_home() {
    let project = tempfile::tempdir().unwrap();
    let mut child = Command::new(WICKET)
        .current_dir(project.path())
        .args([
            "--",
            "sh",
            "-c",
            r#"printf '%s' "$HOME" > ready.tmp && mv ready.tmp ready && exec sleep 20"#,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = project.path().join("ready");
    for _ in 0..300 {
        if ready.exists() || child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !ready.exists() {
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        panic!("child did not start: {output:?}");
    }
    let home = fs::read_to_string(&ready).unwrap();
    let scratch = Path::new(&home).parent().unwrap();
    assert_eq!(
        scratch.metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    kill(Pid::from_raw(child.id() as i32), Signal::SIGTERM).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(143));
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("cancellation did not complete");
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!scratch.exists());
}

#[test]
fn concurrent_invocations_have_distinct_homes() {
    let project = tempfile::tempdir().unwrap();
    let children: Vec<_> = (0..4)
        .map(|_| {
            Command::new(WICKET)
                .current_dir(project.path())
                .args(["--", "sh", "-c", r#"echo "$HOME""#])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut homes = std::collections::HashSet::new();
    for child in children {
        let name = String::from_utf8(success(child.wait_with_output().unwrap())).unwrap();
        assert!(homes.insert(name.clone()));
        assert!(!Path::new(name.trim()).exists());
    }
}

#[test]
fn registry_mode_is_exclusive_and_cleans_up_the_broker() {
    let project = tempfile::tempdir().unwrap();
    assert_eq!(
        run(
            project.path(),
            &["--npm-registry-only", "--network", "--", "true"]
        )
        .status
        .code(),
        Some(2)
    );
    let output = success(run(
        project.path(),
        &[
            "--npm-registry-only",
            "--",
            "sh",
            "-c",
            r#"printf %s "$WICKET_REGISTRY_SOCKET""#,
        ],
    ));
    let socket = Path::new(OsStr::from_bytes(&output));
    assert!(socket.is_absolute());
    assert!(!socket.parent().unwrap().exists());
}

#[test]
fn patterns_deny_files_by_the_kind_of_name_they_have() {
    let temp = tempfile::tempdir_in("/private/tmp").unwrap();
    // A directory name that would end a string in the profile, if it were
    // written there.
    let root = temp.path().canonicalize().unwrap().join("my \"app\" (1)");
    for dir in ["secrets", "a/b", "locked/in", "vendor/x/private"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    for (file, text) in [
        ("secrets/db.json", "canary"),
        ("a/b/key.pem", "canary"),
        ("a/b/readme.txt", "plain"),
        ("top.PEM", "canary"),
        ("locked/in/kept.txt", "kept"),
        ("vendor/x/private/token", "canary"),
        ("vendor/x/public.txt", "plain"),
    ] {
        fs::write(root.join(file), text).unwrap();
    }
    fs::write(
        root.join(".wicket.toml"),
        "[files]\ndeny_read = ['**/*.pem', 'secrets/*.json', 'vendor/*/private']\ndeny_write = ['locked/**']\n",
    )
    .unwrap();
    let script = r#"
        say() { if "$@" >/dev/null 2>&1; then echo "$* -> ok"; else echo "$* -> denied"; fi; }
        say cat secrets/db.json
        say cat a/b/key.pem
        say cat top.PEM
        say cat vendor/x/private/token
        say cat a/b/readme.txt
        say cat vendor/x/public.txt
        say cat locked/in/kept.txt
        say touch made.pem
        say touch a/b/made.txt
        say mv a/b/key.pem a/b/key.txt
        say ln a/b/key.pem a/b/linked.txt
        say mv secrets public
        say mv vendor/x vendor/y
        say mv a/b a/c
        say cat a/c/key.pem
        say touch locked/in/kept.txt
        say touch locked/new.txt
        say mv locked unlocked
    "#;
    let seen = String::from_utf8(success(run(
        &root,
        &["--offline", "--", "sh", "-c", script],
    )))
    .unwrap();
    let outcome: Vec<&str> = seen
        .lines()
        .map(|line| line.rsplit_once(" -> ").unwrap().1)
        .collect();
    assert_eq!(
        outcome,
        [
            // What a pattern matches cannot be read, at any depth it says,
            // in either case of letters, with everything under it.
            "denied", "denied", "denied", "denied", // What it does not match can.
            "ok", "ok", "ok",
            // A new file with such a name cannot be made. Others can.
            "denied", "ok",
            // A match cannot be renamed or linked out from under its name.
            "denied", "denied",
            // Nor can a directory the pattern names on the way to it.
            "denied", "denied",
            // A directory it does not name can move: the name still matches.
            "ok", "denied",
            // Everything inside a write-denied directory is read-only, and
            // the directory stays where it is.
            "denied", "denied", "denied",
        ],
        "{seen}"
    );
    // A trial copy is made without what the patterns match.
    let trial = run(
        &root,
        &[
            "--offline",
            "--trial",
            "--",
            "sh",
            "-c",
            "test ! -e top.PEM && test ! -e a/c/key.pem && test ! -e secrets/db.json && test -e a/c/readme.txt",
        ],
    );
    assert!(trial.status.success(), "{trial:?}");
    // The preview names each pattern with its directory.
    let preview: serde_json::Value = serde_json::from_slice(&success(run(
        &root,
        &["explain", "--json", "--offline", "--", "true"],
    )))
    .unwrap();
    let named = |key: &str| -> Vec<String> {
        preview["resolved"][key]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                assert_eq!(entry["under"], root.to_str().unwrap());
                entry["pattern"].as_str().unwrap().to_owned()
            })
            .collect()
    };
    assert_eq!(
        named("deny_read_patterns"),
        ["**/*.pem", "secrets/*.json", "vendor/*/private"]
    );
    assert_eq!(named("deny_write_patterns"), ["locked/**"]);
    // A run without patterns says nothing of them, so its digest is as it was.
    let plain = tempfile::tempdir().unwrap();
    let preview: serde_json::Value = serde_json::from_slice(&success(run(
        plain.path(),
        &["explain", "--json", "--offline", "--", "true"],
    )))
    .unwrap();
    assert!(preview["resolved"].get("deny_read_patterns").is_none());
    // What is no pattern, and where a pattern has no meaning.
    for (settings, said) in [
        ("[files]\ndeny_read = ['../*.pem']", "no '..'"),
        ("[files]\ndeny_read = ['**']", "besides **"),
        ("[files]\ndeny_read = ['a{b,c}*']", "is none of them"),
        (
            "[files]\nwrite_only = ['out/*']",
            "write_only takes directories and files",
        ),
    ] {
        fs::write(root.join(".wicket.toml"), settings).unwrap();
        let refused = run(&root, &["--offline", "--", "true"]);
        assert_eq!(refused.status.code(), Some(2), "{settings}");
        let error = String::from_utf8(refused.stderr).unwrap();
        assert!(error.contains(said), "{settings}: {error}");
    }
}

#[test]
fn denials_are_shown_while_the_command_runs() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    let output = run(
        project.path(),
        &[
            "--offline",
            "--live-denials",
            "--",
            "sh",
            "-c",
            // The log trails the event, so the command goes on for a while
            // before it says it is still there.
            r#"cat "$1" 2>/dev/null; cat "$1" 2>/dev/null; sleep 4; echo "still running" >&2"#,
            "probe",
            outside.path().to_str().unwrap(),
        ],
    );
    let report = String::from_utf8(output.stderr.clone()).unwrap();
    success(output);
    let path = outside.path().canonicalize().unwrap();
    let line = format!("wicket: denied file-read-data {} (cat)\n", path.display());
    // Once, when it happened, and not at the end.
    assert_eq!(report.matches(&line).count(), 1, "{report}");
    assert!(
        report.find(&line).unwrap() < report.find("still running").unwrap(),
        "{report}"
    );
    assert!(
        report.contains("each shown above when it happened"),
        "{report}"
    );
}

#[test]
fn opening_an_application_takes_the_switch_that_allows_it() {
    let temp = tempfile::tempdir_in("/private/tmp").unwrap();
    let root = temp.path().canonicalize().unwrap();
    // An application that is a script: it leaves a mark and ends. The
    // system starts it, outside any sandbox.
    let bundle = root.join("Probe.app/Contents");
    fs::create_dir_all(bundle.join("MacOS")).unwrap();
    fs::write(
        bundle.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>probe</string>
<key>CFBundleIdentifier</key><string>dev.wicket.test.opened</string>
<key>CFBundleName</key><string>Probe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
"#,
    )
    .unwrap();
    let program = bundle.join("MacOS/probe");
    fs::write(
        &program,
        "#!/bin/sh\necho opened >> \"$(dirname \"$0\")/../../../mark\"\n",
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let mark = root.join("mark");
    let marked = |expected: usize| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let count = fs::read_to_string(&mark).map_or(0, |text| text.lines().count());
            if count >= expected || Instant::now() > deadline {
                return count;
            }
            thread::sleep(Duration::from_millis(100));
        }
    };
    // Where nothing can open an application at all, such as a session
    // without a desktop, there is nothing to compare.
    let direct = Command::new("/usr/bin/open")
        .args(["-g", "-W"])
        .arg(root.join("Probe.app"))
        .output()
        .unwrap();
    if !direct.status.success() || marked(1) != 1 {
        eprintln!("skipped: this session cannot open applications");
        return;
    }
    let open = ["--", "/usr/bin/open", "-g", "-W", "Probe.app"];
    let closed = run(&root, &[&["--offline"][..], &open].concat());
    assert!(!closed.status.success(), "{closed:?}");
    thread::sleep(Duration::from_millis(500));
    assert_eq!(marked(1), 1, "opened without the switch");
    success(run(
        &root,
        &[&["--offline", "--allow-apple-events"][..], &open].concat(),
    ));
    assert_eq!(marked(2), 2, "not opened with the switch");
    // The resolved policy names the switch, and only when it is on.
    let resolved = |flags: &[&str]| {
        let args: Vec<&str> = ["explain", "--json"]
            .into_iter()
            .chain(flags.iter().copied())
            .chain(["--", "true"])
            .collect();
        let preview: serde_json::Value =
            serde_json::from_slice(&success(run(&root, &args))).unwrap();
        preview["resolved"].clone()
    };
    assert_eq!(
        resolved(&["--allow-apple-events"])["allow_apple_events"],
        true
    );
    assert!(resolved(&[]).get("allow_apple_events").is_none());
    // The same for the switch that opens the system's trust service.
    assert_eq!(
        resolved(&["--allow-trust-service"])["allow_trust_service"],
        true
    );
    assert!(resolved(&[]).get("allow_trust_service").is_none());
}

#[test]
fn nested_policy_is_enforced_for_existing_and_future_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let cwd = root.join("apps/web");
    std::fs::create_dir_all(&cwd).unwrap();
    fs::write(root.join("secret"), "canary").unwrap();
    fs::write(root.join(".wicket.toml"), "[files]\ndeny_read=['secret']\ndeny_write=['future']\nwrite_only=['apps/web/output','future']").unwrap();
    fs::write(
        cwd.join(".wicket.toml"),
        "[defaults]\nnetwork='off'\n[files]\nwrite_only=['output','other']",
    )
    .unwrap();
    let opts = [
        "--project",
        root.to_str().unwrap(),
        "--network",
        "--",
        "sh",
        "-c",
        r#"
        test "$PWD" = "$1/apps/web" && ! cat ../../secret && ! touch ../../future &&
        ! touch other && ! touch .wicket.toml && mkdir output && echo yes > output/result
    "#,
        "test",
        root.to_str().unwrap(),
    ];
    success(run(&cwd, &opts));
    assert_eq!(fs::read(cwd.join("output/result")).unwrap(), b"yes\n");
    let mut explain = vec!["explain"];
    explain.extend(opts);
    let details = String::from_utf8(success(run(&cwd, &explain))).unwrap();
    assert!(details.contains("network: off"));
    assert!(details.contains("apps/web/.wicket.toml"));
}

#[test]
fn invalid_toml_aborts_before_starting_child() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(
        temp.path().join(".wicket.toml"),
        "[files]\ndeny_reed=['private']",
    )
    .unwrap();
    let result = run(temp.path(), &["--", "touch", "sentinel"]);
    assert_eq!(result.status.code(), Some(2));
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains(".wicket.toml") && error.contains("line 2"),
        "{error}"
    );
    assert!(!temp.path().join("sentinel").exists());
}

#[test]
fn trial_reports_failed_command_and_preserves_original_policy() {
    let temp = tempfile::tempdir().unwrap();
    let p = temp.path().join("working");
    fs::create_dir_all(p.join("src")).unwrap();
    fs::write(p.join("src/main"), "before").unwrap();
    fs::write(p.join("src/deleted"), "old").unwrap();
    fs::write(p.join("hidden"), "fixture").unwrap();
    fs::write(p.join(".ENV.test"), "fixture").unwrap();
    fs::write(
        p.join(".wicket.toml"),
        "[files]\nwrite_only=['src']\ndeny_read=['hidden']",
    )
    .unwrap();
    symlink("main", p.join("src/link")).unwrap();
    let out = run(
        &p,
        &[
            "--trial",
            "--offline",
            "--",
            "sh",
            "-ec",
            r#"test ! -e hidden && test ! -e .ENV.test
        test "$(cat src/link)" = before
        test ! -r "$1/src/main"
        if touch outside 2>/dev/null; then exit 99; fi
        echo after > src/main
        echo new > src/new
        rm src/deleted
        exit 37"#,
            "trial",
            p.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(37), "{out:?}");
    let report = String::from_utf8(out.stderr).unwrap();
    for line in [r#"M "src/main""#, r#"A "src/new""#, r#"D "src/deleted""#] {
        assert!(report.contains(line), "{report}");
    }
    assert_eq!(fs::read(p.join("src/main")).unwrap(), b"before");
    assert!(p.join("src/deleted").exists() && !p.join("src/new").exists());
}

#[test]
fn strict_npm_runs_lifecycle_in_offline_trial() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::write(
        p.join("package.json"),
        r#"{"name":"test","version":"1.0.0","scripts":{"postinstall":"node check.cjs"}}"#,
    )
    .unwrap();
    fs::write(
        p.join("package-lock.json"),
        r#"{"name":"test","lockfileVersion":3,"packages":{"":{"name":"test","version":"1.0.0"}}}"#,
    )
    .unwrap();
    fs::write(p.join("check.cjs"),r#"const assert=require('node:assert/strict');
        assert.equal(process.env.WICKET_REGISTRY_SOCKET, undefined);
        const socket=require('node:net').connect(443,'127.0.0.1');
        socket.on('connect',()=>process.exit(9));
        socket.on('error',e=>{assert(['EPERM','EACCES'].includes(e.code));require('node:fs').writeFileSync('receipt','ok')});"#).unwrap();
    let out = run(
        p,
        &[
            "--strict-npm",
            "--npm-registry-only",
            "--trial",
            "--",
            "npm",
            "ci",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains(r#"A "receipt""#)
    );
    assert!(!p.join("receipt").exists());
}

#[test]
fn trial_summary_full_and_json_agree_even_after_nonzero_exit() {
    let t = tempfile::tempdir().unwrap();
    let project = t.path().join("project");
    fs::create_dir(&project).unwrap();
    for full in [false, true] {
        let report = t
            .path()
            .join(if full { "full.json" } else { "compact.json" });
        let mut args = vec!["--trial", "--trial-json", report.to_str().unwrap()];
        if full {
            args.push("--trial-full");
        }
        args.extend(["--","sh","-c","mkdir -p node_modules/pkg .github/workflows && touch node_modules/pkg/index .github/workflows/build && echo 'untrusted stdout' && exit 17"]);
        let out = run(&project, &args);
        assert_eq!(out.status.code(), Some(17), "{out:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(stderr.contains("A \"node_modules/pkg/index\""), full);
        assert!(stderr.contains("A \".github/workflows/build\""));
        let json: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        assert_eq!(json["exit_code"], 17);
        assert_eq!(json["dependency_paths"], 3);
        assert_eq!(json["changed_paths"], 6);
        assert_eq!(json["changes"].as_array().unwrap().len(), 6);
        assert!(
            json["changes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["path"] == "node_modules/pkg/index")
        );
        assert!(!project.join("node_modules").exists());
        assert_eq!(run(&project, &args).status.code(), Some(2));
    }
}

#[test]
fn secret_inventory_only_reads_names_and_skips_symlinks() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("project");
    fs::create_dir_all(p.join("cfg")).unwrap();
    fs::write(p.join("cfg/credentials.json"), "never-print-this-value").unwrap();
    fs::set_permissions(
        p.join("cfg/credentials.json"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    fs::write(p.join(".env.test"), "synthetic").unwrap();
    fs::create_dir(t.path().join("outside")).unwrap();
    fs::write(t.path().join("outside/ignored.key"), "x").unwrap();
    symlink(t.path().join("outside"), p.join("alias")).unwrap();
    let out = String::from_utf8(success(run(&p, &["inspect-secrets"]))).unwrap();
    assert!(out.contains("cfg/credentials.json") && out.contains(".env.test"));
    assert!(!out.contains("never-print-this-value") && !out.contains("ignored.key"));
    let config: toml::Value = toml::from_str(&out).unwrap();
    assert_eq!(config["files"]["deny_read"].as_array().unwrap().len(), 1);
}

#[test]
fn explain_separates_public_fetch_and_offline_execution_without_running_install() {
    let p = tempfile::tempdir().unwrap();
    fs::write(
        p.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{}}}"#,
    )
    .unwrap();
    let out = success(run(
        p.path(),
        &[
            "explain",
            "--strict-npm",
            "--npm-registry-only",
            "--trial",
            "--",
            "npm",
            "ci",
        ],
    ));
    let output = String::from_utf8(out).unwrap();
    for field in [
        "fetch network: HTTPS registry.npmjs.org:443",
        "command and children network: off",
        "working tree: disposable copy",
        "writable paths in disposable copy (relative): [\".\"]",
    ] {
        assert!(output.contains(field), "{output}");
    }
    assert!(!p.path().join("node_modules").exists());
}

#[test]
fn json_preview_matches_audit_and_changed_policy_stops_the_child() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    let audit = tmp.path().join("audit");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&audit).unwrap();
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o700)).unwrap();
    let audit_path = audit.canonicalize().unwrap();
    let opts = ["--audit-dir", audit_path.to_str().unwrap(), "--offline"];
    let command = [
        "--",
        "/bin/sh",
        "-c",
        "echo ran > receipt",
        "private-argument",
    ];
    let invoke = |args: &[&str]| {
        let all = [args, &opts, &command].concat();
        run(&project, &all)
    };
    let bytes = success(invoke(&["explain", "--json"]));
    let preview: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(preview["schema"], 1);
    assert_eq!(preview["resolved"]["runtime_network"], "off");
    assert_eq!(preview["resolved"]["fetch"], "none");
    assert!(preview["active_runtime_endpoints"].is_null());
    assert!(
        !String::from_utf8(bytes)
            .unwrap()
            .contains("private-argument")
    );
    assert!(!project.join("receipt").exists());
    assert_eq!(fs::read_dir(&audit).unwrap().count(), 0);
    let digest = preview["policy_sha256"].as_str().unwrap();
    assert_eq!(digest.len(), 64);
    success(invoke(&["--expect-policy-sha256", digest]));
    assert!(project.join("receipt").is_file());
    let file = fs::read_dir(&audit)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let policy = fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|e| e["event"] == "policy")
        .unwrap();
    assert_eq!(policy["data"]["resolved"], preview["resolved"]);
    assert_eq!(policy["data"]["policy_sha256"], digest);

    fs::remove_file(project.join("receipt")).unwrap();
    fs::write(project.join(".wicket.toml"), "[files]\ndeny_read=['notes']").unwrap();
    let blocked = invoke(&["--expect-policy-sha256", digest]);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(
        String::from_utf8(blocked.stderr)
            .unwrap()
            .contains("resolved policy changed")
    );
    assert!(!project.join("receipt").exists());

    assert!(!invoke(&["--json"]).status.success());
    assert!(
        !invoke(&["--expect-policy-sha256", "invalid"])
            .status
            .success()
    );
    assert!(!project.join("receipt").exists());
}

#[test]
fn json_preview_distinguishes_registry_fetch_from_lifecycle_network() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{}}}"#,
    )
    .unwrap();
    for (extra, fetch) in [
        (None, "https://registry.npmjs.org"),
        (Some("--offline"), "offline"),
    ] {
        let mut args = vec![
            "explain",
            "--json",
            "--npm-registry-only",
            "--strict-npm",
            "--trial",
            "--",
            "npm",
            "ci",
        ];
        args.extend(extra);
        let preview: serde_json::Value =
            serde_json::from_slice(&success(run(tmp.path(), &args))).unwrap();
        assert_eq!(preview["resolved"]["fetch"], fetch);
        assert_eq!(preview["resolved"]["runtime_network"], "off");
        assert_eq!(preview["resolved"]["trial"], true);
        assert!(
            preview["trace"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s == "CLI: npm-registry-only")
        );
        assert!(!tmp.path().join("node_modules").exists());
    }
}

#[test]
fn regular_ci_streams_preserve_output_order_status_and_file_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    let logs = tmp.path().join("logs");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&logs).unwrap();
    let log = logs.join("output");
    let sibling = logs.join("other");
    fs::write(&sibling, "private").unwrap();
    let out = fs::File::create(&log).unwrap();
    let js = r#"
        const fs = require('node:fs'), assert = require('node:assert/strict');
        for (const fd of [1,2]) assert.ok(fs.fstatSync(fd).isFile());
        for (const path of process.argv.slice(1))
            assert.throws(()=>fs.readFileSync(path), e=>['EACCES','EPERM'].includes(e.code));
        fs.writeSync(1, 'out'); fs.writeSync(2, 'err'); process.exitCode=17;
    "#;
    let status = Command::new(WICKET)
        .current_dir(&project)
        .args(["--offline", "--", "node", "-e", js])
        .arg(&log)
        .arg(&sibling)
        .stdout(out.try_clone().unwrap())
        .stderr(out)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(17));
    assert_eq!(fs::read(log).unwrap(), b"outerr");
}

#[test]
fn doctor_distinguishes_connected_websocket_from_file_reload() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/doctor.py");
    success(
        Command::new("/usr/bin/python3")
            .arg("-IS")
            .arg(script)
            .arg(WICKET)
            .output()
            .unwrap(),
    );
}

#[test]
fn install_preview_and_strict_npm_report_the_same_lock_entry() {
    use serde_json::{Value, json};

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();
    let lock = project.join("package-lock.json");
    let mut fixture: Value =
        serde_json::from_str(include_str!("fixtures/npm-preview.json")).unwrap();
    let entry = "node_modules/alias";
    let mut manifest = fixture["packages"][""].clone();
    manifest["scripts"] = json!({"preinstall":"touch hook-started"});
    fs::write(project.join("package.json"), manifest.to_string()).unwrap();
    let preview = || run(project, &["explain", "--install", "--offline", "--json"]);
    for version in [2, 3] {
        fixture["lockfileVersion"] = version.into();
        fs::write(&lock, fixture.to_string()).unwrap();
        let out: Value = serde_json::from_slice(&success(preview())).unwrap();
        assert_eq!(out["compatibility"]["status"], "inputs_validated");
        assert_eq!(out["compatibility"]["command"], json!(["npm", "ci"]));
        assert_eq!(out["compatibility"]["archives"], 1);
    }
    for (field, value, reason) in [
        (
            "resolved",
            json!("git+https://example.invalid/pkg.git"),
            "git_source",
        ),
        (
            "resolved",
            json!("https://example.invalid/pkg?token=private-fixture"),
            "registry_mismatch",
        ),
        ("link", json!(true), "workspace_link"),
        ("integrity", Value::Null, "missing_sha512"),
        ("integrity", json!("sha512-abc"), "invalid_sha512"),
    ] {
        let mut lockfile = fixture.clone();
        lockfile["packages"][entry][field] = value;
        fs::write(&lock, lockfile.to_string()).unwrap();
        let output = preview();
        assert_eq!(output.status.code(), Some(2));
        let body = String::from_utf8(output.stdout).unwrap();
        assert!(!body.contains("private-fixture"));
        let json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["compatibility"]["status"], "blocked");
        let diagnostic = &json["compatibility"]["diagnostic"];
        assert_eq!(diagnostic["code"], reason);
        assert_eq!(diagnostic["entry"], entry);
        assert_eq!(diagnostic["file"], "package-lock.json");
        let output = run(project, &["--strict-npm", "--offline", "--", "npm", "ci"]);
        assert_eq!(output.status.code(), Some(2));
        let error = String::from_utf8(output.stderr).unwrap();
        for text in [reason, entry, diagnostic["action"].as_str().unwrap()] {
            assert!(error.contains(text), "{error}");
        }
        assert!(!error.contains("private-fixture"));
    }
    assert!(!project.join("hook-started").exists());
    assert!(!project.join("node_modules").exists());
}

#[test]
fn install_discovery_refuses_missing_and_conflicting_locks() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path();
    let blocked = |code| {
        let output = run(project, &["explain", "--install", "--json"]);
        assert_eq!(output.status.code(), Some(2));
        let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(body["compatibility"]["diagnostic"]["code"], code);
    };
    blocked("no_lockfile");
    fs::write(project.join("npm-shrinkwrap.json"), "{}").unwrap();
    blocked("shrinkwrap_precedence");
    fs::write(project.join("yarn.lock"), "").unwrap();
    blocked("ambiguous_lockfiles");
    for args in [
        &["--install"][..],
        &["explain", "--install", "--", "npm", "ci"],
    ] {
        assert_eq!(run(project, args).status.code(), Some(2));
    }
}

#[test]
fn setup_cli_documents_shell_selection_and_rejects_unknown_options() {
    let dir = tempfile::tempdir().unwrap();
    let help = String::from_utf8(success(run(dir.path(), &["setup", "--help"]))).unwrap();
    assert!(help.contains("Usage: wicket setup"));
    assert!(help.contains("bash, zsh, both"));
    for args in [&["setup", "--shell", "fish"][..], &["setup", "unexpected"]] {
        assert_eq!(run(dir.path(), args).status.code(), Some(2));
    }
}

#[test]
fn explicit_read_grants_enable_tools_and_dotenv_names_remain_protected() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    fs::create_dir(&project).unwrap();
    let tool = tmp.path().join("fixture-tool");
    let protected = project.join(".env.local");
    for path in [&tool, &protected] {
        fs::copy("/usr/bin/true", path).unwrap();
    }
    let run = |path: &std::path::Path, grant: bool| {
        let mut cmd = Command::new(WICKET);
        cmd.current_dir(&project);
        if grant {
            cmd.arg("--read").arg(&tool);
        }
        cmd.arg("--").arg(path).output().unwrap()
    };
    assert!(!run(&tool, false).status.success());
    let allowed = run(&tool, true);
    assert!(allowed.status.success(), "{allowed:?}");
    assert!(!run(&protected, false).status.success());
}

// One frame of the decider protocol: a 4-byte big-endian length and JSON.
fn write_frame(stream: &mut std::os::unix::net::UnixStream, message: &serde_json::Value) {
    use std::io::Write;
    let body = serde_json::to_vec(message).unwrap();
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&body).unwrap();
}

fn read_frame(stream: &mut std::os::unix::net::UnixStream) -> Option<serde_json::Value> {
    use std::io::Read;
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

// A descriptor the launcher inherits: the standard library opens its
// sockets to close on exec.
fn inherited(stream: &std::os::unix::net::UnixStream) -> String {
    use std::os::fd::AsRawFd;
    rustix::io::fcntl_setfd(stream, rustix::io::FdFlags::empty()).unwrap();
    stream.as_raw_fd().to_string()
}

#[test]
fn a_decider_on_a_descriptor_refuses_with_its_reason_and_each_decision_is_written() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    let project = tempfile::tempdir().unwrap();
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let (mut events, events_end) = UnixStream::pair().unwrap();
    let decider = thread::spawn(move || {
        let hello = read_frame(&mut ours).unwrap();
        assert_eq!(hello, serde_json::json!({"t": "hello", "proto": 1}));
        write_frame(
            &mut ours,
            &serde_json::json!({"t": "hello", "proto": 1, "connections": true,
                                "deniedDomains": {"blocked.example": "closed for this test"}}),
        );
        let mut asked = Vec::new();
        while let Some(question) = read_frame(&mut ours) {
            asked.push(format!(
                "{} {}:{}",
                question["method"].as_str().unwrap(),
                question["host"].as_str().unwrap(),
                question["port"]
            ));
            write_frame(
                &mut ours,
                &serde_json::json!({"t": "verdict", "id": question["id"], "action": "deny",
                                    "status": 403, "reason": "not on the list for this test"}),
            );
        }
        asked
    });
    let fetch = "/usr/bin/curl -s -m 5 -o /dev/null https://unlisted.example/; \
                 /usr/bin/curl -s -m 5 -o /dev/null https://blocked.example/; true";
    let output = Command::new(WICKET)
        .current_dir(project.path())
        .args(["--decider-fd", &inherited(&theirs)])
        .args(["--events-fd", &inherited(&events_end)])
        .args(["--", "/bin/sh", "-c", fetch])
        .output()
        .unwrap();
    drop((theirs, events_end));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "unlisted.example:443 was refused by the decider: not on the list for this test"
        ),
        "{stderr}"
    );
    // The decider's hello gave the run its deny list: that host was refused
    // without a question.
    assert!(
        stderr.contains("blocked.example:443 is denied: closed for this test"),
        "{stderr}"
    );
    assert_eq!(decider.join().unwrap(), ["CONNECT unlisted.example:443"]);
    // The launcher has ended, and its end of the socket with it, so this
    // reads to the end.
    let mut written = String::new();
    events.read_to_string(&mut written).unwrap();
    let decisions: Vec<serde_json::Value> = written
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let said: Vec<(&str, &str, bool)> = decisions
        .iter()
        .map(|d| {
            (
                d["host"].as_str().unwrap(),
                d["by"].as_str().unwrap(),
                d["allowed"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            ("unlisted.example", "decider", false),
            ("blocked.example", "deny_list", false)
        ],
        "{written}"
    );
}
