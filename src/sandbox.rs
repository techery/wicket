//! Running a command in the sandbox from a program of your own: the same
//! rules as the `wicket` command, built up like [`std::process::Command`].
//!
//! The account's settings and profiles apply as they do to the command
//! line, and so do its rules about where a profile may come from. The
//! launcher runs in this process: it starts the proxy and the services of
//! the run on threads of its own, and the command under `sandbox-exec`.
//! This process's working directory, signal handlers and standard streams
//! are left alone.
use crate::{
    app::{self, Hooks},
    options::{Options, PolicyText},
    process::Embedded,
};
use anyhow::{Context, Result, ensure};
use nix::sys::signal::Signal;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    os::fd::OwnedFd,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use wicket_egress::{Answer, Controller, Decide, Event};

/// A command to run in the sandbox, and what it may reach.
///
/// ```no_run
/// use wicket::{Decide, Question, Sandbox, Verdict};
///
/// // Reads of GitHub's API, and nothing else that no list names.
/// struct ReadOnlyGitHub;
///
/// impl Decide for ReadOnlyGitHub {
///     fn connections(&self) -> bool {
///         true
///     }
///     fn decide(&self, question: &Question) -> Verdict {
///         match (question.method.as_str(), question.host.as_str()) {
///             ("CONNECT" | "GET" | "HEAD", "api.github.com") => Verdict::allow(),
///             _ => Verdict::deny("only reads of api.github.com"),
///         }
///     }
/// }
///
/// let status = Sandbox::new("npm")
///     .arg("test")
///     .current_dir("/Users/me/src/app")
///     .decider(ReadOnlyGitHub)
///     .on_event(|event| eprintln!("{}", event.to_json()))
///     .status()?;
/// # Ok::<(), anyhow::Error>(())
/// ```
pub struct Sandbox {
    options: Options,
    decider: Option<Arc<dyn Decide>>,
    events: Option<wicket_egress::Events>,
    ask: Option<wicket_egress::Ask>,
    notes: Option<wicket_egress::Report>,
    controlled: bool,
    stdio: [Option<OwnedFd>; 3],
    home: Option<PathBuf>,
}

/// A command that runs in the sandbox.
pub struct Running {
    run: std::thread::JoinHandle<Result<u8>>,
    child: Arc<Mutex<Option<i32>>>,
    controller: Arc<Mutex<Option<Controller>>>,
}

impl Sandbox {
    /// A command that runs `program`: a name found on the sandbox's PATH,
    /// or a path.
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            options: Options {
                command: vec![program.into()],
                ..Options::default()
            },
            decider: None,
            events: None,
            ask: None,
            notes: None,
            controlled: false,
            stdio: [None, None, None],
            home: None,
        }
    }

    /// One more argument, passed as it is, without a shell.
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.options.command.push(arg.into());
        self
    }

    /// More arguments.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.options
            .command
            .extend(args.into_iter().map(Into::into));
        self
    }

    /// The directory the command runs in. Without it, this process's own.
    /// The project is the account's project that holds it, or the
    /// directory itself.
    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.options.directory = Some(dir.into());
        self
    }

    /// The project root for the filesystem rules, as `--project`.
    pub fn project(mut self, dir: impl Into<PathBuf>) -> Self {
        self.options.project = Some(dir.into());
        self
    }

    /// Read-only access to a file or directory outside the project.
    pub fn read(mut self, path: impl Into<PathBuf>) -> Self {
        self.options.read.push(path.into());
        self
    }

    /// A runtime installation to read, with its `bin/` on PATH.
    pub fn toolchain(mut self, prefix: impl Into<PathBuf>) -> Self {
        self.options.toolchain.push(prefix.into());
        self
    }

    /// The Apple Command Line Tools and their macOS SDK.
    pub fn apple_clt(mut self) -> Self {
        self.options.apple_clt = true;
        self
    }

    /// A variable for the command, set to `value`.
    pub fn env(mut self, name: &str, value: impl Into<OsString>) -> Self {
        let mut entry = OsString::from(format!("{name}="));
        entry.push(value.into());
        self.options.env.push(entry);
        self
    }

    /// A variable of this process's environment, passed on where it is set.
    pub fn pass_env(mut self, name: &str) -> Self {
        self.options.env.push(name.into());
        self
    }

    /// Let Git commit in the project's repository.
    pub fn git_write(mut self) -> Self {
        self.options.git_write = true;
        self
    }

    /// Let the command create pseudo-terminals of its own.
    pub fn allow_pty(mut self) -> Self {
        self.options.allow_pty = true;
        self
    }

    /// Let the command listen on any local port and connect to this
    /// machine's own ports.
    pub fn allow_local_binding(mut self) -> Self {
        self.options.allow_local_binding = true;
        self
    }

    /// No network, whatever the account's rules say.
    pub fn offline(mut self) -> Self {
        self.options.offline = true;
        self
    }

    /// The whole network, as `--network`.
    pub fn network(mut self) -> Self {
        self.options.network = true;
        self
    }

    /// One of the account's profiles, by name.
    pub fn policy(mut self, name: &str) -> Self {
        self.options.policy = Some(name.to_owned());
        self
    }

    /// The profile in a file outside the project, as `--policy-file`.
    pub fn policy_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.options.policy_file = Some(path.into());
        self
    }

    /// A profile given as its text, under `name`. An account that takes
    /// signed profiles only refuses it.
    pub fn policy_toml(mut self, name: &str, text: impl Into<String>) -> Self {
        self.options.policy_text = Some(PolicyText {
            name: name.to_owned(),
            data: text.into().into_bytes(),
            source: "the program that embeds wicket".into(),
        });
        self
    }

    /// Fail unless the profile has a verified signer.
    pub fn require_signed_policy(mut self) -> Self {
        self.options.require_signed_policy = true;
        self
    }

    /// Fail unless the resolved policy has this SHA-256, as printed by
    /// [`Sandbox::explain`].
    pub fn expect_policy_sha256(mut self, hex: &str) -> Result<Self> {
        self.options.expect_policy_sha256 = Some(crate::options::policy_digest(hex)?);
        Ok(self)
    }

    /// Write launch and completion records to a private directory.
    pub fn audit_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.options.audit_dir = Some(dir.into());
        self
    }

    /// Decide connections to hosts that no list names, if it wants them,
    /// and each request the proxy reads.
    pub fn decider(mut self, decider: impl Decide + 'static) -> Self {
        self.decider = Some(Arc::new(decider));
        self
    }

    /// Ask `allow` about a host no list names, once per host and port for
    /// the run. A decider that wants connections is asked instead.
    pub fn ask(mut self, allow: impl Fn(&str, u16) -> bool + Send + Sync + 'static) -> Self {
        self.ask = Some(Arc::new(move |host: &str, port: u16| {
            match allow(host, port) {
                true => Answer::Allow,
                false => Answer::Deny(None),
            }
        }));
        self
    }

    /// Let [`Running::set_lists`] give the run its hosts while it runs, as
    /// `--control-fd` does: the run goes through the proxy even when no
    /// list names a host yet.
    pub fn controlled(mut self) -> Self {
        self.controlled = true;
        self
    }

    /// Be told each decision of the proxy's. Called on its threads: it
    /// should return quickly.
    pub fn on_event(mut self, events: impl Fn(&Event) + Send + Sync + 'static) -> Self {
        self.events = Some(Arc::new(events));
        self
    }

    /// Be told what the proxy and the services refused or could not do, in
    /// place of standard error.
    pub fn on_note(mut self, notes: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.notes = Some(Arc::new(notes));
        self
    }

    /// The command's standard input, in place of this process's.
    pub fn stdin(mut self, stream: impl Into<OwnedFd>) -> Self {
        self.stdio[0] = Some(stream.into());
        self
    }

    /// The command's standard output.
    pub fn stdout(mut self, stream: impl Into<OwnedFd>) -> Self {
        self.stdio[1] = Some(stream.into());
        self
    }

    /// The command's standard error.
    pub fn stderr(mut self, stream: impl Into<OwnedFd>) -> Self {
        self.stdio[2] = Some(stream.into());
        self
    }

    /// Use the settings under this home directory in place of the
    /// account's own. For tests.
    #[doc(hidden)]
    pub fn account_home(mut self, home: impl Into<PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    fn home(&self) -> Result<PathBuf> {
        use nix::unistd::{Uid, User};
        ensure!(!Uid::effective().is_root(), "run wicket as a regular user");
        let home = match &self.home {
            Some(home) => home.clone(),
            None => {
                User::from_uid(Uid::current())?
                    .context("cannot resolve account home")?
                    .dir
            }
        };
        crate::policy::canonical(&home)
    }

    fn hooks(&mut self, embedded: Embedded, controller: &Arc<Mutex<Option<Controller>>>) -> Hooks {
        Hooks {
            decider: self.decider.clone(),
            events: self.events.clone(),
            ask: self.ask.clone(),
            controller: Some(controller.clone()),
            controlled: self.controlled,
            preview: None,
            embedded: Some(embedded),
            notes: self.notes.clone(),
            ..Hooks::default()
        }
    }

    /// The policy the command would run under, as `wicket explain --json`
    /// prints it, with its SHA-256 under `policy_sha256`. Nothing is started.
    pub fn explain(self) -> Result<serde_json::Value> {
        let home = self.home()?;
        let preview = Arc::new(Mutex::new(None));
        let mut options = self.options;
        options.json = true;
        let hooks = Hooks {
            decider: self.decider,
            events: self.events,
            ask: self.ask,
            controller: None,
            controlled: self.controlled,
            preview: Some(preview.clone()),
            embedded: Some(Embedded::default()),
            notes: self.notes,
            ..Hooks::default()
        };
        app::launch_with(options, &home, true, hooks)?;
        let taken = preview.lock().ok().and_then(|mut p| p.take());
        taken.context("the policy preview was not produced")
    }

    /// Start the command and return at once.
    pub fn spawn(mut self) -> Result<Running> {
        ensure!(
            !self.options.command.is_empty(),
            "a command is required: Sandbox::new(program)"
        );
        let home = self.home()?;
        let embedded = Embedded {
            stdio: std::mem::take(&mut self.stdio),
            child: Arc::default(),
        };
        let child = embedded.child.clone();
        let controller = Arc::new(Mutex::new(None));
        let hooks = self.hooks(embedded, &controller);
        let options = self.options;
        let run = std::thread::Builder::new()
            .name("wicket-launcher".into())
            .spawn(move || app::launch_with(options, &home, false, hooks))?;
        Ok(Running {
            run,
            child,
            controller,
        })
    }

    /// Run the command and wait for it. The status is the command's exit
    /// status, or 128 and the signal that ended it.
    pub fn status(self) -> Result<u8> {
        self.spawn()?.wait()
    }
}

impl Running {
    /// Replace the run's lists of hosts: one that is not given stays as it
    /// is. Connections made from now on are held to the new lists. Fails
    /// while the proxy has not started, and for a run without one: see
    /// [`Sandbox::controlled`].
    pub fn set_lists(
        &self,
        allow: Option<&BTreeSet<String>>,
        deny: Option<&BTreeMap<String, String>>,
    ) -> Result<()> {
        let controller = self.controller.lock().ok().and_then(|c| c.clone());
        controller
            .context("this run has no proxy whose lists could change")?
            .update(allow, deny)
    }

    /// Ask the command, and everything it started, to end.
    pub fn terminate(&self) -> Result<()> {
        Embedded::stop(&self.child, Signal::SIGTERM)
    }

    /// End the command, and everything it started, at once.
    pub fn kill(&self) -> Result<()> {
        Embedded::stop(&self.child, Signal::SIGKILL)
    }

    /// Whether the command still runs: false before it starts and once the
    /// run is over.
    pub fn is_running(&self) -> bool {
        self.child.lock().is_ok_and(|child| child.is_some())
    }

    /// Wait for the run to end, and return the command's status.
    pub fn wait(self) -> Result<u8> {
        match self.run.join() {
            Ok(result) => result,
            Err(_) => anyhow::bail!("the launcher's thread panicked"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::personal_dir as settings_dir;
    use std::{
        fs,
        io::{Read, Write},
        net::TcpListener,
    };

    // A file for the command's output, and a way to read it afterwards.
    fn output(dir: &std::path::Path) -> (fs::File, PathBuf) {
        let path = dir.join("output.txt");
        (fs::File::create(&path).unwrap(), path)
    }

    fn account() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        let project = root.join("project");
        fs::create_dir_all(settings_dir(&home)).unwrap();
        fs::create_dir(&project).unwrap();
        (dir, home, project)
    }

    #[test]
    fn a_command_runs_in_the_project_and_this_process_keeps_its_directory() {
        let (_dir, home, project) = account();
        let before = std::env::current_dir().unwrap();
        let (writer, written) = output(home.parent().unwrap());
        let status = Sandbox::new("/bin/sh")
            .args(["-c", "pwd; echo made > made.txt; echo $GREETING"])
            .current_dir(&project)
            .env("GREETING", "hello")
            .account_home(&home)
            .stdout(writer)
            .status()
            .unwrap();
        assert_eq!(status, 0);
        let printed = fs::read_to_string(written).unwrap();
        assert_eq!(printed, format!("{}\nhello\n", project.display()));
        assert!(project.join("made.txt").is_file());
        assert_eq!(std::env::current_dir().unwrap(), before);
    }

    #[test]
    fn the_policy_is_explained_without_starting_anything() {
        let (_dir, home, project) = account();
        let preview = Sandbox::new("/usr/bin/true")
            .current_dir(&project)
            .policy_toml("lib", "allow_domains = [\"api.example.com\"]\n")
            .account_home(&home)
            .explain()
            .unwrap();
        assert_eq!(preview["resolved"]["profile"], "lib");
        assert_eq!(
            preview["resolved"]["profile_source"],
            "the program that embeds wicket"
        );
        assert_eq!(preview["policy_sha256"].as_str().unwrap().len(), 64);
        // The digest pins the run.
        let digest = preview["policy_sha256"].as_str().unwrap().to_owned();
        let pinned = Sandbox::new("/usr/bin/true")
            .current_dir(&project)
            .policy_toml("lib", "allow_domains = [\"api.example.com\"]\n")
            .account_home(&home)
            .expect_policy_sha256(&digest)
            .unwrap()
            .status();
        assert_eq!(pinned.unwrap(), 0);
        let changed = Sandbox::new("/usr/bin/true")
            .current_dir(&project)
            .policy_toml("lib", "allow_domains = [\"api.example.org\"]\n")
            .account_home(&home)
            .expect_policy_sha256(&digest)
            .unwrap()
            .status();
        assert!(changed.is_err());
    }

    // A server on this machine's loopback, under a name the account pins to
    // it, that answers every request with its path.
    fn server() -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = std::thread::spawn(move || {
            let mut seen = Vec::new();
            listener.set_nonblocking(false).unwrap();
            for stream in listener.incoming().take(1) {
                let mut stream = stream.unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                seen.push(head.clone());
                let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{path}",
                    path.len()
                );
            }
            seen
        });
        (port, serving)
    }

    struct OnlyReads {
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Decide for OnlyReads {
        fn connections(&self) -> bool {
            true
        }
        fn decide(&self, question: &wicket_egress::Question) -> wicket_egress::Verdict {
            self.asked.lock().unwrap().push(format!(
                "{} {}{}",
                question.method, question.host, question.path
            ));
            match question.method.as_str() {
                "CONNECT" | "GET" => wicket_egress::Verdict::allow(),
                _ => wicket_egress::Verdict::deny("reads only"),
            }
        }
    }

    #[test]
    fn a_decider_of_the_programs_own_judges_the_commands_requests() {
        let (_dir, home, project) = account();
        let (port, serving) = server();
        fs::write(
            settings_dir(&home).join("config.toml"),
            format!("[network.resolve]\n\"lib.example.test\" = \"127.0.0.1:{port}\"\n"),
        )
        .unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen_events = events.clone();
        let (writer, written) = output(home.parent().unwrap());
        let fetch = "/usr/bin/curl -s -m 10 http://lib.example.test/allowed; echo; \
                     /usr/bin/curl -s -m 10 -X POST -o /dev/null -w '%{http_code}' http://lib.example.test/write";
        let status = Sandbox::new("/bin/sh")
            .args(["-c", fetch])
            .current_dir(&project)
            .account_home(&home)
            .decider(OnlyReads {
                asked: asked.clone(),
            })
            .on_event(move |event| seen_events.lock().unwrap().push(event.to_json()))
            .on_note(|_| {})
            .stdout(writer)
            .status()
            .unwrap();
        let printed = fs::read_to_string(written).unwrap();
        assert_eq!(status, 0, "{printed}");
        assert_eq!(printed, "/allowed\n403", "{printed}");
        let seen = serving.join().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("GET /allowed HTTP/1.1"), "{seen:?}");
        let asked = asked.lock().unwrap().clone();
        assert!(
            asked.contains(&"GET lib.example.test/allowed".to_owned()),
            "{asked:?}"
        );
        assert!(
            asked.contains(&"POST lib.example.test/write".to_owned()),
            "{asked:?}"
        );
        let events = events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|e| e["t"] == "request" && e["allowed"] == false && e["by"] == "decider"),
            "{events:?}"
        );
    }

    #[test]
    fn a_running_command_can_be_stopped() {
        let (_dir, home, project) = account();
        let running = Sandbox::new("/bin/sleep")
            .arg("30")
            .current_dir(&project)
            .account_home(&home)
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        while !running.is_running() && started.elapsed().as_secs() < 10 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(running.is_running());
        // A run without a proxy has no lists to change.
        assert!(running.set_lists(Some(&BTreeSet::new()), None).is_err());
        running.terminate().unwrap();
        assert_eq!(running.wait().unwrap(), 128 + Signal::SIGTERM as u8);
        // One that takes lists while it runs has.
        let running = Sandbox::new("/bin/sleep")
            .arg("30")
            .current_dir(&project)
            .account_home(&home)
            .controlled()
            .on_note(|_| {})
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        while !running.is_running() && started.elapsed().as_secs() < 10 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let allow: BTreeSet<String> = ["api.example.com".to_owned()].into();
        running.set_lists(Some(&allow), None).unwrap();
        let wrong: BTreeSet<String> = ["not a host".to_owned()].into();
        assert!(running.set_lists(Some(&wrong), None).is_err());
        running.kill().unwrap();
        assert_eq!(running.wait().unwrap(), 128 + Signal::SIGKILL as u8);
    }
}
