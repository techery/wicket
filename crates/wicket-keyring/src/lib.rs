//! The credentials a launcher holds for one run.
//!
//! A credential has a source and, for some sources, a lifetime. The source is
//! the launcher's own environment, or a program that asks a secrets manager
//! or a token issuer. Whatever applies a credential holds a [`Credential`]
//! and asks it for the value at the moment of use, so a value that is
//! replaced while the run lasts is picked up without restarting the run.
//!
//! * A value from the environment is fixed for the run.
//! * A program's output is kept for the run, or for its `ttl_seconds`.
//! * AWS keys from a program are renewed before the `Expiration` it prints.
//!
//! A renewal starts on the first use after it is due and runs on its own
//! thread, so a caller is given the current value without waiting. Only a
//! value that has already expired makes a caller wait for its replacement.
//! Programs run outside the sandbox, without a shell, and what they print
//! goes nowhere but to the place the profile applies it.
mod time;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime},
};

const OUTPUT_LIMIT: u64 = 64 * 1024;
const TIME_LIMIT: Duration = Duration::from_secs(30);
/// How soon a failed renewal is tried again.
const RETRY: Duration = Duration::from_secs(30);
/// How long a caller waits for the replacement of an expired value.
const PATIENCE: Duration = Duration::from_secs(35);

/// A program that prints a credential.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// The program and its arguments. Its standard output, without the final
    /// newline, is the value. No shell is involved.
    pub command: Vec<String>,
    /// Seconds a value stays in use before the program is asked again.
    /// Without it the value is kept for the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

impl Program {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.command
                .first()
                .is_some_and(|program| Path::new(program).is_absolute())
                && self.command.len() <= 32
                && self.command.iter().all(|arg| !arg.contains('\0')),
            "a credential's command is a list that starts with the absolute path of a program"
        );
        ensure!(
            self.ttl_seconds
                .is_none_or(|ttl| (1..=86_400).contains(&ttl)),
            "ttl_seconds is between 1 and 86400"
        );
        Ok(())
    }

    /// What the program printed, or why there is nothing. The reason never
    /// includes output.
    pub fn run(&self) -> Result<String, String> {
        let program = self.command.first().ok_or("no command")?;
        let mut child = Command::new(program)
            .args(&self.command[1..])
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("cannot start {program}: {error}"))?;
        let mut output = child.stdout.take().ok_or("no output")?;
        // Read on another thread, so a program that never finishes can be
        // stopped at the time limit.
        let reader = std::thread::spawn(move || {
            let mut text = String::new();
            let read = output
                .by_ref()
                .take(OUTPUT_LIMIT + 1)
                .read_to_string(&mut text);
            read.map(|_| text)
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < TIME_LIMIT => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("no answer within {} seconds", TIME_LIMIT.as_secs()));
                }
            }
        };
        let text = reader
            .join()
            .ok()
            .and_then(Result::ok)
            .ok_or("the output is not text")?;
        if !status.success() {
            return Err(format!("the command failed ({status})"));
        }
        if text.len() as u64 > OUTPUT_LIMIT {
            return Err("the output is too large".into());
        }
        let value = text.strip_suffix('\n').unwrap_or(&text);
        let value = value.strip_suffix('\r').unwrap_or(value);
        if value.is_empty() {
            return Err("the command printed nothing".into());
        }
        Ok(value.to_owned())
    }
}

/// A value and how long it can be used.
pub struct Issued<T> {
    pub value: T,
    /// Ask the source again from this moment on. The value stays usable.
    pub renew: Option<Instant>,
    /// The value is no longer accepted from this moment on.
    pub expires: Option<Instant>,
}

impl<T> Issued<T> {
    /// A value that is good for the whole run.
    pub fn lasting(value: T) -> Self {
        Self {
            value,
            renew: None,
            expires: None,
        }
    }
}

type Fetch<T> = Box<dyn Fn() -> Result<Issued<T>, String> + Send + Sync>;

struct State<T> {
    value: Arc<T>,
    renew: Option<Instant>,
    expires: Option<Instant>,
    renewing: bool,
}

enum Source<T> {
    /// Asked once, then again as its lifetime requires.
    Kept {
        fetch: Fetch<T>,
        state: Mutex<State<T>>,
        renewed: Condvar,
    },
    /// Put together from other credentials on every use.
    Live(Box<dyn Fn() -> Result<T> + Send + Sync>),
}

struct Inner<T> {
    name: String,
    source: Source<T>,
}

/// One credential, wherever it comes from.
pub struct Credential<T>(Arc<Inner<T>>);

impl<T> Clone for Credential<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

fn locked<S>(state: &Mutex<S>) -> MutexGuard<'_, S> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<T: Send + Sync + 'static> Credential<T> {
    /// Ask the source now. A credential that cannot be obtained fails the
    /// launch instead of the first request that needs it.
    pub fn new(
        name: &str,
        fetch: impl Fn() -> Result<Issued<T>, String> + Send + Sync + 'static,
    ) -> Result<Self> {
        let issued = fetch().map_err(|reason| anyhow::anyhow!("credential {name}: {reason}"))?;
        Ok(Self(Arc::new(Inner {
            name: name.to_owned(),
            source: Source::Kept {
                fetch: Box::new(fetch),
                state: Mutex::new(State {
                    value: Arc::new(issued.value),
                    renew: issued.renew,
                    expires: issued.expires,
                    renewing: false,
                }),
                renewed: Condvar::new(),
            },
        })))
    }

    /// A value that does not change.
    pub fn fixed(name: &str, value: T) -> Self {
        Self(Arc::new(Inner {
            name: name.to_owned(),
            source: Source::Kept {
                fetch: Box::new(|| Err("this credential has no source to ask again".into())),
                state: Mutex::new(State {
                    value: Arc::new(value),
                    renew: None,
                    expires: None,
                    renewing: false,
                }),
                renewed: Condvar::new(),
            },
        }))
    }

    /// A value assembled from other credentials each time it is used, so it
    /// is as fresh as its parts.
    pub fn live(name: &str, make: impl Fn() -> Result<T> + Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            name: name.to_owned(),
            source: Source::Live(Box::new(make)),
        }))
    }

    pub fn name(&self) -> &str {
        &self.0.name
    }

    // Ask the source and record the answer. Runs on the caller's thread.
    fn renew(inner: &Inner<T>) {
        let Source::Kept {
            fetch,
            state,
            renewed,
        } = &inner.source
        else {
            return;
        };
        let answer = fetch();
        let mut state = locked(state);
        match answer {
            Ok(issued) => {
                state.value = Arc::new(issued.value);
                state.renew = issued.renew;
                state.expires = issued.expires;
            }
            Err(reason) => {
                eprintln!("wicket: credential {}: not renewed: {reason}", inner.name);
                state.renew = Some(Instant::now() + RETRY);
            }
        }
        state.renewing = false;
        renewed.notify_all();
    }

    /// The value to use now.
    pub fn get(&self) -> Result<Arc<T>> {
        let (state, renewed) = match &self.0.source {
            Source::Live(make) => return make().map(Arc::new),
            Source::Kept { state, renewed, .. } => (state, renewed),
        };
        let now = Instant::now();
        let mut held = locked(state);
        let due = held.renew.is_some_and(|at| at <= now);
        let expired = |held: &State<T>| held.expires.is_some_and(|at| at <= Instant::now());
        if (due || expired(&held)) && !held.renewing {
            held.renewing = true;
            let inner = self.0.clone();
            let spawned = std::thread::Builder::new()
                .name("wicket-credential".into())
                .spawn(move || Self::renew(&inner));
            if spawned.is_err() {
                held.renewing = false;
            }
        }
        // A value that has run out is worth nothing to the caller, so this
        // one waits for the renewal that is under way.
        let deadline = now + PATIENCE;
        while expired(&held) && held.renewing {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            held = renewed
                .wait_timeout(held, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        ensure!(
            !expired(&held),
            "credential {} has expired and could not be renewed",
            self.0.name
        );
        Ok(held.value.clone())
    }
}

/// An AWS key pair, with the session token of a temporary one.
#[derive(Clone, PartialEq, Eq)]
pub struct AwsKeys {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

// What a `credential_process` program prints.
#[derive(Deserialize)]
struct ProcessOutput {
    #[serde(rename = "AccessKeyId")]
    access_key: String,
    #[serde(rename = "SecretAccessKey")]
    secret_key: String,
    #[serde(rename = "SessionToken")]
    session_token: Option<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<String>,
}

// Renew a value this long before it runs out: a fifth of what is left, and
// at most five minutes.
fn margin(lifetime: Duration) -> Duration {
    (lifetime / 5).min(Duration::from_secs(300))
}

fn aws_from(program: &Program) -> Result<Issued<AwsKeys>, String> {
    let output = program.run()?;
    // A parse error would quote the output, which holds the keys.
    let parsed: ProcessOutput = serde_json::from_str(&output)
        .ok()
        .filter(|keys: &ProcessOutput| !keys.access_key.is_empty() && !keys.secret_key.is_empty())
        .ok_or(
            "the command did not print credential_process JSON with AccessKeyId and SecretAccessKey",
        )?;
    let mut issued = Issued::lasting(AwsKeys {
        access_key: parsed.access_key,
        secret_key: parsed.secret_key,
        session_token: parsed.session_token.filter(|token| !token.is_empty()),
    });
    if let Some(text) = parsed.expiration {
        let at =
            time::rfc3339(&text).ok_or("the command printed an Expiration that is not a time")?;
        let left = at
            .duration_since(SystemTime::now())
            .map_err(|_| "the command printed keys that have already expired")?;
        let now = Instant::now();
        issued.expires = Some(now + left);
        issued.renew = Some(now + left - margin(left));
    }
    Ok(issued)
}

/// The credentials of one run, by name.
pub struct Keyring {
    programs: BTreeMap<String, Program>,
    text: Mutex<HashMap<String, Credential<String>>>,
}

impl Keyring {
    /// `programs` maps a credential's name to the program that prints it.
    /// Every other name is the launcher's own environment variable.
    pub fn new(programs: BTreeMap<String, Program>) -> Self {
        Self {
            programs,
            text: Mutex::default(),
        }
    }

    /// A keyring that already holds these values, as fixed credentials. Any
    /// other name still comes from the environment.
    pub fn holding<N: Into<String>, V: Into<String>>(
        values: impl IntoIterator<Item = (N, V)>,
    ) -> Self {
        let keyring = Self::new(BTreeMap::new());
        for (name, value) in values {
            let name = name.into();
            let credential = Credential::fixed(&name, value.into());
            locked(&keyring.text).insert(name, credential);
        }
        keyring
    }

    /// The credential called `name`. Its source is asked now, once, however
    /// many places apply it.
    pub fn text(&self, name: &str) -> Result<Credential<String>> {
        let mut known = locked(&self.text);
        if let Some(credential) = known.get(name) {
            return Ok(credential.clone());
        }
        let credential = match self.programs.get(name) {
            Some(program) => {
                let program = program.clone();
                Credential::new(name, move || {
                    let mut issued = Issued::lasting(program.run()?);
                    issued.renew = program
                        .ttl_seconds
                        .map(|ttl| Instant::now() + Duration::from_secs(ttl));
                    Ok(issued)
                })?
            }
            None => {
                let value = std::env::var(name)
                    .ok()
                    .filter(|value| !value.is_empty())
                    .with_context(|| format!("credential {name} is not set in the environment"))?;
                Credential::fixed(name, value)
            }
        };
        known.insert(name.to_owned(), credential.clone());
        Ok(credential)
    }

    /// AWS keys: what `program` prints in the `credential_process` format,
    /// or else the three standard variables, each from its own source.
    pub fn aws(&self, program: Option<&Program>) -> Result<Credential<AwsKeys>> {
        if let Some(program) = program {
            let program = program.clone();
            return Credential::new("aws", move || aws_from(&program));
        }
        let access_key = self.text("AWS_ACCESS_KEY_ID")?;
        let secret_key = self.text("AWS_SECRET_ACCESS_KEY")?;
        // A long-lived pair has no token.
        let known = self.programs.contains_key("AWS_SESSION_TOKEN")
            || std::env::var("AWS_SESSION_TOKEN").is_ok_and(|token| !token.is_empty());
        let session_token = known.then(|| self.text("AWS_SESSION_TOKEN")).transpose()?;
        Ok(Credential::live("aws", move || {
            Ok(AwsKeys {
                access_key: access_key.get()?.as_ref().clone(),
                secret_key: secret_key.get()?.as_ref().clone(),
                session_token: match &session_token {
                    Some(token) => Some(token.get()?.as_ref().clone()),
                    None => None,
                },
            })
        }))
    }

    /// Names of the credentials this run holds. Variables of these names
    /// stay out of the sandbox unless the launcher sets them itself.
    pub fn names(&self) -> BTreeSet<String> {
        locked(&self.text).keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    fn program(script: &str, ttl_seconds: Option<u64>) -> Program {
        Program {
            command: ["/bin/sh", "-c", script].map(String::from).into(),
            ttl_seconds,
        }
    }

    fn wait_until(what: impl Fn() -> bool) {
        for _ in 0..500 {
            if what() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the condition never held");
    }

    #[test]
    fn a_program_answers_once_and_the_environment_answers_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("asked");
        let keyring = Keyring::new(BTreeMap::from([
            (
                "ISSUED".to_owned(),
                program(
                    &format!("echo asked >> '{}'; printf 'tok en\\n'", log.display()),
                    None,
                ),
            ),
            (
                "FAILING".to_owned(),
                program("echo leaked-detail; exit 3", None),
            ),
            ("SILENT".to_owned(), program("true", None)),
        ]));
        let issued = keyring.text("ISSUED").unwrap();
        assert_eq!(issued.get().unwrap().as_str(), "tok en");
        // The same credential, and the program is not asked again.
        assert_eq!(
            keyring.text("ISSUED").unwrap().get().unwrap().as_str(),
            "tok en"
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "asked\n");
        let failing = format!("{:#}", keyring.text("FAILING").err().unwrap());
        assert!(failing.contains("the command failed") && !failing.contains("leaked-detail"));
        assert!(keyring.text("SILENT").is_err());
        assert_eq!(
            keyring.text("PATH").unwrap().get().unwrap().as_str(),
            std::env::var("PATH").unwrap()
        );
        let missing = keyring.text("WICKET_SURELY_UNSET_VARIABLE").err().unwrap();
        assert!(format!("{missing:#}").contains("is not set in the environment"));
        assert_eq!(keyring.names(), ["ISSUED", "PATH"].map(String::from).into());
    }

    #[test]
    fn a_command_is_an_absolute_program_with_plain_arguments() {
        program("true", Some(60)).validate().unwrap();
        for command in [
            vec![],
            vec!["sh", "-c", "true"],
            vec!["./tool"],
            vec!["/bin/echo", "a\0b"],
        ] {
            let program = Program {
                command: command.into_iter().map(String::from).collect(),
                ttl_seconds: None,
            };
            assert!(program.validate().is_err(), "{:?}", program.command);
        }
        assert!(program("true", Some(0)).validate().is_err());
        assert!(program("true", Some(86_401)).validate().is_err());
    }

    #[test]
    fn a_value_is_renewed_when_due_without_making_its_users_wait() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let credential = Credential::new("TOKEN", move || {
            let n = counter.fetch_add(1, SeqCst) + 1;
            let mut issued = Issued::lasting(format!("value-{n}"));
            issued.renew = Some(Instant::now() + Duration::from_millis(40));
            Ok(issued)
        })
        .unwrap();
        assert_eq!(credential.get().unwrap().as_str(), "value-1");
        assert_eq!(asked.load(SeqCst), 1);
        std::thread::sleep(Duration::from_millis(60));
        // The use that finds the value due still gets it, and starts the
        // renewal that later uses see.
        assert_eq!(credential.get().unwrap().as_str(), "value-1");
        wait_until(|| credential.get().unwrap().as_str() == "value-2");
        assert_eq!(asked.load(SeqCst), 2);
    }

    #[test]
    fn an_expired_value_is_never_handed_out() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let credential = Credential::new("TOKEN", move || {
            let n = counter.fetch_add(1, SeqCst) + 1;
            // The second answer takes a while; the third never comes.
            match n {
                1 => {}
                2 => std::thread::sleep(Duration::from_millis(80)),
                _ => return Err("the issuer is down".into()),
            }
            let mut issued = Issued::lasting(format!("value-{n}"));
            let life = Instant::now() + Duration::from_millis(50);
            (issued.renew, issued.expires) = (Some(life), Some(life));
            Ok(issued)
        })
        .unwrap();
        assert_eq!(credential.get().unwrap().as_str(), "value-1");
        std::thread::sleep(Duration::from_millis(70));
        // Expired: this use waits for the replacement.
        assert_eq!(credential.get().unwrap().as_str(), "value-2");
        std::thread::sleep(Duration::from_millis(70));
        // Expired again, and the source fails: an error, not a stale value.
        let error = credential.get().err().unwrap();
        assert!(format!("{error:#}").contains("has expired and could not be renewed"));
    }

    #[test]
    fn a_failed_renewal_keeps_the_value_that_still_works() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let credential = Credential::new("TOKEN", move || {
            if counter.fetch_add(1, SeqCst) > 0 {
                return Err("the issuer is down".into());
            }
            let mut issued = Issued::lasting("value-1".to_owned());
            issued.renew = Some(Instant::now() + Duration::from_millis(20));
            Ok(issued)
        })
        .unwrap();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(credential.get().unwrap().as_str(), "value-1");
        wait_until(|| asked.load(SeqCst) == 2);
        // Not asked again at once: the next try waits its turn.
        assert_eq!(credential.get().unwrap().as_str(), "value-1");
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(asked.load(SeqCst), 2);
    }

    #[test]
    fn a_program_with_a_lifetime_is_asked_again_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("value");
        std::fs::write(&file, "first\n").unwrap();
        let keyring = Keyring::new(BTreeMap::from([(
            "ROTATING".to_owned(),
            program(&format!("cat '{}'", file.display()), Some(1)),
        )]));
        let credential = keyring.text("ROTATING").unwrap();
        assert_eq!(credential.get().unwrap().as_str(), "first");
        std::fs::write(&file, "second\n").unwrap();
        assert_eq!(credential.get().unwrap().as_str(), "first");
        std::thread::sleep(Duration::from_millis(1100));
        wait_until(|| credential.get().unwrap().as_str() == "second");
    }

    #[test]
    fn aws_keys_come_from_a_program_or_from_the_three_variables() {
        let soon = SystemTime::now() + Duration::from_secs(3600);
        let stamp = time::format_rfc3339(soon);
        let keyring = Keyring::new(BTreeMap::from([
            (
                "AWS_ACCESS_KEY_ID".to_owned(),
                program("echo AKIAPART", None),
            ),
            (
                "AWS_SECRET_ACCESS_KEY".to_owned(),
                program("echo part-secret", None),
            ),
        ]));
        let temporary = program(
            &format!(
                "echo '{{\"Version\":1,\"AccessKeyId\":\"ASIATEMP\",\"SecretAccessKey\":\"s3cr3t\",\
                 \"SessionToken\":\"tok\",\"Expiration\":\"{stamp}\"}}'"
            ),
            None,
        );
        let keys = keyring.aws(Some(&temporary)).unwrap().get().unwrap();
        assert_eq!(
            (
                keys.access_key.as_str(),
                keys.secret_key.as_str(),
                keys.session_token.as_deref()
            ),
            ("ASIATEMP", "s3cr3t", Some("tok"))
        );
        // Without a program: each variable from its own source.
        let parts = keyring.aws(None).unwrap().get().unwrap();
        assert_eq!(
            (parts.access_key.as_str(), parts.secret_key.as_str()),
            ("AKIAPART", "part-secret")
        );
        // Errors never quote what the program printed.
        for output in [
            "echo AKIAREAL s3cr3t".to_owned(),
            "echo '{\"AccessKeyId\":\"AKIAREAL\"}'".to_owned(),
            "echo '{\"AccessKeyId\":\"\",\"SecretAccessKey\":\"s3cr3t\"}'".to_owned(),
            "echo '{\"AccessKeyId\":\"AKIAREAL\",\"SecretAccessKey\":\"s3cr3t\",\
             \"Expiration\":\"2001-01-01T00:00:00Z\"}'"
                .to_owned(),
            "echo s3cr3t; exit 1".to_owned(),
        ] {
            let error = keyring.aws(Some(&program(&output, None))).err().unwrap();
            let error = format!("{error:#}");
            assert!(
                !error.contains("s3cr3t") && !error.contains("AKIAREAL"),
                "{error}"
            );
        }
    }
}
