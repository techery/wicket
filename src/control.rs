//! A channel on which whoever started the run sends new lists of hosts while
//! the command runs: one JSON object on a line, such as
//! `{"allow_domains": ["api.example.com"], "deny_domains": {"x.example.com": "why"}}`.
//! A list that a line names replaces the run's list of that name, and the
//! next connection is held to it. The descriptor is the launcher's alone:
//! the command is started without it.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader, Read},
};

const LINE_LIMIT: u64 = 256 * 1024;

/// One line of the channel.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Update {
    #[serde(default)]
    pub allow_domains: Option<BTreeSet<String>>,
    #[serde(default, deserialize_with = "refused")]
    pub deny_domains: Option<BTreeMap<String, String>>,
}

// A list of names, or names with a reason each.
fn refused<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Names(BTreeSet<String>),
        Reasons(BTreeMap<String, String>),
    }
    Ok(
        Option::<Written>::deserialize(deserializer)?.map(|written| match written {
            Written::Names(names) => names
                .into_iter()
                .map(|name| (name, String::new()))
                .collect(),
            Written::Reasons(reasons) => reasons,
        }),
    )
}

pub fn parse(line: &str) -> Result<Update> {
    let update: Update = serde_json::from_str(line).context("not a list update")?;
    ensure!(
        update.allow_domains.is_some() || update.deny_domains.is_some(),
        "a line names allow_domains, deny_domains or both"
    );
    Ok(update)
}

/// The channel, taken from the descriptor the launcher was started with.
/// Nothing the launcher starts later inherits it.
pub fn open(fd: i32) -> Result<File> {
    take(fd, "--control-fd", Access::Read)
}

/// How a descriptor handed to the launcher is used.
#[derive(Clone, Copy)]
pub enum Access {
    Read,
    Write,
    Both,
}

/// A descriptor the launcher was started with, as a file of its own that
/// closes on exec. The one the launcher was handed does not, so it is closed
/// here, and nothing the launcher starts later inherits it. `option` names
/// the descriptor in messages.
pub fn take(fd: i32, option: &str, access: Access) -> Result<File> {
    ensure!(
        fd >= 3,
        "{option} takes a descriptor from 3 up: 0 to 2 are the command's own streams"
    );
    let (read, write) = match access {
        Access::Read => (true, false),
        Access::Write => (false, true),
        Access::Both => (true, true),
    };
    // Opening the descriptor's entry gives a second descriptor for the same
    // channel, opened here, so it closes on exec.
    let channel = std::fs::OpenOptions::new()
        .read(read)
        .write(write)
        .open(format!("/dev/fd/{fd}"))
        .with_context(|| format!("{option} {fd} is not a descriptor this launcher can use"))?;
    nix::unistd::close(fd).with_context(|| format!("close descriptor {fd}"))?;
    Ok(channel)
}

/// How many event lines may wait for a reader that falls behind. Past that
/// they are dropped, and counted, so that a slow reader slows nothing else.
const EVENTS_WAITING: usize = 4096;
/// How long the lines still waiting at the end of a run may take to write.
const EVENTS_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Writes the proxy's decisions as JSON lines, on a thread of its own.
pub struct EventLines {
    done: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    writer: Option<std::thread::JoinHandle<()>>,
}

// Write all of `data` to a descriptor that does not block, waiting while it
// is full, unless `give_up` says the wait is over.
fn write_patiently(out: &mut File, mut data: &[u8], give_up: &dyn Fn() -> bool) -> bool {
    use std::io::{ErrorKind, Write};
    while !data.is_empty() {
        match out.write(data) {
            Ok(0) => return false,
            Ok(written) => data = &data[written..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock && !give_up() => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    }
    true
}

impl EventLines {
    /// Start writing to `file`. What the proxy is to be given is the first
    /// part.
    pub fn start(mut file: File) -> (wicket_egress::Events, Self) {
        use std::sync::{Arc, Mutex, atomic::AtomicU64, atomic::Ordering::Relaxed, mpsc};
        // The end of the run does not wait on a reader that stopped reading.
        let _ = rustix::fs::fcntl_setfl(&file, rustix::fs::OFlags::NONBLOCK);
        let (sender, lines) = mpsc::sync_channel::<String>(EVENTS_WAITING);
        let done: Arc<Mutex<Option<std::time::Instant>>> = Arc::default();
        let finished = done.clone();
        let writer = std::thread::spawn(move || {
            let over = || {
                finished
                    .lock()
                    .ok()
                    .and_then(|at| *at)
                    .is_some_and(|at| at.elapsed() > EVENTS_GRACE)
            };
            loop {
                match lines.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(line) => {
                        if !write_patiently(&mut file, line.as_bytes(), &over) {
                            return;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if finished.lock().ok().and_then(|at| *at).is_some() {
                            return;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        let dropped = Arc::new(AtomicU64::new(0));
        let (stopped, count) = (done.clone(), dropped.clone());
        let events: wicket_egress::Events = Arc::new(move |event: &wicket_egress::Event| {
            // Nothing is taken once the run is over.
            if stopped.lock().ok().and_then(|at| *at).is_some() {
                return;
            }
            let line = format!("{}\n", event.to_json());
            if sender.try_send(line).is_err() {
                count.fetch_add(1, Relaxed);
            }
        });
        let lines = Self {
            done,
            dropped,
            writer: Some(writer),
        };
        (events, lines)
    }

    /// Write what is waiting, for a moment at most, and stop. Says how many
    /// lines were dropped.
    pub fn finish(mut self) -> u64 {
        if let Ok(mut done) = self.done.lock() {
            *done = Some(std::time::Instant::now());
        }
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Everything on a descriptor the launcher was started with, up to `limit`
/// bytes. The descriptor is closed.
pub fn read_all(fd: i32, option: &str, limit: usize) -> Result<Vec<u8>> {
    let mut file = take(fd, option, Access::Read)?;
    let mut data = Vec::new();
    file.by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("read {option} {fd}"))?;
    ensure!(
        data.len() <= limit,
        "{option} {fd} holds more than {} KiB",
        limit / 1024
    );
    Ok(data)
}

/// Read the channel until it ends, applying each line that parses. A line
/// that does not is reported and changes nothing. The run goes on when the
/// channel ends, under the lists it has.
pub fn watch(
    channel: File,
    apply: impl Fn(&Update) -> Result<()> + Send + 'static,
    report: impl Fn(&str) + Send + 'static,
) {
    std::thread::spawn(move || {
        let mut lines = BufReader::new(channel);
        loop {
            let mut line = String::new();
            match lines.by_ref().take(LINE_LIMIT + 1).read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if line.len() as u64 > LINE_LIMIT {
                // What is left of it would be read as lines of their own.
                report("control: a line over 256 KiB ends the channel; the lists stay as they are");
                return;
            }
            if line.trim().is_empty() {
                continue;
            }
            match parse(&line).and_then(|update| apply(&update).map(|()| update)) {
                Ok(update) => {
                    let count = |size: Option<usize>| match size {
                        Some(size) => size.to_string(),
                        None => "as before".to_owned(),
                    };
                    report(&format!(
                        "control: new lists (allow_domains: {}, deny_domains: {})",
                        count(update.allow_domains.as_ref().map(BTreeSet::len)),
                        count(update.deny_domains.as_ref().map(BTreeMap::len)),
                    ));
                }
                Err(error) => report(&format!(
                    "control: a line was not applied, and the lists stay as they are: {error:#}"
                )),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex, mpsc};

    #[test]
    fn a_line_names_one_list_or_both() {
        let update = parse(r#"{"allow_domains": ["a.example.com", "b.example.com:22"]}"#).unwrap();
        assert_eq!(update.allow_domains.unwrap().len(), 2);
        assert_eq!(update.deny_domains, None);
        let update =
            parse(r#"{"deny_domains": {"x.example.com": "moved"}, "allow_domains": []}"#).unwrap();
        assert_eq!(update.allow_domains, Some(BTreeSet::new()));
        assert_eq!(
            update.deny_domains,
            Some([("x.example.com".to_owned(), "moved".to_owned())].into())
        );
        let update = parse(r#"{"deny_domains": ["x.example.com"]}"#).unwrap();
        assert_eq!(
            update.deny_domains,
            Some([("x.example.com".to_owned(), String::new())].into())
        );
        for bad in [
            "{}",
            "[]",
            "allow a.example.com",
            r#"{"allow_domains": "a.example.com"}"#,
            r#"{"allow_domains": [], "network": "full"}"#,
            r#"{"deny_domains": 1}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn lines_are_applied_in_turn_and_a_bad_one_changes_nothing() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(file, r#"{{"allow_domains": ["a.example.com"]}}"#).unwrap();
        writeln!(file).unwrap();
        writeln!(file, "nonsense").unwrap();
        writeln!(file, r#"{{"allow_domains": ["refused.example.com"]}}"#).unwrap();
        writeln!(file, r#"{{"deny_domains": ["x.example.com"]}}"#).unwrap();
        let applied = Arc::new(Mutex::new(Vec::new()));
        let (seen, reports) = (applied.clone(), mpsc::channel());
        watch(
            file.reopen().unwrap(),
            move |update| {
                let names: Vec<String> = update.allow_domains.iter().flatten().cloned().collect();
                ensure!(names != ["refused.example.com"], "the proxy refused it");
                seen.lock().unwrap().push(names);
                Ok(())
            },
            move |line| reports.0.send(line.to_owned()).unwrap(),
        );
        let said: Vec<String> = reports.1.iter().collect();
        assert_eq!(said.len(), 4, "{said:?}");
        assert_eq!(
            said[0],
            "control: new lists (allow_domains: 1, deny_domains: as before)"
        );
        assert!(said[1].contains("not a list update"), "{}", said[1]);
        assert!(said[2].contains("the proxy refused it"), "{}", said[2]);
        assert_eq!(
            said[3],
            "control: new lists (allow_domains: as before, deny_domains: 1)"
        );
        assert_eq!(
            *applied.lock().unwrap(),
            [vec!["a.example.com".to_owned()], Vec::new()]
        );
    }

    #[test]
    fn the_standard_streams_are_not_a_channel() {
        for fd in [-1, 0, 1, 2] {
            assert!(open(fd).is_err(), "{fd}");
        }
    }
}
