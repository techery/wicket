//! Report what the kernel refused. Each run tags its Seatbelt denials with a
//! random marker and reads them back from the unified log, so a failing
//! command shows the blocked operation instead of a bare "Operation not
//! permitted". The stream is a diagnostic aid and plays no part in enforcement.
use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Condvar, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

/// Denials with how often each occurred, where a run hands them over.
pub type Seen = Arc<Mutex<Vec<(String, usize)>>>;

struct State {
    lines: Vec<String>,
    done: bool,
    eof: bool,
}

enum Paired {
    Filtering,
    Ready,
    Done,
    Denial(String),
    None,
}

struct Pairer {
    tag: String,
    ready_tag: String,
    done_tag: String,
    pending: Option<String>,
}

impl Pairer {
    fn new(tag: String, ready_tag: String, done_tag: String) -> Self {
        Self {
            tag,
            ready_tag,
            done_tag,
            pending: None,
        }
    }

    // `log stream --style compact` emits the Sandbox event and its custom
    // `(with message "...")` tag on consecutive lines.
    fn feed(&mut self, line: &str) -> Paired {
        if line.starts_with("Filtering the log data") {
            return Paired::Filtering;
        }
        let trimmed = line.trim_end();
        if trimmed == self.ready_tag || trimmed.ends_with(&self.ready_tag) {
            self.pending = None;
            return Paired::Ready;
        }
        if trimmed == self.done_tag || trimmed.ends_with(&self.done_tag) {
            self.pending = None;
            return Paired::Done;
        }
        if trimmed == self.tag || trimmed.ends_with(&self.tag) {
            let event = if trimmed.contains("Sandbox: ") {
                self.pending = None;
                trimmed
                    .strip_suffix(&self.tag)
                    .map(|prefix| prefix.trim_end().to_owned())
            } else {
                self.pending.take()
            };
            return event.map_or(Paired::None, Paired::Denial);
        }
        if trimmed.contains("Sandbox: ") {
            self.pending = Some(trimmed.to_owned());
        }
        Paired::None
    }
}

fn probe(tag: &str) {
    let profile = format!("(version 1)(deny default (with message \"{tag}\"))");
    let _ = Command::new("/usr/bin/sandbox-exec")
        .env_clear()
        .args(["-p", &profile, "/usr/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub struct Monitor {
    pub tag: String,
    done_tag: String,
    stream: Child,
    state: Arc<(Mutex<State>, Condvar)>,
    reader: Option<thread::JoinHandle<()>>,
}

impl Monitor {
    /// `live`: print each distinct denial when the kernel reports it, and
    /// not only the list once the command has ended.
    pub fn start(live: bool) -> Result<Self> {
        let mut seed = [0u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
            .ok()
            .context("random denial marker")?;
        let tag = format!("WICKET_{}_DENY", crate::hex::encode(seed));
        let ready_tag = format!("{tag}_READY");
        let done_tag = format!("{tag}_DONE");
        // Only the kernel (process 0) reports Seatbelt decisions. A sandboxed
        // program cannot forge an entry by logging the marker itself.
        let mut stream = Command::new("/usr/bin/log")
            .env_clear()
            .args(["stream", "--style", "compact", "--predicate"])
            .arg(format!(
                "processID == 0 AND sender == \"Sandbox\" AND (eventMessage ENDSWITH \"{tag}\" OR eventMessage ENDSWITH \"{ready_tag}\" OR eventMessage ENDSWITH \"{done_tag}\")"
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("start /usr/bin/log stream")?;
        let output = stream.stdout.take().context("log stream output")?;
        let state = Arc::new((
            Mutex::new(State {
                lines: Vec::new(),
                done: false,
                eof: false,
            }),
            Condvar::new(),
        ));
        let (filtering_tx, filtering_rx) = mpsc::channel();
        let (live_tx, live_rx) = mpsc::channel();
        let sink = state.clone();
        let mut pairer = Pairer::new(tag.clone(), ready_tag.clone(), done_tag.clone());
        let reader = thread::spawn(move || {
            let mut shown = std::collections::BTreeSet::new();
            let (lock, cvar) = &*sink;
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                match pairer.feed(&line) {
                    Paired::Filtering => {
                        let _ = filtering_tx.send(());
                    }
                    Paired::Ready => {
                        let _ = live_tx.send(());
                    }
                    Paired::Done => {
                        if let Ok(mut guard) = lock.lock() {
                            guard.done = true;
                            cvar.notify_all();
                        }
                    }
                    Paired::Denial(event) => {
                        if live
                            && let Some((program, detail)) =
                                parse(&event).filter(|(_, detail)| !noise(detail))
                        {
                            let entry = format!("{detail} ({program})");
                            if shown.insert(entry.clone()) {
                                eprintln!("wicket: denied {entry}");
                            }
                        }
                        if let Ok(mut guard) = lock.lock() {
                            guard.lines.push(event);
                            cvar.notify_all();
                        }
                    }
                    Paired::None => {}
                }
            }
            if let Ok(mut guard) = lock.lock() {
                guard.eof = true;
                cvar.notify_all();
            }
        });
        // `log stream` prints its header before diagnosticd attaches the kernel
        // stream, so wait until a synthetic probe actually round-trips.
        if filtering_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                probe(&ready_tag);
                match live_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
        }
        Ok(Self {
            tag,
            done_tag,
            stream,
            state,
            reader: Some(reader),
        })
    }

    fn shutdown(&mut self) {
        let _ = self.stream.kill();
        let _ = self.stream.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    /// Stop the stream immediately when only subscription was being checked.
    pub fn stop(mut self) {
        self.shutdown();
    }

    /// Distinct denials with how often each occurred, in first-seen order.
    pub fn finish(mut self) -> Vec<(String, usize)> {
        // Emit a synthetic fence denial and wait until it arrives so buffered
        // denials from the command are flushed before killing `log stream`.
        const MAX_DRAIN: Duration = Duration::from_secs(5);
        const PROBE_INTERVAL: Duration = Duration::from_millis(500);
        const TAIL: Duration = Duration::from_millis(50);

        let deadline = Instant::now() + MAX_DRAIN;
        let state = self.state.clone();
        let (lock, cvar) = &*state;
        loop {
            if let Ok(guard) = lock.lock()
                && (guard.done || guard.eof)
            {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            probe(&self.done_tag);
            let wait = PROBE_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
            if let Ok(guard) = lock.lock() {
                if guard.done || guard.eof || wait.is_zero() {
                    break;
                }
                let _ = cvar.wait_timeout(guard, wait);
            } else {
                break;
            }
        }
        if lock.lock().is_ok_and(|guard| guard.done) {
            thread::sleep(TAIL);
        }
        self.shutdown();
        let lines = lock
            .lock()
            .map(|guard| guard.lines.clone())
            .unwrap_or_default();
        summarize(&lines)
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// "… Sandbox: cat(123) deny(1) file-read-data /etc/passwd"
fn parse(line: &str) -> Option<(String, String)> {
    if line.contains("duplicate report") {
        return None;
    }
    let event = line.split_once("Sandbox: ")?.1;
    let (process, rest) = event.split_once(") deny(")?;
    let detail = rest.split_once(") ")?.1.trim();
    let program = process.rsplit_once('(')?.0;
    Some((program.to_owned(), detail.to_owned()))
}

// Probes every process makes at startup, which no tool depends on.
fn noise(detail: &str) -> bool {
    detail.starts_with("sysctl-read ")
        || detail.contains("/dev/dtracehelper")
        || detail.contains("/dev/autofs_nowait")
        || detail == "file-read-data /dev/tty"
        || detail.contains(".CFUserTextEncoding")
        || detail.contains("com.apple.diagnosticd.filter.plist")
        || detail.contains("mDNSResponder")
        || detail.contains("com.apple.diagnosticd")
        || detail.contains("com.apple.analyticsd")
}

fn summarize(lines: &[String]) -> Vec<(String, usize)> {
    let mut order = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (program, detail) in lines.iter().filter_map(|l| parse(l)) {
        if noise(&detail) {
            continue;
        }
        let entry = format!("{detail} ({program})");
        match seen.get_mut(&entry) {
            Some(count) => *count += 1,
            None => {
                seen.insert(entry.clone(), 1);
                order.push(entry);
            }
        }
    }
    order
        .into_iter()
        .map(|entry| {
            let count = seen[&entry];
            (entry, count)
        })
        .collect()
}

/// The list at the end. With `live` each line was already shown when it
/// happened, so only the count is.
pub fn print(denials: &[(String, usize)], live: bool) {
    const SHOWN: usize = 40;
    if denials.is_empty() {
        eprintln!("wicket: the sandbox denied nothing during this run");
        return;
    }
    if live {
        eprintln!(
            "wicket: the sandbox denied {} operations, each shown above when it happened",
            denials.len()
        );
        return;
    }
    eprintln!("wicket: the sandbox denied {} operations:", denials.len());
    for (entry, count) in denials.iter().take(SHOWN) {
        if *count > 1 {
            eprintln!("  {entry} x{count}");
        } else {
            eprintln!("  {entry}");
        }
    }
    if denials.len() > SHOWN {
        eprintln!("  ... and {} more", denials.len() - SHOWN);
    }
    if denials
        .iter()
        .any(|(entry, _)| entry.starts_with("file-read"))
    {
        eprintln!(
            "wicket: --read PATH grants reading one of these; wicket learn -- PROGRAM ... lists what a command needs"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_kernel_reports_and_drops_startup_probes() {
        let lines: Vec<String> = [
            "2026-12-01 12:23:16.719 E  kernel[0:a] (Sandbox) Sandbox: sh(63106) deny(1) sysctl-read kern.bootargs",
            "WICKET_00_DENY",
            "2026-12-01 12:23:16.720 E  kernel[0:a] (Sandbox) Sandbox: cat(63107) deny(1) file-read-data /private/etc/passwd",
            "2026-12-01 12:23:16.721 E  kernel[0:a] (Sandbox) 2 duplicate reports for Sandbox: cat(63107) deny(1) file-read-data /private/etc/passwd",
            "2026-12-01 12:23:16.722 E  kernel[0:a] (Sandbox) Sandbox: cat(63108) deny(1) file-read-data /private/etc/passwd",
            "2026-12-01 12:23:16.723 E  kernel[0:a] (Sandbox) Sandbox: mkdir(63110) deny(1) file-write-create /p/my dir/.vscode",
            "2026-12-01 12:23:16.724 E  kernel[0:a] (Sandbox) Sandbox: sh(63106) deny(1) file-read-data /dev/dtracehelper",
        ]
        .map(String::from)
        .into();
        assert_eq!(
            summarize(&lines),
            [
                ("file-read-data /private/etc/passwd (cat)".to_owned(), 2),
                ("file-write-create /p/my dir/.vscode (mkdir)".to_owned(), 1),
            ]
        );
    }

    #[test]
    fn pairer_discards_probe_events_and_collects_tagged_denials() {
        let mut pairer = Pairer::new(
            "WICKET_00_DENY".into(),
            "WICKET_00_DENY_READY".into(),
            "WICKET_00_DENY_DONE".into(),
        );
        let stream = [
            "Filtering the log data using \"...\"",
            "Timestamp               Ty Process[PID:TID]",
            "2026-12-15 18:58:58.387 E  kernel[0:1] (Sandbox) Sandbox: sandbox-exec(10) deny(1) process-exec* /usr/bin/true",
            "WICKET_00_DENY_READY",
            "2026-12-15 18:58:58.400 E  kernel[0:1] (Sandbox) Sandbox: cat(11) deny(1) file-read-data /private/etc/passwd",
            "WICKET_00_DENY",
            "2026-12-15 18:58:58.410 E  kernel[0:1] (Sandbox) Sandbox: sandbox-exec(12) deny(1) process-exec* /usr/bin/true",
            "WICKET_00_DENY_DONE",
        ];
        let mut saw_filtering = false;
        let mut saw_ready = false;
        let mut saw_done = false;
        let mut collected = Vec::new();
        for line in stream {
            match pairer.feed(line) {
                Paired::Filtering => saw_filtering = true,
                Paired::Ready => saw_ready = true,
                Paired::Done => saw_done = true,
                Paired::Denial(event) => collected.push(event),
                Paired::None => {}
            }
        }
        assert!(saw_filtering && saw_ready && saw_done);
        assert_eq!(
            summarize(&collected),
            [("file-read-data /private/etc/passwd (cat)".to_owned(), 1)]
        );
    }
}
