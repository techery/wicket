//! Report what the kernel refused. Each run tags its Seatbelt denials with a
//! random marker and reads them back from the unified log, so a failing
//! command shows the blocked operation instead of a bare "Operation not
//! permitted". The stream is a diagnostic aid and plays no part in enforcement.
use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

/// Denials with how often each occurred, where a run hands them over.
pub type Seen = Arc<Mutex<Vec<(String, usize)>>>;

pub struct Monitor {
    pub tag: String,
    stream: Child,
    lines: Arc<Mutex<Vec<String>>>,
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
        // Only the kernel (process 0) reports Seatbelt decisions. A sandboxed
        // program cannot forge an entry by logging the marker itself.
        let mut stream = Command::new("/usr/bin/log")
            .env_clear()
            .args(["stream", "--style", "compact", "--predicate"])
            .arg(format!(
                "processID == 0 AND sender == \"Sandbox\" AND eventMessage ENDSWITH \"{tag}\""
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("start /usr/bin/log stream")?;
        let output = stream.stdout.take().context("log stream output")?;
        let lines = Arc::new(Mutex::new(Vec::new()));
        let (ready, started) = mpsc::channel();
        let sink = lines.clone();
        let reader = thread::spawn(move || {
            let mut shown = std::collections::BTreeSet::new();
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                // The stream prints this header once it is subscribed.
                if line.starts_with("Filtering the log data") {
                    let _ = ready.send(());
                    continue;
                }
                if live {
                    let entry = parse(&line)
                        .filter(|(_, detail)| !noise(detail))
                        .map(|(program, detail)| format!("{detail} ({program})"));
                    if let Some(entry) = entry.filter(|entry| shown.insert(entry.clone())) {
                        eprintln!("wicket: denied {entry}");
                    }
                }
                if let Ok(mut all) = sink.lock() {
                    all.push(line);
                }
            }
        });
        // Denials before the subscription would be lost; a slow start only
        // delays the command.
        let _ = started.recv_timeout(Duration::from_secs(5));
        Ok(Self {
            tag,
            stream,
            lines,
            reader: Some(reader),
        })
    }

    /// Distinct denials with how often each occurred, in first-seen order.
    pub fn finish(mut self) -> Vec<(String, usize)> {
        // Log delivery trails the event slightly.
        thread::sleep(Duration::from_millis(400));
        let _ = self.stream.kill();
        let _ = self.stream.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let lines = self.lines.lock().map(|l| l.clone()).unwrap_or_default();
        summarize(&lines)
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
}
