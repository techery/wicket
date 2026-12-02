//! Asking about a host that no list names, while the command waits for its
//! connection. The question goes to a person at this Mac, in a dialog, or to
//! a program the account's settings name. Either way it is put outside the
//! sandbox, by the launcher, and the command has no part in the answer.
use crate::permissions::Ask;
use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use wicket_egress::Answer;

/// How long a person has to answer the dialog.
const DIALOG_SECONDS: u64 = 120;
/// How long a program has. It may be showing a prompt of its own.
const PROGRAM_LIMIT: Duration = Duration::from_secs(150);
const OUTPUT_LIMIT: u64 = 4096;

// The dialog's text is put together from the environment, so nothing the
// command chose is read as script.
const DIALOG: &str = r#"set theHost to system attribute "WICKET_ASK_HOST"
set thePort to system attribute "WICKET_ASK_PORT"
set theCommand to system attribute "WICKET_ASK_COMMAND"
set theProject to system attribute "WICKET_ASK_PROJECT"
set theQuestion to "The sandboxed command " & quote & theCommand & quote & " wants to connect to" & return & return & theHost & ":" & thePort & return & return & "Project: " & theProject & return & "Allow lasts until this command ends."
display dialog theQuestion with title "Wicket" buttons {"Deny", "Allow"} default button "Deny" with icon caution giving up after SECONDS"#;

/// What the question says about the run.
#[derive(Clone)]
pub struct About {
    pub command: String,
    pub project: String,
}

impl About {
    pub fn new(command: &std::ffi::OsStr, project: &Path) -> Self {
        // One line of plain text, short enough for a dialog.
        let plain = |text: String| -> String {
            text.chars().filter(|c| !c.is_control()).take(120).collect()
        };
        Self {
            command: plain(
                Path::new(command)
                    .file_name()
                    .unwrap_or(command)
                    .to_string_lossy()
                    .into_owned(),
            ),
            project: plain(project.display().to_string()),
        }
    }
}

// Whether the program ended well, and what it printed. `None` when it could
// not be started or did not end in time.
fn run(command: &[String], vars: &[(&str, &str)], limit: Duration) -> Option<(bool, String)> {
    let mut child = Command::new(command.first()?)
        .args(&command[1..])
        .envs(vars.iter().copied())
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut output = child.stdout.take()?;
    // Read on another thread, so a program that never ends can be stopped.
    let reader = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = output.by_ref().take(OUTPUT_LIMIT).read_to_end(&mut text);
        String::from_utf8_lossy(&text).into_owned()
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < limit => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    Some((status.success(), reader.join().ok()?))
}

/// What the dialog's result means. Only the button that allows does. Either
/// button ends the script well, so a script that failed showed no dialog:
/// a session without a screen, for one.
fn dialog_answer(ended_well: bool, printed: &str) -> Answer {
    if !ended_well {
        return Answer::Deny(Some("no dialog can be shown in this session".into()));
    }
    let allowed = printed
        .split(',')
        .any(|part| part.trim() == "button returned:Allow")
        && !printed.contains("gave up:true");
    match allowed {
        true => Answer::Allow,
        false => Answer::Deny(None),
    }
}

/// What a program's result means: status 0 allows, and anything else does
/// not, with what it printed as the reason.
fn program_answer(ended_well: bool, printed: &str) -> Answer {
    match ended_well {
        true => Answer::Allow,
        false => Answer::Deny(Some(printed.trim().to_owned()).filter(|why| !why.is_empty())),
    }
}

/// The question as the proxy puts it.
pub fn asker(how: &Ask, about: About) -> wicket_egress::Ask {
    let how = how.clone();
    Arc::new(move |host: &str, port: u16| {
        let port = port.to_string();
        let vars = [
            ("WICKET_ASK_HOST", host),
            ("WICKET_ASK_PORT", port.as_str()),
            ("WICKET_ASK_COMMAND", about.command.as_str()),
            ("WICKET_ASK_PROJECT", about.project.as_str()),
        ];
        match &how {
            Ask::Dialog => {
                let script = DIALOG.replace("SECONDS", &DIALOG_SECONDS.to_string());
                let command = ["/usr/bin/osascript".to_owned(), "-e".to_owned(), script];
                let limit = Duration::from_secs(DIALOG_SECONDS + 15);
                match run(&command, &vars, limit) {
                    Some((ended_well, printed)) => dialog_answer(ended_well, &printed),
                    None => Answer::Deny(Some("the dialog was not answered".into())),
                }
            }
            Ask::Program(command) => match run(command, &vars, PROGRAM_LIMIT) {
                Some((ended_well, printed)) => program_answer(ended_well, &printed),
                None => Answer::Deny(Some("the program that is asked gave no answer".into())),
            },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_allow_button_allows() {
        assert_eq!(
            dialog_answer(true, "button returned:Allow, gave up:false\n"),
            Answer::Allow
        );
        for printed in [
            "button returned:Deny, gave up:false\n",
            // Nobody answered in time.
            "button returned:, gave up:true\n",
            "button returned:Allow, gave up:true\n",
            "",
            "button returned:Allowed",
        ] {
            assert_eq!(
                dialog_answer(true, printed),
                Answer::Deny(None),
                "{printed:?}"
            );
        }
        // No screen to show a dialog on: nothing was answered, and the
        // command is told why.
        for printed in ["", "button returned:Allow, gave up:false\n"] {
            assert_eq!(
                dialog_answer(false, printed),
                Answer::Deny(Some("no dialog can be shown in this session".into()))
            );
        }
    }

    // The script is AppleScript the system compiles, checked here without
    // showing anything.
    #[test]
    fn the_dialog_is_a_script_the_system_accepts() {
        let dir = tempfile::tempdir().unwrap();
        let compiled = Command::new("/usr/bin/osacompile")
            .arg("-o")
            .arg(dir.path().join("dialog.scpt"))
            .args(["-e", &DIALOG.replace("SECONDS", "120")])
            .output()
            .unwrap();
        assert!(compiled.status.success(), "{compiled:?}");
    }

    #[test]
    fn a_program_allows_by_its_status_and_gives_its_reason_in_what_it_prints() {
        let about = About::new(std::ffi::OsStr::new("/usr/local/bin/npm"), Path::new("/p"));
        assert_eq!(about.command, "npm");
        let script = r#"case "$WICKET_ASK_HOST:$WICKET_ASK_PORT:$WICKET_ASK_COMMAND:$WICKET_ASK_PROJECT" in
            yes.example.com:443:npm:/p) exit 0 ;;
            why.example.com:443:npm:/p) echo "ask the platform team"; exit 3 ;;
            *) exit 1 ;;
        esac"#;
        let program =
            |script: &str| Ask::Program(vec!["/bin/sh".into(), "-c".into(), script.into()]);
        let ask = asker(&program(script), about.clone());
        assert_eq!(ask("yes.example.com", 443), Answer::Allow);
        assert_eq!(
            ask("why.example.com", 443),
            Answer::Deny(Some("ask the platform team".into()))
        );
        assert_eq!(ask("yes.example.com", 8443), Answer::Deny(None));
        // A program that cannot be started answers nothing, which is no.
        let missing = asker(&Ask::Program(vec!["/nonexistent/asker".into()]), about);
        assert!(matches!(
            missing("yes.example.com", 443),
            Answer::Deny(Some(_))
        ));
    }

    #[test]
    fn what_the_question_shows_is_one_short_line() {
        let about = About::new(
            std::ffi::OsStr::new("a\nb\u{7}c"),
            Path::new(&format!("/p/{}", "x".repeat(500))),
        );
        assert_eq!(about.command, "abc");
        assert_eq!(about.project.chars().count(), 120);
    }
}
