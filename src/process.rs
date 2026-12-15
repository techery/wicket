//! Darwin spawn attributes make descriptor inheritance opt-in, even when
//! another program starts wicket with live descriptors for files or sockets.
use anyhow::{Context, Result};
use nix::errno::Errno;
use nix::spawn::{PosixSpawnAttr, PosixSpawnFileActions, PosixSpawnFlags, posix_spawn};
use nix::sys::signal::{SigSet, SigmaskHow, Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use signal_hook::iterator::{SignalsInfo, exfiltrator::WithOrigin};
type Signals = SignalsInfo<WithOrigin>;
use std::ffi::{CString, OsString};
use std::io::{self, IsTerminal};
use std::os::unix::ffi::OsStrExt;

const SANDBOX: &str = "/usr/bin/sandbox-exec";

fn strings(values: impl IntoIterator<Item = OsString>) -> Result<Vec<CString>> {
    values
        .into_iter()
        .map(|s| Ok(CString::new(s.as_bytes())?))
        .collect()
}

/// How the command runs for a program that embeds the launcher. Its
/// signals stay its own: none is caught or relayed, and the command gets a
/// process group of its own, which [`Embedded::stop`] signals.
#[derive(Default)]
pub struct Embedded {
    /// Standard input, output and error for the command, in place of the
    /// program's own.
    pub stdio: [Option<std::os::fd::OwnedFd>; 3],
    /// The command's process id while it runs.
    pub child: std::sync::Arc<std::sync::Mutex<Option<i32>>>,
}

impl Embedded {
    /// Send `signal` to the command and everything it started, if it runs.
    pub fn stop(child: &std::sync::Mutex<Option<i32>>, signal: Signal) -> Result<()> {
        if let Some(pid) = child.lock().ok().and_then(|pid| *pid) {
            match kill(Pid::from_raw(-pid), signal) {
                Ok(()) | Err(Errno::ESRCH) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

pub fn run(args: Vec<OsString>, env: Vec<OsString>) -> Result<u8> {
    run_listeners(args, env, &[], None)
}

pub fn run_listeners(
    args: Vec<OsString>,
    env: Vec<OsString>,
    listeners: &[std::net::TcpListener],
    embedded: Option<&Embedded>,
) -> Result<u8> {
    use std::os::fd::{AsFd, AsRawFd};
    let argv = strings(std::iter::once(SANDBOX.into()).chain(args))?;
    let envp = strings(env)?;
    let mut actions = PosixSpawnFileActions::init()?;
    // Relocate sources above every child destination before emitting dup2s.
    let floor = 3 + listeners.len() as i32;
    let mut sources = Vec::new();
    for fd in 0..=2 {
        match embedded.and_then(|e| e.stdio[fd as usize].as_ref()) {
            Some(stream) => {
                let copy = rustix::io::fcntl_dupfd_cloexec(stream.as_fd(), floor)?;
                actions.add_dup2(copy.as_raw_fd(), fd)?;
                sources.push(copy);
            }
            None => actions.add_dup2(fd, fd)?,
        }
    }
    for (i, l) in listeners.iter().enumerate() {
        let copy = rustix::io::fcntl_dupfd_cloexec(l.as_fd(), floor)?;
        actions.add_dup2(copy.as_raw_fd(), 3 + i as i32)?;
        sources.push(copy);
    }
    let mut flags = PosixSpawnFlags::from_bits_retain(nix::libc::POSIX_SPAWN_CLOEXEC_DEFAULT)
        | PosixSpawnFlags::POSIX_SPAWN_SETSIGMASK
        | PosixSpawnFlags::POSIX_SPAWN_SETSIGDEF;
    let mut attr = PosixSpawnAttr::init()?;
    // Keep interactive commands in the terminal's foreground process group.
    // In headless environments, relay cancellation to the command's group.
    let headless = embedded.is_some()
        || !(io::stdin().is_terminal() || io::stdout().is_terminal() || io::stderr().is_terminal());
    if headless {
        flags |= PosixSpawnFlags::POSIX_SPAWN_SETPGROUP;
        attr.set_pgroup(Pid::from_raw(0))?;
    }
    let watched = [
        Signal::SIGCHLD,
        Signal::SIGINT,
        Signal::SIGTERM,
        Signal::SIGHUP,
        Signal::SIGQUIT,
    ];
    if let Some(embedded) = embedded {
        let mut defaults = SigSet::empty();
        for signal in watched.into_iter().chain([Signal::SIGPIPE]) {
            defaults.add(signal);
        }
        attr.set_sigdefault(&defaults)?;
        attr.set_sigmask(&SigSet::empty())?;
        attr.set_flags(flags)?;
        let child = posix_spawn(SANDBOX, &actions, &attr, &argv, &envp)
            .context("start /usr/bin/sandbox-exec")?;
        drop(sources);
        if let Ok(mut slot) = embedded.child.lock() {
            *slot = Some(child.as_raw());
        }
        let status = wait_quietly(child);
        if let Ok(mut slot) = embedded.child.lock() {
            *slot = None;
        }
        return status;
    }
    let signals = Signals::new(watched.map(|s| s as i32))?;
    let mut events = SigSet::empty();
    for signal in watched {
        events.add(signal);
    }
    let mut defaults = events;
    defaults.add(Signal::SIGPIPE);
    attr.set_sigdefault(&defaults)?;
    attr.set_flags(flags)?;
    with_unblocked_signals(&events, |previous| {
        attr.set_sigmask(previous)?;
        let child = posix_spawn(SANDBOX, &actions, &attr, &argv, &envp)
            .context("start /usr/bin/sandbox-exec")?;
        drop(sources);
        wait_for_child(child, headless, signals)
    })
}

// Signal masks belong to the calling thread. A later launch must inherit the
// caller's original mask, including after a failed spawn.
fn with_unblocked_signals<T>(events: &SigSet, run: impl FnOnce(&SigSet) -> Result<T>) -> Result<T> {
    let previous = events.thread_swap_mask(SigmaskHow::SIG_UNBLOCK)?;
    let result = run(&previous);
    previous
        .thread_set_mask()
        .context("restore launcher signal mask")?;
    result
}

// Wait for the command without touching any signal of the program's.
fn wait_quietly(child: Pid) -> Result<u8> {
    loop {
        match waitpid(child, None) {
            Ok(WaitStatus::Exited(_, status)) => return Ok(status as u8),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as u8),
            Err(Errno::EINTR) | Ok(_) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn wait_for_child(child: Pid, headless: bool, mut signals: Signals) -> Result<u8> {
    let target = if headless {
        Pid::from_raw(-child.as_raw())
    } else {
        child
    };
    let mut notices = signals.forever();
    loop {
        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, status)) => return Ok(status as u8),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as u8),
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(error.into()),
            _ => {}
        }
        let notice = notices.next().context("signal monitor closed")?;
        let signal = Signal::try_from(notice.signal)?;
        let from_terminal = !headless
            && matches!(signal, Signal::SIGINT | Signal::SIGQUIT | Signal::SIGHUP)
            && terminal_delivered(child, notice.process.map(|sender| sender.pid));
        if signal != Signal::SIGCHLD && !from_terminal {
            match kill(target, signal) {
                Ok(()) | Err(Errno::ESRCH) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

// The terminal sends Ctrl-C, Ctrl-\ and hangup to its whole foreground group.
// An interactive child shares the launcher's group, so it has already received
// the signal and a relay would deliver each keypress twice. Darwin does not
// mark these signals: it names whichever process fed the terminal (the
// emulator, tmux, sshd), and that process lives outside the launcher's
// session and is still running. A sender inside the session, or one that has
// already exited (kill(1)), used kill(2), so its signal is relayed. SIGINT from
// a long-lived process in another session is indistinguishable from a keypress
// here and is not relayed; SIGTERM always is.
fn terminal_delivered(child: Pid, sender: Option<nix::libc::pid_t>) -> bool {
    use nix::unistd::{getpgid, getpgrp, getsid, tcgetpgrp};
    let group = getpgrp();
    let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
    let foreground = if stdin.is_terminal() {
        tcgetpgrp(&stdin)
    } else if stdout.is_terminal() {
        tcgetpgrp(&stdout)
    } else {
        tcgetpgrp(&stderr)
    };
    let own = getsid(None).ok();
    let outsider = match sender.filter(|pid| *pid > 0) {
        Some(pid) => getsid(Some(Pid::from_raw(pid))).is_ok_and(|session| Some(session) != own),
        None => true,
    };
    foreground.ok() == Some(group) && getpgid(Some(child)).ok() == Some(group) && outsider
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_the_callers_signal_mask_after_success_and_error() {
        std::thread::spawn(|| {
            let mut watched = SigSet::empty();
            watched.add(Signal::SIGTERM);
            watched.thread_block().unwrap();
            for success in [true, false] {
                let result = with_unblocked_signals(&watched, |previous| {
                    assert!(previous.contains(Signal::SIGTERM));
                    assert!(!SigSet::thread_get_mask()?.contains(Signal::SIGTERM));
                    anyhow::ensure!(success, "test error");
                    Ok(())
                });
                assert_eq!(result.is_ok(), success);
                assert!(SigSet::thread_get_mask().unwrap().contains(Signal::SIGTERM));
            }
        })
        .join()
        .unwrap();
    }
}
