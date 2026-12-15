//! Run a command in the sandbox from Rust, and decide what it reaches in this
//! process:
//!
//!     cargo run --example sandbox -- api.github.com -- curl -s https://api.github.com/zen
//!
//! The hosts named before `--` may be reached, and requests the proxy reads
//! are allowed when they only read. Each decision is printed as it is made.

#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    use std::collections::BTreeSet;
    use wicket::{Decide, Question, Sandbox, Verdict};

    struct Reads {
        hosts: BTreeSet<String>,
    }

    impl Decide for Reads {
        // Connections to hosts no list names come here too.
        fn connections(&self) -> bool {
            true
        }

        fn decide(&self, question: &Question) -> Verdict {
            if !self.hosts.contains(&question.host) {
                return Verdict::deny(format!("{} is not on this run's list", question.host));
            }
            match question.method.as_str() {
                "CONNECT" | "GET" | "HEAD" | "OPTIONS" => Verdict::allow(),
                _ => Verdict::deny("this run only reads"),
            }
        }
    }

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let split = arguments
        .iter()
        .position(|argument| argument == "--")
        .filter(|at| at + 1 < arguments.len())
        .ok_or_else(|| anyhow::anyhow!("usage: sandbox HOST... -- PROGRAM [ARGS]..."))?;
    let hosts = arguments[..split].iter().cloned().collect();
    let status = Sandbox::new(&arguments[split + 1])
        .args(&arguments[split + 2..])
        .decider(Reads { hosts })
        .on_event(|event| {
            let outcome = if event.allowed { "allowed" } else { "refused" };
            eprintln!(
                "sandbox: {} {}:{}{} {outcome} by {}",
                event.method.as_deref().unwrap_or("connect"),
                event.host,
                event.port,
                event.path.as_deref().unwrap_or(""),
                event.by
            );
        })
        .status()?;
    std::process::exit(status.into())
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("wicket requires macOS");
}
