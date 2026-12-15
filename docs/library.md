# Use Wicket from a program

A program that starts commands of its own, such as a coding agent's harness, a CI runner or an editor, can run them under Wicket in two ways:

- **In Rust**, through the `wicket` crate: the launcher runs in the program's own process, and the program decides hosts and requests with code of its own.
- **In any language**, by starting the `wicket` command with descriptors: a socket for a decider, a descriptor for events, one for new lists, and one for a profile.

Both apply the account's settings and profiles exactly as the command line does, and the same rules about where a profile may come from.

## In Rust

```toml
[dependencies]
wicket = { git = "https://github.com/techery/wicket" }
```

`Sandbox` is built up like `std::process::Command`:

```rust
use wicket::Sandbox;

let status = Sandbox::new("npm")
    .arg("test")
    .current_dir("/Users/me/src/app")
    .offline()
    .status()?;
```

The command runs with the options the command line has, each as a method: `project`, `read`, `toolchain`, `apple_clt`, `env` and `pass_env`, `git_write`, `allow_pty`, `allow_local_binding`, `offline` and `network`, `policy`, `policy_file` and `policy_toml`, `require_signed_policy`, `expect_policy_sha256` and `audit_dir`. Trials and the install modes are the command line's alone.

### What is the program's own

The launcher runs on a thread of its own, starts the proxy and the services of the run on threads of their own, and the command under `sandbox-exec`. Unlike the `wicket` command, it leaves alone what belongs to the program:

- **The working directory.** The command enters `current_dir` itself; the program's directory does not change. Without `current_dir`, the command runs in the program's.
- **Signals.** Nothing is caught or relayed. The command gets a process group of its own, which `Running::terminate` and `Running::kill` signal, so a Ctrl-C in the program's terminal reaches the program and not the command.
- **Standard streams.** The command inherits the program's, unless `stdin`, `stdout` or `stderr` names a file or a pipe in their place.
- **Messages.** What the proxy and the services refuse goes to standard error, or to the program with `on_note`.

### Deciding hosts and requests

A `Decide` sees what a decider on `--decider-fd` would (see [a decider of your own](network.md#a-decider-of-your-own)), as `Question` values, and answers with a `Verdict`. It is called on a thread of its own and may take its time, for instance to ask the person at the keyboard:

```rust
use wicket::{Allowance, Decide, Question, Sandbox, Verdict};

struct Harness;

impl Decide for Harness {
    // Connections to hosts that no list names come here too.
    fn connections(&self) -> bool {
        true
    }

    fn decide(&self, question: &Question) -> Verdict {
        match (question.method.as_str(), question.host.as_str()) {
            ("CONNECT", "api.github.com") => Verdict::allow(),
            // A token the harness mints for this one request.
            ("GET", "api.github.com") => Verdict::Allow(Allowance {
                credential: Some(mint_token()),
                ..Allowance::default()
            }),
            ("POST", "api.github.com") if question.path.ends_with("/comments") => {
                Verdict::NeedBody { max: 64 * 1024 }
            }
            _ => Verdict::deny("not part of this task"),
        }
    }

    fn decide_body(&self, _: &Question, body: &[u8], _cut: bool) -> Verdict {
        match std::str::from_utf8(body).is_ok_and(|text| !text.contains("BEGIN PRIVATE KEY")) {
            true => Verdict::allow(),
            false => Verdict::deny("the comment holds a key"),
        }
    }
}

let status = Sandbox::new("gh")
    .args(["issue", "comment", "42", "--body", "Fixed in main"])
    .current_dir("/Users/me/src/app")
    .policy("github")
    .decider(Harness)
    .status()?;
```

The decider only narrows: what the profile's lists and rules refuse never reaches it. The request it sees carries stand-ins where the account's credentials go. A credential it gives goes as `Authorization: Bearer` in that one request, and never on plain HTTP. For a plainer question, `ask` takes a closure that is asked once about each host and port that no list names:

```rust
let status = Sandbox::new("cargo")
    .arg("fetch")
    .ask(|host, port| host.ends_with(".crates.io") && port == 443)
    .status()?;
```

### Events, explanations and runs in progress

```rust
use std::collections::BTreeSet;
use wicket::Sandbox;

// What the command would run under, with its SHA-256, without starting it.
let preview = Sandbox::new("npm").arg("test").policy("web").explain()?;
println!("{}", preview["policy_sha256"]);

let running = Sandbox::new("npm")
    .args(["run", "dev"])
    .controlled()
    .on_event(|event| eprintln!("{}", event.to_json()))
    .spawn()?;
let allow: BTreeSet<String> = ["registry.npmjs.org".to_owned()].into();
running.set_lists(Some(&allow), None)?;
// ... later
running.terminate()?;
let status = running.wait()?;
```

`explain` returns what `wicket explain --json` prints, and `expect_policy_sha256` makes a later run fail unless its policy is the same. `on_event` is told every decision of the proxy's, as `--events-fd` writes them; it runs on the proxy's threads and should return quickly. `controlled` lets `set_lists` give the run its hosts while it runs, as `--control-fd` does: such a run goes through the proxy even before any host is listed.

[examples/sandbox.rs](../examples/sandbox.rs) is a complete program: `cargo run --example sandbox -- api.github.com -- curl -s https://api.github.com/zen`.

## In any language

The `wicket` command takes everything a program needs on descriptors it was started with. Each is duplicated and closed before anything else is started, so the command never sees it.

| Option | The program gives | Covered in |
| --- | --- | --- |
| `--decider-fd FD` | one end of a socket pair, on which a decider answers the proxy's questions | [a decider of your own](network.md#a-decider-of-your-own) |
| `--events-fd FD` | the writing end of a pipe, which receives one JSON line per decision | [decisions as events](network.md#decisions-as-events) |
| `--control-fd FD` | the reading end of a pipe, for new lists of hosts while the command runs | [hosts changed while the command runs](network.md#hosts-refused-asked-about-or-changed-while-the-command-runs) |
| `--policy-fd FD` | the reading end of a pipe that holds a profile | [profiles from elsewhere](../README.md#profiles-from-elsewhere) |

The decider protocol is that of sandbox-runtime's `srt-proxy`, version 1, so a decider written for it works with Wicket. In Node, a `'pipe'` entry in `stdio` is already a socket pair; in Python, `socket.socketpair()` gives one, and `subprocess` passes it on with `pass_fds`. [examples/decider.py](../examples/decider.py) is a complete decider in Python: `python3 examples/decider.py api.github.com -- curl -s https://api.github.com/zen`.
