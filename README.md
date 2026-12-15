# Wicket

Wicket runs development commands under Seatbelt, the sandbox built into macOS. Use it to install an unfamiliar dependency, run a test suite or a build, or start a dev server without handing the command your whole account. The command and its children get a private home directory, a clean environment, and access to the project you select. Outbound networking starts off.

```sh
wicket --npm-registry-only -- npm install
wicket --offline -- npm test
```

The first command lets npm and its install scripts reach the public npm registry and nothing else. The second runs the tests with no network at all. For a project with a compatible lockfile, **strict npm mode** can download the pinned archives first and then run every install script offline.

Wicket can also:

- let a command reach the hosts a profile names, through a proxy that refuses every other host by name or asks you about it;
- give a command credentials that never enter the sandbox: the command holds a stand-in, and the proxy writes the real value into requests to the credential's own hosts;
- sign in to PostgreSQL and Redis for the command, and sign its AWS requests with keys it never sees;
- hand a dev server its listening socket, so nothing else in the sandbox can listen;
- run native toolchains: Apple's compilers and SDK, Cargo, Swift, Gradle, Maven and Android builds;
- learn what a command reaches and suggest a profile for it, and take profiles from a file, a descriptor or an organization's URL;
- decide hosts and requests while a command runs, by a program of yours that speaks sandbox-runtime's decider protocol, or by code in your own Rust program.

## Contents

- [Install and verify](#install-and-verify)
- [How the settings fit together](#how-the-settings-fit-together)
- [Run a command](#run-a-command)
- [Try an install without changing the checkout](#try-an-install-without-changing-the-checkout)
- [Use it from your shell](#use-it-from-your-shell)
- [Project permissions](#project-permissions)
- [Local servers and ports](#local-servers-and-ports)
- [Hosts on the internet](#hosts-on-the-internet)
- [Profiles from elsewhere](#profiles-from-elsewhere)
- [Learn what a command needs](#learn-what-a-command-needs)
- [Use it from a program](#use-it-from-a-program)
- [Compilers and SDKs](#compilers-and-sdks)
- [JVM builds](#jvm-builds)
- [Diagnostics and CI](#diagnostics-and-ci)
- [Security boundaries and platform support](#security-boundaries-and-platform-support)
- [Development](#development)

## Install and verify

On macOS, install the universal Apple Silicon and Intel binary from Techery's Homebrew tap:

```sh
brew install techery/formulae/wicket
wicket --check
```

If Homebrew asks you to trust the formula, run `brew trust --formula techery/formulae/wicket` and repeat the install. To update, run `brew update` and `brew upgrade wicket`.

To build from source, you need macOS with `/usr/bin/sandbox-exec`, Rust 1.85 or newer, and the Apple Command Line Tools:

```sh
git clone https://github.com/techery/wicket.git
cd wicket
cargo install --locked --path . --root "$HOME/.local"
"$HOME/.local/bin/wicket" --check
```

Then add `~/.local/bin` to your `PATH`. The check creates disposable files and verifies that a process can write to its project and cannot read a file outside it.

Run Wicket from inside the project you want to protect. The project is the current directory, unless `--project DIR` names another one or your account's settings list a directory above it under `[projects]`. A project cannot be your home directory or a directory above it, and cannot contain the Wicket executable, which a command could otherwise replace.

## How the settings fit together

Wicket reads three kinds of settings files, and each holds only its own keys: a project file with one of the account's keys does not parse.

| File | Written by | Holds |
| --- | --- | --- |
| `.wicket.toml` in the project | the project, committed with it | restrictions, such as files to hide, writes to limit and a network to close, and requests for more |
| `~/.config/wicket/config.toml` | you, for your account | standing options under `[sandbox]`, rules for commands, the network layout under `[network]`, where credentials come from, and shell wrapping |
| `~/.config/wicket/policies/NAME.toml` | you, for your account | a **profile**: the ports, hosts, credentials and services that one kind of run may use, selected with `--policy NAME` |

A profile can also come from a file or a URL: see [profiles from elsewhere](#profiles-from-elsewhere). A project can narrow its own access freely. To get more, it writes a **request**. Wicket runs a request only when the profile selected for the run covers it, or once you approve its digest from outside the checkout with `wicket approve`; until then the run stops and says why. Profiles can be signed, and `--require-signed-policy` refuses a run whose profile has no verified signer.

The process that applies all of this is the **launcher**. It stays outside the sandbox, holds the credentials, runs the proxy and the services, and starts the programs your settings name. `wicket explain -- COMMAND` shows what applies to a command and why. The [configuration guide](docs/agent-guide.md) covers requests, signed profiles and where each rule belongs; a coding agent can print the guide for the installed version with `wicket guide`.

## Run a command

The command starts with a fresh environment: a private `HOME` and `TMPDIR`, the sandbox `PATH`, and `LANG`. Programs built on Apple's Foundation, the Swift toolchain among them, are pointed at the same two directories: `CFFIXED_USER_HOME` names the private home, and the account's own temporary and cache directories under `/var/folders` are not disclosed. `TERM`, `COLORTERM`, `NO_COLOR`, `FORCE_COLOR` and `CI` are forwarded when set. Forward anything else by name, or set a value directly:

```sh
NODE_ENV=production wicket --offline --env NODE_ENV --env LOG_LEVEL=debug -- npm run build
```

Every forwarded variable is readable by the command and its children, so forward a credential only when the command needs its value, or let the proxy hold it (see [hosts on the internet](#hosts-on-the-internet)). `HOME`, `CFFIXED_USER_HOME`, `TMPDIR`, `PATH`, `WICKET_*` and `DYLD_*` cannot be forwarded.

Wicket discovers Node and npm from active **mise** and **nvm** installations, with a fallback to the global mise Node installation. For another layout or a different language, pass an installation prefix containing `bin/`, for example `wicket --toolchain /absolute/path/to/sdk -- my-tool --version`. The entire explicit prefix becomes readable. A Homebrew prefix is the exception: `--toolchain "$(brew --prefix)"` grants the installed software (`bin`, `Cellar`, `opt`, `lib` and similar) and the CA bundles, and leaves service configuration and data under `etc` and `var` unreadable. System tools such as `/bin/sh` work without a Node installation. `/usr/bin/git` and the other Apple developer shims need `--apple-clt` (see [compilers and SDKs](#compilers-and-sdks)).

## Try an install without changing the checkout

```sh
wicket explain --install
wicket --trial --strict-npm --npm-registry-only -- npm ci
```

The preview selects the installer from the lockfile and checks its inputs without running it. The trial installs into a disposable copy, prints the changed paths, and returns the command's exit status. To install the same public archives into your actual project afterward:

```sh
wicket --strict-npm --offline -- npm ci
```

| Install mode | Fetch phase | Access for the installer and its children |
| --- | --- | --- |
| `--npm-registry-only -- npm install` | npm fetches through a local broker limited to HTTPS at `registry.npmjs.org:443`: reads, plus the audit endpoints. Publishing and login go through `--network`. | The same registry remains reachable during scripts. |
| `--strict-npm --npm-registry-only -- npm ci` | Wicket prepares SHA-512-pinned public tarballs from npm lockfile v2/v3. Bundled dependencies come from their parent's tarball. | Offline, with a private npm cache. |
| `--pnpm-cache --npm-registry-only -- pnpm install` | Wicket prepares a public store for standalone pnpm 12 from mise and a supported v9 lockfile. | Offline, with an independent copy of the store. |
| `--yarn-cache --npm-registry-only -- yarn install` | Wicket prepares public npm packages for Yarn 4 from a local Corepack installation and checks the locked ZIP digests. | Offline, with a private cache and an immutable install. |

On APFS, Wicket uses copy-on-write clones where available, and each project can modify its copy independently. A cold cache requires an approved fetch. Use `wicket cache info` to inspect the shared caches and `wicket cache prune` to clear them. Strict npm expects a registry-backed lockfile at the project root. Git dependencies, local workspace links, and npm shrinkwrap are unsupported in that mode.

A private npm registry is named in a profile of its own, with the scopes it serves and, optionally, its certificate authority (`ca_file`) and the variable that holds its token:

```toml
# ~/.config/wicket/policies/corp_npm.toml
[npm_registry]
base_url = "https://npm.corp.example/repository/npm"
scopes = ["@corp"]
token_env = "CORP_NPM_TOKEN"            # read outside the sandbox
```

`wicket --policy corp_npm -- npm ci` then installs in strict npm mode: the launcher fetches the locked archives with the token and verifies each one, and npm runs offline. A registry profile grants the command no network of its own.

## Use it from your shell

```sh
wicket setup                 # Bash and Zsh
# Or select one shell:
wicket setup --shell zsh
```

Open a new interactive terminal and run `command -v npm`. With the default setup it resolves to `~/.local/share/wicket/shims/npm`. Fresh setups wrap `node`, `npm`, and `npx`. An existing `[shell].wrap` list takes precedence, including an empty list. Re-running setup keeps one managed line per startup file. For symlink-managed dotfiles, run `wicket shell sync` and add `source <(wicket shell init)` yourself in Bash or Zsh.

To make `npm install` work against the public registry in your shell, add this trusted rule to your account's settings:

```toml
# ~/.config/wicket/config.toml
[commands."npm install"]
network = "npm-registry-only"
```

A wrapper takes no Wicket options, so their standing equivalents live in the same file:

```toml
# ~/.config/wicket/config.toml
[sandbox]
pass_env = ["NODE_ENV"]
apple_clt = true                # git, clang and the macOS SDK
toolchains = ["/opt/homebrew"]
git_write = true                # same as --git-write
allow_pty = true                # same as --allow-pty
allow_local_binding = true      # same as --allow-local-binding
allow_apple_events = true       # same as --allow-apple-events
allow_trust_service = true      # same as --allow-trust-service
report_denials = true           # same as --report-denials
live_denials = true             # same as --live-denials
```

These apply to every Wicket run for the account, and a project file cannot set them. `~/.config`, `~/.config/wicket` and the files inside may be symlinks into a dotfiles checkout. Wicket refuses to run a project that contains the resolved settings.

To turn off automatic wrapping, set `wrap = []` in the existing `[shell]` section and run `wicket shell sync`. To remove shell initialization as well, delete the lines marked `# wicket setup` from your startup files. In IDE tasks and CI, invoke the installed Wicket executable explicitly and pass the command as an argument array.

## Project permissions

Commit a `.wicket.toml` to restrict what the project's commands may do. For example, these rules hide a credentials file and allow the build to write only under `dist`:

```toml
# .wicket.toml
[files]
deny_read = ["credentials.json"]

[commands."npm run build"]
network = "off"
write_only = ["dist"]
```

Paths are relative to the file defining the rule. Add the output directories your build actually uses. `deny_read` and `deny_write` also take patterns, for files that have a kind of name and no fixed place:

```toml
# .wicket.toml
[files]
deny_read = ["**/*.pem", "config/secrets/*.json"]
deny_write = ["migrations/**"]
```

In a pattern, `*` stands for any run of characters inside one name, `?` for one character, `[a-c]` or `[!a-c]` for one of a set, and `**` alone between slashes for any number of directories; at the end, `**` is everything inside. Letters match in either case, and a pattern holds ASCII letters, digits, spaces and `._-+@,=~%#()!$&;:`. What a pattern matches is denied with everything under it, and a file of that name cannot be created. A directory that the pattern names on the way to a match, such as `config` and `config/secrets` above, cannot be renamed or removed. A trial run's copy leaves out the files that a `deny_read` pattern matches.

A project's command rules also apply when the tool is started by path, such as `/bin/sh` or `./node_modules/.bin/vite`. The account's rules, which can grant access, match the bare command name only. Use `wicket explain -- npm run build` to see which rules apply.

## Local servers and ports

For a local backend, create a profile with the endpoints your application needs:

```toml
# ~/.config/wicket/policies/dev.toml
listen_local = [5173]
connect_local = [5432]
```

```sh
wicket --policy dev -- npm run dev
```

This profile lets a Node server listen on IPv4 loopback port 5173 and connect to a local database on port 5432. Wicket opens the port itself and hands the listening socket to the command, so nothing in the sandbox can listen anywhere else. Node takes the socket without any setup, also when the server is started by npm, by a framework's command line that forks it (`next dev`), or by a watcher. Other servers need an option that accepts a ready socket, as shown in [a port chosen for the run](#a-port-chosen-for-the-run).

### Any local port

Where a fixed list of ports is too narrow, one switch opens local ports as a whole:

```sh
wicket --offline --allow-local-binding --toolchain "$PYTHON_PREFIX" -- python3 -m http.server 8000
```

Here `PYTHON_PREFIX` is your Python installation, the directory that holds `bin/python3`; `python3 -c 'import sys; print(sys.base_prefix)'` prints it.

The command may then listen on any local port and connect to any port of this machine's loopback: a JVM, Go, Python or .NET server, a debugger, a test that starts its own server. Three things come with it. Seatbelt can name a port and not an address, so a server that binds every interface, as many do by default, can be reached from the network your Mac is on. The command can reach whatever else listens on loopback, a local database without a password included. And it can read the list of network interfaces. The same switch is `local_binding = true` in a profile and `allow_local_binding = true` under `[sandbox]`, and a project may ask for it in a request. Prefer `listen_local` and `connect_local` where the server can use them.

### A port chosen for the run

For a dev server reached from a browser on the Mac, let Wicket choose a free loopback port for each run:

```toml
# ~/.config/wicket/policies/web.toml
listen_ephemeral = true
```

With exactly one listener, Wicket exports its open descriptor as `WICKET_LISTEN_FD`. For example, with a prepared Python environment and `PYTHON_PREFIX` as above:

```sh
wicket --policy web --toolchain "$PYTHON_PREFIX" -- sh -c \
  'exec .venv/bin/python -m uvicorn app:app --fd "$WICKET_LISTEN_FD"'
```

The port is in `WICKET_EPHEMERAL_PORT`. A test client inside the same run also needs `connect_ephemeral = true` to call it. With several listeners, select the port-specific `WICKET_LISTEN_FD_<port>`. Each intermediate process must pass the descriptor to its child. Node does that by itself; a launcher of another kind may close it, and the server then reports that the socket did not reach it. A server that cannot take a ready socket at all needs [`--allow-local-binding`](#any-local-port). See the [verified workloads and setup](tests/README.md#local-development-toolchains).

### Unix sockets between the processes of one run

A worker, database or API that supports Unix sockets can communicate with other processes of the **same run**. Create a profile containing:

```toml
# ~/.config/wicket/policies/workers.toml
private_ipc = true
```

Wicket sets `WICKET_IPC_DIR` to a new directory within its private scratch space and removes it at the end of the run. Configure both ends to use a socket there. For example, an integration-test script can launch Valkey with `--port 0 --unixsocket "$WICKET_IPC_DIR/cache.sock"` and run `valkey-cli -s "$WICKET_IPC_DIR/cache.sock"`. This profile alone grants no TCP or UDP endpoints.

Wicket can also allow a specific Unix socket (`connect_unix`), or expose a fixed remote host and port through a private Unix-socket relay. The application must support the transport. The [configuration guide](docs/agent-guide.md) has examples.

## Hosts on the internet

To let a command reach named hosts, list them in a profile:

```toml
# ~/.config/wicket/policies/api.toml
allow_domains = ["api.example.com", "*.pkg.example.org", "db.example.net:5432"]
```

The command gets no direct network and no DNS. Wicket runs a proxy for the run on a loopback port, points the usual proxy variables at it, and the kernel allows that one port. The proxy resolves each permitted name itself, refuses private addresses, and refuses every other host by name, with the reason on standard error. TLS passes through unopened, unless the profile asks the proxy to act on a host's requests: to keep a credential out of the sandbox, to limit methods or paths, or to write headers.

[Network access and credentials](docs/network.md) covers:

- [the proxy](docs/network.md#named-hosts-and-the-proxy), and the clients that need more than a proxy variable: [JVM programs and Maven](docs/network.md#clients-that-need-more-than-a-proxy-variable), [SSH and Git over SSH](docs/network.md#ssh-and-git-over-ssh), and programs that can only connect;
- [certificates](docs/network.md#certificates), including the macOS trust service, Go, pip and .NET;
- [credentials the command never holds](docs/network.md#opened-hosts-and-credentials), [secrets inside a value](docs/network.md#a-credential-with-a-secret-inside-it) and [headers a profile writes](docs/network.md#headers-a-profile-writes);
- [hosts refused, asked about, or changed while the command runs](docs/network.md#hosts-refused-asked-about-or-changed-while-the-command-runs), with `--ask` and `--control-fd`;
- [a decider of your own](docs/network.md#a-decider-of-your-own) for hosts and requests, and [decisions as events](docs/network.md#decisions-as-events), with `--decider-fd` and `--events-fd`;
- [request rules](docs/network.md#request-rules), [HTTP/2 and gRPC](docs/network.md#http2-and-grpc), and [OAuth tokens](docs/network.md#tokens-issued-while-the-command-runs);
- [company networks](docs/network.md#company-networks), [where credentials come from](docs/network.md#where-credentials-come-from), [databases and caches](docs/network.md#databases-and-caches-without-their-passwords), and [AWS](docs/network.md#requests-signed-with-aws-keys).

## Profiles from elsewhere

A profile need not be written by hand in the account's policy directory. `wicket policy add` brings one in from a file or an `https://` URL, checks it the way a run does, and keeps it there under its name:

```sh
wicket policy add https://policies.corp.example/dev/npm.toml
wicket policy update            # fetch again every profile that came from a source
wicket policy list              # each profile's digest, signer and source
```

The URL is fetched the way the account's `[network]` settings reach hosts, through the company's forward proxy and with its certificate authorities, if the settings name them. A redirect is refused rather than followed. Where the account names a signer under `[policy_trust]`, `npm.toml.sig` beside the profile has to hold that signer's signature, and a profile without a valid one is not written. `wicket policy show`, `check` and `remove` do what they say, and `check FILE` tests a profile before it is published.

For one run, a profile can also come from a file outside the project, or from a descriptor:

```sh
wicket --policy-file ~/team-policies/ci.toml -- npm test
wicket --policy-fd 3 -- npm test 3< ci.toml
```

A profile file is named `NAME.toml`, and the run goes by that name. A file inside the project is refused, because the command could have changed it. Where the account takes signed profiles only, a file needs its signature beside it, and a profile from a descriptor, which has none, is refused. The audit record and `wicket explain --json` say where the profile came from.

## Learn what a command needs

`wicket learn` runs a command once with the network open through the proxy, notes every host it reaches and every file the sandbox refuses it, and suggests a profile:

```sh
wicket learn -- npm ci
wicket learn --save npm_ci -- npm ci     # then: wicket --policy npm_ci -- npm ci
```

A run of `wicket learn -- sh -c 'curl -s https://example.com/ >/dev/null; ls /Users'` ends with:

```text
A profile with the hosts it reached (~/.config/wicket/policies/NAME.toml):

# Suggested by wicket learn for: sh -c curl -s https://example.com/ >/dev/null; ls /Users
allow_domains = [
  "example.com",
]

It was refused reading these, which --read would grant (review each):
  --read /Users
```

The account's `deny_domains` still hold during the run, and files stay as closed as in any other run: only the network is opened, by name, through the proxy. Paths that hold credentials, such as `~/.ssh` and `.env` files, are listed apart and never suggested. Review the suggestion before you keep it: whatever the command did during the run is in it, including what it should not have done.

## Use it from a program

A harness that runs commands for a coding agent, a CI runner or an editor can run them under Wicket and decide while they run what they reach:

- in Rust, with the `wicket` crate: `Sandbox::new("npm").arg("test").decider(harness).status()?`;
- in any language, by starting `wicket` with a socket for a decider (`--decider-fd`), a descriptor for events (`--events-fd`), and descriptors for new lists and for a profile (`--control-fd`, `--policy-fd`).

A decider is asked about each connection to a host that no list names and each request the proxy reads, with its method, path and headers, and answers allow, deny, or show me the body first. It can add headers to a request, and a credential of its own for that one request. What the profile refuses never reaches it, and it never sees the account's credentials. It speaks the decider protocol of sandbox-runtime's `srt-proxy`, so a decider written for that works here. [Use Wicket from a program](docs/library.md) covers both ways, with complete examples in [examples/](examples/).

## Compilers and SDKs

For C, Swift and Cargo builds, `--apple-clt` selects the installed Apple Command Line Tools and the default macOS SDK. It sets `SDKROOT` and `DEVELOPER_DIR`, adds the compiler tools to the command's `PATH`, and grants read access to the CLT `usr` directory and the selected SDK. Network permissions stay independent.

```sh
wicket --offline --apple-clt -- swiftc main.swift -o demo
wicket --offline --apple-clt --toolchain "$(rustc --print sysroot)" \
  --read /private/etc/ssl/openssl.cnf -- cargo test --offline
```

## JVM builds

Gradle and Maven run natively, with their dependencies already on the machine or downloaded through the proxy. [JVM builds](docs/jvm.md) covers Gradle builds in one JVM, Gradle and Maven builds that fetch from Maven Central, forked JUnit tests, and Android builds.

## Diagnostics and CI

| Command or option | What it gives you |
| --- | --- |
| `wicket doctor` | Checks that Seatbelt enforces, that the account's settings and `[network]` load, that every profile loads and verifies, that denial reports can be read, and that the shell wrappers match the settings. |
| `wicket explain --install --json` | The install command and mode, or an actionable diagnostic. An invalid strict npm entry includes its lockfile location. |
| `wicket explain --json -- npm test` | The resolved paths, network settings, forwarded variable names, policy digest, and approval state. CI can require the reviewed digest with `--expect-policy-sha256`. The digest covers the Wicket binary, so review and re-pin it after each upgrade. |
| `--audit-dir DIR --audit-job ID` | Per-run JSONL events in a private directory outside the project, including policy identity and child status. |
| `--trial --trial-json FILE` | A machine-readable filesystem change report for a disposable run. Supply a new filename. |
| `--report-denials` | After the run, the operations the kernel refused, such as `file-read-data /private/etc/passwd (cat)`. Read from the system log, which needs an administrator account. |
| `--live-denials` | The same, each one on a line of its own when it happens (`wicket: denied file-read-data …`), about a second after the fact. What the proxy refuses is always shown at once, with its reason. |
| `wicket doctor vite --port 5173` | Checks HTTP, the Vite WebSocket, and file-change delivery against an already running dev server. Run from its served root. |
| `--events-fd FD` | One JSON line for each connection and request the proxy decides, with what decided it. |
| `wicket inspect-secrets` | Suggests paths to exclude based on filenames, without reading secret values. |

## Security boundaries and platform support

- **Files and credentials.**
  - The project is readable and writable by default. Files named `.env`, `.env.*` and `.envrc` are protected, except the templates `.env.example`, `.env.sample` and `.env.template`.
  - Writes to `.git` and `.wicket.toml` are denied in the project; repositories created in the private scratch space are writable. `.git` stays readable so that Git works, which includes any token stored in a remote URL in `.git/config`.
  - `--git-write` lets Git add, commit, stash, branch, merge and rebase in the project repository and its submodules. Hooks, `config`, `commondir`, `gitdir`, `remotes`, `info/attributes` and object alternates stay read-only, and `.git` itself cannot be renamed.
  - Files that another program runs or trusts later are read-only at any depth of the project: `.vscode/`, `.idea/`, `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/{commands,agents,skills,hooks}/`, `.gitmodules`, `.gitconfig`, `.ripgreprc` and shell startup files.
  - Other project files stay writable, including `package.json` scripts and `node_modules`, so review the changes of an untrusted run or use `--trial`. Add explicit restrictions for other project secrets, including credential-bearing config files.
  - A pre-existing hard link can expose the same contents under another allowed name. Files and sockets you explicitly attach, including stdin/stdout/stderr redirections opened by the parent shell, convey access of their own.
- **Dependencies and networking.** A matching digest establishes that bytes match the lockfile. Package reputation, vulnerability scanning, and revocation require separate controls. An allowed registry or service can still receive data available to the command. `--network` grants general outbound network access unless project policy narrows it. That is the network beyond this machine: whatever listens on loopback stays closed, because that is where databases without passwords, debugging ports and other runs' proxies live. Add `--connect-local PORT` for each local port the command needs, or use a profile. A service of this machine that listens on all interfaces is reachable at the machine's own address. Use `--offline` to explicitly close the network.
- **Who may set what.** A project file can ask for hosts, local ports, plain relays, a credential's hosts, and a profile's services by name. It cannot say how the network is laid out, where a credential comes from, which programs the launcher runs, what a service signs in with, which hosts are refused, who is asked about a host, which headers are written, or how much of a credential is shown: with one of those keys the file does not parse. When a profile grants a project's request, the request's grants replace the profile's, and the account's rules, signatures and certificates stay in force for the hosts that remain.
- **Pseudo-terminals.** `--allow-pty` lets the command allocate terminals of its own, as `expect`, `script` and tmux do. It cannot open a terminal that already exists, and cannot push input into any terminal.
- **Other applications.** A sandboxed command cannot open a file, a URL or an application through Launch Services, and cannot send Apple Events. `--allow-apple-events` allows both, for a tool that ends by opening a browser or a report. What is opened that way is started by the system outside the sandbox, with your account's full access, so the switch removes the boundary for a command that chooses to use it. macOS still asks for your consent before one application may control another.
- **Terminal.** A command started from a terminal can open `/dev/tty` and receives Ctrl-C once, directly from the terminal. Wicket relays `SIGTERM` and signals sent to it with `kill`. A `SIGINT` sent by a long-running process in another terminal session looks like a keypress and is not relayed; use `SIGTERM` there.
- **Scope.** Wicket protects processes launched through it. A user who controls their shell can invoke another binary directly. Signed profiles support managed workflows. Machine-wide enforcement, resource quotas, and complete system-call auditing are outside its scope. Trial mode discards its project copy, while writes to authorized external services and databases can persist.
- **Platform.** Runtime enforcement requires macOS Seatbelt. Linux and Windows have no Wicket enforcement backend. Run `wicket --check` on each target Mac after system upgrades. The [design notes](DESIGN.md) describe the enforcement boundary and the trusted components.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

The repository is a Cargo workspace. Optional services are separate crates under `crates/`, each behind a cargo feature: `postgres`, `redis`, `mongo`, and `websocket` for the egress proxy. All are on by default. To build without them, or with a chosen set:

```sh
cargo build --release --locked --no-default-features
cargo build --release --locked --no-default-features --features postgres,redis
```

`mongo` is a placeholder today. A profile that names a kind this build lacks is refused, with a message that says whether the service is missing from the build or not implemented yet.

[CI](.github/workflows/ci.yml) runs the formatting check, clippy and the tests on macOS, builds without and with each optional feature, checks the dependencies with `cargo deny` against [deny.toml](deny.toml), and runs each fuzz target for 30 seconds. The [fuzz targets](fuzz/) cover the parsers that read what a command, a decider or a server sends; [tests/README.md](tests/README.md#fuzzing) says how to run them.

`lab/` holds a company network in containers: a forward proxy, Git hosting, PostgreSQL, Redis, an object store, a gRPC key-value store, a secrets manager and a reporting API. `cargo test lab_end_to_end -- --ignored` runs the sandbox against it. See [lab/README.md](lab/README.md).

The `wicket` executable is a thin layer over the library in `src/lib.rs`, whose public part is `Sandbox`, `Decide` and the types they take. The integration tests need a regular macOS account that can start Seatbelt, a discoverable Node/npm toolchain, and system Python 3. They exercise real processes, local sockets, and temporary settings. The optional browser test uses Vite and Chromium. See the [test instructions](tests/README.md), [runnable demo](demo/run.py), and [benchmark protocol and measurements](docs/benchmarks/README.md). Every TOML example in this file, [docs/network.md](docs/network.md) and [docs/jvm.md](docs/jvm.md) names its file on its first line, and a unit test loads each one there.

## License

[MIT License](LICENSE)
