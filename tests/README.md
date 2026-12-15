# Running the tests

Run the commands from the repository root on a regular macOS account. The Rust test suite starts real Seatbelt children, a local HTTPS registry, and loopback listeners. It requires system Python 3, the Apple command-line utilities, and Node/npm discoverable through mise or nvm. Temporary settings are separate from the account's real shell configuration.

```sh
cargo test --workspace --locked
cargo build --locked --release
/usr/bin/python3 -IS tests/smoke/test_wicket.py
/usr/bin/python3 -IS tests/smoke/test_registry.py
```

`test_wicket.py` accepts an optional Node installation prefix. The Rust tests use disposable secrets, project trees, and cache fixtures. The separate smoke scripts exercise the release executable under the current account.

One test of the default suite opens an application: a script in a throwaway bundle, started through Launch Services to check `--allow-apple-events`. It shows nothing, and is skipped in a session that cannot open applications. No test shows the `--ask` dialog. Its script is checked with the system's compiler, and a program stands in for the person who answers.

The JVM agent is a jar committed beside its source in `crates/wicket-egress/jvm/`. After changing `ProxyAgent.java`, run `scripts/build-jvm-agent.sh` with a JDK. A test of the default suite fails when the jar records another source than the one beside it.

## Live package-manager tests

The following scripts use the public npm registry and may populate the account's Wicket caches. The pnpm clone check requires an APFS project volume, and the Yarn check requires the version pinned by the fixture in the local Corepack cache.

```sh
/usr/bin/python3 -IS tests/smoke/test_registry.py --live
/usr/bin/python3 -IS tests/smoke/test_npm_cache.py
/usr/bin/python3 -IS tests/smoke/test_pnpm_cache.py
/usr/bin/python3 -IS tests/smoke/test_yarn_cache.py
```

The optional `tests/smoke/test_shell.py` exercises the actual installed executable at `~/.local/bin/wicket` and the account's shims. Run it in a test account with `node`, `npm`, and `npx` wrapped, and trusted `npm install` and `npm ci` command rules allowing `npm-registry-only`. Use ordinary installs for this fixture, which depends on a local tarball. The regular Rust suite already exercises shell setup in temporary homes.

## Vite in a real browser

This test launches `npm run dev` with one granted IPv4 loopback port. An external Chromium process opens the page and waits for the new heading after the test edits the HTML. The test then stops Vite and checks that the port is closed. Set up the test tools on an APFS volume:

```sh
fixture_tools=$(mktemp -d)
npm install --prefix "$fixture_tools" vite@6.4.6 playwright@1.62.1
export PLAYWRIGHT_BROWSERS_PATH="$fixture_tools/browsers"
node "$fixture_tools/node_modules/playwright/cli.js" install chromium --only-shell
WICKET_E2E_VITE_MODULES="$fixture_tools/node_modules" \
WICKET_E2E_PLAYWRIGHT="$fixture_tools/node_modules/playwright" \
cargo test --locked vite_browser_end_to_end -- --ignored --nocapture
```

## Native Gradle and Android

The default suite checks a signed Gradle profile, denial of TCP and UDP traffic,
and protected files on macOS. To compile and run a fresh Java JAR, set the two
variables below to a JDK and an unpacked Gradle distribution. The test uses the
production launcher with an isolated account profile.

```sh
export WICKET_TEST_JDK="$JAVA_HOME"
export WICKET_TEST_GRADLE="$GRADLE_HOME"
cargo test --locked gradle_build_end_to_end -- --ignored --nocapture
```

For the Android lane, set `WICKET_TEST_ANDROID_SDK` to an SDK containing
`platforms/android-37.0` and `build-tools/36.0.0`. Set
`WICKET_TEST_GRADLE_RO_DEP_CACHE` to a prepared Gradle dependency cache
directory containing `modules-2` for AGP 9.5.3 and its macOS build dependencies,
then run the same command. Supply a cache from a successful online
`assembleDebug` of the same fixture. The test starts with fresh projects,
lists the SDK directories, reads the selected package versions, verifies the
debug signature, and checks the APK for the fixture's Activity in its DEX
files and its manifest. Each project's writable Gradle home is disposable.

### Forked JUnit workers

With the JDK and unpacked Gradle variables above set to the tested versions
(OpenJDK 27 and Gradle 9.9.3), provide the matching distribution ZIP and a
Gradle cache containing the test compile and runtime classpaths for JUnit
Jupiter 5.11.4 and Platform Launcher 1.11.4. This includes the compile-only
API Guardian 1.1.2 JAR:

```sh
export WICKET_TEST_GRADLE_ZIP=/path/to/gradle-9.9.3-bin.zip
export WICKET_TEST_JUNIT_CACHE=/path/to/gradle-user-home/caches
cargo test --locked gradle_workers_end_to_end -- --ignored --nocapture
```

The fixture generates a stock wrapper, verifies its local distribution checksum
and runs `./gradlew test` with two forked JVMs. It checks Gradle's reports,
then filters the suite to a deliberately failing test and verifies its exit
status and XML failure. A worker tries a live host TCP listener, a fresh TCP
bind, a live Unix socket in the project, and the project's protected `.env`.
Both listeners remain observable from the fixture outside Wicket.

## Local development toolchains

`devtools_end_to_end` runs each selected workload twice in fresh projects on
macOS: once directly, then through the Wicket launcher with a disposable
account. Both execute a native child probe. The direct control can read a
synthetic dotenv file and an adjacent file, open the adjacent file for writing,
see the fixture's environment token, and connect to a live host TCP listener.
The Wicket run must complete the workload while the kernel denies all three
file operations and the connection, and the token is absent. The parent
also checks the listening socket for unexpected connections.

| Selection | Workload verified on Apple Silicon | Inputs for reproduction |
| --- | --- | --- |
| `cmake` | CMake 4.5 configures and builds C with Apple Clang and runs CTest | CMake installation and Apple Command Line Tools |
| `rust` | Cargo 1.100 runs a build script and a Rust unit test offline | Actual Rust sysroot, CLT, read access to the system LibreSSL config |
| `go` | Go 1.27 runs a module test and a child process | Go installation, pure Go, local toolchain, module proxy off |
| `python` | uv 0.13 creates a venv, installs a local wheel offline and runs Python 3.12 unittest | uv installation and standalone CPython |
| `asgi` | pytest 8.4 drives an actual HTTP request to Uvicorn 0.35 using an inherited loopback listener | CPython and its matching pytest/Uvicorn site-packages; the fixture excludes `.env*` from pytest discovery |
| `ruby` | System Ruby 2.6 runs Minitest and its child | System gem directory, read-only |
| `sqlite` | SQLite 3.54 executes a migration, commits a transaction, and reopens the database | System sqlite3 |
| `node` | npm 11 starts Node 24's test runner and its child | Node installation containing npm |
| `swift` | Swift 6.4 compiles and executes a native macOS program | Apple Command Line Tools |
| `xctest` | SwiftPM builds a package and XCTest executes a macOS unit test | Full Xcode, its developer frameworks and its system preference file, native build system; SwiftPM's nested sandbox is disabled within Wicket |
| `maven` | Maven 3.10, JDK 27 and Surefire run a forked JUnit test offline | An APFS-clonable local Maven repository prepared with the fixture's compiler 3.13.0, Surefire 3.5.2, and JUnit Jupiter 5.11.4 |
| `php` | PHP 8.4 CLI checks syntax and executes a script | PHP CLI installation |
| `fpm` | PHP-FPM serves a FastCGI request through a per-run Unix socket; the PHP handler runs the probe | PHP installation with `sbin/php-fpm`, standalone CPython for the fixture client |
| `valkey` | Valkey 9.2 serves SET and INCRBY through a private Unix socket with TCP disabled | Prefix containing `valkey-server` and `valkey-cli` |

Select a subset on a machine without every toolchain. Missing tools or caches
fail the selected case. The tests themselves never download dependencies.

```sh
WICKET_TEST_STACKS=swift,sqlite,node cargo test --locked devtools_end_to_end -- --ignored --nocapture
```

The fixtures discover executables on PATH or accept installation prefixes via
`WICKET_TEST_CMAKE`, `WICKET_TEST_RUST` (use `rustc --print sysroot` for rustup),
`WICKET_TEST_GO`, `WICKET_TEST_PYTHON`, `WICKET_TEST_UV`, `WICKET_TEST_NODE`,
`WICKET_TEST_JDK`, `WICKET_TEST_MAVEN`, `WICKET_TEST_PHP`, and `WICKET_TEST_VALKEY`.
Set `WICKET_TEST_ASGI_SITE` to a dedicated Python site-packages directory
and `WICKET_TEST_MAVEN_REPO` to a prepared Maven repository for their respective
cases. `WICKET_TEST_XCODE_DEV` defaults to `/Applications/Xcode.app/Contents/Developer`.

The default Rust suite also runs two overlapping signed private-IPC launches.
Each serves HTTP between Python and Node, checks denial of its peer's socket,
a live host Unix socket, a live host TCP port, a fresh TCP bind and a socket bind
in the writable project, then verifies that its scratch socket directory disappears.

## Lab scenarios

`cargo test lab_end_to_end -- --ignored --nocapture` runs the sandbox against
real services in Docker: a forward proxy, Git hosting, PostgreSQL, Redis, an
object store, a gRPC key-value store, a secrets manager and a reporting API on
a network with no route out. The test
starts the lab itself and leaves it running; `python3 lab/lab.py down` removes
it. See [lab/README.md](../lab/README.md) for what each service stands for and
which element of the sandbox each scenario exercises.

The service crates test their protocols against the same servers, without the
sandbox: `cargo test -p wicket-service-postgres -p wicket-service-redis -- --ignored`.

Attempts to get around a rule are kept as tests, next to the rule they try:

- another process or another run using a run's proxy (`other_runs_and_other_users` in `tests/lab.py`, the strangers in the egress fixture of `tests/permissions.py`, and `general_network_access_does_not_include_this_machines_own_ports` in `tests/seatbelt.rs`);
- a project file that carries the account's keys, or defines a service with a credential (`project_requests` in `tests/permissions.py`, and the request tests in `src/permissions.rs`);
- a second request riding on the first one's permission over plain HTTP, also through a forward proxy (`crates/wicket-egress/src/lib.rs`);
- ways of becoming another Redis user, NUL bytes in command names among them (`crates/wicket-service-redis`);
- a process without the run's password at a service's loopback port, the server's real password included (`service_ports` in `tests/lab.py`, the port tests in `crates/wicket-service-postgres/src/tests.rs` and `crates/wicket-service-redis/tests/session.rs`);
- a gRPC method outside a host's rules, and a real value echoed inside a gRPC message or its trailers (`crates/wicket-egress/tests/http2.rs`, `grpc` in `tests/lab.py`);
- a request path that two parsers could read differently (`crates/wicket-egress/src/policy.rs`);
- a refused host that an allow list, an earlier answer or a new list names all the same, and a command that asks about host after host (`crates/wicket-egress/src/lib.rs`, `crates/wicket-egress/src/lists.rs`, `refused_and_asked` and `live_lists` in `tests/lab.py`);
- a file a pattern denies reached by renaming it, hard-linking it, or renaming a directory above it, and a directory name that would end a string in the profile (`patterns_deny_files_by_the_kind_of_name_they_have` in `tests/seatbelt.rs`, `src/glob.rs`);
- a mask that would show a whole credential, a header a profile may not write, and a credential named in a header of a host it does not go to (`crates/wicket-egress/src/shape.rs`, `crates/wicket-egress/src/edits.rs`, `host_decisions` in `tests/permissions.py`);
- the command reading the channel its lists arrive on (`live_lists` in `tests/lab.py`, `host_decisions` in `tests/permissions.py`).

## Fuzzing

The parsers that read what a sandboxed command, a client of a service port or an upstream server sends have fuzz targets in `fuzz/`: the egress proxy's request heads, rules, lists, masks, token answers, header edits, SigV4, streaming substitution and what a decider sends, host rules, the PostgreSQL wire protocol and SCRAM, and Redis framing. Some targets check properties as well as crashes, such as streaming substitution giving the same output however a body is cut. `fuzz/` is a crate with a workspace of its own, built with cargo-fuzz on a nightly toolchain:

```sh
cargo install cargo-fuzz
rustup toolchain install nightly
cargo +nightly fuzz list
cargo +nightly fuzz run egress_substitute -- -max_total_time=60
```

Where `cargo` on PATH is not rustup's proxy, put the nightly toolchain's `bin` first on PATH instead of writing `+nightly`. A failing input lands in `fuzz/artifacts/<target>/`; `cargo +nightly fuzz run <target> <file>` replays it and `cargo +nightly fuzz tmin <target> <file>` shrinks it. The corpus a run builds stays in `fuzz/corpus/<target>/` and is not committed. Each crate opens its private parsers to the targets through a `fuzzing` feature that nothing else enables. CI builds every target and runs each for 30 seconds.
