# Configure a project for Wicket

Use this guide when a developer asks you to write a Wicket configuration. Deliver a small change to the project, a separate proposal for permissions that require the account owner's approval, and the results of running each intended command.

## Inspect the project

Read the manifests, lockfiles, workspace definitions, CI jobs and test or server configuration as data. Follow package scripts through their pre- and post-hooks. Record each command's working directory, files it reads and writes, listening ports, outbound destinations and package registry. Ask the owner about unfamiliar services before granting access.

Run `wicket doctor` first. It reports whether Seatbelt enforces on this Mac, whether the account's settings and profiles load, and whether the shell wrappers match the settings, so a failure later is not mistaken for a project problem.

To find the hosts a command reaches, ask the owner before running `wicket learn -- COMMAND`: for that one run the command may reach any host apart from the account's `deny_domains`. It ends with a profile naming the hosts it reached and the files the sandbox refused it. Use that as the draft of a request or a profile for the owner to review, not as the grant itself.

Run `wicket inspect-secrets .` from the project root to identify additional files to protect by name. Review its suggestions before adding them. Wicket already denies access to files named `.env` and `.env.*`, including `.env.test`. Use synthetic values for tests that normally read those files.

Run `wicket explain --install --json` from the package root. Exit status 2 signals a blocked preview. Read `compatibility.diagnostic` for the reason and, when available, the offending file and lockfile entry. On success, use `compatibility.mode_flag` and `compatibility.command` with the fetch policy the owner approves. A valid lockfile can still fail installation if an archive is unavailable or a lifecycle script fails.

## Choose where each rule belongs

**Project restrictions.** Commit a `.wicket.toml` alongside the code it governs. For a package that builds into `dist`, one possible configuration is:

```toml
[files]
deny_read = [".npmrc", "ops/private"]

[commands."npm test"]
network = "off"

[commands."npm run build"]
network = "off"
write_only = ["dist", "node_modules/.vite-temp"]
```

Paths are relative to the configuration file, without symbolic links or `..` components. `deny_read` and `deny_write` also take patterns for files with a kind of name and no fixed place, such as `"**/*.pem"` or `"config/secrets/*.json"`: `*` matches inside one name, `**` alone between slashes matches any number of directories, and what a pattern matches is denied with everything under it. `write_only` takes paths only. Adjust the write directories to match actual outputs such as coverage or snapshots. An empty `write_only` list makes the project read-only. Nested write restrictions intersect. A registry cache mode may need to inspect a project's existing `.npmrc` to verify routing. A denied configuration file can therefore block preparation.

**Trusted command selection.** The account owner can select a profile in `~/.config/wicket/config.toml`. Replace the project path with the absolute physical path on the target machine.

```toml
[projects."/Users/me/work/shop".commands."npm run dev"]
policy = "web_dev"
```

**Trusted profile.** A browser running outside Wicket can reach a Node development server with this `~/.config/wicket/policies/web_dev.toml`:

```toml
listen_local = [5173]
```

Configure the server to bind `127.0.0.1:5173`. Project-level `network = "off"` for this command also closes its profile endpoints. Use a signed profile and `--require-signed-policy` when the organization requires a verified signer.

## Match permissions to the workload

| Workload | Configuration and check |
| --- | --- |
| Strict npm install | For supported npm lockfiles v2/v3, use `--strict-npm --npm-registry-only -- npm ci`. Wicket prepares SHA-512-pinned tarballs and npm runs its hooks offline. Repeat with `--strict-npm --offline` after warming the public cache. For a private registry, the owner configures `npm_registry` in a dedicated profile with an HTTPS base URL, allowed scopes and the name of the token environment variable. Keep the actual token outside the configuration. |
| pnpm or Yarn install | Preview the lockfile and choose `--pnpm-cache` or `--yarn-cache`. Test a cold run with an approved fetch policy and a warm run with `--offline`. These modes target standalone pnpm 12 installed via mise and locally cached Corepack Yarn 4 respectively. |
| Next.js and other Node servers | One `listen_local` port or `listen_ephemeral = true`. The listening socket reaches the server through npm scripts, forked child processes and watchers. A server that asks for every interface gets loopback. If it reports that the socket did not reach it, something that is not Node closed it on the way: start the server more directly. |
| JVM, Go, Python, .NET servers and debuggers | These bind a port themselves, which a profile's `listen_local` does not allow. Ask the account owner for `--allow-local-binding` (or `local_binding = true` in the profile, or request it in `.wicket.toml`). It opens every local port at once, on any address, and loopback connections too, so say why the narrower grant does not fit. |
| Vite | Start with `--host 127.0.0.1 --port 5173 --strictPort` and one matching listener. Test HTTP, the WebSocket handshake and an update after changing a file. A separate HMR port needs its own grant. Check the served root and `server.watch.usePolling` if updates stall. |
| Unit tests and builds | Start offline. Check worker creation, output directories and watch mode. A tool that resolves `localhost` can need a numeric loopback address, even when the intended service is local. |
| Database integration tests | Grant one `connect_local` port or one canonical socket path in `connect_unix`. A Node test hosting its own server can request `listen_ephemeral = true` for an assigned loopback port. Add `connect_ephemeral = true` when its client also runs inside the same launch. |
| External API or migration | A named entry in `[services]` maps to one TCP host and port. Configure the client to use the Unix socket path in `WICKET_SERVICE_<UPPERCASE_NAME>` and to verify the remote TLS identity when applicable. Ordinary URL requests do not automatically use this relay. Use a disposable database for migration tests, including runs with `--trial`. |
| Browser tests | Identify where the browser, test runner and web server run. Check the installed browser version and writable report directories. Start with an external browser and one loopback listener on the restricted server. If the runner launches the server itself, verify that every wrapper passes the listening descriptor. |

For native macOS compilation, start with `--offline --apple-clt` and add a
specific runtime prefix if needed. Cargo on the tested Mac also reads
`/private/etc/ssl/openssl.cnf` during startup. The CLT flag selects one SDK
and the compiler tools. Full Xcode and its services require separate evaluation.

For same-run helpers or services with a configurable Unix socket, request
`private_ipc = true`. Configure both programs to use `$WICKET_IPC_DIR/name.sock`.
Launch a browser-facing service with a listener profile and use
`$WICKET_LISTEN_FD` with its socket-activation option. Add
`connect_ephemeral` only if a client in the same run needs that port.
A private IPC grant authorizes all children of the invocation to use that
directory. Tools that hardcode TCP require a different integration.

## Review and verify

For an offline Java or Android assembly with Gradle, use the account's dedicated
`gradle_in_process = true` profile and grant read access to the selected JDK,
distribution and required SDK components. This mode permits IPv4 UDP port
reservation. Requests for the capability need explicit approval. Keep the
dependency cache scoped to the build. For forked JUnit tests, request
`gradle_test_workers = true` alongside `gradle_in_process`. Invoke the project's
`./gradlew test` with a locally available wrapper distribution and dependencies.
This grants Unix sockets under one private directory per invocation. Tests that
start a web server or connect to a database on localhost still need a different
profile. The tested toolchain is Gradle 9.9.3 with JDK 27.

A checkout can propose access in a `[requests."npm test"]` table. Put filesystem restrictions under `[commands."npm test"]`. Inspect the effective request and its digest from the same directory and with the same arguments the developer or CI uses:

```sh
wicket explain --json -- npm test
wicket explain --json -- npm run build
wicket explain --json -- npm run dev
wicket explain --json --strict-npm --npm-registry-only -- npm ci
```

Review `resolved.project_request`, `resolved.fetch`, `resolved.runtime_network`, `active_runtime_endpoints`, filesystem rules and `trace`. An account owner can approve a reviewed checkout request with `wicket approve REQUEST_SHA256 -- npm test`. Where signed policies are required, select the matching signed profile. In CI, `--expect-policy-sha256` can pin the approved launch policy on the same runner. The digest includes local paths and the Wicket binary.

Exercise each permitted operation and a denied neighboring operation using disposable data. For Vite, run `wicket doctor vite --port 5173` from the served root while the server is running. For a database, verify the intended connection separately from a connection to a neighboring port. Report the effective file and network permissions, which rule supplied them, and what you actually ran. Identify scenarios that still need an owner, a browser, a database or a signed profile.

## Environment, Git and toolchains for wrapped commands

The command sees a fresh environment. Terminal and CI hints (`TERM`, `COLORTERM`, `NO_COLOR`, `FORCE_COLOR`, `CI`) are forwarded when set. Pass anything else with `--env NAME` or `--env NAME=VALUE`. For commands started through the PATH wrappers, the account owner sets the standing equivalents in `~/.config/wicket/config.toml`. A project file cannot set them:

```toml
[sandbox]
pass_env = ["NODE_ENV"]
apple_clt = true
toolchains = ["/opt/homebrew"]
```

`apple_clt` is what makes `/usr/bin/git` work inside the sandbox. Project `.git` is read-only; a repository created under `$TMPDIR` is writable. `.env`, `.env.*` and `.envrc` are hidden, while `.env.example`, `.env.sample` and `.env.template` stay readable. Project command rules also match a tool started by path (`./node_modules/.bin/vite` matches `vite`), and `pnpm --filter web run build` matches `pnpm run build`.

## Protected files, Git commits, denials and named hosts

A sandboxed command cannot write files that editors, agents or shells run later: `.vscode/`, `.idea/`, `.mcp.json`, `.claude/settings*.json`, `.claude/{commands,agents,skills,hooks}/`, `.gitmodules`, `.gitconfig`, `.ripgreprc` and shell startup files, at any depth. Do not plan a task around writing them from inside Wicket.

`--git-write` (or `git_write = true` under `[sandbox]`) allows `git add`, `commit`, `stash`, `branch`, `merge` and `rebase`. `git config`, hook installation, `git worktree add` and `git submodule add` stay blocked.

When a command fails with "Operation not permitted", rerun it with `--report-denials` to see the blocked operation and path, then request the narrowest grant that covers it. `--live-denials` prints each one while the command runs, as `wicket: denied file-read-data /path (program)`.

For internet access to specific hosts, the account owner adds them to a named profile, or the project declares a request for approval:

```toml
[requests."npm run sync"]
allow_domains = ["api.example.com"]
```

The command reaches those hosts through `HTTPS_PROXY`. Everything else, including DNS, stays closed.

A connection the proxy refuses is reported on Wicket's standard error at once, and the line says which case it is:

| Line | What it means, and what to do |
| --- | --- |
| `egress to HOST:PORT is not in allow_domains` | The run has no grant for the host. Add it to a request, or ask the account owner. |
| `egress to HOST:PORT is denied: REASON` | The account refuses this host whatever a request says. The reason is the owner's instruction, often where to go instead. Do not retry, and do not ask for the host. |
| `egress to HOST:PORT was refused when asked` | A person or a program was asked while you waited, and said no, possibly with a reason. The answer holds for the rest of the run. |
| `egress to HOST:PORT was allowed when asked` | The same, and the answer was yes: the host is open until the run ends. |

A run started with `--ask`, or under an account that sets `ask`, needs no request for a host: your connection waits while the question is put. A person may take a while to answer, so give such a command a generous timeout and do not open the same host from many processes at once.

## Credentials, read-only hosts and pseudo-terminals

A profile can hand the command a stand-in for a credential and limit a host to reads:

```toml
allow_domains = ["api.example.com"]
read_only_domains = ["registry.example.org"]

[credentials.API_TOKEN]
hosts = ["api.example.com"]
```

Inside the sandbox `API_TOKEN` holds `fake_value_…`. Use it exactly as you would the real token: in an `Authorization` header or a request body sent to `api.example.com`, the proxy replaces it with the real value. Do not transform it (base64, hashing, compression), because the proxy matches the literal text. Anywhere else it is a useless string. The account owner must have `API_TOKEN` set when starting Wicket.

`--allow-pty` (or `allow_pty = true` under `[sandbox]`) is needed by commands that allocate a terminal, such as `expect`, `script` or tmux.

A sandboxed command cannot open a browser, a file or another application: `open` and `osascript` fail. Print the address or the path for the person to open. `--allow-apple-events` lifts this, and is the account owner's to decide, because whatever is opened runs outside the sandbox.

## Internal hosts, request rules and credential sources

The account owner describes the company network in a profile or in the account's settings; a project file cannot. If a host you need is internal, ask for it by name and say how it is reached:

- `internal_domains = ["*.corp.example"]` when the name resolves to a private address.
- `[resolve] "db.corp.example" = "127.0.0.1:15432"` when it is behind a forwarded port.
- `[tunnels] "db.corp.example" = [...]` when a program such as `kubectl port-forward` opens the way. The launcher starts and stops it.
- `upstream_proxy` and `ca_files` when traffic leaves through the organisation's proxy or the host uses a private certificate authority.

A project request can hold `allow_domains`, `read_only_domains`, local ports, plain relays (`[services] api = "host:port"`), a credential's hosts, and `use_services = ["db"]` for a service the account's profile defines. Any other key makes `.wicket.toml` fail to parse. Do not write a service with `kind`, `ca_files`, `secrets`, `rules`, `tunnels`, `deny_domains`, `ask`, `headers` or `masks` into a project file: ask the account owner to put it in a profile.

To limit what a host accepts, a profile lists requests instead of opening the whole host:

```toml
[rules."git.corp.example"]
allow = ["GET /**", "POST /**/git-upload-pack"]
```

With these rules `git clone` and `git fetch` work and `git push` is refused. Put a Git token in the URL or a credential helper as usual: the stand-in is replaced inside the Basic header. A WebSocket needs its own rule, `"WEBSOCKET /path/**"`.

gRPC works on a host with rules or a credential. Put the credential's variable into the metadata of the call, not into a message: the stand-in is replaced in headers only. A rule names a method as `"POST /package.Service/Method"`. A call the profile does not allow fails with `PERMISSION_DENIED` and a message that starts with `wicket:`; the same status without that prefix is the service's own answer. Use the proxy and certificate variables as they are set: gRPC libraries read `https_proxy` and `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`.

A credential can come from a secrets manager instead of the environment: the profile gives its name a `[secrets.NAME] command = [...]`. You do not run that command and never see its output; you use the variable `NAME`, which holds a stand-in. With `ttl_seconds` the value is renewed while you run, and your stand-in stays the same.

When a profile names a token issuer (`[tokens."login.example.com"]`), a token you obtain from it arrives as a stand-in too. Use it as you would the token: it is replaced on the way to the issuer and to the hosts the profile lists. You cannot decode it as a JWT.

`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` and the other certificate variables name a bundle with the public roots and the run's own certificates. Leave them as they are set, and pass the file to a tool that takes its bundle as an option.

A certificate error that reads `OSStatus -26276` means the program asked the macOS trust service, which is closed when a run is held to named hosts. A program built with Go 1.27 or later works as it is. For pip on Python 3.10 or later, set `PIP_USE_DEPRECATED=legacy-certs` with `--env`. A program built with an older Go, or a .NET program, needs `--network` or `--allow-trust-service`, which is the account owner's to decide.

The proxy in `HTTPS_PROXY` asks for a login, which is part of that address. A client that reads the variable needs nothing else. If you configure a proxy by hand, keep the user name and password from the URL. For SSH, use `GIT_SSH_COMMAND` as it is set: it carries SSH through the proxy to a host the profile lists with its port, such as `"github.com:22"`, and prints the proxy's reason when it does not.

A JVM is pointed at the proxy by an agent that Wicket names in `JAVA_TOOL_OPTIONS`. Leave that variable as it is, or add to it. Code that uses `HttpURLConnection`, and build tools that read `https.proxyUser`, work with no setup. A `java.net.http.HttpClient` gets the proxy and is answered `407` unless the program gives it the login: `HttpClient.newBuilder().authenticator(Authenticator.getDefault())`. The line `Picked up JAVA_TOOL_OPTIONS` on standard error is the JVM saying it read the variable. Gradle works that way. Maven reads its proxy from `~/.m2/settings.xml`, which Wicket writes in the run's home: do not replace that file, and if you pass `-s`, copy its `<proxies>` block into yours.

A profile may write headers into your requests to a host, a credential among them (`[headers."api.example.com"]`). The host then sees the header whatever you send in its place, so a `401` there is not fixed by sending a token yourself.

A credential the profile masks in part reaches you with the rest intact: an address such as `https://svc:fake_value_…@api.example.com`, or a token (JWT) whose claims you can read except the masked ones. Use the value whole, as you would the real one.

`--network` reaches the network beyond this machine and no loopback port. For a local service add `--connect-local PORT`, or use a profile with `connect_local`.

## Databases, caches and AWS

When a profile gives you a typed service, connect the way the variables say and send no password:

- PostgreSQL: `PGHOST`, `PGPORT`, `PGUSER` and `PGDATABASE` are set, so `psql` and most drivers need no arguments. `DATABASE_URL` and `WICKET_SERVICE_<NAME>_URL` hold the same as a URL. Connect as the user named there. Do not ask for TLS: the socket is local, and the launcher's own connection to the server is encrypted.
- Redis: `REDIS_URL` is a `unix://` socket path. `AUTH` succeeds whatever you send and leaves you the same user. `RESET`, `MIGRATE` and cluster commands are refused.
- A service can be on a loopback port instead of a socket, for clients such as JDBC drivers. Then `PGHOST` is `127.0.0.1` and `PGPASSWORD` is set, `REDIS_URL` starts with `redis://`, and `WICKET_SERVICE_<NAME>_JDBC_URL` holds a JDBC URL. Use them as they are. The password in them is for that port and that run only; it is not the server's password.
- A service's password variable is not in your environment, even if the account forwards it. That is intended: you do not need it.
- An error that starts with `wicket service <name>:` comes from the launcher, for example a database outside the profile's list. Any other error is the server's own: if it says permission denied, the role lacks that right and the account owner decides whether to grant it.

With `[aws]` in the profile, `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` hold stand-ins. Use an AWS SDK or `curl --aws-sigv4` as usual: requests to the profile's hosts are signed again with the real keys on the way out. Three things do not work: presigned URLs, uploads with per-chunk signatures, and SigV4A. An SDK that opens its own connections must be told to use the proxy from the environment. In Node:

```js
const { NodeHttpHandler } = require("@smithy/node-http-handler");
const agent = new (require("node:https").Agent)({ proxyEnv: process.env });
const client = new S3Client({ requestHandler: new NodeHttpHandler({ httpsAgent: agent }) });
```
