# Wicket

Wicket runs development commands under macOS Seatbelt. Use it when installing an unfamiliar Node dependency, running a test suite, or starting a dev server that only needs one local port. The command and its children get a private home directory, a clean environment, and access to the project you selected. Outbound networking starts off by default.

```sh
wicket --npm-registry-only -- npm install
wicket --offline -- npm test
```

The first command lets npm and its install scripts reach the public npm registry. For a project with a compatible lockfile, **strict npm mode** can download the pinned archives first and then run every install script offline.

## Install and verify

On macOS, install the universal Apple Silicon and Intel binary from Techery's Homebrew tap:

```sh
brew install techery/formulae/wicket
wicket --check
```

If Homebrew asks you to trust the formula, run `brew trust --formula techery/formulae/wicket` and repeat the install. To update, run `brew update` and `brew upgrade wicket`. Shell wrapping is opt-in through `wicket setup`.

To build from source, you need macOS with `/usr/bin/sandbox-exec`, Rust 1.85 or newer, and the Apple Command Line Tools:

```sh
git clone https://github.com/techery/wicket.git
cd wicket
cargo install --locked --path . --root "$HOME/.local"
"$HOME/.local/bin/wicket" --check
```

The check creates disposable files and verifies that a process can write to its project and fails to read a file outside it. For a source install, add `~/.local/bin` to your `PATH`. Run them from the directory of the project you want to protect, separate from the Wicket executable.

Wicket discovers Node and npm from active **mise** and **nvm** installations, with a fallback to the global mise Node installation. For another layout or a different language, pass an installation prefix containing `bin/` (for example, `wicket --toolchain /absolute/path/to/sdk -- my-tool --version`). The entire explicit prefix becomes readable. A Homebrew prefix is the exception: `--toolchain "$(brew --prefix)"` grants the installed software (`bin`, `Cellar`, `opt`, `lib` and similar) and the CA bundles, and leaves service configuration and data under `etc` and `var` unreadable. System tools such as `/bin/sh` work without a Node installation. `/usr/bin/git` and the other Apple developer shims need `--apple-clt`.

The command starts with a fresh environment: a private `HOME` and `TMPDIR`, the sandbox `PATH`, and `LANG`. Programs built on Apple's Foundation, the Swift toolchain among them, are pointed at the same two directories: `CFFIXED_USER_HOME` names the private home, and the account's own temporary and cache directories under `/var/folders` are not disclosed. `TERM`, `COLORTERM`, `NO_COLOR`, `FORCE_COLOR` and `CI` are forwarded when set. Forward anything else by name, or set a value directly:

```sh
NODE_ENV=production wicket --offline --env NODE_ENV --env LOG_LEVEL=debug -- npm run build
```

Every forwarded variable is readable by the command and its children, so name credentials only when the command needs them. `HOME`, `CFFIXED_USER_HOME`, `TMPDIR`, `PATH`, `WICKET_*` and `DYLD_*` cannot be forwarded.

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

On APFS, Wicket uses copy-on-write clones where available. Each project can modify its copy independently. A cold cache requires an approved fetch. Use `wicket cache info` to inspect the shared caches and `wicket cache prune` to clear them. Strict npm expects a registry-backed lockfile at the project root. Git dependencies, local workspace links, and npm shrinkwrap are unsupported in that mode. For a private npm registry, configure a named registry profile with its HTTPS origin, allowed scopes, and optional CA and token variable. The host-side fetcher receives the token and verifies each archive before the offline install.

## Use it from your shell

```sh
wicket setup                 # Bash and Zsh
# Or select one shell:
wicket setup --shell zsh
```

Open a new interactive terminal and run `command -v npm`. With the default setup it resolves to `~/.local/share/wicket/shims/npm`. Fresh setups wrap `node`, `npm`, and `npx`. An existing `[shell].wrap` list takes precedence, including an empty list. Re-running setup keeps one managed line per startup file. For symlink-managed dotfiles, run `wicket shell sync` and add `source <(wicket shell init)` yourself in Bash or Zsh.

To make `npm install` work against the public registry in your shell, add this trusted rule to `~/.config/wicket/config.toml`:

```toml
[commands."npm install"]
network = "npm-registry-only"
```

A wrapper takes no Wicket options, so the standing equivalents of `--env`, `--apple-clt` and `--toolchain` live in the same trusted file:

```toml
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

If you used a build under the previous project name, port your personal rules to `~/.config/wicket/config.toml` and rename each project rules file to `.wicket.toml` before running a workload. Review `wicket explain` for that command. Re-sign named profiles for the new namespace and renew checkout approvals. Wicket uses its own cache and shell shims.

## Give each project the permissions it needs

Commit a `.wicket.toml` to restrict project access. For example, these rules hide a credentials file and allow the build to write only under `dist`:

```toml
[files]
deny_read = ["credentials.json"]

[commands."npm run build"]
network = "off"
write_only = ["dist"]
```

Paths are relative to the file defining the rule. `deny_read` and `deny_write` also take patterns, for files that have a kind of name and no fixed place:

```toml
[files]
deny_read = ["**/*.pem", "config/secrets/*.json"]
deny_write = ["migrations/**"]
```

In a pattern, `*` stands for any run of characters inside one name, `?` for one character, `[a-c]` or `[!a-c]` for one of a set, and `**` alone between slashes for any number of directories. At the end, `**` is everything inside. Letters match in either case. What a pattern matches is denied with everything under it, a file of that name cannot be created, and a directory the pattern names on the way to a match (`config` and `config/secrets` above) cannot be renamed or removed. A pattern holds ASCII letters, digits, spaces and `._-+@,=~%#()!$&;:`. A trial run's copy leaves out the files that a `deny_read` pattern matches.

Add the output directories your build actually uses. A project's command rules also apply when the tool is started by path, such as `/bin/sh` or `./node_modules/.bin/vite`. Account rules, which can grant access, match the bare command name only. Use `wicket explain -- npm run build` to see which rules apply. A checkout can narrow rights or request additional endpoints. A new grant requires approval from outside the checkout.

For a local backend, create `~/.config/wicket/policies/dev.toml` with the endpoints your application needs:

```toml
listen_local = [5173]
connect_local = [5432]
```

```sh
wicket --policy dev -- npm run dev
```

This profile lets a Node server listen on IPv4 loopback port 5173 and connect to a local database on port 5432. Wicket opens the port itself and hands the listening socket to the command, so nothing in the sandbox can listen anywhere else. Node takes the socket without any setup, also when the server is started by npm, by a framework's command line that forks it (`next dev`), or by a watcher. Other servers need an option that accepts a ready socket, as shown [below](#native-compilers-test-workers-and-dev-servers).

Where that is too narrow, one switch opens local ports as a whole:

```sh
wicket --offline --allow-local-binding --toolchain "$PYTHON_PREFIX" -- python3 -m http.server 8000
```

The command may then listen on any local port and connect to any port of this machine's loopback: a JVM, Go, Python or .NET server, a debugger, a test that starts its own server. Three things come with it. Seatbelt can name a port and not an address, so a server that binds every interface, as many do by default, can be reached from the network your Mac is on. The command can reach whatever else listens on loopback, a local database without a password included. And it can read the list of network interfaces. The same switch is `local_binding = true` in a profile and `allow_local_binding = true` under `[sandbox]`, and a project may ask for it in a request. Prefer `listen_local` and `connect_local` where the server can use them.

 Wicket can also allocate a port per run, allow a specific Unix socket, or expose a fixed remote host and port through a private Unix-socket relay. The application must support the relevant transport. See the [configuration guide](docs/agent-guide.md) for examples, project requests, signed profiles, and corporate registries. A coding agent can read the guide for the installed version with `wicket guide`.

To reach named hosts on the internet, list them in the profile:

```toml
allow_domains = ["api.example.com", "*.pkg.example.org", "db.example.net:5432"]
```

The command gets no direct network and no DNS. Wicket runs a proxy on a loopback port, sets `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY` to it, and the kernel allows that one port. An entry without a port covers HTTPS on 443 and plain HTTP on 80, and `*.` matches subdomains only. The proxy resolves each permitted name itself and refuses loopback, private and link-local addresses. TLS passes through unopened, so an allowed host can still receive anything the command can read, and a host that accepts uploads is an exit for data. Plain HTTP is read request by request, and each request is checked on its own.

A loopback port is open to every process on the machine, so the proxy serves only a client that presents a secret made for the run. The secret is part of the address in `HTTPS_PROXY` (`http://wicket:…@127.0.0.1:PORT`), and a client that takes its proxy from the environment signs in without further setup. Tools that ignore the proxy variables fail closed.

A JVM reads none of these variables and has no setting for a proxy's password. Wicket names a small agent in `JAVA_TOOL_OPTIONS`, and every JVM of the run loads it before the program starts. The agent takes the proxy's address and login from `HTTPS_PROXY`, sets the JVM's proxy properties, and answers the proxy's request for a login. Where the run adds certificates, it also builds a trust store from the JVM's own authorities and those (see `WICKET_CA_FILE` below) and sets `javax.net.ssl.trustStore`. A property you pass with `-D` is left alone. This covers the JDK's classic client (`HttpURLConnection`), which Gradle's wrapper and many libraries use, and tools that read `https.proxyUser` and `https.proxyPassword`. A program that builds a `java.net.http.HttpClient` with default settings gets the proxy and not its login, and is answered `407`: such a client takes a login only from its own author. Each JVM prints one line, `Picked up JAVA_TOOL_OPTIONS`, on its standard error.

Maven takes its proxy from its own settings file and from nowhere else, so the run's private home gets a `~/.m2/settings.xml` that names the proxy. A settings file of your own, passed with `-s`, takes its place, and then has to name the proxy itself. Gradle and Maven both fetch from Maven Central this way with no setup, once the profile lists the repositories: see [builds that fetch dependencies](#gradle-and-maven-builds-that-fetch-dependencies).

The same port speaks SOCKS5 by host name, with the secret as the password.

SSH reads no proxy variable either. `GIT_SSH_COMMAND` gives it a `ProxyCommand` that opens a tunnel through the proxy with the run's login, so SSH reaches the hosts the lists name with the port, such as `"github.com:22"` or `"*.corp.example:22"`. A refusal prints the proxy's reason ahead of what `ssh` says about a closed connection. The private home has no SSH keys, so this needs a key or agent you grant separately.

A program that can do no more than connect gets a Unix socket instead: each entry that names one host and one port has a socket named `host:port` in the directory `WICKET_TUNNEL_DIR`. Whatever connects to it has a stream to that host.

Two more fields make the proxy open the TLS of specific hosts, so it can act on each request:

```toml
allow_domains = ["api.example.com"]
read_only_domains = ["registry.example.org"]    # GET, HEAD and OPTIONS only

[credentials.API_TOKEN]                         # an environment variable name
hosts = ["api.example.com"]
```

Programs that verify certificates through the macOS trust service instead of a bundle cannot do so here: that service fetches addresses a certificate names, from outside the sandbox, so it stays closed in a run held to named hosts. Go 1.27 and later read the bundle once told to, and Wicket sets `GODEBUG=x509sslcertoverrideplatform=1` for that. pip on Python 3.10 and later needs `--env PIP_USE_DEPRECATED=legacy-certs`; Wicket does not set it, because an older pip refuses the value. Programs built with an older Go, and .NET programs, work with `--network`, where the trust service is open, or with `--allow-trust-service`, which opens it in a run held to named hosts. With that switch a server the command reaches can make this Mac connect to an address of the server's choosing, outside the lists, by naming it in a certificate. The service checks against the system's authorities, so it does not accept the certificate of a host whose TLS the proxy opens.

For those hosts Wicket creates a certificate authority for the run. Its key stays in the launcher's memory, and its certificate goes into the scratch directory. `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE` and `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` name a bundle of that certificate, the profile's `ca_files`, and the root certificates this Mac trusts. Every run with a proxy gets the bundle, also one that opens no host: the system's own `curl` and `git` would otherwise ask the trust service, which is closed, and fall back to an older list under `/etc/ssl` that lacks authorities sites have since moved to. `NODE_EXTRA_CA_CERTS` and `WICKET_CA_FILE` name the added certificates alone, for Node and for the JVM agent, which come with public roots of their own. The proxy sends each request on over a new TLS connection that it verifies against the public roots.

A credential's real value is read from your environment and never enters the sandbox. The command sees `API_TOKEN=fake_value_…`. When that stand-in appears in a header or body of a request to one of the credential's hosts, the proxy writes the real value in its place. Sent to any other host, the stand-in stays as it is. A value the proxy cannot see, for example inside a compressed body, also goes out as the stand-in, so the request fails instead of leaking.

The answer is searched too: a real value that the host sends back, in a header or in the body, reaches the command as its stand-in again. For that the proxy asks such hosts for uncompressed answers. A host that compresses its answer anyway is not searched, and neither is a value shorter than 12 bytes.

A stand-in is also replaced inside `Authorization: Basic`, where Git and many APIs put a token next to a user name, and in the query string, where the real value is percent-encoded.

Hosts in neither field keep an unopened tunnel. A client that pins the server certificate cannot use an opened host.

### A credential with a secret inside it

Some values are more than one secret. A connection address holds a password between a user name and a host, and a program reads the rest of it. A signed token (JWT) is taken apart by the client before it is sent. For these, say which part is secret:

```toml
[credentials.SERVICE_URL]
hosts = ["api.example.com"]

[credentials.ID_TOKEN]
hosts = ["api.example.com"]

[masks.SERVICE_URL]
extract = '://[^:/@]+:([^@]+)@'     # the first group is the secret part

[masks.ID_TOKEN]
jwt = true
claims = ["jti"]                    # the secret claims; the others are shown
```

With `extract`, the command sees the value with a stand-in in place of each part the pattern's first group matches, and everything else as it is: `https://svc:fake_value_…@api.example.com`. With `jwt`, it sees a token of the same form: the real header, the real claims except the ones you list, and a signature that verifies nowhere. Without `claims` it sees an empty token with a far expiry and nothing of the real one. In every case the proxy puts the real value back in a request to the credential's hosts. A pattern that matches nothing in the value, or a token without any of the named claims, stops the launch, because the value would otherwise be shown whole. `[masks]` is the account's to write: what it leaves unmasked is shown to the command.

### Headers a profile writes

A profile can set and remove headers on every request to a host, and remove headers from its answers:

```toml
[headers."api.example.com"]
remove = ["Cookie"]
strip_response = ["Server"]

[headers."api.example.com".set]
X-Team = "payments"
Authorization = "Bearer {API_TOKEN}"
```

The proxy opens the host's TLS to do this. A value may name one of the profile's credentials in braces. The header then carries the real value to that host, and the command does not have to send it: a tool with no setting for a token is signed in all the same. The credential must be one that goes to this host. Headers that frame a message or name its destination, such as `Host` and `Content-Length`, are the proxy's own.

### Hosts refused, asked about, or added while the command runs

Two settings decide about hosts besides `allow_domains`. They are the account's to write, in a profile or under `[network]` in the account's settings. And whoever starts Wicket can send it lists while the command runs.

```toml
ask = "dialog"                        # or a command, see below

[deny_domains]
"pastebin.com" = "Company policy: use paste.corp.example"
"*.old.corp.example" = "retired, see the migration page"
"*:25" = ""
```

`deny_domains` refuses a host whatever else names it, and tells the command why: `wicket: egress to pastebin.com:443 is denied: Company policy: use paste.corp.example`. An agent that reads the line knows what to do instead. It can also be a plain list of names. An entry without a port covers every port, `"*"` is every host, and `"*:25"` is one port everywhere.

`ask` is for a host that neither list names. The command's connection waits while the question is put, once for each host of a run, and an answer of yes lasts until the run ends. `"dialog"` shows a dialog on this Mac with the host, the command and the project. A command is run outside the sandbox with `WICKET_ASK_HOST`, `WICKET_ASK_PORT`, `WICKET_ASK_COMMAND` and `WICKET_ASK_PROJECT` in its environment. It allows by ending with status 0, and what it prints otherwise is the reason the command is told. A run asks about 32 hosts at most. `--ask` turns the dialog on for one run:

```sh
wicket --ask -- curl -sS https://api.example.com/health
```

A run that has someone to ask needs no profile. It starts with no host allowed, and each one is asked about. `--offline` and `--network` are followed as written, and nothing is asked; `--ask` cannot be combined with them. So is a rule in the account's settings that sets a network for the command, unless the command line says `--ask`, which takes precedence over such a rule as `--network` does. A project file that turns the network off turns this off as well. A host approved this way gets an unopened tunnel and no credential.

A program that starts Wicket can also send it new lists while the command runs:

```sh
wicket --control-fd 3 -- npm test 3< "$fifo"
```

Each line on the descriptor is one JSON object, such as `{"allow_domains": ["api.example.com"], "deny_domains": {"x.example.com": "why"}}`. A list that a line names replaces the run's list of that name, and the next connection is held to it. An open connection stays open. A line that does not parse is reported and changes nothing, and the end of the channel leaves the run under its last lists. The command is started without the descriptor. Hosts with rules, credentials or header edits are fixed when the run starts. `--control-fd` and `--ask` cannot be combined with `--require-signed-policy`, which holds a run to what a signed profile says.

With `--network` the command connects by itself and no list applies.

### Request rules

`read_only_domains` decides by method. Where reading and writing differ by path, list the requests a host allows:

```toml
[rules."git.example.com"]
allow = ["GET /**", "POST /**/git-upload-pack"]      # clone and fetch, no push
```

A rule is methods, then a path pattern: `*` matches inside one segment and `**` matches any number of segments. A host with rules refuses everything else, and refuses paths that two parsers could read differently, such as `/a/../b` or an encoded slash. A WebSocket is a two-way channel, so a rule must name it: `"WEBSOCKET /events/**"`. On a host that only receives a credential, WebSocket works without a rule: the handshake gets the real value in its headers, subprotocol and query, and the messages after it pass unopened.

### HTTP/2 and gRPC

On an opened host, a client that speaks HTTP/2 keeps speaking it when the server does. The proxy asks the server first and offers the client HTTP/2 only if the server took it, so a request stays in one protocol from the client to the server. Everything said above about opened hosts holds for both protocols. Where the server has no HTTP/2 the client gets HTTP/1.1, as it would without the proxy.

That is what gRPC needs, so gRPC works on an opened host. A call is a `POST` to `/package.Service/Method`, and a rule can name it:

```toml
[rules."etcd.corp.example"]
allow = ["POST /etcdserverpb.KV/Range", "POST /etcdserverpb.Watch/Watch"]

[credentials.ETCD_TOKEN]
hosts = ["etcd.corp.example"]
```

A stand-in in the metadata of a call, which travels as headers, is replaced by the real value. Inside a message nothing is replaced: a message states its own length, and a value of another length would break it. So a credential that a service takes inside a message, such as the password of a login call, cannot be masked. Obtain such a token with a command outside the sandbox instead (see [Where credentials come from](#where-credentials-come-from)).

A real value in an answer is hidden, as on any opened host. In headers and trailers it becomes its stand-in again. Inside a message it is covered by `*` of the same length. The proxy asks the server for uncompressed messages, and a message that arrives compressed anyway is not searched. Streams pass as they come, in both directions.

A call the proxy refuses ends with a gRPC status and the reason: `PERMISSION_DENIED` for a rule, `UNAVAILABLE` when the server cannot be reached. A request that is not gRPC gets an HTTP error, as before.

A gRPC library finds the proxy in `https_proxy` and the certificate authority in `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`. The lab runs `@grpc/grpc-js` this way, with no setup in the client. A host listed in `allow_domains` alone keeps its unopened tunnel, and gRPC passes through that like any other TLS.

### Tokens issued while the command runs

A masked credential is known before the command starts. An OAuth access token is not: the command asks a token endpoint for it. Name the issuer, and the proxy keeps each token it hands out and gives the command a stand-in:

```toml
allow_domains = ["login.example.com", "api.example.com"]

[credentials.CLIENT_SECRET]
hosts = ["login.example.com"]

[tokens."login.example.com"]
hosts = ["api.example.com"]        # where its tokens may be sent, besides the issuer
paths = ["/oauth/token"]           # optional: which answers hold tokens
```

The proxy reads JSON and form-encoded answers and replaces `access_token` and `refresh_token`, or the `fields` you list. A stand-in works toward the issuer and the listed hosts and nowhere else. A token inside any other kind of answer, a gRPC message included, passes as it is. A client that reads the inside of a token, as some do with a JWT, cannot use a stand-in.

### Company networks

These settings describe a network that is not the open internet. They are the account's to write: in a profile, or under `[network]` in `~/.config/wicket/config.toml`, where they hold for every run. A project file cannot carry them.

```toml
allow_domains = ["git.corp.example"]
internal_domains = ["*.corp.example"]          # may resolve to private addresses
ca_files = ["/Library/Company/pki/ca.pem"]     # further certificate authorities
upstream_proxy = "proxy.corp.example:3128"     # everything else leaves through it
upstream_proxy_auth_env = "CORP_PROXY_AUTH"    # holds user:password

[resolve]
"db.corp.example" = "127.0.0.1:15432"          # a forwarded port keeps its name

[tunnels]                                      # a program that opens the way
"warehouse.corp.example" = ["/usr/local/bin/kubectl", "port-forward", "svc/warehouse", "{port}:5432"]

[client_certs."api.corp.example"]              # the launcher presents this certificate
cert = "/Library/Company/pki/laptop.pem"
key = "/Library/Company/pki/laptop.key"
```

By default a name must resolve to a public address, and loopback and link-local addresses are never accepted from DNS. `internal_domains` admits private address space for the names it lists. `resolve` pins a name to an address you choose, loopback included. With `upstream_proxy`, names that are neither pinned nor internal are resolved by the proxy. The command gets a certificate bundle that includes `ca_files`. A host with a client certificate has its TLS opened by the launcher, so the key never enters the sandbox.

A tunnel is a program such as `kubectl port-forward`, `ssh -L` or a cloud provider's database proxy. The launcher starts it outside the sandbox when the host is first needed, with a free loopback port in place of `{port}`, starts it again if it stops answering, and stops it with the run.

Everything the launcher connects to follows these settings: the proxy and the services of a profile, and also the npm registry broker and the steps that fetch packages before an install. Under `[network]` in the account's settings they apply without any profile:

```toml
# ~/.config/wicket/config.toml
[network]
ca_files = ["/Library/Company/pki/ca.pem"]
upstream_proxy = "proxy.corp.example:3128"
upstream_proxy_auth_env = "CORP_PROXY_AUTH"
```

A profile's own settings are laid over these.

### Where credentials come from

A credential name is looked up in the launcher's environment. To take it from a secrets manager or a token issuer instead, give the name a command:

```toml
[secrets.API_TOKEN]
command = ["/opt/homebrew/bin/vault", "kv", "get", "-field=token", "secret/app"]
```

The command runs outside the sandbox, without a shell, when the run starts. Its output is the value. This works for every place a profile names a credential: `[credentials]`, a service's `password_env`, `upstream_proxy_auth_env`, and a registry's `token_env`. `[secrets]` can also sit in the account's settings, for every profile.

A value that changes while a long run lasts needs a lifetime:

```toml
[secrets.API_TOKEN]
command = ["/opt/homebrew/bin/vault", "kv", "get", "-field=token", "secret/app"]
ttl_seconds = 900
```

After that time the command is asked again in the background, and the next request or connection uses the new value. The command of the run keeps its stand-in. AWS keys from a program are renewed by themselves before the `Expiration` the program prints.

### Databases and caches without their passwords

A service can sign in for the command, so the password never enters the sandbox:

```toml
[services.db]
kind = "postgres"
to = "db.corp.example:5432"
user = "app"
password_env = "APP_DB_PASSWORD"     # read outside the sandbox
databases = ["appdb"]                # optional
client_env = true                    # export PGHOST, PGPORT, PGUSER, PGDATABASE, DATABASE_URL

[services.cache]
kind = "redis"
to = "cache.corp.example:6380"
user = "app"
password_env = "CACHE_PASSWORD"
client_env = true                    # export REDIS_URL
```

The command connects to a Unix socket that belongs to its run and is asked for no password there. The launcher connects to the real server and signs in. Every service also exports `WICKET_SERVICE_<NAME>_URL`. A variable named in `password_env` is not forwarded into the sandbox, even when `--env` or `pass_env` lists it.

Every kind verifies the server the same way. By default the connection is TLS with a certificate checked against the public authorities and `ca_files`, for the host's name or for `server_name`. A server without TLS needs `tls = "disable"` in the service: the password then travels unprotected, so that is for a server on this machine or behind a tunnel.

Some clients cannot connect to a Unix socket: JDBC drivers, and many graphical tools. For them a service can listen on a loopback port:

```toml
[services.db]
kind = "postgres"
to = "db.corp.example:5432"
user = "app"
password_env = "APP_DB_PASSWORD"
listen = "tcp"                       # 127.0.0.1, on a port chosen for the run
client_env = true                    # also exports PGPASSWORD
```

Every process on the machine can reach a loopback port, so this one asks for a password. The password is made for the run and means nothing to the real server. The command finds it in `PGPASSWORD` and `DATABASE_URL`, or in `REDIS_URL`. A PostgreSQL client presents it by SCRAM-SHA-256 and a Redis client with `AUTH`. A client that does not present it learns nothing about the service, and no connection to the server is made for it. `WICKET_SERVICE_<NAME>` holds the address, `WICKET_SERVICE_<NAME>_URL` a URL with the password, and for PostgreSQL `WICKET_SERVICE_<NAME>_JDBC_URL` holds the form a JDBC driver takes. The sandbox lets the command connect to that port. The socket remains the default because it needs no password at all: use it where the client can.

A project cannot define such a service, because a definition names a credential and where it is shown. A project asks for one of the profile's services by name, in a request: `use_services = ["db"]`.

- **PostgreSQL.** The endpoint is one role and, with `databases`, the listed databases; replication connections are refused. After sign-in the bytes are relayed unread, so what the role may do is the database's decision: give a read-only service a read-only role. Query cancellation works, with a cancel key of the launcher's own.
- **Redis and Valkey.** Every command passes through the launcher for the whole connection, because a server's access control cannot restrict `AUTH`, `HELLO` or `RESET`. A login the command attempts is replaced by the service's own, and `RESET`, `MIGRATE`, cluster topology and Sentinel commands are refused. Which keys and commands the user may use is the server's decision.
- A service written as an address only, such as `api = "host:port"`, is a plain relay.

A `[client_certs]` entry for a service's host makes the launcher present that certificate there too.

### Requests signed with AWS keys

An AWS client signs each request with its secret key instead of sending it, so there is nothing to replace in transit:

```toml
allow_domains = ["*.amazonaws.com"]

[aws]
hosts = ["*.amazonaws.com"]
# command = ["/opt/homebrew/bin/aws", "configure", "export-credentials", "--format", "process"]
```

The command gets a stand-in `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` when the real identity has one. Its SDK signs with them. For the listed hosts the proxy checks that signature and then signs the request again with the real keys. It takes them from your environment, or from `command`, a program that prints them in the `credential_process` format. A request it cannot reproduce exactly is refused and nothing is signed. Requests to other hosts keep their useless signature.

This covers Signature Version 4 in the `Authorization` header. Presigned URLs, uploads whose chunks are signed one by one, and SigV4A are refused with a message. A body without a declared digest is held in memory to be hashed, up to 16 MiB. A server's error response is not filtered and can name the real access key ID, which is an identifier, not a secret.

## Native compilers, test workers and dev servers

For C, Swift and Cargo builds, `--apple-clt` selects the installed Apple Command
Line Tools and the default macOS SDK. It sets `SDKROOT` and `DEVELOPER_DIR` and
adds the compiler tools to the child PATH. The flag grants read access to the
CLT `usr` directory and the selected SDK. Network permissions stay independent.

```sh
wicket --offline --apple-clt -- swiftc main.swift -o demo
wicket --offline --apple-clt --toolchain "$(rustc --print sysroot)" \
  --read /private/etc/ssl/openssl.cnf -- cargo test --offline
```

A worker, database or API that supports Unix sockets can communicate with
other processes in the **same invocation**. Create a trusted account profile
`~/.config/wicket/policies/workers.toml` containing:

```toml
private_ipc = true
```

Wicket sets `WICKET_IPC_DIR` to a new directory within its private scratch space.
Configure both ends to use a socket there. For example, an integration-test
script can launch Valkey with `--port 0 --unixsocket "$WICKET_IPC_DIR/cache.sock"`
and run `valkey-cli -s "$WICKET_IPC_DIR/cache.sock"`. This profile alone
grants no TCP or UDP endpoints. Wicket removes the directory at the end of the run.

For a dev server reached from a browser on the Mac, use a profile containing
`listen_ephemeral = true`. With exactly one listener Wicket exports its open
descriptor as `WICKET_LISTEN_FD`. For example, with a prepared Python environment:

```sh
wicket --policy web --toolchain "$PYTHON_PREFIX" -- sh -c \
  'exec .venv/bin/python -m uvicorn app:app --fd "$WICKET_LISTEN_FD"'
```

The port is in `WICKET_EPHEMERAL_PORT`. A test client inside the same launch
also needs `connect_ephemeral = true` to call it. With several listeners,
select the port-specific `WICKET_LISTEN_FD_<port>`. Each intermediate process
must pass the descriptor to its child. Node does that by itself; a launcher of
another kind may close it, and the server then reports that the socket did not
reach it. A server that cannot take a ready socket at all needs
`--allow-local-binding`, described [above](#give-each-project-the-permissions-it-needs). See the [verified workloads and setup](tests/README.md#local-development-toolchains).

## Native Gradle builds

Create a dedicated account profile at `~/.config/wicket/policies/gradle.toml`:

```toml
gradle_in_process = true
```

With an installed Gradle distribution and JDK:

```sh
wicket --policy gradle --toolchain "$JAVA_HOME" --toolchain "$GRADLE_HOME" -- gradle assemble
```

Wicket selects IPv4 loopback, runs the Gradle client and build in one JVM, and
uses the project's selected javac as an external compiler. The profile permits
reserving IPv4 UDP ports for Gradle's file locks. This can temporarily occupy an
available port on the Mac. The kernel still denies sending and receiving UDP,
listening on TCP, and connecting to local services or the internet. This grant
is explicit and appears in policy previews and audit records.

The default Gradle user home is private to the invocation. Prepare dependencies
before the build; use Gradle's `-g` with a dedicated project cache if it must
survive successive runs. A project wrapper needs its distribution available
offline. Avoid sharing a writable Gradle user home between concurrent runs
under this profile, because the lock notification socket cannot receive packets.

### Gradle and Maven builds that fetch dependencies

The profile above is for a build whose dependencies are already on the machine. For a build that downloads them, list the repositories in a profile of their own:

```toml
# ~/.config/wicket/policies/central.toml
allow_domains = ["repo.maven.apache.org"]
```

```sh
wicket --policy central --toolchain "$JAVA_HOME" --toolchain "$MAVEN_HOME" --env JAVA_HOME -- mvn package
wicket --policy central --allow-local-binding --toolchain "$JAVA_HOME" --toolchain "$GRADLE_HOME" --env JAVA_HOME \
    -- gradle --no-daemon build
```

Neither tool needs a proxy setting. The JVM agent and the Maven settings file described [above](#give-each-project-the-permissions-it-needs) point them at the run's proxy, and a host the profile does not list is refused by name. Add the hosts of the other repositories your build names. Gradle talks to its build process over loopback ports, hence `--allow-local-binding`.

The run's home is private, so every run downloads again unless the cache is in the project: `-Dmaven.repo.local=.m2repo` for Maven, `-g .gradle-home` for Gradle. Once the cache is filled, the same build runs with `--offline` in place of the profile and the tool's own offline switch, `mvn -o` or `gradle --offline`. Both ways are tested with Maven 3.10.2, Gradle 9.9.3 and OpenJDK 27 against Maven Central.

### Forked JUnit tests

To run the project's standard `Test` task, enable worker communication in the
same account profile:

```toml
gradle_in_process = true
gradle_test_workers = true
```

```sh
wicket --policy gradle --toolchain "$JAVA_HOME" -- ./gradlew test
```

Prepare the wrapper distribution and dependencies offline. Wicket gives Gradle
a fresh user home. To keep the command above unchanged, use a project-local
wrapper cache. Set these entries in `gradle/wrapper/gradle-wrapper.properties`
and provision the matching distribution in that cache from a trusted source:

```properties
distributionBase=PROJECT
distributionPath=.gradle/wrapper/dists
zipStoreBase=PROJECT
zipStorePath=.gradle/wrapper/dists
```

For example, from the project root, copy a previously verified wrapper cache
for the exact version and distribution type pinned by the project:

```sh
mkdir -p .gradle/wrapper/dists
cp -R "$HOME/.gradle/wrapper/dists/gradle-9.9.3-bin" .gradle/wrapper/dists/
```

With a cold cache on the tested Mac, Gradle 9.9.3's wrapper can fail during the
external `chmod` step, even when the distribution ZIP is local. The verified
path starts with an unpacked, checksum-verified distribution. Keep the existing
`distributionUrl` and checksum when copying an existing wrapper cache.

Wicket runs Gradle and its forked test JVMs natively. They communicate through
Unix sockets in a private directory created for this invocation. Ordinary test
code still cannot open a TCP listener, connect to another port on the Mac, or
connect to unrelated Unix sockets. Gradle retains test filtering, parallel
forks, failure status, and XML and HTML reports.

Wicket compiles the small adapter at launch using the JDK 24+ class-file API.
The adapter targets Gradle's internal transport.
Use a full JDK for the build and JDK 24+ for its test workers. The verified pair
is Gradle 9.9.3 with OpenJDK 27. The build JVM uses a 2 GiB maximum heap.
Other Gradle versions and plugins with their own worker protocols need separate
compatibility testing. See the [integration tests](tests/README.md).

For Android, keep the usual `sdk.dir` in `local.properties`. Pass
`--android-sdk` to let AGP list the SDK root and its two package directories.
Grant the **contents** of the versions the project actually uses separately:

```sh
wicket --policy gradle --toolchain "$JAVA_HOME" --toolchain "$GRADLE_HOME" \
  --android-sdk "$ANDROID_HOME" --read "$ANDROID_HOME/platforms/android-37.0" \
  --read "$ANDROID_HOME/build-tools/36.0.0" \
  -- gradle -g "$PWD/.gradle-user-home" :app:assembleDebug
```

This example expects a prepared project-local Gradle cache with the plugin and
its dependencies. SDK licenses, emulators, system images and signing keys get
no read grant from `--android-sdk`. Gradle can log a denied incoming file-lock
notification while completing a build that has exclusive use of its cache.

## Diagnostics and CI

| Command or option | What it gives you |
| --- | --- |
| `wicket explain --install --json` | The install command and mode, or an actionable diagnostic. An invalid strict npm entry includes its lockfile location. |
| `wicket explain --json -- npm test` | The resolved paths, network settings, forwarded variable names, policy digest, and approval state. CI can require the reviewed digest with `--expect-policy-sha256`. The digest covers the Wicket binary, so review and re-pin it after each upgrade. |
| `--audit-dir DIR --audit-job ID` | Per-run JSONL events in a private directory outside the project, including policy identity and child status. |
| `--trial --trial-json FILE` | A machine-readable filesystem change report for a disposable run. Supply a new filename. |
| `--report-denials` | After the run, the operations the kernel refused, such as `file-read-data /private/etc/passwd (cat)`. Read from the system log, which needs an administrator account. |
| `--live-denials` | The same, each one on a line of its own when it happens (`wicket: denied file-read-data …`), about a second after the fact. What the proxy refuses is always shown at once, with its reason. |
| `wicket doctor vite --port 5173` | Checks HTTP, the Vite WebSocket, and file-change delivery against an already running dev server. Run from its served root. |
| `wicket inspect-secrets` | Suggests paths to exclude based on filenames, without reading secret values. |

## Security boundaries and platform support

- **Files and credentials.** The project is readable and writable by default. Files named `.env`, `.env.*` and `.envrc` are protected, except the templates `.env.example`, `.env.sample` and `.env.template`. Writes to `.git` and `.wicket.toml` are denied in the project; repositories created in the private scratch space are writable. Files that another program runs or trusts later are read-only at any depth of the project: `.vscode/`, `.idea/`, `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/{commands,agents,skills,hooks}/`, `.gitmodules`, `.gitconfig`, `.ripgreprc` and shell startup files. `--git-write` lets Git add, commit, stash, branch, merge and rebase in the project repository and its submodules. Hooks, `config`, `commondir`, `gitdir`, `remotes`, `info/attributes` and object alternates stay read-only, and `.git` itself cannot be renamed. Other project files stay writable, including `package.json` scripts and `node_modules`, so review the changes of an untrusted run or use `--trial`. `.git` stays readable so that Git works, which includes any token stored in a remote URL in `.git/config`. Add explicit restrictions for other project secrets, including credential-bearing config files. A pre-existing hard link can expose the same contents under another allowed name. Files and sockets you explicitly attach, including stdin/stdout/stderr redirections opened by the parent shell, convey access of their own.
- **Dependencies and networking.** A matching digest establishes that bytes match the lockfile. Package reputation, vulnerability scanning, and revocation require separate controls. An allowed registry or service can still receive data available to the child. `--network` grants general outbound network access unless project policy narrows it. That is the network beyond this machine: whatever listens on loopback stays closed, because that is where databases without passwords, debugging ports and other runs' proxies live. Add `--connect-local PORT` for each local port the command needs, or use a profile. A service of this machine that listens on all interfaces is reachable at the machine's own address. Use `--offline` to explicitly close the network.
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

`lab/` holds a company network in containers: a forward proxy, Git hosting, PostgreSQL, Redis, an object store, a gRPC key-value store, a secrets manager and a reporting API. `cargo test lab_end_to_end -- --ignored` runs the sandbox against it. See [lab/README.md](lab/README.md).

The integration tests need a regular macOS account that can start Seatbelt, a discoverable Node/npm toolchain, and system Python 3. They exercise real processes, local sockets, and temporary settings. The optional browser test uses Vite and Chromium. See the [test instructions](tests/README.md), [runnable demo](demo/run.py), and [benchmark protocol and measurements](docs/benchmarks/README.md).

## License

[MIT License](LICENSE)
