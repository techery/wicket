# How Wicket enforces a run

Wicket has a trusted launcher and a restricted child. The launcher resolves policy, prepares verified dependencies when requested, and starts the child with a generated Seatbelt profile. Kernel restrictions continue to apply when the child launches other programs. JavaScript adapters bridge npm and Node APIs to the allowed sockets.

## Policy resolution

The launcher obtains the account home from the operating system's user record. Personal configuration selects trusted toolchains, forwarded variables, grants, and profiles. Its files may be symlinks; the launcher resolves them and refuses a project that contains the result. Directory configuration can narrow rights and declare requests. A local approval binds a request to a checkout and a digest. An applicable trusted profile can also authorize a request. In a signed workflow, the launcher verifies the profile against configured SSH allowed signers. Launchers, personal settings, signers, and credentials belong outside the project.

A profile can also come from outside the account's directory, under the same rules. `--policy-file` names a file, which must lie outside the project and is verified against the account's signer like any other. `--policy-fd` and the library's `policy_toml` hand over bytes, which carry no signature, so an account that names a signer refuses them. `wicket policy add` fetches a profile from a file or over HTTPS, through the account's `[network]` settings, verifies and parses it, and only then writes it, its signature and its source into the policy directory, the profile last; `wicket policy update` fetches each source again. The resolved policy records where a profile from outside the directory came from.

The resolved policy records paths and permissions before cache preparation and launch. The preview digest includes the launcher binary hash. Pinning it checks the resolved policy on that machine. It does not pin the whole project, the contents of all executables, or registry responses.

## Process and filesystem

The base profile starts with a default deny and grants the system runtime, project and private scratch directories, and explicit toolchain reads. The launcher passes paths as sandbox parameters. Deny rules are emitted after overlapping allows. A deny by pattern is a regular expression anchored to its directory: the directory is a parameter that the profile itself quotes, and the rest is generated from a small alphabet in which nothing ends a string. Directories a pattern names on the way to a match are held in place, as the ancestors of a denied path are, so a rename cannot move a match out from under its name. The last of them are built in: dotenv names, the project's Git metadata, and the editor, agent and shell files that other programs execute or trust outside the sandbox. With Git writes granted, the rule inside `.git` becomes an allowlist of object, ref and operation-state paths. With `--report-denials` every deny rule carries a per-run marker, and the launcher reads the kernel's matching log lines back after the command exits. The launcher constructs the child's environment and PATH, sets a private HOME and TMPDIR, and forwards standard streams, exit status, and cancellation signals. Foundation and the compilers ask the system for the account's home, temporary and cache directories before they read those variables, so `CFFIXED_USER_HOME` names the private home and the profile withholds the lookup that names the directories under `/var/folders`: a program then falls back to TMPDIR and HOME. The launcher forwards only named variables, never its whole environment. Descriptor inheritance is opt-in when spawning the child. An interactive child shares the launcher's foreground process group, so the launcher leaves terminal-generated signals to the terminal and relays the rest. The launcher waits for its direct child. A descendant that daemonizes can outlive that child under the same Seatbelt policy. Per-run brokers and relays stop when the launcher exits.

A normal run can modify project files. Trial mode instead snapshots the eligible tree, relocates its rules, runs against the copy, and compares filenames, contents and modes after completion. The report describes filesystem changes inside the trial. Console output, traffic to approved services, database mutations, and other effects outside that tree are separate from the report.

## Network paths

| Mode | Enforcement |
| --- | --- |
| Offline | The command receives no grant for creating network connections. |
| Public npm broker | Seatbelt permits a per-run Unix socket. The broker accepts supported HTTP methods for the fixed registry, resolves public addresses, and establishes TLS to that origin. The Node preload adapts npm's requests. |
| Named endpoints | The launcher opens approved loopback listeners before spawning and every bind inside the sandbox is denied. Node's listener adapter adopts the provided descriptors and passes them on to each child process Node starts, at a free descriptor, with the variables rewritten to the child's numbering; a cluster worker keeps its primary's, since the primary opens the handle. Outbound loopback ports and Unix sockets are granted individually. Named external services use a relay to the configured host and port. |
| General network | The command may connect anywhere but to this machine's loopback addresses. A loopback port is granted by number. The system's trust service is reachable in this mode: it makes requests of its own for a certificate it is shown, which adds nothing here and is a way around the proxy anywhere else. In a run held to named hosts it stays closed unless the account or the invocation opens it (`--allow-trust-service`), for programs that have no other way to verify a certificate. |
| Local ports, plain switch | `--allow-local-binding`, `[sandbox] allow_local_binding` or a profile's `local_binding`. The rules follow every other network rule: bind and accept on any local port, connect to any loopback port, read the interface list. Seatbelt matches a port and never an address, so this cannot be narrowed to loopback: a listener on every interface is reachable from outside the machine. The precise grants above exist for that reason. |
| Named hosts | Seatbelt can name a remote only as `localhost` or `*`. The profile allows the loopback port of a per-run proxy in the launcher. A client of that port presents a secret made for the run, since any local process can reach the port. The proxy accepts `CONNECT host:port` and absolute-form HTTP for listed names, resolves once, drops non-public addresses, and dials the address it checked. Plain HTTP is parsed request by request, so nothing follows a checked request unread. A host listed with its port also has a Unix socket in a private directory, for clients that can only connect. Git's `ssh` gets a `ProxyCommand` through `GIT_SSH_COMMAND`, which a plain `ssh` does not read: a script in the run's scratch space that holds the login and becomes `nc`, so the tunnel is the proxy's like any other and a refusal arrives with its reason. A JVM gets an agent named in `JAVA_TOOL_OPTIONS`, which sets the JVM's proxy properties, answers the proxy's request for a login, and adds the run's certificates to a trust store. Every run with a proxy gets the public roots as a file, read from this Mac's own root store when the run starts: the tools of the system verify through the trust service, which is closed here, and the list under `/etc/ssl` that they fall back to is older than the web they connect to. |
| Hosts decided while the command runs | The lists of a proxy are one value behind a lock, and each new connection reads it. A refusal (`deny_domains`) is checked first and nothing overrides it: not the allow list, not a host's rules, not an earlier answer. A name that no list decides is asked about where the run has someone to ask: a dialog, or a program of the account's. One question is put at a time, each host once, and a run asks about a bounded number of hosts, so a command cannot wear a person down. An answer of yes opens an unopened tunnel and never carries a credential. Lines on `--control-fd` replace the lists. The descriptor is duplicated and closed before anything is started, and the command is spawned without it. What decides in these ways is the account's (`Machine`) or the invocation's: a project file cannot say whom to ask or what is refused, and `--require-signed-policy` excludes both switches. |
| A decider | Whoever starts the run may decide alongside the lists: a program on a socket (`--decider-fd`, the decider protocol of sandbox-runtime's `srt-proxy`, version 1) or a `Decide` of an embedding program. The proxy asks it about a connection to a host that no list names, where it wants those, and about each request the proxy reads: plain HTTP, and requests on opened hosts. Refusals by the lists and the host's rules come first, so a decider only narrows. It is shown a request after the profile's header edits and before any real credential is put in, and the proxy's own login is left out. Its verdict may remove and set headers, and give a credential for that one request, which goes as a bearer token, only over TLS, and is masked in the answer like the profile's. A question waits on a thread of its own with a bound on the time; a decider on a socket that breaks the protocol or closes it is not asked again, and what needed it is refused for the rest of the run. The socket is duplicated and closed before anything is started. Every decision, by whatever decided it, can be written as an event: `--events-fd` takes JSON lines on a writer thread that drops lines rather than blocking the proxy. |
| Opened hosts | For a read-only host or a credential's host the proxy terminates the command's TLS with a certificate from a per-run authority and handles each request in a fixed order: where it goes, whether the host's rules allow it, what is put into it, then what is taken out of the answer. Stand-ins are replaced before a request is signed, and an issued token is kept before the answer is searched for real values to hide. The request leaves over TLS that the proxy verifies. Anything other than a TLS handshake on such a tunnel is closed. The authority's key and the real credential values exist only in the launcher. A client that offers HTTP/2 is offered it back only if the server took it when the proxy asked, so a request is never translated between the two protocols; a client that does not offer it costs the server no connection until it sends a request. If the server does not answer, the client gets HTTP/1.1, or HTTP/2 when it speaks nothing else, and its requests are told what is wrong. A gRPC message states its own length, so nothing in one is replaced by a value of another length: stand-ins are replaced in the headers of a call, a real value in an answer is covered by filler of its own length, and a message that ends a chunk is passed on whole. The proxy's own refusal of a gRPC call is a gRPC status. A profile's own headers are written into a request before anything else reads it, with a credential's stand-in where a value names one, so that credential takes the same path as one the command sent. A credential may be secret in part: the parts a pattern captures, or the named claims of a token, each have a stand-in, and the command is shown the rest. A value in which nothing would be masked stops the launch. |
| Signed requests | For a host with a signing identity the command holds a stand-in AWS key pair. The proxy reproduces the command's signature with the stand-in secret, and only then signs the outgoing request with the real keys. The headers the proxy removes leave the signed set. |
| Typed services | A service kind owns every connection to its Unix socket. PostgreSQL: the launcher checks the startup request, signs in upstream over verified TLS, hands the client a cancel key of its own, then relays unread. Redis: the launcher signs in and rewrites the request stream for the whole session, one upstream command per client command, so replies keep their order unparsed. A service may listen on a loopback port for clients without socket support. There the service is told that its peer is unproven, and a kind that cannot make the client prove itself refuses the connection. PostgreSQL runs SCRAM-SHA-256 and Redis takes `AUTH`, both over a password made for the run, before the session limit is touched or the server is dialled. |
| Strict or cached install | A trusted preparatory step retrieves permitted package data. The project installer consumes an isolated cache with networking off. Corporate npm credentials stay in the preparatory step. |

An approved endpoint conveys the capabilities offered by the service behind it. Request rules limit an opened host by method and path. Wicket does not inspect SQL, Redis keys or application-level authorization: a typed service fixes who the command is to the server, and the server's own roles decide what that identity may do. A program accepting an inherited file or socket also inherits that capability.

## Distribute a signed profile

Profiles live in `~/.config/wicket/policies/`. On the signing machine, sign the exact profile bytes with the profile name in the SSH signature namespace:

```sh
ssh-keygen -Y sign -f /path/to/signing-key -n wicket-policy-v1.dev dev.toml
```

Distribute `dev.toml` and `dev.toml.sig` together. Place the public key in `~/.config/wicket/allowed_signers` in OpenSSH allowed-signers format, for example a line beginning with `platform-team ssh-ed25519` followed by the public key data. Set the principal in the account's trusted configuration:

```toml
[policy_trust]
principal = "platform-team"
```

Launch with `wicket --policy dev --require-signed-policy -- npm run dev`. The launcher checks the signature when loading the profile. Profiles and signer configuration can be delivered using the organization's existing device management. A user-writable trust root alone cannot enforce company policy against its owner.

For a corporate npm registry, use a separate profile such as `corp.toml`:

```toml
[npm_registry]
base_url = "https://packages.example.org/repository/npm"
scopes = ["@company"]
token_env = "COMPANY_NPM_READ_TOKEN"
# ca_file = "/Library/Company/pki/npm-ca.pem"
```

Sign it with the namespace `wicket-policy-v1.corp`, then run `wicket --policy corp --require-signed-policy -- npm ci`. This mode expects canonical, SHA-512-pinned tarballs on the configured registry, with every package scope allowed. The downloader rejects redirects and prepares private artifacts separately for each run. The installer's environment excludes the registry credential.

The launcher fetches from the registry the way it connects to anything else: through the account's `[network]` settings, with `ca_file` added to their certificate authorities. `ca_file` names an authority, not the registry's own certificate. A registry on a private address needs its name in `internal_domains`, or a `resolve` entry. The credential named by `token_env` can come from a `[secrets]` program.

## Implementation map

The repository is a Cargo workspace. The root package is a library, with the
`wicket` executable a thin layer over it: options, policy, Seatbelt, process
handling, package caches, and the `Sandbox` API through which a program runs
commands the way the executable does, with its own working directory,
signals and standard streams left alone. What the launcher does on the
network for a command lives in crates:

- `wicket-keyring` holds the credentials of a run. A credential has a source
  (the environment, or a program) and for some sources a lifetime. Whatever
  applies one asks for its value at the moment of use, so a renewed value is
  picked up without restarting anything.
- `wicket-net` decides where the launcher may connect and whom it trusts
  there: the public-address rule, pinned and internal names, tunnels, the
  forward proxy, the certificate authorities this Mac trusts and extra ones,
  and client certificates.
  Everything the launcher connects to goes through it, the registry broker
  and the package fetch steps included.
- `wicket-egress` is the HTTP and SOCKS proxy: the lists of hosts and who is
  asked about the rest, request rules and header edits, the per-run
  authority for opened hosts, credential stand-ins and their shapes, AWS
  request signing, and tokens issued during the run. It speaks HTTP/1.1 and
  HTTP/2 on opened hosts, which carries gRPC. WebSocket on opened hosts is
  its `websocket` feature.
- `wicket-service` holds the per-run local endpoints. A `Protocol` checks a
  profile's settings and creates a `Service` for the run; the service owns
  each accepted connection until it ends, so it decides when to dial
  upstream, what to answer, and what to relay. Its `Transport` is the one
  way a service reaches and verifies its server, so every kind has the same
  TLS setting with the same default.
- Each optional protocol is its own crate (`wicket-service-postgres`,
  `wicket-service-redis`, `wicket-service-mongo`), selected by a cargo feature
  of the same name, so a build carries only the services it names. A profile
  names a protocol with `[services.NAME] kind = "…"`; a kind that this build
  lacks is refused when the profile loads.
- `wicket-fs` serves the executable and these crates alike: the temporary
  files and directories they make, which remove themselves.

Three ideas recur across these crates. A credential's source (the
environment, or a command that asks a secrets manager) is separate from how
it is applied (a header, a Basic pair, a query value, a request signature, a
database login, a TLS client certificate) and from where it may go (the hosts
or the service the profile binds it to). The launcher holds the real value and
the command holds a stand-in or nothing. And authorization stays where it can
be checked soundly: the proxy decides by host, method and path, and what a
permitted request may do is left to the service's own roles.

Four rules hold all of this up, and each is kept by structure, not by every
broker remembering it:

1. **An endpoint knows its peer.** A Unix socket of the launcher's sits in a
   directory only the run can reach. The proxy's TCP port asks for the run's
   secret, and a service on a TCP port asks for a password made for the run
   before it does anything else. General network access does not include
   loopback, so one run cannot knock on another's endpoints.
2. **A credential is shown only to a peer the launcher verified.** The proxy
   writes credentials only into TLS it verified itself. Services go through
   `Transport`, which verifies by default; plain text takes a line in the
   profile. One `Network` decides every address the launcher dials.
3. **Who may configure what is in the types.** A profile is three parts:
   `Grants`, which a project may request, and `Machine` and `Identities`,
   which only the account writes. A project request is a `Grants` value, so
   a project file with an account key does not parse. Narrowing a profile to
   a request keeps the account's side only for the hosts that remain.
4. **A credential is a handle, not a string.** `wicket-keyring` owns sources
   and lifetimes. Tokens issued during the run join the proxy's table the
   same way, with the hosts they may go to.

[src/brokers.rs](src/brokers.rs) starts the proxy and the services of a run on
one runtime with one keyring and one network. What they refuse or cannot do is
printed for the user at once and written to the audit record.

`lab/` is a company network in containers for testing all of this on one
machine: see [lab/README.md](lab/README.md).

Keep tool-specific launch settings in
the application layer and kernel grants in the policy layer. For example, on
macOS Gradle 9.5+ accepts a numeric loopback address, so selecting its address
needs no change to the shared Seatbelt profile. Gradle also opens a UDP cache
lock socket and uses TCP for daemon and test-worker communication. Those are
separate capabilities. The Gradle offline option controls dependency resolution.

The general `private_ipc` grant creates a directory under the random 0700 run
root. Seatbelt permits Unix socket bind and connect under that directory only,
in addition to any separately approved endpoints. Children share this grant.
The pathname construction and cleanup are launcher-owned. The mode provides
no host-wide port namespace or isolation between siblings in a single run.
A prebound TCP listener is a separate capability: fd 3 for a single listener,
or the per-port descriptor mapping for several. The npm adapter updates that
mapping when lifecycle scripts need different descriptor numbers.

The optional native Gradle test adapter lives in [src/app/gradle](src/app/gradle).
Wicket compiles the bundled Java sources with the selected JDK inside Seatbelt
and loads the agent in the build JVM and each Gradle `Test` JVM. It redirects
channel creation and socket address adaptation in Gradle's internal connectors.
A virtual port in Gradle's existing address format identifies a Unix socket
under the run's private directory. Gradle handles its own handshake, worker
lifecycle and results. The only extra Seatbelt rule allows binding and connecting
under that directory. Applications using ordinary JDK networking still encounter
the kernel's network restrictions. Changes to Gradle's internal classes require
testing against the corresponding release.

A second enforcement backend would be the next crate to extract. In that case
move the policy data model and its resolution tests first. Keep Seatbelt
generation, Darwin process spawning and its kernel tests together. Adding a
language or setting a tool's environment alone does not require another crate.

- [Options of a run](src/options.rs), [the library's API](src/sandbox.rs), [policy resolution](src/config.rs), [project approvals](src/requests.rs), [named profiles](src/permissions.rs), and [profiles brought in from elsewhere](src/policy_admin.rs)
- [Base Seatbelt policy](base.sb), [policy generation](src/policy.rs), [deny patterns](src/glob.rs), and [process spawning](src/process.rs)
- [Asking about a host](src/ask.rs), [lists sent while a command runs and event lines](src/control.rs), [the decider protocol](crates/wicket-egress/src/decider.rs), [the proxy's lists](crates/wicket-egress/src/lists.rs), [header edits](crates/wicket-egress/src/edits.rs), [credential shapes](crates/wicket-egress/src/shape.rs), and [the JVM agent](crates/wicket-egress/jvm/ProxyAgent.java)
- [Public registry broker](src/registry.rs) and [package caches](src/package_cache/)
- [Credential sources](crates/wicket-keyring/src/lib.rs), [network rules](crates/wicket-net/src/lib.rs), [egress proxy](crates/wicket-egress/src/lib.rs), [service endpoints](crates/wicket-service/src/lib.rs), and [how a run starts them](src/brokers.rs)
- [Disposable trials](src/trial.rs), [audit records](src/audit.rs), [learning a profile](src/learn.rs), [checking a Mac](src/doctor.rs), and [shell setup](src/shell/setup.rs)
