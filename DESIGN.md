# How Wicket enforces a run

Wicket has a trusted launcher and a restricted child. The launcher resolves policy, prepares verified dependencies when requested, and starts the child with a generated Seatbelt profile. Kernel restrictions continue to apply when the child launches other programs. JavaScript adapters bridge npm and Node APIs to the allowed sockets.

## Policy resolution

The launcher obtains the account home from the operating system's user record. Personal configuration selects trusted toolchains, grants, and profiles. Directory configuration can narrow rights and declare requests. A local approval binds a request to a checkout and a digest. An applicable trusted profile can also authorize a request. In a signed workflow, the launcher verifies the profile against configured SSH allowed signers. Launchers, personal settings, signers, and credentials belong outside the project.

The resolved policy records paths and permissions before cache preparation and launch. The preview digest includes the launcher binary hash. Pinning it checks the resolved policy on that machine. It does not pin the whole project, the contents of all executables, or registry responses.

## Process and filesystem

The base profile starts with a default deny and grants the system runtime, project and private scratch directories, and explicit toolchain reads. The launcher passes paths as sandbox parameters. Deny rules are emitted after overlapping allows. The launcher constructs the child's environment and PATH, sets a private HOME and TMPDIR, and forwards standard streams, exit status, and cancellation signals. Descriptor inheritance is opt-in when spawning the child. The launcher waits for its direct child. A descendant that daemonizes can outlive that child under the same Seatbelt policy. Per-run brokers and relays stop when the launcher exits.

A normal run can modify project files. Trial mode instead snapshots the eligible tree, relocates its rules, runs against the copy, and compares filenames, contents and modes after completion. The report describes filesystem changes inside the trial. Console output, traffic to approved services, database mutations, and other effects outside that tree are separate from the report.

## Network paths

| Mode | Enforcement |
| --- | --- |
| Offline | The command receives no grant for creating network connections. |
| Public npm broker | Seatbelt permits a per-run Unix socket. The broker accepts supported HTTP methods for the fixed registry, resolves public addresses, and establishes TLS to that origin. The Node preload adapts npm's requests. |
| Named endpoints | The launcher opens approved loopback listeners before spawning. Node's listener adapter adopts the provided descriptors. Outbound loopback ports and Unix sockets are granted individually. Named external services use a relay to the configured host and port. |
| Strict or cached install | A trusted preparatory step retrieves permitted package data. The project installer consumes an isolated cache with networking off. Corporate npm credentials stay in the preparatory step. |

An approved TCP endpoint conveys the capabilities offered by the service behind it. Wicket does not inspect authorization at the SQL, HTTP route, or application level. A program accepting an inherited file or socket also inherits that capability.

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

## Implementation map

- [Policy resolution](src/config.rs), [project approvals](src/requests.rs), and [named profiles](src/permissions.rs)
- [Base Seatbelt policy](base.sb), [policy generation](src/policy.rs), and [process spawning](src/process.rs)
- [Public registry broker](src/registry.rs), [service relays](src/permissions/relays.rs), and [package caches](src/package_cache/)
- [Disposable trials](src/trial.rs), [audit records](src/audit.rs), and [shell setup](src/shell/setup.rs)
