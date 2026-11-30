# Configure a project for Wicket

Use this guide when a developer asks you to write a Wicket configuration. Deliver a small change to the project, a separate proposal for permissions that require the account owner's approval, and the results of running each intended command.

## Inspect the project

Read the manifests, lockfiles, workspace definitions, CI jobs and test or server configuration as data. Follow package scripts through their pre- and post-hooks. Record each command's working directory, files it reads and writes, listening ports, outbound destinations and package registry. Ask the owner about unfamiliar services before granting access.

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

Paths are literal and relative to the configuration file. Use paths without wildcards, symbolic links or `..` components. Adjust the write directories to match actual outputs such as coverage or snapshots. An empty `write_only` list makes the project read-only. Nested write restrictions intersect. A registry cache mode may need to inspect a project's existing `.npmrc` to verify routing. A denied configuration file can therefore block preparation.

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
| Vite | Start with `--host 127.0.0.1 --port 5173 --strictPort` and one matching listener. Test HTTP, the WebSocket handshake and an update after changing a file. A separate HMR port needs its own grant. Check the served root and `server.watch.usePolling` if updates stall. |
| Unit tests and builds | Start offline. Check worker creation, output directories and watch mode. A tool that resolves `localhost` can need a numeric loopback address, even when the intended service is local. |
| Database integration tests | Grant one `connect_local` port or one canonical socket path in `connect_unix`. A Node test hosting its own server can request `listen_ephemeral = true` for an assigned loopback port. Add `connect_ephemeral = true` when its client also runs inside the same launch. |
| External API or migration | A named entry in `[services]` maps to one TCP host and port. Configure the client to use the Unix socket path in `WICKET_SERVICE_<UPPERCASE_NAME>` and to verify the remote TLS identity when applicable. Ordinary URL requests do not automatically use this relay. Use a disposable database for migration tests, including runs with `--trial`. |
| Browser tests | Identify where the browser, test runner and web server run. Check the installed browser version and writable report directories. Start with an external browser and one loopback listener on the restricted server. If the runner launches the server itself, verify that every wrapper passes the listening descriptor. |

## Review and verify

A checkout can propose access in a `[requests."npm test"]` table. Put filesystem restrictions under `[commands."npm test"]`. Inspect the effective request and its digest from the same directory and with the same arguments the developer or CI uses:

```sh
wicket explain --json -- npm test
wicket explain --json -- npm run build
wicket explain --json -- npm run dev
wicket explain --json --strict-npm --npm-registry-only -- npm ci
```

Review `resolved.project_request`, `resolved.fetch`, `resolved.runtime_network`, `active_runtime_endpoints`, filesystem rules and `trace`. An account owner can approve a reviewed checkout request with `wicket approve REQUEST_SHA256 -- npm test`. Where signed policies are required, select the matching signed profile. In CI, `--expect-policy-sha256` can pin the approved launch policy on the same runner. The digest includes local paths and the Wicket binary.

Exercise each permitted operation and a denied neighboring operation using disposable data. For Vite, run `wicket doctor vite --port 5173` from the served root while the server is running. For a database, verify the intended connection separately from a connection to a neighboring port. Report the effective file and network permissions, which rule supplied them, and what you actually ran. Identify scenarios that still need an owner, a browser, a database or a signed profile.
