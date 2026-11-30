# Running the tests

Run the commands from the repository root on a regular macOS account. The Rust test suite starts real Seatbelt children, a local HTTPS registry, and loopback listeners. It requires system Python 3, the Apple command-line utilities, and Node/npm discoverable through mise or nvm. Temporary settings are separate from the account's real shell configuration.

```sh
cargo test --locked
cargo build --locked --release
/usr/bin/python3 -IS tests/smoke/test_wicket.py
/usr/bin/python3 -IS tests/smoke/test_registry.py
```

`test_wicket.py` accepts an optional Node installation prefix. The Rust tests use disposable secrets, project trees, and cache fixtures. The separate smoke scripts exercise the release executable under the current account.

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
