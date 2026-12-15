# Node process benchmarks on macOS

This harness times a small Node process, an npm unit test, a Vite build and a Vitest run. Each workload runs directly, under Wicket with `--offline`, and under SafeDep PMG with `sandbox exec --network-mode enforce --network-deny '*:*'`. The modes have different filesystem and loopback permissions. The harness records their behavior against a few synthetic markers alongside the timings.

## Run

Use an APFS volume, a supported Node installation on `PATH`, the release build of Wicket, the Darwin PMG CLI, and an installed dependency tree containing Vite and Vitest. Run from the repository root. Select a new output filename for each run.

```sh
python3 docs/benchmarks/compare_node.py \
  --wicket ./target/release/wicket \
  --pmg /path/to/pmg \
  --node-modules /path/to/web/node_modules \
  --output /tmp/wicket-node-run.csv
```

The harness creates a temporary project, clones the dependency tree, sets up synthetic files, exercises a local TCP listener, and rotates the order of the three tools. The CSV includes one warm-up and twelve timed rounds for each workload. An exit code accompanies every sample. The dotenv and default Vitest probes run separately from the timing rounds. Personal Wicket policy and toolchain discovery still use the account running the harness.

## Example results

The recorded run predates the project rename. The tool label in the CSV has been updated to Wicket. The recorded run used macOS 27.2.1 on arm64, Node 24.22.3, npm 11.19.1, Vite 6.4.6, Vitest 5.1.1, Wicket 0.7.0 and PMG 0.37.0. Values are median end-to-end wall times in milliseconds from the twelve timed rounds in the [raw CSV](2026-11-30-node.csv).

| Command | Direct | Wicket | PMG |
| --- | ---: | ---: | ---: |
| `node -e 'void 0'` | 23 | 35 | 223 |
| `npm test` (Node test runner) | 145 | 255 | 367 |
| `npm run build` (Vite) | 194 | 330 | 400 |
| `npm run vitest` | 273 | 395 | 490 |

These measurements describe short-lived commands on one machine. Long-running server CPU, hot reload latency and install performance require separate measurements.
