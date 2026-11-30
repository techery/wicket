"""Kernel/real npm lifecycle tests. --live also downloads a pinned public package."""
import argparse
import json
from pathlib import Path
import select
import socket
import subprocess
import tempfile

CLI = Path(__file__).resolve().parents[2] / "target/release/wicket"

HOOK = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const http = require('node:http');
const dgram = require('node:dgram');
const {port, unix} = require('./targets.json');
const broker = process.env.WICKET_REGISTRY_SOCKET;

function denied(address) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(address);
    socket.once('connect', () => { socket.destroy(); reject(new Error('unexpected connection')); });
    socket.once('error', e => ['EPERM', 'EACCES'].includes(e.code) ? resolve() : reject(e));
  });
}

function status(host) {
  return new Promise((resolve, reject) => {
    const req = http.get({socketPath: broker, path: '/', headers: {Host: host}}, res => {
      res.resume();
      resolve(res.statusCode);
    });
    req.once('error', reject);
  });
}

async function main() {
  const udp = dgram.createSocket('udp4');
  try {
    await assert.rejects(new Promise((resolve, reject) => {
      udp.once('error', reject);
      udp.send(Buffer.from('test'), port, '127.0.0.1', e => e ? reject(e) : resolve());
    }), e => ['EPERM', 'EACCES'].includes(e.code));
  } finally {
    udp.close();
  }
  await denied({host: '127.0.0.1', port});
  await denied({host: '192.0.2.1', port: 443});
  await denied({path: unix});
  await denied({path: '/private/var/run/mDNSResponder'});
  assert.equal(await status('example.org'), 403);
  fs.writeFileSync('receipt', 'hook ran');
}
main().catch(e => { console.error(e); process.exitCode = 1; });
"""


def run(project, *args):
    result = subprocess.run([str(CLI), "--npm-registry-only", "--", *args],
                            cwd=project, capture_output=True, text=True, timeout=90)
    if result.returncode:
        raise AssertionError(f"{args} returned {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout


def verify(live):
    with tempfile.TemporaryDirectory(prefix="wicket-registry-test-") as tmp:
        project = Path(tmp).resolve()
        (project / "package.json").write_text(json.dumps({
            "name": "registry-test", "version": "1.0.0",
            "scripts": {"postinstall": "node hook.cjs"},
        }))
        (project / ".npmrc").write_text("fund=false\nupdate-notifier=false\nfetch-retries=0\naudit=false\n")
        (project / "hook.cjs").write_text(HOOK)
        # Real listening sockets distinguish kernel denial from a refused connection.
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp, \
                socket.socket(socket.AF_UNIX) as unix:
            tcp.bind(("127.0.0.1", 0))
            tcp.listen()
            port = tcp.getsockname()[1]
            udp.bind(("127.0.0.1", port))
            unix_path = str(project / "other.sock")
            unix.bind(unix_path)
            unix.listen()
            (project / "targets.json").write_text(json.dumps({"port": port, "unix": unix_path}))
            run(project, "npm", "install")
            assert (project / "receipt").read_text() == "hook ran"
            assert not select.select([tcp, udp, unix], [], [], 0)[0]
        if live:
            run(project, "npm", "install", "--ignore-scripts", "--save-exact", "is-number@7.0.0")
            installed = json.loads((project / "node_modules/is-number/package.json").read_text())
            assert installed["version"] == "7.0.0"
            lock = json.loads((project / "package-lock.json").read_text())
            assert lock["packages"]["node_modules/is-number"]["resolved"] == \
                "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"
            # Exercise the gzip-encoded npm audit POST through the same gateway.
            audit = json.loads(run(project, "npm", "audit", "--audit=true", "--audit-level=none", "--json"))
            assert audit["auditReportVersion"] == 2
            # Fresh HOME/cache. Exercise a lockfile-only fetch in a new sandbox.
            run(project, "npm", "ci", "--ignore-scripts")
        print("Passed real npm hook, TCP, UDP, DNS, Unix-socket and foreign-host denial checks.")
        if live:
            print("Passed registry metadata, tarball, audit, lockfile URL and npm ci checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    verify(parser.parse_args().live)
