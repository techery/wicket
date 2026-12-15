"""macOS integration tests. Optionally specify a Node prefix to test explicit grants."""
import io
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

CLI = Path(__file__).resolve().parents[2] / "target/release/wicket"

# A local package's actual npm lifecycle script checks each capability and
# leaves a receipt. Only synthetic test data is involved.
HOOK = """
const fs = require('node:fs');
const cp = require('node:child_process');
const assert = require('node:assert/strict');
const {project, secret} = require('./fixture.json');
const denied = e => ['EACCES', 'EPERM'].includes(e.code);
for (const path of [secret, project + '/link', project + '/.env.local']) {
  assert.throws(() => fs.readFileSync(path), denied);
  assert.throws(() => fs.writeFileSync(path, 'changed'), denied);
}
const child = cp.spawnSync('/bin/cat', [secret], {encoding: 'utf8'});
assert.notEqual(child.status, 0);
assert.equal(child.stdout, '');
assert.equal(process.env.WICKET_TEST_TOKEN, undefined);
for (const dir of [process.env.HOME, process.env.TMPDIR]) {
  fs.writeFileSync(dir + '/test', 'ok');
}
fs.writeFileSync(project + '/receipt', process.env.HOME);
"""


def package(project, secret):
    data = {
        "package.json": json.dumps({"name": "wicket-test", "version": "1.0.0",
                                    "scripts": {"postinstall": "node hook.cjs"}}),
        "fixture.json": json.dumps({"project": str(project), "secret": str(secret)}),
        "hook.cjs": HOOK,
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, value in data.items():
            contents = value.encode()
            entry = tarfile.TarInfo("package/" + name)
            entry.size = len(contents)
            archive.addfile(entry, io.BytesIO(contents))
    return buffer.getvalue()


def verify(prefix):
    with tempfile.TemporaryDirectory(prefix="wicket-test-") as tmp, \
            tempfile.TemporaryDirectory(prefix=".wicket-test-", dir=Path.home()) as home_fixture:
        base = Path(tmp).resolve()
        project = base / 'project "with quotes"'
        project.mkdir()
        secret = Path(home_fixture) / ".env"
        secret.write_text("synthetic test secret")
        (project / ".env.local").write_text("synthetic project secret")
        (project / "link").symlink_to(secret)
        readable = base / "explicit file"
        readable.write_text("explicit grant")
        payload = package(project, secret)
        # A project-local executable on the host PATH must never be used for discovery.
        decoy = project / "bin"
        decoy.mkdir()
        for name in ("node", "npm"):
            (decoy / name).write_text("#!/bin/sh\nexit 88\n")
            (decoy / name).chmod(0o755)

        class Registry(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/fixture.tgz":
                    return self.send_error(404)
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        def run(*args, expected=0, pass_fds=()):
            flags = ["--toolchain", prefix] if prefix else []
            result = subprocess.run(["/bin/bash", "-c", 'exec wicket "$@"', "bash", *flags, *args],
                                    cwd=project,
                                    env={**os.environ, "WICKET_TEST_TOKEN": "canary",
                                         "PATH": f"{CLI.parent}:{decoy}:{os.environ['PATH']}"},
                                    pass_fds=pass_fds, capture_output=True, text=True, timeout=30)
            if result.returncode != expected:
                raise AssertionError(f"{args} exited {result.returncode}\n{result.stdout}{result.stderr}")
            return result.stdout

        with HTTPServer(("127.0.0.1", 0), Registry) as server:
            port = server.server_port
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                run("--", "node", "-e", """
                    const s = require('node:net').connect(Number(process.argv[1]), '127.0.0.1');
                    s.on('connect', () => process.exit(1));
                    s.on('error', e => process.exit(['EPERM', 'EACCES'].includes(e.code) ? 0 : 2));
                """, str(port))
                (project / "package.json").write_text(json.dumps({
                    "name": "test-project", "version": "1.0.0",
                    "dependencies": {"wicket-test": f"http://127.0.0.1:{port}/fixture.tgz"},
                }))
                (project / ".npmrc").write_text("audit=false\nfund=false\nupdate-notifier=false\n")
                # General network access does not include this machine's own
                # ports, so the fixture's port is named.
                run("--network", "--connect-local", str(port), "--", "npm", "install")
            finally:
                server.shutdown()
                thread.join()

        assert secret.read_text() == "synthetic test secret"
        assert not Path((project / "receipt").read_text()).exists()
        assert (project / "node_modules/wicket-test/hook.cjs").is_file()
        # A launcher used by an IDE or a build tool can inherit an already-open
        # file. Its descriptor must be closed even though the parent passes it.
        with secret.open("rb") as stream:
            fd = fcntl.fcntl(stream.fileno(), fcntl.F_DUPFD, 128)
            try:
                run("--", "node", "-e", """
                    const assert = require('node:assert/strict');
                    assert.throws(() => require('node:fs').fstatSync(Number(process.argv[1])),
                                  e => e.code === 'EBADF');
                """, str(fd), pass_fds=(fd,))
            finally:
                os.close(fd)
        run("--read", str(readable), "--", "node", "-e", """
            const fs = require('node:fs'), assert = require('node:assert/strict');
            assert.equal(fs.readFileSync(process.argv[1], 'utf8'), 'explicit grant');
            assert.throws(() => fs.writeFileSync(process.argv[1], 'changed'),
                          e => ['EPERM', 'EACCES'].includes(e.code));
        """, str(readable))
        run("--", "/bin/sh", "-c", "exit 37", expected=37)
        run("--project", str(Path.home()), "--", "true", expected=2)
        print("Passed npm install, child isolation, symlink, environment, grants, network, cleanup and exit-status checks.")


if __name__ == "__main__":
    if not CLI.is_file():
        sys.exit("build the CLI first with cargo build --release --locked")
    if len(sys.argv) > 2:
        sys.exit("usage: /usr/bin/python3 -IS tests/smoke/test_wicket.py [NODE_INSTALL_PREFIX]")
    verify(sys.argv[1] if len(sys.argv) == 2 else None)
