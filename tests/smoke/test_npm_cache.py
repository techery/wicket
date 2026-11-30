"""Live strict npm ci and disposable-project smoke test on macOS."""
import json
import subprocess
import tempfile
from pathlib import Path

CLI = Path(__file__).resolve().parents[2] / "target/release/wicket"
SRI = "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng=="
URL = "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"


def fixture(path, digest=SRI):
    path.mkdir()
    manifest = {"name": "fixture", "version": "1.0.0", "dependencies": {"is-number": "7.0.0"}}
    lock = {"lockfileVersion": 3, "packages": {"": manifest, "node_modules/is-number":
            {"version": "7.0.0", "resolved": URL, "integrity": digest}}}
    (path / "package-lock.json").write_text(json.dumps(lock))
    manifest["scripts"] = {"postinstall": "node hook.cjs"}
    (path / "package.json").write_text(json.dumps(manifest))
    (path / "hook.cjs").write_text("""
const assert = require('node:assert/strict');
const fs = require('node:fs');
assert(require('is-number')(3));
assert.equal(process.env.WICKET_REGISTRY_SOCKET, undefined);
const socket = require('node:net').connect(443, '127.0.0.1');
socket.on('connect', () => process.exit(9));
socket.on('error', e => {
  assert(['EACCES', 'EPERM'].includes(e.code));
  fs.writeFileSync('receipt', 'ok');
});
""")


def install(path, *args, success=True):
    p = subprocess.run([CLI, "--strict-npm", *args, "--", "npm", "ci"], cwd=path,
                       text=True, capture_output=True, timeout=150)
    assert (p.returncode == 0) == success, (p.stdout, p.stderr)
    return p.stderr


def verify():
    with tempfile.TemporaryDirectory() as directory:
        a, b, bad = (Path(directory).resolve() / name for name in ("a", "b", "bad"))
        fixture(a)
        fixture(b)
        fixture(bad, SRI.replace("41Ci", "51Ci"))
        install(a, "--npm-registry-only")
        assert (a / "receipt").read_text() == "ok"
        entry = Path("node_modules/is-number/index.js")
        original = (a / entry).read_bytes()
        (a / entry).write_bytes(b"local change")
        report = install(b, "--offline", "--trial")
        assert 'A "receipt"' in report and not (b / entry).exists()
        install(b, "--offline")
        assert (b / entry).read_bytes() == original
        assert "SHA-512" in install(bad, "--npm-registry-only", success=False)
        assert "offline cache" in install(bad, "--offline", success=False)
        assert not (bad / "receipt").exists() and not (bad / "node_modules").exists()
        print("Passed strict public npm ci, offline hooks, trial, independent reuse, and checksum rejection.")


if __name__ == "__main__":
    verify()
