"""macOS integration test using the public is-number tarball and a temporary pair of projects."""
import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

CLI = Path(__file__).resolve().parents[2] / "target/release/wicket"
SRI = "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng=="


def clone_id(path):
    # Darwin getattrlist: ATTR_CMNEXT_CLONEID, FSOPT_ATTR_CMN_EXTENDED.
    attrs = struct.pack("=HHIIIII", 5, 0, 0, 0, 0, 0, 0x100)
    out = ctypes.create_string_buffer(32)
    if ctypes.CDLL(None, use_errno=True).getattrlist(os.fsencode(path), attrs, out, len(out), 0x20):
        raise OSError(ctypes.get_errno(), str(path))
    return struct.unpack_from("=Q", out.raw, 4)[0]


def fixture(project):
    project.mkdir()
    (project / "package.json").write_text(json.dumps({
        "name": "cache-fixture", "version": "1.0.0", "dependencies": {"is-number": "7.0.0"},
        "scripts": {"postinstall": "node check.cjs"},
    }))
    cache = Path.home() / "Library/Caches/wicket"
    (project / "check.cjs").write_text("""
const fs = require('node:fs'), net = require('node:net'), assert = require('node:assert/strict');
const denied = e => ['EACCES','EPERM'].includes(e.code);
assert.throws(() => fs.readdirSync(CACHE), denied);
const s = net.connect(443, '127.0.0.1');
s.on('connect', () => { throw Error('network unexpectedly available'); });
s.on('error', e => { assert(denied(e)); fs.writeFileSync('hook-ran', 'yes'); });
""".replace("CACHE", json.dumps(str(cache))))
    (project / "pnpm-lock.yaml").write_text(f"""lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false
importers:
  .:
    dependencies:
      is-number:
        specifier: 7.0.0
        version: 7.0.0
packages:
  is-number@7.0.0:
    resolution: {{integrity: {SRI}}}
snapshots:
  is-number@7.0.0: {{}}
""")


def install(project, mode):
    result = subprocess.run([CLI, "--pnpm-cache", mode, "--", "pnpm", "install"],
                            cwd=project, capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (project / "hook-ran").read_text() == "yes"
    print(result.stderr.strip())
    return result


def verify():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = (Path(tmp).resolve() / name for name in ("first", "second"))
        fixture(a)
        fixture(b)
        install(a, "--npm-registry-only")
        second = install(b, "--offline")
        assert "pnpm seed hit" in second.stderr and "downloaded 0" in second.stdout
        fa, fb = (p / "node_modules/is-number/index.js" for p in (a, b))
        assert fa.stat().st_ino != fb.stat().st_ino
        shared = clone_id(fa)
        assert shared and shared == clone_id(fb), "test requires an APFS project volume"
        original = fb.read_bytes()
        fa.write_bytes(b"project-local change")
        assert fb.read_bytes() == original
        c = Path(tmp).resolve() / "third"
        fixture(c)
        install(c, "--offline")
        assert (c / "node_modules/is-number/index.js").read_bytes() == original
        print(f"Three projects, distinct inodes, shared APFS clone ID {shared}, independent writes and offline reuse.")
        bad = Path(tmp).resolve() / "wrong-integrity"
        fixture(bad)
        lock = bad / "pnpm-lock.yaml"
        lock.write_text(lock.read_text().replace(SRI, SRI.replace("41Ci", "51Ci")))
        for mode in ("--npm-registry-only", "--offline"):
            result = subprocess.run([CLI, "--pnpm-cache", mode, "--", "pnpm", "install"],
                                    cwd=bad, capture_output=True, text=True, timeout=90)
            assert result.returncode != 0, result.stdout
            expected = "SHA-512" if mode == "--npm-registry-only" else "seed absent"
            assert expected in result.stderr, result.stderr
            assert not (bad / "node_modules").exists() and not (bad / "hook-ran").exists()
        # An explicit pnpm flag also applies to wicket's host-side prefetch.
        offline_args = ["--pnpm-cache", "--npm-registry-only", "--", "pnpm", "install", "--offline"]
        explanation = subprocess.run([CLI, "explain", *offline_args], cwd=bad,
                                     capture_output=True, text=True, check=True)
        assert "fetch network: off (verified cache only)" in explanation.stdout
        offline = subprocess.run([CLI, *offline_args], cwd=bad, capture_output=True, text=True, timeout=90)
        assert offline.returncode != 0 and "seed absent" in offline.stderr, offline.stderr
        print("Rejected incorrect archive digest; no seed published and no project script executed.")


if __name__ == "__main__":
    verify()
