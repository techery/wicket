"""Exercise the installed npm, npx and node shims in an account configured as described in tests/README.md."""
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

WICKET = Path.home() / ".local/bin/wicket"
SHIMS = Path.home() / ".local/share/wicket/shims"


def run(cwd, *args, success=True):
    result = subprocess.run(args, cwd=cwd, env={**os.environ, "PATH": f"{SHIMS}:{os.environ['PATH']}"},
                            capture_output=True, text=True, timeout=30)
    if (result.returncode == 0) != success:
        raise AssertionError(f"{args} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout


def verify():
    with tempfile.TemporaryDirectory(prefix="wicket-shell-") as tmp:
        repo = Path(tmp).resolve()
        app = repo / "packages/web"
        app.mkdir(parents=True)
        (repo / ".wicket.toml").write_text("[files]\ndeny_read=['packages/web/private']\n")
        (app / "private").write_text("fixture")
        (app / ".wicket.toml").write_text("[commands.'npm ci']\nwrite_only=['node_modules']\n")
        (app / ".npmrc").write_text("audit=false\nfund=false\nupdate-notifier=false\n")
        with tarfile.open(app / "dep.tgz", "w:gz") as archive:
            data = b'{"name":"shell-fixture","version":"1.0.0"}'
            info = tarfile.TarInfo("package/package.json")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        (app / "package.json").write_text(json.dumps({
            "name": "shell-test", "version": "1.0.0",
            "dependencies": {"shell-fixture": "file:./dep.tgz"},
            "scripts": {"postinstall": "node hook.cjs", "test": "node offline.cjs"},
        }))
        (app / "hook.cjs").write_text("""
const fs = require('node:fs'), assert = require('node:assert/strict');
const denied = e => ['EPERM','EACCES'].includes(e.code);
assert.ok(process.env.WICKET_REGISTRY_SOCKET);
assert.throws(() => fs.readFileSync('private'), denied);
if (process.env.npm_command === 'ci') assert.throws(() => fs.writeFileSync('outside','x'), denied);
fs.writeFileSync('node_modules/receipt', 'ok');
""")
        (app / "offline.cjs").write_text("require('node:assert/strict').equal(process.env.WICKET_REGISTRY_SOCKET, undefined)")
        for name in ("npm", "npx", "node"):
            assert Path(run(app, "/bin/bash", "-c", 'command -v "$1"', "check", name).strip()) == SHIMS / name
        (app / "cli").write_text("""#!/usr/bin/env node
const fs = require('node:fs'), assert = require('node:assert/strict');
assert.equal(process.env.WICKET_REGISTRY_SOCKET, undefined);
assert.throws(() => fs.readFileSync('private'), e => ['EPERM','EACCES'].includes(e.code));
console.log('cli-ok');
""")
        (app / "cli").chmod(0o755)
        assert run(app, "./cli").strip() == "cli-ok"
        assert run(app, "node", "cli").strip() == "cli-ok"
        assert run(app, "npx", "--offline", "--call", "node cli").strip() == "cli-ok"
        details = run(app, str(WICKET), "explain", "--", "npm", "i")
        assert "network: npm-registry-only" in details and str(repo / ".wicket.toml") in details
        run(app, "/bin/bash", "-c", "npm i")
        run(app, "/bin/zsh", "-fc", "npm ci")
        assert (app / "node_modules/receipt").read_text() == "ok"
        run(app, "npm", "test")
        (app / ".wicket.toml").write_text("[files]\ndeny_reed=['bad']\n")
        run(app, "npm", "install", success=False)
        print("Passed npm, npx, node and env-node shebang, registry selection, offline npm test, npm ci write restrictions and invalid config.")


if __name__ == "__main__":
    verify()
