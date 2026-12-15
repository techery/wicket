"""Run with Yarn 4.9.2 in the Corepack cache on a macOS Seatbelt host."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/release/wicket"
LOCK = (ROOT / "tests/fixtures/yarn4.lock").read_text()
PUBLIC = "npmScopes:\n  sindresorhus:\n    npmRegistryServer: https://registry.npmjs.org\n"
MANIFEST = {"name": "fixture", "private": True, "packageManager": "yarn@4.9.2",
            "dependencies": {"is-odd": "3.0.1", "@sindresorhus/is": "5.6.0"},
            "scripts": {"postinstall": "node hook.cjs"}}


def fixture(path, linker):
    path.mkdir()
    (path / "package.json").write_text(json.dumps(MANIFEST))
    (path / "yarn.lock").write_text(LOCK)
    (path / ".yarnrc.yml").write_text(PUBLIC + f"nodeLinker: {linker}\n")
    (path / "hook.cjs").write_text("""
const fs=require('node:fs'), net=require('node:net'), assert=require('node:assert/strict');
const denied=e=>['EPERM','EACCES'].includes(e.code);
assert.throws(()=>fs.readdirSync(MASTER),denied);
const s=net.connect(443,'127.0.0.1');
s.on('connect',()=>{throw Error('unexpected network')});
s.on('error',e=>{assert(denied(e));fs.writeFileSync('receipt','yes')});
""".replace("MASTER",json.dumps(str(Path.home()/"Library/Caches/wicket"))))


def run(path, *args, error=None):
    p = subprocess.run([CLI, *args], cwd=path, capture_output=True, text=True, timeout=90)
    output = p.stdout + p.stderr
    if error:
        assert p.returncode and error in output, output
    else:
        assert p.returncode == 0, output
    return output


def verify():
    with tempfile.TemporaryDirectory(prefix="wicket-yarn-") as tmp:
        first, second, third = [Path(tmp).resolve() / n for n in ["a", "b", "c"]]
        for path, linker in [(first,"pnp"),(second,"node-modules"),(third,"pnp")]:
            fixture(path,linker)
        run(first, "--npm-registry-only", "--", "yarn", "install")
        assert run(first, "--offline", "--", "yarn", "node", "-p", "require('is-odd')(3)").strip() == "true"
        cached = run(second, "--yarn-cache", "--offline", "--", "yarn", "install")
        assert "3 hits, 0 warmed" in cached and (second/"node_modules/is-odd").is_dir()
        assert all((p/"receipt").read_text()=="yes" for p in [first,second])
        zip_file = next((first/".yarn/cache").glob("is-odd-*.zip"))
        expected = hashlib.sha512(zip_file.read_bytes()).digest()
        zip_file.write_bytes(b"project-local change")
        run(third, "--yarn-cache", "--offline", "--", "yarn", "install")
        assert hashlib.sha512((third/".yarn/cache"/zip_file.name).read_bytes()).digest()==expected
        assert (third/"yarn.lock").read_text()==LOCK
        (third/".yarnrc.yml").write_text(PUBLIC.replace("registry.npmjs.org","private.invalid"))
        for network in ["--npm-registry-only","--offline"]:
            run(third, "--yarn-cache", network, "--", "yarn", "install", error="private or unresolved registry route")
        (third/".yarnrc.yml").write_text(PUBLIC)
        (third/"yarn.lock").write_text(LOCK.replace("89ee2e353c5a","99ee2e353c5a"))
        run(third, "--yarn-cache", "--npm-registry-only", "--", "yarn", "install", error="Yarn public cache bootstrap failed")
        run(third, "--yarn-cache", "--offline", "--", "yarn", "install", error="cache miss")
    print("Passed Yarn 4 public ZIPs, scoped and transitive packages, PnP, node_modules, offline hooks, changed routing and checksum rejection.")


if __name__ == "__main__":
    verify()
