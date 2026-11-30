"""Run an external Playwright client against npm run dev with a single local port."""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

tests = Path(__file__).resolve().parent
exe, toolchain = sys.argv[1:]
modules = Path(os.environ["WICKET_E2E_VITE_MODULES"]).resolve(strict=True)
with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="wicket-browser-") as tmp:
    project = Path(tmp) / "project"
    home = Path(tmp) / "account"
    policies = home / ".config/wicket/policies"
    policies.mkdir(parents=True)
    (policies / "web.toml").write_text("listen_ephemeral=true\n")
    shutil.copytree(tests / "fixtures/vite-browser", project)
    subprocess.run(["/bin/cp", "-cR", str(modules), str(project / "node_modules")], check=True)
    env = dict(os.environ, WICKET_FIXTURE_ACCOUNT=str(home), WICKET_FIXTURE_ARGS=json.dumps(
        ["wicket", "--toolchain", toolchain, "--policy", "web", "--", "npm", "run", "dev"]))
    env.pop("WICKET_FIXTURE_PREVIEW", None)
    with subprocess.Popen([exe, "--nocapture", "--exact", "app::permissions_end_to_end"],
                          cwd=project, env=env) as server:
        try:
            ready = project / "ready"
            deadline = time.monotonic() + 30
            while not ready.exists():
                if server.poll() is not None:
                    raise RuntimeError(f"Vite exited with status {server.returncode}")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Vite did not publish its assigned port")
                time.sleep(0.05)
            port = int(ready.read_text())
            subprocess.run([str(Path(toolchain) / "bin/node"), str(tests / "vite_browser.cjs"),
                            f"http://127.0.0.1:{port}/", str(project / "index.html")],
                           check=True, timeout=60)
        finally:
            if server.poll() is None:
                server.send_signal(signal.SIGINT)
                try:
                    server.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill()
                    raise
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", port)) != 0, "Vite still accepts connections"
