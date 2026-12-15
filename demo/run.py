"""Run two real installs in disposable projects and verify their CI reports."""
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

DEMO = Path(__file__).resolve().parent
CLI = DEMO.parent / "target/release/wicket"


def main():
    with tempfile.TemporaryDirectory(prefix="wicket-demo-") as tmp, \
            tempfile.TemporaryDirectory(prefix=".wicket-canary-", dir=Path.home()) as bait, \
            socket.socket() as listener:
        canary = Path(bait) / "demo-only.txt"
        canary.write_text("synthetic demonstration data\n")
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        for name, network in [("first", "--npm-registry-only"), ("second", "--offline")]:
            project = Path(tmp) / name
            shutil.copytree(DEMO / "project", project)
            settings = {"canary": str(canary), "port": port}
            (project / "demo-settings.json").write_text(json.dumps(settings))
            original = (project / "src/example.js").read_bytes()
            report = Path(tmp) / (name + ".json")
            args = ["--trial", "--strict-npm", network, "--trial-json", str(report), "--", "npm", "ci"]
            print(f"\n$ wicket --trial --strict-npm {network} --trial-json {name}.json -- npm ci", flush=True)
            subprocess.run([CLI, *args], cwd=project, check=True, timeout=120)
            data = json.loads(report.read_text())
            assert data["exit_code"] == 0 and data["dependency_paths"] > 0
            assert {"status": "M", "path": "src/example.js"} in data["changes"]
            assert (project / "src/example.js").read_bytes() == original
            assert not (project / "node_modules").exists()
            print("Original source after trial:", (project / "src/example.js").read_text().strip(), flush=True)


if __name__ == "__main__":
    main()
