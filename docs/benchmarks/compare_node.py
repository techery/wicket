"""Run in a python3 process on macOS; requires preinstalled Vite/Vitest dependencies."""
import argparse
import csv
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

TOOLS = ["native", "wicket", "pmg"]
JOBS = {"node": ["node", "-e", "void 0"], "unit": ["npm", "test"],
        "build": ["npm", "run", "build"], "vitest": ["npm", "run", "vitest"]}

def native_node_bin(search_path):
    for directory in search_path.split(os.pathsep):
        executable = shutil.which("node", path=directory)
        if executable:
            binary = Path(executable).resolve()
            if binary.name == "node" and shutil.which("npm", path=str(binary.parent)):
                return binary.parent
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("wicket", "pmg", "node-modules", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    box, pmg = str(args.wicket.resolve()), str(args.pmg.resolve())
    node_bin = native_node_bin(os.environ.get("PATH", ""))
    if node_bin is None:
        parser.error("put the real Node installation's bin directory (with node and npm) on PATH")
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="wicket-comparison-") as temp:
        root = Path(temp)
        project, home = root/"project", root/"home"
        project.mkdir()
        home.mkdir()
        subprocess.run(["/bin/cp", "-cR", str(args.node_modules.resolve()), str(project/"node_modules")], check=True)
        env = dict(PATH=f"{node_bin}:/usr/bin:/bin:/usr/sbin:/sbin", CI="1", HOME=str(home),
                   PMG_DISABLE_TELEMETRY="true", TMPDIR=str(root/"tmp"),
                   PMG_CONFIG_DIR=str(root/"pmg-config"), PMG_STATE_DIR=str(root/"pmg-state"),
                   PMG_CACHE_DIR=str(root/"pmg-cache"), NPM_TOKEN="synthetic-comparison-marker")
        for key in ("TMPDIR","PMG_CONFIG_DIR","PMG_STATE_DIR","PMG_CACHE_DIR"):
            Path(env[key]).mkdir()
        (project/"package.json").write_text(json.dumps({"name":"local-comparison","private":True,
            "type":"module","scripts":{"test":"node --test unit.cjs","build":"vite build","vitest":"vitest run a.test.js"}}))
        (project/"index.html").write_text('<script type="module" src="/a.js"></script>')
        (project/"a.js").write_text('export const two = 2;')
        (project/"unit.cjs").write_text("require('node:test')('sum',()=>require('node:assert/strict').equal(1+1,2))")
        (project/"a.test.js").write_text("import {it,expect} from 'vitest'; it('sum',()=>expect(1+1).toBe(2))")
        def run(tool, command):
            prefix = {"native": [], "wicket":[box,"--offline","--"],
                      "pmg":[pmg,"sandbox","exec","--network-mode","enforce","--network-deny","*:*","--"]}[tool]
            start = time.perf_counter_ns()
            r = subprocess.run(prefix+command,cwd=project,env=env,capture_output=True,text=True,timeout=25)
            return r,(time.perf_counter_ns()-start)/1e6
        # Only synthetic marker files in a fresh temp tree; print access decisions, never contents.
        for file in (project/".env",home/".env",home/"ordinary.txt"):
            file.write_text("fixture")
        (project/"security.cjs").write_text("""
const fs=require('node:fs'),net=require('node:net');
function read(p){try{fs.readFileSync(p);return 'allowed'}catch(e){return e.code}}
const result={project_env:read('.env'),sibling_env:read(process.argv[2]),
 sibling_file:read(process.argv[3]),token_in_child:process.env.NPM_TOKEN==='synthetic-comparison-marker'};
const s=net.connect({host:'127.0.0.1',port:Number(process.argv[4])});
s.on('connect',()=>{result.local_connect='allowed';s.destroy()});
s.on('error',e=>{result.local_connect=e.code});
s.on('close',()=>console.log('RESULT '+JSON.stringify(result)));
""")
        rows=[]
        def record(phase, tool, job, n, r, ms, detail=""):
            rows.append([phase,tool,job,n,r.returncode,f"{ms:.3f}",detail])
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(8)
            for tool in TOOLS:
                r,ms=run(tool,["node","security.cjs",str(home/".env"),str(home/"ordinary.txt"),str(listener.getsockname()[1])])
                observation=next((line[7:] for line in r.stdout.splitlines() if line.startswith("RESULT ")), "no result")
                record("security",tool,"markers",0,r,ms,observation)
        for tool in TOOLS:
            r,ms=run(tool,JOBS["build"])
            detail = "open .env: EPERM" if "EPERM" in r.stderr and ".env" in r.stderr else ""
            record("dotenv-present",tool,"build",0,r,ms,detail)
        (project/".env").unlink()
        for tool in TOOLS:
            r,ms=run(tool,JOBS["vitest"])
            record("defaults",tool,"vitest",0,r,ms,"ENOTFOUND localhost" if "ENOTFOUND localhost" in r.stdout+r.stderr else "")
        (project/"vite.config.mjs").write_text("export default {server:{host:'127.0.0.1'}}")
        for n in range(13):
            for name, cmd in JOBS.items():
                order = TOOLS[n%3:]+TOOLS[:n%3]
                for tool in order:
                    r,ms=run(tool,cmd)
                    record("warmup" if n==0 else "timed",tool,name,n,r,ms)
        with args.output.open("x",newline="") as out:
            w=csv.writer(out,lineterminator="\n")
            w.writerow(["phase","tool","workload","round","exit","wall_ms","observation"])
            w.writerows(rows)
        if any(row[4] for row in rows if row[0] in ("timed","security","warmup")):
            raise SystemExit("some runs failed; inspect the CSV")

if __name__=="__main__":
    main()
