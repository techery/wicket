"""Real Seatbelt, detached signatures and a private HTTPS registry fixture."""
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import socket
import signal
import socketserver
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
import base64

EXE, TOOLCHAIN = sys.argv[1:]


def command(home, cwd, args, expect=0, *, preview=False):
    env = dict(os.environ, WICKET_FIXTURE_ACCOUNT=str(home), WICKET_FIXTURE_ARGS=json.dumps(
        ["wicket", "--toolchain", TOOLCHAIN, *args]), FIXTURE_BEARER="opaque-fixture-value")
    env.pop("WICKET_FIXTURE_PREVIEW", None)
    if preview:
        env["WICKET_FIXTURE_PREVIEW"] = "1"
    p = subprocess.run([EXE, "--nocapture", "--exact", "app::permissions_end_to_end"], cwd=cwd, env=env,
                       text=True, capture_output=True, timeout=50)
    assert p.returncode == expect, (p.returncode, p.stdout, p.stderr)
    return p


def preview_policy(home, cwd, args):
    result = command(home, cwd, ["--json", *args], preview=True)
    # The Rust test harness writes its own banner before the CLI output.
    return json.loads(result.stdout[result.stdout.index("{"):])



def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def sign(key, profile):
    profile.with_suffix(".toml.sig").unlink(missing_ok=True)
    run("/usr/bin/ssh-keygen", "-Y", "sign", "-f", key, "-n",
        "wicket-policy-v1." + profile.stem, profile)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(self.request.recv(4))


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def network(home, project, policies, key, audit):
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as backend, \
            socketserver.UnixStreamServer(str(project.parent / "db.sock"), Echo) as unix, \
            socket.socket() as available, socket.socket() as other:
        serve(backend)
        serve(unix)
        available.bind(("127.0.0.1", 0))
        listen = available.getsockname()[1]
        available.close()
        other.bind(("127.0.0.1", 0))
        other.listen()
        denied = other.getsockname()[1]
        port = backend.server_address[1]
        profile = policies / "dev.toml"
        profile.write_text(f'listen_local=[{listen}]\nconnect_local=[{port}]\nconnect_unix=["{unix.server_address}"]\n'
                           f'[services]\napi="localhost:{port}"\n')
        sign(key, profile)
        (project / "probe.cjs").write_text("""
const net=require('node:net'), assert=require('node:assert/strict');
const echo = opts => new Promise((resolve,reject)=>{
  const s=net.connect(opts,()=>s.write('ping')); s.on('error',reject);
  s.on('data',buf=>{s.end();assert.equal(buf.toString(),'ping');resolve()});
});
const bind=(port,host)=>new Promise((resolve,reject)=>{
  const s=net.createServer();s.once('error',reject);s.listen(port,host,()=>s.close(resolve));
});
(async()=>{
  const [listen, port, denied, unix] = process.argv.slice(2);
  const refused = e=>['EPERM','EACCES'].includes(e.code);
  await echo({host:'127.0.0.1',port:+port});
  await echo({path:unix});
  await echo({path:process.env.WICKET_SERVICE_API});
  await bind(+listen,'127.0.0.1');
  await assert.rejects(bind(+listen,'0.0.0.0'),refused);
  await assert.rejects(bind(0,'127.0.0.1'),refused);
  await assert.rejects(echo({host:'127.0.0.1',port:+denied}),refused);
})().catch(e=>{console.error(e);process.exitCode=1});
""")
        args = ["--audit-dir", str(audit), "--audit-job", "ci-42", "--policy", "dev",
                "--", "node", "probe.cjs", str(listen), str(port), str(denied), unix.server_address]
        preview = preview_policy(home, project, args)
        assert preview["resolved"]["verified_principal"] == "team"
        assert preview["active_runtime_endpoints"]["services"]["api"]
        narrowed = preview_policy(home, project, ["--offline", *args])
        assert narrowed["active_runtime_endpoints"] is None
        assert narrowed["resolved"]["runtime_network"] == "off"
        command(home, project, ["--expect-policy-sha256", preview["policy_sha256"], *args])
        [log] = audit.iterdir()
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        assert [r["event"] for r in rows] == ["start", "policy", "launch", "child_exit", "finish"]
        assert rows[1]["data"]["resolved"]["verified_principal"] == "team"
        assert rows[3]["data"]["status"] == 0
        assert rows[3]["data"]["relay_activity"]["api"]["connected"] == 1
        (project / "package.json").write_text(json.dumps({"name":"web","scripts":{"dev":"node probe.cjs"}}))
        with (policies.parent/"config.toml").open("a") as conf:
            conf.write(f'\n[projects."{project}".commands."npm run dev"]\npolicy="dev"\n')
        command(home, project, ["--","npm","run","dev","--",str(listen),str(port),str(denied),unix.server_address])
        (project / "serve.cjs").write_text("""
const http=require('node:http'),fs=require('node:fs');
const server=http.createServer((req,res)=>{res.end('wicket-http');server.close()});
server.listen(Number(process.argv[2]),'127.0.0.1',()=>fs.writeFileSync('ready','yes'));
""")
        (project / "package.json").write_text(json.dumps({"name":"web","scripts":{"dev":"node serve.cjs"}}))
        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(command, home, project, ["--","npm","run","dev","--",str(listen)])
            for _ in range(150):
                if (project/"ready").exists() or task.done(): break
                time.sleep(.02)
            if task.done(): task.result()
            assert (project/"ready").is_file()
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{listen}/", timeout=3) as response:
                assert response.read()==b"wicket-http"
            task.result()
        (project / ".wicket.toml").write_text('[defaults]\nnetwork="off"\n')
        command(home, project, ["--policy","dev","--","node","-e",
            f"require('net').connect({port},'127.0.0.1').on('error',e=>process.exit(e.code==='EPERM'?0:1)).on('connect',()=>process.exit(1))"])
        (project / ".wicket.toml").unlink()
        profile.write_text(profile.read_text() + "\n# changed after signing\n")
        previous = set(audit.iterdir())
        p = command(home, project, args, 2)
        assert "signature verification failed" in p.stderr
        [failure_log] = set(audit.iterdir()) - previous
        events = [json.loads(line) for line in failure_log.read_text().splitlines()]
        assert [row["event"] for row in events] == ["start", "finish"]
        assert events[-1]["data"] == {"status": 2, "outcome": "launcher_error"}

        nested = project / "subproject"
        misplaced_audit = project / "logs"
        nested.mkdir()
        misplaced_audit.mkdir(mode=0o700)
        result = command(home, nested, ["--audit-dir", str(misplaced_audit), "--", "true"], 2)
        assert "audit directory and project must be disjoint" in result.stderr
        assert list(misplaced_audit.iterdir()) == []


def ephemeral(home, project, policies, key):
    profile = policies / "pair.toml"
    profile.write_text("listen_ephemeral=true\nconnect_ephemeral=true\nconnect_local=[5432]\n")
    sign(key, profile)
    request = project / ".wicket.toml"
    request.write_text('[requests."npm test"]\nlisten_ephemeral=true\nconnect_ephemeral=true\n')
    (project / "package.json").write_text(json.dumps({"scripts": {"test": "node pair.cjs"}}))
    (project / "pair.cjs").write_text("""
const assert = require('node:assert/strict'), fs = require('node:fs'), net = require('node:net');
const [me,other] = process.argv.slice(2);
const timeout = setTimeout(() => process.exit(20), 6500);
async function connect(port) {
  return new Promise((ok, fail) => {
    const s = net.connect(port, '127.0.0.1');
    s.once('error',fail); s.once('data',data=>{s.end();ok(String(data))});
  });
}
const server = net.createServer(s=>s.end(me));
server.listen(0, '127.0.0.1', async () => {
  try {
    const {address,port} = server.address(); assert.equal(address,'127.0.0.1');
    assert.equal(Number(process.env.WICKET_EPHEMERAL_PORT),port);
    fs.writeFileSync(me+'.port',String(port));
    while (!fs.existsSync(other+'.port')) await new Promise(ok=>setTimeout(ok,15));
    const otherPort = Number(fs.readFileSync(other+'.port')); assert.notEqual(port,otherPort);
    assert.equal(await connect(port), me);
    await assert.rejects(connect(otherPort), e=>e.code==='EPERM'||e.code==='EACCES');
    fs.writeFileSync(me+'.done','ok');
    while (!fs.existsSync(other+'.done')) await new Promise(ok=>setTimeout(ok,15));
    server.close(); clearTimeout(timeout);
  } catch(e) { console.error(e); process.exit(1); }
});
""")
    opts = ["--policy", "pair", "--require-signed-policy", "--", "npm", "--silent", "test", "--"]
    preview = preview_policy(home, project, opts + ["a", "b"])
    assert preview["active_runtime_endpoints"]["connect_local"] == []
    assert preview["resolved"]["project_request"]["approval"] == "profile pair"
    with ThreadPoolExecutor(2) as pool:
        calls = [pool.submit(command, home, project, opts + pair) for pair in (["a","b"], ["b","a"])]
        for call in calls: call.result()
    for name in ["a", "b"]:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", int((project/(name+".port")).read_text())))
    # A listen-only grant never implies outbound access to its own listener.
    request.write_text('[requests."npm test"]\nlisten_ephemeral=true\n')
    (project / "pair.cjs").write_text("""
const net=require('node:net'),fs=require('node:fs');
const server=net.createServer();
server.listen(0,'127.0.0.1',()=>{
  const port=server.address().port;
  net.connect(port,'127.0.0.1').on('connect',()=>process.exit(9)).on('error',e=>{
    if(e.code!=='EPERM' && e.code!=='EACCES') process.exit(8);
    fs.writeFileSync('cancel.port',String(port));
  });
});
""")
    env = dict(os.environ, WICKET_FIXTURE_ACCOUNT=str(home), WICKET_FIXTURE_ARGS=json.dumps(
        ["wicket", "--toolchain", TOOLCHAIN, *opts]))
    task = subprocess.Popen([EXE,"--nocapture","--exact","app::permissions_end_to_end"],
        cwd=project,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        for _ in range(200):
            if (project/"cancel.port").exists() or task.poll() is not None: break
            time.sleep(.02)
        assert (project/"cancel.port").is_file()
        task.send_signal(signal.SIGINT)
        task.communicate(timeout=5)
        assert task.returncode == 130, task.returncode
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",int((project/"cancel.port").read_text())))
    finally:
        if task.poll() is None:
            task.terminate()
            task.communicate(timeout=5)
    request.write_text(request.read_text() + "connect_local=[9999]\n")
    failure = command(home, project, opts + ["a","b"], 2)
    assert "connect_local 9999" in failure.stderr
    request.unlink()


class Registry(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.calls.append((self.path, self.headers.get("Authorization")))
        if self.server.redirect:
            self.send_response(302)
            self.send_header("Location", "/wrong-target")
            self.end_headers()
            return
        payload = self.server.archive
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def registry(home, project, policies, key, audit):
    cert, tlskey = home / "ca.pem", home / "server.key"
    cfg = home / "cert.cnf"
    cfg.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n")
    run("/usr/bin/openssl","req","-new","-x509","-nodes","-newkey","rsa:2048","-days","1","-config",cfg,"-keyout",tlskey,"-out",cert)
    with http.server.ThreadingHTTPServer(("127.0.0.1",0), Registry) as server:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,tlskey)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        server.calls,server.redirect=[],False
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data=b'{"name":"@corp/test","version":"1.0.0"}'
            entry=tarfile.TarInfo("package/package.json")
            entry.size=len(data)
            tar.addfile(entry,io.BytesIO(data))
        server.archive=buf.getvalue()
        serve(server)
        base=f"https://localhost:{server.server_port}/repository/npm"
        profile=policies/"corp.toml"
        profile.write_text(f'[npm_registry]\nbase_url="{base}"\nscopes=["@corp"]\nca_file="{cert}"\ntoken_env="FIXTURE_BEARER"\n')
        sign(key,profile)
        manifest={"name":"demo","version":"1.0.0","dependencies":{"@corp/test":"1.0.0"},
                  "scripts":{"postinstall":"node hook.cjs"}}
        (project/"hook.cjs").write_text("""
const assert=require('node:assert/strict');
assert.equal(process.env.FIXTURE_BEARER,undefined);
assert.equal(process.env.WICKET_REGISTRY_SOCKET,undefined);
require('net').connect(443,'127.0.0.1').on('error',e=>assert.equal(e.code,'EPERM')).on('connect',()=>process.exit(1));
""")
        path="/@corp/test/-/test-1.0.0.tgz"
        pkg={"version":"1.0.0","resolved":base+path,"integrity":"sha512-"+base64.b64encode(hashlib.sha512(server.archive).digest()).decode()}
        lock={"name":"demo","lockfileVersion":3,"packages":{"":manifest,"node_modules/@corp/test":pkg}}
        (project/"package.json").write_text(json.dumps(manifest))
        lockpath=project/"package-lock.json"
        lockpath.write_text(json.dumps(lock))
        args=["--policy","corp","--require-signed-policy","--audit-dir",str(audit),"--","npm","ci"]
        preview = preview_policy(home, project, args)
        assert preview["resolved"]["fetch"] == base and preview["resolved"]["runtime_network"] == "off"
        assert preview["active_runtime_endpoints"] is None
        assert "opaque-fixture-value" not in json.dumps(preview)
        assert server.calls == []
        command(home, project, ["--expect-policy-sha256", "0" * 64, *args], 2)
        assert server.calls == [] and not (project/"node_modules/@corp/test").exists()

        command(home,project,args)
        assert (project/"node_modules/@corp/test/package.json").is_file()
        assert server.calls==[("/repository/npm"+path,"Bearer opaque-fixture-value")]
        server.redirect=True
        command(home,project,args,2)
        assert len(server.calls)==2 and server.calls[-1]==server.calls[0]
        server.redirect=False
        server.archive=b"incorrect"
        command(home,project,args,2)
        assert len(server.calls)==3
        pkg["resolved"]=base+path.replace("@corp","@other")
        lockpath.write_text(json.dumps(lock))
        command(home,project,args,2)
        assert len(server.calls)==3
        assert all("opaque-fixture-value" not in f.read_text() for f in audit.iterdir())


with tempfile.TemporaryDirectory(dir="/private/tmp",prefix="wicket-perms-") as tmp:
    root=Path(tmp)
    home, project, audit = root/"account", root/"project", root/"audit"
    policies=home/".config/wicket/policies"
    policies.mkdir(parents=True)
    project.mkdir()
    audit.mkdir(mode=0o700)
    key=home/"signing"
    run("/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",key)
    (policies.parent/"allowed_signers").write_text("team "+key.with_suffix(".pub").read_text())
    (policies.parent/"config.toml").write_text('[policy_trust]\nprincipal="team"\n')
    command(home, project, ["--require-signed-policy", "--", "true"], 2)
    network(home,project,policies,key,audit)
    ephemeral(home,project,policies,key)
    registry(home,project,policies,key,audit)
