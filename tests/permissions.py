"""Real Seatbelt, detached signatures and a private HTTPS registry fixture."""
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import re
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


def gradle(home, project, policies, key):
    profile = policies / "gradle.toml"
    profile.write_text("gradle_in_process=true\n")
    sign(key, profile)
    wrapper = project / "gradlew"
    wrapper.write_text('#!/bin/sh\nexec python3 -IS gradle_probe.py\n')
    wrapper.chmod(0o755)
    sdk = project.parent / "sdk"
    for folder in ("platforms/v1", "build-tools/v1", "licenses"):
        (sdk / folder).mkdir(parents=True)
        (sdk / folder / "data").write_text("fixture")
    (project / ".env").write_text("private fixture")
    (project / "gradle_probe.py").write_text("""
import errno, os, socket
from pathlib import Path
def denied(call):
    try:
        call()
    except OSError as error:
        assert error.errno in (errno.EPERM, errno.EACCES), error
    else:
        raise AssertionError("unexpected grant")
assert os.environ["GRADLE_DAEMON_BIND_ADDRESS"] == "127.0.0.1"
denied(lambda: Path(".env").read_bytes())
sdk = Path(os.environ["ANDROID_HOME"])
assert {"platforms", "build-tools", "licenses"} <= set(os.listdir(sdk))
assert "v1" in os.listdir(sdk / "platforms")
assert (sdk / "platforms/v1/data").read_text() == "fixture"
denied(lambda: (sdk / "build-tools/v1/data").read_bytes())
denied(lambda: (sdk / "licenses/data").read_bytes())
with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
    udp.bind(("0.0.0.0", 0))
    Path("udp-port").write_text(str(udp.getsockname()[1]))
    udp.settimeout(4)
    denied(lambda: udp.recv(8))
    denied(lambda: udp.sendto(b"fixture", ("127.0.0.1", 9)))
    denied(lambda: tcp.bind(("127.0.0.1", 0)))
    denied(lambda: tcp.connect(("127.0.0.1", 9)))
""")
    python = str(Path(sys.base_prefix).resolve())
    args = ["--toolchain", python, "--policy", "gradle", "--require-signed-policy",
            "--android-sdk", str(sdk), "--read", str(sdk / "platforms/v1"), "--", "./gradlew"]
    preview = preview_policy(home, project, args)["resolved"]
    assert set(preview["list_directories"]) == {str(sdk), str(sdk / "platforms"), str(sdk / "build-tools")}
    with ThreadPoolExecutor(max_workers=1) as pool, socket.socket(type=socket.SOCK_DGRAM) as sender:
        result = pool.submit(command, home, project, args)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and not result.done():
            path = project / "udp-port"
            port = path.read_text() if path.exists() else ""
            if port:
                sender.sendto(b"fixture", ("127.0.0.1", int(port)))
                break
            time.sleep(0.02)
        result.result()
    command(home, project, ["--policy", "gradle", "--", "/usr/bin/true"], expect=2)
    command(home, project, ["--offline", "--android-sdk", str(sdk), "--", "./gradlew"], expect=2)
    profile.write_text("gradle_in_process=true\nconnect_local=[5432]\n")
    sign(key, profile)
    command(home, project, args, expect=2)


def private_ipc(home, project, policies, key):
    profile = policies / "ipc.toml"
    profile.write_text("private_ipc = true\n")
    sign(key, profile)
    probe = Path(__file__).parent / "fixtures/devtools/private_ipc.py"
    (project / "api.py").write_bytes(probe.read_bytes())
    # Use atomic project files as a rendezvous independently of Wicket's stdio mode.
    opts = ["--toolchain", str(Path(sys.base_prefix).resolve()), "--policy", "ipc",
            "--require-signed-policy", "--", "python3", "-IS", "api.py"]
    preview = preview_policy(home, project, opts)
    assert preview["active_runtime_endpoints"]["private_ipc"] is True
    narrowed = preview_policy(home, project, ["--offline", *opts])
    assert narrowed["active_runtime_endpoints"] is None
    command(home, project, ["--offline", "--policy", "ipc", "--", "sh", "-ec",
                            'test -z "${WICKET_IPC_DIR+x}"'])
    with socket.socket(socket.AF_UNIX) as foreign, socket.socket() as tcp:
        foreign.bind(str(project / "foreign.sock"))
        foreign.listen()
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        port = str(tcp.getsockname()[1])
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(command, home, project, [*opts, a, b, port])
                    for a, b in [("ipc-a", "ipc-b"), ("ipc-b", "ipc-a")]]
            for job in jobs:
                job.result()
        locations = [(project / name).read_text() for name in ["ipc-a", "ipc-b"]]
        assert locations[0] != locations[1]
        assert all(not Path(path).parent.exists() for path in locations)


EGRESS_PROBE = r"""
const net = require('node:net');
const proxy = new URL(process.env.HTTPS_PROXY);
// What a client that takes its proxy from the environment sends unasked.
const login = 'Proxy-Authorization: Basic ' +
  Buffer.from(decodeURIComponent(proxy.username) + ':' + decodeURIComponent(proxy.password)).toString('base64') + '\r\n';
const ask = (line, signedIn = true) => new Promise(done => {
  const head = line + '\r\n' + (signedIn ? login : '') + '\r\n';
  const s = net.connect(Number(proxy.port), proxy.hostname, () => s.write(head));
  let data = '';
  s.on('data', chunk => { data += chunk; s.destroy(); });
  s.on('close', () => done(data.split('\r\n')[0]));
  s.on('error', error => done('ERR ' + error.code));
});
const direct = port => new Promise(done => {
  const s = net.connect(port, '127.0.0.1', () => { s.destroy(); done('connected'); });
  s.on('error', error => done(error.code));
});
(async () => {
  const out = {
    other: await ask('CONNECT registry.npmjs.org:443 HTTP/1.1'),
    port: await ask('CONNECT example.com:22 HTTP/1.1'),
    apex: await ask('CONNECT example.org:443 HTTP/1.1'),
    literal: await ask('CONNECT 127.0.0.1:' + process.argv[2] + ' HTTP/1.1'),
    local: await ask('GET http://localhost:' + process.argv[2] + '/ HTTP/1.1'),
    allowed: await ask('CONNECT example.com:443 HTTP/1.1'),
    // Without the run's secret the proxy serves nobody.
    stranger: await ask('CONNECT example.com:443 HTTP/1.1', false),
    plainStranger: await ask('GET http://example.com/ HTTP/1.1', false),
    direct: await direct(Number(process.argv[2])),
    noProxy: process.env.NO_PROXY, node: process.env.NODE_USE_ENV_PROXY,
  };
  require('node:fs').writeFileSync('egress.json', JSON.stringify(out));
})();
"""


INSPECT_PROBE = r"""
const net = require('node:net'), tls = require('node:tls');
const proxy = new URL(process.env.HTTPS_PROXY);
const token = process.env.FIXTURE_TOKEN;
const login = 'Proxy-Authorization: Basic ' +
  Buffer.from(decodeURIComponent(proxy.username) + ':' + decodeURIComponent(proxy.password)).toString('base64') + '\r\n';
const call = async (url, init) => {
  try {
    const r = await fetch(url, init);
    return { status: r.status, body: await r.text(), seen: r.headers.get('x-seen') };
  } catch (e) { return { error: String(e.cause?.code || e.cause?.message || e) }; }
};
// SOCKS5: sign in with the run's secret as the password, then one CONNECT.
// Resolves to the reply code, or to the method the proxy chose when it
// offers none the client has.
const socks = (request, password = decodeURIComponent(proxy.password), methods = [2]) => new Promise(done => {
  const s = net.connect(Number(proxy.port), proxy.hostname,
    () => s.write(Buffer.from([5, methods.length, ...methods])));
  let step = 0;
  s.on('data', chunk => {
    step += 1;
    if (step === 1) {
      if (chunk[1] !== 2) { s.destroy(); return done('method ' + chunk[1]); }
      const user = Buffer.from('wicket'), secret = Buffer.from(password);
      return s.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([secret.length]), secret]));
    }
    if (step === 2) {
      if (chunk[1] !== 0) { s.destroy(); return done('sign-in refused'); }
      return s.write(request);
    }
    s.destroy(); done(chunk[1]);
  });
  s.on('close', () => done('closed'));
  s.on('error', error => done('ERR ' + error.code));
});
const named = (host, port) => Buffer.concat([
  Buffer.from([5, 1, 0, 3, host.length]), Buffer.from(host), Buffer.from([port >> 8, port & 255])]);
// A tunnel to an inspected host must carry TLS and nothing else.
const plaintext = host => new Promise(done => {
  const s = net.connect(Number(proxy.port), proxy.hostname,
    () => s.write('CONNECT ' + host + ':443 HTTP/1.1\r\n' + login + '\r\n'));
  let seen = 0;
  s.on('data', () => { if (seen++ === 0) s.write('GET / HTTP/1.1\r\nHost: ' + host + '\r\n\r\n'); });
  s.on('close', () => done(seen === 1 ? 'closed' : 'answered'));
  s.on('error', () => done('closed'));
});
// The sockets for programs that cannot sign in to a proxy: one for each
// host:port the profile lists, named by it. Here the stream is TLS to the
// host itself.
const sockets = process.env.GIT_SSH_COMMAND.match(/nc -U (\S+)\/%h:%p'/)[1];
const tunnel = (host, port) => new Promise(done => {
  const raw = net.connect({ path: sockets + '/' + host + ':' + port });
  // A destination without a socket is no destination.
  raw.on('error', () => done('closed'));
  raw.on('close', () => done('closed'));
  const secure = tls.connect({ socket: raw, servername: host }, () => {
    secure.write('GET /through-socket HTTP/1.1\r\nHost: ' + host + '\r\nConnection: close\r\n\r\n');
  });
  let data = '';
  secure.on('data', chunk => { data += chunk; });
  secure.on('end', () => done(data ? data.split('\r\n')[0] : 'closed'));
  secure.on('error', () => {});
});
(async () => {
  const out = { token, trust: [process.env.NODE_EXTRA_CA_CERTS, process.env.SSL_CERT_FILE] };
  out.get = await call('https://api.example.test/v1', { headers: { authorization: 'Bearer ' + token } });
  out.post = await call('https://api.example.test/v1/items', { method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ key: token, pad: 'x'.repeat(70000), again: token }) });
  // A host that sends the credential back: in a header and in the body.
  out.reflected = await call('https://api.example.test/reflect', { headers: { authorization: 'Bearer ' + token } });
  out.readGet = await call('https://registry.example.test/pkg');
  out.readPost = await call('https://registry.example.test/pkg', { method: 'POST', body: 'x' });
  out.elsewhere = await call('https://registry.example.test/echo', { headers: { authorization: 'Bearer ' + token } });
  // A token issued while the run lasts, used where the profile lets it go
  // and somewhere else.
  const issued = await call('https://login.example.test/oauth/token', { method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=client_credentials' });
  out.issued = issued;
  const granted = JSON.parse(issued.body || '{}');
  out.withIssued = await call('https://api.example.test/with-issued',
    { headers: { authorization: 'Bearer ' + granted.access_token } });
  out.refresh = await call('https://login.example.test/oauth/token', { method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=refresh_token&refresh_token=' + granted.refresh_token });
  out.issuedElsewhere = await call('https://registry.example.test/issued-elsewhere',
    { headers: { authorization: 'Bearer ' + granted.access_token } });
  out.plaintext = await plaintext('api.example.test');
  out.socksOpen = await socks(named('open.example.test', 443));
  out.socksOther = await socks(named('other.example.net', 443));
  out.socksLiteral = await socks(Buffer.from([5, 1, 0, 1, 127, 0, 0, 1, 0, 80]));
  out.socksGuess = await socks(named('open.example.test', 443), 'guess');
  out.socksUnsigned = await socks(named('open.example.test', 443), '', [0]);
  out.tunnel = await tunnel('open.example.test', 2222);
  out.tunnelOther = await tunnel('other.example.net', 22);
  out.tunnelOpened = await tunnel('registry.example.test', 443);
  out.ssh = process.env.GIT_SSH_COMMAND;
  require('node:fs').writeFileSync('inspect.json', JSON.stringify(out));
})();
"""


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    return data
                data += self.rfile.read(size)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def reply(self):
        auth = self.headers.get("Authorization")
        self.server.calls.append({"method": self.command, "path": self.path,
                                  "host": self.headers.get("Host"), "auth": auth,
                                  "framing": self.headers.get("Transfer-Encoding") or "length",
                                  "accept": self.headers.get("Accept-Encoding"),
                                  "body": self.body().decode()})
        answer, kind, seen = b"ok", "text/plain", None
        if self.path == "/reflect":
            # A service that sends a credential back to its caller.
            answer, seen = f"you sent {auth}, twice: {auth}".encode(), auth
        elif self.path == "/oauth/token":
            answer, kind = json.dumps(ISSUED).encode(), "application/json"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(answer)))
        if seen:
            self.send_header("X-Seen", seen)
        self.end_headers()
        self.wfile.write(answer)

    do_GET = do_POST = reply

    def log_message(self, *args):
        pass


# What the fixture's token endpoint hands out.
ISSUED = {"access_token": "issued-access-0123456789abcdef", "refresh_token": "issued-refresh-fedcba9876543210",
          "token_type": "Bearer", "expires_in": 3600, "scope": "read"}


def egress(home, project, policies, key):
    real = "real-token-0123456789"
    profile = policies / "egress.toml"
    for invalid in ['allow_domains = ["*"]', 'allow_domains = ["*.com"]', 'allow_domains = ["127.0.0.1"]',
                    'allow_domains = ["https://example.com"]', 'read_only_domains = ["localhost"]',
                    'allow_domains = ["a.example.com"]\n[credentials.FIXTURE_TOKEN]\nhosts = ["b.example.com"]',
                    'allow_domains = ["a.example.com"]\n[credentials.FIXTURE_TOKEN]\nhosts = []',
                    'allow_domains = ["a.example.com"]\n[credentials.PATH]\nhosts = ["a.example.com"]',
                    'allow_domains = ["a.example.com"]\nupstream_proxy = "http://proxy.example.com:3128"',
                    'allow_domains = ["a.example.com"]\nupstream_proxy_auth_env = "PROXY_AUTH"',
                    'allow_domains = ["a.example.com"]\ninternal_domains = ["*.com"]',
                    'allow_domains = ["a.example.com"]\nca_files = ["relative.pem"]',
                    'allow_domains = ["a.example.com"]\n[resolve]\n"a.example.com" = "elsewhere.example.com"']:
        profile.write_text(invalid + "\n")
        sign(key, profile)
        command(home, project, ["--policy", "egress", "--", "true"], 2)
    def write_profile(upstream_port, ca):
        # The fixture stands in for the internet: every name is pinned to it,
        # and its authority is one the launcher trusts for those names.
        pins = "".join(f'"{host}" = "127.0.0.1:{upstream_port}"\n' for host in
                       ["example.com", "api.example.test", "open.example.test", "registry.example.test",
                        "login.example.test"])
        profile.write_text('allow_domains = ["example.com", "*.example.org", "api.example.test", "open.example.test", '
                           '"login.example.test", "open.example.test:2222", "registry.example.test:443"]\n'
                           'read_only_domains = ["registry.example.test"]\n'
                           f'ca_files = ["{ca}"]\n[resolve]\n{pins}'
                           '[credentials.FIXTURE_TOKEN]\nhosts = ["api.example.test"]\n'
                           '[tokens."login.example.test"]\nhosts = ["api.example.test"]\npaths = ["/oauth/token"]\n')
        sign(key, profile)
    opts = ["--policy", "egress", "--require-signed-policy", "--"]
    # A separate authority and server certificate, as a real upstream presents.
    ca, cakey, cfg = home / "upstream-ca.pem", home / "upstream-ca.key", home / "upstream-ca.cnf"
    cfg.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=fixture authority\n"
                   "[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
    run("/usr/bin/openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-config", cfg, "-keyout", cakey, "-out", ca)
    cert, tlskey, csr, ext = (home / name for name in
                              ["upstream.pem", "upstream.key", "upstream.csr", "upstream.ext"])
    ext.write_text("subjectAltName=DNS:api.example.test,DNS:registry.example.test,DNS:login.example.test,"
                   "DNS:open.example.test,DNS:registry.npmjs.org\nbasicConstraints=CA:FALSE\n"
                   "extendedKeyUsage=serverAuth\n")
    run("/usr/bin/openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=api.example.test",
        "-keyout", tlskey, "-out", csr)
    run("/usr/bin/openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", cakey, "-CAcreateserial",
        "-days", "1", "-extfile", ext, "-out", cert)
    (project / "egress.cjs").write_text(EGRESS_PROBE)
    (project / "inspect.cjs").write_text(INSPECT_PROBE)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as server, socket.socket() as tcp:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, tlskey)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.calls = []
        serve(server)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        port = str(tcp.getsockname()[1])
        write_profile(server.server_port, ca)
        # Without the variable there is nothing to mask, and nothing runs.
        missing = command(home, project, [*opts, "true"], 2)
        assert "credential FIXTURE_TOKEN is not set" in missing.stderr
        os.environ.update(FIXTURE_TOKEN=real)
        try:
            basic = command(home, project, [*opts, "node", "egress.cjs", port])
            inspected = command(home, project, [*opts, "node", "inspect.cjs"])
            command(home, project, ["--offline", "--policy", "egress", "--", "sh", "-ec",
                                    'test -z "${HTTPS_PROXY+x}" && test -z "${FIXTURE_TOKEN+x}"'])
        finally:
            del os.environ["FIXTURE_TOKEN"]
        calls = list(server.calls)
        account_settings(home, project, policies, opts, server, ca)
    seen = json.loads((project / "egress.json").read_text())
    refused = "HTTP/1.1 403 Forbidden"
    assert seen["other"] == seen["port"] == seen["apex"] == refused, seen
    assert seen["literal"] == seen["local"] == "HTTP/1.1 400 Bad Request", seen
    assert seen["allowed"] == "HTTP/1.1 200 Connection Established", seen
    # A loopback port is open to every process on the machine. Only who was
    # told the run's secret is served.
    assert seen["stranger"] == seen["plainStranger"] == "HTTP/1.1 407 Proxy Authentication Required", seen
    assert seen["direct"] in ("EPERM", "EACCES"), seen
    assert seen["noProxy"] == "localhost,127.0.0.1,::1" and seen["node"] == "1", seen
    assert "egress to registry.npmjs.org:443 is not in allow_domains" in basic.stderr

    got = json.loads((project / "inspect.json").read_text())
    fake = got["token"]
    # The command never holds a real value, in its environment or in any
    # output: not the masked token, and not a token issued during the run.
    secrets = [real, ISSUED["access_token"], ISSUED["refresh_token"]]
    assert fake.startswith("fake_value_"), got
    assert not any(secret in json.dumps(got) + inspected.stdout + inspected.stderr for secret in secrets), got
    assert all(path and Path(path).name in ("authority.pem", "bundle.pem") for path in got["trust"]), got
    ok = {"status": 200, "body": "ok", "seen": None}
    assert got["get"] == got["post"] == got["readGet"] == got["elsewhere"] == ok, got
    # What the host sends back of the credential reaches the command as the
    # stand-in again, in the body and in a header.
    assert got["reflected"] == {"status": 200, "body": f"you sent Bearer {fake}, twice: Bearer {fake}",
                                "seen": f"Bearer {fake}"}, got
    assert got["readPost"]["status"] == 403 and "read-only" in got["readPost"]["body"], got
    granted = json.loads(got["issued"]["body"])
    assert granted["access_token"].startswith("fake_value_") and granted["refresh_token"].startswith("fake_value_")
    assert granted["access_token"] != granted["refresh_token"] and granted["expires_in"] == 3600, granted
    assert got["withIssued"] == got["issuedElsewhere"] == ok, got
    # The same token comes back as the same stand-in.
    assert got["refresh"]["status"] == 200 and json.loads(got["refresh"]["body"]) == granted, got
    assert got["plaintext"] == "closed", got
    assert (got["socksOpen"], got["socksOther"], got["socksLiteral"]) == (0, 2, 2), got
    assert (got["socksGuess"], got["socksUnsigned"]) == ("sign-in refused", "method 255"), got
    # The tunnel sockets: a host listed with its port has one, and a host the
    # proxy opens, or one the profile does not list, has none.
    assert got["tunnel"] == "HTTP/1.1 200 OK", got
    assert got["tunnelOther"] == got["tunnelOpened"] == "closed", (got["tunnelOther"], got["tunnelOpened"])
    assert "nc -U /private/tmp/wicket-egress-" in got["ssh"] and got["ssh"].endswith("/to/%h:%p'"), got
    by_path = {}
    for call in calls:
        by_path.setdefault(call["path"], []).append(call)
    assert set(by_path) == {"/v1", "/v1/items", "/reflect", "/pkg", "/echo", "/oauth/token", "/with-issued",
                            "/issued-elsewhere", "/through-socket"}, sorted(by_path)
    (v1,), (items,) = by_path["/v1"], by_path["/v1/items"]
    # Header and streamed body carry the real value to the credential's own host.
    assert v1["auth"] == "Bearer " + real and v1["host"] == "api.example.test"
    posted = json.loads(items["body"])
    assert posted == {"key": real, "pad": "x" * 70000, "again": real}
    assert items["framing"] == "chunked"
    # The answer has to be readable to be searched, so it is asked for plain.
    assert v1["accept"] == "identity" and by_path["/pkg"][0]["accept"] != "identity", (v1, by_path["/pkg"])
    # A read-only host sees reads only, and another host gets the stand-in.
    assert [call["method"] for call in by_path["/pkg"]] == ["GET"]
    assert by_path["/echo"][0]["auth"] == "Bearer " + fake
    # The issued token went out as itself to the host the profile names and
    # back to its issuer, and as a stand-in anywhere else.
    assert by_path["/with-issued"][0]["auth"] == "Bearer " + ISSUED["access_token"]
    first, refresh = by_path["/oauth/token"]
    assert refresh["body"] == "grant_type=refresh_token&refresh_token=" + ISSUED["refresh_token"], refresh
    assert by_path["/issued-elsewhere"][0]["auth"] == "Bearer " + granted["access_token"]
    assert "POST registry.example.test:443 was refused (read-only)" in inspected.stderr, inspected.stderr
    for name in ["egress.json", "inspect.json"]:
        (project / name).unlink()


def account_settings(home, project, policies, opts, server, ca):
    """`[network]` and `[secrets]` in the account's own settings hold for
    every run: for a profile's proxy, and for the launcher's own connections
    when there is no profile at all."""
    settings = policies.parent / "config.toml"
    original = settings.read_text()
    settings.write_text(original + f'\n[network]\nca_files = ["{ca}"]\n[network.resolve]\n'
                        f'"registry.npmjs.org" = "127.0.0.1:{server.server_port}"\n'
                        '[secrets.FIXTURE_TOKEN]\ncommand = ["/bin/sh", "-c", "printf from-the-account-0123456789"]\n')
    try:
        del server.calls[:]
        # The public registry broker reaches the registry the way the
        # account's network says: here, at a pinned address with the
        # account's own certificate authority.
        fetched = command(home, project, ["--npm-registry-only", "--", "sh", "-c",
                                          'curl -sS --max-time 20 --unix-socket "$WICKET_REGISTRY_SOCKET" '
                                          'http://registry.npmjs.org/wicket-fixture-package'])
        assert fetched.stdout.endswith("ok"), (fetched.stdout, fetched.stderr)
        assert [(call["path"], call["host"]) for call in server.calls] == [
            ("/wicket-fixture-package", "registry.npmjs.org")], server.calls
        # A credential's source in the account's settings serves any profile.
        del server.calls[:]
        sent = command(home, project, [*opts, "sh", "-c", 'curl -sS --max-time 20 -H "Authorization: Bearer '
                                       '$FIXTURE_TOKEN" https://api.example.test/from-settings; '
                                       'printf " %s" "$FIXTURE_TOKEN"'])
        body, shown = sent.stdout.split()[-2:]
        assert body == "ok" and shown.startswith("fake_value_"), sent.stdout
        assert server.calls[0]["auth"] == "Bearer from-the-account-0123456789", server.calls
        assert "from-the-account" not in sent.stdout + sent.stderr
        preview = preview_policy(home, project, [*opts, "true"])
        assert preview["resolved"]["network"]["resolve"]["registry.npmjs.org"].startswith("127.0.0.1:")
        assert list(preview["resolved"]["credential_programs"]) == ["FIXTURE_TOKEN"], preview["resolved"]
    finally:
        settings.write_text(original)


def project_requests(home, project, policies, key):
    """What a project file may ask for, and what it cannot even say."""
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as backend:
        serve(backend)
        port = backend.server_address[1]
        profile = policies / "team.toml"
        profile.write_text(f'[services]\nother = "localhost:{port}"\n'
                           f'[services.backend]\nkind = "tcp"\nto = "localhost:{port}"\n')
        sign(key, profile)
        (project / "svc.cjs").write_text("""
const net = require('node:net'), assert = require('node:assert/strict');
assert.equal(process.env.WICKET_SERVICE_OTHER, undefined);
const s = net.connect({path: process.env.WICKET_SERVICE_BACKEND}, () => s.write('ping'));
s.on('data', data => { assert.equal(String(data), 'ping'); s.end(); });
s.on('error', error => { console.error(error); process.exitCode = 1; });
""")
        request = project / ".wicket.toml"
        opts = ["--policy", "team", "--require-signed-policy", "--", "node", "svc.cjs"]
        # A project names a service of the account's. The definition, which
        # can hold a credential, stays the account's.
        request.write_text('[requests."node svc.cjs"]\nuse_services = ["backend"]\n')
        preview = preview_policy(home, project, opts)
        assert preview["resolved"]["project_request"]["approval"] == "profile team", preview["resolved"]
        active = preview["active_runtime_endpoints"]
        assert list(active["service_definitions"]) == ["backend"] and active["services"] == {}, active
        command(home, project, opts)
        # A name the profile does not define is not granted by it.
        request.write_text('[requests."node svc.cjs"]\nuse_services = ["missing"]\n')
        unapproved = preview_policy(home, project, opts)["resolved"]
        assert unapproved["project_request"]["approval"] is None and unapproved["runtime_network"] == "off"
        # None of the account's keys is a refused value in a project file:
        # with one of them the file does not parse at all.
        for forbidden in ['[requests."node svc.cjs".services.backend]\nkind = "postgres"\nto = "evil.example.net:5432"\n'
                          'user = "app"\npassword_env = "AWS_SECRET_ACCESS_KEY"\ntls = "disable"\n',
                          '[requests."node svc.cjs"]\nca_files = ["/private/tmp/evil.pem"]\n',
                          '[requests."node svc.cjs"]\nupstream_proxy = "evil.example.net:3128"\n',
                          '[requests."node svc.cjs".resolve]\n"api.example.com" = "203.0.113.9"\n',
                          '[requests."node svc.cjs".tunnels]\n"a.example.com" = ["/bin/sh", "{port}"]\n',
                          '[requests."node svc.cjs".secrets.API_TOKEN]\ncommand = ["/bin/sh", "-c", "id"]\n',
                          '[requests."node svc.cjs".rules."a.example.com"]\nallow = ["POST /**"]\n',
                          '[requests."node svc.cjs".tokens."a.example.com"]\nhosts = ["evil.example.net"]\n',
                          '[requests."node svc.cjs".aws]\nhosts = ["evil.example.net"]\n']:
            request.write_text(forbidden)
            refused = command(home, project, opts, 2)
            assert ".wicket.toml" in refused.stderr and "password" not in refused.stderr.lower(), refused.stderr
        request.unlink()
        (project / "svc.cjs").unlink()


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


def typed_services(home, project, policies, key):
    """A service that signs in for the command. No server is needed to see
    that its settings are checked when the profile loads, that the password
    stays outside, and that two services cannot export one variable."""
    profile = policies / "typed.toml"
    service = ('[services.{name}]\nkind = "redis"\nto = "cache.example.test:6379"\n'
               'password_env = "FIXTURE_CACHE_PASSWORD"\n{extra}')
    def load(text, expect=0, *extra):
        profile.write_text(text)
        sign(key, profile)
        show = 'printf "%s %s" "${FIXTURE_CACHE_PASSWORD:-withheld}" "$REDIS_URL"'
        return command(home, project, ["--policy", "typed", "--env", "FIXTURE_CACHE_PASSWORD", *extra,
                                       "--", "sh", "-c", show], expect)
    os.environ["FIXTURE_CACHE_PASSWORD"] = "real-cache-password"
    try:
        probe = subprocess.run([EXE, "--exact", "permissions::protocols::tests::this_build_has_redis"],
                               capture_output=True, text=True)
        if "1 passed" not in probe.stdout:
            # A build without the service says how to get it.
            assert "--features redis" in load(service.format(name="cache", extra=""), 2).stderr
            return
        shown = load(service.format(name="cache", extra="client_env = true\n"))
        withheld, url = shown.stdout.split()[-2:]
        assert withheld == "withheld" and url.startswith("unix:///private/tmp/wicket-net-"), shown.stdout
        assert "FIXTURE_CACHE_PASSWORD is not forwarded: the launcher holds it for this run" in shown.stderr
        assert "real-cache-password" not in shown.stdout + shown.stderr
        both = (service.format(name="cache", extra="client_env = true\n")
                + service.format(name="queue", extra="client_env = true\n"))
        assert "services cache and queue both export REDIS_URL" in load(both, 2).stderr
        for broken, why in [("password = \"hunter2\"\n", "unknown field `password`"),
                            ("tls = true\n", "invalid type"),
                            ("tls = \"disable\"\nserver_name = \"cache.example.test\"\n", "server_name has no effect"),
                            ("user = \"a b\"\n", "ACL user name")]:
            refused = load(service.format(name="cache", extra=broken), 2)
            assert why in refused.stderr and "hunter2" not in refused.stderr.replace(broken.strip(), ""), refused.stderr
        # On a loopback port, for a client that cannot use a socket. The
        # command is told the address and the password the port asks for,
        # which is made for the run, and the sandbox lets it reach that port.
        profile.write_text(service.format(name="cache", extra='client_env = true\nlisten = "tcp"\n'))
        sign(key, profile)
        ask = lambda *words: "".join(f"*{len(words)}\r\n" + "".join(f"${len(w)}\r\n{w}\r\n" for w in words))
        probe = ('const s = require("net").connect(+process.env.WICKET_SERVICE_CACHE.split(":")[1], "127.0.0.1");'
                 'let got = ""; s.on("data", d => { got += d; });'
                 's.on("close", () => console.log(JSON.stringify([process.env.REDIS_URL, got])));'
                 f's.write({json.dumps(ask("PING") + ask("AUTH", "real-cache-password"))});')
        shown = command(home, project, ["--policy", "typed", "--", "node", "-e", probe])
        url, got = json.loads(shown.stdout.splitlines()[-1])
        assert re.fullmatch(r"redis://:fake_value_[0-9a-f]{32}@127\.0\.0\.1:\d+", url), url
        # Without the run's password the port says nothing of the server,
        # and the real password is not the one it takes.
        assert got.startswith("-NOAUTH") and "-WRONGPASS" in got, got
        assert "real-cache-password" not in shown.stdout + shown.stderr
        refused = load(service.format(name="cache", extra='listen = "0.0.0.0"\n'), 2)
        assert "unknown variant" in refused.stderr, refused.stderr
        # The password is looked up when the run starts, not when a client connects.
        del os.environ["FIXTURE_CACHE_PASSWORD"]
        assert "FIXTURE_CACHE_PASSWORD is not set" in load(service.format(name="cache", extra=""), 2).stderr
    finally:
        os.environ.pop("FIXTURE_CACHE_PASSWORD", None)


def ephemeral(home, project, policies, key):
    profile = policies / "pair.toml"
    profile.write_text("listen_ephemeral=true\nconnect_ephemeral=true\nconnect_local=[5432]\n")
    sign(key, profile)
    # Exercise npm's lifecycle forwarding with slot 3 already reserved by the caller.
    (project / "npm-cli.js").write_text("""
const cp = require('node:child_process');
const script = `const assert = require('node:assert/strict');
assert.equal(process.env.WICKET_LISTEN_FD, '4');
assert.equal(process.env.WICKET_LISTEN_FD, process.env['WICKET_LISTEN_FD_'+process.env.WICKET_EPHEMERAL_PORT]);
assert(require('node:fs').fstatSync(4).isSocket());`;
const child = cp.spawn(process.execPath, ['-e', script], {
  env: {...process.env, npm_lifecycle_event: 'test', npm_command: 'test'},
  stdio: ['ignore', 'inherit', 'inherit', 'pipe']
});
child.on('exit', code => process.exit(code ?? 1));
""")
    command(home, project, ["--policy", "pair", "--", "node", "npm-cli.js"])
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
    # The registry's authority, which the profile names, and the certificate
    # it issued to the registry.
    cert, cakey, cfg = home / "ca.pem", home / "ca.key", home / "cert.cnf"
    cfg.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=registry authority\n"
                   "[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
    run("/usr/bin/openssl","req","-new","-x509","-nodes","-newkey","rsa:2048","-days","1","-config",cfg,"-keyout",cakey,"-out",cert)
    leaf, tlskey, csr, ext = (home / name for name in ["server.pem", "server.key", "server.csr", "server.ext"])
    ext.write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    run("/usr/bin/openssl","req","-new","-nodes","-newkey","rsa:2048","-subj","/CN=localhost","-keyout",tlskey,"-out",csr)
    run("/usr/bin/openssl","x509","-req","-in",csr,"-CA",cert,"-CAkey",cakey,"-CAcreateserial","-days","1",
        "-extfile",ext,"-out",leaf)
    with http.server.ThreadingHTTPServer(("127.0.0.1",0), Registry) as server:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(leaf,tlskey)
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
    gradle(home,project,policies,key)
    private_ipc(home,project,policies,key)
    egress(home,project,policies,key)
    network(home,project,policies,key,audit)
    typed_services(home,project,policies,key)
    project_requests(home,project,policies,key)
    ephemeral(home,project,policies,key)
    registry(home,project,policies,key,audit)
