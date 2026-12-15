"""Scenarios against the Docker lab: real services behind a company network.

The services run in containers (see lab/README.md). Only the sandbox and the
client under test run on this machine. Each scenario writes an account
profile, runs a command inside the sandbox, and checks both what the command
saw and what the service received.
"""
import base64
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

EXE, TOOLCHAIN = sys.argv[1:]
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lab"))
import lab  # noqa: E402


def launch(home, cwd, args, **how):
    """Start the launcher under test for one run."""
    env = dict(os.environ, WICKET_FIXTURE_ACCOUNT=str(home), WICKET_FIXTURE_ARGS=json.dumps(
        ["wicket", "--toolchain", TOOLCHAIN, *args]))
    env.pop("WICKET_FIXTURE_PREVIEW", None)
    return subprocess.Popen([EXE, "--nocapture", "--exact", "app::permissions_end_to_end"], cwd=cwd, env=env,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **how)


def command(home, cwd, args, expect=0, secrets=()):
    p = launch(home, cwd, args)
    p.stdout, p.stderr = p.communicate(timeout=90)
    accepted = expect if isinstance(expect, tuple) else (expect,)
    assert p.returncode in accepted, (p.returncode, p.stdout, p.stderr)
    # Whatever the scenario checks besides: no run shows the command, or
    # whoever reads its output, a real credential.
    for secret in secrets:
        assert secret not in p.stdout + p.stderr, (secret[:4] + "...", p.stdout, p.stderr)
    # The test harness that hosts the launcher announces itself first.
    banner = "\nrunning 1 test\n"
    if p.stdout.startswith(banner):
        p.stdout = p.stdout[len(banner):]
    return p


def real_secrets(info):
    """Every credential the lab holds, by the name of its entry."""
    found = set()

    def walk(value, name=""):
        if isinstance(value, dict):
            for key, inner in value.items():
                walk(inner, key)
        elif isinstance(value, str) and len(value) >= 8 and (
                any(word in name for word in ("password", "token", "secret")) or name == "access_key"):
            found.add(value)
    walk(info)
    return found


class Lab:
    def __init__(self, root, info):
        self.home, self.project = root / "account", root / "project"
        self.policies = self.home / ".config/wicket/policies"
        self.policies.mkdir(parents=True)
        self.project.mkdir()
        self.info, self.ca = info, info["ca"]
        # Checked against the output of every run.
        self.secrets = real_secrets(info)

    def profile(self, name, text):
        (self.policies / f"{name}.toml").write_text(text)

    def run(self, name, *argv, expect=0, flags=()):
        return command(self.home, self.project, [*flags, "--policy", name, "--", *argv], expect, self.secrets)

    def start(self, name, *argv, flags=()):
        """The same without waiting for the command to end."""
        return launch(self.home, self.project, [*flags, "--policy", name, "--", *argv])

    def bare(self, *args, expect=0):
        """A run without a profile, by flags alone."""
        return command(self.home, self.project, list(args), expect, self.secrets)

    def curl(self, name, *argv, expect=0):
        """curl inside the sandbox; stdout is the body followed by the status."""
        return self.run(name, "curl", "-sS", "--max-time", "20", "-w", "\n%{http_code}", *argv, expect=expect)

    def calls(self):
        """What the reporting API received since the last look."""
        status, calls = lab.request(self.info["forward"]["api.corp.test"], "api.corp.test", "GET", "/_calls")
        assert status == 200, status
        return calls

    def through_proxy(self, extra=""):
        return (f'ca_files = ["{self.ca}"]\nupstream_proxy = "{self.info["proxy"]}"\n'
                f'upstream_proxy_auth_env = "LAB_PROXY_AUTH"\n{extra}')


def forward_proxy(t):
    """Everything leaves through the organisation's authenticated proxy, which
    alone can resolve and reach the internal names."""
    t.profile("corp", 'allow_domains = ["git.corp.test", "api.corp.test"]\n' + t.through_proxy())
    version = t.curl("corp", "https://git.corp.test/api/v1/version")
    assert version.stdout.endswith("\n200") and '"version"' in version.stdout, version.stdout
    # The name allowlist still decides first.
    refused = t.curl("corp", "https://other.corp.test/", expect=56)
    assert "egress to other.corp.test:443 is not in allow_domains" in refused.stderr
    # Plain HTTP keeps its absolute form through the proxy, and the proxy
    # login stops there.
    t.calls()
    plain = t.curl("corp", "-H", "X-Probe: plain", "http://api.corp.test/plain")
    assert plain.stdout.endswith("\n200"), plain.stdout
    (call,) = t.calls()
    assert (call["path"], call["tls"], call["headers"]["x-probe"]) == ("/plain", False, "plain"), call
    assert "proxy-authorization" not in call["headers"], call

    # A wrong proxy password surfaces as an unavailable upstream.
    good = os.environ["LAB_PROXY_AUTH"]
    os.environ["LAB_PROXY_AUTH"] = "dev:wrong"
    try:
        denied = t.curl("corp", "https://git.corp.test/api/v1/version", expect=56)
        assert "the upstream proxy requires authentication" in denied.stderr, denied.stderr
    finally:
        os.environ["LAB_PROXY_AUTH"] = good

    # Without the organisation's authority the command cannot verify the host.
    t.profile("untrusted", 'allow_domains = ["git.corp.test"]\n'
              f'upstream_proxy = "{t.info["proxy"]}"\nupstream_proxy_auth_env = "LAB_PROXY_AUTH"\n')
    t.curl("untrusted", "https://git.corp.test/api/v1/version", expect=60)


def masked_token_through_proxy(t):
    """The launcher opens the host's TLS, puts the real token in, and verifies
    the internal certificate itself, all through the forward proxy."""
    t.profile("token", 'allow_domains = ["git.corp.test"]\nread_only_domains = ["api.corp.test"]\n'
              + t.through_proxy('[credentials.LAB_GIT_TOKEN]\nhosts = ["git.corp.test"]\n'))
    # A stand-in lives for one run, so the command reads it from its own
    # environment, as a real client would.
    real = t.info["git"]["token"]
    with_token = ('printf "%s\\n" "$LAB_GIT_TOKEN"; curl -sS --max-time 20 -w "\\n%{http_code}" '
                  '-H "Authorization: token $LAB_GIT_TOKEN" https://git.corp.test/api/v1/user')
    user = t.run("token", "sh", "-c", with_token)
    seen = user.stdout.splitlines()[0]
    assert seen.startswith("fake_value_") and real not in user.stdout + user.stderr, user.stdout
    assert user.stdout.endswith("\n200") and '"login":"dev"' in user.stdout, user.stdout
    # Without the stand-in the server sees no valid token.
    anonymous = t.curl("token", "https://git.corp.test/api/v1/user")
    assert anonymous.stdout.endswith("\n401"), anonymous.stdout

    t.calls()
    assert t.curl("token", "https://api.corp.test/read").stdout.endswith("\n200")
    write = t.curl("token", "-X", "POST", "-d", "x=1", "https://api.corp.test/write")
    assert write.stdout.endswith("\n403") and "read-only" in write.stdout, write.stdout
    assert [call["path"] for call in t.calls()] == ["/read"]

    # The launcher, not the command, verifies an opened host: without the
    # authority it refuses to send the token anywhere.
    t.profile("unverified", 'allow_domains = ["git.corp.test"]\n'
              f'upstream_proxy = "{t.info["proxy"]}"\nupstream_proxy_auth_env = "LAB_PROXY_AUTH"\n'
              '[credentials.LAB_GIT_TOKEN]\nhosts = ["git.corp.test"]\n')
    blind = t.run("unverified", "sh", "-c", with_token)
    assert blind.stdout.endswith("\n502"), blind.stdout


def commits(t):
    """The repository's history, as the server reports it."""
    status, found = lab.request(t.info["forward"]["git.corp.test"], "git.corp.test", "GET",
                                "/api/v1/repos/dev/app/commits?limit=50",
                                {"Authorization": f"token {t.info['git']['token']}"})
    assert status == 200, (status, found)
    return [commit["commit"]["message"].strip() for commit in found]


def git_over_https(t):
    """Git with a masked token. The token travels base64-encoded in a Basic
    header, and reading differs from writing by path, not by method."""
    token = '[credentials.LAB_GIT_TOKEN]\nhosts = ["git.corp.test"]\n'
    fetch = '"GET /**", "POST /**/git-upload-pack"'
    t.profile("gitread", t.through_proxy(f'[rules."git.corp.test"]\nallow = [{fetch}]\n{token}'))
    t.profile("gitwrite", t.through_proxy(
        f'[rules."git.corp.test"]\nallow = [{fetch}, "POST /**/git-receive-pack"]\n{token}'))
    work = ('set -e; export GIT_TERMINAL_PROMPT=0; cd "$TMPDIR"; '
            'git clone -q "https://dev:${LAB_GIT_TOKEN}@git.corp.test/dev/app.git" app; cd app; test -f README.md; '
            'git -c user.name=lab -c user.email=lab@corp.test commit -q --allow-empty -m "%s"; '
            'if git push -q origin HEAD 2>push.err; then echo pushed; else echo refused; cat push.err; fi')
    real = t.info["git"]["token"]
    before = commits(t)

    read = t.run("gitread", "sh", "-c", work % "blocked push", flags=("--apple-clt",))
    assert read.stdout.startswith("refused") and "403" in read.stdout, read.stdout
    assert "POST git.corp.test:443 was refused (rules)" in read.stderr, read.stderr
    assert commits(t) == before

    write = t.run("gitwrite", "sh", "-c", work % "from the sandbox", flags=("--apple-clt",))
    assert write.stdout.strip() == "pushed", (write.stdout, write.stderr)
    assert commits(t) == ["from the sandbox", *before]
    for run in (read, write):
        assert real not in run.stdout + run.stderr

    # A path the proxy and the server could read differently is refused
    # before any rule is consulted.
    odd = t.curl("gitread", "--path-as-is", "-X", "POST",
                 "https://git.corp.test/dev/app.git/git-receive-pack/../git-upload-pack")
    assert odd.stdout.endswith("\n403") and "plain paths" in odd.stdout, odd.stdout


WEBSOCKET_CLIENT = r"""
const token = process.env.LAB_API_TOKEN, key = process.env.LAB_API_KEY;
const out = { token, key, got: [] };
const ws = new WebSocket(process.argv[2] + '?api_key=' + key,
  { protocols: ['bearer.' + token], headers: { authorization: 'Bearer ' + token } });
ws.onopen = () => {
  out.protocol = ws.protocol;
  ws.send(JSON.stringify({ type: 'init', token }));
  ws.send('x'.repeat(200000));
};
ws.onmessage = event => {
  out.got.push(event.data.length > 1000 ? 'text:' + event.data.length : event.data);
  if (out.got.length === 2) ws.close(1000);
};
ws.onerror = () => { out.failed = true; };
ws.onclose = event => { out.code = event.code; console.log(JSON.stringify(out)); };
"""


def websocket(t):
    """A WebSocket on a host that receives masked credentials. The handshake
    is an inspected request; what follows it passes unopened."""
    from urllib.parse import quote
    real_token, real_key = os.environ["LAB_API_TOKEN"], os.environ["LAB_API_KEY"]
    secrets = ('[credentials.LAB_API_TOKEN]\nhosts = ["api.corp.test"]\n'
               '[credentials.LAB_API_KEY]\nhosts = ["api.corp.test"]\n')
    (t.project / "ws.cjs").write_text(WEBSOCKET_CLIENT)

    def connect(profile, path="/ws/echo"):
        t.calls()
        run = t.run(profile, "node", "ws.cjs", f"wss://api.corp.test{path}")
        assert real_token not in run.stdout + run.stderr and real_key not in run.stdout + run.stderr
        return json.loads(run.stdout.splitlines()[-1]), run, t.calls()

    t.profile("ws", 'allow_domains = ["api.corp.test"]\n' + t.through_proxy(secrets))
    seen, _, calls = connect("ws")
    fake = seen["token"]
    assert fake.startswith("fake_value_") and seen["key"].startswith("fake_value_"), seen
    # The client saw its own messages come back, and the subprotocol it offered.
    assert seen["got"] == [json.dumps({"type": "init", "token": fake}, separators=(",", ":")), "text:200000"], seen
    assert (seen["code"], seen["protocol"]) == (1000, "bearer." + fake), seen
    (call,) = calls
    # The handshake carried the real values: header, subprotocol, and an
    # encoded query value. The messages after it were not opened.
    assert call["headers"]["authorization"] == "Bearer " + real_token, call
    assert call["headers"]["sec-websocket-protocol"] == "bearer." + real_token, call
    assert call["path"] == "/ws/echo?api_key=" + quote(real_key, safe="-._~"), call["path"]
    assert call["messages"] == [seen["got"][0], "text:200000"] and call["masked"], call

    # An upstream refusal stays an ordinary response.
    refused, _, calls = connect("ws", "/ws/deny")
    assert refused.get("failed") and refused["code"] == 1006 and [c["path"][:8] for c in calls] == ["/ws/deny"]

    # A two-way channel is not a read, and a rule must name it.
    t.profile("wsreadonly", t.through_proxy('read_only_domains = ["api.corp.test"]\n' + secrets))
    t.profile("wsget", t.through_proxy('[rules."api.corp.test"]\nallow = ["GET /**"]\n' + secrets))
    t.profile("wsrule", t.through_proxy(
        '[rules."api.corp.test"]\nallow = ["GET /**", "WEBSOCKET /ws/echo"]\n' + secrets))
    for profile, label in [("wsreadonly", "read-only"), ("wsget", "rules")]:
        blocked, run, calls = connect(profile)
        assert blocked.get("failed") and calls == [], (blocked, calls)
        assert f"WEBSOCKET api.corp.test:443 was refused ({label})" in run.stderr, run.stderr
    allowed, _, calls = connect("wsrule")
    assert allowed["code"] == 1000 and len(calls) == 1, allowed


def client_certificate(t):
    """A host that admits only callers with a certificate. The launcher
    presents it; the key stays outside the sandbox."""
    cert, key = t.info["client_cert"], t.info["client_key"]
    t.profile("mtls", 'allow_domains = ["mtls.corp.test"]\n' + t.through_proxy(
        f'[client_certs."mtls.corp.test"]\ncert = "{cert}"\nkey = "{key}"\n'))
    reply = t.curl("mtls", "https://mtls.corp.test/whoami")
    assert reply.stdout.endswith("\n200") and '"client": "dev-laptop"' in reply.stdout, reply.stdout
    t.run("mtls", "sh", "-c", f'! cat "{key}" 2>/dev/null')
    # Left to itself the command has no certificate to show, and is turned away.
    t.profile("nocert", 'allow_domains = ["mtls.corp.test"]\n' + t.through_proxy())
    t.curl("nocert", "https://mtls.corp.test/whoami", expect=(35, 56))


def secret_from_a_manager(t):
    """A credential that lives in a secrets manager. The launcher fetches it
    with a command; neither it nor the manager's token enters the sandbox."""
    vault = t.info["vault"]
    source = ('[secrets.LAB_VAULT_API_TOKEN]\ncommand = ["/usr/bin/python3", "-I", '
              f'"{vault["reader"]}", "{vault["address"]}", "secret/data/app", "api_token"]\n')
    t.profile("vault", 'allow_domains = ["api.corp.test"]\n' + t.through_proxy(
        source + '[credentials.LAB_VAULT_API_TOKEN]\nhosts = ["api.corp.test"]\n'))
    os.environ["VAULT_TOKEN"] = vault["token"]
    try:
        t.calls()
        run = t.run("vault", "sh", "-c", 'curl -sS -o /dev/null -w "%{http_code} " -H "Authorization: Bearer '
                    '$LAB_VAULT_API_TOKEN" https://api.corp.test/vault; printf "%s %s" "$LAB_VAULT_API_TOKEN" '
                    '"${VAULT_TOKEN:-unset}"')
        status, seen, manager_token = run.stdout.split()
        assert (status, manager_token) == ("200", "unset") and seen.startswith("fake_value_"), run.stdout
        (call,) = t.calls()
        assert call["headers"]["authorization"] == "Bearer " + vault["api_token"], call
        assert vault["api_token"] not in run.stdout + run.stderr
        # When the manager refuses, nothing runs.
        os.environ["VAULT_TOKEN"] = "wrong"
        refused = t.run("vault", "true", expect=2)
        assert "credential LAB_VAULT_API_TOKEN: the command failed" in refused.stderr, refused.stderr
    finally:
        del os.environ["VAULT_TOKEN"]


POSTGRES_CLIENT = r"""
const { Client } = require("pg");
const [how, database, user] = process.argv.slice(2);
// "env": the standard PG* variables. "url": the service's own variable.
const options = how === "env" ? {} : { connectionString: process.env[how] };
if (database) options.database = database;
if (user) options.user = user;
(async () => {
  const out = { held: Object.keys(process.env).filter((name) => /PASSWORD/.test(name)) };
  const client = new Client(options);
  try {
    await client.connect();
    const who = await client.query(
      "select current_user as role, current_database() as db, " +
      "(select ssl from pg_stat_ssl where pid = pg_backend_pid()) as tls");
    out.who = who.rows[0];
    // The extended protocol, a transaction, and a notification.
    const notified = new Promise((resolve) => client.once("notification", (n) => resolve(n.payload)));
    await client.query("listen lab");
    await client.query("begin");
    out.read = (await client.query("select name from items where id = $1", [1])).rows[0].name;
    out.write = await client.query("insert into items (name) values ($1) returning id", ["from-sandbox"])
      .then((r) => r.rowCount, (e) => `${e.code} ${e.message}`);
    await client.query("rollback");
    await client.query("select pg_notify('lab', 'ping')");
    out.notified = await notified;
  } catch (error) {
    out.error = `${error.code} ${error.message}`;
  }
  await client.end().catch(() => {});
  console.log(JSON.stringify(out));
})();
"""

REDIS_CLIENT = r"""
const Redis = require("ioredis");
const [adminPassword] = process.argv.slice(2);
const connect = () => new Redis(process.env.REDIS_URL, { maxRetriesPerRequest: 1, retryStrategy: () => null });
(async () => {
  const out = { held: Object.keys(process.env).filter((name) => /PASSWORD/.test(name)) };
  const text = (error) => error.message;
  const redis = connect();
  redis.on("error", (error) => { out.connection = error.message; });
  try {
    out.who = await redis.call("ACL", "WHOAMI");
    await redis.del("app:greeting", "app:n", "app:a");
    await redis.set("app:greeting", "hello");
    out.got = await redis.get("app:greeting");
    out.pipeline = (await redis.pipeline().incr("app:n").incr("app:n").exec()).map(([, value]) => value);
    out.multi = (await redis.multi().set("app:a", "1").get("app:a").exec()).map(([, value]) => value);
    // What the user may touch is the server's decision.
    out.outside = await redis.get("other:key").catch(text);
    const listener = connect();
    await listener.subscribe("app:events");
    const message = new Promise((resolve) => listener.once("message", (_, body) => resolve(body)));
    await redis.publish("app:events", "ping");
    out.message = await message;
    listener.disconnect();
    // Knowing another user's password does not make the command that user.
    out.auth = await redis.call("AUTH", "admin", adminPassword).catch(text);
    // Protocol 2: this client cannot read the replies of protocol 3.
    out.hello = await redis.call("HELLO", "2", "AUTH", "admin", adminPassword).then(() => "OK", text);
    out.after = await redis.call("ACL", "WHOAMI");
    out.reset = await redis.call("RESET").catch(text);
    out.still = await redis.call("ACL", "WHOAMI");
    await redis.del("app:greeting", "app:n", "app:a");
  } catch (error) {
    out.error = error.message;
  }
  redis.disconnect();
  console.log(JSON.stringify(out));
})();
"""

# Whether the command can reach a loopback port by itself.
PROBE = ("const s = require('net').connect(+process.argv[1], '127.0.0.1');"
         "s.on('connect', () => { console.log('open'); s.destroy(); });"
         "s.on('error', (e) => console.log(e.code));")


def node_clients(t):
    """The project's own dependencies: real client libraries."""
    if not (t.project / "node_modules").exists():
        shutil.copytree(t.info["clients"], t.project / "node_modules")


def last_json(run):
    return json.loads(run.stdout.splitlines()[-1])


def libpq_client(t, secrets):
    """PostgreSQL's own client and library, where this machine has them."""
    psql = shutil.which("psql")
    if not psql:
        print("skipped: psql is not installed")
        return
    # The package manager's prefix, so the libraries psql loads are readable.
    prefix = next((parent for parent in Path(psql).resolve().parents if (parent / "Cellar").is_dir()),
                  Path(psql).parent.parent)

    def psql_run(*argv, expect=0, shell=None):
        command = ["sh", "-c", shell.replace("PSQL", psql)] if shell else [psql, "-X", "-At", *argv]
        run = t.run("pg", *command, expect=expect, flags=("--toolchain", str(prefix)))
        assert not any(secret in run.stdout + run.stderr for secret in secrets)
        return run

    # The exported variables are all it needs: no host, user or password given.
    who = psql_run("-c", "select current_user, current_database(), "
                   "(select ssl from pg_stat_ssl where pid = pg_backend_pid())")
    assert who.stdout.strip() == "app|appdb|t", who.stdout
    # COPY, and a startup option that the server must receive.
    copied = psql_run("-c", "copy (select name from items order by id limit 2) to stdout")
    assert copied.stdout.split() == ["one", "two"], copied.stdout
    slow = psql_run(shell='PGOPTIONS="-c statement_timeout=300" PSQL -X -c "select pg_sleep(20)"', expect=1)
    assert "canceling statement due to statement timeout" in slow.stderr, slow.stderr
    # Ctrl-C in psql: the library opens a second connection and presents its
    # cancel key, which is the launcher's stand-in for the server's.
    interrupted = psql_run(shell='PSQL -X -c "select pg_sleep(30)" & pid=$!; sleep 1; kill -INT $pid; '
                           'wait $pid; echo "status $?"')
    assert "canceling statement due to user request" in interrupted.stderr, (interrupted.stdout, interrupted.stderr)
    assert "status 1" in interrupted.stdout, interrupted.stdout
    # The launcher's refusals arrive as ordinary server errors.
    other = psql_run("-d", "otherdb", "-c", "select 1", expect=2)
    assert 'wicket service db: database "otherdb" is not allowed' in other.stderr, other.stderr
    reader = psql_run(shell='PSQL -X -At "$WICKET_SERVICE_RO_URL" -c "select current_user" '
                      '-c "insert into items (name) values (1)"; echo "status $?"')
    assert reader.stdout.split()[0] == "app_ro" and "permission denied for table items" in reader.stderr, (
        reader.stdout, reader.stderr)


def postgres(t):
    """A database the command uses without its password. The launcher signs
    in over verified TLS; the role's rights are the database's to enforce."""
    db = t.info["db"]
    node_clients(t)
    (t.project / "pg.cjs").write_text(POSTGRES_CLIENT)
    network = f'ca_files = ["{t.ca}"]\n[resolve]\n"db.corp.test" = "{db["address"]}"\n'
    service = ('[services.{name}]\nkind = "postgres"\nto = "db.corp.test:5432"\nuser = "{user}"\n'
               'password_env = "{variable}"\ndatabases = ["appdb"]\n{extra}')
    writer = service.format(name="db", user="app", variable="LAB_DB_PASSWORD", extra="client_env = true\n")
    reader = service.format(name="ro", user="app_ro", variable="LAB_DB_RO_PASSWORD", extra="")
    t.profile("pg", network + writer + reader)
    secrets = [db["password"], db["ro_password"]]

    def query(profile, *argv, flags=(), expect=0):
        run = t.run(profile, "node", "pg.cjs", *argv, flags=flags, expect=expect)
        assert not any(secret in run.stdout + run.stderr for secret in secrets)
        return run

    # The standard variables are enough for a client, and none is a password,
    # even when the account forwards the password's variable.
    run = query("pg", "env", flags=("--env", "LAB_DB_PASSWORD"))
    seen = last_json(run)
    assert seen["who"] == {"role": "app", "db": "appdb", "tls": True}, seen
    assert (seen["read"], seen["write"], seen["notified"], seen["held"]) == ("one", 1, "ping", []), seen
    assert "LAB_DB_PASSWORD is not forwarded: the launcher holds it for this run" in run.stderr, run.stderr
    assert last_json(query("pg", "WICKET_SERVICE_DB_URL"))["who"]["role"] == "app"

    # The second service is the same server under a role that may only read.
    seen = last_json(query("pg", "WICKET_SERVICE_RO_URL"))
    assert (seen["who"]["role"], seen["read"]) == ("app_ro", "one"), seen
    assert seen["write"].startswith("42501 permission denied"), seen

    # The endpoint is one role and the listed databases, whatever is asked.
    other = last_json(query("pg", "env", "otherdb"))
    assert other["error"].startswith("42501 wicket service db: database \"otherdb\" is not allowed"), other
    someone = last_json(query("pg", "env", "appdb", "postgres"))
    assert someone["error"].startswith("28000 wicket service db: this service signs in as \"app\""), someone
    # And the socket is the only way there.
    port = db["address"].rsplit(":", 1)[1]
    assert t.run("pg", "node", "-e", PROBE, port).stdout.strip() == "EPERM"

    # A wrong password outside is the server's refusal inside, in its words.
    good = os.environ["LAB_DB_PASSWORD"]
    os.environ["LAB_DB_PASSWORD"] = "not-the-password"
    try:
        wrong = last_json(query("pg", "env"))
        assert wrong["error"].startswith("28P01 password authentication failed for user \"app\""), wrong
    finally:
        os.environ["LAB_DB_PASSWORD"] = good

    libpq_client(t, secrets)

    # A role the server admits only from a machine with a certificate: the
    # launcher shows it on its own connection, on top of the password.
    guarded = service.format(name="db", user="app_mtls", variable="LAB_DB_PASSWORD", extra="client_env = true\n")
    t.profile("pgcert", network + guarded + f'[client_certs."db.corp.test"]\ncert = "{t.info["client_cert"]}"\n'
              f'key = "{t.info["client_key"]}"\n')
    assert last_json(query("pgcert", "env"))["who"] == {"role": "app_mtls", "db": "appdb", "tls": True}
    t.profile("pgnocert", network + guarded)
    bare = last_json(query("pgnocert", "env"))
    assert bare["error"].startswith("28000 connection requires a valid client certificate"), bare

    # The password can live in the secrets manager instead of the environment.
    vault = t.info["vault"]
    t.profile("pgvault", network + writer + (
        '[secrets.LAB_DB_PASSWORD]\ncommand = ["/usr/bin/python3", "-I", '
        f'"{vault["reader"]}", "{vault["address"]}", "secret/data/app", "db_password"]\n'))
    del os.environ["LAB_DB_PASSWORD"]
    os.environ["VAULT_TOKEN"] = vault["token"]
    try:
        assert last_json(query("pgvault", "env"))["who"]["role"] == "app"
    finally:
        del os.environ["VAULT_TOKEN"]
        os.environ["LAB_DB_PASSWORD"] = good


def redis(t):
    """A cache the command uses without its password. Every command passes
    through the launcher, so the connection cannot become another user."""
    cache = t.info["cache"]
    node_clients(t)
    (t.project / "redis.cjs").write_text(REDIS_CLIENT)
    t.profile("redis", f'ca_files = ["{t.ca}"]\n[resolve]\n"cache.corp.test" = "{cache["tls_address"]}"\n'
              '[services.cache]\nkind = "redis"\nto = "cache.corp.test:6380"\nuser = "app"\n'
              'password_env = "LAB_CACHE_PASSWORD"\nclient_env = true\n')
    run = t.run("redis", "node", "redis.cjs", cache["admin_password"], flags=("--env", "LAB_CACHE_PASSWORD"))
    assert cache["password"] not in run.stdout + run.stderr
    seen = last_json(run)
    assert "error" not in seen and "connection" not in seen, seen
    assert (seen["who"], seen["got"], seen["pipeline"], seen["multi"]) == ("app", "hello", [1, 2], ["OK", "1"]), seen
    assert seen["message"] == "ping" and seen["held"] == [], seen
    assert seen["outside"].startswith("NOPERM"), seen
    # The server answered `OK` to a login, but it was the service's own.
    assert (seen["auth"], seen["hello"], seen["after"]) == ("OK", "OK", "app"), seen
    assert "refused by wicket: RESET" in seen["reset"] and seen["still"] == "app", seen
    assert "LAB_CACHE_PASSWORD is not forwarded" in run.stderr, run.stderr
    for address in (cache["address"], cache["tls_address"]):
        assert t.run("redis", "node", "-e", PROBE, address.rsplit(":", 1)[1]).stdout.strip() == "EPERM"


S3_CLIENT = r"""
const { S3Client, CreateBucketCommand, PutObjectCommand, GetObjectCommand, ListObjectsV2Command,
        DeleteObjectCommand } = require("@aws-sdk/client-s3");
const { NodeHttpHandler } = require("@smithy/node-http-handler");
const https = require("node:https");
const fs = require("node:fs");
// The SDK opens its own connections. This is how a Node program tells it to
// use the proxy from the environment.
const agent = new https.Agent({ proxyEnv: process.env });
const client = new S3Client({
  region: "us-east-1", endpoint: "https://s3.corp.test", forcePathStyle: true,
  requestHandler: new NodeHttpHandler({ httpsAgent: agent }),
});
const Bucket = "app-data";
const Key = "reports/2025 Q1/überblick+code=1&x.txt";
(async () => {
  const out = { access: process.env.AWS_ACCESS_KEY_ID, secret: process.env.AWS_SECRET_ACCESS_KEY };
  const step = async (name, run) => { out[name] = await run().catch((e) => `${e.name}: ${e.message}`); };
  const status = (reply) => reply.$metadata.httpStatusCode;
  await step("bucket", () => client.send(new CreateBucketCommand({ Bucket })).then(
    () => "ok", (e) => (/BucketAlready/.test(e.name) ? "ok" : Promise.reject(e))));
  await step("put", () => client.send(new PutObjectCommand(
    { Bucket, Key, Body: "hello from the sandbox", Metadata: { note: "two  spaces" } })).then(status));
  await step("get", async () => (await client.send(new GetObjectCommand({ Bucket, Key }))).Body.transformToString());
  await step("list", async () => ((await client.send(new ListObjectsV2Command(
    { Bucket, Prefix: "reports/2025 Q1/" }))).Contents || []).map((entry) => entry.Key));
  // A streamed upload: the body is not in memory when the request is signed.
  await step("stream", () => client.send(new PutObjectCommand(
    { Bucket, Key: "stream.bin", Body: fs.createReadStream(__filename) })).then(status));
  await step("streamed", async () => (await (await client.send(new GetObjectCommand(
    { Bucket, Key: "stream.bin" }))).Body.transformToString()) === fs.readFileSync(__filename, "utf8"));
  await step("large", () => client.send(new PutObjectCommand(
    { Bucket, Key: "large.bin", Body: Buffer.alloc(3 * 1024 * 1024, "x") })).then(status));
  for (const name of [Key, "stream.bin", "large.bin"]) {
    await step(`delete ${name}`, () => client.send(new DeleteObjectCommand({ Bucket, Key: name })).then(status));
  }
  console.log(JSON.stringify(out));
})();
"""

# Another implementation of the same signature, and a service that is not S3.
SIGNED_CURL = ('curl -sS --max-time 20 -w "\\n%{http_code}" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" '
               '--aws-sigv4 "aws:amz:us-east-1:SERVICE" ')


def aws_signing(t):
    """A credential that signs instead of being sent. The command signs with
    a stand-in key pair, and the launcher signs again with the real one."""
    store, vault = t.info["s3"], t.info["vault"]
    node_clients(t)
    (t.project / "s3.cjs").write_text(S3_CLIENT)
    signing = '[aws]\nhosts = ["s3.corp.test"]\n'
    t.profile("s3", 'allow_domains = ["s3.corp.test"]\n' + t.through_proxy(signing))
    real = [store["access_key"], store["secret_key"]]

    def run(profile, *argv, expect=0, flags=()):
        done = t.run(profile, *argv, expect=expect, flags=flags)
        assert not any(value in done.stdout + done.stderr for value in real), (done.stdout, done.stderr)
        return done

    def curl(profile, service, rest, flags=()):
        done = run(profile, "sh", "-c", SIGNED_CURL.replace("SERVICE", service) + rest, flags=flags)
        body, _, status = done.stdout.rpartition("\n")
        return int(status), body

    os.environ.update(AWS_ACCESS_KEY_ID=store["access_key"], AWS_SECRET_ACCESS_KEY=store["secret_key"])
    try:
        seen = last_json(run("s3", "node", "s3.cjs"))
        assert seen["access"].startswith("AKIAFAKE") and seen["secret"].startswith("fake_value_"), seen
        key = "reports/2025 Q1/überblick+code=1&x.txt"
        assert (seen["bucket"], seen["put"], seen["get"], seen["list"]) == (
            "ok", 200, "hello from the sandbox", [key]), seen
        assert (seen["stream"], seen["streamed"], seen["large"]) == (200, True, 200), seen
        assert all(seen[f"delete {name}"] == 204 for name in (key, "stream.bin", "large.bin")), seen

        # curl signs differently from the SDK and is signed again all the same.
        assert curl("s3", "s3", '-X PUT -d "from curl" "https://s3.corp.test/app-data/curl%20file.txt"')[0] == 200
        assert curl("s3", "s3", '"https://s3.corp.test/app-data/curl%20file.txt"') == (200, "from curl")
        # curl speaks HTTP/2 to the store. There the host is part of the
        # request line, and the signature names it all the same.
        version = run("s3", "sh", "-c", SIGNED_CURL.replace("SERVICE", "s3").replace(
            '"\\n%{http_code}"', '"%{http_version} %{http_code}"')
            + '-o /dev/null "https://s3.corp.test/app-data/curl%20file.txt"')
        assert version.stdout == "2 200", version.stdout
        # A service whose requests declare no digest: the body is hashed here.
        status, users = curl("s3", "iam", '-d "Action=ListUsers&Version=2010-05-08" https://s3.corp.test/')
        assert status == 200 and "<ListUsersResult>" in users, (status, users)

        # The store does check: the stand-in pair alone is worth nothing.
        t.profile("s3unsigned", 'allow_domains = ["s3.corp.test"]\n' + t.through_proxy())
        fake = ("--env", "AWS_ACCESS_KEY_ID=AKIAFAKEAAAAAAAAAAAA", "--env", "AWS_SECRET_ACCESS_KEY=fake_value_0")
        status, refusal = curl("s3unsigned", "s3", '"https://s3.corp.test/app-data/curl%20file.txt"', flags=fake)
        assert status == 403 and "InvalidAccessKeyId" in refusal, (status, refusal)

        # Request rules still decide what may be asked at all.
        t.profile("s3read", t.through_proxy('[rules."s3.corp.test"]\nallow = ["GET /app-data/**"]\n' + signing))
        assert curl("s3read", "s3", '"https://s3.corp.test/app-data/curl%20file.txt"') == (200, "from curl")
        status, refusal = curl("s3read", "s3", '-X DELETE "https://s3.corp.test/app-data/curl%20file.txt"')
        assert status == 403 and "wicket: s3.corp.test" in refusal, (status, refusal)

        # A presigned URL made with the stand-in pair has no header to redo.
        presigned = run("s3", "sh", "-c", 'curl -sS --max-time 20 -w "\\n%{http_code}" '
                        '"https://s3.corp.test/app-data/x?X-Amz-Credential=$AWS_ACCESS_KEY_ID"')
        assert presigned.stdout.endswith("\n400") and "presigned URL" in presigned.stdout, presigned.stdout
    finally:
        del os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"]

    # The keys can come from a program, as with single sign-on or a secrets
    # manager, so none need to sit in the environment.
    t.profile("s3vault", 'allow_domains = ["s3.corp.test"]\n' + t.through_proxy(
        signing + f'command = ["/usr/bin/python3", "-I", "{vault["aws_reader"]}", "{vault["address"]}", '
        '"secret/data/app"]\n'))
    os.environ["VAULT_TOKEN"] = vault["token"]
    try:
        assert curl("s3vault", "s3", '"https://s3.corp.test/app-data/curl%20file.txt"') == (200, "from curl")
        assert curl("s3vault", "s3", '-X DELETE "https://s3.corp.test/app-data/curl%20file.txt"')[0] == 204
    finally:
        del os.environ["VAULT_TOKEN"]
    missing = t.run("s3", "true", expect=2)
    assert "credential AWS_ACCESS_KEY_ID is not set" in missing.stderr, missing.stderr


def http2(t):
    """A client that speaks HTTP/2 keeps speaking it to an opened host whose
    server speaks it too, and falls back where the server does not."""
    t.profile("h2", 'allow_domains = ["git.corp.test"]\nread_only_domains = ["api.corp.test"]\n'
              + t.through_proxy('[credentials.LAB_GIT_TOKEN]\nhosts = ["git.corp.test"]\n'))
    ask = ('curl -sS --max-time 20 -o /dev/null -w "%%{http_version} %%{http_code}" %s '
           '-H "Authorization: token $LAB_GIT_TOKEN" https://git.corp.test/api/v1/user')
    # The masked token is put into an HTTP/2 request as into any other.
    assert t.run("h2", "sh", "-c", ask % "").stdout == "2 200"
    assert t.run("h2", "sh", "-c", ask % "--http1.1").stdout == "1.1 200"
    # The reporting API has no HTTP/2, so the client is not offered any.
    t.calls()
    old = t.run("h2", "curl", "-sS", "--max-time", "20", "-o", "/dev/null", "-w", "%{http_version} %{http_code}",
                "https://api.corp.test/read")
    assert old.stdout == "1.1 200", old.stdout
    assert [call["path"] for call in t.calls()] == ["/read"]


GRPC_CLIENT = r"""
const grpc = require('@grpc/grpc-js');
const client = new grpc.Client('etcd.corp.test:443', grpc.credentials.createSsl());
const out = { token: (process.env.LAB_ETCD_TOKEN || '').slice(0, 11), password: process.env.ETCD_PASSWORD || 'unset' };
const metadata = () => { const m = new grpc.Metadata(); m.set('token', process.env.LAB_ETCD_TOKEN); return m; };
// Protocol buffers by hand: these messages hold only numbers and byte strings.
const varint = n => { const bytes = []; for (; n > 127; n = Math.floor(n / 128)) bytes.push(n % 128 + 128);
  bytes.push(n); return Buffer.from(bytes); };
const field = (number, value) => { value = Buffer.from(value);
  return Buffer.concat([varint(number * 8 + 2), varint(value.length), value]); };
function fields(buffer) {
  const found = {}; let at = 0;
  const number = () => { let n = 0, scale = 1;
    for (;;) { const b = buffer[at++]; n += b % 128 * scale; if (b < 128) return n; scale *= 128; } };
  while (at < buffer.length) {
    const key = number(), type = key % 8; let value;
    if (type === 0) value = number();
    else if (type === 2) { const length = number(); value = buffer.subarray(at, at + length); at += length; }
    else throw new Error('wire type ' + type);
    (found[Math.floor(key / 8)] ||= []).push(value);
  }
  return found;
}
const same = bytes => bytes;
const call = (path, request, how = metadata()) => new Promise(resolve =>
  client.makeUnaryRequest(path, same, same, request, how, { deadline: Date.now() + 15000 },
    (error, reply) => resolve(error ? { code: error.code, details: error.details } : fields(reply))));
const pair = (key, value) => Buffer.concat([field(1, key), field(2, value)]);
(async () => {
  const started = Date.now();
  out.put = (await call('/etcdserverpb.KV/Put', pair('app/greeting', 'hello'))).code || 'ok';
  const got = await call('/etcdserverpb.KV/Range', field(1, 'app/greeting'));
  out.got = got.code ? got : String(fields(got[2][0])[5][0]);
  // The store's own refusal: the account has no right to this key.
  out.outside = await call('/etcdserverpb.KV/Range', field(1, 'other/key'));
  // The launcher's refusal: the rules do not name this method.
  out.refused = await call('/etcdserverpb.KV/DeleteRange', field(1, 'app/greeting'));
  // Without the token the store does not know the caller.
  out.anonymous = await call('/etcdserverpb.KV/Range', field(1, 'app/greeting'), new grpc.Metadata());
  // A stream both ways: a watch reports a change made while it is open.
  out.unary_ms = Date.now() - started;
  if (!got.code) out.watched = await new Promise(resolve => {
    const stream = client.makeBidiStreamRequest('/etcdserverpb.Watch/Watch', same, same, metadata(), {});
    const timer = setTimeout(() => { resolve('nothing in 15 s'); stream.cancel(); }, 15000);
    stream.on('data', message => {
      const seen = fields(message);
      if (seen[3]) call('/etcdserverpb.KV/Put', pair('app/watched', process.argv[2]));
      if (seen[11]) { clearTimeout(timer); resolve(String(fields(fields(seen[11][0])[2][0])[5][0])); stream.cancel(); }
    });
    stream.on('error', error => { clearTimeout(timer); resolve({ code: error.code, details: error.details }); });
    stream.write(field(1, field(1, 'app/watched')));
  });
  out.total_ms = Date.now() - started;
  console.log(JSON.stringify(out));
  client.close();
})();
"""


def grpc(t):
    """gRPC to a host whose TLS the launcher opens: HTTP/2 all the way, the
    token put into the metadata of each call, rules that name methods, and a
    stream both ways."""
    import base64
    store = t.info["etcd"]
    node_clients(t)
    (t.project / "grpc.cjs").write_text(GRPC_CLIENT)
    # The token comes from a login outside the sandbox, as a cloud CLI
    # prints one. The password it takes never enters the sandbox.
    token = ('[secrets.LAB_ETCD_TOKEN]\ncommand = ["/usr/bin/python3", "-I", '
             f'"{store["token_reader"]}", "{store["address"]}", "{t.ca}", "{store["user"]}"]\n'
             '[credentials.LAB_ETCD_TOKEN]\nhosts = ["etcd.corp.test"]\n')
    calls = '"POST /etcdserverpb.KV/Range", "POST /etcdserverpb.KV/Put", "POST /etcdserverpb.Watch/Watch"'
    t.profile("grpc", t.through_proxy(f'[rules."etcd.corp.test"]\nallow = [{calls}]\n{token}'))
    word = f"changed-{time.time_ns()}"
    os.environ["ETCD_PASSWORD"] = store["password"]
    try:
        run = t.run("grpc", "node", "grpc.cjs", word)
    finally:
        del os.environ["ETCD_PASSWORD"]
    seen = last_json(run)
    assert (seen["token"], seen["password"]) == ("fake_value_", "unset"), seen
    # The store took the calls, so each carried the real token.
    assert (seen["put"], seen["got"], seen["watched"]) == ("ok", "hello", word), seen
    # The watch heard of the change when it was made, not when the stream
    # next had something to say.
    assert seen["total_ms"] < 10_000, seen
    # Two refusals in the same terms: the store's, for a key outside the
    # account's role, and the launcher's, for a method outside the rules.
    assert seen["outside"]["code"] == 7 and "permission denied" in seen["outside"]["details"], seen
    assert seen["refused"]["code"] == 7 and seen["refused"]["details"].startswith("wicket: etcd.corp.test"), seen
    assert "POST etcd.corp.test:443 was refused (rules)" in run.stderr, run.stderr
    assert "code" in seen["anonymous"], seen

    # Seen from outside: what was written is there, and what was refused
    # did not happen.
    status, login = lab.etcd_login(store["address"])
    assert status == 200, login
    assert login["token"] not in run.stdout + run.stderr
    key = base64.b64encode(b"app/greeting").decode()
    status, found = lab.request(store["address"], "etcd.corp.test", "POST", "/v3/kv/range",
                                {"Authorization": login["token"]}, {"key": key})
    assert status == 200 and base64.b64decode(found["kvs"][0]["value"]) == b"hello", (status, found)

    # The stand-in is worth nothing to the store itself.
    t.profile("grpcraw", 'allow_domains = ["etcd.corp.test"]\n' + t.through_proxy())
    raw = last_json(t.run("grpcraw", "node", "grpc.cjs", word, flags=("--env", "LAB_ETCD_TOKEN=fake_value_0")))
    assert raw["got"]["code"] == 16 and "invalid auth token" in raw["got"]["details"], raw


def service_ports(t):
    """A database and a cache on loopback ports, for clients that cannot use
    a socket. A port asks for a password made for the run, since any process
    of the machine can reach it."""
    db, cache = t.info["db"], t.info["cache"]
    node_clients(t)
    (t.project / "pg.cjs").write_text(POSTGRES_CLIENT)
    (t.project / "redis.cjs").write_text(REDIS_CLIENT)
    t.profile("ports", f'ca_files = ["{t.ca}"]\n[resolve]\n"db.corp.test" = "{db["address"]}"\n'
              f'"cache.corp.test" = "{cache["tls_address"]}"\n'
              '[services.db]\nkind = "postgres"\nto = "db.corp.test:5432"\nuser = "app"\n'
              'password_env = "LAB_DB_PASSWORD"\ndatabases = ["appdb"]\nclient_env = true\nlisten = "tcp"\n'
              '[services.cache]\nkind = "redis"\nto = "cache.corp.test:6380"\nuser = "app"\n'
              'password_env = "LAB_CACHE_PASSWORD"\nclient_env = true\nlisten = "tcp"\n')
    told = t.run("ports", "sh", "-c", 'printf "%s %s %s %s %s" "$PGHOST" "$PGPASSWORD" "$WICKET_SERVICE_DB" '
                 '"$REDIS_URL" "$WICKET_SERVICE_DB_JDBC_URL"').stdout.split()
    host, password, address, redis_url, jdbc = told
    assert host == "127.0.0.1" and address.startswith("127.0.0.1:") and password.startswith("fake_value_"), told
    assert redis_url.startswith("redis://:fake_value_") and "@127.0.0.1:" in redis_url, told
    assert jdbc.startswith("jdbc:postgresql://127.0.0.1:") and "user=app&password=fake_value_" in jdbc, told

    # Real clients over TCP: by the standard variables, and by the URL.
    for how in ("env", "DATABASE_URL"):
        seen = last_json(t.run("ports", "node", "pg.cjs", how))
        assert seen["who"] == {"role": "app", "db": "appdb", "tls": True}, seen
        assert (seen["read"], seen["write"], seen["notified"]) == ("one", 1, "ping"), seen
    psql = shutil.which("psql")
    if psql:
        prefix = next((parent for parent in Path(psql).resolve().parents if (parent / "Cellar").is_dir()),
                      Path(psql).parent.parent)
        who = t.run("ports", psql, "-X", "-At", "-c", "select current_user", flags=("--toolchain", str(prefix)))
        assert who.stdout.strip() == "app", who.stdout
    else:
        print("skipped: psql is not installed")
    run = t.run("ports", "node", "redis.cjs", cache["admin_password"])
    seen = last_json(run)
    assert "error" not in seen and "connection" not in seen, seen
    assert (seen["who"], seen["got"], seen["after"], seen["still"]) == ("app", "hello", "app", "app"), seen

    # Another process of this machine reaches the ports, and that is all.
    holder = t.start("ports", "sh", "-c", 'echo "$PGPORT $REDIS_URL"; exec sleep 30')
    try:
        line = ""
        while "redis://" not in line:
            line = holder.stdout.readline().strip()
        pg_port, redis_url = line.split()
        redis_port = int(redis_url.rsplit(":", 1)[1])
        if psql:
            guess = subprocess.run([psql, "-X", "-At", "-h", "127.0.0.1", "-p", pg_port, "-U", "app", "appdb",
                                    "-c", "select 1"], capture_output=True, text=True,
                                   env=dict(os.environ, PGPASSWORD=db["password"], PGSSLMODE="disable"))
            # Even the real password of the real role is the wrong one here.
            assert guess.returncode != 0 and "password authentication failed" in guess.stderr, guess.stderr
        with socket.create_connection(("127.0.0.1", redis_port), timeout=10) as stranger:
            ask = lambda *args: stranger.sendall(b"*%d\r\n" % len(args) + b"".join(
                b"$%d\r\n%s\r\n" % (len(arg), arg) for arg in args)) or stranger.recv(4096)
            assert ask(b"GET", b"app:greeting").startswith(b"-NOAUTH"), "a command before the password"
            assert ask(b"AUTH", b"app", cache["password"].encode()).startswith(b"-WRONGPASS")
            assert stranger.recv(4096) == b"", "the port hung up"
    finally:
        holder.kill()


def other_runs_and_other_users(t):
    """The proxy's port is on loopback, where every process of the machine
    can knock. It serves the command of its own run and nobody else."""
    cert, key = t.info["client_cert"], t.info["client_key"]
    t.profile("held", 'allow_domains = ["mtls.corp.test"]\n' + t.through_proxy(
        f'[client_certs."mtls.corp.test"]\ncert = "{cert}"\nkey = "{key}"\n'))
    target = "https://mtls.corp.test/whoami"
    ask = ["curl", "-sS", "-k", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_connect} %{http_code}"]
    # A run that holds a client certificate and the organisation's proxy login.
    holder = t.start("held", "sh", "-c", 'echo "$HTTPS_PROXY"; exec sleep 30')
    try:
        address = ""
        while "127.0.0.1" not in address:
            address = holder.stdout.readline().strip()
        port = address.rsplit(":", 1)[1]
        # Another user of this machine reaches the port and is turned away,
        # with or without a guess at the secret.
        for proxy in (f"http://127.0.0.1:{port}", f"http://wicket:guess@127.0.0.1:{port}"):
            knock = subprocess.run(["/usr/bin/curl", *ask[1:], "-x", proxy, target], capture_output=True, text=True)
            assert knock.stdout == "407 000", (proxy, knock.stdout, knock.stderr)
        # The command of that run, for comparison, is served.
        served = subprocess.run(["/usr/bin/curl", *ask[1:], "-x", address, target], capture_output=True, text=True)
        assert served.stdout == "200 200", (served.stdout, served.stderr)
        # Another sandboxed run with general network access cannot even
        # connect, although it is handed the whole address, secret included:
        # this machine's own ports are not "the network".
        t.bare("--network", "--", *ask, "-x", address, target, expect=7)
    finally:
        holder.kill()
    # A loopback port is its own grant, named by whoever starts the run.
    local = t.info["forward"]["api.corp.test"].rsplit(":", 1)[1]
    reach = [*ask, f"https://127.0.0.1:{local}/local"]
    t.bare("--network", "--", *reach, expect=7)
    named = t.bare("--network", "--connect-local", local, "--", *reach)
    assert named.stdout.endswith("000 200"), named.stdout


def issued_tokens(t):
    """A token the command obtains while it runs, as from an OAuth server.
    The launcher keeps it, and the command gets a stand-in that works where
    the profile says the token may go."""
    os.environ["LAB_CLIENT_SECRET"] = t.info["client_secret"]
    t.profile("oauth", 'allow_domains = ["login.corp.test", "api.corp.test", "git.corp.test"]\n' + t.through_proxy(
        '[credentials.LAB_CLIENT_SECRET]\nhosts = ["login.corp.test"]\n'
        '[tokens."login.corp.test"]\nhosts = ["api.corp.test"]\npaths = ["/oauth/token"]\n'))
    with_token = 'curl -sS --max-time 20 -o /dev/null -w "%{http_code} " -H "Authorization: Bearer $access" '
    script = (
        'granted=$(curl -sS --max-time 20 https://login.corp.test/oauth/token '
        '-d "grant_type=client_credentials&client_id=dev&client_secret=$LAB_CLIENT_SECRET") || exit 1\n'
        'printf "%s\\n" "$granted"\n'
        'access=$(printf "%s" "$granted" | sed -n \'s/.*"access_token":"\\([^"]*\\)".*/\\1/p\')\n'
        + with_token + 'https://api.corp.test/with-token\n'
        + with_token + 'https://login.corp.test/oauth/userinfo\n'
        + with_token + 'https://git.corp.test/api/v1/user\n')
    t.calls()
    run = t.run("oauth", "sh", "-c", script)
    first, statuses = run.stdout.splitlines()
    granted = json.loads(first)
    assert granted["access_token"].startswith("fake_value_"), granted
    assert granted["refresh_token"].startswith("fake_value_") and granted["expires_in"] == 3600, granted
    # The API and the issuer took the token. A host the profile does not
    # name for it was sent the stand-in, which is no token there.
    assert statuses.split() == ["200", "200", "401"], statuses
    status, issued = lab.request(t.info["forward"]["login.corp.test"], "login.corp.test", "GET", "/_issued")
    real = issued[-1]
    (call,) = [call for call in t.calls() if call["path"] == "/with-token"]
    assert call["headers"]["authorization"] == "Bearer " + real["access_token"], call
    assert not any(value in run.stdout + run.stderr for value in real.values()), run.stdout
    # Without the entry the issuer's answer reaches the command as it is.
    t.profile("oauthraw", 'allow_domains = ["login.corp.test"]\n' + t.through_proxy(
        '[credentials.LAB_CLIENT_SECRET]\nhosts = ["login.corp.test"]\n'))
    raw = t.run("oauthraw", "sh", "-c", script.split("\n")[0] + '\nprintf "%s" "$granted"')
    assert json.loads(raw.stdout)["access_token"].startswith("at-"), raw.stdout


def rotated_secret(t):
    """A credential with a lifetime. Its source is asked again while the run
    lasts, so a value replaced in the secrets manager reaches a long run."""
    vault = t.info["vault"]
    values = ["first-token-0123456789", "second-token-9876543210"]
    source = ('[secrets.LAB_ROTATING_TOKEN]\ncommand = ["/usr/bin/python3", "-I", '
              f'"{vault["reader"]}", "{vault["address"]}", "secret/data/rotating", "api_token"]\nttl_seconds = 1\n')
    t.profile("rotating", 'allow_domains = ["api.corp.test"]\n' + t.through_proxy(
        source + '[credentials.LAB_ROTATING_TOKEN]\nhosts = ["api.corp.test"]\n'))
    lab.vault_write(vault["address"], "secret/data/rotating", {"api_token": values[0]})
    os.environ["VAULT_TOKEN"] = vault["token"]
    try:
        t.calls()
        call = ('curl -sS --max-time 20 -o /dev/null -H "Authorization: Bearer $LAB_ROTATING_TOKEN" '
                'https://api.corp.test/rotating')
        running = t.start("rotating", "sh", "-c", f'{call}; echo sent; sleep 3; {call}; sleep 2; {call}')
        while running.stdout.readline().strip() != "sent":
            pass
        lab.vault_write(vault["address"], "secret/data/rotating", {"api_token": values[1]})
        out, err = running.communicate(timeout=60)
        assert running.returncode == 0, (out, err)
        seen = [call["headers"]["authorization"] for call in t.calls() if call["path"] == "/rotating"]
        # The use that finds the value due still sends it and starts the
        # renewal. The next one carries the new value.
        assert len(seen) == 3 and seen[0] == "Bearer " + values[0] and seen[2] == "Bearer " + values[1], seen
        assert not any(value in out + err for value in values), (out, err)
    finally:
        del os.environ["VAULT_TOKEN"]


def tunnel_program(t):
    """A host that is reached through a program, as with `kubectl
    port-forward`. The launcher starts it when the host is first needed and
    stops it with the run."""
    db = t.info["db"]
    node_clients(t)
    (t.project / "pg.cjs").write_text(POSTGRES_CLIENT)
    command_line = ["/usr/bin/env", "BIND=127.0.0.1", "/usr/bin/python3", "-I", t.info["forwarder"],
                    "{port}=" + db["address"]]
    t.profile("tunnel", f'ca_files = ["{t.ca}"]\n[tunnels]\n"db.corp.test" = {json.dumps(command_line)}\n'
              '[services.db]\nkind = "postgres"\nto = "db.corp.test:5432"\nuser = "app"\n'
              'password_env = "LAB_DB_PASSWORD"\ndatabases = ["appdb"]\nclient_env = true\n')
    forwarders = lambda: subprocess.run(["/usr/bin/pgrep", "-f", f"forward.py .*={db['address']}"],
                                        capture_output=True).returncode == 0
    assert not forwarders()
    seen = last_json(t.run("tunnel", "node", "pg.cjs", "env"))
    assert seen["who"] == {"role": "app", "db": "appdb", "tls": True}, seen
    # Nothing of the tunnel outlives the run.
    assert not forwarders()
    # A run that never goes there never starts it.
    t.run("tunnel", "true")


def ssh_through_the_socket(t):
    """SSH reads no proxy variable, so it is given a command that opens its
    tunnel through the proxy with the run's login."""
    t.profile("ssh", f'allow_domains = ["git.corp.test:22"]\n[resolve]\n"git.corp.test" = "{t.info["git_ssh"]}"\n')
    quiet = "-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -T"
    attempt = lambda host: t.run("ssh", "sh", "-c", f'eval "$GIT_SSH_COMMAND {quiet} git@{host}" 2>&1; echo "status $?"')
    # The server's own refusal: the handshake went all the way through.
    reached = attempt("git.corp.test")
    assert "Permission denied (publickey" in reached.stdout, reached.stdout
    # A host the profile does not list fails at once, and the terminal shows
    # the proxy's reason ahead of what ssh says.
    started = time.monotonic()
    refused = attempt("other.corp.test")
    assert "Permission denied" not in refused.stdout and "status 255" in refused.stdout, refused.stdout
    assert "wicket: egress to other.corp.test:22 is not in allow_domains" in refused.stdout, refused.stdout
    assert time.monotonic() - started < 20
    # A pattern with the port covers SSH as it covers anything else, and a
    # refusal comes with its reason.
    t.profile("sshwide", 'allow_domains = ["*.corp.test:22"]\n'
              '[deny_domains]\n"old.corp.test" = "retired: clone from git.corp.test"\n'
              f'[resolve]\n"git.corp.test" = "{t.info["git_ssh"]}"\n')
    wide = lambda host: t.run("sshwide", "sh", "-c",
                              f'eval "$GIT_SSH_COMMAND {quiet} git@{host}" 2>&1; echo "status $?"')
    assert "Permission denied (publickey" in wide("git.corp.test").stdout
    retired = wide("old.corp.test")
    assert "wicket: egress to old.corp.test:22 is denied: retired: clone from git.corp.test" in retired.stdout, \
        retired.stdout
    # Git uses the same route.
    listed = t.run("ssh", "sh", "-c", f'GIT_SSH_COMMAND="$GIT_SSH_COMMAND {quiet}" git ls-remote '
                   'ssh://git@git.corp.test/dev/app.git 2>&1; echo "status $?"', flags=("--apple-clt",))
    assert "Permission denied (publickey" in listed.stdout and "status 128" in listed.stdout, listed.stdout


def pins(t):
    """Every internal name at the loopback port the lab publishes it on."""
    return "".join(f'"{host}" = "{address}"\n' for host, address in t.info["forward"].items())


def refused_and_asked(t):
    """A host can be refused whatever else names it, with a reason the
    command is told. A host that no list names is asked about, once, while
    the command waits for its connection."""
    asked = t.home / "asked.log"
    asker = t.home / "ask.sh"
    asker.write_text('echo "$WICKET_ASK_HOST:$WICKET_ASK_PORT $WICKET_ASK_COMMAND $WICKET_ASK_PROJECT" >> '
                     f'"{asked}"\n'
                     'case "$WICKET_ASK_HOST" in\n'
                     '  api.corp.test) exit 0 ;;\n'
                     '  login.corp.test) echo "sign in on the portal"; exit 1 ;;\n'
                     'esac\nexit 1\n')
    doors = (f'ca_files = ["{t.ca}"]\nask = ["/bin/sh", "{asker}"]\n'
             '[deny_domains]\n"git.corp.test" = "the forge moved:\\n use forge.corp.test"\n"*:8443" = ""\n'
             f'[resolve]\n{pins(t)}')
    t.profile("doors", 'allow_domains = ["git.corp.test", "api.corp.test:8443"]\n' + doors)
    # Listed, and refused: the refusal decides, and says why.
    refused = t.curl("doors", "https://git.corp.test/api/v1/version", expect=56)
    assert "wicket: egress to git.corp.test:443 is denied: the forge moved: use forge.corp.test" in refused.stderr, \
        refused.stderr
    # A refusal without a host covers a whole port.
    port = t.curl("doors", "https://api.corp.test:8443/", expect=56)
    assert "wicket: egress to api.corp.test:8443 is in deny_domains" in port.stderr, port.stderr
    assert not asked.exists(), asked.read_text()
    # In no list: asked about, and the answer holds for the rest of the run.
    twice = ('for n in 1 2; do curl -sS --max-time 20 -o /dev/null -w "%{http_code}\\n" '
             'https://api.corp.test/asked; done')
    allowed = t.run("doors", "sh", "-c", twice)
    assert allowed.stdout == "200\n200\n", (allowed.stdout, allowed.stderr)
    assert "wicket: egress to api.corp.test:443 was allowed when asked" in allowed.stderr, allowed.stderr
    assert asked.read_text() == f"api.corp.test:443 sh {t.project}\n", asked.read_text()
    # Whoever is asked may say why not, and the command is told.
    why = t.curl("doors", "https://login.corp.test/", expect=56)
    assert "wicket: egress to login.corp.test:443 was refused when asked: sign in on the portal" in why.stderr, \
        why.stderr
    plain = t.curl("doors", "https://other.corp.test/", expect=56)
    assert "wicket: egress to other.corp.test:443 was refused when asked\n" in plain.stderr, plain.stderr
    # A refused host is not a question.
    assert "git.corp.test" not in asked.read_text(), asked.read_text()

    # The account's own settings say the same for every run. A run that no
    # profile and no rule gives a network then starts with none of its own,
    # and each host is asked about.
    settings = t.home / ".config/wicket/config.toml"
    settings.write_text(f'[network]\nca_files = ["{t.ca}"]\nask = ["/bin/sh", "{asker}"]\n'
                        f'[network.deny_domains]\n"git.corp.test" = "not from this machine"\n'
                        f'[network.resolve]\n{pins(t)}')
    try:
        asked.unlink()
        fetch = ["curl", "-sS", "--max-time", "20", "-o", "/dev/null", "-w", "%{http_code}"]
        opened = t.bare("--", *fetch, "https://api.corp.test/unprofiled")
        assert opened.stdout == "200" and "was allowed when asked" in opened.stderr, (opened.stdout, opened.stderr)
        denied = t.bare("--", *fetch, "https://git.corp.test/api/v1/version", expect=56)
        assert "is denied: not from this machine" in denied.stderr, denied.stderr
        # Offline is still offline: nothing is asked.
        before = asked.read_text()
        offline = t.bare("--offline", "--", *fetch, "https://api.corp.test/unprofiled", expect=(5, 6, 7))
        assert asked.read_text() == before and "asked" not in offline.stderr, offline.stderr
    finally:
        settings.unlink()


def live_lists(t):
    """Whoever started the run sends it new lists while the command runs,
    and the next connection is held to them."""
    t.profile("controlled", f'allow_domains = ["git.corp.test"]\nca_files = ["{t.ca}"]\n[resolve]\n{pins(t)}')
    read, write = os.pipe()
    script = (f'[ -e /dev/fd/{read} ] && echo "the command holds the channel"\n'
              'probe() { curl -sS --max-time 10 -o /dev/null https://api.corp.test/live 2>/dev/null; }\n'
              'n=0; until probe; do n=$((n+1)); [ $n -gt 150 ] && { echo never-opened; exit 3; }; sleep 0.2; done\n'
              'echo opened\n'
              'n=0; while probe; do n=$((n+1)); [ $n -gt 150 ] && { echo never-closed; exit 3; }; sleep 0.2; done\n'
              'echo closed\n')
    p = launch(t.home, t.project, ["--policy", "controlled", "--control-fd", str(read), "--", "sh", "-c", script],
               pass_fds=(read,))
    os.close(read)

    def said():
        # The harness that hosts the launcher prints a banner of its own.
        while True:
            line = p.stdout.readline()
            if line.strip() not in ("", "running 1 test"):
                return line

    with os.fdopen(write, "w") as channel:
        time.sleep(1.5)
        # A line that is not a list changes nothing.
        channel.write("open everything\n")
        channel.write(json.dumps({"allow_domains": ["*"]}) + "\n")
        channel.write(json.dumps({"allow_domains": ["git.corp.test", "api.corp.test"]}) + "\n")
        channel.flush()
        assert said() == "opened\n"
        channel.write(json.dumps({"deny_domains": {"api.corp.test": "closed for the night"}}) + "\n")
        channel.flush()
        assert said() == "closed\n"
    _, stderr = p.communicate(timeout=60)
    assert p.returncode == 0, (p.returncode, stderr)
    assert stderr.count("control: a line was not applied") == 2, stderr
    assert "wicket: control: new lists (allow_domains: 2, deny_domains: as before)" in stderr, stderr
    assert "wicket: control: new lists (allow_domains: as before, deny_domains: 1)" in stderr, stderr
    assert "wicket: egress to api.corp.test:443 is not in allow_domains" in stderr, stderr
    assert "wicket: egress to api.corp.test:443 is denied: closed for the night" in stderr, stderr

    # Without a profile the run starts with nothing, and the lists are all
    # it gets. The account's settings say how its names are reached.
    settings = t.home / ".config/wicket/config.toml"
    settings.write_text(f'[network]\nca_files = ["{t.ca}"]\n[network.resolve]\n{pins(t)}')
    try:
        read, write = os.pipe()
        os.write(write, (json.dumps({"allow_domains": ["api.corp.test"]}) + "\n").encode())
        os.close(write)
        # The line was written before the run began, and waited for it.
        fetch = ('sleep 1; curl -sS --max-time 20 -o /dev/null -w "%{http_code} " https://api.corp.test/first; '
                 'curl -sS --max-time 20 -o /dev/null https://git.corp.test/api/v1/version; echo "git: $?"')
        p = launch(t.home, t.project, ["--control-fd", str(read), "--", "sh", "-c", fetch], pass_fds=(read,))
        os.close(read)
        stdout, stderr = p.communicate(timeout=60)
        assert stdout.strip().endswith("200 git: 56"), (stdout, stderr)
        assert "egress to git.corp.test:443 is not in allow_domains" in stderr, stderr
    finally:
        settings.unlink()


def header_edits(t):
    """A profile sets and removes headers on a host's requests, and removes
    them from its answers. A value that names a credential signs the command
    in without the command sending anything."""
    t.profile("edited", f'allow_domains = ["api.corp.test"]\nca_files = ["{t.ca}"]\n[resolve]\n{pins(t)}'
              '[credentials.LAB_API_TOKEN]\nhosts = ["api.corp.test"]\n'
              '[headers."api.corp.test"]\nremove = ["Cookie", "X-Debug"]\nstrip_response = ["Server"]\n'
              '[headers."api.corp.test".set]\nAuthorization = "Bearer {LAB_API_TOKEN}"\nX-Team = "payments"\n')
    real = os.environ["LAB_API_TOKEN"]
    t.calls()
    sent = t.curl("edited", "-D", "-", "-H", "Cookie: session=1", "-H", "X-Debug: 1", "-H", "X-Kept: yes",
                  "-H", "Authorization: Bearer mine", "https://api.corp.test/edited")
    assert sent.stdout.endswith("\n200"), sent.stdout
    answer = sent.stdout.lower()
    assert "\ncontent-type:" in answer and "\nserver:" not in answer, sent.stdout
    (call,) = t.calls()
    headers = call["headers"]
    assert headers["authorization"] == f"Bearer {real}", headers
    assert (headers["x-team"], headers["x-kept"]) == ("payments", "yes"), headers
    assert "cookie" not in headers and "x-debug" not in headers, headers
    assert real not in sent.stdout + sent.stderr
    # What a profile may not write, and whom it may name.
    for wrong, said in [
        ('[headers."api.corp.test".set]\nHost = "git.corp.test"\n', "the proxy's own to write"),
        ('[headers."api.corp.test".set]\nX-Key = "{OTHER}"\n', "not one of the profile's credentials"),
        ('[headers."git.corp.test".set]\nX-Team = "payments"\n', "must also be listed"),
        ('allow = ["git.corp.test"]\n', "unknown field"),
    ]:
        base = f'allow_domains = ["api.corp.test"]\nca_files = ["{t.ca}"]\n[resolve]\n{pins(t)}'
        if wrong.startswith("allow ="):
            # Nothing a profile says about headers is a project's to ask for.
            (t.project / ".wicket.toml").write_text(
                '[requests.curl]\nallow_domains = ["api.corp.test"]\n[requests.curl.headers."api.corp.test"]\n'
                'remove = ["Cookie"]\n')
            try:
                refused = command(t.home, t.project, ["--", "curl", "https://api.corp.test/"], 2, t.secrets)
            finally:
                (t.project / ".wicket.toml").unlink()
        else:
            t.profile("misedited", base + '[credentials.LAB_API_TOKEN]\nhosts = ["api.corp.test"]\n' + wrong)
            refused = t.run("misedited", "true", expect=2)
        assert said in refused.stderr, (wrong, refused.stderr)


def partial_masks(t):
    """A value with a secret inside it is shown with the secret replaced and
    the rest as it is. A signed token is shown as a token, with its secret
    claims replaced."""
    def part(fields):
        return base64.urlsafe_b64encode(json.dumps(fields).encode()).rstrip(b"=").decode()
    password = t.info["git"]["password"]
    token = ".".join([part({"alg": "RS256", "kid": "lab"}),
                      part({"iss": "https://login.corp.test", "sub": "dev", "jti": "jti-0123456789abcdef"}),
                      part({"signature": "of the lab"})])
    os.environ.update(LAB_GIT_URL=f"https://{t.info['git']['user']}:{password}@git.corp.test",
                      LAB_ID_TOKEN=token)
    try:
        t.profile("shaped", f'allow_domains = ["git.corp.test", "api.corp.test"]\nca_files = ["{t.ca}"]\n'
                  f'[resolve]\n{pins(t)}'
                  '[credentials.LAB_GIT_URL]\nhosts = ["git.corp.test"]\n'
                  '[credentials.LAB_ID_TOKEN]\nhosts = ["api.corp.test"]\n'
                  "[masks.LAB_GIT_URL]\nextract = '://[^:/@]+:([^@]+)@'\n"
                  '[masks.LAB_ID_TOKEN]\njwt = true\nclaims = ["jti"]\n')
        t.calls()
        shown = t.run("shaped", "sh", "-c",
                      'printf "%s\\n%s\\n" "$LAB_GIT_URL" "$LAB_ID_TOKEN"; '
                      'curl -sS --max-time 20 -w "\\n%{http_code}\\n" "$LAB_GIT_URL/api/v1/user"; '
                      'curl -sS --max-time 20 -o /dev/null -H "Authorization: Bearer $LAB_ID_TOKEN" '
                      'https://api.corp.test/token')
        address, held, *rest = shown.stdout.splitlines()
        # The address reads as one, with its password and nothing else replaced.
        user, _, tail = address.removeprefix("https://").partition(":")
        stand_in, _, host = tail.partition("@")
        assert (user, host) == (t.info["git"]["user"], "git.corp.test") and stand_in.startswith("fake_value_"), address
        # The forge took the real password, which the command never held.
        assert rest[-1] == "200" and '"login":"dev"' in "".join(rest), rest
        # The token reads as one, with its issuer and without its secret claim.
        header, claims, signature = held.split(".")
        decoded = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
        assert header == token.split(".")[0] and signature != token.split(".")[2], held
        assert decoded["iss"] == "https://login.corp.test" and decoded["jti"].startswith("fake_value_"), decoded
        (call,) = t.calls()
        assert call["headers"]["authorization"] == f"Bearer {token}", call["headers"]
        for secret in (password, token, "jti-0123456789abcdef"):
            assert secret not in shown.stdout + shown.stderr
        # A mask that would show the whole value is refused before the run.
        t.profile("unshaped", f'allow_domains = ["git.corp.test"]\nca_files = ["{t.ca}"]\n'
                  '[credentials.LAB_GIT_URL]\nhosts = ["git.corp.test"]\n'
                  "[masks.LAB_GIT_URL]\nextract = 'token=([a-z]+)'\n")
        nothing = t.run("unshaped", "true", expect=2)
        assert "matches nothing in the value" in nothing.stderr and password not in nothing.stderr, nothing.stderr
    finally:
        del os.environ["LAB_GIT_URL"], os.environ["LAB_ID_TOKEN"]


JVM_CLIENT = """
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public class Fetch {
    public static void main(String[] args) throws Exception {
        String token = System.getenv("LAB_GIT_TOKEN");
        for (String url : args) {
            try {
                HttpURLConnection call = (HttpURLConnection) new URI(url).toURL().openConnection();
                if (token != null && url.endsWith("/user")) {
                    call.setRequestProperty("Authorization", "token " + token);
                }
                String body;
                try (InputStream in = call.getInputStream()) {
                    body = new String(in.readAllBytes());
                }
                System.out.println("classic " + call.getResponseCode() + " " + body.trim());
            } catch (Exception problem) {
                System.out.println("classic failed: " + problem.getMessage());
            }
        }
        // The newer client, as a program that builds one with defaults.
        try {
            HttpResponse<String> answer = HttpClient.newHttpClient().send(
                    HttpRequest.newBuilder(new URI(args[0])).build(), HttpResponse.BodyHandlers.ofString());
            System.out.println("newer " + answer.statusCode());
        } catch (Exception problem) {
            System.out.println("newer failed: " + problem);
        }
    }
}
"""


def jvm_through_the_proxy(t):
    """A JVM reads no proxy variable and has no setting for a proxy's
    password. An agent the launcher names gives it the run's proxy, login
    and certificates."""
    jdk = os.environ.get("WICKET_TEST_JDK", "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home")
    if not Path(jdk, "bin/java").exists():
        print("skipped: jvm_through_the_proxy needs a JDK in WICKET_TEST_JDK")
        return
    jdk = str(Path(jdk).resolve())
    (t.project / "Fetch.java").write_text(JVM_CLIENT)
    t.profile("jvm", f'allow_domains = ["git.corp.test"]\nca_files = ["{t.ca}"]\n[resolve]\n{pins(t)}')
    java = ("java", "Fetch.java")
    plain = t.run("jvm", *java, "https://git.corp.test/api/v1/version", "https://api.corp.test/elsewhere",
                  flags=("--toolchain", jdk))
    lines = plain.stdout.splitlines()
    # Through the proxy with the run's login, trusting the lab's authority.
    assert lines[0].startswith('classic 200 {"version"'), (plain.stdout, plain.stderr)
    # A host the profile does not list is refused by the proxy, by name.
    assert lines[1].startswith("classic failed:") and "403" in lines[1], lines
    assert "egress to api.corp.test:443 is not in allow_domains" in plain.stderr, plain.stderr
    # The client of java.net.http takes the proxy and not its login, so a
    # program that uses it has to be given one by its own author.
    print("    java.net.http with default settings:", lines[2])
    # A host the proxy opens: the JVM trusts the run's own authority, and
    # the token it sends is the stand-in.
    t.profile("jvmopened", f'allow_domains = ["git.corp.test"]\nca_files = ["{t.ca}"]\n[resolve]\n{pins(t)}'
              '[credentials.LAB_GIT_TOKEN]\nhosts = ["git.corp.test"]\n')
    opened = t.run("jvmopened", *java, "https://git.corp.test/api/v1/user", flags=("--toolchain", jdk))
    assert opened.stdout.splitlines()[0].startswith("classic 200") and '"login":"dev"' in opened.stdout, \
        (opened.stdout, opened.stderr)


def forwarded_port(t):
    """An internal service on a loopback port keeps its name and certificate."""
    pin = f'[resolve]\n"git.corp.test" = "{t.info["forward"]["git.corp.test"]}"\n'
    t.profile("forwarded", f'allow_domains = ["git.corp.test"]\nca_files = ["{t.ca}"]\n{pin}')
    version = t.curl("forwarded", "https://git.corp.test/api/v1/version")
    assert version.stdout.endswith("\n200") and '"version"' in version.stdout, version.stdout
    # The pin is the grant: without it the name leads nowhere.
    t.profile("unpinned", f'allow_domains = ["git.corp.test"]\nca_files = ["{t.ca}"]\n')
    t.curl("unpinned", "https://git.corp.test/api/v1/version", expect=56)


def internal_name(t):
    """A name that resolves into private address space needs to be declared
    internal. Needs a container runtime that gives containers such names."""
    name = "api.wicket-lab.orb.local"
    try:
        addresses = {a[4][0] for a in socket.getaddrinfo(name, 8443, socket.AF_INET)}
    except OSError:
        print(f"skipped: {name} does not resolve on this machine")
        return
    # Port 8443: the runtime answers :443 on its own names itself.
    allow = f'allow_domains = ["{name}:8443"]\nca_files = ["{t.ca}"]\n'
    t.profile("intranet", allow + 'internal_domains = ["*.orb.local"]\n')
    t.calls()
    reply = t.curl("intranet", f"https://{name}:8443/internal")
    assert reply.stdout.endswith("\n200"), (addresses, reply.stdout)
    assert [call["path"] for call in t.calls()] == ["/internal"]
    t.profile("publiconly", allow)
    refused = t.curl("publiconly", f"https://{name}:8443/internal", expect=56)
    assert "has no public address" in refused.stderr, refused.stderr
    assert t.calls() == []


with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="wicket-lab-") as tmp:
    info = lab.up(["data"])
    os.environ.update(LAB_PROXY_AUTH=f"{info['proxy_user']}:{info['proxy_password']}",
                      LAB_GIT_TOKEN=info["git"]["token"])
    t = Lab(Path(tmp), info)
    os.environ.update(LAB_API_TOKEN="tok-AbC123.def_456", LAB_API_KEY="k&y+with/odd=chars %")
    os.environ.update(LAB_DB_PASSWORD=info["db"]["password"], LAB_DB_RO_PASSWORD=info["db"]["ro_password"],
                      LAB_CACHE_PASSWORD=info["cache"]["password"])
    # WICKET_LAB_ONLY=grpc,http2 runs the named scenarios alone.
    only = [name for name in os.environ.get("WICKET_LAB_ONLY", "").split(",") if name]
    for scenario in [forward_proxy, masked_token_through_proxy, git_over_https, websocket, client_certificate,
                     secret_from_a_manager, rotated_secret, issued_tokens, postgres, redis, aws_signing,
                     http2, grpc, service_ports, tunnel_program, ssh_through_the_socket,
                     other_runs_and_other_users, forwarded_port, internal_name, refused_and_asked,
                     live_lists, header_edits, partial_masks, jvm_through_the_proxy]:
        if only and scenario.__name__ not in only:
            continue
        scenario(t)
        print(f"ok: {scenario.__name__}")
