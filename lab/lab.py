#!/usr/bin/python3
"""Bring the lab up, seed it, and describe it.

    lab.py up [PROFILE ...]   start the services and print their description
    lab.py info               print the description of a running lab
    lab.py down               remove the lab's containers

The description is JSON: the forward proxy's address and login, the forwarded
ports, the certificate authority, and the seeded accounts. Everything under
.state/ is generated and belongs to the lab alone.
"""
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys

LAB = Path(__file__).resolve().parent
STATE = LAB / ".state"
PKI = STATE / "pki"
OPENSSL = "/usr/bin/openssl"
SERVICES = ["git", "api", "db", "cache", "mtls", "s3", "login", "etcd"]


def run(*args, capture=False, check=True):
    result = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    if check and result.returncode != 0:
        raise SystemExit(f"{' '.join(str(a) for a in args)}\n{result.stderr}")
    return result.stdout if capture else result.returncode


def compose(*args, **kwargs):
    return run("docker", "compose", "-f", LAB / "compose.yaml", *args, **kwargs)


def saved():
    file = STATE / "lab.json"
    return json.loads(file.read_text()) if file.exists() else {}


def save(**values):
    data = {**saved(), **values}
    STATE.mkdir(exist_ok=True)
    (STATE / "lab.json").write_text(json.dumps(data, indent=2))
    return data


def issue(name, subject, extensions):
    """A certificate signed by the lab authority, unless it already exists."""
    if (PKI / f"{name}.crt").exists():
        return
    ext = PKI / f"{name}.ext"
    ext.write_text(extensions)
    run(OPENSSL, "req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", subject,
        "-keyout", PKI / f"{name}.key", "-out", PKI / f"{name}.csr")
    # The serial file is named, or this OpenSSL derives its place from the
    # first dot in the authority's path and leaves it outside .state/.
    run(OPENSSL, "x509", "-req", "-in", PKI / f"{name}.csr", "-CA", PKI / "ca.pem", "-CAkey", PKI / "ca.key",
        "-CAserial", PKI / "ca.srl", "-CAcreateserial", "-days", "30", "-extfile", ext,
        "-out", PKI / f"{name}.crt")


def pki():
    """One private authority, a server certificate per service, and a client
    certificate that stands for the developer's machine."""
    PKI.mkdir(parents=True, exist_ok=True)
    if not (PKI / "ca.pem").exists():
        config = PKI / "ca.cnf"
        config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=Wicket Lab CA\n"
                          "[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
        run(OPENSSL, "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "30",
            "-config", config, "-keyout", PKI / "ca.key", "-out", PKI / "ca.pem")
    for name in SERVICES:
        # The corporate name, the container runtime's own name for it, and the
        # loopback address a forwarded port is reached at.
        issue(name, f"/CN={name}.corp.test",
              f"subjectAltName=DNS:{name}.corp.test,DNS:{name}.wicket-lab.orb.local,DNS:localhost,IP:127.0.0.1\n"
              "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
        # Throwaway keys, read by whichever user each container runs as.
        os.chmod(PKI / f"{name}.key", 0o644)
    issue("client", "/CN=dev-laptop", "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n")


def proxy_login():
    data = saved()
    if "proxy_password" not in data:
        data = save(proxy_user="dev", proxy_password=secrets.token_hex(12))
    hashed = run(OPENSSL, "passwd", "-apr1", data["proxy_password"], capture=True).strip()
    (STATE / "squid-passwd").write_text(f"{data['proxy_user']}:{hashed}\n")


def data_secrets():
    """Passwords for the data services, as their containers need them."""
    data = saved()
    if "db_password" not in data:
        data = save(db_superuser_password=secrets.token_hex(12), db_password=secrets.token_hex(12),
                    db_ro_password=secrets.token_hex(12), cache_password=secrets.token_hex(12),
                    cache_admin_password=secrets.token_hex(12))
    if "vault_token" not in data:
        data = save(vault_token=secrets.token_hex(16), vault_api_token=f"vlt-{secrets.token_hex(12)}")
    if "client_secret" not in data:
        data = save(client_secret="cs-" + secrets.token_hex(16))
    if "etcd_password" not in data:
        data = save(etcd_root_password=secrets.token_hex(12), etcd_password=secrets.token_hex(12))
    if "s3_access_key" not in data:
        # Shaped like AWS keys: twenty capitals and digits, and a secret
        # with the characters base64 brings.
        data = save(s3_access_key="AKIA" + secrets.token_hex(8).upper(),
                    s3_secret_key=secrets.token_urlsafe(24).replace("-", "+").replace("_", "/") + "+/Aa")
    (STATE / "s3.json").write_text(json.dumps({"identities": [{
        "name": "app", "actions": ["Admin", "Read", "Write", "List", "Tagging"],
        "credentials": [{"accessKey": data["s3_access_key"], "secretKey": data["s3_secret_key"]}]}]}))
    (STATE / "lab.env").write_text(
        f"POSTGRES_PASSWORD={data['db_superuser_password']}\nLAB_DB_PASSWORD={data['db_password']}\n"
        f"LAB_DB_RO_PASSWORD={data['db_ro_password']}\nLAB_CACHE_PASSWORD={data['cache_password']}\n"
        f"VAULT_DEV_ROOT_TOKEN_ID={data['vault_token']}\nCLIENT_SECRET={data['client_secret']}\n")
    # The default user is off, as a hardened server has it. `app` is an
    # application user without administrative or scripting commands.
    (STATE / "redis.acl").write_text(
        "user default off\n"
        f"user app on >{data['cache_password']} ~app:* &app:* +@all -@admin -@dangerous -@scripting\n"
        f"user admin on >{data['cache_admin_password']} ~* &* +@all\n")


def seed_vault(address):
    """The credentials a project needs, kept where a real team keeps them."""
    import urllib.request
    data = saved()
    body = json.dumps({"data": {"db_password": data["db_password"], "api_token": data["vault_api_token"],
                                "aws_access_key": data["s3_access_key"],
                                "aws_secret_key": data["s3_secret_key"]}}).encode()
    request = urllib.request.Request(f"http://{address}/v1/secret/data/app", data=body, method="POST",
                                     headers={"X-Vault-Token": data["vault_token"]})
    with urllib.request.urlopen(request, timeout=10) as response:
        assert response.status == 200, response.status


def vault_write(address, path, fields):
    """Store `fields` at a key-value path of the lab's secrets manager."""
    import urllib.request
    request = urllib.request.Request(f"http://{address}/v1/{path}", data=json.dumps({"data": fields}).encode(),
                                     method="POST", headers={"X-Vault-Token": saved()["vault_token"]})
    with urllib.request.urlopen(request, timeout=10) as response:
        assert response.status == 200, response.status


def etcd_login(address, user="app"):
    """What the key-value store answers a login with: a token, once its
    accounts exist. This is its JSON gateway, on the port gRPC is on."""
    data = saved()
    password = data["etcd_root_password" if user == "root" else "etcd_password"]
    return request(address, "etcd.corp.test", "POST", "/v3/auth/authenticate",
                   body={"name": user, "password": password})


def seed_etcd(address):
    """Accounts and roles. `app` reads and writes the keys under app/ and
    nothing else."""
    import time
    for _ in range(120):
        # The store says when it is ready to serve, with or without accounts.
        try:
            if request(address, "etcd.corp.test", "GET", "/readyz")[0] == 200:
                break
        except OSError:
            pass
        time.sleep(0.5)
    else:
        raise SystemExit("the key-value store did not become ready")
    if etcd_login(address)[0] == 200:
        return
    data = saved()
    for step in (["user", "add", f"root:{data['etcd_root_password']}"], ["role", "add", "root"],
                 ["user", "grant-role", "root", "root"], ["role", "add", "app"],
                 ["role", "grant-permission", "app", "--prefix=true", "readwrite", "app/"],
                 ["user", "add", f"app:{data['etcd_password']}"], ["user", "grant-role", "app", "app"],
                 ["auth", "enable"]):
        # The store's own client, inside its container.
        compose("exec", "-T", "etcd", "etcdctl", "--endpoints=https://127.0.0.1:443", "--cacert=/pki/ca.pem",
                *step, check=False)
    status, answer = etcd_login(address)
    assert status == 200, (status, answer)


def clients():
    """Real client libraries for the scenarios, installed once. They run
    inside the sandbox; their install scripts never run at all."""
    target = STATE / "clients"
    wanted = ("pg", "ioredis", "@aws-sdk/client-s3", "@grpc/grpc-js")
    if all((target / "node_modules" / name).is_dir() for name in wanted):
        return
    target.mkdir(parents=True, exist_ok=True)
    run("npm", "install", "--prefix", target, "--ignore-scripts", "--no-audit", "--no-fund", "--silent",
        "pg@8", "ioredis@5", "@aws-sdk/client-s3@3", "@grpc/grpc-js@1")


def wait_for_s3(address):
    """The store opens its port before it can answer."""
    import time
    port = address.rsplit(":", 1)[1]
    for _ in range(120):
        # curl, because the store refuses the TLS of this Python's old
        # library. The request is unsigned, so a ready server answers 403.
        status = run("/usr/bin/curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5",
                     "--cacert", PKI / "ca.pem", "--resolve", f"s3.corp.test:{port}:127.0.0.1",
                     f"https://s3.corp.test:{port}/", capture=True, check=False)
        if status in ("200", "403"):
            return
        time.sleep(0.5)
    raise SystemExit("the object store did not become ready")


def published(service, port):
    return run("docker", "compose", "-f", LAB / "compose.yaml", "port", service, str(port), capture=True).strip()


def request(address, host, method, path, headers=None, body=None):
    """HTTPS to an internal service through its forwarded port."""
    name, port = address.rsplit(":", 1)
    context = ssl.create_default_context(cafile=str(PKI / "ca.pem"))
    connection = http.client.HTTPSConnection(name, int(port), context=context, timeout=10)
    payload = None if body is None else json.dumps(body)
    connection.request(method, path, body=payload,
                       headers={"Host": host, "Content-Type": "application/json", **(headers or {})})
    response = connection.getresponse()
    text = response.read().decode()
    connection.close()
    return response.status, (json.loads(text) if text[:1] in "[{" else text)


def seed_git(address):
    """An account, a personal access token and one repository."""
    data = saved()
    token = data.get("git_token")
    if token and request(address, "git.corp.test", "GET", "/api/v1/user",
                         {"Authorization": f"token {token}"})[0] == 200:
        return
    password = secrets.token_hex(12)
    compose("exec", "-T", "-u", "git", "git", "gitea", "admin", "user", "create", "--username", "dev",
            "--password", password, "--email", "dev@corp.test", "--admin", "--must-change-password=false",
            check=False)
    compose("exec", "-T", "-u", "git", "git", "gitea", "admin", "user", "change-password", "--username", "dev",
            "--password", password, "--must-change-password=false", check=False)
    token = compose("exec", "-T", "-u", "git", "git", "gitea", "admin", "user", "generate-access-token",
                    "--username", "dev", "--token-name", f"lab-{secrets.token_hex(4)}", "--scopes", "all",
                    "--raw", capture=True).strip().splitlines()[-1]
    status, _ = request(address, "git.corp.test", "POST", "/api/v1/user/repos",
                        {"Authorization": f"token {token}"}, {"name": "app", "auto_init": True, "private": True})
    assert status in (201, 409), status
    save(git_user="dev", git_password=password, git_token=token)


def info():
    data = saved()
    return {
        "ca": str(PKI / "ca.pem"),
        # What the developer's machine identifies itself with to mtls.corp.test.
        "client_cert": str(PKI / "client.crt"),
        "client_key": str(PKI / "client.key"),
        "proxy": published("proxy", 3128),
        "proxy_user": data.get("proxy_user"),
        "proxy_password": data.get("proxy_password"),
        # Loopback ports forwarded to one internal service each.
        "forward": {"git.corp.test": published("forward", 8443), "api.corp.test": published("forward", 8444),
                    "login.corp.test": published("forward", 8446)},
        # The SSH port of the Git host, and the forwarder a `[tunnels]` entry
        # can run on this machine.
        "git_ssh": published("forward", 8022),
        "forwarder": str(LAB / "mock/forward.py"),
        # What a client presents to the token issuer at login.corp.test.
        "client_secret": data.get("client_secret"),
        "git": {key[4:]: data[key] for key in data if key.startswith("git_")},
        # Reached through forwarded ports; the certificates name *.corp.test.
        "db": {"address": published("forward", 5432), "server_name": "db.corp.test", "database": "appdb",
               "user": "app", "password": data.get("db_password"),
               "ro_user": "app_ro", "ro_password": data.get("db_ro_password")},
        # node_modules with the client libraries the scenarios run in the sandbox.
        "clients": str(STATE / "clients" / "node_modules"),
        # A forwarded port to the secrets manager, its token, the readers a
        # profile runs outside the sandbox, and what it holds at secret/app.
        "vault": {"address": published("forward", 8200), "token": data.get("vault_token"),
                  "reader": str(LAB / "tools/vault_read.py"), "aws_reader": str(LAB / "tools/vault_aws.py"),
                  "api_token": data.get("vault_api_token")},
        # The object store's own key pair, which signs requests to s3.corp.test.
        "s3": {"address": published("forward", 8445), "access_key": data.get("s3_access_key"),
               "secret_key": data.get("s3_secret_key")},
        "cache": {"address": published("forward", 6379), "tls_address": published("forward", 6380),
                  "server_name": "cache.corp.test", "user": "app", "password": data.get("cache_password"),
                  "admin_password": data.get("cache_admin_password")},
        # The key-value store's forwarded port, its application account, and
        # the login a profile runs outside the sandbox to get a token.
        "etcd": {"address": published("forward", 8447), "user": "app", "password": data.get("etcd_password"),
                 "token_reader": str(LAB / "tools/etcd_token.py")},
    }


def up(profiles):
    pki()
    proxy_login()
    data_secrets()
    flags = [flag for profile in profiles for flag in ("--profile", profile)]
    compose(*flags, "up", "-d", "--wait")
    seed_git(published("forward", 8443))
    if "data" in profiles:
        seed_vault(published("forward", 8200))
        wait_for_s3(published("forward", 8445))
        seed_etcd(published("forward", 8447))
        clients()
    return info()


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "info"
    if command == "up":
        print(json.dumps(up(sys.argv[2:]), indent=2))
    elif command == "info":
        print(json.dumps(info(), indent=2))
    elif command == "down":
        compose("--profile", "*", "down", "--volumes", "--remove-orphans")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
