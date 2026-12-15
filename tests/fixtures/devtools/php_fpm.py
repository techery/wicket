"""Issue one FastCGI request to a supervised PHP-FPM pool over its private socket."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

project = Path.cwd()
endpoint = Path(os.environ["WICKET_IPC_DIR"]) / "fpm.sock"
config = project / "fpm.conf"
config.write_text(f"""[global]
error_log = {project}/fpm.log
[www]
listen = {endpoint}
pm = static
pm.max_children = 1
chdir = {project}
clear_env = no
""")
(project / "index.php").write_text("<?php exec('./boundary', $out, $rc); echo $rc === 0 ? 'verified' : 'error';")


def record(kind, data=b""):
    return struct.pack("!BBHHBB", 1, kind, 1, len(data), 0, 0) + data


def request(sock):
    params = {"SCRIPT_FILENAME": str(project / "index.php"), "REQUEST_METHOD": "GET",
              "SCRIPT_NAME": "/index.php", "REQUEST_URI": "/index.php"}
    payload = b"".join(bytes((len(k), len(v))) + k.encode() + v.encode() for k, v in params.items())
    sock.sendall(record(1, struct.pack("!HB5x", 1, 0)) + record(4, payload) + record(4) + record(5))
    response = bytearray()
    with sock.makefile("rb") as stream:
        while True:
            version, kind, rid, size, padding, _ = struct.unpack("!BBHHBB", stream.read(8))
            assert version == 1 and rid == 1
            data = stream.read(size)
            stream.read(padding)
            if kind == 6:
                response.extend(data)
            if kind == 3:
                assert data[:5] == bytes(5)
                break
    assert response.partition(b"\r\n\r\n")[2] == b"verified", response


with subprocess.Popen([sys.argv[1], "-n", "-F", "-y", str(config)]) as server:
    try:
        until = time.monotonic() + 8
        while not endpoint.exists() and server.poll() is None and time.monotonic() < until:
            time.sleep(0.02)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(8)
            client.connect(str(endpoint))
            request(client)
    except Exception:
        if (project / "fpm.log").exists():
            print((project / "fpm.log").read_text(), file=sys.stderr)
        raise
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
