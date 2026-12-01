"""One real HTTP exchange between children of the same Wicket invocation."""
import errno
import http.server
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import threading
import time

directory = Path(os.environ["WICKET_IPC_DIR"])
name, sibling, host_port = sys.argv[1:]
endpoint = directory / "api.sock"


def rendezvous(suffix, value):
    pending = Path(name + suffix + ".tmp")
    pending.write_text(value)
    pending.rename(name + suffix)
    other = Path(sibling + suffix)
    deadline = time.monotonic() + 8
    while not other.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(other)
        time.sleep(0.02)
    return other.read_text()


class Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"42")


def denied(operation):
    try:
        operation()
    except OSError as error:
        assert error.errno in (errno.EPERM, errno.EACCES), error
    else:
        raise AssertionError("unexpected grant")


with socketserver.UnixStreamServer(str(endpoint), Api) as server:
    with socket.socket() as tcp, socket.socket(socket.AF_UNIX) as unix:
        denied(lambda: tcp.connect(("127.0.0.1", int(host_port))))
        denied(lambda: tcp.bind(("127.0.0.1", 0)))
        denied(lambda: unix.connect("foreign.sock"))
        denied(lambda: unix.bind("extra.sock"))
    done = threading.Thread(target=server.handle_request, daemon=True)
    done.start()
    subprocess.run(["node", "-e", """
const http = require('node:http');
http.get({socketPath: process.argv[1], path: '/'}, res => {
    let body = ''; res.on('data', chunk => body += chunk);
    res.on('end', () => { if (res.statusCode !== 200 || body !== '42') process.exitCode = 1; });
});
""", str(endpoint)], check=True, timeout=8)
    done.join(timeout=5)
    assert not done.is_alive()
    peer = rendezvous("", str(endpoint))
    with socket.socket(socket.AF_UNIX) as sock:
        denied(lambda: sock.connect(peer))
    rendezvous(".done", "isolated")
