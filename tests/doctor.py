"""Exercise the Vite doctor wire protocol without downloading a framework."""
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

class Vite(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Upgrade", "").lower() != "websocket":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'const wsToken = "fixture";' if self.path == "/@vite/client" else b"ok")
            return
        assert self.path == "/?token=fixture"
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade","websocket")
        self.send_header("Connection","Upgrade")
        self.send_header("Sec-WebSocket-Accept",base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.send_header("Sec-WebSocket-Protocol","vite-hmr")
        self.end_headers()
        self.send_frame({"type":"connected"})
        for _ in range(150):
            probes = list(self.server.root.glob("wicket-doctor-*.html"))
            if probes and probes[0].stat().st_size: break
            time.sleep(.01)
        if self.server.reload and probes:
            self.send_frame({"type":"full-reload","path":"/" + probes[0].name})
        # A client closing the socket or sending a close frame ends the handler.
        self.connection.settimeout(8)
        self.connection.recv(256)

    def send_frame(self, message):
        data = json.dumps(message).encode()
        assert len(data) < 126
        self.wfile.write(bytes([0x81,len(data)]) + data)
        self.wfile.flush()

with tempfile.TemporaryDirectory() as root, ThreadingHTTPServer(("127.0.0.1",0),Vite) as server:
    server.root = Path(root)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    for reload in (True,False):
        server.reload = reload
        r = subprocess.run([sys.argv[1],"doctor","vite","--root",root,"--port",str(server.server_port)],
            capture_output=True,text=True,timeout=12)
        assert r.returncode == (0 if reload else 1), (r.stdout,r.stderr)
        assert "HTTP 200" in r.stdout and "WebSocket connected" in r.stdout
        assert ("File change delivered" in r.stdout) == reload
        if not reload: assert "usePolling" in r.stderr
        assert list(server.root.iterdir()) == []
    server.shutdown()
