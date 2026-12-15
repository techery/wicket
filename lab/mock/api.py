"""A reporting HTTP API on :443 and :8443 (TLS) and :80.

Every request is recorded. `GET /_calls` returns the records and clears them,
so a test outside the sandbox can assert on exactly what arrived.

It also plays a token issuer, as an OAuth server does: `POST /oauth/token`
with the right client secret answers with an access and a refresh token, and
`GET /oauth/userinfo` accepts an access token it issued. `GET /_issued`
returns the tokens handed out so far.
"""
import base64
import hashlib
import http.server
import json
import os
import secrets
import ssl
import struct
import threading

WEBSOCKET_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_frame(opcode, payload=b""):
    size = len(payload)
    head = bytes([0x80 | opcode])
    if size < 126:
        head += bytes([size])
    elif size < 65536:
        head += bytes([126]) + struct.pack(">H", size)
    else:
        head += bytes([127]) + struct.pack(">Q", size)
    return head + payload


def ws_read(rfile):
    head = rfile.read(2)
    if len(head) < 2:
        return None
    final, opcode, masked, size = head[0] & 0x80, head[0] & 0x0F, head[1] & 0x80, head[1] & 0x7F
    if size == 126:
        size = struct.unpack(">H", rfile.read(2))[0]
    elif size == 127:
        size = struct.unpack(">Q", rfile.read(8))[0]
    key = rfile.read(4) if masked else b""
    data = rfile.read(size)
    if masked:
        mask = (key * (size // 4 + 1))[:size]
        data = (int.from_bytes(data, "big") ^ int.from_bytes(mask, "big")).to_bytes(size, "big") if size else b""
    return bool(final), opcode, data, bool(masked)

CALLS = []
ISSUED = []
LOCK = threading.Lock()


def token_request(body):
    """The answer of the token endpoint to a form-encoded request."""
    import urllib.parse
    form = dict(urllib.parse.parse_qsl(body))
    with LOCK:
        if form.get("grant_type") == "client_credentials":
            if form.get("client_secret") != os.environ.get("CLIENT_SECRET"):
                return 401, {"error": "invalid_client"}
        elif form.get("grant_type") == "refresh_token":
            if not any(pair["refresh_token"] == form.get("refresh_token") for pair in ISSUED):
                return 400, {"error": "invalid_grant"}
        else:
            return 400, {"error": "unsupported_grant_type"}
        pair = {"access_token": "at-" + secrets.token_urlsafe(24), "refresh_token": "rt-" + secrets.token_urlsafe(24)}
        ISSUED.append(pair)
    return 200, {**pair, "token_type": "Bearer", "expires_in": 3600}


class Api(http.server.BaseHTTPRequestHandler):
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

    def send(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def websocket(self):
        """`/ws/echo` returns every message; `/ws/deny` refuses the upgrade."""
        record = {"method": "WEBSOCKET", "path": self.path, "tls": self.server.tls,
                  "headers": {k.lower(): v for k, v in self.headers.items()}, "messages": [], "masked": True}
        with LOCK:
            CALLS.append(record)
        if self.path.startswith("/ws/deny"):
            return self.send(403, {"error": "denied"})
        accept = base64.b64encode(hashlib.sha1(self.headers["Sec-WebSocket-Key"].encode() + WEBSOCKET_GUID).digest())
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept.decode())
        offered = [p.strip() for p in self.headers.get("Sec-WebSocket-Protocol", "").split(",") if p.strip()]
        if offered:
            # Repeats what it was offered, as servers do with token subprotocols.
            self.send_header("Sec-WebSocket-Protocol", offered[0])
        self.end_headers()
        self.close_connection = True
        kind, message = None, b""
        while frame := ws_read(self.rfile):
            final, opcode, data, masked = frame
            record["masked"] = record["masked"] and masked
            if opcode == 8:
                self.wfile.write(ws_frame(8, data[:2]))
                break
            if opcode == 9:
                self.wfile.write(ws_frame(10, data))
                continue
            if opcode in (1, 2):
                kind, message = opcode, data
            elif opcode == 0:
                message += data
            if final and kind:
                if kind == 1:
                    record["messages"].append(message.decode() if len(message) < 1000 else f"text:{len(message)}")
                self.wfile.write(ws_frame(kind, message))
                kind = None

    def handle_any(self):
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.websocket()
        body = self.body().decode(errors="replace")
        if self.path == "/_calls":
            with LOCK:
                calls, CALLS[:] = list(CALLS), []
            return self.send(200, calls)
        if self.path == "/_issued":
            with LOCK:
                return self.send(200, list(ISSUED))
        if self.path == "/oauth/token":
            return self.send(*token_request(body))
        if self.path == "/oauth/userinfo":
            presented = self.headers.get("Authorization", "").removeprefix("Bearer ")
            with LOCK:
                known = any(pair["access_token"] == presented for pair in ISSUED)
            return self.send(200, {"sub": "dev"}) if known else self.send(401, {"error": "invalid_token"})
        record = {"method": self.command, "path": self.path, "tls": self.server.tls,
                  "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
        with LOCK:
            CALLS.append(record)
        # The certificate the caller presented, when this instance asks for one.
        peer = self.connection.getpeercert() if self.server.tls else None
        client = next((value for part in (peer or {}).get("subject", ()) for key, value in part
                       if key == "commonName"), None)
        self.send(200, {"ok": True, "method": self.command, "path": self.path, "client": client})

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_any

    def log_message(self, *args):
        pass


def serve(port, tls):
    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Api)
    server.tls = tls
    if tls:
        name = os.environ.get("CERT_NAME", "api")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"/pki/{name}.crt", f"/pki/{name}.key")
        if os.environ.get("REQUIRE_CLIENT_CERT"):
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations("/pki/ca.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


threading.Thread(target=serve, args=(80, False), daemon=True).start()
# A second TLS port: some container runtimes answer :443 on their own names.
threading.Thread(target=serve, args=(8443, True), daemon=True).start()
serve(443, True)
