"""Exercise the server's inherited-listener API and make a real HTTP request."""
import http.client
import os
import socket
import subprocess
import sys


def test_http():
    if "WICKET_LISTEN_FD" in os.environ:
        listener = socket.fromfd(int(os.environ["WICKET_LISTEN_FD"]), socket.AF_INET, socket.SOCK_STREAM)
        assert listener.getsockname() == ("127.0.0.1", int(os.environ["WICKET_EPHEMERAL_PORT"]))
    else:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
    with listener:
        fd = listener.fileno()
        args = [sys.executable, "-m", "uvicorn", "service:app", "--fd", str(fd),
                "--loop", "asyncio", "--http", "h11", "--lifespan", "off"]
        with subprocess.Popen(args, pass_fds=(fd,)) as server:
            try:
                client = http.client.HTTPConnection(*listener.getsockname(), timeout=6)
                try:
                    client.request("GET", "/")
                    response = client.getresponse()
                    assert response.status == 200 and response.read() == b"42"
                finally:
                    client.close()
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
