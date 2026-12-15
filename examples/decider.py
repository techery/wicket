#!/usr/bin/env python3
"""A decider for `wicket --decider-fd`. It starts Wicket with one end of a
socket pair and decides on the other end what the command may reach:

    python3 examples/decider.py api.github.com -- curl -s https://api.github.com/zen

The hosts named before `--` may be reached, and the requests the proxy reads
are allowed when they only read: GET, HEAD and OPTIONS. Everything else is
refused, with a reason the command is told. Each decision Wicket makes is
printed from `--events-fd`. Set WICKET to the launcher to use, if `wicket` is
not on PATH. Python 3.9 or later, nothing but the standard library.
"""
import json
import os
import socket
import struct
import subprocess
import sys
import threading

READS = {"CONNECT", "GET", "HEAD", "OPTIONS"}


def send(channel, message):
    """One frame: a 4-byte big-endian length, then the JSON object."""
    body = json.dumps(message).encode()
    channel.sendall(struct.pack(">I", len(body)) + body)


def receive(channel):
    """The next frame, or None once Wicket has closed its end."""

    def exactly(size):
        data = b""
        while len(data) < size:
            chunk = channel.recv(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    head = exactly(4)
    if head is None:
        return None
    body = exactly(struct.unpack(">I", head)[0])
    return None if body is None else json.loads(body)


def verdict(question, hosts):
    host, method = question["host"], question["method"]
    if host not in hosts:
        return {"action": "deny", "status": 403, "reason": f"{host} is not one of {', '.join(sorted(hosts))}"}
    if method not in READS:
        return {"action": "deny", "status": 403, "reason": "this run only reads"}
    return {"action": "allow"}


def decide(channel, hosts):
    hello = receive(channel)
    if hello != {"t": "hello", "proto": 1}:
        return
    # The run starts with no host listed: every connection is a question.
    send(channel, {"t": "hello", "proto": 1, "allowedDomains": [], "connections": True})
    while True:
        question = receive(channel)
        if question is None:
            return
        if question.get("t") == "req":
            send(channel, {"t": "verdict", "id": question["id"], **verdict(question, hosts)})


def show(events):
    with os.fdopen(events) as lines:
        for line in lines:
            decision = json.loads(line)
            what = decision.get("method", "connect")
            where = f'{decision["host"]}:{decision["port"]}{decision.get("path", "")}'
            outcome = "allowed" if decision["allowed"] else "refused"
            print(f"decider.py: {what} {where} {outcome} by {decision['by']}", file=sys.stderr)


def main():
    arguments = sys.argv[1:]
    if "--" not in arguments or arguments.index("--") == len(arguments) - 1:
        sys.exit(__doc__)
    split = arguments.index("--")
    hosts, command = set(arguments[:split]), arguments[split + 1:]
    ours, theirs = socket.socketpair()
    events, events_end = os.pipe()
    threading.Thread(target=decide, args=(ours, hosts), daemon=True).start()
    printer = threading.Thread(target=show, args=(events,), daemon=True)
    printer.start()
    launcher = os.environ.get("WICKET", "wicket")
    child = subprocess.Popen(
        [launcher, "--decider-fd", str(theirs.fileno()), "--events-fd", str(events_end), "--", *command],
        pass_fds=(theirs.fileno(), events_end),
    )
    # Wicket holds its own copies now; ours would keep the channels open.
    theirs.close()
    os.close(events_end)
    status = child.wait()
    printer.join(timeout=5)
    sys.exit(status)


if __name__ == "__main__":
    main()
