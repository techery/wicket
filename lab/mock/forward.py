"""Forward ports to services: PORT=HOST:PORT ...

In the lab's container it stands for forwarded ports on a developer's
machine. Run on the machine itself with BIND=127.0.0.1 it stands for a
program such as `kubectl port-forward`, which the launcher starts for a
`[tunnels]` entry.
"""
import asyncio
import os
import sys


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


def forwarder(host, port):
    async def handle(reader, writer):
        try:
            up_reader, up_writer = await asyncio.open_connection(host, port)
        except OSError:
            writer.close()
            return
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))
    return handle


async def main():
    servers = []
    for spec in sys.argv[1:]:
        listen, target = spec.split("=")
        host, port = target.rsplit(":", 1)
        bind = os.environ.get("BIND", "0.0.0.0")
        servers.append(await asyncio.start_server(forwarder(host, int(port)), bind, int(listen)))
    await asyncio.gather(*(server.serve_forever() for server in servers))


asyncio.run(main())
