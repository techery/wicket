import { rename, writeFile } from 'node:fs/promises';
import { createServer } from 'vite';

const port = Number(process.env.WICKET_EPHEMERAL_PORT);
if (!Number.isInteger(port) || port <= 0) throw Error('missing assigned port');
const server = await createServer({
  configFile: false,
  server: { host: '127.0.0.1', port, strictPort: true, watch: { usePolling: true } },
});
await server.listen();
const address = server.httpServer.address();
if (address.address !== '127.0.0.1' || address.port !== port) throw Error('unexpected listener');
await writeFile('ready.tmp', String(port));
await rename('ready.tmp', 'ready');
