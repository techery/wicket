// Trusted client for an existing loopback server. Never evaluate the served Vite client.
'use strict';
const fs = require('node:fs');
const [port, file] = process.argv.slice(1);
const base = 'http://127.0.0.1:' + port;
async function probe() {
  if (typeof WebSocket !== 'function' || typeof fetch !== 'function')
    throw Error('this Node version lacks built-in fetch or WebSocket');
  const options = () => ({redirect: 'error', signal: AbortSignal.timeout(3000)});
  const page = await fetch(base, options());
  await page.body?.cancel();
  console.log('HTTP ' + page.status);
  if (!page.ok) throw Error('check the served root and HTTP port');
  const client = await fetch(base + '/@vite/client', options());
  if (!client.ok) throw Error('Vite client unavailable at /@vite/client');
  const chunks = [];
  let size = 0;
  for await (const chunk of client.body) {
    size += chunk.length;
    if (size > 512 * 1024) throw Error('unrecognized Vite client (size limit)');
    chunks.push(chunk);
  }
  const token = Buffer.concat(chunks).toString().match(/\b(?:const|let)\s+wsToken\s*=\s*["']([A-Za-z0-9_=-]+)["']/);
  if (!token) throw Error('unrecognized Vite client token format; WebSocket and reload untested');
  const ws = new WebSocket('ws://127.0.0.1:' + port + '/?token=' + encodeURIComponent(token[1]), 'vite-hmr');
  await new Promise((resolve, reject) => {
    let connected = false;
    const timer = setTimeout(() => finish(Error(connected ?
      'no reload for the probe file; verify the served root, then retry with server.watch.usePolling = true' :
      'no Vite WebSocket handshake; verify the HMR port and path')), 5500);
    function finish(error) {
      clearTimeout(timer);
      ws.onmessage = ws.onclose = ws.onerror = null;
      ws.close();
      if (error) reject(error); else resolve();
    }
    ws.onerror = () => finish(Error('WebSocket connection failed'));
    ws.onclose = () => finish(Error('WebSocket closed before the probe completed'));
    ws.onmessage = ({data}) => {
      try {
        const msg = JSON.parse(data);
        if (!connected && msg.type === 'connected') {
          console.log('WebSocket connected');
          connected = true;
          fs.writeSync(0, '<!-- wicket watch probe -->\n');
        } else if (connected && msg.type === 'full-reload' && msg.path === '/' + file) {
          console.log('File change delivered (full-reload)');
          finish();
        }
      } catch (error) { finish(error); }
    };
  });
}
probe().then(() => process.exit(0), error => { console.error('doctor: ' + error.message); process.exit(1); });
