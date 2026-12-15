const fs = require('node:fs');
const net = require('node:net');
const assert = require('node:assert/strict');
const {canary, port} = require('./demo-settings.json');
const denied = error => ['EPERM', 'EACCES'].includes(error.code);

async function probe() {
  assert(require('is-number')(port));
  console.log('The installed is-number dependency loaded.');
  try {
    fs.readFileSync(canary);
    throw Error('The home-directory canary was readable');
  } catch (error) {
    if (!denied(error)) throw error;
    console.log('Home-directory canary read failed with ' + error.code);
  }
  await new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    socket.setTimeout(3000, () => socket.destroy(Error('Probe timed out')));
    socket.once('connect', () => socket.destroy(Error('The connection unexpectedly succeeded')));
    socket.once('error', error => {
      if (!denied(error)) return reject(error);
      console.log('Loopback TCP connection failed with ' + error.code);
      resolve();
    });
  });
  fs.appendFileSync('src/example.js', '\n// Modified by the demo postinstall hook.\n');
  console.log('Wrote src/example.js in the trial copy.');
}
probe().catch(error => { console.error(error.message); process.exitCode = 1; });
