// Translate ordinary Node HTTP/net loopback listens to launcher-bound FDs.
// The sandbox still denies fresh TCP binds if a caller ignores this adapter.
'use strict';
const fs = require('node:fs');
const { Server } = require('node:net');
const listen = Server.prototype.listen;
const NAMED = /^(WICKET_LISTEN_FD_[0-9]+)=([0-9]+)$/;

// Whether a descriptor the environment names is a socket in this process. A
// parent that is not Node may have closed it on the way here.
function inherited(fd) {
  try {
    return fs.fstatSync(fd).isSocket();
  } catch {
    return false;
  }
}

let explained = false;
Server.prototype.listen = function (...args) {
  const first = args[0];
  const options = first && typeof first === 'object' ? first : undefined;
  const port = options ? options.port : first;
  const host = options ? options.host : (typeof args[1] === 'string' ? args[1] : undefined);
  const granted = port === 0 || port === '0' ? process.env.WICKET_EPHEMERAL_PORT : port;
  const fd = /^(?:[1-9][0-9]{0,4})$/.test(String(granted)) && process.env['WICKET_LISTEN_FD_' + granted];
  // A server that asks for every interface gets the loopback one: that is
  // what the grant is. Any other address is left to the sandbox to refuse.
  if (!fd || (host !== undefined && !['127.0.0.1', 'localhost', '0.0.0.0', '::'].includes(host)))
    return listen.apply(this, args);
  if (!inherited(Number(fd))) {
    if (!explained) {
      explained = true;
      process.stderr.write(`wicket: port ${granted} is granted, but its listening socket did not reach this process. ` +
        'It is passed down through Node and npm; a launcher of another kind in between may have closed it.\n');
    }
    return listen.apply(this, args);
  }
  const callback = typeof args.at(-1) === 'function' ? args.at(-1) : undefined;
  const backlog = options?.backlog ?? (typeof args[1] === 'number' ? args[1] : args[2]);
  const bound = { fd: Number(fd), ...(typeof backlog === 'number' && { backlog }), signal: options?.signal };
  return callback ? listen.call(this, bound, callback) : listen.call(this, bound);
};

// Node gives a child process its three standard streams and nothing else, so
// a server started by npm, by a framework's own command line or by a watcher
// would never see the listener. Each granted listener is added to the child's
// descriptors, after whatever the caller asked for, so an IPC channel or
// another slot keeps its index, and the variables are rewritten to the
// numbers the child will see.
function forward(pairs, stdio) {
  if (!Array.isArray(pairs) || !pairs.some(pair => NAMED.test(pair))) return null;
  // A cluster worker asks its primary to listen, and the primary reads the
  // number as one of its own.
  if (pairs.some(pair => pair.startsWith('NODE_UNIQUE_ID='))) return null;
  if (typeof stdio === 'string') stdio = [stdio, stdio, stdio];
  if (!Array.isArray(stdio)) return null;
  stdio = [...stdio];
  while (stdio.length < 3) stdio.push(null);
  const slots = stdio.length;
  const alias = pairs.find(pair => pair.startsWith('WICKET_LISTEN_FD='));
  const forwarded = [];
  let renamed = false;
  for (const pair of pairs) {
    if (pair === alias) continue;
    const entry = NAMED.exec(pair);
    if (!entry || !inherited(Number(entry[2]))) {
      forwarded.push(pair);
      continue;
    }
    const childFd = stdio.length;
    stdio.push(Number(entry[2]));
    forwarded.push(entry[1] + '=' + childFd);
    if (alias === 'WICKET_LISTEN_FD=' + entry[2]) {
      forwarded.push('WICKET_LISTEN_FD=' + childFd);
      renamed = true;
    }
  }
  // Nothing to pass on: the call is left exactly as it was made.
  if (stdio.length === slots) return null;
  if (alias && !renamed) forwarded.push(alias);
  return { pairs: forwarded, stdio };
}

// Development servers list the machine's interfaces to print the address
// they can be reached at, and the sandbox does not let a command read that
// list. A granted listener is on loopback, so that is the one answer.
const os = require('node:os');
const interfaces = os.networkInterfaces;
os.networkInterfaces = function () {
  try {
    return interfaces.call(this);
  } catch {
    return { lo0: [{ address: '127.0.0.1', netmask: '255.0.0.0', family: 'IPv4',
      mac: '00:00:00:00:00:00', internal: true, cidr: '127.0.0.1/8' }] };
  }
};

const child = require('node:child_process');
const spawn = child.ChildProcess.prototype.spawn;
child.ChildProcess.prototype.spawn = function (options) {
  const passed = options && forward(options.envPairs, options.stdio ?? 'pipe');
  if (passed) {
    options.envPairs = passed.pairs;
    options.stdio = passed.stdio;
  }
  return spawn.call(this, options);
};

// The synchronous calls do not go through ChildProcess. They take the same
// options, which are adjusted before Node turns them into its own form.
for (const name of ['spawnSync', 'execFileSync', 'execSync']) {
  const run = child[name];
  child[name] = function (...args) {
    const at = args.findIndex(arg => arg !== null && typeof arg === 'object' && !Array.isArray(arg));
    const options = at < 0 ? {} : { ...args[at] };
    const pairs = Object.entries(options.env ?? process.env)
      .filter(([, value]) => value !== undefined)
      .map(([key, value]) => `${key}=${value}`);
    // Left unset, the exec calls pass the child's errors on to the parent's.
    const stdio = options.stdio ?? (name === 'spawnSync' ? 'pipe' : ['pipe', 'pipe', 'inherit']);
    const passed = forward(pairs, stdio);
    if (!passed) return run.apply(this, args);
    options.env = Object.fromEntries(passed.pairs.map(pair => {
      const cut = pair.indexOf('=');
      return [pair.slice(0, cut), pair.slice(cut + 1)];
    }));
    options.stdio = passed.stdio;
    if (at < 0) args.push(options);
    else args[at] = options;
    return run.apply(this, args);
  };
}
require('node:module').syncBuiltinESMExports();
