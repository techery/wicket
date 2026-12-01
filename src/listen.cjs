// Translate ordinary Node HTTP/net loopback listens to launcher-bound FDs.
// The sandbox still denies fresh TCP binds if a caller ignores this adapter.
'use strict';
const { Server } = require('node:net');
const listen = Server.prototype.listen;
Server.prototype.listen = function (...args) {
  const first = args[0];
  const options = first && typeof first === 'object' ? first : undefined;
  const port = options ? options.port : first;
  const host = options ? options.host : (typeof args[1] === 'string' ? args[1] : undefined);
  const granted = port === 0 || port === '0' ? process.env.WICKET_EPHEMERAL_PORT : port;
  const fd = /^(?:[1-9][0-9]{0,4})$/.test(String(granted)) && process.env['WICKET_LISTEN_FD_' + granted];
  if (!fd || (host !== undefined && host !== '127.0.0.1' && host !== 'localhost'))
    return listen.apply(this, args);
  const callback = typeof args.at(-1) === 'function' ? args.at(-1) : undefined;
  const backlog = options?.backlog ?? (typeof args[1] === 'number' ? args[1] : args[2]);
  const bound = { fd: Number(fd), ...(typeof backlog === 'number' && { backlog }), signal: options?.signal };
  return callback ? listen.call(this, bound, callback) : listen.call(this, bound);
};

// npm runs package scripts in a new shell with only three standard streams.
// Forward the explicitly granted listeners to lifecycle shells, keeping any
// IPC channels or other stdio slots npm requested at their original indices.
if (/^(?:npm-cli\.js|npm)$/.test(require('node:path').basename(process.argv[1] || ''))) {
  const { ChildProcess } = require('node:child_process');
  const spawn = ChildProcess.prototype.spawn;
  ChildProcess.prototype.spawn = function (options) {
    const pairs = options.envPairs;
    if (Array.isArray(pairs) && pairs.some(pair => pair.startsWith('npm_lifecycle_event=')) &&
        pairs.some(pair => /^npm_command=(?:run|run-script|test|start)$/.test(pair))) {
      let stdio = options.stdio ?? 'pipe';
      if (typeof stdio === 'string') stdio = [stdio, stdio, stdio];
      if (Array.isArray(stdio)) {
        stdio = [...stdio];
        while (stdio.length < 3) stdio.push(null);
        const alias = pairs.find(pair => pair.startsWith('WICKET_LISTEN_FD='));
        const forwarded = [];
        for (const pair of pairs) {
          if (pair === alias) continue;
          const entry = /^(WICKET_LISTEN_FD_[0-9]+)=([0-9]+)$/.exec(pair);
          if (entry) {
            const childFd = stdio.length;
            stdio.push(Number(entry[2]));
            forwarded.push(entry[1] + '=' + childFd);
            if (alias === 'WICKET_LISTEN_FD=' + entry[2])
              forwarded.push('WICKET_LISTEN_FD=' + childFd);
          } else {
            forwarded.push(pair);
          }
        }
        options.envPairs = forwarded;
        options.stdio = stdio;
      }
    }
    return spawn.call(this, options);
  };
}
