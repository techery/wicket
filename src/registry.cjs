// npm uses node:https.request for metadata, tarballs and audit requests.
// This adapter provides transport only. Seatbelt and the broker enforce policy.
'use strict';
const https = require('node:https');
const http = require('node:http');
const { urlToHttpOptions } = require('node:url');
const socketPath = process.env.WICKET_REGISTRY_SOCKET;
const original = https.request;

https.request = function request(input, options, cb) {
  const isURL = typeof input === 'string' || input instanceof URL;
  const opts = isURL
    ? { ...urlToHttpOptions(new URL(input)), ...(typeof options === 'object' && options) }
    : input;
  if ((opts?.hostname || opts?.host)?.toLowerCase() !== 'registry.npmjs.org' ||
      (opts.port && String(opts.port) !== '443') ||
      (opts.protocol && opts.protocol !== 'https:')) {
    return original.apply(this, arguments);
  }
  return http.request({
    socketPath, agent: false, method: opts.method, path: opts.path,
    headers: { ...opts.headers, host: 'registry.npmjs.org' },
    auth: opts.auth, signal: opts.signal, timeout: opts.timeout,
  }, typeof options === 'function' ? options : cb);
};
