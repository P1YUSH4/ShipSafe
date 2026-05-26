#!/usr/bin/env node
/* eslint-disable no-console */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

function makeServer({ root, port, secure }) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', `http://localhost:${port}`);
    let filePath = path.join(root, url.pathname === '/' ? '/index.html' : url.pathname);
    filePath = path.normalize(filePath);
    if (!filePath.startsWith(root)) {
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }
    fs.readFile(filePath, (err, data) => {
      const baseHeaders = {};
      if (secure) {
        baseHeaders['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains';
        baseHeaders['X-Frame-Options'] = 'DENY';
        baseHeaders['X-Content-Type-Options'] = 'nosniff';
        baseHeaders['Referrer-Policy'] = 'strict-origin-when-cross-origin';
        baseHeaders['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()';
        baseHeaders['Content-Security-Policy'] =
          "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";
      }
      if (err) {
        res.writeHead(404, { 'Content-Type': 'text/plain', ...baseHeaders });
        res.end('Not found');
        return;
      }
      const ext = path.extname(filePath).toLowerCase();
      const type = ext === '.html' ? 'text/html' : ext === '.js' ? 'application/javascript' : 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': type, ...baseHeaders });
      res.end(data);
    });
  });
  server.listen(port, () => {
    console.log(`[${secure ? 'secure' : 'leaky '}] http://localhost:${port}`);
  });
  return server;
}

const here = __dirname;
makeServer({ root: path.join(here, 'leaky-app'), port: 4001, secure: false });
makeServer({ root: path.join(here, 'secure-app'), port: 4002, secure: true });
console.log('\nScan with:');
console.log('  curl -s -X POST http://localhost:3000/api/scan -H "content-type: application/json" -d \'{"url":"http://localhost:4001"}\'');
