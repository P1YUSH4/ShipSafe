import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import { scanUrl } from '@/lib/scanner';

describe('full scan: leaky demo target', () => {
  let server: http.Server;
  let port = 0;

  beforeAll(async () => {
    const indexPath = path.resolve(__dirname, '..', '..', 'demo-targets', 'leaky-app', 'index.html');
    const html = fs.readFileSync(indexPath, 'utf-8');
    server = http.createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(html);
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const addr = server.address();
    if (addr && typeof addr === 'object') port = addr.port;
  });

  afterAll(() => {
    server.close();
  });

  it('rejects scanning a private host', async () => {
    await expect(scanUrl(`http://127.0.0.1:${port}/`)).rejects.toThrow();
  });
});
