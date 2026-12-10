import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'node:http';
import { createServer as tcpServer } from 'node:net';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { once } from 'node:events';
import { serve } from '../server.mjs';

async function availablePort() {
  const probe = tcpServer();
  probe.listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = probe.address().port;
  await new Promise(resolve => probe.close(resolve));
  return port;
}

test('authenticated loopback reads, cookie isolation and request boundaries', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'scruple-gui-test-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const cookieFile = join(dir, '.cookie');
  const first = 'a'.repeat(64), second = 'b'.repeat(64);
  await writeFile(cookieFile, first + '\n', { mode: 0o600 });
  const received = [];
  const node = createServer(async (req, res) => {
    let body = '';
    for await (const part of req) body += part;
    received.push({ cookie: req.headers['x-scruple-cookie'], request: JSON.parse(body) });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ ok: true, result: { network: 'devnet', height: 42 } }));
  });
  node.listen(0, '127.0.0.1');
  await once(node, 'listening');
  t.after(() => node.close());
  const port = await availablePort();
  const gui = serve({ port, rpcPort: node.address().port, cookieFile }).listen(port, '127.0.0.1');
  await once(gui, 'listening');
  t.after(() => gui.close());
  const base = 'http://127.0.0.1:' + port;
  const headers = { 'content-type': 'application/json', 'x-scruple-gui': 'read-v1', origin: base };
  const call = (method, params = {}, extra = {}) => fetch(base + '/api/node', {
    method: 'POST', headers: { ...headers, ...extra }, body: JSON.stringify({ method, params }),
  });

  let reply = await call('info');
  assert.equal(reply.status, 200);
  const raw = await reply.text();
  assert.deepEqual(JSON.parse(raw), { ok: true, result: { network: 'devnet', height: 42 } });
  assert.equal(raw.includes(first), false);
  assert.equal(reply.headers.get('set-cookie'), null);
  assert.equal(reply.headers.get('access-control-allow-origin'), null);
  assert.equal(received[0].cookie, first);
  await writeFile(cookieFile, second);
  reply = await call('get_block', { height: 0 });
  assert.equal(reply.status, 200);
  assert.equal(received[1].cookie, second);
  assert.deepEqual(received[1].request, { method: 'get_block', params: { height: 0 } });

  assert.equal((await call('submit_tx')).status, 400);
  assert.equal((await call('info', {}, { origin: 'https://not-local.example' })).status, 403);
  assert.equal((await call('info', {}, { 'x-scruple-gui': '' })).status, 403);
  assert.equal(received.length, 2);
  const doc = await fetch(base + '/explorer');
  assert.equal(doc.status, 200);
  assert.match(doc.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.match(await doc.text(), /Scruple · Node Workspace/);
  assert.equal((await fetch(base + '/.cookie')).status, 404);
  assert.equal((await fetch(base + '/server.mjs')).status, 404);
  assert.equal((await fetch(base + '/api/node')).status, 403);
});
