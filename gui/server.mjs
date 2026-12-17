import { createServer } from 'node:http';
import { open, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { validateCall } from './src/contract.js';

const root = fileURLToPath(new URL('.', import.meta.url));
const STATIC = /^\/(?:index\.html|style\.css|src\/(?:app|contract|difficulty|dominance|supply|transport)\.js|vendor\/(?:basedom|crossweb)\/[a-z_-]+\.js)$/;
const MIME = { '.js': 'text/javascript; charset=utf-8', '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8' };
const ROUTES = new Set(['/', '/overview', '/node', '/explorer', '/mempool', '/wallet', '/visualizer', '/multisig']);
const RPC_LIMIT = 2_200_000;
const RPC_ERRORS = [
  [/^transaction not found in mempool; start the node with --txindex/, 'Transaction not in mempool. Enable the node’s transaction index for confirmed transactions.'],
  [/^transaction not found/, 'Transaction not found.'],
  [/^block at height .* has been pruned/, 'This block has been pruned from the local node.'],
  [/^block not found/, 'Block not found.'],
  [/^unknown method/, 'The connected node does not support this read.'],
];

function send(res, status, data, type = 'application/json; charset=utf-8') {
  res.writeHead(status, {
    'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  });
  res.end(type.startsWith('application/json') ? JSON.stringify(data) : data);
}

async function bounded(stream, max) {
  let size = 0;
  const chunks = [];
  for await (const chunk of stream) {
    size += chunk.length;
    if (size > max) throw new Error('Body too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function getCookie(path) {
  const f = await open(path, 'r');
  try {
    const stat = await f.stat();
    if (!stat.isFile() || stat.size > 4096) throw new Error('Invalid RPC cookie file');
    const bytes = Buffer.alloc(4097);
    const { bytesRead } = await f.read(bytes, 0, bytes.length, 0);
    if (bytesRead > 4096) throw new Error('Invalid RPC cookie file');
    const token = bytes.subarray(0, bytesRead).toString('utf8').trim();
    if (!/^[!-~]{32,4096}$/.test(token)) throw new Error('Invalid RPC cookie');
    return token;
  } finally {
    await f.close();
  }
}

export function serve({ port, rpcPort, cookieFile, assetRoot = root }) {
  if ([port, rpcPort].some(p => !Number.isInteger(p) || p < 1 || p > 65535) || port === rpcPort) {
    throw new Error('GUI and RPC require distinct valid loopback ports');
  }
  const hosts = new Set(['127.0.0.1:' + port, 'localhost:' + port]);
  return createServer({ requestTimeout: 8000, headersTimeout: 5000 }, async (req, res) => {
    const { host, origin } = req.headers;
    if (!hosts.has(host) || (origin && origin !== 'http://' + host)) {
      return send(res, 403, { ok: false, error: 'Local same-origin access only.' });
    }
    const path = req.url?.split('?')[0] ?? '';
    if (path === '/api/node') {
      if (req.method !== 'POST' || req.headers['x-scruple-gui'] !== 'read-v1'
          || req.headers['content-type'] !== 'application/json') {
        return send(res, 403, { ok: false, error: 'Unsupported node access.' });
      }
      let request;
      try {
        const { method, params } = JSON.parse(await bounded(req, 4096));
        request = { method, params: validateCall(method, params) };
      } catch {
        return send(res, 400, { ok: false, error: 'Invalid or unsupported node read.' });
      }
      if (!cookieFile) return send(res, 503, { ok: false, error: 'No local node configured. Start the GUI with --cookie-file and --rpc-port.' });
      try {
        const cookie = await getCookie(cookieFile);
        const response = await fetch('http://127.0.0.1:' + rpcPort + '/', {
          method: 'POST', redirect: 'error', signal: AbortSignal.timeout(4000),
          headers: { 'content-type': 'application/json', 'x-scruple-cookie': cookie },
          body: JSON.stringify(request),
        });
        if (!response.ok || !response.body) {
          await response.body?.cancel();
          throw new Error('RPC rejected connection');
        }
        const reply = JSON.parse(await bounded(response.body, RPC_LIMIT));
        if (reply.ok === false && typeof reply.error === 'string') {
          const mapped = RPC_ERRORS.find(([rule]) => rule.test(reply.error));
          return send(res, 404, { ok: false, error: mapped?.[1] ?? 'The local node rejected this read.' });
        }
        if (reply.ok !== true || !Object.hasOwn(reply, 'result')) throw new Error('Invalid RPC response');
        // The node's RPC response is data, never a script or frame source.
        return send(res, 200, { ok: true, result: reply.result });
      } catch {
        return send(res, 502, { ok: false, error: 'Could not read the local node. Check its port and cookie file.' });
      }
    }
    if (req.method !== 'GET' || !(ROUTES.has(path) || STATIC.test(path))) {
      return send(res, 404, { ok: false, error: 'Not found.' });
    }
    const file = ROUTES.has(path) ? '/index.html' : path;
    try {
      const body = await readFile(join(assetRoot, file.slice(1)));
      return send(res, 200, body, MIME[file.slice(file.lastIndexOf('.'))]);
    } catch {
      return send(res, 404, { ok: false, error: 'Asset missing. Run npm run deps before starting.' });
    }
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const { values } = parseArgs({ options: {
    port: { type: 'string', default: '5173' },
    'rpc-port': { type: 'string', default: '18332' },
    'cookie-file': { type: 'string' },
  } });
  const port = Number(values.port);
  serve({ port, rpcPort: Number(values['rpc-port']), cookieFile: values['cookie-file'] })
    .listen(port, '127.0.0.1', () => console.log('Scruple GUI: http://127.0.0.1:' + port));
}
