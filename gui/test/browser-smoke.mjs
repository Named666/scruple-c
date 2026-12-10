import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { serve } from '../server.mjs';

if (!process.argv[2]) throw new Error('Pass the isolated Rust reference daemon binary as argv[2].');
const { chromium: pw } = await import(process.env.PLAYWRIGHT_MODULE
  ? pathToFileURL(resolve(process.env.PLAYWRIGHT_MODULE)).href : 'playwright');

async function port() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const p = server.address().port;
  await new Promise(r => server.close(r));
  return p;
}
const temp = await mkdtemp(join(tmpdir(), 'scruple-gui-node-'));
const data = join(temp, 'node'); await mkdir(data);
const cookieFile = join(data, '.cookie');
const rpcPort = await port(), guiPort = await port();
const bin = resolve(process.argv[2]);
const rust = spawn(bin, ['node', '--network', 'devnet', '--data-dir', data, '--rpc', '127.0.0.1:' + rpcPort, '--no-listen', '--no-dns-seeds'], { stdio: 'ignore' });
let browser, web;
try {
  for (let i = 0; i < 100; ++i) {
    try { if ((await readFile(cookieFile, 'utf8')).trim().length > 32) break; } catch {}
    if (rust.exitCode !== null || i === 99) throw new Error('Rust devnet did not start');
    await delay(60);
  }
  web = serve({ port: guiPort, rpcPort, cookieFile }).listen(guiPort, '127.0.0.1');
  await once(web, 'listening');
  browser = await pw.launch({ executablePath: process.env.CHROMIUM_BIN, headless: true });
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
  const address = 'http://127.0.0.1:' + guiPort;
  await page.goto(address + '/');
  await page.getByRole('heading', { name: 'Overview' }).waitFor();
  await page.getByText('DEVNET', { exact: true }).waitFor();
  await page.getByRole('link', { name: 'Node & peers' }).click();
  await page.getByText('The node reports no connected peers.').waitFor();
  await page.getByRole('link', { name: 'Explorer' }).click();
  await page.getByRole('heading', { name: 'Recent headers' }).waitFor();
  await page.getByLabel('Height or hash').fill('0');
  await page.getByRole('button', { name: 'Look up' }).click();
  await page.getByRole('heading', { name: 'Block 0' }).waitFor();
  await page.getByRole('link', { name: 'Mempool' }).click();
  await page.getByText('The node reports an empty mempool.').waitFor();
  await page.getByRole('link', { name: 'Wallet' }).click();
  await page.getByRole('heading', { name: 'Wallet not available in this build' }).waitFor();
  await page.getByRole('button', { name: 'Light appearance' }).click();
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
  await page.setViewportSize({ width: 390, height: 820 });
  await page.getByRole('link', { name: 'Explorer' }).click();
  await page.getByRole('heading', { name: 'Recent headers' }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  assert.deepEqual(errors, []);
  console.log('Headless Chromium + isolated real Rust devnet: Overview, Peers, header explorer, block 0, Mempool, Wallet gate, theme, and 390px responsive layout passed.');
} finally {
  await browser?.close();
  web?.close();
  if (rust.exitCode === null) {
    rust.kill('SIGINT');
    await Promise.race([once(rust, 'exit'), delay(3000)]);
  }
  await rm(temp, { recursive: true, force: true });
}
