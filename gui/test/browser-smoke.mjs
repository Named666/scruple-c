import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { serve } from '../server.mjs';

const [, , binary, backend = 'rust', ...extra] = process.argv;
if (!binary || !['rust', 'c'].includes(backend) || extra.length) {
  throw new Error('Usage: node test/browser-smoke.mjs DAEMON_BINARY [rust|c]');
}
const label = backend === 'rust' ? 'pinned Rust' : 'native C';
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
const daemon = spawn(resolve(binary), ['node', '--network', 'devnet', '--data-dir', data, '--rpc', '127.0.0.1:' + rpcPort, '--no-listen', '--no-dns-seeds', '--txindex'], { stdio: 'ignore' });
let browser, web, spawnError;
daemon.on('error', error => { spawnError = error; });
const exited = new Promise(resolveExit => daemon.once('close', resolveExit));
try {
  for (let i = 0; i < 100; ++i) {
    try { if ((await readFile(cookieFile, 'utf8')).trim().length > 32) break; } catch {}
    if (spawnError) throw spawnError;
    if (daemon.exitCode !== null || daemon.signalCode !== null || i === 99)
      throw new Error(`${label} devnet did not start`);
    await delay(60);
  }
  web = serve({ port: guiPort, rpcPort, cookieFile }).listen(guiPort, '127.0.0.1');
  await once(web, 'listening');
  browser = await pw.launch({ executablePath: process.env.CHROMIUM_BIN, headless: true });
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const errors = [];
  page.on('pageerror', e => errors.push({ text: e.message }));
  page.on('console', msg => { if (msg.type() === 'error') errors.push({ text: msg.text(), url: msg.location().url }); });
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
  const genesisTx = page.getByRole('button', { name: /^[0-9a-f]{64}$/ });
  const txid = await genesisTx.textContent();
  await genesisTx.click();
  await page.getByRole('heading', { name: 'Transaction details' }).waitFor();
  await page.getByText(txid, { exact: true }).first().waitFor();
  await page.getByText('Coinbase transaction: no previous outputs.').waitFor();
  await page.getByRole('cell', { name: /^xsl1:/ }).waitFor();
  await page.getByRole('combobox').selectOption('transaction');
  await page.getByLabel('Height or hash').fill('0'.repeat(64));
  const missingReply = page.waitForResponse(response =>
    response.url() === address + '/api/node' &&
    response.request().postDataJSON()?.params?.txid === '0'.repeat(64));
  await page.getByRole('button', { name: 'Look up' }).click();
  assert.equal((await missingReply).status(), 404);
  await page.getByRole('alert').waitFor();
  assert.equal(await page.getByRole('heading', { name: 'Transaction details' }).count(), 0);
  await page.getByRole('link', { name: 'Mempool' }).click();
  await page.getByText('The node reports an empty mempool.').waitFor();
  await page.goto(address + '/visualizer');
  await page.getByRole('img', { name: 'History and next projected mining difficulty' }).waitFor();
  await page.getByText('#1 · 0x200fffff', { exact: true }).waitFor();
  await page.getByText('0.05 H/s', { exact: true }).first().waitFor();
  await page.getByText('#0 · 0 / 2,112 blocks', { exact: true }).waitFor();
  await page.getByRole('heading', { name: 'Block interval cadence' }).waitFor();
  await page.getByText('Need at least two blocks for cadence.', { exact: true }).waitFor();
  // Fund no real wallet: this node is an isolated disposable devnet, and this
  // throwaway payout merely acquires a real second timestamp for both backends.
  const fixture = await fetch('http://127.0.0.1:' + rpcPort + '/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Scruple-Cookie': (await readFile(cookieFile, 'utf8')).trim() },
    body: JSON.stringify({ method: 'mine', params: { address: 'xsl1:' + '1'.repeat(64), blocks: 1 } }),
    signal: AbortSignal.timeout(30000),
  });
  const mined = await fixture.json();
  assert.equal(mined.ok, true);
  assert.equal(mined.result.mined[0].height, 1);
  await page.reload();
  const cadence = page.getByRole('img', { name: 'Recent block intervals with a 300-second target' });
  await cadence.waitFor();
  assert.equal(await cadence.locator('rect').count(), 1);
  assert.match(await cadence.locator('title').textContent(), /^Block #1: [0-9]+ seconds$/);
  let analyticsReads = 0;
  page.on('request', request => {
    if (request.url() === address + '/api/node' &&
        request.postDataJSON()?.method === 'utxo_analytics') ++analyticsReads;
  });
  await page.getByRole('button', { name: 'Show supply analytics' }).click();
  if (backend === 'c') {
    await page.getByRole('img', { name: 'Circulating supply concentration' }).waitFor();
    await page.getByRole('heading', { name: 'On-chain address rich list (top 15)' }).waitFor();
    await page.getByRole('cell', { name: 'xsl1:' + '1'.repeat(64) }).waitFor();
    await page.getByRole('cell', { name: 'Solo Block' }).waitFor();
    assert.equal(await page.locator('.supply-chart rect').count(), 1);
    assert.match(await page.locator('.supply-chart title').textContent(), /100\.0%$/);
  } else {
    await page.getByRole('alert').filter({ hasText: 'Supply analytics unavailable' }).waitFor();
    assert.equal(await page.locator('.supply-chart').count(), 0);
  }
  await page.getByRole('button', { name: 'Hide supply analytics' }).click();
  assert.equal(await page.locator('.supply-chart').count(), 0);
  await page.getByRole('button', { name: 'Show miner rankings' }).click();
  if (backend === 'c') {
    const winners = page.locator('.dominance-panel');
    await winners.getByText('Last 1 blocks · 1 unique addresses · validated height 1').waitFor();
    await winners.getByRole('cell', { name: 'xsl1:' + '1'.repeat(64) }).waitFor();
    await winners.getByRole('cell', { name: '100%', exact: false }).waitFor();
  } else {
    await page.getByRole('alert').filter({ hasText: 'Miner rankings unavailable' }).waitFor();
  }
  await page.getByRole('button', { name: 'Hide miner rankings' }).click();
  await page.getByRole('link', { name: 'Wallet' }).click();
  await page.getByRole('heading', { name: 'Wallet not available in this build' }).waitFor();
  await page.getByRole('button', { name: 'Light appearance' }).click();
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
  await page.setViewportSize({ width: 390, height: 820 });
  await page.getByRole('link', { name: 'Visualizer' }).click();
  await page.getByRole('img', { name: 'History and next projected mining difficulty' }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.getByRole('link', { name: 'Explorer' }).click();
  await page.getByRole('heading', { name: 'Recent headers' }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  assert.ok(analyticsReads >= 1);
  const expected404 = {
    text: 'Failed to load resource: the server responded with a status of 404 (Not Found)',
    url: address + '/api/node',
  };
  assert.deepEqual(errors, backend === 'rust' ? [expected404, expected404, expected404] : [expected404]);
  console.log(`Headless Chromium + isolated ${label} devnet: Overview, Peers, headers, block 0, indexed transaction drill-down, unknown transaction, Mempool, Visualizer, Wallet gate, theme, and 390px layout passed.`);
} finally {
  await browser?.close();
  web?.close();
  if (daemon.pid && daemon.exitCode === null && daemon.signalCode === null) {
    daemon.kill('SIGINT');
    // A failed test must not leave the daemon or temp database running.
    const closed = await Promise.race([exited.then(() => true), delay(3000, false, { ref: false })]);
    if (!closed) {
      daemon.kill('SIGKILL');
      await exited;
    }
  }
  await rm(temp, { recursive: true, force: true });
}
