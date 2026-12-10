import assert from 'node:assert/strict';
import test from 'node:test';
import { parseReply, requestForSearch, validateCall } from '../src/contract.js';

test('read-only allowlist, including bounded header reads', () => {
  assert.deepEqual(validateCall('info', {}), {});
  assert.deepEqual(validateCall('get_headers', { count: 32 }), { count: 32 });
  assert.throws(() => validateCall('get_headers', { count: 33 }));
  assert.throws(() => validateCall('submit_block', {}));
  assert.throws(() => validateCall('get_block', { hash: 'a'.repeat(64), height: 0 }));
  assert.throws(() => validateCall('info', { cookie: 'never' }));
});

test('block height zero and 32-byte hash are distinct from tx lookup', () => {
  assert.deepEqual(requestForSearch('block', ' 0 '), { method: 'get_block', params: { height: 0 } });
  assert.deepEqual(requestForSearch('block', 'B'.repeat(64)), { method: 'get_block', params: { hash: 'b'.repeat(64) } });
  assert.deepEqual(requestForSearch('transaction', 'C'.repeat(64)), { method: 'get_tx', params: { txid: 'c'.repeat(64) } });
  assert.throws(() => requestForSearch('block', '-1'));
  assert.throws(() => requestForSearch('transaction', '12'));
});

test('successful and rejected Scruple RPC envelopes remain distinct', () => {
  assert.deepEqual(parseReply({ ok: true, result: { height: 1 } }), { height: 1 });
  assert.throws(() => parseReply({ ok: false, error: 'node failure' }), /node failure/);
  assert.throws(() => parseReply({ ok: true }), /Invalid node response/);
});
