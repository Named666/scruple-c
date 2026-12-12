import assert from 'node:assert/strict';
import test from 'node:test';
import { difficultySnapshot, expectedHashes } from '../src/difficulty.js';

test('compact target work matches official v0.0.7 initial targets and rejection edges', () => {
  assert.equal(expectedHashes('0x1e0fffff'), 1048577n);
  assert.equal(expectedHashes('0x1f0fffff'), 4096n);
  assert.equal(expectedHashes('0x200fffff'), 16n);
  assert.equal(expectedHashes('0x01010000'), 1n << 255n);
  for (const bits of ['0x1d80ffff', '0x1d000000', '0x00010000', '0x21010000', '0x01000001', 'x', undefined]) {
    assert.equal(expectedHashes(bits), null);
  }
});

test('difficulty display matches Rust projection and refuses mixed header snapshots', () => {
  const tip = 'a'.repeat(64);
  const prior = 'b'.repeat(64);
  const info = { network: 'devnet', height: 2, tip_hash: tip, next_target_bits: '0x2007ffff' };
  const headers = [
    { height: 1, hash: prior, target_bits: '0x200fffff' },
    { height: 2, hash: tip, prev_hash: prior, target_bits: '0x200fffff' },
  ];
  const result = difficultySnapshot(info, { tip_height: 2, headers });
  assert.equal(result.height, 3);
  assert.equal(result.next, 32);
  assert.equal(result.hashRate, 32 / 300);
  assert.equal(result.genesisMultiple, 2);
  assert.equal(result.stepDelta, 100);
  assert.equal(difficultySnapshot({ ...info, tip_hash: 'c'.repeat(64) }, { tip_height: 2, headers }), null);
  assert.equal(difficultySnapshot(info, { tip_height: 1, headers }), null);
  assert.equal(difficultySnapshot(info, { tip_height: 2, headers: [headers[1], headers[0]] }), null);
});
