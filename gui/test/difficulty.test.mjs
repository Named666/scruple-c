import assert from 'node:assert/strict';
import test from 'node:test';
import { difficultySnapshot, expectedHashes, randomxEpoch } from '../src/difficulty.js';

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
    { height: 1, hash: prior, timestamp: 1000, target_bits: '0x200fffff' },
    { height: 2, hash: tip, timestamp: 1300, prev_hash: prior, target_bits: '0x200fffff' },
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

test('Rust window keeps 60 cadence intervals when one preceding header is available', () => {
  const headers = Array.from({ length: 61 }, (_, i) => ({
    height: 20 + i, timestamp: 1000 + i * 300,
    hash: i.toString(16).padStart(64, '0'),
    prev_hash: (i - 1).toString(16).padStart(64, '0'),
    target_bits: '0x200fffff',
  }));
  headers[1].timestamp = 998;
  const info = { network: 'devnet', height: 80, tip_hash: headers.at(-1).hash, next_target_bits: '0x200fffff' };
  const sample = difficultySnapshot(info, { tip_height: 80, headers });
  assert.equal(sample.points.length, 60);
  assert.equal(sample.points[0].height, 21);
  assert.equal(sample.points[0].seconds, 0);
  assert.equal(sample.points[1].seconds, 602);
  assert.equal(sample.points.at(-1).seconds, 300);
  const short = difficultySnapshot(info, { tip_height: 80, headers: headers.slice(-10) });
  assert.equal(short.points[0].seconds, null);
  assert.equal(short.points.slice(1).filter(p => p.seconds === 300).length, 9);
  headers[1].timestamp = -1;
  assert.equal(difficultySnapshot(info, { tip_height: 80, headers }), null);
});

test('RandomX epoch boundaries match official Rust v0.0.7', () => {
  assert.deepEqual(randomxEpoch(736), { index: 0, into: 736, remaining: 1376, span: 2112 });
  assert.deepEqual(randomxEpoch(2111), { index: 0, into: 2111, remaining: 1, span: 2112 });
  assert.deepEqual(randomxEpoch(2112), { index: 1, into: 0, remaining: 2048, span: 2048 });
  assert.deepEqual(randomxEpoch(4160), { index: 2, into: 0, remaining: 2048, span: 2048 });
  assert.equal(randomxEpoch(-1), null);
});
