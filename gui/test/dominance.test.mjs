import test from 'node:test';
import assert from 'node:assert/strict';
import { dominanceView, winnerShare } from '../src/dominance.js';
import { validateCall } from '../src/contract.js';

const height = 160;
const tip_hash = '7'.repeat(64);
const info = { height, tip_hash };
const addr = i => 'xsl1:' + i.toString(16).padStart(64, '0');
const rows = Array.from({ length: 8 }, (_, i) => ({ address: addr(i), blocks_won: 10 }));
const valid = { height, tip_hash, dominance_window: 100, unique_recent_miners: 10, recent_dominance: rows };

test('shows the same six winners as Rust with the full denominator', () => {
  assert.deepEqual(dominanceView(info, valid), { window: 100, unique: 10, shown: rows.slice(0, 6) });
  assert.deepEqual(dominanceView(info, { ...valid, dominance_window: 0, unique_recent_miners: 0,
    recent_dominance: [] }), { window: 0, unique: 0, shown: [] });
});

test('rejects stale, impossible, duplicate and unsorted miner rankings', () => {
  for (const invalid of [
    { ...valid, tip_hash: '9'.repeat(64) },
    { ...valid, dominance_window: 101 },
    { ...valid, unique_recent_miners: 9 },
    { ...valid, unique_recent_miners: 30 },
    { ...valid, recent_dominance: [rows[1], rows[0], ...rows.slice(2)] },
    { ...valid, recent_dominance: [rows[0], rows[0], ...rows.slice(2)] },
    { ...valid, recent_dominance: [{ address: addr(0), blocks_won: '10' }, ...rows.slice(1)] },
  ]) assert.equal(dominanceView(info, invalid), null);
  assert.deepEqual(validateCall('miner_dominance', {}), {});
  assert.throws(() => validateCall('miner_dominance', { limit: 100 }));
});

test('winner labels use the upstream f32 midpoint behavior', () => {
  assert.equal(winnerShare(1, 8), '12%');
  assert.equal(winnerShare(3, 8), '38%');
  assert.equal(winnerShare(7, 8), '88%');
  assert.equal(winnerShare(1, 3), '33%');
});
