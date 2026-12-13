import assert from 'node:assert/strict';
import test from 'node:test';
import { supplyView } from '../src/supply.js';
const hash = '1'.repeat(64);
const info = { height: 17, tip_hash: hash };
const row = (address, balance, utxo_count, coinbase_utxo_count) =>
  ({ address: 'xsl1:' + address.repeat(64), balance, utxo_count, coinbase_utxo_count });
const result = {
  ...info, total_supply_grains: '9007199254741080', unique_funded_addresses: '7',
  single_coin_addresses: '3', non_top5_solo_addresses: '2', non_top5_solo_grains: '25',
  rich_list: [
    row('1','9007199254740993','8','0'),
    row('2','20','3','3'), row('3','15','3','1'),
    row('4','14','1','1'), row('5','13','2','0'),
    row('6','13','1','1'), row('7','12','1','1'),
  ],
};
test('partitions supply exactly and retains exact balances above safe JS integers', () => {
  const summary = supplyView(info, result);
  assert.ok(summary);
  assert.equal(summary.rich[0].grains, 9007199254740993n);
  assert.deepEqual(summary.rich.slice(0, 4).map(row => row.pattern),
    ['active', 'static-miner', 'miner-and-wallet', 'single-block']);
  assert.equal(summary.segments.at(-1).count, 2n);
  assert.equal(summary.segments.reduce((acc, segment) => acc + segment.grains, 0n), summary.total);
});

test('refuses wrong tips, lossy/invalid amounts, malformed rankings and overlapping partitions', () => {
  assert.equal(supplyView(info, { ...result, tip_hash: '2'.repeat(64) }), null);
  assert.equal(supplyView(info, { ...result, non_top5_solo_addresses: '3' }), null);
  assert.equal(supplyView(info, { ...result, non_top5_solo_grains: '200' }), null);
  assert.equal(supplyView(info, { ...result, non_top5_solo_grains: '24' }), null);
  assert.equal(supplyView(info, { ...result, total_supply_grains: '9007199254741081' }), null);
  assert.equal(supplyView(info, { ...result, total_supply_grains: 9007199254741080 }), null);
  assert.equal(supplyView(info, { ...result, total_supply_grains: '18446744073709551616' }), null);
  assert.equal(supplyView(info, { ...result, unique_funded_addresses: '07' }), null);
  assert.equal(supplyView(info, { ...result, rich_list: result.rich_list.slice().reverse() }), null);
});
