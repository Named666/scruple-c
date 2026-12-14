import test from 'node:test';
import assert from 'node:assert/strict';
import { manualVaultRequest, manualVaultResult } from '../src/multisig.js';

test('manual vault IPC fits CrossWeb for 15 keys and rejects invalid shapes', () => {
  const keys = Array.from({ length: 15 }, (_, i) => i.toString(16).repeat(166)).join('\n');
  assert.deepEqual(manualVaultRequest('testnet', 15, '# include { braces\n\u3000' + keys + '\u2009'), { network: 'testnet', threshold: 15, keys });
  for (const args of [['', 1, keys], ['devnet', 16, keys], ['devnet', 1.1, keys],
    ['devnet', 1, '\0'], ['devnet', 1, '😀'.repeat(1000)], ['devnet', 1, {}]])
    assert.throws(() => manualVaultRequest(...args));
});

test('accepts only correctly shaped public results for the selected network', () => {
  const address = 'dxsl1z6uflh23hy8ex706j5t77ejuwpeu2lmmeg5lfs3tm2m3lxyygcgpqgvwrsn';
  const result = { address, code: '0001-1234' };
  assert.deepEqual(manualVaultResult('devnet', result), result);
  assert.throws(() => manualVaultResult('mainnet', result));
  assert.throws(() => manualVaultResult('devnet', { ...result, address: address + 'r' }));
  assert.throws(() => manualVaultResult('devnet', { ...result, code: '123-4567' }));
});
