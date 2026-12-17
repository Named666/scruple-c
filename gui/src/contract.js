export const headerReadLimit = 61; // 60 chart points plus their preceding timestamp.

const EMPTY = new Set(['info', 'peers', 'mempool', 'utxo_analytics', 'miner_dominance']);
const HASH = /^[0-9a-f]{64}$/i;

export function validateCall(method, params) {
  if (!params || typeof params !== 'object' || Array.isArray(params)) throw new Error('Invalid parameters');
  const keys = Object.keys(params);
  if (EMPTY.has(method) && keys.length === 0) return {};
  if (method === 'get_headers' && keys.length === 1 && keys[0] === 'count'
      && Number.isInteger(params.count) && params.count >= 1 && params.count <= headerReadLimit) {
    return { count: params.count };
  }
  if (method === 'get_block' && keys.length === 1) {
    const { height, hash } = params;
    if (keys[0] === 'height' && Number.isSafeInteger(height) && height >= 0) return { height };
    if (keys[0] === 'hash' && typeof hash === 'string' && HASH.test(hash)) return { hash: hash.toLowerCase() };
  }
  if (method === 'get_tx' && keys.length === 1 && keys[0] === 'txid'
      && typeof params.txid === 'string' && HASH.test(params.txid)) return { txid: params.txid.toLowerCase() };
  throw new Error('Unsupported read-only node request');
}

export function requestForSearch(kind, rawValue) {
  const value = rawValue.trim();
  if (kind === 'transaction') return { method: 'get_tx', params: validateCall('get_tx', { txid: value }) };
  if (kind !== 'block') throw new Error('Unsupported search');
  const params = /^\d+$/.test(value) && value.length <= 16 ? { height: Number(value) } : { hash: value };
  return { method: 'get_block', params: validateCall('get_block', params) };
}

export function parseReply(value) {
  if (!value || typeof value !== 'object') throw new Error('Invalid node response');
  if (value.ok === true && Object.hasOwn(value, 'result')) return value.result;
  if (value.ok === false && typeof value.error === 'string') throw new Error(value.error.slice(0, 240));
  throw new Error('Invalid node response');
}
