// Display math follows the v0.0.7 Rust GUI's work_from_bits and
// implied-hashrate calculation. It is never consulted by consensus.
import { headerReadLimit } from './contract.js';

const initial = { mainnet: '0x1e0fffff', testnet: '0x1f0fffff', devnet: '0x200fffff' };
const space = 1n << 256n;
export const spacingSeconds = 300;
export const historyLimit = headerReadLimit;
const hash = /^[0-9a-f]{64}$/i;
const epochLength = 2048;
const epochLag = 64;

export function randomxEpoch(height) {
  if (!Number.isSafeInteger(height) || height < 0) return null;
  if (height < epochLength + epochLag) {
    return { index: 0, into: height, span: epochLength + epochLag,
      remaining: epochLength + epochLag - height };
  }
  const shifted = height - epochLag;
  const into = shifted % epochLength;
  return { index: Math.floor(shifted / epochLength), into, span: epochLength,
    remaining: epochLength - into };
}

export function expectedHashes(bits) {
  if (typeof bits !== 'string' || !/^0x[\da-f]{8}$/i.test(bits)) return null;
  const compact = Number.parseInt(bits.slice(2), 16);
  const exponent = compact >>> 24;
  const mantissa = compact & 0xffffff;
  if (exponent === 0 || exponent > 32 || mantissa === 0 || (mantissa & 0x800000)) return null;
  const shift = BigInt(Math.abs(8 * (exponent - 3)));
  const target = exponent >= 3 ? BigInt(mantissa) << shift : BigInt(mantissa) >> shift;
  return target === 0n ? null : space / (target + 1n);
}

export function difficultySnapshot(info, history) {
  const { headers, tip_height: tipHeight } = history ?? {};
  if (!Array.isArray(headers) || headers.length < 1 || headers.length > historyLimit ||
      !Number.isSafeInteger(tipHeight) || tipHeight < 0 || tipHeight >= Number.MAX_SAFE_INTEGER ||
      tipHeight !== info?.height ||
      typeof info.tip_hash !== 'string' || !hash.test(info.tip_hash) ||
      headers.at(-1)?.hash !== info.tip_hash) return null;
  const nextWork = expectedHashes(info.next_target_bits);
  const initialWork = expectedHashes(initial[info.network]);
  if (nextWork === null || initialWork === null) return null;
  const points = [];
  const first = tipHeight - headers.length + 1;
  if (first < 0) return null;
  for (let index = 0; index < headers.length; ++index) {
    const row = headers[index];
    if (row?.height !== first + index || typeof row.hash !== 'string' || !hash.test(row.hash) ||
        !Number.isSafeInteger(row.timestamp) || row.timestamp < 0 ||
        (index > 0 && row.prev_hash !== headers[index - 1].hash)) return null;
    const work = expectedHashes(row.target_bits);
    if (work === null) return null;
    const seconds = index ? Math.max(0, row.timestamp - headers[index - 1].timestamp) : null;
    points.push({ height: row.height, bits: row.target_bits, hashes: Number(work), seconds });
  }
  const next = Number(nextWork);
  const tip = points.at(-1).hashes;
  return {
    points: points.slice(-(historyLimit - 1)), epoch: randomxEpoch(tipHeight), height: tipHeight + 1, bits: info.next_target_bits, next,
    hashRate: next / spacingSeconds, genesisMultiple: next / Number(initialWork),
    stepDelta: (next - tip) / tip * 100,
  };
}
