// Rust v0.0.7 visualizer distribution and rich-list patterns. Amounts and
// counters cross the JSON boundary as canonical decimal strings.
const UINT64 = (1n << 64n) - 1n;
const addresses = /^xsl[12]:[0-9a-f]{64}$/;
const hash = /^[0-9a-f]{64}$/;
const richLimit = 20;

function uint(input) {
  if (typeof input !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(input)) return null;
  const n = BigInt(input);
  return n <= UINT64 ? n : null;
}

function sorted(a, b) {
  if (a.grains !== b.grains) return a.grains > b.grains;
  if (a.utxos !== b.utxos) return a.utxos > b.utxos;
  if (a.coinbase !== b.coinbase) return a.coinbase > b.coinbase;
  return a.address < b.address;
}

export function classifyHolder({ utxos, coinbase }) {
  if (utxos === 1n && coinbase === 1n) return 'single-block';
  if (utxos >= 2n && utxos === coinbase) return 'static-miner';
  if (coinbase > 0n) return 'miner-and-wallet';
  return 'active';
}

// Account for the leaders exactly once. Reject inconsistent partitions
// instead of showing a pie chart that silently double-counts a balance.
export function supplyView(info, result) {
  if (!info || !result || !Number.isSafeInteger(info.height) || info.height < 0 ||
      result.height !== info.height || typeof info.tip_hash !== 'string' ||
      !hash.test(info.tip_hash) || result.tip_hash !== info.tip_hash ||
      !Array.isArray(result.rich_list) || result.rich_list.length > richLimit) return null;
  const total = uint(result.total_supply_grains);
  const funded = uint(result.unique_funded_addresses);
  const single = uint(result.single_coin_addresses);
  const soloCount = uint(result.non_top5_solo_addresses);
  const soloGrains = uint(result.non_top5_solo_grains);
  if ([total, funded, single, soloCount, soloGrains].some(value => value === null) ||
      single > funded || soloCount > single || soloGrains > total ||
      BigInt(result.rich_list.length) !== (funded < BigInt(richLimit) ? funded : BigInt(richLimit))) return null;
  const rich = [];
  const seen = new Set();
  let rankedGrains = 0n;
  for (const row of result.rich_list) {
    if (!row || typeof row.address !== 'string' || !addresses.test(row.address) || seen.has(row.address)) return null;
    const grains = uint(row.balance), utxos = uint(row.utxo_count), coinbase = uint(row.coinbase_utxo_count);
    if (grains === null || utxos === null || coinbase === null || !utxos || coinbase > utxos) return null;
    const entry = { address: row.address, grains, utxos, coinbase, pattern: classifyHolder({ utxos, coinbase }) };
    if (rich.length && !sorted(rich.at(-1), entry)) return null;
    rankedGrains += grains;
    if (rankedGrains > total) return null;
    rich.push(entry);
    seen.add(row.address);
  }
  const leaders = rich.slice(0, 5);
  const leaderSolos = BigInt(leaders.filter(row => row.pattern === 'single-block').length);
  if (single - leaderSolos !== soloCount || (soloCount === 0n && soloGrains !== 0n)) return null;
  const otherKnownSolos = rich.slice(5).filter(row => row.pattern === 'single-block');
  const knownSoloCount = BigInt(otherKnownSolos.length);
  const knownSoloGrains = otherKnownSolos.reduce((acc, row) => acc + row.grains, 0n);
  if (knownSoloCount > soloCount || knownSoloGrains > soloGrains ||
      (BigInt(rich.length) === funded && (rankedGrains !== total ||
       knownSoloCount !== soloCount || knownSoloGrains !== soloGrains))) return null;
  const leadersTotal = leaders.reduce((acc, row) => acc + row.grains, 0n);
  if (leadersTotal + soloGrains > total) return null;
  const other = total - leadersTotal - soloGrains;
  const segments = leaders.map((row, index) => ({ type: 'leader', rank: index + 1, grains: row.grains, address: row.address }));
  if (other) segments.push({ type: 'other', grains: other });
  if (soloGrains) segments.push({ type: 'solo', grains: soloGrains, count: soloCount });
  return { total, funded, single, soloCount, rich, segments };
}
