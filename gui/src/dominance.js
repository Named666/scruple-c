// Rust v0.0.7 produces eight ranked addresses; its visualizer shows six.
const hash = /^[0-9a-f]{64}$/;
const address = /^(unknown|xsl[12]:[0-9a-f]{64})$/;

export function dominanceView(info, result) {
  if (!info || !result || !Number.isSafeInteger(info.height) || info.height < 0 ||
      typeof info.tip_hash !== 'string' || !hash.test(info.tip_hash) ||
      result.height !== info.height || result.tip_hash !== info.tip_hash) return null;
  const { dominance_window: window, unique_recent_miners: unique, recent_dominance: rows } = result;
  if (!Number.isInteger(window) || window < 0 || window > Math.min(100, info.height) ||
      !Number.isInteger(unique) || unique < 0 || unique > window ||
      (window > 0 && unique === 0) || !Array.isArray(rows) || rows.length !== Math.min(8, unique)) return null;
  const seen = new Set();
  let wins = 0, previous;
  for (const row of rows) {
    if (!row || typeof row.address !== 'string' || !address.test(row.address) || seen.has(row.address) ||
        !Number.isInteger(row.blocks_won) || row.blocks_won < 1 || row.blocks_won > window ||
        (previous && (row.blocks_won > previous.blocks_won ||
          (row.blocks_won === previous.blocks_won && row.address <= previous.address)))) return null;
    wins += row.blocks_won;
    seen.add(row.address);
    previous = row;
  }
  const remaining = unique - rows.length;
  if (window - wins < remaining || window - wins > remaining * (previous?.blocks_won ?? 0)) return null;
  return { window, unique, shown: rows.slice(0, 6) };
}

// Rust computes this label with f32 operations and formats with {:.0}
// (round to nearest integer, even at the exact midpoint).
export function winnerShare(wins, window) {
  if (!window) return '0%';
  const value = Math.fround(Math.fround(wins / window) * 100);
  const floor = Math.floor(value);
  const fraction = value - floor;
  return (fraction > 0.5 || (fraction === 0.5 && floor % 2 !== 0) ? floor + 1 : floor) + '%';
}
