const networks = new Map([['mainnet', 'xsl'], ['testnet', 'txsl'], ['devnet', 'dxsl']]);
const alphabet = '[qpzry9x8gf2tvdw0s3jn54khce6mua7l]';

export function manualVaultRequest(network, threshold, keys) {
  if (!networks.has(network)) throw new Error('Choose the vault network.');
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > 15)
    throw new Error('Use a threshold from 1 through 15.');
  if (typeof keys !== 'string' || keys.length > 8192 || keys.includes('\0'))
    throw new Error('Invalid or oversized public key text.');
  // Match Rust str::trim, not JS trim (which treats BOM as whitespace).
  const lines = keys.split('\n').map(line => line.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, ''))
    .filter(line => line && !line.startsWith('#'));
  if (!lines.length) throw new Error('Add at least one 83-byte public key.');
  if (lines.length > 15) throw new Error('At most 15 public keys are supported.');
  if (lines.some(line => !/^[0-9a-fA-F]{166}$/.test(line)))
    throw new Error('Use one 166-character hex public key per line.');
  // A canonical list is at most 2,518 encoded bytes, comfortably below
  // CrossWeb's 4096-byte envelope. Comments and malformed text stay in the UI.
  return { network, threshold, keys: lines.join('\n') };
}

export function manualVaultResult(network, result) {
  const hrp = networks.get(network);
  if (!hrp || typeof result?.address !== 'string' || typeof result.code !== 'string' ||
      !new RegExp('^' + hrp + '1' + alphabet + '{59}$').test(result.address) ||
      !/^\d{4}-\d{4}$/.test(result.code))
    throw new Error('Invalid vault derivation response.');
  return { address: result.address, code: result.code };
}
