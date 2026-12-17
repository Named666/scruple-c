import { isNative, invokeNative } from '../vendor/crossweb/ipc.js';
import { parseReply, validateCall } from './contract.js';
import { manualVaultRequest, manualVaultResult } from './multisig.js';

// The dedicated desktop host opts in at document start. The generic CrossWeb
// development host and browsers keep using the loopback development adapter.
const nativeRequested = globalThis.scrupleDesktop === true || (typeof location !== 'undefined'
  && new URLSearchParams(location.search).get('transport') === 'native');

export function hasNativeBridge() {
  return nativeRequested;
}

export async function readNode(method, params = {}) {
  const payload = { method, params: validateCall(method, params) };
  // Desktop host owns its RPC connection, cookies, wallet files, and keys.
  // A native host that lacks this command fails closed rather than falling back.
  if (hasNativeBridge()) {
    if (!isNative()) throw new Error('CrossWeb native host not available.');
    return parseReply(await invokeNative('scruple.readNode', payload));
  }
  const reply = await fetch('/api/node', {
    method: 'POST',
    mode: 'same-origin',
    cache: 'no-store',
    headers: { 'content-type': 'application/json', 'x-scruple-gui': 'read-v1' },
    signal: AbortSignal.timeout(5500),
    body: JSON.stringify(payload),
  });
  return parseReply(await reply.json());
}

export async function deriveVault(network, threshold, keys) {
  if (!hasNativeBridge() || !isNative()) throw new Error('Open the native Scruple desktop to derive a vault.');
  const payload = manualVaultRequest(network, threshold, keys);
  return manualVaultResult(network, parseReply(await invokeNative('scruple.deriveVault', payload)));
}
