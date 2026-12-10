import { isNative, invokeNative } from '../vendor/crossweb/ipc.js';
import { parseReply, validateCall } from './contract.js';

// Browser/loopback mode is the default even inside the unmodified CrossWeb
// development host. Opt in only after the native plug-in is installed.
const nativeRequested = typeof location !== 'undefined'
  && new URLSearchParams(location.search).get('transport') === 'native';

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
