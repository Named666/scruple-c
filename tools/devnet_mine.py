"""Drive the C99 worker against an explicitly local Rust devnet node."""
import argparse
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys


MAX_BLOCK = 1_000_000
# Verbose block JSON can expand a legal 1 MB wire block beyond its raw hex size.
MAX_RPC_REPLY = 8 * MAX_BLOCK + 65_536
HASH = re.compile(r"[0-9a-f]{64}")


def rpc(port, cookie, method, rpc_timeout=20, **params):
    payload = json.dumps({"method": method, "params": params}).encode()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=rpc_timeout)
    try:
        conn.request("POST", "/", payload, {
            "Content-Type": "application/json", "X-Scruple-Cookie": cookie
        })
        reply = conn.getresponse()
        data = reply.read(MAX_RPC_REPLY + 1)
    finally:
        conn.close()
    if len(data) > MAX_RPC_REPLY:
        raise RuntimeError("RPC response exceeds size limit")
    if reply.status != 200:
        raise RuntimeError(f"RPC HTTP {reply.status}")
    message = json.loads(data)
    if message.get("ok") is not True:
        raise RuntimeError(f"{method}: {message.get('error', 'RPC rejected request')}")
    return message["result"]


def mine_one(port, cookie, address, miner, attempts):
    info = rpc(port, cookie, "info")
    if info.get("network") != "devnet":
        raise RuntimeError("refusing to mine: local node is not devnet")
    template = rpc(port, cookie, "get_block_template", address=address)
    block_hex = template["block_hex"]
    if len(block_hex) > 2 * MAX_BLOCK:
        raise RuntimeError("block template exceeds the wire limit")
    if not HASH.fullmatch(template["seed_hash"]):
        raise RuntimeError("unexpected RandomX seed format")
    raw = bytes.fromhex(block_hex)
    if raw[:85].hex() != template["header_hex"]:
        raise RuntimeError("template header does not match its block bytes")
    solved = subprocess.run([miner, template["seed_hash"], str(attempts)], input=raw,
                            capture_output=True, timeout=60)
    if solved.returncode != 0:
        raise RuntimeError(solved.stderr.decode(errors="replace").strip() or "C miner failed")
    output = solved.stdout
    if len(output) != len(raw) or output[:77] != raw[:77] or output[85:] != raw[85:]:
        raise RuntimeError("worker changed bytes outside the nonce")
    accepted = rpc(port, cookie, "submit_block", block_hex=output.hex())
    if not accepted.get("became_tip") or accepted["height"] != template["height"]:
        raise RuntimeError("block did not become the expected active tip")
    if solved.stderr.decode().strip() != f"block {accepted['hash']}":
        raise RuntimeError("C and Rust block IDs disagree")
    return accepted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--cookie-file", required=True, type=Path)
    parser.add_argument("--address", required=True, help="devnet payout address")
    parser.add_argument("--miner", default="build/scruple-c-mine")
    parser.add_argument("--blocks", default=1, type=int)
    parser.add_argument("--attempts", default=4096, type=int, help="nonce budget per block")
    args = parser.parse_args()
    if not (1 <= args.port <= 65535 and 1 <= args.blocks <= 1000
            and 1 <= args.attempts <= 2**64 - 1):
        parser.error("port, blocks, or attempts out of range")
    try:
        for _ in range(args.blocks):
            cookie = args.cookie_file.read_text().strip()
            if not cookie or not cookie.isascii() or any(c.isspace() for c in cookie):
                raise RuntimeError("invalid RPC cookie")
            print(json.dumps(mine_one(args.port, cookie, args.address, args.miner, args.attempts)),
                  flush=True)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired,
            http.client.HTTPException) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
