#!/usr/bin/env python3
"""Verify a mined block by active-chain height using a local testnet RPC."""
import argparse
import http.client
import ipaddress
import json
from pathlib import Path
import re
import sys


def rpc(connection, cookie, method, params=None):
    connection.request(
        "POST", "/", json.dumps({"method": method, "params": params or {}}),
        {"Content-Type": "application/json", "X-Scruple-Cookie": cookie},
    )
    response = connection.getresponse()
    if response.status != 200:
        raise ValueError(f"{method}: HTTP {response.status}")
    limit = 8 * 1024 * 1024
    raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{method}: response exceeds 8 MiB")
    envelope = json.loads(raw)
    if not isinstance(envelope, dict) or envelope.get("ok") is not True:
        raise ValueError(f"{method}: RPC rejected the request")
    result = envelope.get("result")
    if not isinstance(result, dict):
        raise ValueError(f"{method}: unexpected RPC response")
    return result


def verify(host, port, cookie_path, height, expected):
    endpoint = ipaddress.ip_address(host)
    if not endpoint.is_loopback:
        raise ValueError("observer RPC must use literal loopback")
    if not 1 <= port <= 65535 or not 1 <= height < 2**64:
        raise ValueError("invalid port or block height")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("expected hash must be 64 hexadecimal digits")
    with cookie_path.open("r", encoding="ascii") as stream:
        cookie = stream.read(513).strip()
    if not re.fullmatch(r"[!-~]{32,512}", cookie):
        raise ValueError("invalid observer RPC cookie")

    connection = http.client.HTTPConnection(str(endpoint), port, timeout=10)
    try:
        info = rpc(connection, cookie, "info")
        if info.get("network") != "testnet":
            raise ValueError("observer is not on testnet")
        # Hash lookup could succeed on a stale fork. Height selects active chain.
        block = rpc(connection, cookie, "get_block", {"height": height})
    finally:
        connection.close()
    if block.get("height") != height or block.get("hash") != expected.lower():
        raise ValueError("observer's active block at that height does not match")
    return {"network": "testnet", "height": height, "active_hash": expected.lower()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="literal loopback RPC IP")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--cookie-file", required=True, type=Path)
    parser.add_argument("--height", required=True, type=int)
    parser.add_argument("--hash", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.host, args.port, args.cookie_file, args.height, args.hash)))
    except (OSError, ValueError, http.client.HTTPException) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
