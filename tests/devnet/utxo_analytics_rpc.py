"""Check the read-only GUI analytics RPC against an isolated Rust v0.0.7 node."""
import http.client
import json
from pathlib import Path
import sys
import tempfile
import time

from mine_roundtrip import mine, node, rpc


def request(port, token, params, method="utxo_analytics"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Content-Type": "application/json", "X-Scruple-Cookie": token}
        conn.request("POST", "/", json.dumps({"method": method, "params": params}), headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def ready(port, token, method="utxo_analytics"):
    deadline = time.monotonic() + 5
    result = None
    while time.monotonic() < deadline:
        result = rpc(port, token, method)
        if result["state"] == "ready":
            return result
        assert result["state"] == "pending", result
        assert "rich_list" not in result and "recent_dominance" not in result
        time.sleep(0.05)
    raise AssertionError(result)


def test_miner_window(c, rust, miner):
    with tempfile.TemporaryDirectory(prefix="scruple-dominance-rpc-") as root:
        data = Path(root) / "c"
        reference = Path(root) / "rust"
        data.mkdir()
        reference.mkdir()
        peers = ["xsl1:" + ch * 64 for ch in ("f", "1", "f", "7", "1")]
        with node(rust, reference) as (port, cookie):
            blocks = []
            for height, addr in enumerate(peers, 1):
                mine(port, reference, addr, miner, 1)
                blocks.append(rpc(port, cookie, "get_block", height=height, verbose=True))
            for block, expected in zip(blocks, peers):
                output = block["txs"][0]["outputs"][0]
                assert f"xsl{output['addr_version']}:{output['addr_hash']}" == expected
            rust_info = rpc(port, cookie, "info")
        with node(c, data) as (port, cookie):
            assert request(port, "bad", {}, "miner_dominance")[0] == 401
            http, raw = request(port, cookie, {"count": 21}, "miner_dominance")
            assert http == 200 and json.loads(raw)["ok"] is False
            # Issue both kinds on the single worker, then read both exact-tip values.
            rpc(port, cookie, "utxo_analytics")
            empty = ready(port, cookie, "miner_dominance")
            assert empty["dominance_window"] == 0 and empty["recent_dominance"] == []
            assert ready(port, cookie)["rich_list"] == []
            for block in blocks:
                assert rpc(port, cookie, "submit_block", block_hex=block["raw_hex"])["became_tip"]
            found = ready(port, cookie, "miner_dominance")
            assert found == {
                "state": "ready", "height": rust_info["height"], "tip_hash": rust_info["tip_hash"],
                "dominance_window": 5, "unique_recent_miners": 3,
                "recent_dominance": [
                    {"address": peers[1], "blocks_won": 2},
                    {"address": peers[0], "blocks_won": 2},
                    {"address": peers[3], "blocks_won": 1},
                ],
            }, found
    print("Authenticated miner dominance matched five Rust blocks, including the tie order.")


def test(c, rust, miner):
    with tempfile.TemporaryDirectory(prefix="scruple-utxo-rpc-") as root:
        data = Path(root) / "c"
        reference = Path(root) / "rust"
        data.mkdir()
        reference.mkdir()
        payout = "xsl1:" + "42" * 32
        with node(rust, reference) as (port, cookie):
            mine(port, reference, payout, miner, 1)
            block = rpc(port, cookie, "get_block", height=1, verbose=True)
            rust_rows = rpc(port, cookie, "utxos", addr_hashes=["42" * 32])
            assert len(rust_rows) == 1
            utxo = rust_rows[0]["utxo"]
            assert utxo["is_coinbase"]
            output = utxo["output"]
            expected_address = f"xsl{output['addr_version']}:{bytes(output['addr_hash']).hex()}"
            assert expected_address == payout
            expected_amount = str(output["amount"])
            rust_info = rpc(port, cookie, "info")
        with node(c, data) as (port, cookie):
            assert request(port, "bad", {})[0] == 401
            http, raw = request(port, cookie, {"unexpected": True})
            assert http == 200 and json.loads(raw)["ok"] is False
            empty = ready(port, cookie)
            assert empty["height"] == 0 and empty["total_supply_grains"] == "0"
            assert empty["rich_list"] == []
            assert rpc(port, cookie, "submit_block", block_hex=block["raw_hex"])["became_tip"]
            changed = rpc(port, cookie, "utxo_analytics")
            assert changed == {"state": "pending", "height": 1, "tip_hash": rust_info["tip_hash"]}, changed
            assert rpc(port, cookie, "info")["height"] == 1
        with node(c, data) as (port, cookie):
            found = ready(port, cookie)
            assert found == {
                "state": "ready",
                "height": rust_info["height"],
                "tip_hash": rust_info["tip_hash"],
                "total_supply_grains": expected_amount,
                "unique_funded_addresses": "1",
                "single_coin_addresses": "1",
                "non_top5_solo_addresses": "0",
                "non_top5_solo_grains": "0",
                "rich_list": [{
                    "address": payout, "balance": expected_amount, "utxo_count": "1",
                    "coinbase_utxo_count": "1",
                }],
            }, found
    print("Authenticated UTXO analytics matched Rust's active block and reward after restart.")


if __name__ == "__main__":
    binaries = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
    test(*binaries)
    test_miner_window(*binaries)
