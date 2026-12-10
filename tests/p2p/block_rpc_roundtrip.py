"""Compare canonical block lookup on Rust and C before and after a real fork."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from announce_roundtrip import frame, peer_session, ping_pong
from follow_roundtrip import following
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wallet, wait_peer


def main(rust, binary, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-block-rpc-") as directory:
        root = Path(directory)
        rust_dir, fork_dir, c_dir = (root / name for name in ("rust", "fork", "c"))
        for path in (rust_dir, fork_dir, c_dir):
            path.mkdir()
        alice = wallet(rust, root / "alice.json")
        bob = wallet(rust, root / "bob.json")
        db, log = c_dir / "chain.sqlite3", c_dir / "node.log"

        def mine(port, data, who, blocks):
            subprocess.run([rust, "mine", "--network", "devnet", "--rpc", f"127.0.0.1:{port}",
                            "--data-dir", str(data), "--blocks", str(blocks), "--to", who],
                           check=True, capture_output=True, timeout=45)

        with node(rust, rust_dir, p2p=True, txindex=True) as (rport, rtoken):
            peer = wait_peer(rust_dir)

            def pull(limit=None):
                args = [sync, "devnet", str(db), "127.0.0.1", peer]
                if limit is not None:
                    args.append(str(limit))
                subprocess.run(args,
                               check=True, capture_output=True, timeout=45)

            mine(rport, rust_dir, alice, 3)
            subprocess.run([rust, "send", "--network", "devnet", "--rpc", f"127.0.0.1:{rport}",
                            "--data-dir", str(rust_dir), "--wallet", str(root / "alice.json"),
                            "--to", bob, "--amount", "0.25", "--coin", "2:0:0"],
                           check=True, capture_output=True, timeout=45)
            pending_ids = rpc(rport, rtoken, "mempool")["txs"]
            assert len(pending_ids) == 1
            txid = pending_ids[0]["txid"]
            pending_tx = rpc(rport, rtoken, "get_tx", txid=txid)
            assert pending_tx["status"] == "mempool"
            warm = rpc(rport, rtoken, "get_block", height=3)
            pull()

            def query(port, token, method, **params):
                body = json.dumps({"method": method, "params": params}).encode()
                return request("127.0.0.1", port, payload=body, token=token)[:2]

            def deliver(port):
                with peer_session(port, warm["hash"], height=3) as (publisher, stream):
                    publisher.sendall(frame(7, bytes.fromhex(pending_tx["raw_hex"])))
                    ping_pong(publisher, stream)

            disabled = ("transaction not found in mempool; start the node with --txindex "
                        "to look up confirmed transactions")
            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0")) as (_, port):
                cport = rpc_address(log)
                ctoken = (c_dir / ".cookie").read_text().strip()
                (rust_dir / "unindexed").mkdir()
                with node(rust, rust_dir / "unindexed") as (uport, utoken):
                    missing = query(uport, utoken, "get_tx", txid=txid)
                    assert missing[1] == {"ok": False, "error": disabled}
                    assert query(cport, ctoken, "get_tx", txid=txid) == missing
                deliver(port)
                assert query(cport, ctoken, "get_tx", txid=txid)[1]["result"] == pending_tx

            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, port):
                cport = rpc_address(log)
                ctoken = (c_dir / ".cookie").read_text().strip()

                def compare(method, **params):
                    expected = query(rport, rtoken, method, **params)
                    actual = query(cport, ctoken, method, **params)
                    assert actual == expected, (method, params, actual, expected)
                    return actual[1]

                def matches(**params):
                    return compare("get_block", **params)

                deliver(port)
                assert compare("get_tx", txid=txid.upper())["result"] == pending_tx
                assert compare("mempool")["result"]["count"] == 1
                for args in ({}, {"txid": None}, {"txid": 12}, {"txid": ["x"]},
                             {"txid": ""}, {"txid": "a"}, {"txid": "zz"},
                             {"txid": "aa"}, {"txid": "AA"*32}):
                    assert compare("get_tx", **args)["ok"] is False

                # Keep the C daemon (and its pending entry) alive across the
                # commit so a mined spend cannot still look pending.
                mine(rport, rust_dir, alice, 1)
                old = [rpc(rport, rtoken, "get_block", height=h) for h in range(5)]
                pull()
                def headers(**params):
                    return compare("get_headers", **params)

                listed = headers()["result"]
                assert listed["tip_height"] == 4
                assert [row["hash"] for row in listed["headers"]] == [b["hash"] for b in old]
                for row, block in zip(listed["headers"], old):
                    assert row["bytes"] == len(bytes.fromhex(block["raw_hex"]))
                    assert row["tx_count"] == block["tx_count"] and len(row["work"]) == 64
                assert headers(from_height=None, count=None)["result"] == listed
                assert headers(from_height=0, count=1)["result"]["headers"] == listed["headers"][:1]
                assert headers(count=2)["result"]["headers"] == listed["headers"][-2:]
                assert headers(from_height=2, count=2)["result"]["headers"] == listed["headers"][2:4]
                assert headers(count=2**64-1)["result"] == listed
                assert headers(from_height=2**64-1)["result"]["headers"] == []
                for args in ({"from_height": -1, "count": 0}, {"from_height": 1.0},
                             {"from_height": 2**64}, {"from_height": "0"}, {"count": 0},
                             {"count": -1}, {"count": False}, {"count": 1.0}, {"count": 2**64}):
                    assert not headers(**args)["ok"]

                confirmed = compare("get_tx", txid=txid)["result"]
                assert confirmed["confirmations"] == 1 and confirmed["status"] == "confirmed"
                for h, block in enumerate(old):
                    coinbase = compare("get_tx", txid=block["txids"][0])["result"]
                    assert coinbase["is_coinbase"] and coinbase["confirmations"] == 5-h
                    assert not coinbase["inputs"] and coinbase["fee"] == 0

                for h, block in enumerate(old):
                    assert matches(height=h)["result"] == block
                    assert matches(hash=block["hash"].upper())["result"] == block
                spent = matches(height=4, verbose=True)["result"]["txs"][1]
                assert spent["inputs"][0]["height"] == 2 and spent["inputs"][0]["address"] == alice
                assert spent["inputs"][0]["amount"] == 100000000 and spent["fee"] > 0
                assert matches(height=0, verbose=True)["result"]["txs"][0]["fee"] == 0
                assert matches(height=1, hash="not hex", verbose=None)["result"] == old[1]
                assert matches(height=None, hash=old[0]["hash"], verbose=False)["result"] == old[0]
                for args in ({}, {"height": 10000}, {"height": 2**64-1}, {"height": 2**64},
                             {"hash": "0"*64}, {"hash": "a"}, {"hash": "zz"},
                             {"hash": "aa"}, {"height": -1}, {"height": 1.0}, {"height": "1"},
                             {"height": 0, "hash": 12}, {"height": 0, "verbose": "false"}):
                    assert matches(**args)["ok"] is False

                # Keep a second, unmined Alice spend at a coordinate that
                # the upcoming fork will reuse for a different owner's coin.
                def sign(path, recipient, point, amount):
                    subprocess.run([rust, "send", "--network", "devnet", "--rpc", f"127.0.0.1:{rport}",
                                    "--data-dir", str(rust_dir), "--wallet", str(path),
                                    "--to", recipient, "--amount", amount, "--coin", point],
                                   check=True, capture_output=True, timeout=45)
                    ids = rpc(rport, rtoken, "mempool")["txs"]
                    assert len(ids) == 1
                    return rpc(rport, rtoken, "get_tx", txid=ids[0]["txid"])

                old_pending = sign(root / "alice.json", bob, "3:0:0", "0.30")
                with peer_session(port, old[4]["hash"], height=4) as (publisher, stream):
                    publisher.sendall(frame(7, bytes.fromhex(old_pending["raw_hex"])))
                    ping_pong(publisher, stream)
                assert compare("get_tx", txid=old_pending["txid"])["result"] == old_pending

                with node(rust, fork_dir) as (aport, atoken):
                    assert rpc(aport, atoken, "submit_block", block_hex=old[1]["raw_hex"])["became_tip"]
                    mine(aport, fork_dir, bob, 4)
                    fork = [rpc(aport, atoken, "get_block", height=h) for h in (2, 3, 4, 5)]
                assert fork[0]["hash"] != old[2]["hash"]
                for other in fork:
                    rpc(rport, rtoken, "submit_block", block_hex=other["raw_hex"])
                assert rpc(rport, rtoken, "info")["tip_hash"] == fork[-1]["hash"]
                pull()
                for block in fork:
                    assert matches(height=block["height"])["result"] == block
                for side in old[2:]:
                    assert matches(hash=side["hash"])["result"] == side
                    assert matches(height=side["height"])["result"]["hash"] != side["hash"]
                assert compare("mempool")["result"] == {"count": 0, "bytes": 0, "txs": []}
                for stale in (txid, old_pending["txid"], old[4]["txids"][0]):
                    assert compare("get_tx", txid=stale)["ok"] is False
                assert compare("get_tx", txid=fork[-1]["txids"][0])["result"]["confirmations"] == 1
                # The spend's coin came from old block 2; that block is now
                # also a side block. Looking up active height 2 would pick
                # Bob's coin, even though its OutPoint indices are the same.
                past = matches(hash=old[4]["hash"], verbose=True)["result"]["txs"][1]
                assert past == spent and past["inputs"][0]["address"] != bob
                replacement = sign(root / "bob.json", alice, "3:0:0", "0.40")
                assert replacement["txid"] != old_pending["txid"]
                assert replacement["inputs"][0]["address"] == bob
                assert query(cport, ctoken, "submit_tx", tx_hex=replacement["raw_hex"])[1] == {
                    "ok": True, "result": {"txid": replacement["txid"], "fee": replacement["fee"],
                                           "bytes": replacement["bytes"], "fast_fluff": False}}
                assert compare("get_tx", txid=replacement["txid"])["result"] == replacement
                assert compare("mempool")["result"]["bytes"] == replacement["bytes"]

                active_before_pending = headers()["result"]
                assert [row["hash"] for row in active_before_pending["headers"][2:]] == [
                    block["hash"] for block in fork
                ]
                # A best-header chain can be ahead of the body-validated
                # active chain; neither selector serves header-only entries.
                mine(rport, rust_dir, bob, 1)
                pending = rpc(rport, rtoken, "get_block", height=6)
                pull(0)
                assert request("127.0.0.1", cport, token=ctoken)[1]["result"]["header_height"] == 6
                assert query(cport, ctoken, "get_headers")[1]["result"] == active_before_pending
                for opts, msg in (({"height": 6}, "block not found at height 6"),
                                  ({"hash": pending["hash"]}, "block not found for hash " + pending["hash"])):
                    raw = json.dumps({"method": "get_block", "params": opts}).encode()
                    assert request("127.0.0.1", cport, token=ctoken, payload=raw)[1] == {
                        "ok": False, "error": msg}
                pull()
                assert matches(height=6)["result"] == pending
                assert headers(count=1)["result"]["headers"][0]["hash"] == pending["hash"]
    print("Native block RPC matched Rust for genesis, active and side blocks, selector errors and signed-spend prevouts/fees. Transaction RPC matched pending (with and without an index), confirmed and reorg lookups. Header listings matched Rust and excluded pending and detached headers. A new owner spent the same outpoint after the reorg.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: block_rpc_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
