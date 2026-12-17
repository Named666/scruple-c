"""Submit a pinned Rust-signed transaction to C and mine it after relay."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from announce_roundtrip import peer_session, receive
from follow_roundtrip import following, wait_tip, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wait_peer, wallet


def main(rust, binary, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-submit-rpc-") as directory:
        work = Path(directory)
        signer, receiver, conflict, native = (work / name for name in ("signer", "peer", "conflict", "c"))
        for path in (signer, receiver, conflict, native):
            path.mkdir()
        alice_file = work / "alice.json"
        alice, bob = wallet(rust, alice_file), wallet(rust, work / "bob.json")
        alternative_wallet = conflict / "alice.json"
        shutil.copyfile(alice_file, alternative_wallet)
        db, log = native / "chain.sqlite3", native / "node.log"

        def cli(port, root, *args):
            run = subprocess.run([rust, *args, "--network", "devnet",
                                  "--rpc", f"127.0.0.1:{port}", "--data-dir", str(root)],
                                 timeout=60, capture_output=True, text=True)
            assert run.returncode == 0, run.stderr

        def submit(port, token, **params):
            return query(port, token, "submit_tx", **params)

        def query(port, token, method, **params):
            raw = json.dumps({"method": method, "params": params}).encode()
            return request("127.0.0.1", port, payload=raw, token=token)[:2]

        def sign(port, token, root, point, amount, wallet_path=alice_file):
            cli(port, root, "send", "--wallet", str(wallet_path), "--to", bob,
                "--amount", amount, "--coin", point)
            entries = rpc(port, token, "mempool")["txs"]
            for entry in entries:
                tx = rpc(port, token, "get_tx", txid=entry["txid"])
                first = tx["inputs"][0]
                if point == f"{first['height']}:{first['tx_index']}:{first['out_index']}":
                    return tx
            raise AssertionError("signed spend not found")

        with node(rust, signer, p2p=True) as (signer_port, signer_auth):
            cli(signer_port, signer, "mine", "--blocks", "3", "--to", alice)
            blocks = [rpc(signer_port, signer_auth, "get_block", height=h) for h in (1, 2, 3)]
            tip = blocks[-1]["hash"]
            fast = sign(signer_port, signer_auth, signer, "1:0:0", "0.25")
            stem = sign(signer_port, signer_auth, signer, "2:0:0", "0.30")
            subprocess.run([sync, "devnet", str(db), "127.0.0.1", wait_peer(signer)],
                           check=True, capture_output=True, timeout=45)
            with node(rust, conflict) as (fport, fauth):
                for block in blocks:
                    assert rpc(fport, fauth, "submit_block", block_hex=block["raw_hex"])["became_tip"]
                other = sign(fport, fauth, conflict, "1:0:0", "0.50", alternative_wallet)
                assert other["txid"] != fast["txid"]

            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, peer):
                port, token = rpc_address(log), (native / ".cookie").read_text().strip()
                # With no peers, default local submission must arm its
                # embargo rather than cache the tx as already broadcast.
                assert query(port, token, "info")[1]["result"]["connected_peers"] == 0
                assert rpc(port, token, "mempool") == {"count": 0, "bytes": 0, "txs": []}
                assert query(port, None, "mempool")[0] == 401
                deferred = {"tx_hex": stem["raw_hex"]}
                result = submit(port, token, **deferred)
                assert result == submit(signer_port, signer_auth, **deferred)
                assert result[1]["result"]["fast_fluff"] is False
                assert query(port, token, "get_tx", txid=stem["txid"])[1]["result"] == stem
                def listed(nport, auth):
                    live = rpc(nport, auth, "mempool")
                    live["txs"].sort(key=lambda tx: tx["txid"])
                    return live

                def compare_pool(expected, rport, rauth):
                    native = listed(port, token)
                    assert native == listed(rport, rauth)
                    assert native["count"] == len(expected)
                    assert native["bytes"] == sum(tx["bytes"] for tx in expected)
                    assert {row["txid"] for row in native["txs"]} == {tx["txid"] for tx in expected}
                    counters = rpc(port, token, "info")
                    assert counters["mempool_len"] == native["count"]
                    assert counters["mempool_bytes"] == native["bytes"]

                with node(rust, receiver, peer=f"127.0.0.1:{peer}") as (rport, rauth):
                    wait_until(lambda: rpc(rport, rauth, "info")["tip_hash"] == tip)
                    def lookup(txid):
                        return query(port, token, "get_tx", txid=txid)[1].get("result")

                    assert lookup(fast["txid"]) is None
                    assert all(tx["txid"] != fast["txid"] for tx in rpc(rport, rauth, "mempool")["txs"])
                    assert submit(port, None, tx_hex=fast["raw_hex"])[0] == 401
                    for bad in ({}, {"tx_hex": None}, {"tx_hex": False}, {"tx_hex": "f"},
                                {"tx_hex": "zz"}, {"tx_hex": ""}, {"tx_hex": "00"},
                                {"tx_hex": "00", "fast_fluff": "yes"}, {"tx_hex": "a"*200002}):
                        expected = submit(signer_port, signer_auth, **bad)
                        actual = submit(port, token, **bad)
                        assert expected == actual and not actual[1]["ok"], (bad.keys(), actual, expected)

                    bad_signature = bytearray.fromhex(fast["raw_hex"])
                    bad_signature[-1] ^= 1
                    for endpoint, auth in ((port, token), (signer_port, signer_auth)):
                        assert not submit(endpoint, auth, tx_hex=bad_signature.hex())[1]["ok"]
                    assert lookup(fast["txid"]) is None

                    with peer_session(peer, tip, height=3) as (_, witness):
                        valid = {"tx_hex": fast["raw_hex"], "fast_fluff": True}
                        result = submit(port, token, **valid)
                        assert result == submit(signer_port, signer_auth, **valid)
                        assert result[1]["result"] == {"txid": fast["txid"], "fee": fast["fee"],
                                                       "bytes": fast["bytes"], "fast_fluff": True}
                        assert receive(witness) == (7, bytes.fromhex(fast["raw_hex"]))
                        assert submit(port, token, **valid) == result
                    assert lookup(fast["txid"]) == fast

                    rejected = submit(port, token, tx_hex=other["raw_hex"])
                    assert rejected == submit(signer_port, signer_auth, tx_hex=other["raw_hex"])
                    assert not rejected[1]["ok"] and "double-spend conflict" in rejected[1]["error"]

                    def relayed():
                        ids = {tx["txid"] for tx in rpc(rport, rauth, "mempool")["txs"]}
                        return ids == {fast["txid"], stem["txid"]}
                    wait_until(relayed, timeout=38)
                    compare_pool((fast, stem), rport, rauth)
                    cli(rport, receiver, "mine", "--blocks", "1", "--to", bob)
                    mined = rpc(rport, rauth, "get_block", height=4)
                    assert set(mined["txids"][1:]) == {fast["txid"], stem["txid"]}
                    wait_tip(db, mined)
                    wait_until(lambda: "Removed 2 stale or expired mempool entries." in log.read_text())
                    compare_pool((), rport, rauth)
                    for tx in (fast, stem):
                        confirmed = lookup(tx["txid"])
                        assert confirmed["status"] == "confirmed"
                        assert confirmed["raw_hex"] == tx["raw_hex"] and confirmed["fee"] == tx["fee"]

    print("Native submit_tx matched Rust response and rejection behavior, relayed two Rust-signed spends, and tracked both through mining.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: submit_rpc_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
