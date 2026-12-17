"""Verify operator pruning against pinned Rust on a real isolated devnet."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wait_peer


def main(rust, binary, sync, fixture):
    with tempfile.TemporaryDirectory(prefix="xsl-prune-") as directory:
        root = Path(directory)
        reference = root / "rust"
        reference.mkdir()
        db, log = root / "chain.sqlite3", root / "node.log"
        hashes = ["42" * 32, "73" * 32]
        current_addr = "xsl1:" + hashes[1]

        def mine(port, count, to):
            subprocess.run([rust, "mine", "--blocks", str(count), "--to", to, "--threads", "4",
                            "--network", "devnet", "--rpc", f"127.0.0.1:{port}", "--data-dir", str(reference)],
                           check=True, capture_output=True, timeout=140)

        def rpc_reply(port, token, method, **params):
            payload = json.dumps({"method": method, "params": params}).encode()
            status, result, _ = request("127.0.0.1", port, token=token, payload=payload)
            assert status == 200
            return result

        for options in (("--prune", "287"), ("--prune", "288", "--txindex")):
            rejected = subprocess.run([binary, "devnet", str(db), "127.0.0.1", "0", *options],
                                      capture_output=True, text=True, timeout=5)
            assert rejected.returncode == 2 and not db.exists()
        alternate = root / "alternate-block.bin"
        subprocess.run([fixture, str(reference), str(alternate)], check=True, capture_output=True, timeout=360)
        with node(rust, reference, p2p=True) as (rp, rt):
            first = rpc(rp, rt, "get_block", height=1)
            assert rpc(rp, rt, "info")["height"] == 289
            subprocess.run([sync, "devnet", str(db), "127.0.0.1", wait_peer(reference)],
                           check=True, capture_output=True, timeout=360)

        with sqlite3.connect(db) as con:
            con.execute("CREATE TRIGGER retention_fault BEFORE DELETE ON undo "
                        "BEGIN SELECT RAISE(ABORT,'test fault'); END")
        failed = subprocess.run([binary, "devnet", str(db), "127.0.0.1", "0", "--prune", "288"],
                                capture_output=True, text=True, timeout=10)
        assert failed.returncode != 0 and "Could not configure block pruning" in failed.stderr
        with sqlite3.connect(db) as con:
            assert con.execute("SELECT count(*) FROM active WHERE length(body)=0").fetchone() == (0,)
            assert con.execute("SELECT hex(below) FROM prune_state").fetchone() == ("0000000000000000",)
            con.execute("DROP TRIGGER retention_fault")

        options = ("--rpc", "127.0.0.1:0", "--prune", "288")
        with node(rust, reference, p2p=True, extra=("--prune", "288")) as (rp, rt):
            rust_peer = wait_peer(reference)
            with following(binary, db, [rust_peer], log, options):
                cp, ct = rpc_address(log), (root / ".cookie").read_text().strip()
                assert rpc(cp, ct, "info")["pruned_below_height"] == 2
                alt = {"block_hex": alternate.read_bytes().hex()}
                exact = {"ok": False, "error": "cannot reorg to height 0 below pruned height 2"}
                assert rpc_reply(rp, rt, "submit_block", **alt) == exact
                assert rpc_reply(cp, ct, "submit_block", **alt) == exact
                for args in ({"height": 1}, {"hash": first["hash"]}, {"height": 0}, {"height": 2}):
                    assert rpc_reply(cp, ct, "get_block", **args) == rpc_reply(rp, rt, "get_block", **args)
                for method, args in (("get_headers", {"from_height": 0, "count": 5}),
                                     ("utxos", {"addr_hashes": hashes}),
                                     ("seen_addresses", {"addr_hashes": hashes}),
                                     ("address_history", {"addr_hashes": hashes, "limit": 400})):
                    assert rpc(cp, ct, method, **args) == rpc(rp, rt, method, **args), method
                mine(rp, 1, current_addr)
                tip = rpc(rp, rt, "info")["tip_hash"]
                wait_until(lambda: rpc(cp, ct, "info")["tip_hash"] == tip)
                assert rpc(cp, ct, "info")["pruned_below_height"] == 3

        with following(binary, db, [], log, ("--rpc", "127.0.0.1:0")):
            cp, ct = rpc_address(log), (root / ".cookie").read_text().strip()
            info = rpc(cp, ct, "info")
            assert info["tip_hash"] == tip and info["pruned_below_height"] == 3
            assert rpc(cp, ct, "seen_addresses", addr_hashes=hashes) == hashes
            with sqlite3.connect(db) as con:
                assert con.execute("SELECT count(*) FROM active WHERE length(body)=0").fetchone() == (2,)
                assert con.execute("SELECT count(*) FROM undo WHERE h<x'0000000000000003'").fetchone() == (0,)
        rejected = subprocess.run([binary, "devnet", str(db), "127.0.0.1", "0", "--txindex"],
                                  capture_output=True, text=True, timeout=5)
        assert rejected.returncode != 0 and "pruned database" in rejected.stderr
    print("C and Rust pruning matched at real devnet height 290: headers, UTXOs, history, restart and guards.")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("Usage: prune_rpc_roundtrip.py RUST_NODE C_NODE C_SYNC RUST_FIXTURE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
