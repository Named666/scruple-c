"""Compare local block submission and independent Rust adoption of a C node's tip."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_tip, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet


def main(rust, binary):
    with tempfile.TemporaryDirectory(prefix="xsl-submit-block-") as directory:
        work = Path(directory)
        producer, fork, reference, receiver, native = (work / name for name in
                                                       ("producer", "fork", "reference", "receiver", "c"))
        for path in (producer, fork, reference, receiver, native):
            path.mkdir()
        alice = wallet(rust, work / "alice.json")
        bob = wallet(rust, work / "bob.json")
        db, log = native / "chain.sqlite3", native / "node.log"

        def mine(port, path, address, blocks):
            subprocess.run([rust, "mine", "--network", "devnet", "--rpc", f"127.0.0.1:{port}",
                            "--data-dir", str(path), "--to", address, "--blocks", str(blocks)],
                           check=True, capture_output=True, timeout=60)

        with node(rust, producer) as (port, token):
            mine(port, producer, alice, 3)
            active = [rpc(port, token, "get_block", height=h, verbose=True) for h in range(1, 4)]
        with node(rust, fork) as (port, token):
            assert rpc(port, token, "submit_block", block_hex=active[0]["raw_hex"])["became_tip"]
            mine(port, fork, bob, 3)
            side = [rpc(port, token, "get_block", height=h, verbose=True) for h in range(2, 5)]

        def send(port, token, **params):
            body = json.dumps({"method": "submit_block", "params": params}).encode()
            return request("127.0.0.1", port, payload=body, token=token)[:2]

        with node(rust, reference, txindex=True) as (rport, rtoken), \
                following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, peer):
            port, token = rpc_address(log), (native / ".cookie").read_text().strip()
            with node(rust, receiver, peer=f"127.0.0.1:{peer}", txindex=True) as (wport, wtoken):
                wait_until(lambda: len(rpc(wport, wtoken, "peers")) == 1)
                assert send(port, None)[0] == 401

                def compare(**params):
                    expected = send(rport, rtoken, **params)
                    actual = send(port, token, **params)
                    assert expected == actual, (actual, expected)
                    return actual[1]

                for bad in ({}, {"block_hex": None}, {"block_hex": True}, {"block_hex": "f"},
                            {"block_hex": "zz"}, {"block_hex": ""}, {"block_hex": "00"},
                            {"block_hex": "a"*2000002}):
                    assert not compare(**bad)["ok"]

                unknown = bytearray.fromhex(active[1]["raw_hex"])
                unknown[1:33] = bytes(32)
                assert compare(block_hex=unknown.hex()) == {"ok": False, "error": "unknown parent block"}
                bad_merkle = bytearray.fromhex(active[0]["raw_hex"])
                bad_merkle[-1] ^= 1  # Valid syntax with a different coinbase address.
                assert compare(block_hex=bad_merkle.hex()) == {"ok": False, "error": "merkle root mismatch"}
                assert rpc(port, token, "info")["height"] == 0

                for block in active:
                    result = compare(block_hex=block["raw_hex"])
                    assert result["result"] == {"height": block["height"], "hash": block["hash"],
                                                "became_tip": True}
                assert compare(block_hex=active[-1]["raw_hex"]) == {
                    "ok": False, "error": "block already known"}
                wait_until(lambda: rpc(wport, wtoken, "info")["tip_hash"] == active[-1]["hash"])

                for i, block in enumerate(side):
                    result = compare(block_hex=block["raw_hex"])
                    assert result["result"] == {"height": block["height"], "hash": block["hash"],
                                                "became_tip": i == len(side)-1}
                    assert rpc(port, token, "get_block", hash=block["hash"], verbose=True) == block
                wait_tip(db, side[-1])
                wait_until(lambda: rpc(wport, wtoken, "info")["tip_hash"] == side[-1]["hash"])
                assert disk_utxos(db) == rust_utxo_set(wport, wtoken, [active[0], *side])
                assert rpc(wport, wtoken, "get_block", height=4, verbose=True) == side[-1]
                assert rpc(port, token, "get_block", hash=active[-1]["hash"], verbose=True) == active[-1]

        with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")):
            port, token = rpc_address(log), (native / ".cookie").read_text().strip()
            assert rpc(port, token, "info")["tip_hash"] == side[-1]["hash"]
    print("Native submit_block matched Rust, retained losing blocks, switched forks, and relayed the exact adopted tip to an independent Rust node.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: submit_block_rpc_roundtrip.py RUST_NODE C_NODE")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
