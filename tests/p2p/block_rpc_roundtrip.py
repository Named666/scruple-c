"""Compare canonical block lookup on Rust and C before and after a real fork."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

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

        with node(rust, rust_dir, p2p=True) as (rport, rtoken):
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
            mine(rport, rust_dir, alice, 1)
            old = [rpc(rport, rtoken, "get_block", height=h) for h in range(5)]
            pull()
            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0")):
                cport = rpc_address(log)
                ctoken = (c_dir / ".cookie").read_text().strip()

                def matches(**params):
                    body = json.dumps({"method": "get_block", "params": params}).encode()
                    expected = request("127.0.0.1", rport, payload=body, token=rtoken)[:2]
                    actual = request("127.0.0.1", cport, payload=body, token=ctoken)[:2]
                    assert actual == expected, (params, actual, expected)
                    return actual[1]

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
                # The spend's coin came from old block 2; that block is now
                # also a side block. Looking up active height 2 would pick
                # Bob's coin, even though its OutPoint indices are the same.
                past = matches(hash=old[4]["hash"], verbose=True)["result"]["txs"][1]
                assert past == spent and past["inputs"][0]["address"] != bob
                # A best-header chain can be ahead of the body-validated
                # active chain; neither selector serves header-only entries.
                mine(rport, rust_dir, bob, 1)
                pending = rpc(rport, rtoken, "get_block", height=6)
                pull(0)
                assert request("127.0.0.1", cport, token=ctoken)[1]["result"]["header_height"] == 6
                for opts, msg in (({"height": 6}, "block not found at height 6"),
                                  ({"hash": pending["hash"]}, "block not found for hash " + pending["hash"])):
                    raw = json.dumps({"method": "get_block", "params": opts}).encode()
                    assert request("127.0.0.1", cport, token=ctoken, payload=raw)[1] == {
                        "ok": False, "error": msg}
                pull()
                assert matches(height=6)["result"] == pending
    print("Native block RPC matched Rust for genesis, active and side blocks, selector errors and signed-spend prevouts/fees.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: block_rpc_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
