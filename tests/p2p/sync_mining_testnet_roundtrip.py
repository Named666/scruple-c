"""Mine via the stock Rust CLI and verify two independent isolated testnet peers.

Run explicitly, not as an unbounded job in CI. There is no DNS discovery or
public peer. Testnet genesis, target, RandomX and rewards are unmodified.
"""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_until
from rpc_roundtrip import rpc_address
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wait_peer

PAYOUT_HASH = "42" * 32
# Pinned Rust crypto::format_address_bech32m, Testnet, v2, [0x42; 32].
PAYOUT = "txsl1zgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpq9qwjkf"
GENESIS_TARGET = "0x1f0fffff"


def main(rust, binary):
    with tempfile.TemporaryDirectory(prefix="xsl-testnet-mine-rpc-") as directory:
        work = Path(directory)
        relay, observer, native = (work / n for n in ("relay", "observer", "native"))
        for folder in (relay, observer, native):
            folder.mkdir()
        db, log = native / "chain.sqlite3", native / "node.log"

        with node(rust, relay, network="testnet", p2p=True, txindex=True) as (rp, rt):
            relay_peer = f"127.0.0.1:{wait_peer(relay)}"
            with node(rust, observer, network="testnet", peer=relay_peer, txindex=True) as (op, ot):
                options = ("--no-dns-seeds", "--sync-peer", relay_peer, "--rpc", "127.0.0.1:0",
                           "--txindex")
                with following(binary, db, [], log, extra=options, network="testnet") as (proc, _):
                    port, token = rpc_address(log), (native / ".cookie").read_text().strip()
                    wait_until(lambda: rpc(port, token, "info")["connected_peers"] == 1)
                    wait_until(lambda: rpc(rp, rt, "info")["connected_peers"] == 2)
                    wait_until(lambda: rpc(op, ot, "info")["connected_peers"] == 1)
                    genesis = rpc(rp, rt, "get_block", height=0)
                    for server, cookie in ((port, token), (rp, rt), (op, ot)):
                        info = rpc(server, cookie, "info")
                        assert info["network"] == "testnet" and info["height"] == 0
                        assert info["tip_hash"] == genesis["hash"]

                    command = [rust, "mine", "--network", "testnet", "--rpc", f"127.0.0.1:{port}",
                               "--data-dir", str(native), "--to", PAYOUT, "--blocks", "1",
                               "--threads", "4", "--full-mem"]
                    run = subprocess.run(command, capture_output=True, text=True, timeout=300)
                    assert run.returncode == 0, (run.stderr, run.stdout)
                    [mined] = json.loads(run.stdout)["mined"]
                    assert mined["height"] == 1 and mined["txs"] == 1 and mined["full_mem"]
                    assert mined["threads"] == 4 and mined["hashes"] > 0
                    expected = rpc(port, token, "get_block", height=1, verbose=True)
                    assert expected["hash"] == mined["hash"] and expected["prev_hash"] == genesis["hash"]
                    assert expected["target_bits"] == GENESIS_TARGET
                    assert expected["txs"][0]["outputs"][0]["addr_hash"] == PAYOUT_HASH
                    assert expected["txs"][0]["outputs"][0]["addr_version"] == 2
                    assert expected["txs"][0]["outputs"][0]["amount"] == 100_000_000
                    for server, cookie in ((rp, rt), (op, ot)):
                        wait_until(lambda: rpc(server, cookie, "info")["tip_hash"] == mined["hash"])
                        assert rpc(server, cookie, "get_block", height=1, verbose=True) == expected
                        assert disk_utxos(db) == rust_utxo_set(server, cookie, [expected])
                    # Only the relay directly talks to C. The second Rust
                    # node independently checked PoW and reached that tip via it.
                    assert rpc(op, ot, "info")["connected_peers"] == 1
                    assert proc.poll() is None

                with following(binary, db, [], log, extra=options, network="testnet"):
                    port, token = rpc_address(log), (native / ".cookie").read_text().strip()
                    assert rpc(port, token, "info")["tip_hash"] == mined["hash"]
                    assert rpc(port, token, "get_block", height=1, verbose=True) == expected

        assert re.fullmatch(r"[0-9a-f]{64}", mined["hash"])
        print(f"Isolated testnet: C mined {mined['hash']} at {expected['target_bits']} using "
              f"{mined['hashes']} hashes; two Rust nodes accepted identical block bytes and UTXOs, "
              "and C preserved the tip after restart.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: sync_mining_testnet_roundtrip.py RUST_NODE C_NODE")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
