"""Exercise the production testnet miner with two independent Rust datadirs."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wait_peer

PAYOUT = "42" * 32  # disposable, only on this isolated chain
INITIAL_BITS = 0x1F0FFFFF


def main(rust, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-testnet-observer-") as temp:
        root = Path(temp)
        relay_data, obs_data, dev_data = (root / n for n in ("relay", "observer", "devnet"))
        for directory in (relay_data, obs_data, dev_data):
            directory.mkdir()
        db = root / "mining.sqlite3"

        def mine(relay, observer, observer_ip="127.0.0.1", network="testnet", extra=()):
            return subprocess.run(
                [sync, network, str(db), "127.0.0.1", relay, "--mine-testnet-once",
                 PAYOUT, "65536", observer_ip, observer, *extra],
                text=True, capture_output=True, timeout=1800,
            )

        for result in (
            mine("4001", "4002", network="mainnet"),
            mine("4001", "4002", network="devnet"),
            mine("4001", "04001", observer_ip="::ffff:127.0.0.1"),
            mine("4001", "4002", extra=("1796256300",)),
        ):
            assert result.returncode == 2 and not db.exists(), result

        with node(rust, relay_data, network="testnet", p2p=True) as (relay_rpc, relay_cookie):
            relay = wait_peer(relay_data)
            with node(rust, dev_data, p2p=True) as _:
                result = mine(relay, wait_peer(dev_data))
                assert result.returncode == 1 and "observer to agree" in result.stderr, result
                assert "mined" not in result.stdout and not disk_utxos(db)

            with node(rust, obs_data, network="testnet", p2p=True,
                      peer=f"127.0.0.1:{relay}") as (obs_rpc, obs_cookie):
                observer = wait_peer(obs_data)
                until = time.monotonic() + 15
                while time.monotonic() < until:
                    if rpc(obs_rpc, obs_cookie, "info")["connected_peers"]:
                        break
                    time.sleep(.05)
                else:
                    raise AssertionError("Independent Rust nodes did not establish a P2P link")
                started = int(time.time())
                result = mine(relay, observer)
                assert result.returncode == 0, result
                rows = result.stdout.splitlines()
                label, height, block_id = rows[3].split()
                assert label == "mined" and height == "1"
                assert rows[4:] == ["announced", f"observer-tip 1 {block_id}"], rows

                # Exact ACTIVE-chain adoption, not merely retrieval by hash.
                for port, token in ((relay_rpc, relay_cookie), (obs_rpc, obs_cookie)):
                    info = rpc(port, token, "info")
                    assert info["height"] == 1 and info["tip_hash"] == block_id, info
                    block = rpc(port, token, "get_block", height=1, verbose=True)
                    raw = bytes.fromhex(block["raw_hex"])
                    assert block["hash"] == block_id and block["tx_count"] == 1
                    assert started <= int.from_bytes(raw[65:73], "little") <= int(time.time())
                    assert int.from_bytes(raw[73:77], "little") == INITIAL_BITS
                    assert disk_utxos(db) == rust_utxo_set(port, token, [block])

            # Restart a separate observer at testnet genesis, with no peers.
            stale_data = root / "stale"
            stale_data.mkdir()
            with node(rust, stale_data, network="testnet", p2p=True) as _:
                result = mine(relay, wait_peer(stale_data))
                assert result.returncode == 1 and "observer to agree" in result.stderr, result
                assert "mined" not in result.stdout and "announced" not in result.stdout
                assert rpc(relay_rpc, relay_cookie, "info")["tip_hash"] == block_id
            print(f"Native testnet miner: two independent Rust active tips and UTXOs match {block_id}.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 tests/p2p/testnet_observer_roundtrip.py RUST_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
