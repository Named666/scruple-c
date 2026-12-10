"""Mine and relay using exact testnet parameters on localhost; never use public peers."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wait_peer

PAYOUT_HASH = "42" * 32  # disposable; only used with a fresh private testnet
BLOCK1_ID = "3596b8801f43d88d34d8c1ebd60d97fb2207edfba0a07557f2a87df42aec9a3e"
BLOCK2_ID = "7899075fcb1b57513ca00666398e28d5a72626640eac2fa6dc0b35d9795bf216"


def main(rust, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-testnet-p2p-") as temp:
        root = Path(temp)
        data, a, b = root / "rust", root / "first.sqlite3", root / "second.sqlite3"
        data.mkdir()
        # Both failures are checked before opening a store or connecting.
        for addr, budget, start, expected in (
            ("192.0.2.1", 8, 0, "only for isolated loopback"),
            ("127.0.0.1", 2, 2**64 - 1, "Usage:"),
        ):
            denied = subprocess.run([sync, "testnet", str(a), addr, "1", "--mine-once",
                                     PAYOUT_HASH, str(budget), str(start)],
                                    text=True, capture_output=True, timeout=6)
            assert denied.returncode == 2 and expected in denied.stderr and not a.exists()
        with node(rust, data, network="testnet", p2p=True) as (port, cookie):
            peer = wait_peer(data)
            genesis = rpc(port, cookie, "info")
            assert genesis["network"] == "testnet" and genesis["height"] == 0

            def native(db, *args):
                p = subprocess.run([sync, "testnet", str(db), "127.0.0.1", peer, *map(str, args)],
                                   text=True, capture_output=True, timeout=600)
                assert p.returncode == 0, (p.stderr, p.stdout)
                return p.stdout.splitlines()

            def mine(db, height, nonce, count, wall):
                rows = native(db, "--mine-once", PAYOUT_HASH, count, nonce, wall)
                assert rows[3].startswith(f"mined {height} ") and rows[4:] == ["announced"], rows
                got = rows[3].split()[2]
                until = time.monotonic() + 20
                while time.monotonic() < until:
                    state = rpc(port, cookie, "info")
                    if state["height"] == height and state["tip_hash"] == got:
                        block = rpc(port, cookie, "get_block", height=height, verbose=True)
                        raw = bytes.fromhex(block["raw_hex"])
                        assert block["tx_count"] == 1 and block["hash"] == got
                        assert int.from_bytes(raw[65:73], "little") == wall
                        assert nonce <= int.from_bytes(raw[77:85], "little") < nonce + count
                        return block
                    time.sleep(.05)
                raise AssertionError("The isolated Rust testnet peer did not adopt the C block")

            for start, clock, code, expected in (
                (0, 1796256300, 3, "nonce budget exhausted"),
                (0, 2**64 - 1, 1, "wall-clock consensus rules"),
            ):
                refused = subprocess.run(
                    [sync, "testnet", str(a), "127.0.0.1", peer, "--mine-once",
                     PAYOUT_HASH, "1", str(start), str(clock)],
                    text=True, capture_output=True, timeout=30,
                )
                assert refused.returncode == code and expected in refused.stdout + refused.stderr
                assert "announced" not in refused.stdout and not disk_utxos(a)
                assert rpc(port, cookie, "info")["height"] == 0
            first = mine(a, 1, 3046, 8, 1796256300)
            assert first["hash"] == BLOCK1_ID
            # A completely fresh C store must pull that block over TCP.
            assert native(b, 1) == [f"active 1 {BLOCK1_ID}", f"best 1 {BLOCK1_ID}", "peer-end 1 1"]
            assert disk_utxos(b) == rust_utxo_set(port, cookie, [first])
            second = mine(b, 2, 6288, 8, 1796256600)
            tip = second["hash"]
            assert tip == BLOCK2_ID
            raw = bytes.fromhex(second["raw_hex"])
            assert raw[1:33].hex() == BLOCK1_ID
            assert native(b, 0) == [f"active 2 {tip}", f"best 2 {tip}", "peer-end 0 0"]
            assert disk_utxos(b) == rust_utxo_set(port, cookie, [first, second])
            nonce = int.from_bytes(raw[77:85], "little")
            bits = int.from_bytes(raw[73:77], "little")
            assert nonce == 6291 and bits == 0x1F0FFFFF
            print(f"Isolated testnet: synced C chain mined and relayed {tip}, nonce {nonce}, bits {bits:08x}.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 tests/p2p/testnet_roundtrip.py RUST_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
