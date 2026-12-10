"""A native devnet daemon mines and pushes bodies without a Rust RPC backend."""
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set

PAYOUT = "42" * 32


def receive(stream):
    def exact(size):
        result = bytearray()
        while len(result) < size:
            chunk = stream.recv(size - len(result))
            assert chunk, "EOF on the original peer connection"
            result.extend(chunk)
        return bytes(result)

    magic, kind, size = struct.unpack("<4sBI", exact(9))
    assert magic == b"XSLD" and size <= 1000128
    return kind, exact(size)


def main(rust, c_node):
    with tempfile.TemporaryDirectory(prefix="xsl-daemon-mining-") as tmp:
        root = Path(tmp)
        db, log, rust_data = (root / f for f in ("c.sqlite3", "c.log", "rust"))
        rust_data.mkdir()

        for network, count in (("mainnet", "1"), ("testnet", "1"), ("devnet", "0"),
                               ("devnet", "101"), ("devnet", "-1")):
            refused = subprocess.run(
                [c_node, network, str(db), "127.0.0.1", "0", "--mine-devnet", PAYOUT, count],
                capture_output=True, timeout=5)
            assert refused.returncode == 2 and not db.exists(), refused

        with following(c_node, db, [], log, extra=("--mine-devnet", PAYOUT, "2")) as (proc, port):
            assert not disk_utxos(db) and "Mined devnet" not in log.read_text()
            # A handshaken witness forces deterministic observation of live
            # announcements even if Rust connects after the first block.
            with socket.create_connection(("127.0.0.1", int(port)), timeout=20) as witness:
                kind, genesis = receive(witness)
                assert kind == 1 and int.from_bytes(genesis[:8], "little") == 0
                assert not disk_utxos(db)
                witness.sendall(struct.pack("<4sBI", b"XSLD", 1, 42) + genesis[:40] + b"\0\0")
                with node(rust, rust_data, p2p=True, peer=f"127.0.0.1:{port}") as (r_port, cookie):
                    def mined():
                        found = re.findall(r"Mined devnet block (\d+) ([a-f0-9]{64})\.", log.read_text())
                        return found if len(found) >= 2 else None

                    block_ids = wait_until(mined, 30)
                    assert [height for height, _ in block_ids] == ["1", "2"], block_ids
                    wait_until(lambda: rpc(r_port, cookie, "info")["tip_hash"] == block_ids[-1][1])
                    blocks = [rpc(r_port, cookie, "get_block", height=int(h), verbose=True)
                              for h, _ in block_ids]
                    assert [block["hash"] for block in blocks] == [block_id for _, block_id in block_ids]
                    observed = []
                    while len(observed) < 2:
                        kind, body = receive(witness)
                        if kind == 5:
                            observed.append(body.hex())
                    assert observed == [block["raw_hex"] for block in blocks]
                    wait_tip(db, blocks[-1])
                    assert disk_utxos(db) == rust_utxo_set(r_port, cookie, blocks)
                    assert rpc(r_port, cookie, "info")["height"] == 2
                    assert proc.poll() is None
            proc.terminate()
            assert proc.wait(timeout=8) == 0
        with following(c_node, db, [], root / "reopen.log"):
            wait_tip(db, blocks[-1])
            assert disk_utxos(db)
        print("Daemon devnet mining: Rust and C adopted the same two blocks and UTXO set; live relay verified.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 tests/p2p/daemon_mining_roundtrip.py RUST_NODE C_NODE")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
