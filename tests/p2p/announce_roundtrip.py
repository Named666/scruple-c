"""Real Rust producer broadcasts signed devnet blocks to a C node with no dials."""
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet


def frame(kind, payload):
    return struct.pack("<4sBI", b"XSLD", kind, len(payload)) + payload


def receive(stream):
    magic, kind, size = struct.unpack("<4sBI", stream.read(9))
    assert magic == b"XSLD"
    assert size <= 1000128
    payload = stream.read(size)
    assert len(payload) == size
    return kind, payload


def main(rust, binary):
    with tempfile.TemporaryDirectory(prefix="xsl-announce-") as temp:
        work = Path(temp)
        source = work / "rust"
        source.mkdir()
        database = work / "c.sqlite3"
        log = work / "c.log"
        alice = work / "alice.json"
        own = wallet(rust, alice)
        payee = wallet(rust, work / "bob.json")

        def rust_cli(port, *args):
            subprocess.run([rust, *args, "--network", "devnet",
                            "--rpc", f"127.0.0.1:{port}", "--data-dir", str(source)],
                           check=True, capture_output=True, timeout=45)

        with following(binary, database, [], log, ["--txindex"]) as (_, c_port):
            with node(rust, source) as (port, cookie):
                genesis = rpc(port, cookie, "get_block", height=0)["hash"]
                rust_cli(port, "mine", "--blocks", "1", "--to", own)
                first = rpc(port, cookie, "get_block", height=1, verbose=True)
            # Replay a legitimate Rust block to exercise the HELLO gate.
            with socket.create_connection(("127.0.0.1", int(c_port)), timeout=5) as peer, \
                    peer.makefile("rb") as stream:
                assert receive(stream)[0] == 1
                block = frame(5, bytes.fromhex(first["raw_hex"]))
                ping = bytes(range(8))
                peer.sendall(block + frame(8, ping))
                assert receive(stream) == (9, ping)
                time.sleep(1.25)
                with sqlite3.connect(database) as conn:
                    assert conn.execute("SELECT count(*) FROM active").fetchone() == (1,)
                peer.sendall(frame(1, struct.pack("<Q32sH", 0, bytes.fromhex(genesis), 0)) + block)
                wait_tip(database, first)
            wait_until(lambda: "Accepted announced block at height 1." in log.read_text())

            # The application runs the pinned Rust P2P behavior, not a synthetic
            # publisher. Only Rust dials C. C cannot fetch from Rust by polling.
            with node(rust, source, peer=f"127.0.0.1:{c_port}") as (port, cookie):
                wait_until(lambda: rpc(port, cookie, "peers"), timeout=15)
                rust_cli(port, "mine", "--blocks", "1", "--to", own)
                second = rpc(port, cookie, "get_block", height=2, verbose=True)
                wait_tip(database, second)
                rust_cli(port, "send", "--wallet", str(alice), "--to", payee, "--amount", "0.25",
                         "--coin", "1:0:0")
                rust_cli(port, "mine", "--blocks", "1", "--to", own)
                third = rpc(port, cookie, "get_block", height=3, verbose=True)
                assert third["tx_count"] == 2
                wait_tip(database, third)
                assert disk_utxos(database) == rust_utxo_set(port, cookie, [first, second, third])
            with sqlite3.connect(database) as conn:
                locs = conn.execute("SELECT loc FROM tx_index WHERE substr(loc,1,8)>? ORDER BY loc",
                                    (bytes(8),)).fetchall()
                assert [struct.unpack(">QI", loc) for (loc,) in locs] == [(1, 0), (2, 0), (3, 0), (3, 1)]
            wait_until(lambda: "Accepted announced block at height 3." in log.read_text())
            assert "Synced " not in log.read_text()

    print("Native announcement intake: HELLO gate, live Rust broadcasts, exact signed-spend UTXOs and tx index.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 tests/p2p/announce_roundtrip.py RUST_NODE C_NODE")
    main(*[str(Path(path).resolve(strict=True)) for path in sys.argv[1:]])
