"""Native sync over actual Scruple P2P against pinned Rust, loopback only."""
from contextlib import contextmanager
from pathlib import Path
import re
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "devnet"))
from mine_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet  # noqa: E402


def wait_peer(data):
    log = data / "node.log"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        port = re.search(r"\[p2p\] listening on 127\.0\.0\.1:(\d+)", log.read_text())
        if port:
            return port.group(1)
        time.sleep(.05)
    raise AssertionError("Rust loopback peer never bound a port")


@contextmanager
def serving(sync, db):
    with subprocess.Popen([sync, "devnet", str(db), "127.0.0.1", "0", "--serve"],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            assert select.select([proc.stdout], [], [], 10)[0], "C listener startup timeout"
            line = proc.stdout.readline().split()
            assert line[:2] == ["listening", "127.0.0.1"], line
            yield int(line[2])
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def wire_check(port, genesis, blocks, pending):
    def read_exact(stream, n):
        out = bytearray()
        while len(out) < n:
            part = stream.recv(n - len(out))
            assert part, "unexpected peer EOF"
            out.extend(part)
        return bytes(out)

    def read_frame(stream):
        magic, kind, n = struct.unpack("<4sBI", read_exact(stream, 9))
        assert magic == b"XSLD" and n <= 1000128
        return kind, read_exact(stream, n)

    def frame(kind, body):
        return struct.pack("<4sBI", b"XSLD", kind, len(body)) + body

    zero = bytes(32)
    ping = b"12345678"
    get_headers = frame(2, struct.pack("<H", 1) + zero)
    get_block = frame(4, bytes.fromhex(blocks[-1]["hash"]))
    headers = b"".join(bytes.fromhex(b["raw_hex"][:170]) for b in blocks)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
        tip = genesis if pending else blocks[-1]["hash"]
        height = 0 if pending else len(blocks)
        assert read_frame(stream) == (1, struct.pack("<Q32sH", height, bytes.fromhex(tip), 0))
        # A ping is permitted before HELLO; neither read request is.
        stream.sendall(get_headers + get_block + frame(8, ping))
        assert read_frame(stream) == (9, ping)
        stream.sendall(frame(1, struct.pack("<Q32sH", 0, bytes.fromhex(genesis), 0)))
        stream.sendall(get_headers)
        assert read_frame(stream) == (3, struct.pack("<H", len(blocks)) + headers)
        # First matching locator wins, preserving the wire order.
        locator = struct.pack("<H", 3) + zero + bytes.fromhex(blocks[-1]["hash"]) + bytes.fromhex(genesis)
        stream.sendall(frame(2, locator))
        assert read_frame(stream) == (3, b"\x00\x00")
        stream.sendall(get_block + frame(8, ping))
        if not pending:
            assert read_frame(stream) == (5, bytes.fromhex(blocks[-1]["raw_hex"]))
        assert read_frame(stream) == (9, ping)


def main(rust, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-native-peer-") as temp:
        work = Path(temp)
        data, db = work / "rust", work / "c-chain.sqlite3"
        data.mkdir()
        alice, bob = work / "alice.json", work / "bob.json"
        own, payee = wallet(rust, alice), wallet(rust, bob)

        with node(rust, data, p2p=True) as (port, cookie):
            peer_port = wait_peer(data)

            def rust_cli(*args):
                p = subprocess.run([rust, *args, "--network", "devnet",
                                    "--rpc", f"127.0.0.1:{port}", "--data-dir", str(data)],
                                   text=True, capture_output=True, timeout=90)
                assert p.returncode == 0, p.stderr

            def native(limit):
                p = subprocess.run([sync, "devnet", str(db), "127.0.0.1", peer_port, str(limit)],
                                   text=True, capture_output=True, timeout=90)
                assert p.returncode == 0, p.stderr
                return p.stdout.splitlines()

            rust_cli("mine", "--blocks", "3", "--to", own)
            rust_cli("send", "--wallet", str(alice), "--to", payee, "--amount", "0.25",
                     "--coin", "1:0:0")
            rust_cli("mine", "--blocks", "1", "--to", own)
            blocks = [rpc(port, cookie, "get_block", height=i, verbose=True) for i in range(1, 5)]
            assert blocks[-1]["tx_count"] == 2
            genesis = rpc(port, cookie, "get_block", height=0)["hash"]
            a, b, c, d = [block["hash"] for block in blocks]

            # All headers arrive over P2P first, with an empty UTXO view.
            assert native(0) == [f"active 0 {genesis}", f"best 4 {d}", "more 4 0"]
            assert not disk_utxos(db)
            with serving(sync, db) as c_port:
                wire_check(c_port, genesis, blocks, pending=True)
            # Fresh processes reuse stored headers and continue body download.
            assert native(2) == [f"active 2 {b}", f"best 4 {d}", "more 0 2"]
            assert native(2) == [f"active 4 {d}", f"best 4 {d}", "peer-end 0 2"]
            assert native(0) == [f"active 4 {d}", f"best 4 {d}", "peer-end 0 0"]
            with sqlite3.connect(db) as con:
                assert [row[0].hex() for row in con.execute(
                    "SELECT id FROM active WHERE h>x'0000000000000000' ORDER BY h"
                )] == [a, b, c, d]
            assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)

            rust_cli("mine", "--blocks", "1", "--to", own)
            latest = rpc(port, cookie, "get_block", height=5, verbose=True)
            assert native(1) == [f"active 5 {latest['hash']}", f"best 5 {latest['hash']}", "peer-end 1 1"]
            assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks + [latest])
            print("Native TCP sync: five Rust blocks, signed spend, headers first, resumed bodies, exact UTXOs.")

            announced = subprocess.run(
                [sync, "devnet", str(db), "127.0.0.1", peer_port, "--mine-once",
                 payee.split(":")[1], "8192"],
                text=True, capture_output=True, timeout=95,
            )
            assert announced.returncode == 0, (announced.stderr, announced.stdout)
            lines = announced.stdout.splitlines()
            assert lines[:3] == [f"active 5 {latest['hash']}", f"best 5 {latest['hash']}",
                                 "peer-end 0 0"]
            tag, height, relayed_id = lines[3].split()
            assert tag == "mined" and height == "6" and lines[4:] == ["announced"]
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                state = rpc(port, cookie, "info")
                if state["tip_hash"] == relayed_id:
                    break
                time.sleep(.05)
            else:
                raise AssertionError("Rust never accepted the C-mined P2P block")
            assert state["height"] == 6
            mined = rpc(port, cookie, "get_block", height=6, verbose=True)
            assert mined["hash"] == relayed_id and mined["tx_count"] == 1
            assert mined["raw_hex"][2:66] == latest["hash"]
            assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks + [latest, mined])
            assert native(0) == [f"active 6 {relayed_id}", f"best 6 {relayed_id}", "peer-end 0 0"]
            print(f"Native mining: C built and relayed {relayed_id}; Rust accepted it over P2P.")

        with serving(sync, db) as c_port:
            wire_check(c_port, genesis, blocks + [latest, mined], pending=False)
            fresh = work / "fresh-rust"
            fresh.mkdir()
            with node(rust, fresh, peer=f"127.0.0.1:{c_port}") as (r_port, r_cookie):
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    state = rpc(r_port, r_cookie, "info")
                    if state["tip_hash"] == relayed_id:
                        break
                    time.sleep(.05)
                else:
                    raise AssertionError("Rust did not sync from the C listener")
                assert state["height"] == 6
                assert disk_utxos(db) == rust_utxo_set(r_port, r_cookie, blocks + [latest, mined])
            fresh_c = work / "fresh-c.sqlite3"
            pulled = subprocess.run(
                [sync, "devnet", str(fresh_c), "127.0.0.1", str(c_port)],
                text=True, capture_output=True, timeout=60,
            )
            assert pulled.returncode == 0, (pulled.stdout, pulled.stderr)
            assert pulled.stdout.splitlines() == [
                f"active 6 {relayed_id}", f"best 6 {relayed_id}", "peer-end 6 6",
            ]
            assert disk_utxos(db) == disk_utxos(fresh_c)
            print("Native serving: fresh Rust and C nodes synced six blocks and matched exact UTXOs.")

        behind = work / "behind"
        behind.mkdir()
        with node(rust, behind, p2p=True):
            rejected = subprocess.run(
                [sync, "devnet", str(db), "127.0.0.1", wait_peer(behind), "--mine-once",
                 payee.split(":")[1], "8192"],
                text=True, capture_output=True, timeout=40,
            )
            assert rejected.returncode == 1 and "matching the peer's HELLO" in rejected.stderr
            assert "announced" not in rejected.stdout
            with sqlite3.connect(db) as con:
                tip = con.execute("SELECT id FROM active ORDER BY h DESC LIMIT 1").fetchone()
                assert tip[0].hex() == relayed_id
            print("Native mining refuses to build on a parent the selected peer does not advertise.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 tests/p2p/sync_roundtrip.py RUST_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
