"""Drop one announced devnet block, not its eventual solicited response."""
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
from threading import Event, Thread

from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet, wait_peer


class Witness:
    def __init__(self):
        self.arm = Event()
        self.dropped = None
        self.before_drop = set()
        self.after_drop = Counter()
        self.dropped_reply = False
        self.ended = Event()
        self.dials = 0
        self.error = None


@contextmanager
def gap_link(upstream_port, drop_reply=False):
    """Transparent test link with one intentional announcement loss."""
    witness = Witness()
    stop = Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        port = listener.getsockname()[1]

        def bridge():
            pipes = None
            buffers = [bytearray(), bytearray()]
            try:
                while not stop.is_set():
                    readable, _, _ = select.select([listener, *(pipes or ())], [], [], .2)
                    for source in readable:
                        if source == listener:
                            peer, _ = listener.accept()
                            witness.dials += 1
                            if pipes:
                                peer.close()
                                raise AssertionError("repair attempted a second TCP connection")
                            peer.settimeout(5)
                            try:
                                rust = socket.create_connection(("127.0.0.1", upstream_port), timeout=5)
                            except OSError:
                                peer.close()
                                raise
                            pipes = (peer, rust)
                            continue
                        i = pipes.index(source)
                        data = source.recv(65536)
                        if not data:
                            return
                        buf = buffers[i]
                        buf.extend(data)
                        while len(buf) >= 9:
                            magic, kind, length = struct.unpack_from("<4sBI", buf)
                            assert magic == b"XSLD" and length <= 1000128
                            if len(buf) < 9 + length:
                                break
                            frame = bytes(buf[:9 + length])
                            del buf[:9 + length]
                            payload = frame[9:]
                            # The test link must be the only route to the source.
                            # Don't leak its real dial address through peer discovery.
                            if kind in (10, 11):
                                continue
                            if kind == 1:
                                assert len(payload) >= 42
                                frame = struct.pack("<4sBI", b"XSLD", 1, 42) + payload[:40] + b"\0\0"
                            if i == 0 and kind == 4 and witness.arm.is_set():
                                if witness.dropped:
                                    witness.after_drop[payload] += 1
                                else:
                                    witness.before_drop.add(payload)
                            if i == 1 and kind == 5 and witness.arm.is_set() and witness.dropped is None:
                                # Arming happens after both nodes reached the old tip.
                                witness.dropped = payload
                                continue
                            if (i == 1 and kind == 5 and drop_reply and not witness.dropped_reply and
                                    witness.after_drop and payload == witness.dropped):
                                witness.dropped_reply = True
                                continue
                            pipes[1 - i].sendall(frame)
            except (OSError, AssertionError) as error:
                if not stop.is_set():
                    witness.error = error
            finally:
                witness.ended.set()
                for conn in pipes or ():
                    conn.close()

        task = Thread(target=bridge, daemon=True)
        task.start()
        try:
            yield port, witness
        finally:
            stop.set()
            task.join(8)
            assert not task.is_alive()


def main(rust, native, drop_reply=False):
    with tempfile.TemporaryDirectory(prefix="xsl-repair-") as temp:
        work = Path(temp)
        src, reference = work / "source", work / "reference"
        src.mkdir()
        reference.mkdir()
        alice = work / "alice.json"
        own, payee = wallet(rust, alice), wallet(rust, work / "bob.json")
        db, log = work / "native.sqlite3", work / "native.log"
        with node(rust, src, p2p=True) as (port, cookie):
            def cli(*args):
                subprocess.run([rust, *args, "--network", "devnet",
                                "--rpc", f"127.0.0.1:{port}", "--data-dir", str(src)],
                               capture_output=True, check=True, timeout=45)

            cli("mine", "--blocks", "2", "--to", own)
            blocks = [rpc(port, cookie, "get_block", height=i, verbose=True) for i in (1, 2)]
            upstream_port = int(wait_peer(src))
            with gap_link(upstream_port, drop_reply) as (c_link, cw), \
                    gap_link(upstream_port, drop_reply) as (r_link, rw):
                with following(native, db, [c_link], log), \
                        node(rust, reference, peer=f"127.0.0.1:{r_link}") as (ref_port, ref_cookie):
                    wait_tip(db, blocks[-1])
                    wait_until(lambda: rpc(ref_port, ref_cookie, "info")["tip_hash"] == blocks[-1]["hash"])
                    cli("send", "--wallet", str(alice), "--to", payee, "--amount", "0.25",
                        "--coin", "1:0:0")
                    for witness in (cw, rw):
                        witness.arm.set()
                    cli("mine", "--blocks", "1", "--to", own)
                    target = rpc(port, cookie, "get_block", height=3, verbose=True)
                    assert target["tx_count"] == 2
                    blocks.append(target)
                    wait_until(lambda: cw.dropped and rw.dropped)
                    assert cw.dropped == rw.dropped == bytes.fromhex(target["raw_hex"])
                    def caught_up():
                        with sqlite3.connect(db) as conn:
                            tip = conn.execute("SELECT hex(id) FROM active ORDER BY h DESC LIMIT 1").fetchone()
                        return tip == (target["hash"].upper(),)
                    wait_until(caught_up, 75)
                    wait_until(lambda: rpc(ref_port, ref_cookie, "info")["tip_hash"] == target["hash"], 75)
                    block_id = bytes.fromhex(target["hash"])
                    for witness in (cw, rw):
                        assert witness.dials == 1 and not witness.ended.is_set(), witness.error
                        assert block_id not in witness.before_drop  # The dropped frame was unsolicited.
                        assert witness.after_drop[block_id] >= (2 if drop_reply else 1)
                        assert witness.dropped_reply == drop_reply
                    assert log.read_text().count(" connected.") == 1
                    assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)
                    assert disk_utxos(db) == rust_utxo_set(ref_port, ref_cookie, blocks)
    loss = "announcement and first body reply" if drop_reply else "announcement"
    print(f"C and Rust recovered the signed block after losing its {loss}, without redialing.")


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or sys.argv[3:] not in ([], ["--drop-reply"]):
        sys.exit("Usage: python3 tests/p2p/repair_roundtrip.py RUST_NODE C_NODE [--drop-reply]")
    main(*[str(Path(path).resolve(strict=True)) for path in sys.argv[1:3]],
         drop_reply=bool(sys.argv[3:]))
