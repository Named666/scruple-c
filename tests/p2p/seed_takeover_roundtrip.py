"""On isolated devnet, replace one of eight seed slots after a Rust reachability proof."""
from contextlib import ExitStack
from pathlib import Path
import struct
import sys
import tempfile
from threading import Event, Thread

from announce_roundtrip import frame, peer_session, ping_pong
from follow_roundtrip import following, wait_until
from rpc_roundtrip import rpc_address
from seed_startup_roundtrip import listener
from sync_roundtrip import node, rpc, wait_peer


def main(binary, rust):
    with tempfile.TemporaryDirectory(prefix="xsl-verified-seed-") as temp, ExitStack() as stack:
        root = Path(temp)
        rdir = root / "rust"
        rdir.mkdir()
        stack.enter_context(node(rust, rdir, p2p=True))
        rust_port = wait_peer(rdir)
        seeds = [listener(stack) for _ in range(8)]
        ports = [s.getsockname()[1] for s in seeds]
        log = root / "native.log"
        args = ["--rpc", "127.0.0.1:0", "--no-dns-seeds"]
        for port in ports:
            args += ["--seed", f"127.0.0.1:{port}"]
        failed = []
        closing = Event()
        threads = []

        def serve(peer):
            try:
                with peer.makefile("rb") as stream:
                    while header := stream.read(9):
                        assert len(header) == 9
                        magic, kind, n = struct.unpack("<4sBI", header)
                        assert magic == b"XSLD" and n < 1000128
                        body = stream.read(n)
                        if kind == 1:
                            peer.sendall(frame(1, body[:40] + b"\0\0"))
                        elif kind == 2:
                            peer.sendall(frame(3, b"\0\0"))
                        elif kind == 8:
                            peer.sendall(frame(9, body))
                        elif kind == 10:
                            peer.sendall(frame(11, b"\0\0"))
            except OSError as error:
                if not closing.is_set():
                    failed.append(error)
            except Exception as error:
                failed.append(error)

        with following(binary, root / "chain.sqlite3", [], log, args) as (_, p2p):
            try:
                for sock in seeds:
                    sock.settimeout(10)
                    peer = stack.enter_context(sock.accept()[0])
                    peer.settimeout(45)
                    t = Thread(target=serve, args=(peer,), daemon=True)
                    threads.append(t)
                    t.start()
                wait_until(lambda: log.read_text().count(" connected.") == 8, 10)
                port, cookie = rpc_address(log), (root / ".cookie").read_text().strip()
                tip = bytes.fromhex(rpc(port, cookie, "info")["tip_hash"])

                def hello(peer, address):
                    msg = address.encode()
                    peer.sendall(frame(1, struct.pack("<Q32sH", 0, tip, len(msg)) + msg))

                # Ordinary address gossip cannot claim a full seed slot.
                with peer_session(p2p) as (peer, stream):
                    hello(peer, "")
                    ping_pong(peer, stream)
                    target = f"127.0.0.1:{rust_port}".encode()
                    peer.sendall(frame(11, struct.pack("<HH", 1, len(target)) + target))
                    wait_until(lambda: target.decode() in rpc(port, cookie, "info")["peers"])

                # A wrong-network first frame is not a proof either.
                wrong = listener(stack)
                wrong.settimeout(10)
                wrong_port = wrong.getsockname()[1]
                with peer_session(p2p) as (peer, stream):
                    hello(peer, f"0.0.0.0:{wrong_port}")
                    ping_pong(peer, stream)
                    with wrong.accept()[0] as conn:
                        conn.sendall(b"XSLT" + frame(1, struct.pack("<Q32sH", 0, tip, 0))[4:])
                        conn.settimeout(5)
                        try:
                            assert conn.recv(1) == b""
                        except ConnectionResetError:
                            pass
                assert "Scheduled verified peer " not in log.read_text()
                assert "Released DNS seed " not in log.read_text()

                with peer_session(p2p) as (peer, stream):
                    hello(peer, f"0.0.0.0:{rust_port}")
                    ping_pong(peer, stream)
                    wait_until(lambda: f"port {rust_port} connected." in log.read_text(), 40)
                    current = log.read_text()
                    assert current.count("Released DNS seed ") == 1
                    assert f"Scheduled verified peer 127.0.0.1 port {rust_port}" in current
                    assert current.count(" connected.") == 9
            finally:
                closing.set()
        for t in threads:
            t.join(timeout=2)
        assert not failed, failed
    print("Full seed bootstrap accepted one verified Rust peer; gossip and wrong-network proofs did not evict.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: seed_takeover_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(arg).resolve(strict=True)) for arg in sys.argv[1:]))
