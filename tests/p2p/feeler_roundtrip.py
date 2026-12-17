"""Verify wildcard reachability without dialing any non-loopback address."""
from contextlib import ExitStack
from pathlib import Path
import select
import socket
import struct
import sys
import tempfile

from announce_roundtrip import frame, peer_session, ping_pong
from follow_roundtrip import following, wait_until
from rpc_roundtrip import rpc_address
from seed_startup_roundtrip import listener
from sync_roundtrip import node, rpc, wait_peer


def main(binary, rust):
    with tempfile.TemporaryDirectory(prefix="xsl-feeler-") as temp, ExitStack() as stack:
        root = Path(temp)
        ref = root / "rust"
        ref.mkdir()
        rust_rpc, rust_token = stack.enter_context(node(rust, ref, p2p=True))
        rust_port = wait_peer(ref)
        log = root / "node.log"
        _, p2p = stack.enter_context(following(binary, root / "chain.sqlite3", [], log,
                                               ("--rpc", "127.0.0.1:0")))
        port, token = rpc_address(log), (root / ".cookie").read_text().strip()
        tip = bytes.fromhex(rpc(port, token, "info")["tip_hash"])

        def auto_hello(peer, stream, addr):
            remote = "127.0.0.1:" + str(peer.getsockname()[1])
            session = wait_until(lambda: next((r["id"] for r in rpc(port, token, "peers")
                                               if r["addr"] == remote), None))
            addr = addr.encode("ascii")
            peer.sendall(frame(1, struct.pack("<Q32sH", 0, tip, len(addr)) + addr))
            ping_pong(peer, stream)
            return session

        def advertised(session):
            rows = rpc(port, token, "peers")
            return next((row["advertised_addr"] for row in rows if row["id"] == session), None)

        with peer_session(p2p) as (p, w):
            remote = auto_hello(p, w, f"0.0.0.0:{rust_port}")
            expected = f"127.0.0.1:{rust_port}"
            wait_until(lambda: advertised(remote) == expected, 8)
            wait_until(lambda: expected in rpc(port, token, "info")["peers"])

        with peer_session(rust_port) as (p, w):
            raw = f"0.0.0.0:{p2p}".encode("ascii")
            p.sendall(frame(1, struct.pack("<Q32sH", 0, tip, len(raw)) + raw))
            ping_pong(p, w)
            wait_until(lambda: any(row["advertised_addr"] == f"127.0.0.1:{p2p}"
                                   for row in rpc(rust_rpc, rust_token, "peers")), 8)

        with peer_session(p2p) as (p, w), ExitStack() as test:
            wrong = listener(test)
            dest = wrong.getsockname()[1]
            remote = auto_hello(p, w, f"[::]:{dest}")
            probe = test.enter_context(wrong.accept()[0])
            probe.sendall(b"XSLT" + frame(1, struct.pack("<Q32sH", 0, tip, 0))[4:])
            probe.settimeout(5)
            try:
                assert probe.recv(1) == b"", "a feeler must not send a handshake, even on wrong network"
            except ConnectionResetError:
                pass  # The receiver may close with the wrong-network body unread.
            assert advertised(remote) is None
            assert f"127.0.0.1:{dest}" not in rpc(port, token, "info")["peers"]

        with ExitStack() as test:
            late = listener(test)
            dest = late.getsockname()[1]
            with peer_session(p2p) as (p, w):
                remote = auto_hello(p, w, f"0.0.0.0:{dest}")
                probe = test.enter_context(late.accept()[0])
            wait_until(lambda: all(row["id"] != remote for row in rpc(port, token, "peers")))
            probe.sendall(frame(1, struct.pack("<Q32sH", 0, tip, 0)))
            probe.settimeout(5)
            assert probe.recv(1) == b""
            assert f"127.0.0.1:{dest}" not in rpc(port, token, "info")["peers"]

        with ExitStack() as test:
            destination = listener(test)
            dest = destination.getsockname()[1]
            for addr in (f"example.invalid:{dest}", f"[0.0.0.0]:{dest}", f"0.0.0.0:{p2p}"):
                with peer_session(p2p) as (p, w):
                    remote = auto_hello(p, w, addr)
                    assert advertised(remote) is None
                    assert not select.select([destination], [], [], .2)[0]
                    [current] = rpc(port, token, "peers")
                    assert current["id"] == remote
                wait_until(lambda: not rpc(port, token, "peers"))
    print("Wildcard feeler verified a Rust listener; wrong-network, stale, invalid and self cases stayed unlisted.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: feeler_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
