"""A quiet seed frees an old, served inbound slot without a new arrival."""
from contextlib import ExitStack
from pathlib import Path
import struct
import sys
import tempfile
import time
from threading import Event, Thread

from announce_roundtrip import frame, peer_session, receive
from follow_roundtrip import following, wait_until
from inbound_policy_roundtrip import rust_seed
from rpc_roundtrip import rpc_address
from seed_startup_roundtrip import listener
from sync_roundtrip import rpc


def main(binary, rust):
    with tempfile.TemporaryDirectory(prefix="xsl-proactive-seed-") as temp, ExitStack() as stack:
        root = Path(temp)
        stopping = Event()
        errors, threads = [], []
        tip = None

        def serve(peer, endpoint):
            try:
                with peer.makefile("rb") as wire:
                    kind, hello = receive(wire)
                    assert kind == 1
                    addr = endpoint.encode()
                    peer.sendall(frame(1, hello[:40] + struct.pack("<H", len(addr)) + addr))
                    while header := wire.read(9):
                        magic, kind, length = struct.unpack("<4sBI", header)
                        assert magic == b"XSLD" and length <= 1000128
                        data = wire.read(length)
                        if kind == 2:
                            peer.sendall(frame(3, b"\0\0"))
                        elif kind == 8:
                            peer.sendall(frame(9, data))
                        elif kind == 10:
                            peer.sendall(frame(11, b"\0\0"))
            except (OSError, ValueError) as exc:
                if not stopping.is_set():
                    errors.append(exc)
            except Exception as exc:
                errors.append(exc)

        def start_servers(count=4):
            return [listener(stack) for _ in range(count)]

        def attach_servers(servers):
            for s in servers:
                endpoint = f"127.0.0.1:{s.getsockname()[1]}"
                c = stack.enter_context(s.accept()[0])
                c.settimeout(65)
                t = Thread(target=serve, args=(c, endpoint), daemon=True)
                threads.append(t)
                t.start()

        flags = ("--rpc", "127.0.0.1:0", "--seed-mode", "--max-inbound", "6")
        c_servers, rust_servers = start_servers(), start_servers()
        log = root / "c.log"
        _, cp = stack.enter_context(following(binary, root / "chain.sqlite3",
                                              [s.getsockname()[1] for s in c_servers], log, flags))
        attach_servers(c_servers)
        rust_flags = []
        for s in rust_servers:
            rust_flags.extend(("--peer", f"127.0.0.1:{s.getsockname()[1]}"))
        rp = stack.enter_context(rust_seed(rust, root / "rust", *rust_flags, limit=6))
        attach_servers(rust_servers)
        sparse_servers = start_servers(3)
        sparse_log = root / "sparse.log"
        _, sparse = stack.enter_context(following(binary, root / "sparse.sqlite3",
                                                 [s.getsockname()[1] for s in sparse_servers],
                                                 sparse_log, ("--seed-mode", "--max-inbound", "6")))
        attach_servers(sparse_servers)
        rpc_port, token = rpc_address(log), (root / ".cookie").read_text().strip()
        tip = rpc(rpc_port, token, "info")["tip_hash"]
        wait_until(lambda: log.read_text().count(" connected.") == 4, 10)

        def wait_frame(peer, wire, expected):
            for _ in range(16):
                prefix = wire.read(9)
                if not prefix:
                    assert expected is None, "Seed disconnected a peer that must remain"
                    return None
                magic, kind, size = struct.unpack("<4sBI", prefix)
                assert magic == b"XSLD" and size <= 1000128
                body = wire.read(size)
                if kind == expected:
                    return body
                if kind == 8:
                    peer.sendall(frame(9, body))
                elif kind == 2:
                    peer.sendall(frame(3, b"\0\0"))
                elif kind == 10:
                    peer.sendall(frame(11, b"\0\0"))
                else:
                    raise AssertionError((kind, expected))
            raise AssertionError(f"No frame of kind {expected}")

        def get_peers(peer, wire):
            peer.sendall(frame(10, b""))
            return wait_frame(peer, wire, 11)

        def ping_pong(peer, wire):
            peer.sendall(frame(8, b"12345678"))
            assert wait_frame(peer, wire, 9) == b"12345678"

        def group(port, endpoints):
            clients = []
            for i in range(4):
                peer, wire = stack.enter_context(peer_session(port, tip))
                if i < 3:
                    expect = [f"127.0.0.1:{s.getsockname()[1]}".encode() for s in endpoints]
                    payload = get_peers(peer, wire)
                    assert all(ep in payload for ep in expect), payload
                clients.append((peer, wire))
                time.sleep(.12)
            return clients

        try:
            # One list request per peer; only the first group comes from the C node.
            groups = [group(cp, c_servers), group(rp, rust_servers)]
            sparse_group = group(sparse, sparse_servers)
            time.sleep(20)
            for group_clients in (*groups, sparse_group):
                for peer, wire in group_clients:
                    ping_pong(peer, wire)
            time.sleep(20)
            for group_clients in groups:
                for i, (peer, wire) in enumerate(group_clients):
                    ping_pong(peer, wire)
                    if i == 2:
                        peer.sendall(frame(2, struct.pack("<H32s", 1, bytes.fromhex(tip))))
                        assert wait_frame(peer, wire, 3) == b"\0\0"
            for peer, wire in sparse_group:
                ping_pong(peer, wire)
            for group_clients in groups:
                oldest, oldest_wire = group_clients[0]
                oldest.settimeout(15)
                assert wait_frame(oldest, oldest_wire, None) is None
                for peer, wire in group_clients[1:]:
                    ping_pong(peer, wire)
            for peer, wire in sparse_group:
                ping_pong(peer, wire)
        finally:
            stopping.set()
        assert not errors, errors
    print("C and Rust proactively released the oldest served seed peer without a new arrival; sync and other clients survived.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: seed_proactive_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
