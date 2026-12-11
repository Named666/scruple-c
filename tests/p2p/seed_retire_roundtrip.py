"""On loopback, a caught-up node retires a DNS seed and reuses its full slot."""
from contextlib import ExitStack
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
from threading import Event, Thread

from announce_roundtrip import frame
from follow_roundtrip import following, wait_until
from peer_rpc_roundtrip import rpc_address
from seed_startup_roundtrip import listener
from sync_roundtrip import node, rpc


def main(binary, rust=None):
    with tempfile.TemporaryDirectory(prefix="xsl-seed-retire-") as temp, ExitStack() as stack:
        root = Path(temp)
        block, block_id = None, None
        if rust:
            data = root / "rust"
            data.mkdir()
            with node(rust, data) as (p, key):
                subprocess.run([rust, "mine", "--blocks", "1", "--threads", "2",
                                "--to", "xsl1:" + "42" * 32, "--network", "devnet",
                                "--rpc", f"127.0.0.1:{p}", "--data-dir", str(data)],
                               check=True, capture_output=True, timeout=90)
                found = rpc(p, key, "get_block", height=1, verbose=True)
                block, block_id = bytes.fromhex(found["raw_hex"]), found["hash"]
        community = [listener(stack) for _ in range(4)]
        seeds = [listener(stack) for _ in range(4)]
        replacement = listener(stack)
        log = root / "node.log"
        options = ["--rpc", "127.0.0.1:0"]
        for seed in seeds:
            options.extend(("--seed", f"127.0.0.1:{seed.getsockname()[1]}"))
        connect_late = Event()
        errors = []
        threads = []
        wanted_close = Event()
        body_requested, allow_body = Event(), Event()

        def handle(peer, allow_hello, supply_body):
            try:
                with peer.makefile("rb") as stream:
                    first = stream.read(9)
                    assert len(first) == 9
                    magic, kind, n = struct.unpack("<4sBI", first)
                    assert magic == b"XSLD" and kind == 1
                    hello = stream.read(n)
                    assert allow_hello.wait(18)
                    peer.sendall(frame(1, hello))
                    headers_requests = 0
                    while head := stream.read(9):
                        magic, kind, n = struct.unpack("<4sBI", head)
                        assert magic == b"XSLD" and n <= 1000128
                        payload = stream.read(n)
                        if kind == 2:
                            headers_requests += 1
                            headers = (b"\x01\x00" + block[:85]
                                       if supply_body and headers_requests == 2 else b"\0\0")
                            peer.sendall(frame(3, headers))
                        elif kind == 4:
                            assert supply_body and payload.hex() == block_id
                            body_requested.set()
                            assert allow_body.wait(14)
                            peer.sendall(frame(5, block))
                        elif kind == 8:
                            peer.sendall(frame(9, payload))
                        elif kind == 10:
                            peer.sendall(frame(11, b"\0\0"))
            except OSError as exc:
                if not wanted_close.is_set():
                    errors.append(exc)
            except Exception as exc:
                errors.append(exc)

        def accept(sock, gate, supply_body=False):
            peer = stack.enter_context(sock.accept()[0])
            peer.settimeout(50)
            thread = Thread(target=handle, args=(peer, gate, supply_body), daemon=True)
            threads.append(thread)
            thread.start()

        ready = Event()
        ready.set()
        for seed in seeds:
            seed.settimeout(20)
        with following(binary, root / "chain.sqlite3", [s.getsockname()[1] for s in community],
                       log, options):
            try:
                for i, s in enumerate(community):
                    accept(s, ready if i < 3 else connect_late)
                for i, s in enumerate(seeds):
                    accept(s, ready, supply_body=bool(block and i == 0))
                port, token = rpc_address(log), (root / ".cookie").read_text().strip()
                wait_until(lambda: log.read_text().count(" connected.") == 7, 8)
                connect_late.set()
                wait_until(lambda: log.read_text().count(" connected.") == 8, 8)
                if block:
                    assert body_requested.wait(25), "C never requested the verified body"
                    info = rpc(port, token, "info")
                    assert info["height"] == 0 and info["header_height"] == 1
                    # Cross the seed's 20-second age with a truly solicited body still pending.
                    time.sleep(7)
                    assert "Released DNS seed " not in log.read_text()
                    allow_body.set()
                    wait_until(lambda: rpc(port, token, "info")["tip_hash"] == block_id, 10)
                retired = wait_until(lambda: [line for line in log.read_text().splitlines()
                                              if line.startswith("Released DNS seed ")], 31)
                assert len(retired) == 1, retired
                endpoint = f"127.0.0.1:{replacement.getsockname()[1]}"
                assert rpc(port, token, "add_peer", peer=endpoint) == {"added": True, "peer": endpoint}
                accept(replacement, ready)
                wait_until(lambda: f"port {replacement.getsockname()[1]} connected." in log.read_text(), 8)
            finally:
                wanted_close.set()
                connect_late.set()
                allow_body.set()
        for t in threads:
            t.join(timeout=2)
        assert not errors, errors
    print("A full outbound set reclaimed one DNS slot for a new community peer.")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: seed_retire_roundtrip.py C_NODE [RUST_NODE]")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
