"""DNS peers must wait out the community-peer startup grace on loopback."""
from contextlib import ExitStack
from pathlib import Path
import select
import socket
import sys
import tempfile
import time

from announce_roundtrip import frame, receive
from follow_roundtrip import following, wait_until


def listener(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    sock.settimeout(8)
    return sock


def seed_cooldown(binary):
    with tempfile.TemporaryDirectory(prefix="xsl-seed-cooldown-") as temp, ExitStack() as stack:
        root = Path(temp)
        healthy, no_hello, explicit = [listener(stack) for _ in range(3)]
        for sock in (healthy, no_hello, explicit):
            sock.settimeout(20)
        healthy_port, refused_port, explicit_port = [
            sock.getsockname()[1] for sock in (healthy, no_hello, explicit)]
        log = root / "node.log"
        flags = ("--seed", f"127.0.0.1:{healthy_port}", "--seed", f"127.0.0.1:{refused_port}")
        stack.enter_context(following(binary, root / "chain.sqlite3", [explicit_port], log, flags))

        def accept(sock, send_hello):
            peer = stack.enter_context(sock.accept()[0])
            peer.settimeout(8)
            with peer.makefile("rb") as stream:
                kind, hello = receive(stream)
                assert kind == 1
            if send_hello:
                peer.sendall(frame(1, hello))
            return peer

        ordinary = accept(explicit, True)
        seed = accept(healthy, True)
        refused = accept(no_hello, False)
        refused.close()
        wait_until(lambda: log.read_text().count(" connected.") == 2, 8)
        seed.shutdown(socket.SHUT_RDWR)
        ordinary.shutdown(socket.SHUT_RDWR)
        expected = [
            f"DNS seed 127.0.0.1 port {healthy_port} disconnected; cooling down for 45 seconds.",
            f"Sync peer 127.0.0.1 port {refused_port} unavailable; retrying in 30 seconds.",
            f"Sync peer 127.0.0.1 port {explicit_port} disconnected; retrying in 30 seconds.",
        ]
        wait_until(lambda: all(line in log.read_text() for line in expected), 8)
        assert not select.select([healthy, no_hello, explicit], [], [], 1)[0], log.read_text()
    print("DNS reconnect: clean loss uses a 45-second cooldown; rejected and explicit peers keep their usual paths.")


def main(binary):
    with tempfile.TemporaryDirectory(prefix="xsl-seed-grace-") as temp, ExitStack() as stack:
        root = Path(temp)

        def start(name, send_hello):
            community = [listener(stack) for _ in range(4)]
            seed = listener(stack)
            log = root / (name + ".log")
            begun = time.monotonic()
            stack.enter_context(following(binary, root / (name + ".sqlite3"),
                                          [sock.getsockname()[1] for sock in community], log,
                                          ("--seed", f"127.0.0.1:{seed.getsockname()[1]}")))
            for sock in community:
                peer = stack.enter_context(sock.accept()[0])
                peer.settimeout(8)
                with peer.makefile("rb") as stream:
                    kind, hello = receive(stream)
                    assert kind == 1
                if send_hello:
                    peer.sendall(frame(1, hello))
            if send_hello:
                wait_until(lambda: log.read_text().count(" connected.") == 4, 8)
            return seed, begun

        covered, _ = start("covered", True)
        fallback, begun = start("fallback", False)
        ready, _, _ = select.select([covered, fallback], [], [], 18)
        assert ready == [fallback], "Expected DNS bootstrap only for peers that never sent HELLO"
        assert time.monotonic() - begun >= 11.8, "DNS dial did not respect twelve-second grace"
        stack.enter_context(fallback.accept()[0])
        assert not select.select([covered], [], [], 1)[0]
    print("DNS startup: four HELLO peers suppress bootstrap; four TCP-only peers do not.")
    seed_cooldown(binary)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: seed_startup_roundtrip.py C_NODE")
    main(str(Path(sys.argv[1]).resolve(strict=True)))
