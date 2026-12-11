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


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: seed_startup_roundtrip.py C_NODE")
    main(str(Path(sys.argv[1]).resolve(strict=True)))
