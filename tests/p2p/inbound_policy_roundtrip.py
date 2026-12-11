"""Exercise bounded inbound sessions and the outbound-only HELLO policy."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile

from announce_roundtrip import frame, peer_session, ping_pong, receive
from follow_roundtrip import following, wait_until
from rpc_roundtrip import rpc_address
from sync_roundtrip import rpc


def refused(port):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as incoming:
        assert incoming.recv(1) == b""


@contextmanager
def rust_seed(binary, path, *extra, bind="127.0.0.1", limit=2):
    path.mkdir()
    literal = f"[{bind}]" if ":" in bind else bind
    path_log = path / "node.log"
    with path_log.open("w") as log:
        proc = subprocess.Popen([binary, "node", "--network", "devnet", "--data-dir", str(path),
                                 "--p2p", f"{literal}:0", "--rpc", "127.0.0.1:0",
                                 "--no-dns-seeds", "--seed-mode", "--max-inbound", str(limit), *extra],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            yield wait_until(lambda: re.search(rf"listening on {re.escape(literal)}:(\d+)", path_log.read_text()), 10).group(1)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)


def rotated(port, tip):
    with peer_session(port, tip) as (kept, kept_wire), peer_session(port, tip) as (served, served_wire):
        kept.sendall(frame(2, struct.pack("<H32s", 1, bytes.fromhex(tip))))
        assert receive(kept_wire) == (3, b"\x00\x00")
        served.sendall(frame(10, b""))
        assert receive(served_wire)[0] == 11
        with peer_session(port, tip) as (new, new_wire):
            assert served_wire.read(1) == b""
            ping_pong(kept, kept_wire)
            ping_pong(new, new_wire)


def hello_addr(port, target="127.0.0.1"):
    with socket.create_connection((target, int(port)), timeout=5) as peer, \
            peer.makefile("rb") as wire:
        kind, payload = receive(wire)
        assert kind == 1 and len(payload) >= 42
        count = struct.unpack_from("<H", payload, 40)[0]
        assert len(payload) == 42 + count
        return payload[42:].decode("ascii")


def main(binary, rust):
    with tempfile.TemporaryDirectory(prefix="xsl-inbound-") as directory:
        work = Path(directory)
        db, log = work / "chain.sqlite3", work / "node.log"
        options = ("--rpc", "127.0.0.1:0")
        with following(binary, db, [], log, (*options, "--max-inbound", "30")) as (_, port):
            rp, token = rpc_address(log), (work / ".cookie").read_text().strip()
            tip = rpc(rp, token, "info")["tip_hash"]
            with ExitStack() as clients:
                for _ in range(30):
                    clients.enter_context(peer_session(port))
                rows = rpc(rp, token, "peers")
                assert len(rows) == 30 and all(row["direction"] == "inbound" for row in rows)
                assert "up to 30 peers" in log.read_text()
                refused(port)
            wait_until(lambda: not rpc(rp, token, "peers"))
            with peer_session(port):
                assert len(rpc(rp, token, "peers")) == 1

        with socket.socket() as target:
            target.bind(("127.0.0.1", 0))
            target.listen(1)
            target.settimeout(5)
            for flags in (("--no-listen", "--max-inbound", "3"), ("--max-inbound", "0")):
                with following(binary, db, [target.getsockname()[1]], log,
                               (*flags, "--external-addr", "127.0.0.1:39123")) as (_, port):
                    connection, _ = target.accept()
                    with connection, connection.makefile("rb") as wire:
                        kind, hello = receive(wire)
                        assert kind == 1 and len(hello) == 42 and struct.unpack("<H", hello[-2:])[0] == 0
                    assert "up to 0 peers" in log.read_text()
                    refused(port)
        binds = [("127.0.0.1", "127.0.0.1"), ("0.0.0.0", "127.0.0.1")]
        try:
            with socket.socket(socket.AF_INET6) as check:
                check.bind(("::1", 0))
            binds.append(("::1", "::1"))
        except OSError:
            pass
        for i, (bind, target) in enumerate(binds):
            literal = f"[{bind}]" if ":" in bind else bind
            with rust_seed(rust, work / f"hello-default-{i}", bind=bind) as rp, \
                    following(binary, db, [], log, options, bind=bind) as (_, cp):
                assert hello_addr(rp, target) == f"{literal}:{rp}"
                address = hello_addr(cp, target)
                assert address == f"{literal}:{cp}"
                if i == 0:
                    # A remote echo of our own newly announced endpoint must
                    # not turn it into a persistent peer on the next startup.
                    with peer_session(cp, tip) as (peer, wire):
                        raw = address.encode()
                        peer.sendall(frame(11, struct.pack("<HH", 1, len(raw)) + raw))
                        ping_pong(peer, wire)
                    rpc_port, cookie = rpc_address(log), (work / ".cookie").read_text().strip()
                    assert address not in rpc(rpc_port, cookie, "info")["peers"]
        external = "127.0.0.1:39123"
        with rust_seed(rust, work / "hello-external", "--external-addr", external) as rp, \
                following(binary, db, [], log, ("--external-addr", external)) as (_, cp):
            assert hello_addr(cp) == hello_addr(rp) == external
        with socket.socket() as target:
            target.bind(("127.0.0.1", 0))
            target.listen(1)
            target.settimeout(5)
            with following(binary, db, [target.getsockname()[1]], log) as (_, cp):
                conn, _ = target.accept()
                with conn, conn.makefile("rb") as wire:
                    assert receive(wire) == (1, struct.pack("<Q32sH", 0, bytes.fromhex(tip),
                                                           len(f"127.0.0.1:{cp}")) +
                                                f"127.0.0.1:{cp}".encode())
        with following(binary, db, [], log, ("--max-inbound", "10000")):
            assert "up to 1024 peers" in log.read_text()
        with following(binary, db, [], log, ("--seed-mode",)):
            assert "up to 256 peers" in log.read_text()
        with following(binary, db, [], log, ("--seed-mode", "--max-inbound", "2")) as (_, port):
            rotated(port, tip)
        with rust_seed(rust, work / "reference") as port:
            rotated(port, tip)
    print("Default and override HELLO, private mode, inbound limits, and seed rotation matched Rust.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: inbound_policy_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
