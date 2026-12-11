"""Exercise bounded inbound sessions and the outbound-only HELLO policy."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

from announce_roundtrip import frame, peer_session, ping_pong, receive
from follow_roundtrip import following, wait_until
from rpc_roundtrip import rpc_address
from sync_roundtrip import rpc, wait_peer


def refused(port):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as incoming:
        assert incoming.recv(1) == b""


@contextmanager
def rust_seed(binary, path):
    path.mkdir()
    with (path / "node.log").open("w") as log:
        proc = subprocess.Popen([binary, "node", "--network", "devnet", "--data-dir", str(path),
                                 "--p2p", "127.0.0.1:0", "--rpc", "127.0.0.1:0",
                                 "--no-dns-seeds", "--seed-mode", "--max-inbound", "2"],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            yield wait_peer(path)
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
        with following(binary, db, [], log, ("--max-inbound", "10000")):
            assert "up to 1024 peers" in log.read_text()
        with following(binary, db, [], log, ("--seed-mode",)):
            assert "up to 256 peers" in log.read_text()
        with following(binary, db, [], log, ("--seed-mode", "--max-inbound", "2")) as (_, port):
            rotated(port, tip)
        with rust_seed(rust, work / "reference") as port:
            rotated(port, tip)
    print("Inbound limits, private HELLO, and welcome-at-capacity seed rotation matched Rust.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: inbound_policy_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
