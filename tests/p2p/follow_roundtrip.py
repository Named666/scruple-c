"""A persistent C node keeps serving committed data through upstream restarts."""
from contextlib import contextmanager
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet, wait_peer


def wait_until(value, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = value()
        if result:
            return result
        time.sleep(.1)
    raise AssertionError("Timed out waiting for node state")


@contextmanager
def following(binary, db, ports, log, extra=()):
    with log.open("w") as stream:
        args = [binary, "devnet", str(db), "127.0.0.1", "0"]
        for port in ports:
            args += ["--sync-peer", f"127.0.0.1:{port}"]
        proc = subprocess.Popen([*args, *extra], stdout=stream, stderr=subprocess.STDOUT)
        try:
            def listen():
                assert proc.poll() is None, log.read_text()
                return re.search(r"on 127\.0\.0\.1:(\d+);", log.read_text())
            yield proc, wait_until(listen, 10).group(1)
        except Exception:
            print(log.read_text(), file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=12)


def wait_tip(db, block):
    def matches():
        with sqlite3.connect(db) as con:
            found = con.execute("SELECT hex(id) FROM active ORDER BY h DESC LIMIT 1").fetchone()
        return found and found[0].lower() == block["hash"]
    wait_until(matches)


def main(rust, binary, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-follow-") as temp:
        work = Path(temp)
        producer = work / "producer"
        producer.mkdir()
        db, log = work / "chain.sqlite3", work / "c-node.log"
        alice, bob = work / "alice.json", work / "bob.json"
        own, payee = wallet(rust, alice), wallet(rust, bob)
        with socket.socket() as unused, socket.socket() as reserved:
            unused.bind(("127.0.0.1", 0))  # Bound but not listening: first peer is unavailable.
            reserved.bind(("127.0.0.1", 0))
            source_peer = reserved.getsockname()[1]
            reserved.close()

            def mine(port, count=1):
                subprocess.run(
                    [rust, "mine", "--blocks", str(count), "--to", own, "--network", "devnet",
                     "--rpc", f"127.0.0.1:{port}", "--data-dir", str(producer)],
                    check=True, timeout=45, capture_output=True,
                )

            # Scope the producer separately so the C process survives its restart.
            with following(binary, db, [unused.getsockname()[1], source_peer], log) as (proc, c_port):
                # Let the first dial finish, then bring the producer online. It is discovered
                # only through the explicit configuration and the real reconnect timer.
                wait_until(lambda: f"port {source_peer} unavailable" in log.read_text(), 10)
                with node(rust, producer, p2p=True, p2p_port=source_peer) as (port, cookie):
                    assert wait_peer(producer) == str(source_peer)
                    mine(port, 3)
                    subprocess.run(
                        [rust, "send", "--wallet", str(alice), "--to", payee, "--amount", "0.25",
                         "--coin", "1:0:0", "--network", "devnet", "--rpc", f"127.0.0.1:{port}",
                         "--data-dir", str(producer)], check=True, timeout=45, capture_output=True,
                    )
                    mine(port)
                    blocks = [rpc(port, cookie, "get_block", height=i, verbose=True)
                              for i in range(1, 5)]
                    assert blocks[-1]["tx_count"] == 2
                    wait_tip(db, blocks[-1])
                    assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)
                # Upstream is down. A new C client still gets the full old tip.
                replica = work / "replica.sqlite3"
                result = subprocess.run([sync, "devnet", str(replica), "127.0.0.1", c_port],
                                        check=True, timeout=30, text=True, capture_output=True)
                assert f"active 4 {blocks[-1]['hash']}" in result.stdout
                assert disk_utxos(replica) == disk_utxos(db)
                with node(rust, producer, p2p=True, p2p_port=source_peer) as (port, cookie):
                    mine(port)
                    blocks.append(rpc(port, cookie, "get_block", height=5, verbose=True))
                    wait_tip(db, blocks[-1])
                    assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)
                consumer = work / "consumer"
                consumer.mkdir()
                with node(rust, consumer, peer=f"127.0.0.1:{c_port}") as (port, cookie):
                    wait_until(lambda: rpc(port, cookie, "info")["tip_hash"] == blocks[-1]["hash"])
                    assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)
                assert proc.poll() is None
    print("Persistent C node: unavailable peer backoff, Rust producer restart, live sync, and exact C/Rust consumer UTXOs.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: python3 tests/p2p/follow_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
