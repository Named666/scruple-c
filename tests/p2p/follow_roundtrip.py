"""A persistent C node keeps serving committed data through upstream restarts."""
from contextlib import contextmanager
from pathlib import Path
import re
import socket
import sqlite3
import struct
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
def following(binary, db, ports, log, extra=(), network="devnet", bind="127.0.0.1", named=False):
    with log.open("w") as stream:
        if named:
            assert db.name == "chain.sqlite3"
            endpoint = f"[{bind}]:0" if ":" in bind else f"{bind}:0"
            args = [binary, "node", "--network", network, "--data-dir", str(db.parent),
                    "--p2p", endpoint, "--rpc", "127.0.0.1:0"]
        else:
            args = [binary, network, str(db), bind, "0"]
        for port in ports:
            args += ["--peer" if named else "--sync-peer", f"localhost:{port}"]
        proc = subprocess.Popen([*args, *extra], stdout=stream, stderr=subprocess.STDOUT)
        try:
            def listen():
                assert proc.poll() is None, log.read_text()
                return re.search(rf"on {re.escape(bind)}:(\d+);", log.read_text())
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


def peer_discovery(rust, binary, work):
    """A Rust peer's peer list causes C to open a second persistent session."""
    target_dir, introducer_dir = work / "discovery-target", work / "discovery-hub"
    target_dir.mkdir()
    introducer_dir.mkdir()
    with node(rust, target_dir, p2p=True) as (target_rpc, target_cookie):
        target_peer = wait_peer(target_dir)
        with node(rust, introducer_dir, p2p=True,
                  peer=f"127.0.0.1:{target_peer}") as (hub_rpc, hub_cookie):
            hub_peer = wait_peer(introducer_dir)
            wait_until(lambda: len(rpc(target_rpc, target_cookie, "peers")) >= 1)
            db, log = work / "discovery.sqlite3", work / "discovery-c.log"
            with following(binary, db, [hub_peer], log) as (proc, _):
                wait_until(lambda: f"port {target_peer} connected." in log.read_text())
                wait_until(lambda: len(rpc(target_rpc, target_cookie, "peers")) >= 2)
                hub_sessions = rpc(hub_rpc, hub_cookie, "peers")
                assert any(peer["direction"] == "outbound" for peer in hub_sessions)
                assert proc.poll() is None
            restart_log = work / "discovery-restart.log"
            with following(binary, db, [], restart_log):
                wait_until(lambda: f"port {target_peer} connected." in restart_log.read_text())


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
            with following(binary, db, [unused.getsockname()[1], source_peer], log,
                        extra=("--external-addr", "127.0.0.1:28333")) as (proc, c_port):
                # The Rust-compatible HELLO carries the operator-configured reachable address.
                with socket.create_connection(("127.0.0.1", int(c_port)), timeout=5) as witness:
                    header = bytearray()
                    while len(header) < 9:
                        part = witness.recv(9 - len(header))
                        assert part, "C node closed before HELLO"
                        header.extend(part)
                    magic, kind, size = struct.unpack("<4sBI", header)
                    payload = bytearray()
                    while len(payload) < size:
                        part = witness.recv(size - len(payload))
                        assert part, "C node truncated HELLO"
                        payload.extend(part)
                    assert magic == b"XSLD" and kind == 1
                    assert bytes(payload[42:]) == b"127.0.0.1:28333"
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
                    def sole_inbound():
                        sessions = rpc(port, cookie, "peers")
                        assert len(sessions) == 1 and sessions[0]["direction"] == "inbound"
                        return sessions[0]["id"], sessions[0]["addr"]

                    original = sole_inbound()
                    time.sleep(6)  # Longer than the old five-second redial interval.
                    assert sole_inbound() == original
                    sink = work / "sink"
                    sink.mkdir()
                    with node(rust, sink, peer=f"127.0.0.1:{c_port}") as (sink_port, sink_cookie):
                        wait_until(lambda: rpc(sink_port, sink_cookie, "info")["tip_hash"] ==
                                   blocks[-1]["hash"])
                        subprocess.run(
                            [rust, "send", "--wallet", str(alice), "--to", payee,
                             "--amount", "0.25", "--coin", "2:0:0", "--network", "devnet",
                             "--rpc", f"127.0.0.1:{port}", "--data-dir", str(producer)],
                            check=True, timeout=45, capture_output=True,
                        )
                        txs = rpc(port, cookie, "mempool")["txs"]
                        assert len(txs) == 1
                        txid = txs[0]["txid"]
                        wait_until(lambda: any(tx["txid"] == txid for tx in
                                               rpc(sink_port, sink_cookie, "mempool")["txs"]))
                        assert sole_inbound() == original
                        mine(port)
                        blocks.append(rpc(port, cookie, "get_block", height=5, verbose=True))
                        assert blocks[-1]["tx_count"] == 2
                        wait_tip(db, blocks[-1])
                        assert sole_inbound() == original
                        assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)
                    assert log.read_text().count(f"port {source_peer} connected.") == 1
                # Upstream is down. A new C client still gets the full old tip.
                replica = work / "replica.sqlite3"
                result = subprocess.run([sync, "devnet", str(replica), "127.0.0.1", c_port],
                                        check=True, timeout=30, text=True, capture_output=True)
                assert f"active 5 {blocks[-1]['hash']}" in result.stdout
                assert disk_utxos(replica) == disk_utxos(db)
                with node(rust, producer, p2p=True, p2p_port=source_peer) as (port, cookie):
                    mine(port)
                    blocks.append(rpc(port, cookie, "get_block", height=6, verbose=True))
                    wait_tip(db, blocks[-1])
                    assert log.read_text().count(f"port {source_peer} connected.") == 2
                    assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)
                    staged_db = work / "headers-only.sqlite3"
                    staged = subprocess.run([sync, "devnet", str(staged_db), "127.0.0.1",
                                             str(source_peer), "0"], check=True,
                                            capture_output=True, text=True, timeout=30)
                    assert f"best 6 {blocks[-1]['hash']}" in staged.stdout
                    assert not disk_utxos(staged_db)
                    with following(binary, staged_db, [source_peer], work / "resumed.log"):
                        wait_tip(staged_db, blocks[-1])
                        assert disk_utxos(staged_db) == disk_utxos(db)
                consumer = work / "consumer"
                consumer.mkdir()
                with node(rust, consumer, peer=f"127.0.0.1:{c_port}") as (port, cookie):
                    wait_until(lambda: rpc(port, cookie, "info")["tip_hash"] == blocks[-1]["hash"])
                    assert disk_utxos(db) == rust_utxo_set(port, cookie, blocks)
                assert proc.poll() is None
        peer_discovery(rust, binary, work)
    print("Persistent C node: one outbound session for catch-up and signed live relay, Rust producer restart, headers-only resume, and exact C/Rust consumer UTXOs.")
    # Also exercise the native daemon's locally mined announcements through
    # its normal CLI and compare the resulting active chain with Rust.
    subprocess.run([sys.executable, str(Path(__file__).with_name("daemon_mining_roundtrip.py")),
                    rust, binary, sync], check=True, timeout=90)

    subprocess.run([sys.executable, str(Path(__file__).with_name("rpc_roundtrip.py")),
                    rust, binary, sync], check=True, timeout=90)
    subprocess.run([sys.executable, str(Path(__file__).with_name("block_rpc_roundtrip.py")),
                    rust, binary, sync], check=True, timeout=120)
    subprocess.run([sys.executable, str(Path(__file__).with_name("submit_rpc_roundtrip.py")),
                    rust, binary, sync], check=True, timeout=180)
    subprocess.run([sys.executable, str(Path(__file__).with_name("reorg_mempool_roundtrip.py")),
                    rust, binary, sync], check=True, timeout=180)
    subprocess.run([sys.executable, str(Path(__file__).with_name("submit_block_rpc_roundtrip.py")),
                    rust, binary], check=True, timeout=180)
    subprocess.run([sys.executable, str(Path(__file__).with_name("template_rpc_roundtrip.py")),
                    rust, binary], check=True, timeout=180)
    subprocess.run([sys.executable, str(Path(__file__).with_name("wallet_rpc_roundtrip.py")),
                    rust, binary], check=True, timeout=200)
    subprocess.run([sys.executable, str(Path(__file__).with_name("sync_mining_rpc_roundtrip.py")),
                    rust, binary], check=True, timeout=180)
    subprocess.run([sys.executable, str(Path(__file__).with_name("bump_rpc_roundtrip.py")),
                    rust, binary, sync], check=True, timeout=180)
    subprocess.run([sys.executable, str(Path(__file__).with_name("dsproof_roundtrip.py")),
                    rust, binary, sync], check=True, timeout=240)
    subprocess.run([sys.executable, str(Path(__file__).with_name("peer_rpc_roundtrip.py")),
                    rust, binary], check=True, timeout=90)
    subprocess.run([sys.executable, str(Path(__file__).with_name("peer_policy_roundtrip.py")),
                    rust, binary], check=True, timeout=90)
    subprocess.run([sys.executable, str(Path(__file__).with_name("inbound_policy_roundtrip.py")),
                    binary, rust], check=True, timeout=90)
    subprocess.run([sys.executable, str(Path(__file__).with_name("feeler_roundtrip.py")),
                    binary, rust], check=True, timeout=90)
    subprocess.run([sys.executable, str(Path(__file__).with_name("named_node_roundtrip.py")),
                    binary, rust], check=True, timeout=165)
    subprocess.run([sys.executable, str(Path(__file__).with_name("static_rpc_token_roundtrip.py")),
                    binary, rust], check=True, timeout=90)
    subprocess.run([sys.executable, str(Path(__file__).with_name("rpc_cookie_mirror_roundtrip.py")),
                    binary, rust], check=True, timeout=90)
    oracle = Path(rust).with_name("examples") / "c_parity_oracle"
    if oracle.is_file():
        subprocess.run([sys.executable, str(Path(__file__).with_name("scoped_bump_alert_roundtrip.py")),
                        rust, binary, sync, str(oracle)], check=True, timeout=200)
    subprocess.run([sys.executable, str(Path(__file__).with_name("daemon_testnet_roundtrip.py")),
                    rust, binary], check=True, timeout=1850)



if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: python3 tests/p2p/follow_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
