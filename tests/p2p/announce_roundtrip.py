"""Relay live signed devnet blocks from Rust through an inbound-only C node."""
from contextlib import contextmanager
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from threading import Thread

from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet


def frame(kind, payload):
    return struct.pack("<4sBI", b"XSLD", kind, len(payload)) + payload


def receive(stream):
    # These witnesses aren't discovery peers. Ignore only the empty requests
    # from the daemon's initial and periodic peer gossip, not application data.
    for _ in range(4):
        magic, kind, size = struct.unpack("<4sBI", stream.read(9))
        assert magic == b"XSLD"
        assert size <= 1000128
        payload = stream.read(size)
        assert len(payload) == size
        if kind != 10:
            return kind, payload
        assert not payload
    raise AssertionError("Too many consecutive peer discovery requests")


@contextmanager
def peer_session(port, hello_tip=None, height=0):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=8) as peer, \
            peer.makefile("rb") as stream:
        assert receive(stream)[0] == 1
        if hello_tip:
            peer.sendall(frame(1, struct.pack("<Q32sH", height, bytes.fromhex(hello_tip), 0)))
            ping_pong(peer, stream)  # The node has consumed HELLO.
        yield peer, stream


def ping_pong(peer, stream, payload=b"87654321"):
    peer.sendall(frame(8, payload))
    assert receive(stream) == (9, payload)


def expect_block(stream, block):
    # This peer never sends GET_HEADERS or GET_BLOCK.
    assert receive(stream) == (5, bytes.fromhex(block["raw_hex"]))


def sync_with_interleaving(sync, database, genesis, blocks):
    """C must correlate block replies by hash, not just the frame kind."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        port = listener.getsockname()[1]
        errors = []

        def respond():
            try:
                with listener.accept()[0] as peer, peer.makefile("rb") as stream:
                    peer.settimeout(10)
                    assert receive(stream)[0] == 1
                    last = blocks[-1]
                    peer.sendall(frame(1, struct.pack("<Q32sH", len(blocks),
                                                      bytes.fromhex(last["hash"]), 0)))
                    assert receive(stream) == (2, struct.pack("<H", 1) + bytes.fromhex(genesis))
                    encoded = b"".join(bytes.fromhex(block["raw_hex"][:170]) for block in blocks)
                    peer.sendall(frame(3, struct.pack("<H", len(blocks)) + encoded))
                    for i, block in enumerate(blocks):
                        assert receive(stream) == (4, bytes.fromhex(block["hash"]))
                        if i == 0:
                            peer.sendall(frame(5, bytes.fromhex(last["raw_hex"])))
                        peer.sendall(frame(5, bytes.fromhex(block["raw_hex"])))
            except Exception as error:
                errors.append(error)

        server = Thread(target=respond, daemon=True)
        server.start()
        run = subprocess.run([sync, "devnet", str(database), "127.0.0.1", str(port)],
                             capture_output=True, text=True, timeout=20)
        server.join(timeout=12)
        assert not server.is_alive() and not errors, errors
        assert run.returncode == 0, (run.stdout, run.stderr)
        assert f"active {len(blocks)} {blocks[-1]['hash']}" in run.stdout


def main(rust, binary, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-announce-") as temp:
        work = Path(temp)
        source = work / "rust"
        source.mkdir()
        database = work / "c.sqlite3"
        log = work / "c.log"
        alice = work / "alice.json"
        own = wallet(rust, alice)
        payee = wallet(rust, work / "bob.json")

        def rust_cli(port, *args):
            subprocess.run([rust, *args, "--network", "devnet",
                            "--rpc", f"127.0.0.1:{port}", "--data-dir", str(source)],
                           check=True, capture_output=True, timeout=45)

        with following(binary, database, [], log, ["--txindex"]) as (_, c_port):
            with node(rust, source) as (port, cookie):
                genesis = rpc(port, cookie, "get_block", height=0)["hash"]
                rust_cli(port, "mine", "--blocks", "1", "--to", own)
                first = rpc(port, cookie, "get_block", height=1, verbose=True)
            # Replay a legitimate Rust block to exercise the HELLO gate.
            with peer_session(c_port) as (publisher, stream), \
                    peer_session(c_port, genesis) as (_, witness), \
                    peer_session(c_port) as (not_ready, silent):
                block = frame(5, bytes.fromhex(first["raw_hex"]))
                publisher.sendall(block)
                ping_pong(publisher, stream)
                time.sleep(1.25)
                with sqlite3.connect(database) as conn:
                    assert conn.execute("SELECT count(*) FROM active").fetchone() == (1,)
                publisher.sendall(frame(1, struct.pack("<Q32sH", 0, bytes.fromhex(genesis), 0)) + block)
                expect_block(witness, first)
                wait_tip(database, first)
                # A relay was emitted but neither the origin nor the peer
                # without a HELLO should observe it before their PONG.
                ping_pong(publisher, stream)
                ping_pong(not_ready, silent)
            wait_until(lambda: "Accepted announced block at height 1." in log.read_text())

            # The application runs the pinned Rust P2P behavior, not a synthetic
            # publisher. Only Rust dials C. C cannot fetch from Rust by polling.
            sink = work / "rust-sink"
            sink.mkdir()
            with node(rust, sink, peer=f"127.0.0.1:{c_port}") as (sink_port, sink_auth):
                wait_until(lambda: rpc(sink_port, sink_auth, "info")["tip_hash"] == first["hash"])
                with node(rust, source, peer=f"127.0.0.1:{c_port}") as (port, cookie), \
                        peer_session(c_port, first["hash"], height=1) as (witness_socket, witness):
                    wait_until(lambda: rpc(port, cookie, "peers"), timeout=15)
                    rust_cli(port, "mine", "--blocks", "1", "--to", own)
                    second = rpc(port, cookie, "get_block", height=2, verbose=True)
                    expect_block(witness, second)
                    wait_tip(database, second)
                    rust_cli(port, "send", "--wallet", str(alice), "--to", payee, "--amount", "0.25",
                             "--coin", "1:0:0")
                    # Rust first forwards a stem to one epoch peer, then
                    # fluffs it after the randomized embargo unless another fluff
                    # arrives first. Observe that exact two-phase contract.
                    mined_later = rpc(port, cookie, "mempool")["txs"]
                    assert len(mined_later) == 1
                    txid = mined_later[0]["txid"]
                    signed = bytes.fromhex(rpc(port, cookie, "get_tx", txid=txid)["raw_hex"])
                    witness_socket.settimeout(40)
                    kind, relayed = receive(witness)
                    assert relayed == signed and kind in (6, 7)
                    if kind == 6:
                        assert receive(witness) == (7, signed)
                    wait_until(lambda: any(tx["txid"] == txid
                                           for tx in rpc(sink_port, sink_auth, "mempool")["txs"]))
                    rust_cli(port, "mine", "--blocks", "1", "--to", own)
                    third = rpc(port, cookie, "get_block", height=3, verbose=True)
                    assert third["tx_count"] == 2
                    expect_block(witness, third)
                    wait_tip(database, third)
                    wait_until(lambda: rpc(sink_port, sink_auth, "info")["tip_hash"] == third["hash"])
                    blocks = [first, second, third]
                    assert disk_utxos(database) == rust_utxo_set(port, cookie, blocks)
                    assert disk_utxos(database) == rust_utxo_set(sink_port, sink_auth, blocks)
            with sqlite3.connect(database) as conn:
                locs = conn.execute("SELECT loc FROM tx_index WHERE substr(loc,1,8)>? ORDER BY loc",
                                    (bytes(8),)).fetchall()
                assert [struct.unpack(">QI", loc) for (loc,) in locs] == [(1, 0), (2, 0), (3, 0), (3, 1)]
            wait_until(lambda: "Accepted announced block at height 3." in log.read_text())
            assert "Synced " not in log.read_text()
            replica = work / "interleaved.sqlite3"
            sync_with_interleaving(sync, replica, genesis, blocks)
            assert disk_utxos(replica) == disk_utxos(database)

    print("Live Rust → C → Rust relay: unsolicited block and transaction frames, HELLO and origin gates, exact signed-spend UTXOs and tx index.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: python3 tests/p2p/announce_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(path).resolve(strict=True)) for path in sys.argv[1:]])
