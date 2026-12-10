"""Known-header body recovery, using actual blocks from the pinned Rust node."""
from pathlib import Path
import time
import sqlite3
import struct
import subprocess
import sys
import tempfile

from announce_roundtrip import expect_block, frame, peer_session, ping_pong, receive
from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet, wait_peer


def request_headers(native, work, genesis_block, blocks, expected_utxos):
    genesis = genesis_block["hash"]
    db, log = work / "requested.sqlite3", work / "requested.log"
    headers = struct.pack("<H", len(blocks)) + b"".join(
        bytes.fromhex(block["raw_hex"][:170]) for block in blocks
    )
    bodies = [frame(5, bytes.fromhex(block["raw_hex"])) for block in blocks]
    with following(native, db, [], log) as (_, port):
        with peer_session(port, genesis) as (publisher, responses), \
                peer_session(port, genesis) as (_, witness):
            # An unsolicited HEADERS frame cannot stand in for a request.
            publisher.sendall(frame(3, headers))
            ping_pong(publisher, responses)
            # Broadcast the tip twice. There is a single in-flight GET_HEADERS.
            publisher.sendall(bodies[-1] + bodies[-1])
            assert receive(responses) == (2, struct.pack("<H", 1) + bytes.fromhex(genesis))
            ping_pong(publisher, responses)
            publisher.sendall(frame(3, headers))
            wait_until(lambda: "Registered 3 requested live headers." in log.read_text())
            with sqlite3.connect(db) as conn:
                hashes = [row[0].hex() for row in conn.execute("SELECT id FROM best_height ORDER BY h")]
                assert hashes == [genesis, *[block["hash"] for block in blocks]]
                assert conn.execute("SELECT count(*) FROM active").fetchone() == (1,)
            for i, block in enumerate(blocks):
                assert receive(responses) == (4, bytes.fromhex(block["hash"]))
                if i == 0:
                    # A different valid BLOCK is not the GET_BLOCK response.
                    publisher.sendall(frame(5, bytes.fromhex(genesis_block["raw_hex"])))
                    ping_pong(publisher, responses)
                publisher.sendall(bodies[i])
            wait_tip(db, blocks[-1])
            expect_block(witness, blocks[-1])
            assert disk_utxos(db) == expected_utxos


def paged_headers(native, work, genesis, blocks, expected_utxos):
    """Exercise the real node state machine with a two-header page boundary."""
    def headers(page):
        return frame(3, struct.pack("<H", len(page)) + b"".join(
            bytes.fromhex(block["raw_hex"][:170]) for block in page))

    def body(block):
        return frame(5, bytes.fromhex(block["raw_hex"]))

    def request_block(peer, responses, block):
        assert receive(responses) == (4, bytes.fromhex(block["hash"]))
        peer.sendall(body(block))

    db, log = work / "paged.sqlite3", work / "paged.log"
    with following(native, db, [], log) as (_, port):
        with peer_session(port, genesis) as (peer, responses):
            peer.sendall(body(blocks[-1]))
            assert receive(responses) == (2, struct.pack("<H", 1) + bytes.fromhex(genesis))
            peer.sendall(headers(blocks[:2]))
            for block in blocks[:2]:
                request_block(peer, responses, block)
            kind, locator = receive(responses)
            assert kind == 2
            assert locator[2:34] == bytes.fromhex(blocks[1]["hash"])
            assert locator[-32:] == bytes.fromhex(genesis)
            peer.sendall(headers(blocks[2:]))
            request_block(peer, responses, blocks[-1])
            wait_tip(db, blocks[-1])
            assert disk_utxos(db) == expected_utxos

    # A short (empty) reply after a verified full page must not start a loop.
    db, log = work / "empty-page.sqlite3", work / "empty-page.log"
    with following(native, db, [], log) as (_, port):
        with peer_session(port, genesis) as (peer, responses):
            peer.sendall(body(blocks[-1]))
            assert receive(responses)[0] == 2
            peer.sendall(headers(blocks[:2]))
            for block in blocks[:2]:
                request_block(peer, responses, block)
            assert receive(responses)[0] == 2
            peer.sendall(headers([]))
            wait_tip(db, blocks[1])
            time.sleep(5.2)
            ping_pong(peer, responses)
            assert disk_utxos(db) != expected_utxos


def main(rust, native, sync, page_probe=None):
    with tempfile.TemporaryDirectory(prefix="xsl-reorder-") as temp:
        work = Path(temp)
        source = work / "rust"
        source.mkdir()
        database = work / "c.sqlite3"
        log = work / "c.log"
        alice = work / "alice.json"
        own = wallet(rust, alice)
        payee = wallet(rust, work / "bob.json")

        with node(rust, source, p2p=True) as (port, cookie):
            def rust_cli(*args):
                subprocess.run([rust, *args, "--network", "devnet",
                                "--rpc", f"127.0.0.1:{port}", "--data-dir", str(source)],
                               capture_output=True, check=True, timeout=45)

            genesis_block = rpc(port, cookie, "get_block", height=0, verbose=True)
            genesis = genesis_block["hash"]
            rust_cli("mine", "--blocks", "2", "--to", own)
            rust_cli("send", "--wallet", str(alice), "--to", payee, "--amount", "0.25",
                     "--coin", "1:0:0")
            rust_cli("mine", "--blocks", "1", "--to", own)
            blocks = [rpc(port, cookie, "get_block", height=i, verbose=True) for i in range(1, 4)]
            assert blocks[-1]["tx_count"] == 2
            remote_port = wait_peer(source)
            staged = subprocess.run([sync, "devnet", str(database), "127.0.0.1", remote_port, "0"],
                                    capture_output=True, check=True, text=True, timeout=30)
            assert staged.stdout.splitlines() == [
                f"active 0 {genesis}", f"best 3 {blocks[-1]['hash']}", "more 3 0",
            ]
            expected_utxos = rust_utxo_set(port, cookie, blocks)

        # There is no running Rust peer or configured outbound poll loop from
        # this point. Send only legitimate full blocks, in reverse height order.
        with following(native, database, [], log, ["--txindex"]) as (_, port):
            with peer_session(port, genesis) as (publisher, source_stream), \
                    peer_session(port, genesis) as (_, witness):
                enc = [frame(5, bytes.fromhex(block["raw_hex"])) for block in blocks]
                publisher.sendall(enc[2] + enc[2] + enc[1])
                wait_until(lambda: "height 2 pending its parent." in log.read_text())
                assert log.read_text().count("height 3 pending its parent.") == 1
                with sqlite3.connect(database) as conn:
                    assert conn.execute("SELECT count(*) FROM active").fetchone() == (1,)
                    assert conn.execute("SELECT count(*) FROM invalid_header").fetchone() == (0,)
                assert not disk_utxos(database)
                publisher.sendall(enc[0])
                wait_tip(database, blocks[-1])
                # Rust only broadcasts a promoted tip at/above the best header
                # height. Historical catch-up blocks are not sent unsolicited.
                expect_block(witness, blocks[-1])
                ping_pong(publisher, source_stream)
                with sqlite3.connect(database) as conn:
                    assert conn.execute("SELECT count(*) FROM pending_header").fetchone() == (0,)
                assert disk_utxos(database) == expected_utxos

        request_headers(native, work, genesis_block, blocks, expected_utxos)
        if page_probe:
            paged_headers(page_probe, work, genesis, blocks, expected_utxos)
            print("Verified multi-page catch-up and empty-page stop with Rust-mined blocks.")

        # Run the same exchange against the official Rust socket handler,
        # not just a wire fixture. Rust already has height three; when it
        # broadcasts height four to fresh C, C must request its ancestry.
        live_db, live_log = work / "real-rust.sqlite3", work / "real-rust.log"
        with following(native, live_db, [], live_log) as (_, c_port):
            with node(rust, source, peer=f"127.0.0.1:{c_port}") as (port, cookie):
                wait_until(lambda: rpc(port, cookie, "peers"), timeout=15)
                rust_cli("mine", "--blocks", "1", "--to", own)
                fourth = rpc(port, cookie, "get_block", height=4, verbose=True)
                wait_until(lambda: "Registered 4 requested live headers." in live_log.read_text())
                wait_tip(live_db, fourth)
                with sqlite3.connect(live_db) as conn:
                    assert conn.execute("SELECT count(*) FROM pending_header").fetchone() == (0,)
                assert disk_utxos(live_db) == rust_utxo_set(port, cookie, [*blocks, fourth])
                assert "Synced " not in live_log.read_text()

    print("Live headers-first recovery and reverse-order delivery matched the Rust tip and signed-spend UTXOs.")


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5):
        sys.exit("Usage: python3 tests/p2p/reorder_roundtrip.py RUST_NODE C_NODE C_SYNC [PAGE_PROBE]")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
