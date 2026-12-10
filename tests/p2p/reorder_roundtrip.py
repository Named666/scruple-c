"""Known-header body recovery, using actual blocks from the pinned Rust node."""
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from announce_roundtrip import expect_block, frame, peer_session, ping_pong
from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet, wait_peer


def main(rust, native, sync):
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

            genesis = rpc(port, cookie, "get_block", height=0)["hash"]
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

    print("Known-header reverse delivery drained 3 → 2 → 1 to the Rust tip, with exact signed-spend UTXOs.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: python3 tests/p2p/reorder_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
