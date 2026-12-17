"""Native reorg restores and re-announces only still-valid detached spends."""
from pathlib import Path
import subprocess
import sys
import tempfile

from announce_roundtrip import expect_block, frame, peer_session, ping_pong, receive
from follow_roundtrip import following, wait_tip, wait_until
from rpc_roundtrip import rpc_address
from sync_roundtrip import node, rpc, wait_peer, wallet


def main(rust, binary, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-reorg-pool-") as directory:
        work = Path(directory)
        source, fork, native = (work / n for n in ("source", "fork", "native"))
        for path in (source, fork, native):
            path.mkdir()
        alice_file = work / "alice.json"
        alice = wallet(rust, alice_file)
        bob = wallet(rust, work / "bob.json")
        db, log = native / "chain.sqlite3", native / "node.log"

        def cli(port, data, *args):
            run = subprocess.run([rust, *args, "--network", "devnet",
                                  "--rpc", f"127.0.0.1:{port}", "--data-dir", str(data)],
                                 timeout=60, capture_output=True, text=True)
            assert run.returncode == 0, run.stderr

        with node(rust, source, p2p=True, txindex=True) as (rport, rtoken):
            cli(rport, source, "mine", "--to", alice, "--blocks", "3")
            common = rpc(rport, rtoken, "get_block", height=1)
            before = rpc(rport, rtoken, "get_block", height=3)
            subprocess.run([sync, "devnet", str(db), "127.0.0.1", wait_peer(source)],
                           check=True, capture_output=True, timeout=45)
            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, peer):
                cport, ctoken = rpc_address(log), (native / ".cookie").read_text().strip()
                with peer_session(peer, before["hash"], height=3) as (publish, stream), \
                        peer_session(peer, before["hash"], height=3) as (watch, witness):

                    for point in ("1:0:0", "2:0:0"):
                        cli(rport, source, "send", "--wallet", str(alice_file), "--to", bob,
                            "--amount", "0.25", "--coin", point)
                    pending = [rpc(rport, rtoken, "get_tx", txid=e["txid"])
                               for e in rpc(rport, rtoken, "mempool")["txs"]]
                    assert sorted(tx["inputs"][0]["height"] for tx in pending) == [1, 2]
                    shared, detached_only = sorted(pending, key=lambda tx: tx["inputs"][0]["height"])
                    for tx in (shared, detached_only):
                        payload = bytes.fromhex(tx["raw_hex"])
                        publish.sendall(frame(7, payload))
                        assert receive(witness) == (7, payload)
                    ping_pong(publish, stream)
                    cli(rport, source, "mine", "--to", alice, "--blocks", "1")
                    old_tip = rpc(rport, rtoken, "get_block", height=4)
                    assert set(old_tip["txids"][1:]) == {tx["txid"] for tx in pending}
                    publish.sendall(frame(5, bytes.fromhex(old_tip["raw_hex"])))
                    expect_block(witness, old_tip)
                    wait_tip(db, old_tip)
                    assert rpc(cport, ctoken, "mempool")["count"] == 0
                    for tx in pending:
                        assert rpc(cport, ctoken, "get_tx", txid=tx["txid"])["status"] == "confirmed"

                    def tip(port, auth):
                        return rpc(port, auth, "info")["tip_hash"]

                    with node(rust, fork) as (fport, ftoken):
                        assert rpc(fport, ftoken, "submit_block", block_hex=common["raw_hex"])["became_tip"]
                        cli(fport, fork, "mine", "--to", bob, "--blocks", "4")
                        winners = [rpc(fport, ftoken, "get_block", height=h) for h in (2, 3, 4, 5)]
                    for block in winners:
                        # The Rust reference and the native node cannot relay
                        # transactions to each other during this transition.
                        rpc(rport, rtoken, "submit_block", block_hex=block["raw_hex"])
                        publish.sendall(frame(5, bytes.fromhex(block["raw_hex"])))
                        def stored():
                            try:
                                return rpc(cport, ctoken, "get_block", hash=block["hash"])["hash"] == block["hash"]
                            except RuntimeError:
                                return False
                        wait_until(stored)
                        if tip(rport, rtoken) == old_tip["hash"]:
                            assert tip(cport, ctoken) == old_tip["hash"]
                            assert rpc(cport, ctoken, "mempool")["count"] == 0

                    assert tip(rport, rtoken) == winners[-1]["hash"]
                    wait_tip(db, winners[-1])
                    expected = rpc(rport, rtoken, "mempool")
                    assert [row["txid"] for row in expected["txs"]] == [shared["txid"]]
                    wait_until(lambda: rpc(cport, ctoken, "mempool") == expected)
                    assert rpc(cport, ctoken, "get_tx", txid=shared["txid"]) == shared

                    # This witness already saw the spend before it was
                    # confirmed. It must see the winning block first and
                    # then see the same exact signed bytes again.
                    watch.settimeout(5)
                    expect_block(witness, winners[-1])
                    assert receive(witness) == (7, bytes.fromhex(shared["raw_hex"]))
                    ping_pong(watch, witness)  # No invalid detached-only fluff queued.
                    wait_until(lambda: "Readmitted 1 detached mempool transactions." in log.read_text())

    print("Rust and C restored the same signed spend, rejected the detached-only spend, and refluffed exact bytes after the winning block.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: reorg_mempool_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
