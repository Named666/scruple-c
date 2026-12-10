"""Match Rust's per-original fee-bump alerts and deliver them to a Rust peer."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from announce_roundtrip import frame, peer_session, ping_pong, receive
from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wait_peer


def run(rust, binary, sync, oracle, case, origin):
    line = subprocess.run([oracle], input=f"rbf_network_fixture {case}\n", text=True,
                          capture_output=True, check=True, timeout=60).stdout
    tip, blocks, first, second, txid, originals, envelope, proof = line.split()
    expected_packet = bytes.fromhex(proof)
    expected_rows = [{"outpoint": "2:0:0", "original_txid": second, "conflicting_txid": txid}]
    payload = bytes.fromhex(envelope)
    forged = bytearray(payload)
    forged[len(expected_packet) - 35 - 19] ^= 1  # replacement spend auth, not shrink auth
    assert expected_packet[:35] == bytes([2, 0, 0]) + bytes.fromhex(second)
    with tempfile.TemporaryDirectory(prefix="xsl-bump-alert-") as directory:
        work = Path(directory)
        observer, native = work / "observer", work / "native"
        observer.mkdir()
        native.mkdir()
        db, log = native / "chain.sqlite3", native / "node.log"
        with node(rust, observer, p2p=True, txindex=True) as (op, ot):
            observer_peer = wait_peer(observer)
            for block in blocks.split(","):
                rpc(op, ot, "submit_block", block_hex=block)
            subprocess.run([sync, "devnet", str(db), "127.0.0.1", observer_peer],
                           capture_output=True, check=True, timeout=45)
            with following(binary, db, [observer_peer], log,
                           extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, p2p):
                port, token = rpc_address(log), (native / ".cookie").read_text().strip()
                wait_until(lambda: rpc(port, token, "info")["connected_peers"] == 1)

                def pending(at, cookie):
                    return {tx["txid"] for tx in rpc(at, cookie, "mempool")["txs"]}

                for raw in originals.split(","):
                    rpc(port, token, "submit_tx", tx_hex=raw, fast_fluff=True)
                wait_until(lambda: pending(op, ot) == {first, second})
                assert rpc(port, token, "dsproofs") == rpc(op, ot, "dsproofs") == []

                with peer_session(p2p, tip, height=3) as (sender, sender_rx), \
                        peer_session(p2p, tip, height=3) as (_, witness):
                    sender.sendall(frame(12, forged))
                    ping_pong(sender, sender_rx)
                    assert rpc(port, token, "dsproofs") == []
                    if origin == "rpc":
                        body = json.dumps({"method": "bump_tx",
                                           "params": {"bump_hex": envelope}}).encode()
                        status, reply, _ = request("127.0.0.1", port, payload=body, token=token)
                        assert status == 200 and not reply["ok"]
                        assert "without valid owner shrink proof" in reply["error"]
                        assert receive(sender_rx) == (13, expected_packet)
                    else:
                        sender.sendall(frame(12, payload))
                        ping_pong(sender, sender_rx)
                    assert receive(witness) == (13, expected_packet)
                    sender.sendall(frame(12, payload))
                    ping_pong(sender, sender_rx)
                for at, cookie in ((op, ot), (port, token)):
                    wait_until(lambda: rpc(at, cookie, "dsproofs") == expected_rows)
                    assert pending(at, cookie) == {first, second}
                    assert not rpc(at, cookie, "get_tx", txid=first)["double_spend_detected"]
                    assert rpc(at, cookie, "get_tx", txid=second)["double_spend_detected"]
    print(f"{origin}: Rust accepted the exact {case} alert; the other original was not flagged.")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("Usage: scoped_bump_alert_roundtrip.py RUST_NODE C_NODE C_SYNC RUST_ORACLE")
    paths = [str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
    for case, origin in (("multiset", "rpc"), ("multi_forged", "p2p")):
        run(*paths, case, origin)
