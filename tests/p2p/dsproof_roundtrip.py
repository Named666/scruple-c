"""Real signed devnet conflicts produce alerts across C and Rust RPC/P2P."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from announce_roundtrip import frame, peer_session, ping_pong, receive
from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wait_peer, wallet


def main(rust, binary, sync, origin):
    with tempfile.TemporaryDirectory(prefix="xsl-dsproof-") as directory:
        work = Path(directory)
        source, signer, observer, native = (work / k for k in ("rust", "signer", "observer", "native"))
        for path in (source, signer, observer, native):
            path.mkdir()
        alice_file = work / "alice.json"
        alice = wallet(rust, alice_file)
        bob, carol = wallet(rust, work / "bob.json"), wallet(rust, work / "carol.json")
        shutil.copyfile(alice_file, signer / "alice.json")
        db, log = native / "chain.sqlite3", native / "node.log"

        def cli(port, root, *args):
            result = subprocess.run([rust, *args, "--network", "devnet", "--data-dir", str(root),
                                     "--rpc", f"127.0.0.1:{port}"],
                                    capture_output=True, text=True, timeout=60)
            assert result.returncode == 0, result.stderr

        def spend(port, token, root, wallet_file, payee):
            cli(port, root, "send", "--wallet", str(wallet_file), "--to", payee,
                "--amount", "0.25", "--coin", "1:0:0")
            [entry] = rpc(port, token, "mempool")["txs"]
            return rpc(port, token, "get_tx", txid=entry["txid"])

        with node(rust, source, p2p=True, txindex=True) as (rp, rt):
            source_peer = wait_peer(source)
            cli(rp, source, "mine", "--to", alice, "--blocks", "3")
            prefix = [rpc(rp, rt, "get_block", height=h) for h in (1, 2, 3)]
            tip = prefix[-1]["hash"]
            with node(rust, signer) as (sp, st):
                for block in prefix:
                    rpc(sp, st, "submit_block", block_hex=block["raw_hex"])
                conflict = spend(sp, st, signer, signer / "alice.json", carol)
            original = spend(rp, rt, source, alice_file, bob)
            assert original["txid"] != conflict["txid"]
            subprocess.run([sync, "devnet", str(db), "127.0.0.1", source_peer],
                           check=True, capture_output=True, timeout=45)
            with following(binary, db, [source_peer], log,
                           extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, peer):
                port, token = rpc_address(log), (native / ".cookie").read_text().strip()
                wait_until(lambda: rpc(port, token, "info")["connected_peers"] == 1)
                assert request("127.0.0.1", port, payload=b'{"method":"dsproofs"}')[0] == 401
                rpc(port, token, "submit_tx", tx_hex=original["raw_hex"], fast_fluff=True)
                with node(rust, observer, peer=f"127.0.0.1:{peer}", txindex=True) as (op, ot):
                    wait_until(lambda: rpc(op, ot, "info")["tip_hash"] == tip)
                    rpc(op, ot, "submit_tx", tx_hex=original["raw_hex"], fast_fluff=True)
                    orig = bytes.fromhex(original["txid"])
                    conflict_raw = bytes.fromhex(conflict["raw_hex"])
                    packet = bytes([1, 0, 0]) + orig + conflict_raw
                    with peer_session(peer, tip, height=3) as (test_socket, wire):
                        forged = bytearray(packet)
                        forged[-19] ^= 1
                        for invalid in (bytes(forged), bytes([1, 0, 0]) + bytes(32) + conflict_raw,
                                        bytes([2, 0, 0]) + orig + conflict_raw, packet + b"\x00"):
                            test_socket.sendall(frame(13, invalid))
                            ping_pong(test_socket, wire)
                        assert rpc(port, token, "dsproofs") == []
                        assert not rpc(port, token, "get_tx", txid=original["txid"])["double_spend_detected"]

                        def submit(at, cookie, raw):
                            payload = json.dumps({"method": "submit_tx", "params": {
                                "tx_hex": raw.hex(), "fast_fluff": True}}).encode()
                            status, reply, _ = request("127.0.0.1", at, payload=payload, token=cookie)
                            assert status == 200 and not reply["ok"]
                            return reply["error"]

                        if origin != "rust":
                            corrupted = bytearray(conflict_raw)
                            corrupted[-19] ^= 1
                            assert "verification failed" in submit(port, token, corrupted)
                            assert rpc(port, token, "dsproofs") == []
                            test_socket.sendall(frame(7, corrupted))
                            ping_pong(test_socket, wire)
                            assert rpc(port, token, "dsproofs") == []

                        with peer_session(peer, tip, height=3) as (_, outbound):
                            if origin == "rust":
                                assert "double-spend conflict" in submit(rp, rt, conflict_raw)
                            elif origin == "rpc":
                                assert "double-spend conflict" in submit(port, token, conflict_raw)
                            else:
                                test_socket.sendall(frame(7, conflict_raw))
                                ping_pong(test_socket, wire)  # No echo to the submitting peer.
                            assert receive(outbound) == (13, packet)
                        if origin != "p2p":
                            assert receive(wire) == (13, packet)
                        expected = [{"outpoint": "1:0:0", "original_txid": original["txid"],
                                     "conflicting_txid": conflict["txid"]}]
                        for p, t in ((rp, rt), (port, token), (op, ot)):
                            wait_until(lambda: rpc(p, t, "dsproofs") == expected)
                            assert rpc(p, t, "info")["dsproof_count"] == 1
                            assert rpc(p, t, "get_tx", txid=original["txid"])["double_spend_detected"]

                        test_socket.sendall(frame(13, packet))
                        ping_pong(test_socket, wire)
                        assert rpc(port, token, "dsproofs") == expected
                        assert [tx["txid"] for tx in rpc(port, token, "mempool")["txs"]] == [original["txid"]]

                    cli(rp, source, "mine", "--to", alice, "--blocks", "1")
                    mined = rpc(rp, rt, "get_block", height=4)
                    assert mined["txids"][1:] == [original["txid"]]
                    for p, t in ((port, token), (op, ot)):
                        wait_until(lambda: rpc(p, t, "info")["tip_hash"] == mined["hash"])
                        wait_until(lambda: rpc(p, t, "dsproofs") == [])
                        assert not rpc(p, t, "get_tx", txid=original["txid"])["double_spend_detected"]

    print(f"Double-spend proof from {origin}: C and Rust matched exact bytes and RPC state, "
          "rejected false alerts, and resolved the proof after confirmation.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: dsproof_roundtrip.py RUST_NODE C_NODE C_SYNC")
    bins = [str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
    for origin in ("rust", "rpc", "p2p"):
        main(*bins, origin)
