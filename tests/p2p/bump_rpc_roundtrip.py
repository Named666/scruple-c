"""The pinned Rust wallet bumps genuine devnet spends through C and Rust nodes."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread

from announce_roundtrip import peer_session, receive
from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wait_peer, wallet


@contextmanager
def capture_rpc(port, token, before_bump):
    captured = []
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            query = json.loads(body)
            try:
                if query["method"] == "bump_tx":
                    bundle = query["params"]["bump_hex"]
                    if before_bump:
                        before_bump(bundle)
                status, response, _ = request("127.0.0.1", port, payload=body, token=token)
                if query["method"] == "bump_tx":
                    captured.append((bundle, response))
            except Exception as exc:
                errors.append(exc)
                status, response = 500, {"ok": False, "error": "test proxy failed"}
            data = json.dumps(response).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server.server_port, captured, errors
        finally:
            server.shutdown()
            worker.join()


def main(rust, binary, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-bump-rpc-") as directory:
        work = Path(directory)
        reference, native = work / "rust", work / "native"
        for path in (reference, native):
            path.mkdir()
        alice_file = work / "alice.json"
        alice, bob = wallet(rust, alice_file), wallet(rust, work / "bob.json")
        db, log = native / "chain.sqlite3", native / "node.log"

        def cli(port, root, *args):
            result = subprocess.run([rust, *args, "--network", "devnet", "--data-dir", str(root),
                                     "--rpc", f"127.0.0.1:{port}"], capture_output=True,
                                    text=True, timeout=60)
            assert result.returncode == 0, (result.stderr, result.stdout)
            return result.stdout

        def query(port, auth, method, **params):
            body = json.dumps({"method": method, "params": params}).encode()
            return request("127.0.0.1", port, payload=body, token=auth)[:2]

        def ids(port, token):
            return {tx["txid"] for tx in rpc(port, token, "mempool")["txs"]}

        def compare_pending(c_row, rust_row):
            # Rust already emits DSProofs for the intentionally unauthorized
            # attempt; C has not ported that independent feature.
            left, right = dict(c_row), dict(rust_row)
            left.pop("double_spend_detected")
            right.pop("double_spend_detected")
            assert left == right, {k: (left.get(k), right.get(k))
                                   for k in set(left) | set(right) if left.get(k) != right.get(k)}

        with node(rust, reference, p2p=True, txindex=True) as (ref, auth):
            upstream_peer = wait_peer(reference)
            cli(ref, reference, "mine", "--blocks", "3", "--to", alice)
            tip = rpc(ref, auth, "info")["tip_hash"]
            subprocess.run([sync, "devnet", str(db), "127.0.0.1", upstream_peer],
                           check=True, capture_output=True, timeout=45)
            with following(binary, db, [upstream_peer], log,
                           extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, p2p):
                port, token = rpc_address(log), (native / ".cookie").read_text().strip()
                wait_until(lambda: rpc(port, token, "info")["connected_peers"] == 1)
                assert query(port, None, "bump_tx")[0] == 401
                for params in ({}, {"bump_hex": None}, {"bump_hex": 1}, {"bump_hex": "f"},
                               {"bump_hex": "zz"}, {"bump_hex": "00"}, {"bump_hex": "a" * 232770}):
                    got = query(port, token, "bump_tx", **params)
                    assert got == query(ref, auth, "bump_tx", **params) and not got[1]["ok"], got

                cli(ref, reference, "send", "--wallet", str(alice_file), "--to", bob,
                    "--amount", "0.30", "--coin", "1:0:0")
                [old] = ids(ref, auth)
                original = rpc(ref, auth, "get_tx", txid=old)
                rpc(port, token, "submit_tx", tx_hex=original["raw_hex"], fast_fluff=True)

                def invalid_first(bundle):
                    raw = bytes.fromhex(bundle)
                    # Single v1 change-owner proof: count, old txid, 260-byte auth.
                    assert raw[-293] == 1 and raw[-292:-260].hex() == old and raw[-260] == 1
                    stripped = (raw[:-293] + b"\x00").hex()
                    got = query(port, token, "bump_tx", bump_hex=stripped)
                    want = query(ref, auth, "bump_tx", bump_hex=stripped)
                    assert got == want and "without valid owner shrink proof" in got[1]["error"]
                    forged = bytearray(raw)
                    forged[-19] ^= 1  # included in SQIsign signature, never an address owner substitution
                    got = query(port, token, "bump_tx", bump_hex=forged.hex())
                    assert not got[1]["ok"] and "verification failed" in got[1]["error"], got
                    assert ids(port, token) == {old}
                    assert ids(ref, auth) == {old}
                    wait_until(lambda: rpc(port, token, "info")["dsproof_count"] == 1)

                with peer_session(p2p, tip, height=3) as (_, witness), \
                        capture_rpc(port, token, invalid_first) as (proxy, captured, failures):
                    try:
                        stdout = cli(proxy, native, "bump-fee", "--wallet", str(alice_file),
                                     "--txid", old, "--fee-rate", "100")
                    except AssertionError:
                        if failures:
                            raise failures[0]
                        raise
                    assert "Broadcasted Ownership-Proven FSS-RBF fee bump" in stdout
                    [(bundle, response)] = captured
                    assert response["result"]["replaced_txids"] == [old]
                    messages = [receive(witness), receive(witness)]
                    assert (12, bytes.fromhex(bundle)) in messages
                    assert sorted(kind for kind, _ in messages) == [12, 13]

                [new] = ids(port, token)
                assert new != old
                wait_until(lambda: ids(ref, auth) == {new})
                replacement = rpc(port, token, "get_tx", txid=new)
                # PR #18 checks the replacement list with the original still present.
                # The repeated wallet bump now becomes an idempotent result on both.
                actual = rpc(port, token, "bump_tx", bump_hex=bundle)
                assert actual == rpc(ref, auth, "bump_tx", bump_hex=bundle)
                assert actual == {"txid": new, "fee": replacement["fee"], "bytes": replacement["bytes"],
                                  "replaced_txids": []}
                compare_pending(replacement, rpc(ref, auth, "get_tx", txid=new))

                cli(ref, reference, "send", "--wallet", str(alice_file), "--to", bob,
                    "--amount", "0.30", "--coin", "2:0:0")
                [old_reverse] = ids(ref, auth) - {new}
                original = rpc(ref, auth, "get_tx", txid=old_reverse)
                rpc(port, token, "submit_tx", tx_hex=original["raw_hex"], fast_fluff=True)
                with peer_session(p2p, tip, height=3) as (_, witness), \
                        capture_rpc(ref, auth, None) as (proxy, captured, failures):
                    cli(proxy, reference, "bump-fee", "--wallet", str(alice_file),
                        "--txid", old_reverse, "--fee-rate", "100")
                    [(bundle, response)] = captured
                    assert response["result"]["replaced_txids"] == [old_reverse]
                    assert not failures
                    assert receive(witness) == (12, bytes.fromhex(bundle))
                [new_reverse] = ids(ref, auth) - {new}
                wait_until(lambda: ids(port, token) == {new, new_reverse})
                # Replaying the legitimately replaced old transaction must not
                # accuse its successor of a double spend.
                before = rpc(port, token, "dsproofs")
                status, response = query(port, token, "submit_tx", tx_hex=original["raw_hex"])
                assert status == 200 and "double-spend conflict" in response["error"]
                assert rpc(port, token, "dsproofs") == before
                compare_pending(rpc(port, token, "get_tx", txid=new_reverse),
                                rpc(ref, auth, "get_tx", txid=new_reverse))
                cli(ref, reference, "mine", "--blocks", "1", "--to", bob)
                mined = rpc(ref, auth, "get_block", height=4)
                assert set(mined["txids"][1:]) == {new, new_reverse}
                wait_until(lambda: rpc(port, token, "info")["tip_hash"] == mined["hash"])
    print("Stock Rust wallet fee-bumped genuine spends through C and Rust in both directions; "
          "canonical kind-12 bundles and mined replacements matched.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: bump_rpc_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
