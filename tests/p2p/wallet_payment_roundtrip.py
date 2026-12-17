"""Compare native fee-aware payments and atomic HD change with pinned Rust."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from follow_roundtrip import following
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import node, rpc, wallet
from wallet_send_devnet_roundtrip import run


def write_private(path, document):
    path.touch(mode=0o600)
    path.write_text(json.dumps(document))


def main(rust, native, cli):
    with TemporaryDirectory(prefix="xsl-wallet-payment-") as temp:
        root = Path(temp)
        ref, c = root / "rust", root / "native"
        ref.mkdir()
        c.mkdir()
        source, reference, sender, recipient = (root / name for name in (
            "source.json", "reference.json", "sender.json", "recipient.json"))
        wallet(rust, source)
        payout = wallet(rust, recipient)
        payee = re.search(r"\[0\] \(receive\) ([a-z0-9]+) ",
                          run(cli, "list", "--wallet", str(recipient),
                              "--network", "devnet")).group(1)
        log = c / "node.log"
        with node(rust, ref, txindex=True) as (rp, rt), following(
            native, c / "db", [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")
        ):
            cp, cookie = rpc_address(log), c / ".cookie"
            token = cookie.read_text().strip()
            common = ["--network", "devnet", "--data-dir", str(ref), "--rpc", f"127.0.0.1:{rp}"]
            run(rust, "wallet", "rescan", "--wallet", str(source), "--gap-limit", "3", *common)
            fixture = json.loads(source.read_bytes())
            records = {key["index"]: key for key in fixture["wallet"]["keys"]}

            def mine(address, port, datadir):
                run(rust, "mine", "--network", "devnet", "--data-dir", str(datadir),
                    "--rpc", f"127.0.0.1:{port}", "--blocks", "1", "--to", address)

            for height, address in enumerate([records[i]["address"] for i in (0, 2, 1)] + [payout], 1):
                mine(address, rp, ref)
                block = rpc(rp, rt, "get_block", height=height)
                assert rpc(cp, token, "submit_block", block_hex=block["raw_hex"])["became_tip"]

            fixture["wallet"].update(keys=[records[i] for i in (0, 2)], next_index=4,
                                     next_receive_index=4, next_change_index=1,
                                     frozen_outpoints=[dict(height=3, tx_index=0, out_index=0)])
            write_private(reference, fixture)
            fixture["feature_not_understood_by_c"] = {"preserve": True}
            fixture["wallet"]["feature_not_understood_by_c"] = {"preserve": True}
            write_private(sender, fixture)

            def pay(*, port=cp, amount=150000000, cap=3000, ok=True):
                return run(cli, "pay-devnet", "--wallet", str(sender),
                           "--rpc", f"127.0.0.1:{port}", "--cookie", str(cookie),
                           "--to", payee, "--amount-grains", str(amount), "--fee-rate", "3",
                           "--max-fee-grains", str(cap), ok=ok)

            original = sender.read_bytes()
            assert "exceeds the maximum fee" in pay(cap=1, ok=False)
            assert sender.read_bytes() == original
            assert not rpc(cp, token, "mempool")["txs"]
            damaged = json.loads(original)
            damaged_key = dict(records[3])
            damaged_key["secret_key_hex"] = "00" * (len(damaged_key["secret_key_hex"]) // 2)
            damaged["wallet"]["keys"].append(damaged_key)
            write_private(sender, damaged)
            before = sender.read_bytes()
            assert "unable to safely allocate change" in pay(ok=False)
            assert sender.read_bytes() == before
            sender.write_bytes(original)

            class Proxy(BaseHTTPRequestHandler):
                mode = "changed_tip"
                methods = []
                lookups = []

                def do_POST(self):
                    raw = self.rfile.read(int(self.headers["Content-Length"]))
                    req = json.loads(raw)
                    method = req["method"]
                    self.methods.append(method)
                    supplied = self.headers["X-Scruple-Cookie"]
                    assert supplied == token
                    if method == "seen_addresses":
                        self.lookups.extend(req["params"]["addr_hashes"])
                    if method == "submit_tx":
                        # The process receiving the request can already see
                        # the exact witness, every reservation and its new change key.
                        saved = json.loads(sender.read_bytes())["wallet"]
                        assert {req["params"]["tx_hex"]} <= set(saved["pending_tx_raw"].values())
                        assert saved["next_change_index"] == (5 if self.mode == "send" else 7)
                        last = saved["tx_history"][-1]
                        assert all(point in saved["pending_spent"] for point in last["spent_outpoints"])
                    status, body, _ = request("127.0.0.1", cp, payload=raw, token=supplied)
                    if self.mode == "changed_tip" and method == "info" and self.methods.count("info") == 3:
                        body["result"]["tip_hash"] = "01" * 32
                    if self.mode == "bad_seen" and method == "seen_addresses":
                        body["result"] = ["ab" * 32]
                    if self.mode == "lost_receipt" and method == "submit_tx":
                        assert body["ok"], body
                        return
                    data = json.dumps(body).encode()
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

                def log_message(self, *_):
                    pass

            with HTTPServer(("127.0.0.1", 0), Proxy) as proxy:
                worker = Thread(target=proxy.serve_forever)
                worker.start()
                try:
                    assert "chain changed" in pay(port=proxy.server_port, ok=False)
                    assert "submit_tx" not in Proxy.methods and sender.read_bytes() == original
                    Proxy.mode = "bad_seen"
                    Proxy.methods.clear()
                    assert "invalid" in pay(port=proxy.server_port, ok=False).lower()
                    assert "submit_tx" not in Proxy.methods and sender.read_bytes() == original
                    Proxy.mode = "send"
                    Proxy.methods.clear()
                    Proxy.lookups.clear()
                    sent = pay(port=proxy.server_port)
                    txid = re.search(r"transaction: ([a-f0-9]{64}) ", sent).group(1)
                    assert Proxy.methods.count("submit_tx") == 1
                    assert Proxy.lookups == [records[i]["addr_hash_hex"] for i in (1, 3)]
                    native_tx = rpc(cp, token, "get_tx", txid=txid)

                    run(rust, "send", "--wallet", str(reference), "--to", payee, "--amount", "1.5",
                        "--fee-rate", "3", *common)
                    expected = rpc(rp, rt, "get_tx", txid=txid)
                    for field in ("txid", "inputs", "outputs", "fee", "bytes"):
                        assert native_tx[field] == expected[field], field
                    assert [i["height"] for i in native_tx["inputs"]] == [1, 2]
                    actual_file = json.loads(sender.read_bytes())
                    assert actual_file["feature_not_understood_by_c"] == {"preserve": True}
                    actual = actual_file["wallet"]
                    assert actual["feature_not_understood_by_c"] == {"preserve": True}
                    expected_wallet = json.loads(reference.read_bytes())["wallet"]
                    for field in ("keys", "next_index", "next_receive_index", "next_change_index"):
                        assert actual[field] == expected_wallet[field], field
                    def points(wallet):
                        return sorted((p["height"], p["tx_index"], p["out_index"])
                                      for p in wallet["pending_spent"])
                    assert points(actual) == points(expected_wallet)
                    assert actual["pending_tx_raw"][txid] == native_tx["raw_hex"]

                    # Rust validates the exact C witness in a block, not just
                    # a matching txid for its separately signed transaction.
                    mine(payout, cp, c)
                    block = rpc(cp, token, "get_block", height=5)
                    assert rpc(rp, rt, "submit_block", block_hex=block["raw_hex"])["became_tip"]
                    assert rpc(rp, rt, "get_tx", txid=txid)["raw_hex"] == native_tx["raw_hex"]

                    # Now fund a second spend with the freshly confirmed
                    # change output and lose only its admission receipt.
                    Proxy.mode = "lost_receipt"
                    Proxy.methods.clear()
                    result = pay(port=proxy.server_port, amount=25000000, ok=False)
                    tx2 = re.search(r"reservation retained for ([a-f0-9]{64})", result).group(1)
                    assert Proxy.methods.count("submit_tx") == 1
                    restarted = json.loads(sender.read_bytes())["wallet"]
                    assert {k["index"] for k in restarted["keys"]} == {0, 1, 2, 3, 5}
                    assert restarted["pending_tx_raw"][tx2] == rpc(cp, token, "get_tx", txid=tx2)["raw_hex"]
                    saved = sender.read_bytes()
                    assert "no valid selection" in pay(amount=25000000, ok=False)
                    assert sender.read_bytes() == saved
                finally:
                    proxy.shutdown()
                    worker.join()
            encrypted = root / "encrypted.json"
            env = dict(os.environ, SCRUPLE_PASSPHRASE="disposable-payment-fixture")

            def protected(bin, *args, good=True, pass_env=env):
                result = subprocess.run([bin, *args], input="", text=True, capture_output=True,
                                        timeout=120, env=pass_env)
                assert (result.returncode == 0) == good, (args[0], result.stderr)
                return result.stdout if good else result.stderr

            created = protected(rust, "wallet", "new", "--wallet", str(encrypted))
            encrypted_payout = re.search(r"^\s*\[0\]\s+(xsl1:[0-9a-f]{64})$", created, re.M).group(1)
            # C is ahead of Rust after this step, but this test only needs
            # the C UTXO view and Rust's wallet reader as its independent oracle.
            mine(encrypted_payout, cp, c)
            mine(payout, cp, c)
            args = ("pay-devnet", "--wallet", str(encrypted), "--rpc", f"127.0.0.1:{cp}",
                    "--cookie", str(cookie), "--to", payee, "--amount-grains", "10000000",
                    "--max-fee-grains", "3000")
            before = encrypted.read_bytes()
            bad = dict(env, SCRUPLE_PASSPHRASE="wrong-fixture-password")
            assert "decryption failed" in protected(cli, *args, good=False, pass_env=bad)
            assert encrypted.read_bytes() == before
            encrypted_sent = protected(cli, *args)
            encrypted_txid = re.search(r"transaction: ([a-f0-9]{64}) ", encrypted_sent).group(1)
            assert rpc(cp, token, "get_tx", txid=encrypted_txid)["status"] == "mempool"
            sealed = json.loads(encrypted.read_bytes())
            assert sealed["encrypted"] and "wallet" not in sealed and "secret_key_hex" not in sealed
            exported = protected(rust, "wallet", "list", "--wallet", str(encrypted))
            assert "encrypted=true" in exported and "keys=2" in exported
    print("C/Rust payments matched inputs, change, txid and fees; exact C witness confirmed by Rust.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: wallet_payment_roundtrip.py RUST_NODE C_NODE C_WALLET")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
