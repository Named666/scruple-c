"""A native wallet signs, durably reserves and sends synthetic coins on devnet."""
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


def run(binary, *args, ok=True):
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    p = subprocess.run([binary, *args], capture_output=True, text=True,
                       input="", timeout=90, env=env)
    assert (p.returncode == 0) == ok, (args[0], p.stdout, p.stderr)
    return p.stdout if ok else p.stderr


def main(rust, native, client):
    with TemporaryDirectory(prefix="xsl-wallet-send-devnet-") as temp:
        root = Path(temp)
        ref, c = root / "ref", root / "c"
        ref.mkdir()
        c.mkdir()
        sender, recipient = root / "sender.json", root / "recipient.json"
        payout = wallet(rust, sender)
        recipient_legacy = wallet(rust, recipient)

        def address(path, network="devnet"):
            view = run(client, "list", "--wallet", str(path), "--network", network)
            return re.search(r"\[0\] \(receive\) ([a-z0-9]+) ", view).group(1)

        own, payee = address(sender), address(recipient)
        log = c / "node.log"
        with node(rust, ref, txindex=True) as (rp, rt), following(
            native, c / "db", [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")
        ):
            cp = rpc_address(log)
            cookie = c / ".cookie"
            token = cookie.read_text().strip()

            def mine(blocks):
                run(rust, "mine", "--network", "devnet", "--rpc", f"127.0.0.1:{rp}",
                    "--data-dir", str(ref), "--blocks", str(blocks), "--to", payout)

            mine(3)
            creating = []
            for height in (1, 2, 3):
                block = rpc(rp, rt, "get_block", height=height, verbose=True)
                assert rpc(cp, token, "submit_block", block_hex=block["raw_hex"])["became_tip"]
                creating.append(block["txids"][0])

            def send(height, *, endpoint=cp, credential=cookie, ok=True, **overrides):
                opts = {"rpc": f"127.0.0.1:{endpoint}", "cookie": str(credential),
                        "wallet": str(sender), "coin": f"{height}:0:0",
                        "coin-txid": creating[height - 1], "from": own, "to": payee,
                        "amount-grains": "99990000", "fee-grains": "10000"}
                opts.update(overrides)
                args = [value for key, val in opts.items() for value in ("--" + key, val)]
                return run(client, "send-devnet", *args, ok=ok)

            def status(txid, endpoint=cp, credential=cookie, network="devnet", ok=True):
                saved = sender.read_bytes()
                value = run(client, "pending-status", "--wallet", str(sender), "--network", network,
                            "--rpc", f"127.0.0.1:{endpoint}", "--cookie", str(credential),
                            "--txid", txid, ok=ok)
                assert sender.read_bytes() == saved
                return value

            before = sender.read_bytes()
            assert "no saved pending transaction" in status("00" * 32, ok=False)
            assert "no matching mature coin" in send(3, ok=False)
            assert "no matching mature coin" in send(1, ok=False, **{"coin-txid": "00" * 32})
            assert "no matching mature coin" in send(1, ok=False, **{"fee-grains": "10001"})
            assert "invalid amount, fee, coin or devnet address" in send(1, ok=False, to=address(recipient, "testnet"))
            assert "invalid amount, fee, coin or devnet address" in send(1, ok=False, to=recipient_legacy)
            assert "matching signing key" in send(1, ok=False, **{"from": payee})
            assert sender.read_bytes() == before
            assert not rpc(cp, token, "mempool")["txs"]
            wrong = root / "wrong-net"
            wrong.mkdir()
            with node(rust, wrong, network="testnet") as (wrong_port, _):
                assert "not devnet" in send(1, endpoint=wrong_port, credential=wrong / ".cookie", ok=False)
                assert sender.read_bytes() == before

            first = re.search(r"transaction: ([0-9a-f]{64}) ", send(1)).group(1)
            copy = sender.read_bytes()
            assert "already reserved" in send(1, ok=False)
            assert sender.read_bytes() == copy

            # Second spend: a loopback fixture forwards the exact request to
            # the C node, rotates only the copy of the cookie after 'info',
            # then closes without the receipt. The CLI must not resubmit.
            relay_cookie = root / "forward.cookie"
            relay_cookie.touch(0o600)
            relay_cookie.write_text(token + "\n")
            calls = []

            class LoseReceipt(BaseHTTPRequestHandler):
                def do_POST(self):
                    data = self.rfile.read(int(self.headers["Content-Length"]))
                    method = json.loads(data)["method"]
                    supplied = self.headers["X-Scruple-Cookie"]
                    calls.append((method, supplied == token))
                    if method == "submit_tx":
                        assert len(json.loads(sender.read_bytes())["wallet"]["pending_spent"]) == 2
                    status, obj, _ = request("127.0.0.1", cp, payload=data, token=supplied)
                    if len(calls) == 1:
                        relay_cookie.write_text("ab" * 32 + "\n")
                    if method == "submit_tx":
                        assert obj["ok"], obj
                        return
                    payload = json.dumps(obj).encode()
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, *args):
                    pass

            with HTTPServer(("127.0.0.1", 0), LoseReceipt) as listener:
                thread = Thread(target=listener.serve_forever)
                thread.start()
                try:
                    failure = send(2, endpoint=listener.server_port, credential=relay_cookie, ok=False)
                finally:
                    listener.shutdown()
                    thread.join()
            second = re.search(r"reservation retained for ([0-9a-f]{64})", failure).group(1)
            assert calls == [(method, True) for method in ("info", "utxos", "info", "submit_tx")]
            assert "submission not confirmed" in failure
            for txid in (first, second):
                assert "exact signed transaction is in the mempool" in status(txid.upper())
                assert "unknown" in status(txid, endpoint=rp, credential=ref / ".cookie")
            assert "not on the requested network" in status(first, network="testnet", ok=False)

            payload = json.loads(sender.read_bytes())["wallet"]
            assert payload["pending_spent"] == [dict(height=h, tx_index=0, out_index=0) for h in (1, 2)]
            assert {entry["txid_hex"] for entry in payload["tx_history"]} == {first, second}
            listing = run(rust, "wallet", "list", "--wallet", str(sender))
            assert "pending_outgoing_utxos=2" in listing
            probe = run(rust, "send", "--wallet", str(sender), "--network", "devnet",
                        "--rpc", f"127.0.0.1:{rp}", "--data-dir", str(ref), "--to", payee,
                        "--coin", "1:0:0", "--send-max", ok=False)
            assert "locked" in probe

            pool = rpc(cp, token, "mempool")
            assert {row["txid"] for row in pool["txs"]} == {first, second}
            for txid in (first, second):
                exact = rpc(cp, token, "get_tx", txid=txid)["raw_hex"]
                assert exact == payload["pending_tx_raw"][txid]
                assert rpc(rp, rt, "submit_tx", tx_hex=exact)["txid"] == txid
            mine(1)
            block = rpc(rp, rt, "get_block", height=4, verbose=True)
            assert set(block["txids"][1:]) == {first, second}
            assert rpc(cp, token, "submit_block", block_hex=block["raw_hex"])["became_tip"]
            target = [recipient_legacy.split(":")[1]]
            left = rpc(cp, token, "utxos", addr_hashes=target)
            assert left == rpc(rp, rt, "utxos", addr_hashes=target)
            assert [u["utxo"]["output"]["amount"] for u in left] == [99_990_000, 99_990_000]
            for txid in (first, second):
                exact = f"confirmed at height 4 ({block['hash']})"
                assert exact in status(txid)
                assert exact in status(txid, endpoint=rp, credential=ref / ".cookie")

            # The get_tx reply alone is not proof of confirmation. Simulate
            # a different active tip on the follow-up lookup by height, and
            # separately the same claimed ID with different signed bytes.
            change = ["block"]

            class Unstable(BaseHTTPRequestHandler):
                def do_POST(self):
                    raw = self.rfile.read(int(self.headers["Content-Length"]))
                    method = json.loads(raw)["method"]
                    code, obj, _ = request("127.0.0.1", cp, payload=raw,
                                           token=self.headers["X-Scruple-Cookie"])
                    if method == "get_block" and change == ["block"]:
                        obj["result"]["hash"] = "00" * 32
                    elif method == "get_block" and change == ["body"]:
                        body = obj["result"]["raw_hex"]
                        obj["result"]["raw_hex"] = body[:-2] + ("00" if body[-2:] != "00" else "01")
                    elif method == "get_tx" and change == ["tx"]:
                        body = obj["result"]["raw_hex"]
                        obj["result"]["raw_hex"] = body[:-2] + ("00" if body[-2:] != "00" else "01")
                    result = json.dumps(obj).encode()
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(result)))
                    self.end_headers()
                    self.wfile.write(result)

                def log_message(self, *args):
                    pass

            with HTTPServer(("127.0.0.1", 0), Unstable) as listener:
                thread = Thread(target=listener.serve_forever)
                thread.start()
                try:
                    assert "unknown" in status(first, endpoint=listener.server_port)
                    change[:] = ["body"]
                    assert "unknown" in status(first, endpoint=listener.server_port)
                    change[:] = ["tx"]
                    assert "different signed bytes" in status(first, endpoint=listener.server_port, ok=False)
                finally:
                    listener.shutdown()
                    thread.join()
    print("Two C wallet sends confirmed on both nodes; pending status verifies exact bytes and active blocks.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: wallet_send_devnet_roundtrip.py RUST_NODE C_NODE C_WALLET")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
