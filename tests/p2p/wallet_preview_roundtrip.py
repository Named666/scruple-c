"""An authenticated native wallet quote matches pinned Rust without writes."""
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


def main(rust, native, cli, oracle):
    clean = dict(os.environ)
    clean.pop("SCRUPLE_PASSPHRASE", None)

    def run(program, *args, ok=True, env=clean):
        p = subprocess.run([program, *args], capture_output=True, text=True, input="",
                           env=env, timeout=120)
        assert (p.returncode == 0) == ok, (args[0], p.stderr)
        if not ok:
            assert not p.stdout
        return p.stdout if ok else p.stderr

    with TemporaryDirectory(prefix="xsl-wallet-preview-") as tmp:
        root = Path(tmp)
        ref, c = root / "rust", root / "c"
        ref.mkdir()
        c.mkdir()
        sender, recipient = root / "sender.json", root / "recipient.json"
        payout = wallet(rust, sender)
        wallet(rust, recipient)
        payee = re.search(r"\[0\] \(receive\) ([a-z0-9]+) ",
                          run(cli, "list", "--wallet", str(recipient), "--network", "devnet")).group(1)

        log = c / "node.log"
        with node(rust, ref) as (rp, rtoken), following(
            native, c / "db", [], log, extra=("--rpc", "127.0.0.1:0")
        ):
            cp = rpc_address(log)
            ccookie, rcookie = c / ".cookie", ref / ".cookie"
            ctoken = ccookie.read_text().strip()
            run(rust, "mine", "--network", "devnet", "--data-dir", str(ref), "--rpc",
                f"127.0.0.1:{rp}", "--blocks", "5", "--to", payout)
            for h in range(1, 6):
                block = rpc(rp, rtoken, "get_block", height=h)
                assert rpc(cp, ctoken, "submit_block", block_hex=block["raw_hex"])["became_tip"]

            p = json.loads(sender.read_bytes())
            p["wallet"]["frozen_outpoints"] = [dict(height=1, tx_index=0, out_index=0)]
            p["wallet"]["pending_spent"] = [dict(height=2, tx_index=0, out_index=0)]
            sender.write_text(json.dumps(p))

            def preview(*more, port=cp, cookie=ccookie, path=sender, address=payee, ok=True, env=clean):
                before, paths = path.read_bytes(), set(root.iterdir())
                output = run(cli, "preview", "--wallet", str(path), "--network", "devnet",
                             "--rpc", f"127.0.0.1:{port}", "--cookie", str(cookie),
                             "--to", address, *more, ok=ok, env=env)
                assert path.read_bytes() == before and set(root.iterdir()) == paths
                return json.loads(output) if ok else output

            rows = rpc(rp, rtoken, "utxos", addr_hashes=[payout.split(":")[1]])
            eligible = [row for row in rows if row["mature"] and row["outpoint"]["height"] not in (1, 2)]
            assert sorted(row["outpoint"]["height"] for row in eligible) == [3, 4]
            points = {f'{p["height"]}:{p["tx_index"]}:{p["out_index"]}': row for row in eligible
                      for p in (row["outpoint"],)}
            for amount, mode in ((150000000, ["--amount-grains", "150000000"]), (None, ["--send-max"])):
                args = ["--fee-rate", "4", "--fee-floor-grains", "1000", *mode]
                estimate = preview(*args)
                assert estimate == preview(*args, port=rp, cookie=rcookie)
                reference = [1, int(amount is not None), amount or 0, 4, 1000, len(eligible)]
                for row in eligible:
                    op = row["outpoint"]
                    reference.extend((op["height"], op["tx_index"], op["out_index"], 0, 1,
                                      row["utxo"]["output"]["amount"]))
                expected = subprocess.check_output([oracle, "select"], text=True,
                                              input=" ".join(map(str, reference)) + "\n").split()
                fields = ("bytes", "fee_grains", "send_grains", "change_grains", "absorbed_grains")
                assert [estimate[key] for key in fields] == list(map(int, expected[:5]))
                assert (len(estimate["inputs"]), estimate["outputs"]) == tuple(map(int, expected[5:7]))
                assert [row["outpoint"] for row in estimate["inputs"]] == expected[7:]
                for row in estimate["inputs"]:
                    u = points[row["outpoint"]]["utxo"]
                    assert row["creating_txid"] == bytes(u["txid"]).hex()
                    assert row["amount_grains"] == u["output"]["amount"]
                assert estimate["tip_height"] == 5
                assert estimate["tip_hash"] == rpc(rp, rtoken, "info")["tip_hash"]

            wrong = root / "wrong.cookie"
            wrong.touch(0o600)
            wrong.write_text("1a" * 32 + "\n")
            assert "authentication" in preview("--send-max", cookie=wrong, ok=False).lower()
            assert "Bech32m" in preview("--send-max", address=payout, ok=False)
            assert "insufficient" in preview("--amount-grains", "300000000", ok=False)

            class Fixture(BaseHTTPRequestHandler):
                calls = []
                mode = "change"

                def do_POST(self):
                    data = self.rfile.read(int(self.headers["Content-Length"]))
                    method = json.loads(data)["method"]
                    self.calls.append(method)
                    assert method in ("info", "utxos")
                    assert self.headers["X-Scruple-Cookie"] == ctoken
                    status, body, _ = request("127.0.0.1", cp, payload=data, token=ctoken)
                    if self.mode == "change" and self.calls == ["info", "utxos", "info"]:
                        body["result"]["tip_hash"] = "19" * 32
                    if self.mode == "network" and method == "info":
                        body["result"]["network"] = "testnet"
                    if self.mode == "unowned" and method == "utxos":
                        body["result"][0]["utxo"]["output"]["addr_hash"] = [47] * 32
                    if self.mode == "maturity" and method == "utxos":
                        body["result"][-1]["mature"] = not body["result"][-1]["mature"]
                    if self.mode == "cookie" and self.calls == ["info"]:
                        shadow.write_text("ab" * 32 + "\n")
                    encoded = json.dumps(body).encode()
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(encoded)))
                    self.end_headers()
                    self.wfile.write(encoded)

                def log_message(self, *_):
                    pass

            shadow = root / "shadow.cookie"
            shadow.touch(0o600)
            shadow.write_text(ctoken + "\n")
            with HTTPServer(("127.0.0.1", 0), Fixture) as proxy:
                worker = Thread(target=proxy.serve_forever, daemon=True)
                worker.start()
                try:
                    port = proxy.server_address[1]
                    assert "tip" in preview("--send-max", port=port, ok=False)
                    assert Fixture.calls == ["info", "utxos", "info"]
                    for mode in ("unowned", "maturity"):
                        Fixture.mode = mode
                        Fixture.calls.clear()
                        assert "UTXO response" in preview("--send-max", port=port, ok=False)
                        assert Fixture.calls == ["info", "utxos"]
                    Fixture.mode = "network"
                    Fixture.calls.clear()
                    assert "network" in preview("--send-max", port=port, ok=False)
                    assert Fixture.calls == ["info"]
                    Fixture.mode = "cookie"
                    Fixture.calls.clear()
                    assert preview("--send-max", port=port, cookie=shadow) == preview("--send-max")
                    assert Fixture.calls == ["info", "utxos", "info"]
                finally:
                    proxy.shutdown()
                    worker.join(5)
            encrypted = root / "encrypted.json"
            protected = dict(clean, SCRUPLE_PASSPHRASE="ephemeral-preview-fixture")
            run(rust, "wallet", "new", "--wallet", str(encrypted), env=protected)
            enc_address = re.search(r"\[0\] \(receive\) ([a-z0-9]+) ",
                                    run(cli, "list", "--wallet", str(encrypted),
                                        "--network", "devnet", env=protected)).group(1)
            run(rust, "mine", "--network", "devnet", "--data-dir", str(ref), "--rpc", f"127.0.0.1:{rp}",
                "--blocks", "2", "--to", enc_address)
            for h in (6, 7):
                block = rpc(rp, rtoken, "get_block", height=h)
                assert rpc(cp, ctoken, "submit_block", block_hex=block["raw_hex"])["became_tip"]
            quote = preview("--send-max", path=encrypted, env=protected)
            assert quote == preview("--send-max", path=encrypted, env=protected, port=rp, cookie=rcookie)
            assert [item["outpoint"] for item in quote["inputs"]] == ["6:0:0"]
            denied = preview("--send-max", path=encrypted, ok=False,
                             env=dict(clean, SCRUPLE_PASSPHRASE="wrong-fixture-passphrase"))
            assert "decryption failed" in denied
            assert not rpc(rp, rtoken, "mempool")["txs"] and not rpc(cp, ctoken, "mempool")["txs"]
    print("Read-only wallet preview matches Rust selection/fees over actual C and Rust RPC "
          "and refuses stale tips, ineligible rows, and untrusted credentials.")


if __name__ == "__main__":
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
