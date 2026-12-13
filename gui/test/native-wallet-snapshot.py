"""A private synthetic node changes tip and rotates its cookie mid-read."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread


with TemporaryDirectory(prefix="scruple-desktop-tip-") as temp:
    root = Path(temp)
    wallet = root / "wallet.json"
    cookie = root / ".cookie"
    original_token = "8" * 64
    cookie.touch(mode=0o600)
    cookie.write_text(original_token)
    binary = str(Path(sys.argv[1]).resolve())
    subprocess.run([binary, "create", wallet], stdout=subprocess.DEVNULL, check=True, timeout=45)
    original_wallet = wallet.read_bytes()
    seen = []
    query_method = "utxos"
    mode = "stale"

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            assert self.headers["X-Scruple-Cookie"] == original_token
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(q["method"])
            if mode == "browse":
                if q["method"] == "info":
                    data = {"height": 2, "tip_hash": ("2" if len(seen) >= 8 else "1") * 64,
                            "network": "devnet"}
                else:
                    assert q["method"] == "address_history"
                    p = q["params"]
                    assert p["offset"] in (0, 20) and p["limit"] == 21
                    assert p["include_mempool"] is False and len(p["addr_hashes"]) == 2
                    data = [dict(txid=f"{i:064x}", direction="received", amount=5000, fee=0,
                                 block_height=1, timestamp=1000, confirmations=2)
                            for i in range(p["offset"], 21)]
            elif len(seen) == 1:
                assert q["method"] == "info"
                data = {"height": 2, "tip_hash": "1" * 64, "network": "devnet"}
                cookie.write_text("9" * 64)
            elif len(seen) == 2:
                assert q["method"] == query_method and len(q["params"]["addr_hashes"]) == 2
                data = []
                if query_method == "address_history":
                    assert q["params"]["limit"] == 21 and q["params"]["include_mempool"] is True
                    if mode != "stale":
                        data = [dict(txid=f"{i:064x}", direction="received", amount=5000, fee=0,
                                     block_height=None, timestamp=None, confirmations=0)
                                for i in range(21)]
                        if mode == "malformed":
                            data[0]["confirmations"] = 1
            else:
                assert q["method"] == "info"
                data = {"height": 2, "tip_hash": ("2" if mode == "stale" else "1") * 64,
                        "network": "devnet"}  # A different hash means a same-height reorg.
            body = json.dumps({"ok": True, "result": data}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    for command, query_method, mode in [
        ("desktop-stale", "utxos", "stale"),
        ("receive-stale", "seen_addresses", "stale"),
        ("history-stale", "address_history", "stale"),
        ("history-page", "address_history", "page"),
        ("history-malformed", "address_history", "malformed"),
        ("history-browse", "address_history", "browse"),
    ]:
        seen.clear()
        cookie.write_text(original_token)
        with HTTPServer(("127.0.0.1", 0), Fixture) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                subprocess.run([binary, command, wallet, f"127.0.0.1:{server.server_port}", cookie],
                               check=True, timeout=30)
            finally:
                server.shutdown()
                thread.join()
        expected = ["info", query_method, "info"]
        assert seen == (expected * 2 + ["info", "info"] if mode == "browse" else expected)
        assert wallet.read_bytes() == original_wallet
print("Desktop balance, next receive, and history refuse mixed tips without reloading cookies.")
print("Desktop history bounds its page and rejects inconsistent confirmations.")
print("Confirmed browsing has stable offsets and rejects a changed wallet key set or tip.")

with TemporaryDirectory(prefix="scruple-local-reservation-") as temp:
    root = Path(temp)
    wallet = root / "reservation.json"
    wallet.touch(mode=0o600)
    point = {"height": 2, "tx_index": 0, "out_index": 0}
    for command, result in [
        ("reservations-unlinked", {"pending_spent": [point]}),
        ("reservations-invalid", {"pending_spent": [point, point]}),
        ("reservations-invalid", {"pending_spent": [point], "pending_tx_raw": {"ab" * 32: "ff"}}),
        ("reservations-unsafe", {"pending_spent": [point]}),
    ]:
        wallet.write_text(json.dumps(result))
        if command == "reservations-unsafe":
            wallet.chmod(0o644)
        before = wallet.read_bytes()
        subprocess.run([binary, command, wallet], check=True, timeout=30)
        assert wallet.read_bytes() == before
print("Orphaned, duplicate, malformed and unsafe-mode reservation fixtures passed.")

with TemporaryDirectory(prefix="scruple-desktop-coins-") as temp:
    root = Path(temp)
    wallet = root / "wallet.json"
    cookie = root / ".cookie"
    cookie.touch(mode=0o600)
    cookie.write_text("c" * 64)
    subprocess.run([binary, "coins-fixture", wallet], check=True, timeout=30)
    state = json.loads(wallet.read_bytes())
    payload = state["wallet"]
    payload["frozen_outpoints"] = [{"height": 3, "tx_index": 2, "out_index": 0}]
    payload["pending_spent"] = [{"height": 3, "tx_index": 2, "out_index": 1}]
    payload["labels"] = {"3:2:0": "keep frozen", "3:1:1": "x" * 256}
    wallet.write_text(json.dumps(state))
    before = wallet.read_bytes()
    seen = []

    def row(h, tx, out, mature=True, amount=7000):
        return {"outpoint": {"height": h, "tx_index": tx, "out_index": out},
                "utxo": {"output": {"amount": amount, "addr_hash": [1] * 32, "addr_version": 1},
                         "txid": [h] * 32, "is_coinbase": h == 4},
                "mature": mature}

    class CoinFixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            assert self.headers["X-Scruple-Cookie"] == "c" * 64
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = req["method"]
            seen.append(method)
            if method == "info":
                reorg = (mode == "coins-stale" and len(seen) == 3
                         or mode in ("coins-freeze-reorg", "coins-selected-reorg") and len(seen) == 6)
                tip = "2" if reorg else "1"
                data = {"height": 4, "tip_hash": tip * 64, "network": "devnet"}
            else:
                assert method == "utxos" and len(req["params"]["addr_hashes"]) == 1
                data = [row(3, 2, 1), row(4, 0, 0, mature=False), row(3, 1, 1), row(1, 9, 0),
                        row(3, 2, 0), row(3, 2, 0)]
                if mode.startswith("coins-selected"):
                    data.append(row(2, 0, 0, amount=100000))
                if mode == "coins-conflict":
                    data.append(row(3, 2, 0, amount=8000))
                if mode != "coins-foreign":
                    for entry in data:
                        entry["utxo"]["output"]["addr_hash"] = list(bytes.fromhex(req["params"]["addr_hashes"][0]))
            body = json.dumps({"ok": True, "result": data}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    for mode in ("coins-classify", "coins-stale", "coins-conflict", "coins-foreign", "coins-freeze-reorg",
                 "coins-selected", "coins-selected-reorg"):
        seen.clear()
        with HTTPServer(("127.0.0.1", 0), CoinFixture) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                subprocess.run([binary, mode, wallet, f"127.0.0.1:{server.server_port}", cookie],
                               check=True, timeout=30)
            finally:
                server.shutdown()
                worker.join()
        if mode in ("coins-conflict", "coins-foreign"):
            assert seen == ["info", "utxos"]
        else:
            passes = 5 if mode == "coins-selected" else 2 if mode.endswith("-reorg") else 1
            assert seen == ["info", "utxos", "info"] * passes
        assert wallet.read_bytes() == before
print("Coin rows match Rust ordering and spendability; stale tips and inconsistent duplicates are rejected.")
print("Freeze refuses a same-height reorg immediately before writing, leaving the wallet unchanged.")
print("Selected quotes exclude unselected coins, reject non-spendable inputs and refuse a same-height reorg.")
