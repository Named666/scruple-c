"""Wallet payment confirmation tests against an already isolated devnet node."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import select
import subprocess
import sys
from threading import Thread
from urllib.request import Request, urlopen

binary, wallet_file, addr, cookie_file, miner, funding = sys.argv[1:]
wallet, cookie = Path(wallet_file), Path(cookie_file)
node_token = cookie.read_text().strip()
original_wallet = wallet.read_bytes()
unrelated = "xsl1:" + "11" * 32
selected = os.environ.get("SCRUPLE_SELECTED_REVIEW_FIXTURE") == "1"


def rpc(method, **params):
    body = json.dumps(dict(method=method, params=params)).encode()
    with urlopen(Request(f"http://{addr}/", data=body,
                         headers={"Content-Type": "application/json", "X-Scruple-Cookie": node_token}),
                 timeout=5) as response:
        reply = json.load(response)
    assert reply["ok"], method
    return reply["result"]


def mine(recipient=unrelated):
    subprocess.run([miner, "mine", "--network", "devnet", "--rpc", addr, "--data-dir",
                    str(cookie.parent), "--blocks", "1", "--to", recipient],
                   check=True, timeout=60, stdout=subprocess.DEVNULL)


@contextmanager
def review(mode, endpoint=addr):
    mode = "selected-" + mode if selected else mode
    p = subprocess.Popen([binary, wallet, endpoint, cookie, mode], text=True,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert select.select([p.stdout], [], [], 25)[0], "review did not finish"
        assert p.stdout.readline().strip() == "review-ready"
        yield p
    finally:
        if p.poll() is None:
            p.kill()
        p.wait(timeout=5)


def confirm(p):
    output, _ = p.communicate("\n", timeout=50)
    assert p.returncode == 0
    return output.strip()


assert rpc("info")["network"] == "devnet"
assert not rpc("peers")
assert rpc("info")["height"] == 2


def observe(txid, result, endpoint=addr):
    before = wallet.read_bytes()
    subprocess.run([binary, wallet, endpoint, cookie, "observe", txid, result],
                   check=True, timeout=25)
    assert wallet.read_bytes() == before


def bump_witness(txid, result, endpoint=addr, mode="bump-witness"):
    before = wallet.read_bytes()
    subprocess.run([binary, wallet, endpoint, cookie, mode, txid, result],
                   check=True, timeout=25)
    assert wallet.read_bytes() == before


def history(txid, result):
    before = wallet.read_bytes()
    subprocess.run([binary, wallet, addr, cookie, "history", txid, result],
                   check=True, timeout=25)
    assert wallet.read_bytes() == before


def reservations(txid, result):
    before = wallet.read_bytes()
    subprocess.run([binary, wallet, addr, cookie, "reservations", txid, result],
                   check=True, timeout=25)
    assert wallet.read_bytes() == before


reservations("-", "empty")
history("-", "mined")
observe("12" * 32, "missing")

for mode in ("expired-lease", "lease-wrong-pass"):
    with review(mode) as p:
        assert not confirm(p)
    assert wallet.read_bytes() == original_wallet
    assert not rpc("mempool")["txs"]

with review("changed") as p:
    wallet.write_bytes(original_wallet + b"\n")
    edited = wallet.read_bytes()
    assert not confirm(p)
    assert wallet.read_bytes() == edited
    wallet.write_bytes(original_wallet)
assert not rpc("mempool")["txs"]

with review("changed") as p:
    mine()
    assert not confirm(p)
assert wallet.read_bytes() == original_wallet
assert not rpc("mempool")["txs"]


class Proxy(BaseHTTPRequestHandler):
    methods = []
    utxo_calls = 0

    def log_message(self, *_):
        pass

    def do_POST(self):
        assert self.headers["X-Scruple-Cookie"] == node_token
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = q["method"]
        self.methods.append(method)
        assert method in ("info", "utxos"), "changed input reached a mutation"
        result = rpc(method, **q["params"])
        if method == "utxos":
            self.__class__.utxo_calls += 1
            if self.utxo_calls == (3 if selected else 2):
                assert len(result) == 1 and result[0]["mature"]
                result[0]["utxo"]["txid"][0] ^= 1  # Same outpoint and amount, different creating transaction.
        data = json.dumps({"ok": True, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


with HTTPServer(("127.0.0.1", 0), Proxy) as server:
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with review("changed", f"127.0.0.1:{server.server_port}") as p:
            assert not confirm(p)
    finally:
        server.shutdown()
        thread.join()
    queries = 3 if selected else 2
    assert Proxy.utxo_calls == queries
    assert Proxy.methods == ["info", "utxos", "info"] * queries
assert wallet.read_bytes() == original_wallet
assert not rpc("mempool")["txs"]

with review("sent") as p:
    # A reload at confirmation would reject the replacement cookie. The
    # real node still authorizes its original session credential.
    saved_cookie = cookie.read_bytes()
    try:
        cookie.write_text("cd" * 32 + "\n")
        txid = confirm(p)
    finally:
        cookie.write_bytes(saved_cookie)
assert wallet.read_bytes() != original_wallet
tx = rpc("get_tx", txid=txid)
assert tx["status"] == "mempool" and tx["fee"] == 341 and tx["bytes"] == 341
observe(txid, "mempool")
bump_witness(txid, "mempool")
bump_witness(txid, "mempool", mode="bump-inputs")


class BumpWitnessProxy(BaseHTTPRequestHandler):
    fault = ""
    seen = []

    def do_POST(self):
        assert self.headers["X-Scruple-Cookie"] == node_token
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = q["method"]
        self.seen.append(method)
        assert method in ("info", "get_tx", "utxos")
        result = rpc(method, **q["params"])
        if method == "get_tx":
            if self.fault == "flagged":
                result["double_spend_detected"] = True
            elif self.fault == "fee":
                result["fee"] = 340
            elif self.fault == "bad-fee" or (self.fault == "changed-fee" and self.seen.count("get_tx") == 2):
                result["fee"] = 342
            elif self.fault == "mismatch":
                raw = result["raw_hex"]
                result["raw_hex"] = raw[:-1] + ("0" if raw[-1] != "0" else "1")
        elif method == "utxos":
            assert len(result) == 1
            if self.fault == "missing-coin":
                result = []
            elif self.fault == "duplicate-coin":
                result *= 2
            elif self.fault == "creating-txid":
                result[0]["utxo"]["txid"][0] ^= 1
            elif self.fault == "immature":
                result[0]["mature"] = False
        elif self.fault == "stale" and self.seen.count("info") == 2:
            tip = result["tip_hash"]
            result["tip_hash"] = ("0" if tip[0] != "0" else "1") + tip[1:]
        payload = json.dumps({"ok": True, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        pass


for fault in ("flagged", "fee", "mismatch", "stale"):
    BumpWitnessProxy.fault = fault
    BumpWitnessProxy.seen = []
    with HTTPServer(("127.0.0.1", 0), BumpWitnessProxy) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            expected = fault if fault in ("mismatch", "stale") else "not-in-mempool"
            bump_witness(txid, expected, f"127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
            thread.join()
    assert BumpWitnessProxy.seen == (["info", "get_tx", "info"] if fault == "stale" else ["info", "get_tx"])

for fault in ("missing-coin", "duplicate-coin", "creating-txid", "immature", "bad-fee", "changed-fee", "stale"):
    BumpWitnessProxy.fault = fault
    BumpWitnessProxy.seen = []
    with HTTPServer(("127.0.0.1", 0), BumpWitnessProxy) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            bump_witness(txid, "stale" if fault == "stale" else "mismatch",
                         f"127.0.0.1:{server.server_port}", mode="bump-inputs")
        finally:
            server.shutdown()
            thread.join()
    expected = ["info", "get_tx", "utxos"]
    if fault in ("stale", "changed-fee"):
        expected.append("get_tx")
    if fault == "stale":
        expected.append("info")
    assert BumpWitnessProxy.seen == expected
print("Fee-bump input witness verified exact maturity, creating txid, signatures, fee and tip.", flush=True)

history(txid, "mempool")
reservations(txid, "held")
mine()
assert rpc("get_tx", txid=txid)["status"] == "confirmed"
observe(txid, "confirmed")
bump_witness(txid, "not-in-mempool")
bump_witness(txid, "not-in-mempool", mode="bump-inputs")
history(txid, "confirmed")
reservations(txid, "held")
wallet.chmod(0o644)
try:
    observe(txid, "unsafe-file")
finally:
    wallet.chmod(0o600)


class ReplacedTip(Proxy):
    info_calls = 0
    methods = []

    def do_POST(self):
        assert self.headers["X-Scruple-Cookie"] == node_token
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = q["method"]
        self.methods.append(method)
        assert method in ("info", "get_tx", "get_block")
        result = rpc(method, **q["params"])
        if method == "info":
            self.__class__.info_calls += 1
            if self.info_calls == 2:
                h = result["tip_hash"]
                result["tip_hash"] = ("0" if h[0] != "0" else "1") + h[1:]
        data = json.dumps({"ok": True, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


with HTTPServer(("127.0.0.1", 0), ReplacedTip) as server:
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        observe(txid, "stale", f"127.0.0.1:{server.server_port}")
    finally:
        server.shutdown()
        thread.join()
    assert ReplacedTip.methods == ["info", "get_tx", "get_block", "info"]

coins = rpc("utxos", addr_hashes=["71" + "00" * 31])
assert len(coins) == 1 and coins[0]["utxo"]["output"]["amount"] == 10000000
if selected:
    mine(funding)
    selected_height = rpc("info")["height"]
    mine()  # Mature the new coinbase, with older transaction change still live.
    with review("newest-sent") as p:
        newer_txid = confirm(p)
    exact = rpc("get_tx", txid=newer_txid)
    assert exact["status"] == "mempool"
    assert [(i["height"], i["tx_index"], i["out_index"]) for i in exact["inputs"]] == [(selected_height, 0, 0)]
    mine()
    assert rpc("get_tx", txid=newer_txid)["status"] == "confirmed"
    print("With another live wallet coin available, the exact selected outpoint was the only input.")

if os.environ.get("SCRUPLE_SWEEP_REVIEW_FIXTURE") == "1":
    if not selected:
        mine(funding)
        mine()
    previous = wallet.read_bytes()
    with review("sweep-changed") as p:
        assert wallet.read_bytes() == previous
        mine()
        assert not confirm(p)
    assert wallet.read_bytes() == previous
    assert not rpc("mempool")["txs"]
    with review("sweep-sent") as p:
        assert wallet.read_bytes() == previous
        swept_txid = confirm(p)
    swept = rpc("get_tx", txid=swept_txid)
    assert swept["status"] == "mempool"
    assert len(swept["outputs"]) == 1 and swept["fee"] == 7 * swept["bytes"]
    assert len(swept["inputs"]) == (1 if selected else 2)
    mine()
    assert rpc("get_tx", txid=swept_txid)["status"] == "confirmed"
    print("One-output Send Max confirmed at 7 gr/B; stale review left wallet unmodified.")

print(("Selected-input review" if selected else "Automatic review") +
      " refused changed wallet, tip and creating txid; exact devnet payment confirmed once.")
print("Desktop observer distinguished mempool, exact confirmation and same-height tip change without writing the wallet.")
print("Recent history matched mined, pending outgoing and confirmed outgoing amounts and fees.")
print("Local reservation inspection leaves locks unchanged before and after confirmation.")
