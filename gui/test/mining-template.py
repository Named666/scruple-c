"""Private devnet template parity and simulated inconsistent RPC responses."""
from contextlib import contextmanager
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from subprocess import check_output
import sys
import time
from tempfile import TemporaryDirectory
from threading import Thread

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "devnet"))
from mine_roundtrip import node, rpc  # noqa: E402


@contextmanager
def mock(directory, initial, response, final=None, receipt=None, pause=None):
    calls = []
    secret = "a" * 64
    cookie = directory / "fake-cookie"
    cookie.write_text(secret)
    cookie.chmod(0o600)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.headers["X-Scruple-Cookie"] == secret
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            action = request["method"]
            calls.append(action)
            if pause == (action, calls.count(action)):
                time.sleep(0.35)
            if action == "info":
                result = initial if calls.count("info") == 1 or final is None else final
            elif action == "get_block_template":
                result = response
            elif action == "submit_block":
                # The unchanged header/body boundary is checked by the C client.
                assert request["params"]["block_hex"][:154] == response["block_hex"][:154]
                if receipt == "disconnect":
                    return
                result = receipt
            else:
                raise AssertionError(f"Unexpected RPC method {action}")
            body = json.dumps({"ok": True, "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port, cookie, calls
        finally:
            server.shutdown()
            worker.join()


def run(probe, c_node, rust):
    address = check_output([probe, "address"], text=True).strip()

    def check(port, cookie, expected, payout="fixture"):
        result = check_output([probe, f"127.0.0.1:{port}", cookie, payout], text=True, timeout=12).strip()
        assert result == expected, (result, expected)

    for index, exe in enumerate((c_node, rust)):
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            with node(exe, directory) as (port, secret):
                initial = rpc(port, secret, "info")
                fixture = rpc(port, secret, "get_block_template", address=address)
                check(port, directory / ".cookie", "ok 1")
                check(port, directory / ".cookie", "payout", payout="wrong network")
                assert rpc(port, secret, "info")["height"] == 0
                solved = check_output([probe, f"127.0.0.1:{port}", directory / ".cookie", "solve"],
                                      text=True, timeout=20).strip().split()
                block = rpc(port, secret, "get_block", height=1, verbose=True)
                assert solved == ["active", "1", block["hash"]], solved
                assert block["txs"][0]["outputs"][0]["addr_hash"] == "57" * 32
                check(port, directory / ".cookie", "ok 2")
                assert rpc(port, secret, "info")["height"] == 1
                check(port, directory / ".cookie", "job 1", payout="job cancelled")
                assert rpc(port, secret, "info")["height"] == 1
                check(port, directory / ".cookie", "job 0", payout="job active")
                active = rpc(port, secret, "get_block", height=2, verbose=True)
                assert active["txs"][0]["outputs"][0]["addr_hash"] == "57" * 32
            if index:
                continue

            def simulate(expected, template=fixture, first=initial, after=None, methods=None):
                with mock(directory, first, template, after) as (port, cookie, calls):
                    check(port, cookie, expected)
                    assert calls == (methods or ["info", "get_block_template", "info"]), calls

            simulate("ok 1")
            for key, value in (("target_bits_u32", 1), ("seed_hash", "b" * 64),
                               ("prev_hash", "c" * 64), ("timestamp", 0),
                               ("tx_count", 9), ("height", 2), ("block_hex", "00"),
                               ("header_hex", "a" * 170)):
                simulate("invalid", template={**fixture, key: value})
            # The full committed output is checked, not just the JSON echoes.
            other = deepcopy(fixture)
            pos = other["block_hex"].find("57" * 32, 170)
            assert pos > 170
            other["block_hex"] = other["block_hex"][:pos] + "58" * 32 + other["block_hex"][pos + 64:]
            simulate("invalid", template=other)
            simulate("network", first={**initial, "network": "mainnet"}, methods=["info"])
            simulate("network", first={**initial, "connected_peers": 1}, methods=["info"])
            simulate("invalid", first={**initial, "tip_hash": "a" * 64}, methods=["info"])
            simulate("changed", after={**initial, "height": 1, "header_height": 1, "tip_hash": "d" * 64})
            for receipt in ("disconnect", {"height": 1, "hash": "0" * 64, "became_tip": True}):
                with mock(directory, initial, fixture, receipt=receipt) as (port, cookie, calls):
                    check(port, cookie, "commit 6", payout="solve")
                    assert calls == ["info", "get_block_template", "info", "info", "info", "submit_block"]
            for pause, mode, expected, count in (
                (("info", 1), "job stop preparing", "job 1", (0, 3)),
                (("info", 3), "job stop checking", "job 1", (3, 4)),
                (("submit_block", 1), "job stop submitting", "job 6", (5,)),
            ):
                with mock(directory, initial, fixture, receipt="disconnect", pause=pause) as (port, cookie, calls):
                    check(port, cookie, expected, payout=mode)
                    assert len(calls) in count, calls
                    assert calls.count("submit_block") == (mode == "job stop submitting"), calls
    print("Private C/Rust block job: template, cancellation, exact active block, stale refusal and uncertain receipt")


if __name__ == "__main__":
    run(*sys.argv[1:])
