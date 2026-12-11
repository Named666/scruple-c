"""Check typed submission receipt and uncertainty without a network node."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time


def main(client):
    txid = "0a" * 32
    success = dict(ok=True, result=dict(txid=txid, bytes=1, fee=10000, fast_fluff=True))
    uncertain = "submission not confirmed"

    with TemporaryDirectory(prefix="xsl-submit-rpc-") as temp:
        cookie = Path(temp) / ".cookie"
        cookie.touch(0o600)
        cookie.write_text("5e" * 32 + "\n")

        def run(result, expected, status=200, delayed=False, tx="01"):
            requests = []

            class Response(BaseHTTPRequestHandler):
                def do_POST(self):
                    content = self.rfile.read(int(self.headers["Content-Length"]))
                    requests.append((self.headers["X-Scruple-Cookie"], json.loads(content)))
                    if delayed:
                        time.sleep(1.2)
                        return
                    reply = json.dumps(result).encode()
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(reply)))
                    self.end_headers()
                    self.wfile.write(reply)

                def log_message(self, *args):
                    pass

            with HTTPServer(("127.0.0.1", 0), Response) as server:
                thread = Thread(target=server.serve_forever)
                thread.start()
                try:
                    p = subprocess.run([client, f"127.0.0.1:{server.server_port}", str(cookie), txid, "short"],
                                       input=tx + "\n", capture_output=True, text=True, timeout=5)
                    assert p.returncode == 0 and p.stdout.startswith(expected), p
                    if tx == "01":
                        assert requests == [("5e" * 32, dict(method="submit_tx",
                            params=dict(tx_hex="01", fast_fluff=True)))], requests
                    else:
                        assert not requests
                finally:
                    server.shutdown()
                    thread.join()

        run(success, "verified")
        for bad in (dict(txid="1c" * 32), dict(fee=10001), dict(bytes=2), dict(fast_fluff=False)):
            run(dict(ok=True, result={**success["result"], **bad}), uncertain)
        run(dict(ok=False, error="invalid transaction"), "local RPC server rejected")
        run(dict(ok=False), uncertain)
        run({}, uncertain)
        run({}, uncertain, status=500)
        run({}, "RPC authentication failed", status=401)
        run(None, uncertain, delayed=True)
        run(success, "invalid request", tx='01"')
    print("Native RPC submit verifies the exact receipt, validates input, and never retries ambiguity.")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve(strict=True)))
