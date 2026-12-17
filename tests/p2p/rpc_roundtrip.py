"""Differential local HTTP/RPC test against the pinned Rust implementation."""
import base64
import http.client
import json
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_until
from sync_roundtrip import node, wallet, wait_peer


def request(host, port, payload=b'{"method":"info"}', token=None, method="POST", extra=None):
    headers = {} if token is None else {"X-Scruple-Cookie": token}
    headers.update(extra or {})
    conn = http.client.HTTPConnection(host, int(port), timeout=8)
    try:
        conn.request(method, "/", body=payload, headers=headers)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read()), dict(resp.getheaders())
    finally:
        conn.close()


def rpc_address(log):
    return wait_until(lambda: re.search(r"RPC listening on 127\.0\.0\.1:(\d+)\.", log.read_text()), 10).group(1)


def raw_headers(port, data):
    with socket.create_connection(("127.0.0.1", int(port)), timeout=8) as peer:
        peer.sendall(data)
        with peer.makefile("rb") as incoming:
            return int(incoming.readline().split()[1])


def main(rust, binary, sync):
    with tempfile.TemporaryDirectory(prefix="xsl-rpc-parity-") as temp:
        root = Path(temp)
        c, r = root / "native", root / "reference"
        c.mkdir()
        r.mkdir()
        db, log, cookie = c / "chain.sqlite3", c / "c.log", c / ".cookie"
        with following(binary, db, [], log):
            assert not cookie.exists() and "RPC listening" not in log.read_text()

        public = subprocess.run([binary, "devnet", str(c / "new.sqlite3"), "127.0.0.1", "0",
                                 "--rpc", "0.0.0.0:0"], capture_output=True, timeout=5)
        assert public.returncode == 2 and not (c / "new.sqlite3").exists(), public
        owner = wallet(rust, root / "owner.json")
        with node(rust, r, p2p=True) as (rport, rtoken):
            subprocess.run([rust, "mine", "--network", "devnet", "--rpc", f"127.0.0.1:{rport}",
                            "--data-dir", str(r), "--blocks", "3", "--to", owner],
                           check=True, capture_output=True, timeout=40)
            subprocess.run([sync, "devnet", str(db), "127.0.0.1", wait_peer(r)],
                           check=True, capture_output=True, timeout=40)
            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0")):
                cp = rpc_address(log)
                ctoken = cookie.read_text().strip()
                assert re.fullmatch("[0-9a-f]{64}", ctoken)
                assert stat.S_IMODE(cookie.stat().st_mode) == 0o600
                def quiet_reference():
                    info = request("127.0.0.1", rport, token=rtoken)[1]["result"]
                    return info if not info["connected_peers"] and not info["peers"] else None
                rust_info = wait_until(quiet_reference, 10)
                for payload in (b'{"method":"info"}', b'{"params":null,"method":"in\\u0066o"}',
                                b'{"method":"info","params":{"nested":[{"value":"\\ud83d\\udc0d"}]}}'):
                    status, result, _ = request("127.0.0.1", cp, payload=payload, token=ctoken)
                    assert status == 200 and result == {"ok": True, "result": rust_info}, (result, rust_info)
                assert rust_info["height"] == 3 and rust_info["utxo_count"] == 3

                for port, token in ((rport, rtoken), (cp, ctoken)):
                    no_auth = request("127.0.0.1", port, payload=b"")
                    assert no_auth[0] == 401 and no_auth[2]["WWW-Authenticate"] == 'Basic realm="scruple-rpc"'
                    assert no_auth[1]["error"] == "unauthorized: missing or invalid RPC cookie"
                    assert request("127.0.0.1", port, token="0"*64, payload=b"")[0] == 401
                    for raw in (token, "__cookie__:" + token):
                        auth = base64.b64encode(raw.encode()).decode()
                        response = request("127.0.0.1", port, extra={"Authorization": "Basic " + auth})
                        assert response[0] == 200 and response[1]["result"] == rust_info
                    assert request("127.0.0.1", port, token=token, method="GET", payload=b"")[0] == 405
                    params = request("127.0.0.1", port, token=token, payload=b'{"method":"info","params":[]}')
                    assert params[:2] == (200, {"ok": False, "error": "'params' must be a JSON object"})
                    assert raw_headers(port, b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n") == 400
                    assert raw_headers(port, b"POST / HTTP/1.1\r\nContent-Length: 2\r\n"
                                             b"Content-Length: 2\r\n\r\n") == 400
                    assert raw_headers(port, b"POST / HTTP/1.1\r\nContent-Length: 2065537\r\n\r\n") == 413
                    assert raw_headers(port, b"POST / HTTP/1.1\r\nX-Test: " + b"x" * 8192 + b"\r\n\r\n") == 431
                    malformed = request("127.0.0.1", port, token=token,
                                        payload=b'{"method":"info","params":{"x":01}}')
                    assert malformed[0] == 200 and malformed[1]["error"].startswith("invalid RPC JSON")

                # C must deliver a complete rejection before waiting for the
                # remainder of a small unauthenticated request.
                with socket.create_connection(("127.0.0.1", int(cp)), timeout=2) as partial:
                    partial.sendall(b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\na")
                    with partial.makefile("rb") as incoming:
                        assert b"401 Unauthorized" in incoming.readline()
                        partial.sendall(b"bc")
                        headers = {}
                        while (line := incoming.readline()) != b"\r\n":
                            key, val = line.split(b":", 1)
                            headers[key.lower()] = val.strip()
                        body = incoming.read(int(headers[b"content-length"]))
                        assert "unauthorized" in json.loads(body)["error"]
                        assert incoming.read() == b""

                cli = subprocess.run([rust, "info", "--network", "devnet", "--data-dir", str(c),
                                      "--rpc", f"127.0.0.1:{cp}"],
                                     text=True, capture_output=True, check=True, timeout=15)
                assert rust_info["tip_hash"] in cli.stdout
            with following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (proc, _):
                cp = rpc_address(log)
                new = cookie.read_text().strip()
                assert new != ctoken and request("127.0.0.1", cp, token=ctoken, payload=b"")[0] == 401
                assert request("127.0.0.1", cp, token=new)[1]["result"]["txindex"] is True
                with socket.create_connection(("127.0.0.1", int(cp)), timeout=2) as partial:
                    partial.sendall(b"P")
                    proc.terminate()
                    assert proc.wait(timeout=4) == 0
        original = "unrelated existing file\n"
        cookie.write_text(original)
        refused = subprocess.run([binary, "devnet", str(db), "127.0.0.1", "0",
                                  "--rpc", "127.0.0.1:0"], capture_output=True, timeout=8)
        assert refused.returncode == 1 and cookie.read_text() == original
    print("Native RPC: Rust CLI, exact stable info, cookie and Basic auth, framing limits, and rotation matched.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: rpc_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
