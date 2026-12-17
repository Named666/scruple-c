"""Positive integration test against an isolated Scruple v0.0.6 Rust daemon."""
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def find_ports(log, daemon):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            raise RuntimeError("Rust devnet daemon exited during startup")
        text = log.read_text()
        p2p = re.search(r"\[p2p\] listening on 127\.0\.0\.1:(\d+)", text)
        rpc = re.search(r"\[rpc\] listening on http://127\.0\.0\.1:(\d+)", text)
        if p2p and rpc:
            return int(p2p[1]), int(rpc[1])
        time.sleep(0.05)
    raise TimeoutError("Rust devnet did not announce both loopback endpoints")


def get_block(port, cookie, height):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", "/", json.dumps({"method": "get_block", "params": {"height": height}}),
                     {"Content-Type": "application/json", "X-Scruple-Cookie": cookie})
        reply = conn.getresponse()
        result = json.loads(reply.read(256000))
        if reply.status != 200 or not result.get("ok"):
            raise RuntimeError("Rust devnet get_block failed")
        return result["result"]
    finally:
        conn.close()


def main(binary, observer_probe=None):
    binary = str(Path(binary).resolve(strict=True))
    env = os.environ.copy()
    env.pop("SCRUPLE_RPC_TOKEN", None)
    with tempfile.TemporaryDirectory(prefix="scruple-p2p-loopback-") as name:
        temp = Path(name)
        probe = temp / "loopback_probe"
        subprocess.run([os.environ.get("CC", "cc"), "-std=c99", "-Wall", "-Wextra", "-Werror",
                        "-pedantic", "-I", str(ROOT / "src"), str(ROOT / "src/p2p_wire.c"),
                        str(ROOT / "tests/p2p/loopback_probe.c"), "-o", str(probe)], check=True)
        log, data = temp / "daemon.log", temp / "devnet"
        with log.open("w") as stream:
            daemon = subprocess.Popen([binary, "node", "--network", "devnet",
                                       "--p2p", "127.0.0.1:0", "--rpc", "127.0.0.1:0",
                                       "--data-dir", str(data), "--no-dns-seeds"],
                                      stdout=stream, stderr=subprocess.STDOUT, env=env)
            try:
                p2p_port, rpc_port = find_ports(log, daemon)
                cookie = (data / ".cookie").read_text().strip()
                subprocess.run([binary, "mine", "--network", "devnet", "--blocks", "1",
                                "--rpc", f"127.0.0.1:{rpc_port}", "--data-dir", str(data),
                                "--to", "xsl1:" + "11" * 32], check=True, env=env,
                               timeout=25, capture_output=True)
                genesis = get_block(rpc_port, cookie, 0)
                tip = get_block(rpc_port, cookie, 1)
                subprocess.run([str(probe), str(p2p_port), genesis["hash"], tip["hash"],
                                tip["raw_hex"][:170]], check=True, timeout=15)
                if observer_probe:
                    subprocess.run([binary, "mine", "--network", "devnet", "--blocks", "2",
                                    "--rpc", f"127.0.0.1:{rpc_port}", "--data-dir", str(data),
                                    "--to", "xsl1:" + "11" * 32], check=True, env=env,
                                   timeout=25, capture_output=True)
                    assert get_block(rpc_port, cookie, 3)["hash"] != tip["hash"]
                    assert get_block(rpc_port, cookie, 1)["hash"] == tip["hash"]
                    subprocess.run([observer_probe, str(p2p_port), tip["hash"]],
                                   check=True, timeout=10)
            finally:
                if daemon.poll() is None:
                    daemon.send_signal(signal.SIGINT)
                    try:
                        daemon.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        daemon.kill()
                        daemon.wait()


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python3 tests/p2p/loopback.py RUST_NODE [OBSERVER_PROBE]")
    main(*sys.argv[1:])
