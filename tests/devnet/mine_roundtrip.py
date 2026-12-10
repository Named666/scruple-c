"""Mine against a real isolated Rust node, confirm a spend, and check restart."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from devnet_mine import rpc  # noqa: E402


@contextmanager
def node(binary, data):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    log = data / "node.log"
    # No public P2P listener, peers, or DNS discovery.
    with log.open("w+") as stream:
        p = subprocess.Popen([binary, "node", "--network", "devnet",
                              "--data-dir", str(data), "--rpc", f"127.0.0.1:{port}",
                              "--no-listen", "--no-dns-seeds"],
                             stdout=stream, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if p.poll() is not None:
                    raise RuntimeError("Rust devnet daemon exited")
                try:
                    token = (data / ".cookie").read_text().strip()
                    if rpc(port, token, "info").get("network") == "devnet":
                        break
                except (OSError, RuntimeError):
                    time.sleep(0.05)
            else:
                raise RuntimeError("Rust devnet startup timed out")
            yield port, token
        except Exception:
            stream.seek(0)
            print(stream.read()[-6000:], file=sys.stderr)
            raise
        finally:
            if p.poll() is None:
                p.send_signal(signal.SIGINT)
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def wallet(binary, path):
    # The ephemeral mnemonic is captured but never printed or put in CI artifacts.
    out = subprocess.run([binary, "wallet", "new", "--wallet", str(path)],
                         capture_output=True, text=True, timeout=30)
    address = re.search(r"^\s*\[0\]\s+(xsl1:[0-9a-f]{64})$", out.stdout, re.MULTILINE)
    if out.returncode != 0 or not address:
        raise RuntimeError("could not create the ephemeral devnet wallet")
    return address.group(1)


def mine(port, data, address, miner, count):
    p = subprocess.run([sys.executable, str(ROOT / "tools/devnet_mine.py"),
                        "--port", str(port), "--cookie-file", str(data / ".cookie"),
                        "--address", address, "--miner", miner, "--blocks", str(count)],
                       check=True, capture_output=True, text=True, timeout=120)
    return [json.loads(line) for line in p.stdout.splitlines()]


def main():
    binary, miner, checker = (str(Path(x).resolve()) for x in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="scruple-devnet-") as temp:
        root = Path(temp)
        data = root / "node"
        data.mkdir()
        alice, bob = root / "alice.json", root / "bob.json"
        payout, recipient = wallet(binary, alice), wallet(binary, bob)
        with node(binary, data) as (port, cookie):
            history = mine(port, data, payout, miner, 3)
            assert [b["height"] for b in history] == [1, 2, 3]
            subprocess.run([binary, "send", "--network", "devnet", "--rpc", f"127.0.0.1:{port}",
                            "--data-dir", str(data), "--wallet", str(alice), "--to", recipient,
                            "--amount", "0.25", "--coin", "1:0:0"],
                           check=True, capture_output=True, text=True, timeout=30)
            assert rpc(port, cookie, "info")["mempool_len"] == 1
            mined = mine(port, data, payout, miner, 1)[0]
            assert mined["height"] == 4
            block = rpc(port, cookie, "get_block", height=4)
            assert block["tx_count"] == 2
            assert block["hash"] == mined["hash"]
            assert rpc(port, cookie, "info")["mempool_len"] == 0
            recipient_utxos = rpc(port, cookie, "utxos", addr_hashes=[recipient.split(":")[1]])
            assert len(recipient_utxos) == 1, recipient_utxos
            stored = [rpc(port, cookie, "get_block", height=i) for i in range(1, 5)]
            headers = b"".join(bytes.fromhex(b["raw_hex"][:170]) for b in stored)
            verified = subprocess.run([checker, str(int(time.time()))], input=headers,
                                      capture_output=True, timeout=60, check=True)
            assert verified.stdout.decode().splitlines() == [
                f"{b['height']} {b['hash']}" for b in stored
            ]
        with node(binary, data) as (port, cookie):
            state = rpc(port, cookie, "info")
            assert state["height"] == 4 and state["tip_hash"] == mined["hash"]
            assert rpc(port, cookie, "utxos", addr_hashes=[recipient.split(":")[1]]) == recipient_utxos
        print(f"Rust accepted C-mined blocks 1–4; C verified all four accepted headers; block 4 included the signed spend.")
        print(f"Tip and recipient UTXO persisted across Rust restart: {mined['hash']}")


if __name__ == "__main__":
    main()
