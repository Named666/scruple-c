"""Check selected vaults on independent isolated C/Rust devnets plus moving snapshots."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "p2p"))
from named_node_roundtrip import launched
from sync_roundtrip import node, rpc


def call(*args, data=None):
    env = {k: v for k, v in os.environ.items() if k != "SCRUPLE_PASSPHRASE"}
    result = subprocess.run(args, input=data, env=env, capture_output=True, timeout=65)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    return result.stdout.strip()


@contextmanager
def fixture_rpc(mode, wanted, token):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            assert self.headers["X-Scruple-Cookie"] == token
            query = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = query["method"]
            requests.append(method)
            if method == "info":
                changed = mode == "same-height-reorg" and requests.count("info") > 1
                value = {"height": 9, "network": "mainnet" if mode == "wrong-network" else "devnet",
                         "tip_hash": ("23" if changed else "42") * 32}
            else:
                assert method == "seen_addresses"
                assert set(query["params"]["addr_hashes"]) <= set(wanted)
                if mode == "foreign-hash":
                    value = ["ff" * 32]
                elif mode == "duplicate-hash":
                    value = [wanted[0], wanted[0]]
                elif mode == "newly-pending" and requests.count("seen_addresses") > 1:
                    value = [wanted[0]]
                else:
                    value = []
            body = json.dumps(dict(ok=True, result=value)).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()


def main(probe, oracle, rust, daemon, gtk=None, match=None, crypto=None):
    with tempfile.TemporaryDirectory(prefix="scruple-vault-receive-") as tmp:
        root = Path(tmp)
        keys = []
        for i in range(3):
            path = root / f"synthetic-{i}.json"
            call(rust, "wallet", "new", "--wallet", path)
            keys.append(call(rust, "wallet", "pubkey", "--wallet", path).decode())
        fixture = json.loads(call(oracle, "rotate_three", *keys))["vault"]
        legacy = json.loads(call(oracle, "legacy", *keys))["vault"]
        rows = [line.split() for line in call(oracle, "2", "addresses",
                data=json.dumps(fixture).encode()).decode().splitlines()]
        hashes, addresses = zip(*rows)
        wallet = root / "vault.json"
        wallet.write_text(json.dumps({"keys": [], "multisig_vaults": [fixture]}))
        wallet.chmod(0o600)
        before = wallet.read_bytes()
        identity = wallet.stat().st_ino
        if match:
            assert len(addresses) >= 3
            result = call(match, wallet, addresses[2], addresses[1], addresses[0])
            assert b"Matched Rust rotated input and return address" in result
            assert wallet.read_bytes() == before and wallet.stat().st_ino == identity
            if crypto:
                encrypted = root / "encrypted-fixture.json"
                call(crypto, "vault-fixture", encrypted, wallet)
                content, inode = encrypted.read_bytes(), encrypted.stat().st_ino
                result = call(match, encrypted, addresses[2], addresses[1], addresses[0], "encrypted")
                assert b"Matched Rust rotated input and return address" in result
                assert encrypted.read_bytes() == content and encrypted.stat().st_ino == inode
        old = root / "legacy.json"
        old.write_text(json.dumps({"keys": [], "multisig_vaults": [legacy]}))
        old.chmod(0o600)
        test_cookie = root / ".cookie"
        token = "47" * 32
        test_cookie.write_text(token + "\n")
        test_cookie.chmod(0o600)

        for mode, status in (("same-height-reorg", "changed"), ("newly-pending", "changed"),
                             ("wrong-network", "node"), ("foreign-hash", "node"),
                             ("duplicate-hash", "node")):
            with fixture_rpc(mode, [hashes[0], hashes[2]], token) as (endpoint, requests):
                call(probe, wallet, endpoint, test_cookie, status)
                if mode == "wrong-network":
                    assert requests == ["info"]

        def exercise(port, native_dir):
            cookie = native_dir / ".cookie"
            auth = cookie.read_text().strip()
            endpoint = f"127.0.0.1:{port}"
            assert rpc(port, auth, "info")["network"] == "devnet"
            assert not rpc(port, auth, "peers")

            def receive(height, idx, exhausted):
                assert call(probe, wallet, endpoint, cookie, "ok").decode() == (
                    f"{height} {idx} {exhausted} 0 {addresses[idx]}")
                if gtk:
                    caption = ("No unseen receive address remains" if exhausted else
                               f"Not seen by this node at height {height}")
                    call(gtk, wallet, endpoint, cookie, native_dir, caption,
                         "" if exhausted else addresses[idx], addresses[0])

            receive(0, 0, 0)
            for height, paid in enumerate((0, 2), 1):
                call(rust, "mine", "--network", "devnet", "--rpc", endpoint, "--data-dir",
                     native_dir, "--blocks", "1", "--threads", "2", "--to", addresses[paid])
                seen = rpc(port, auth, "seen_addresses", addr_hashes=list(hashes))
                assert seen == [hashes[0], hashes[2]][:height]
                receive(height, 2, int(height == 2))
            assert call(probe, old, endpoint, cookie, "ok").decode() == f"2 0 0 1 {addresses[0]}"
            if gtk:
                call(gtk, old, endpoint, cookie, native_dir, "Legacy single-address vault",
                     "", addresses[0])
            assert wallet.read_bytes() == before and wallet.stat().st_ino == identity
            assert not rpc(port, auth, "peers")

        cdir, rdir = root / "c", root / "rust"
        rdir.mkdir()
        with launched(daemon, ("--network", "devnet", "--data-dir", str(cdir),
                      "--rpc", "127.0.0.1:0", "--no-listen", "--no-dns-seeds"), root / "c.log") as port:
            exercise(port, cdir)
        with node(rust, rdir) as (port, _):
            exercise(port, rdir)
    print("Vault receive checked against C and Rust devnets: unseen, funded, exhausted, legacy and stale/malformed responses.")


if __name__ == "__main__":
    main(*(str(Path(arg).resolve()) for arg in sys.argv[1:]))
