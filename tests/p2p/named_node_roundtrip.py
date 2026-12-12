"""Rust-style daemon arguments, native data directory, and stock wallet RPC."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile

from follow_roundtrip import wait_until
from rpc_roundtrip import rpc_address
from sync_roundtrip import node, rpc, wait_peer


@contextmanager
def launched(binary, args, log, env=None):
    with log.open("w") as dst:
        proc = subprocess.Popen([binary, "node", *args], stdout=dst, stderr=subprocess.STDOUT, env=env)
        try:
            port = rpc_address(log)
            assert proc.poll() is None, log.read_text()
            yield port
        except Exception:
            print(log.read_text(), file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                assert proc.wait(timeout=10) == 0, log.read_text()


def main(binary, rust):
    with tempfile.TemporaryDirectory(prefix="xsl-node-command-") as directory:
        root = Path(directory)
        data, upstream = root / "new" / "c data", root / "reference"
        log = root / "native.log"
        upstream.mkdir()
        flags = ("--rpc", "127.0.0.1:0", "--data-dir", str(data),
                 "--no-dns-seeds", "--p2p", "127.0.0.1:0", "--network", "devnet")
        for extra in (("--prune", "287"), ("--data-dir", str(data)), ("--network", "mainnet"),
                      ("--peer", "127.0.0.1:0"), ("--rpc-token", "unsupported")):
            rejected = subprocess.run([binary, "node", *flags, *extra], capture_output=True, timeout=5)
            assert rejected.returncode == 2 and not data.exists()

        with node(rust, upstream, p2p=True) as (rp, rt):
            upstream_peer = int(wait_peer(upstream))
            before = (upstream / ".cookie").read_bytes()
            protected = subprocess.run([binary, "node", "--network", "devnet",
                                        "--data-dir", str(upstream), "--no-listen",
                                        "--rpc", "127.0.0.1:0"], capture_output=True,
                                       text=True, timeout=5)
            assert protected.returncode != 0 and "separate C node data directory" in protected.stderr
            assert (upstream / ".cookie").read_bytes() == before
            assert not (upstream / "chain.sqlite3").exists()

            with launched(binary, (*flags, "--peer", f"127.0.0.1:{upstream_peer}"), log) as port:
                cookie = data / ".cookie"
                token = cookie.read_text().strip()
                assert (data / "chain.sqlite3").is_file()
                assert os.stat(cookie).st_mode & 0o777 == 0o600
                genesis = rpc(port, token, "info")
                assert genesis["tip_hash"] == rpc(rp, rt, "info")["tip_hash"]
                wait_until(lambda: f"port {upstream_peer} connected." in log.read_text())
                subprocess.run([rust, "mine", "--blocks", "1", "--threads", "2",
                                "--to", "xsl1:" + "42" * 32, "--network", "devnet",
                                "--rpc", f"127.0.0.1:{port}", "--data-dir", str(data)],
                               check=True, capture_output=True, timeout=120)
                mined = rpc(port, token, "info")
                assert mined["height"] == 1
                wait_until(lambda: rpc(rp, rt, "info")["tip_hash"] == mined["tip_hash"])

            with launched(binary, flags, log) as port:
                assert rpc(port, (data / ".cookie").read_text().strip(), "info")["tip_hash"] == mined["tip_hash"]

        private = root / "private"
        with launched(binary, ("--network", "testnet", "--data-dir", str(private), "--rpc",
                               "127.0.0.1:0", "--no-listen", "--no-dns-seeds"), log) as port:
            private_info = rpc(port, (private / ".cookie").read_text().strip(), "info")
            assert private_info["network"] == "testnet" and private_info["height"] == 0
            match = re.search(r"on 127\.0\.0\.1:(\d+); up to 0 peers", log.read_text())
            assert match
            with socket.create_connection(("127.0.0.1", int(match[1])), timeout=3) as conn:
                assert not conn.recv(1)
        # No DNS, public traffic or mining: compare the real mainnet
        # genesis and stock Rust P2P handshake on loopback only.
        mainnet, main_rust = root / "mainnet", root / "main-rust"
        main_rust.mkdir()
        main_args = ("--network", "mainnet", "--data-dir", str(mainnet),
                     "--no-dns-seeds", "--p2p", "127.0.0.1:0", "--rpc", "127.0.0.1:0")
        denied = subprocess.run([binary, "node", *main_args], capture_output=True, timeout=5)
        assert denied.returncode == 2 and not mainnet.exists()
        with node(rust, main_rust, network="mainnet", p2p=True) as (rp, rt):
            rust_inbound = wait_peer(main_rust)
            ref_info = rpc(rp, rt, "info")
            ref_genesis = rpc(rp, rt, "get_block", height=0, verbose=True)
            with launched(binary, (*main_args, "--experimental-mainnet", "--peer",
                                   f"127.0.0.1:{rust_inbound}"), log) as port:
                token = (mainnet / ".cookie").read_text().strip()
                info = rpc(port, token, "info")
                assert info["network"] == "mainnet" and info["height"] == 0
                assert info["tip_hash"] == ref_info["tip_hash"]
                assert rpc(port, token, "get_block", height=0, verbose=True) == ref_genesis
                for method in ("mine", "get_block_template"):
                    try:
                        rpc(port, token, method, address="xsl1:" + "42" * 32)
                    except RuntimeError as exc:
                        assert "mainnet mining is not enabled" in str(exc)
                    else:
                        raise AssertionError(f"{method} unexpectedly enabled mainnet mining")
                wait_until(lambda: f"port {rust_inbound} connected." in log.read_text())
            with launched(binary, (*main_args, "--experimental-mainnet"), log) as port:
                token = (mainnet / ".cookie").read_text().strip()
                assert rpc(port, token, "info")["tip_hash"] == ref_info["tip_hash"]
        print("Opt-in mainnet startup matched Rust genesis bytes, loopback HELLO and restart.")

    print("Named daemon launch created an isolated data directory, stock Rust CLI mined and relayed, and C reopened the tip.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: named_node_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
