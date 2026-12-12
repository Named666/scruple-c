"""Rust-style daemon arguments, native data directory, and stock wallet RPC."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile

from follow_roundtrip import wait_until
from rpc_roundtrip import rpc_address
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wait_peer
from template_rpc_roundtrip import normalize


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
                      ("--peer", "127.0.0.1:0"), ("--rpc-token", "unsupported"),
                      ("--enable-mainnet-mining",)):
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
        for extra in ((), ("--enable-mainnet-mining",)):
            denied = subprocess.run([binary, "node", *main_args, *extra], capture_output=True, timeout=5)
            assert denied.returncode == 2 and not mainnet.exists()
        implicit = subprocess.run([binary, "node", "--network", "mainnet",
                                   "--experimental-mainnet", *main_args[4:]],
                                  cwd=root, capture_output=True, text=True, timeout=5)
        assert implicit.returncode == 2 and "requires an explicit --data-dir" in implicit.stderr
        assert not (root / "data").exists()
        with node(rust, main_rust, network="mainnet", p2p=True) as (rp, rt):
            rust_inbound = wait_peer(main_rust)
            cookie_before = (main_rust / ".cookie").read_bytes()
            shared = subprocess.run([binary, "node", "--network", "mainnet",
                                      "--experimental-mainnet", "--data-dir", str(main_rust),
                                      *main_args[4:]], capture_output=True, text=True, timeout=5)
            assert shared.returncode != 0 and "separate C node data directory" in shared.stderr
            assert (main_rust / ".cookie").read_bytes() == cookie_before
            assert not (main_rust / "chain.sqlite3").exists()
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
            with launched(binary, (*main_args, "--experimental-mainnet",
                                   "--enable-mainnet-mining", "--peer",
                                   f"127.0.0.1:{rust_inbound}"), log) as port:
                token = (mainnet / ".cookie").read_text().strip()
                assert rpc(port, token, "info")["tip_hash"] == ref_info["tip_hash"]
                wait_until(lambda: rpc(port, token, "info")["connected_peers"] == 1)
                expect_mine_denied(port, token, "non-genesis validated tip")
        print("Opt-in mainnet startup matched Rust genesis bytes, loopback HELLO and restart.")
        replay_mainnet_history(binary, rust, root)

    print("Named daemon launch created an isolated data directory, stock Rust CLI mined and relayed, and C reopened the tip.")


def expect_mine_denied(port, token, message):
    for method in ("mine", "get_block_template"):
        try:
            rpc(port, token, method, address="xsl1:" + "42" * 32)
        except RuntimeError as error:
            assert message in str(error), error
        else:
            raise AssertionError(f"{method} unexpectedly enabled mining")


def check_stored_history(database, rust_headers):
    # Rust initializes genesis chain_work to 1. Its header RPC reports
    # individual work, so sum the non-genesis values independently of C.
    with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as con:
        rows = con.execute("SELECT h, id, header FROM active ORDER BY h").fetchall()
    assert len(rows) == len(rust_headers)
    work = 1
    for (height, block_id, header), expected in zip(rows, rust_headers):
        assert int.from_bytes(height, "big") == expected["height"]
        assert block_id.hex() == expected["hash"]
        if expected["height"] > 0:
            work += int(expected["work"], 16)
        assert int.from_bytes(header[85:], "big") == work, expected


def replay_mainnet_history(binary, rust, root):
    fixture_path = Path(__file__).with_name("fixtures") / "mainnet-prefix.json"
    fixture = json.loads(fixture_path.read_text())
    # With genesis as the initial parent, 61 is the first target using all
    # 60 intervals; 62 is the first target with genesis outside that window.
    assert [row["height"] for row in fixture] == list(range(1, 63))
    source_dir, native_dir, observer_dir = (root / name for name in ("source-history", "c-history", "rust-fresh"))
    source_dir.mkdir()
    observer_dir.mkdir()
    flags = ("--network", "mainnet", "--experimental-mainnet", "--no-dns-seeds",
             "--data-dir", str(native_dir), "--p2p", "127.0.0.1:0", "--rpc", "127.0.0.1:0")
    log = root / "historical-mainnet.log"
    exact_tip = fixture[-1]["hash"]
    header_limit = fixture[-1]["height"] + 1

    with ExitStack() as source, ExitStack() as native:
        rp, rt = source.enter_context(node(rust, source_dir, network="mainnet", p2p=True))
        source_port = wait_peer(source_dir)
        # The explorer supplies bytes, not validation. No block is used until
        # a pinned stock Rust node accepts it independently from genesis.
        rust_blocks = []
        for record in fixture:
            accepted = rpc(rp, rt, "submit_block", block_hex=record["raw_hex"])
            assert accepted["hash"] == record["hash"] and accepted["became_tip"], accepted
            rust_block = rpc(rp, rt, "get_block", height=record["height"], verbose=True)
            assert rust_block["raw_hex"] == record["raw_hex"], record["height"]
            rust_blocks.append(rust_block)
        rust_headers = rpc(rp, rt, "get_headers", from_height=0, count=header_limit)
        assert all(b["tx_count"] == 1 for b in rust_blocks[:25])
        reward, spend = rust_blocks[25]["txs"]
        assert spend["txid"] == "5aae9b807a4f9b1107ef970734f37bf8866a5c8fa88207e22d36ed790deb32d5"
        assert spend["fee"] == 1705 and reward["outputs"][0]["amount"] == 100001705
        assert [out["amount"] for out in spend["outputs"]] == [49998295, 50000000]
        assert len({h["target_bits"] for h in rust_headers["headers"][-3:]}) > 1
        expected_utxos = rust_utxo_set(rp, rt, rust_blocks)
        assert (1, 0, 0) not in {coin[:3] for coin in expected_utxos}
        port = native.enter_context(launched(binary, (*flags, "--enable-mainnet-mining",
                                                      "--peer", f"127.0.0.1:{source_port}"), log))
        token = (native_dir / ".cookie").read_text().strip()
        wait_until(lambda: rpc(port, token, "info")["tip_hash"] == exact_tip, 90)
        assert rpc(port, token, "get_headers", from_height=0, count=header_limit) == rust_headers
        for block in rust_blocks:
            assert rpc(port, token, "get_block", height=block["height"], verbose=True) == block
        check_stored_history(native_dir / "chain.sqlite3", rust_headers["headers"])
        assert disk_utxos(native_dir / "chain.sqlite3") == expected_utxos
        payout = "xsl1:" + "42" * 32
        for _ in range(10):
            expected = rpc(rp, rt, "get_block_template", address=payout)
            actual = rpc(port, token, "get_block_template", address=payout)
            if actual["timestamp"] == expected["timestamp"]:
                break
        else:
            raise AssertionError("could not capture mainnet templates in the same second")
        assert normalize(actual) == normalize(expected)
        assert actual["height"] == 63 and actual["prev_hash"] == exact_tip
        try:
            rpc(port, token, "mine", address=payout, blocks=0)
        except RuntimeError as error:
            assert "'blocks' must be an integer between 1 and 100" in str(error)
        else:
            raise AssertionError("invalid mainnet mining request was accepted")
        native_port = int(re.search(r"Serving stored headers and blocks on 127\.0\.0\.1:(\d+)",
                                    log.read_text()).group(1))
        source.close()

        with node(rust, observer_dir, network="mainnet", peer=f"127.0.0.1:{native_port}") as (op, ot):
            wait_until(lambda: rpc(op, ot, "info")["tip_hash"] == exact_tip, 90)
            assert rpc(op, ot, "get_headers", from_height=0, count=header_limit) == rust_headers
            assert rust_utxo_set(op, ot, rust_blocks) == expected_utxos
    with launched(binary, flags, log) as port:
        token = (native_dir / ".cookie").read_text().strip()
        assert rpc(port, token, "info")["tip_hash"] == exact_tip
        expect_mine_denied(port, token, "mainnet mining is not enabled")
        assert rpc(port, token, "get_headers", from_height=0, count=header_limit) == rust_headers
        check_stored_history(native_dir / "chain.sqlite3", rust_headers["headers"])
        assert disk_utxos(native_dir / "chain.sqlite3") == expected_utxos
    with launched(binary, (*flags, "--enable-mainnet-mining"), log) as port:
        token = (native_dir / ".cookie").read_text().strip()
        assert rpc(port, token, "info")["height"] == 62
        expect_mine_denied(port, token, "requires a peer")
    print("Opt-in mainnet mining template matched the Rust reference at height 63; genesis and disconnected guards passed.")
    print("Historical mainnet blocks 1–62 cross the full LWMA window: independently validated by Rust, "
          "synced and served by C, adopted by fresh Rust, and persisted with identical work and UTXOs.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: named_node_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
