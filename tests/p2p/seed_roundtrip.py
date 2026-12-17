"""Test testnet bootstrap against pinned Rust without public DNS or peers."""
from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from seed_retire_roundtrip import main as seed_retire
from seed_takeover_roundtrip import main as seed_takeover
from seed_proactive_roundtrip import main as seed_proactive
from seed_startup_roundtrip import main as seed_startup
from follow_roundtrip import following, wait_tip, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wait_peer
from testnet_roundtrip import BLOCK1_ID, PAYOUT_HASH


@contextmanager
def native_seeds(binary, db, log, seeds=()):
    options = ["--no-dns-seeds"]
    for seed in seeds:
        options.extend(("--seed", seed))
    # Reuse the usual startup/shutdown driver, with a testnet data directory.
    with following(binary, db, [], log, options, network="testnet") as result:
        yield result


def main(rust, c_node, c_sync):
    with tempfile.TemporaryDirectory(prefix="xsl-seeds-") as tmp:
        w = Path(tmp)
        source, reference = w / "rust", w / "reference"
        source.mkdir()
        reference.mkdir()
        denied_db = w / "invalid.sqlite3"
        bad_mainnet = subprocess.run([c_node, "mainnet", denied_db, "127.0.0.1", "0",
                                      "--no-dns-seeds", "--seed", "localhost:28333"],
                                     capture_output=True, timeout=5)
        assert bad_mainnet.returncode == 2 and not denied_db.exists()
        isolated = w / "isolated.log"
        with native_seeds(c_node, w / "isolated.sqlite3", isolated):
            assert "0 seed names" in isolated.read_text()
            assert "Bootstrap endpoint" not in isolated.read_text()
        with node(rust, source, network="testnet", p2p=True) as (port, cookie):
            peer = wait_peer(source)
            setup = subprocess.run([c_sync, "testnet", w / "fixture.sqlite3", "127.0.0.1",
                                    peer, "--mine-once", PAYOUT_HASH, "8", "3046", "1796256300"],
                                   check=True, capture_output=True, text=True, timeout=60)
            assert f"mined 1 {BLOCK1_ID}" in setup.stdout
            wait_until(lambda: rpc(port, cookie, "info")["tip_hash"] == BLOCK1_ID)
            block = rpc(port, cookie, "get_block", height=1, verbose=True)
            seeds = (f"0.0.0.0:{peer}", f"localhost:{peer}", f"127.0.0.1:{peer}",
                     f"239.1.1.1:{peer}")
            db, log = w / "c.sqlite3", w / "seed.log"
            # Rust v0.0.7 rejects non-global DNS seed answers on testnet.
            # Its explicit peer still gives an independent loopback oracle for
            # our manual seed override; neither node uses public discovery.
            with native_seeds(c_node, db, log, seeds), \
                    node(rust, reference, network="testnet", peer=f"127.0.0.1:{peer}") as (ref, token):
                wait_until(lambda: rpc(ref, token, "info")["tip_hash"] == BLOCK1_ID)
                wait_tip(db, block)
                assert disk_utxos(db) == rust_utxo_set(port, cookie, [block])
                assert disk_utxos(db) == rust_utxo_set(ref, token, [block])
                notes = log.read_text()
                assert notes.count(f"Bootstrap endpoint 127.0.0.1 port {peer}.") == 1
                if any(a[0] == socket.AF_INET6 for a in socket.getaddrinfo(
                        "localhost", peer, socket.AF_UNSPEC, socket.SOCK_STREAM)):
                    assert notes.count(f"Bootstrap endpoint ::1 port {peer}.") == 1
                assert "Bootstrap endpoint 0.0.0.0 " not in notes
                assert "Bootstrap endpoint 239.1.1.1 " not in notes
                assert notes.count(" connected.") == 1
    print("C's testnet seed override and Rust's explicit loopback peer reached the same block and UTXOs.")
    seed_startup(c_node)
    seed_retire(c_node, rust)
    seed_takeover(c_node, rust)
    seed_proactive(c_node, rust)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: python3 tests/p2p/seed_roundtrip.py RUST_NODE C_NODE C_SYNC")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
