"""Run the gated C daemon miner on an isolated two-peer Rust testnet."""
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

from follow_roundtrip import following, wait_until
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wait_peer

PAYOUT = "42" * 32  # Disposable, isolated testnet only.


def main(rust, binary, mining_opts=()):
    with tempfile.TemporaryDirectory(prefix="xsl-gated-daemon-") as temp:
        root = Path(temp)
        rdir, odir, wrong = (root / name for name in ("relay", "observer", "wrong"))
        db, log = root / "native" / "chain.sqlite3", root / "native.log"
        for directory in (rdir, odir, wrong, db.parent):
            directory.mkdir()

        def opts(relay, observer):
            return ("--no-dns-seeds", "--mine-testnet", PAYOUT, "1", relay, observer, *mining_opts)

        for network, args in (
            ("mainnet", opts("127.0.0.1:1", "127.0.0.1:2")),
            ("devnet", opts("127.0.0.1:1", "127.0.0.1:2")),
            ("testnet", opts("127.0.0.1:1234", "[::ffff:127.0.0.1]:01234")),
            ("testnet", opts("127.0.0.1:1", "localhost:2")),
            ("testnet", opts("127.0.0.1:1", "127.0.0.1:2") + ("--sync-peer", "127.0.0.1:2")),
            ("testnet", opts("127.0.0.1:1", "127.0.0.1:2") + ("1796256300",)),
        ):
            result = subprocess.run([binary, network, str(db), "127.0.0.1", "0", *args],
                                    text=True, capture_output=True, timeout=5)
            assert result.returncode == 2 and not db.exists(), result

        # A local wildcard bind includes 127/8 aliases; its own HELLO
        # must not count as independent adoption.
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            own_port = reserved.getsockname()[1]
        self_result = subprocess.run(
            [binary, "testnet", str(root / "self.sqlite3"), "0.0.0.0", str(own_port),
             *opts("127.0.0.1:1", f"127.0.0.2:{own_port}")],
            text=True, capture_output=True, timeout=5)
        assert self_result.returncode == 2 and "own relay or observer" in self_result.stderr, self_result

        def waiting():
            return "waiting for both peers" in log.read_text()

        with node(rust, rdir, network="testnet", p2p=True) as (rport, rcookie):
            relay = f"127.0.0.1:{wait_peer(rdir)}"
            # A real peer port that accepts TCP but never completes HELLO
            # must not keep the worker or daemon alive after cancellation.
            with socket.socket() as stalled:
                stalled.bind(("127.0.0.1", 0))
                stalled.listen(1)
                stalled.settimeout(10)
                observer = f"127.0.0.1:{stalled.getsockname()[1]}"
                with following(binary, db, [], log, extra=opts(relay, observer), network="testnet") as (proc, _):
                    stream, _ = stalled.accept()
                    with stream:
                        start = time.monotonic()
                        proc.terminate()
                        proc.wait(timeout=5)
                        assert time.monotonic() - start < 5
                        assert "Mined testnet block " not in log.read_text()
            with node(rust, wrong, p2p=True) as _:
                observer = f"127.0.0.1:{wait_peer(wrong)}"
                with following(binary, db, [], log, extra=opts(relay, observer), network="testnet"):
                    wait_until(waiting, 15)
                    assert "Mined testnet" not in log.read_text() and not disk_utxos(db)
                    assert rpc(rport, rcookie, "info")["height"] == 0

            with socket.socket() as reserved:
                reserved.bind(("127.0.0.1", 0))
                p2p_port = reserved.getsockname()[1]
                observer = f"127.0.0.1:{p2p_port}"
            with following(binary, db, [], log, extra=opts(relay, observer), network="testnet",
                           named=True) as (proc, _):
                # Only the configured relay is an outbound session. The
                # missing observer must prevent hashing or relaying a block.
                wait_until(waiting, 15)
                assert "Mined testnet" not in log.read_text() and not disk_utxos(db)
                with node(rust, odir, network="testnet", p2p=True,
                          p2p_port=p2p_port, peer=relay) as (oport, ocookie):
                    wait_until(lambda: rpc(oport, ocookie, "info")["connected_peers"], 15)
                    match = wait_until(lambda: re.search(
                        r"Observer reported active testnet block 1 ([a-f0-9]{64})\.", log.read_text()), 1800)
                    block_id = match.group(1)
                    if mining_opts:
                        mode = "full-memory" if "--mining-full-memory" in mining_opts else "light"
                        assert f"Standalone miner: 2 RandomX worker(s), {mode} mode." in log.read_text()
                    for port, cookie in ((rport, rcookie), (oport, ocookie)):
                        info = rpc(port, cookie, "info")
                        assert info["height"] == 1 and info["tip_hash"] == block_id, info
                        block = rpc(port, cookie, "get_block", height=1, verbose=True)
                        assert block["hash"] == block_id and block["tx_count"] == 1
                        assert disk_utxos(db) == rust_utxo_set(port, cookie, [block])
                    verifier = Path(__file__).resolve().parents[2] / "tools/verify_testnet_block.py"
                    verification = [
                        sys.executable, str(verifier), "--port", str(oport),
                        "--cookie-file", str(odir / ".cookie"), "--height", "1", "--hash",
                    ]
                    proof = subprocess.check_output([*verification, block_id], text=True)
                    assert json.loads(proof) == {"network": "testnet", "height": 1,
                                                 "active_hash": block_id}
                    wrong_hash = "00" * 32
                    rejected = subprocess.run([*verification, wrong_hash], text=True, capture_output=True)
                    assert rejected.returncode == 1 and not rejected.stdout
                    native_client = Path(binary).with_name("scruple-c-rpc")
                    if native_client.is_file():
                        rpc_cmd = [str(native_client), "--rpc", f"127.0.0.1:{oport}",
                                   "--cookie-file", str(odir / ".cookie")]
                        native = subprocess.check_output(
                            [*rpc_cmd, "verify-testnet-block", "1", block_id], text=True)
                        assert json.loads(native) == json.loads(proof)
                        bad = subprocess.run([*rpc_cmd, "verify-testnet-block", "1", wrong_hash],
                                             text=True, capture_output=True)
                        assert bad.returncode == 1 and not bad.stdout
                        seen = subprocess.check_output([*rpc_cmd, "seen-addresses", PAYOUT], text=True)
                        utxos = subprocess.check_output([*rpc_cmd, "utxos", PAYOUT], text=True)
                        assert json.loads(seen) == [PAYOUT]
                        assert len(json.loads(utxos)) == 1
                    assert log.read_text().count("Mined testnet block ") == 1
                    assert f"port {p2p_port} connected." not in log.read_text()
                    assert proc.poll() is None
            stale = root / "stale"
            stale.mkdir()
            with node(rust, stale, network="testnet", p2p=True) as _:
                observer = f"127.0.0.1:{wait_peer(stale)}"
                with following(binary, db, [], log, extra=opts(relay, observer), network="testnet"):
                    wait_until(waiting, 15)
                    assert "Mined testnet" not in log.read_text()
                    assert rpc(rport, rcookie, "info")["tip_hash"] == block_id
            print(f"Testnet daemon miner: both independent Rust active tips and UTXOs match {block_id}.")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust")
    parser.add_argument("node")
    parser.add_argument("--parallel", choices=("light", "full-memory"))
    args = parser.parse_args()
    opts = ("--mining-threads", "2") if args.parallel else ()
    if args.parallel == "full-memory":
        opts += ("--mining-full-memory",)
    main(*[str(Path(p).resolve(strict=True)) for p in (args.rust, args.node)], mining_opts=opts)
