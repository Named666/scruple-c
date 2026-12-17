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


def main(rust, binary, mining_opts=(), continuous=False):
    with tempfile.TemporaryDirectory(prefix="xsl-gated-daemon-") as temp:
        root = Path(temp)
        rdir, odir, wrong = (root / name for name in ("relay", "observer", "wrong"))
        db, log = root / "native" / "chain.sqlite3", root / "native.log"
        for directory in (rdir, odir, wrong, db.parent):
            directory.mkdir()

        def opts(relay, observer):
            return ("--no-dns-seeds", "--mine-testnet", PAYOUT,
                    "continuous" if continuous else "1", relay, observer, *mining_opts)

        for network, args in (
            ("mainnet", opts("127.0.0.1:1", "127.0.0.1:2")),
            ("testnet", opts("127.0.0.1:1", "127.0.0.1:2") +
                opts("127.0.0.1:3", "127.0.0.1:4")),
            ("testnet", ("--mine-testnet", PAYOUT, "0", "127.0.0.1:1", "127.0.0.1:2")),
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
                    height = 2 if continuous else 1
                    observed = re.compile(r"Observer reported active testnet block (\d+) ([a-f0-9]{64})\.")

                    def adopted():
                        found = observed.findall(log.read_text())
                        return found[:height] if len(found) >= height else None

                    found = wait_until(adopted, 1800)
                    assert [int(h) for h, _ in found] == list(range(1, height + 1))
                    block_id = found[-1][1]
                    if continuous:
                        assert "Standalone miner: continuous mode" in log.read_text()
                        proc.terminate()
                        assert proc.wait(timeout=8) == 0
                    if mining_opts:
                        mode = "full-memory" if "--mining-full-memory" in mining_opts else "light"
                        assert f"Standalone miner: 2 RandomX worker(s), {mode} mode." in log.read_text()
                    for port, cookie in ((rport, rcookie), (oport, ocookie)):
                        info = rpc(port, cookie, "info")
                        if continuous:
                            assert info["height"] >= height, info
                        else:
                            assert info["height"] == height and info["tip_hash"] == block_id, info
                        blocks = [rpc(port, cookie, "get_block", height=int(h), verbose=True)
                                  for h, _ in found]
                        assert [b["hash"] for b in blocks] == [hash_ for _, hash_ in found]
                        assert all(b["tx_count"] == 1 for b in blocks)
                        native, reference = disk_utxos(db), rust_utxo_set(port, cookie, blocks)
                        if continuous:
                            native = {coin for coin in native if coin[0] <= height}
                            reference = {coin for coin in reference if coin[0] <= height}
                        assert native == reference and len(native) == height
                    verifier = Path(__file__).resolve().parents[2] / "tools/verify_testnet_block.py"
                    verification = [
                        sys.executable, str(verifier), "--port", str(oport),
                        "--cookie-file", str(odir / ".cookie"), "--height", str(height), "--hash",
                    ]
                    proof = subprocess.check_output([*verification, block_id], text=True)
                    assert json.loads(proof) == {"network": "testnet", "height": height,
                                                 "active_hash": block_id}
                    wrong_hash = "00" * 32
                    rejected = subprocess.run([*verification, wrong_hash], text=True, capture_output=True)
                    assert rejected.returncode == 1 and not rejected.stdout
                    native_client = Path(binary).with_name("scruple-c-rpc")
                    if native_client.is_file():
                        rpc_cmd = [str(native_client), "--rpc", f"127.0.0.1:{oport}",
                                   "--cookie-file", str(odir / ".cookie")]
                        native = subprocess.check_output(
                            [*rpc_cmd, "verify-testnet-block", str(height), block_id], text=True)
                        assert json.loads(native) == json.loads(proof)
                        bad = subprocess.run([*rpc_cmd, "verify-testnet-block", str(height), wrong_hash],
                                             text=True, capture_output=True)
                        assert bad.returncode == 1 and not bad.stdout
                        seen = subprocess.check_output([*rpc_cmd, "seen-addresses", PAYOUT], text=True)
                        utxos = subprocess.check_output([*rpc_cmd, "utxos", PAYOUT], text=True)
                        assert json.loads(seen) == [PAYOUT]
                        coins = json.loads(utxos)
                        if continuous:
                            coins = [coin for coin in coins if coin["outpoint"]["height"] <= height]
                        assert len(coins) == height
                    if not continuous:
                        assert log.read_text().count("Mined testnet block ") == height
                    assert f"port {p2p_port} connected." not in log.read_text()
                    assert proc.poll() == (0 if continuous else None)
            stale = root / "stale"
            stale.mkdir()
            with node(rust, stale, network="testnet", p2p=True) as _:
                observer = f"127.0.0.1:{wait_peer(stale)}"
                with following(binary, db, [], log, extra=opts(relay, observer), network="testnet"):
                    wait_until(waiting, 15)
                    assert "Mined testnet" not in log.read_text()
                    assert rpc(rport, rcookie, "get_block", height=height)["hash"] == block_id
            print(f"Testnet daemon miner: both independent Rust active chains and UTXOs match "
                  f"through height {height}: {block_id}.")
            if continuous:
                for block_height, active_hash in found:
                    print(f"Independently verified testnet block {block_height}: {active_hash}")
                print("Continuous standalone miner exited cleanly on SIGTERM.")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust")
    parser.add_argument("node")
    parser.add_argument("--parallel", choices=("light", "full-memory"))
    parser.add_argument("--continuous", action="store_true")
    args = parser.parse_args()
    opts = ("--mining-threads", "2") if args.parallel else ()
    if args.parallel == "full-memory":
        opts += ("--mining-full-memory",)
    main(*[str(Path(p).resolve(strict=True)) for p in (args.rust, args.node)], mining_opts=opts, continuous=args.continuous)
