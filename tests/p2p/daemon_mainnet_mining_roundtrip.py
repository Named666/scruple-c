"""Exercise guarded mainnet daemon mining on an isolated historical chain."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_until
from rpc_roundtrip import rpc_address
from sync_roundtrip import node, rpc, wait_peer

PAYOUT = "42" * 32  # Disposable hash on isolated mainnet fixtures only.


def main(rust, binary):
    fixture_path = Path(__file__).with_name("fixtures") / "mainnet-prefix.json"
    blocks = json.loads(fixture_path.read_text())
    first, second = blocks[:2]
    with tempfile.TemporaryDirectory(prefix="xsl-mainnet-miner-gate-") as temp:
        root = Path(temp)
        relay_dir, observer_dir = root / "relay", root / "observer"
        c_dir = root / "c"
        for directory in (relay_dir, observer_dir, c_dir):
            directory.mkdir()
        db, log = c_dir / "chain.sqlite3", c_dir / "node.log"

        # The new mode is available only through the named, explicit-mainnet
        # launch and accepts one public peer pair.
        invalid = (
            [binary, "testnet", str(db), "127.0.0.1", "0", "--mine-mainnet", PAYOUT,
             "continuous", "127.0.0.1:1", "127.0.0.1:2"],
            [binary, "node", "--network", "mainnet", "--data-dir", str(c_dir),
             "--p2p", "127.0.0.1:0", "--mine-mainnet", PAYOUT, "continuous",
             "127.0.0.1:1", "127.0.0.1:2"],
            [binary, "node", "--network", "mainnet", "--experimental-mainnet",
             "--data-dir", str(c_dir), "--p2p", "127.0.0.1:0", "--mine-mainnet", PAYOUT,
             "continuous", "127.0.0.1:1", "127.0.0.1:1"],
        )
        for argv in invalid:
            rejected = subprocess.run(argv, capture_output=True, text=True, timeout=5)
            assert rejected.returncode == 2 and not db.exists(), rejected

        with node(rust, relay_dir, network="mainnet", p2p=True) as (relay_rpc, relay_cookie), \
             node(rust, observer_dir, network="mainnet", p2p=True) as (observer_rpc, observer_cookie):
            relay_peer = f"127.0.0.1:{wait_peer(relay_dir)}"
            wait_peer(observer_dir)
            for port, cookie in ((relay_rpc, relay_cookie), (observer_rpc, observer_cookie)):
                accepted = rpc(port, cookie, "submit_block", block_hex=first["raw_hex"])
                assert accepted == {"hash": first["hash"], "height": 1, "became_tip": True}, accepted

            # Start one supervised mainnet worker. Both independent Rust peers
            # agree at height 1 before any RandomX work may proceed.
            args = ("--experimental-mainnet", "--no-dns-seeds", "--mine-mainnet", PAYOUT,
                    "continuous", relay_peer, f"127.0.0.1:{wait_peer(observer_dir)}")
            with following(binary, db, [], log, extra=args, network="mainnet", named=True) as (proc, _):
                wait_until(lambda: "Mainnet mining authorized by relay and observer" in log.read_text(), 30)
                cport = rpc_address(log)
                cookie = (c_dir / ".cookie").read_text().strip()
                state = rpc(cport, cookie, "info")
                assert state["height"] == 1 and state["tip_hash"] == first["hash"], state

                # Direct RPC mining stays unavailable; only the supervised
                # worker with the validated peer pair can request public work.
                for method in ("mine", "get_block_template"):
                    try:
                        rpc(cport, cookie, method, address="xsl1:" + PAYOUT)
                    except RuntimeError as exc:
                        assert "mainnet mining is not enabled" in str(exc)
                    else:
                        raise AssertionError(f"{method} unexpectedly exposed mainnet work")

                # Advance only the observer. An active worker must cancel
                # rather than continue work against a peer-disagreed parent.
                accepted = rpc(observer_rpc, observer_cookie, "submit_block",
                               block_hex=second["raw_hex"])
                assert accepted == {"hash": second["hash"], "height": 2,
                                    "became_tip": True}, accepted
                wait_until(lambda: "Mainnet mining cancelled: observer no longer reports this parent"
                           in log.read_text(), 15)
                state = rpc(cport, cookie, "info")
                assert state["height"] == 1 and state["tip_hash"] == first["hash"], state
                assert "Mined mainnet block " not in log.read_text()
                assert proc.poll() is None

    print("Mainnet daemon mining waited for two-peer agreement, kept RPC work closed, and cancelled stale work.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: daemon_mainnet_mining_roundtrip.py RUST_NODE C_NODE")
    main(*(str(Path(path).resolve(strict=True)) for path in sys.argv[1:]))
