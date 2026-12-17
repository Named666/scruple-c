"""Replay mainnet through the first post-epoch RandomX seed block."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import tempfile

from named_node_roundtrip import check_stored_history, history_headers, launched
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set


CHECKPOINT = 2111
TRANSITION = 2112


def main(binary, rust, fixture_path):
    fixture = json.loads(Path(fixture_path).read_text())
    assert [row["height"] for row in fixture] == list(range(1, TRANSITION + 1))
    with tempfile.TemporaryDirectory(prefix="xsl-mainnet-transition-") as temp:
        root = Path(temp)
        source_dir, native_dir = root / "rust", root / "c"
        source_dir.mkdir()
        log = root / "c-node.log"
        flags = ("--network", "mainnet", "--experimental-mainnet", "--no-dns-seeds",
                 "--data-dir", str(native_dir), "--p2p", "127.0.0.1:0", "--rpc", "127.0.0.1:0")

        with node(rust, source_dir, network="mainnet", p2p=True) as (rp, rt):
            rust_blocks = []

            def submit_rust(records):
                for record in records:
                    accepted = rpc(rp, rt, "submit_block", block_hex=record["raw_hex"])
                    assert accepted == {"hash": record["hash"], "height": record["height"],
                                        "became_tip": True}, accepted
                    block = rpc(rp, rt, "get_block", height=record["height"], verbose=True)
                    assert block["hash"] == record["hash"] and block["raw_hex"] == record["raw_hex"]
                    rust_blocks.append(block)

            submit_rust(fixture[:CHECKPOINT])
            checkpoint_headers = history_headers(rp, rt, CHECKPOINT + 1)
            checkpoint_utxos = rust_utxo_set(rp, rt, rust_blocks)

            with ExitStack() as native:
                port = native.enter_context(launched(binary, flags, log, stop_timeout=120))
                token = (native_dir / ".cookie").read_text().strip()
                for block in rust_blocks:
                    accepted = rpc(port, token, "submit_block", rpc_timeout=300,
                                   block_hex=block["raw_hex"])
                    assert accepted == {"height": block["height"], "hash": block["hash"],
                                        "became_tip": True}, accepted
                    if block["height"] % 250 == 0:
                        print(f"C accepted mainnet block {block['height']}.", flush=True)
                assert history_headers(port, token, CHECKPOINT + 1) == checkpoint_headers
                check_stored_history(native_dir / "chain.sqlite3", checkpoint_headers["headers"])
                assert disk_utxos(native_dir / "chain.sqlite3") == checkpoint_utxos
                for rust_block in rust_blocks:
                    height = rust_block["height"]
                    c_block = rpc(port, token, "get_block", height=height, verbose=False)
                    assert c_block["hash"] == rust_block["hash"]
                    assert c_block["raw_hex"] == rust_block["raw_hex"]
                    if height % 500 == 0:
                        print(f"C raw block bytes match Rust through height {height}.", flush=True)

                # Restart after the last old-seed block, then submit the first
                # block whose RandomX seed is selected from height 2,048.
                native.close()
                submit_rust(fixture[CHECKPOINT:])
                transition_block = rust_blocks[-1]
                with ExitStack() as restarted:
                    port = restarted.enter_context(launched(binary, flags, log, stop_timeout=120))
                    token = (native_dir / ".cookie").read_text().strip()
                    accepted = rpc(port, token, "submit_block", rpc_timeout=300,
                                   block_hex=transition_block["raw_hex"])
                    assert accepted == {"height": TRANSITION, "hash": transition_block["hash"],
                                        "became_tip": True}, accepted

                    final_headers = history_headers(rp, rt, TRANSITION + 1)
                    final_utxos = rust_utxo_set(rp, rt, rust_blocks)
                    assert history_headers(port, token, TRANSITION + 1) == final_headers
                    check_stored_history(native_dir / "chain.sqlite3", final_headers["headers"])
                    assert disk_utxos(native_dir / "chain.sqlite3") == final_utxos
                    c_transition = rpc(port, token, "get_block", height=TRANSITION, verbose=False)
                    assert c_transition["hash"] == transition_block["hash"]
                    assert c_transition["raw_hex"] == transition_block["raw_hex"]

    print("Mainnet replay 1–2,112 matched Rust headers, cumulative work, block bytes and UTXOs; "
          "C restarted at 2,111 and accepted the RandomX seed transition block.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: mainnet_transition_roundtrip.py C_NODE RUST_NODE FIXTURE_JSON")
    main(*(str(Path(path).resolve(strict=True)) for path in sys.argv[1:]))
