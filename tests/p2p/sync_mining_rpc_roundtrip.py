"""Mine through the official default Rust CLI against C on isolated devnet."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet


def main(rust, binary, full_memory=False):
    with tempfile.TemporaryDirectory(prefix="xsl-sync-mining-rpc-") as directory:
        work = Path(directory)
        reference, observer, native = (work / name for name in ("reference", "observer", "native"))
        for path in (reference, observer, native):
            path.mkdir()
        alice_file = work / "alice.json"
        alice, bob = wallet(rust, alice_file), wallet(rust, work / "bob.json")
        db, log = native / "chain.sqlite3", native / "node.log"

        def mine_request(port, token, **params):
            payload = json.dumps({"method": "mine", "params": params}).encode()
            return request("127.0.0.1", port, payload=payload, token=token)[:2]

        def cli(port, data, *args, timeout=80):
            run = subprocess.run([rust, *args, "--network", "devnet",
                                  "--rpc", f"127.0.0.1:{port}", "--data-dir", str(data)],
                                 capture_output=True, text=True, timeout=timeout)
            assert run.returncode == 0, (run.stderr, run.stdout)
            return run.stdout

        with node(rust, reference) as (ref, auth), \
                following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (daemon, peer):
            port, token = rpc_address(log), (native / ".cookie").read_text().strip()
            assert mine_request(port, None, address=bob)[0] == 401
            for params in ({}, {"address": 1, "blocks": 0},
                           *({"address": bob, **kw} for kw in
                             ({"blocks": 0}, {"blocks": 101}, {"blocks": True}, {"threads": 0},
                              {"threads": 65}, {"threads": "2"}, {"full_mem": 1}))):
                expected = mine_request(ref, auth, **params)
                actual = mine_request(port, token, **params)
                assert actual == expected and not actual[1]["ok"], (params, actual, expected)

            cli(ref, reference, "mine", "--blocks", "3", "--to", alice)
            prefix = [rpc(ref, auth, "get_block", height=h, verbose=True) for h in (1, 2, 3)]
            for block in prefix:
                assert rpc(port, token, "submit_block", block_hex=block["raw_hex"])["became_tip"]
            cli(ref, reference, "send", "--wallet", str(alice_file), "--to", bob,
                "--amount", "0.25", "--coin", "1:0:0")
            [pending] = rpc(ref, auth, "mempool")["txs"]
            spend = rpc(ref, auth, "get_tx", txid=pending["txid"])
            assert rpc(port, token, "submit_tx", tx_hex=spend["raw_hex"], fast_fluff=True)["fee"] > 0

            with node(rust, observer, peer=f"127.0.0.1:{peer}", txindex=True) as (obs, witness):
                wait_until(lambda: rpc(obs, witness, "info")["tip_hash"] == prefix[-1]["hash"])
                # The default CLI route, not the prior get_block_template miner.
                if full_memory:
                    run = subprocess.Popen([rust, "mine", "--network", "devnet",
                                            "--rpc", f"127.0.0.1:{port}", "--data-dir", str(native),
                                            "--to", bob, "--blocks", "2", "--threads", "4", "--full-mem"],
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        def busy():
                            _, response = mine_request(port, token, address=bob, blocks=1)
                            return response.get("error") == "another RPC mine operation is already in progress"

                        # Full dataset initialization keeps the job occupied;
                        # use a read-only poll first so it can reach the worker.
                        time.sleep(1)
                        assert rpc(port, token, "info")["height"] == 3
                        assert busy()
                        stdout, stderr = run.communicate(timeout=300)
                        assert run.returncode == 0, (stdout, stderr)
                    finally:
                        if run.poll() is None:
                            run.kill()
                            run.wait()
                    result = json.loads(stdout)
                    worker_count = 4
                else:
                    result = json.loads(cli(port, native, "mine", "--blocks", "2", "--threads", "2",
                                            "--to", bob))
                    worker_count = 2
                assert set(result) == {"mined"} and len(result["mined"]) == 2
                blocks = []
                for h, row in enumerate(result["mined"], 4):
                    block = rpc(port, token, "get_block", height=h, verbose=True)
                    blocks.append(block)
                    assert row == {"height": h, "hash": block["hash"], "txs": block["tx_count"],
                                   "bytes": block["bytes"], "hashes": row["hashes"],
                                   "threads": worker_count, "full_mem": full_memory}
                    assert row["hashes"] > 0
                assert blocks[0]["txids"][1:] == [spend["txid"]]
                assert blocks[0]["txs"][0]["outputs"][0]["amount"] == 100_000_000 + spend["fee"]
                wait_until(lambda: rpc(obs, witness, "info")["tip_hash"] == blocks[-1]["hash"])
                assert rpc(obs, witness, "get_block", height=5, verbose=True) == blocks[-1]
                assert disk_utxos(db) == rust_utxo_set(obs, witness, [*prefix, *blocks])

                if not full_memory:
                    # Default omitted blocks/threads and wallet-selected payout.
                    stdout = cli(port, native, "mine", "--wallet", str(alice_file))
                    result = json.loads(stdout[stdout.index("{"):])
                    [entry] = result["mined"]
                    last = rpc(port, token, "get_block", height=6, verbose=True)
                    assert entry["hash"] == last["hash"] and entry["threads"] == 1
                    assert last["txs"][0]["outputs"][0]["addr_hash"] != alice.split(":")[1]
                    wait_until(lambda: rpc(obs, witness, "info")["tip_hash"] == last["hash"])
                else:
                    # Cancel a second job in dataset initialization and verify
                    # the accepted chain is unchanged on disk after shutdown.
                    with subprocess.Popen([rust, "mine", "--network", "devnet",
                                           "--rpc", f"127.0.0.1:{port}", "--data-dir", str(native),
                                           "--to", bob, "--blocks", "1", "--threads", "4", "--full-mem"],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as run:
                        try:
                            time.sleep(1)
                            assert busy()
                            daemon.terminate()
                            assert daemon.wait(timeout=8) == 0
                            run.communicate(timeout=8)
                            assert run.returncode != 0
                            assert disk_utxos(db) == rust_utxo_set(obs, witness, [*prefix, *blocks])
                        finally:
                            if run.poll() is None:
                                run.kill()
                                run.wait()

    print(f"Official default Rust CLI mined against C ({'full' if full_memory else 'light'} RandomX); "
          "independent Rust peer accepted the exact blocks and UTXOs.")


if __name__ == "__main__":
    args = sys.argv[1:]
    full = args[-1:] == ["--full-mem"]
    if full:
        args.pop()
    if len(args) != 2:
        sys.exit("Usage: sync_mining_rpc_roundtrip.py RUST_NODE C_NODE [--full-mem]")
    main(*[str(Path(p).resolve(strict=True)) for p in args], full_memory=full)
