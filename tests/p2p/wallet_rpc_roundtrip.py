"""Pinned Rust wallet RPC parity and isolated mining with automatic payout rotation."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet


def main(rust, binary):
    with tempfile.TemporaryDirectory(prefix="xsl-wallet-rpc-") as root:
        work = Path(root)
        reference, alternative, observer, native = (work / k for k in ("ref", "fork", "observer", "c"))
        for path in (reference, alternative, observer, native):
            path.mkdir()
        alice_file = work / "alice.json"
        bob_file = work / "bob.json"
        alice, bob = wallet(rust, alice_file), wallet(rust, bob_file)
        incumbent, fork = "xsl2:" + "21" * 32, "xsl2:" + "43" * 32
        alice_hash, bob_hash, old_hash, fork_hash = [a.split(":")[1]
                                                    for a in (alice, bob, incumbent, fork)]
        db, log = native / "chain.sqlite3", native / "node.log"

        def cli(port, directory, *args):
            run = subprocess.run([rust, *args, "--network", "devnet",
                                  "--rpc", f"127.0.0.1:{port}", "--data-dir", str(directory)],
                                 capture_output=True, text=True, timeout=80)
            assert run.returncode == 0, (run.stderr, run.stdout)
            return run.stdout

        def query(port, token, method, params):
            payload = json.dumps({"method": method, "params": params}).encode()
            return request("127.0.0.1", port, payload=payload, token=token)[:2]

        with node(rust, reference) as (ref, auth), \
                following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, peer):
            port, token = rpc_address(log), (native / ".cookie").read_text().strip()

            def compare(method, params):
                actual, expected = query(port, token, method, params), query(ref, auth, method, params)
                assert actual == expected, (method, params if len(repr(params)) < 256 else "[large]",
                                            actual, expected)
                return actual[1]

            def result(method, addresses):
                response = compare(method, {"addr_hashes": addresses})
                assert response["ok"], response
                return response["result"]

            def connect(block, won, include_ref=False):
                assert rpc(port, token, "submit_block", block_hex=block["raw_hex"])["became_tip"] == won
                if include_ref:
                    assert rpc(ref, auth, "submit_block", block_hex=block["raw_hex"])["became_tip"] == won

            for method in ("seen_addresses", "utxos"):
                assert query(port, None, method, {})[0] == 401
                for bad in ({}, {"addr_hashes": None}, {"addr_hashes": "00"}, {"addr_hashes": {}},
                            {"addr_hashes": [True]}, {"addr_hashes": ["1"]},
                            {"addr_hashes": ["0z"]}, {"addr_hashes": ["12"]},
                            {"addr_hashes": [False] * 1001}):
                    assert not compare(method, bad)["ok"]
                assert result(method, []) == []
                assert result(method, [alice_hash] * 1000) == []

            assert query(port, None, "address_history", {})[0] == 401
            for opts in ({}, {"addr_hashes": None}, {"addr_hashes": []},
                         {"addr_hashes": [], "ignore_unrelated_field": True},
                         {"addr_hashes": [], "include_mempool_suffix_field": 1}):
                assert compare("address_history", opts) == {"ok": True, "result": []}
            for opts in ({"include_mempool": 0}, {"limit": 0}, {"limit": 1.5}, {"offset": -1},
                         {"addr_hashes": "bad"}, {"addr_hashes": [None] * 1001},
                         {"include_mempool": [], "limit": 0}):
                assert not compare("address_history", opts)["ok"]

            def history(hashes, **page):
                out = compare("address_history", {"addr_hashes": hashes, **page})
                assert out["ok"], out
                return out["result"]

            cli(ref, reference, "mine", "--blocks", "3", "--to", alice)
            prefix = [rpc(ref, auth, "get_block", height=h, verbose=True) for h in (1, 2, 3)]
            for block in prefix:
                connect(block, True)
            [first, second, third] = result("utxos", [alice_hash.upper(), alice_hash])
            assert [x["mature"] for x in (first, second, third)] == [True, True, False]

            cli(ref, reference, "send", "--wallet", str(alice_file), "--to", bob,
                "--amount", "0.25", "--coin", "1:0:0")
            [entry] = rpc(ref, auth, "mempool")["txs"]
            spend = rpc(ref, auth, "get_tx", txid=entry["txid"])
            rpc(port, token, "submit_tx", tx_hex=spend["raw_hex"], fast_fluff=True)
            keys = [bob_hash, fork_hash, alice_hash.upper(), old_hash, bob_hash, alice_hash]
            assert result("seen_addresses", keys) == [bob_hash, alice_hash]
            assert result("utxos", [bob_hash]) == []
            assert result("utxos", [alice_hash])[0] == first  # pending spends don't hide confirmed coins

            [received] = history([bob_hash])
            assert (received["direction"], received["amount"], received["fee"]) == (
                "received", 25_000_000, spend["fee"])
            assert received["block_height"] is None and received["confirmations"] == 0
            assert received["raw_hex"] == spend["raw_hex"]
            [received_without_duplicates] = history([bob_hash, bob_hash.upper()])
            assert received_without_duplicates == received
            sent = history([alice_hash])[0]
            assert sent["direction"] == "sent"
            assert sent["amount"] == sum(o["amount"] for o in sent["wallet_outputs"]) - 100_000_000
            assert history([bob_hash], include_mempool=False) == []
            change_hashes = [row["addr_hash"] for row in spend["outputs"]]
            owned = [alice_hash, *change_hashes]
            self_payment = history(owned, limit=1)[0]
            assert self_payment["direction"] == "self" and self_payment["amount"] == -spend["fee"]
            coinbases = history([alice_hash], offset=1, limit=3)
            assert [row["block_height"] for row in coinbases] == [3, 2, 1]
            assert all(row["coinbase"] and row["direction"] == "mined" for row in coinbases)
            assert history([alice_hash], limit=2000) == history([alice_hash])
            assert history([alice_hash], offset=18446744073709551615) == []

            cli(ref, reference, "mine", "--blocks", "1", "--to", incumbent)
            old = rpc(ref, auth, "get_block", height=4, verbose=True)
            connect(old, True)
            assert result("seen_addresses", keys) == [bob_hash, alice_hash, old_hash]
            confirmed = history(keys, limit=2)
            assert [row["txid"] for row in confirmed] == list(reversed(old["txids"]))
            assert confirmed[0]["block_height"] == 4 and confirmed[0]["confirmations"] == 1
            assert confirmed[0]["timestamp"] == old["timestamp"]
            assert history(keys, limit=1, offset=1) == confirmed[1:]
            coins = result("utxos", keys)
            assert coins[0]["utxo"]["output"]["addr_hash"] == list(bytes.fromhex(bob_hash))
            assert all(c["outpoint"]["height"] != 1 for c in coins)
            assert coins[-1]["utxo"]["output"]["addr_version"] == 2
            assert coins[-1]["mature"] is False

            with node(rust, alternative) as (alt, alt_auth):
                for block in prefix:
                    rpc(alt, alt_auth, "submit_block", block_hex=block["raw_hex"])
                cli(alt, alternative, "mine", "--blocks", "2", "--to", fork)
                competing = [rpc(alt, alt_auth, "get_block", height=h, verbose=True) for h in (4, 5)]
            connect(competing[0], False, include_ref=True)
            assert result("seen_addresses", keys) == [bob_hash, alice_hash, old_hash]
            assert result("utxos", keys) == coins
            connect(competing[1], True, include_ref=True)
            # The previously active address stays seen; fork coins become indexed;
            # the old Bob output is now only in a valid, readmitted mempool spend.
            assert result("seen_addresses", keys) == [bob_hash, fork_hash, alice_hash, old_hash]
            assert result("utxos", [bob_hash, old_hash]) == []
            assert [x["mature"] for x in result("utxos", [fork_hash])] == [True, False]
            assert result("utxos", [alice_hash])[0] == first
            assert history([old_hash]) == []
            assert history([bob_hash]) == [received]
            assert history([bob_hash], include_mempool=False) == []
            assert [row["block_height"] for row in history([fork_hash])] == [5, 4]

            with node(rust, observer, peer=f"127.0.0.1:{peer}", txindex=True) as (obs, witness):
                wait_until(lambda: rpc(obs, witness, "info")["tip_hash"] == competing[-1]["hash"])
                stdout = cli(port, native, "mine", "--continuous", "--blocks", "2",
                             "--wallet", str(alice_file))
                assert '"blocks_found": 2' in stdout, stdout
                mined = [rpc(port, token, "get_block", height=h, verbose=True) for h in (6, 7)]
                recipients = [b["txs"][0]["outputs"][0]["addr_hash"] for b in mined]
                assert len(set(recipients + [alice_hash])) == 3, recipients
                assert mined[0]["txids"][1:] == [spend["txid"]]
                query_keys = [*recipients, bob_hash, alice_hash, fork_hash]
                wait_until(lambda: rpc(obs, witness, "info")["tip_hash"] == mined[-1]["hash"])
                assert rpc(port, token, "utxos", addr_hashes=query_keys) == rpc(
                    obs, witness, "utxos", addr_hashes=query_keys)
                assert disk_utxos(db) == rust_utxo_set(obs, witness, [*prefix, *competing, *mined])
                assert rpc(port, token, "seen_addresses", addr_hashes=recipients) == recipients
                balance = cli(port, native, "balance", "--wallet", str(bob_file))
                assert balance == cli(obs, observer, "balance", "--wallet", str(bob_file))
                assert "25000000 grains, 1 UTXOs" in balance, balance
                # Make two genuine pending entries through Rust; copy their exact
                # bytes to C. Reference witness and C now share the final chain.
                [bob_coin] = rpc(obs, witness, "utxos", addr_hashes=[bob_hash])
                point = bob_coin["outpoint"]
                bob_point = f"{point['height']}:{point['tx_index']}:{point['out_index']}"
                cli(obs, observer, "send", "--wallet", str(bob_file), "--to", alice,
                    "--amount", "0.10", "--coin", bob_point)
                cli(obs, observer, "send", "--wallet", str(alice_file), "--to", bob,
                    "--amount", "0.20", "--coin", "2:0:0")
                pending = rpc(obs, witness, "mempool")["txs"]
                assert len(pending) == 2
                for tx in pending:
                    value = rpc(obs, witness, "get_tx", txid=tx["txid"])
                    rpc(port, token, "submit_tx", tx_hex=value["raw_hex"], fast_fluff=True)
                page = {"addr_hashes": [alice_hash, bob_hash], "limit": 2}
                got = query(port, token, "address_history", page)[1]
                assert got == query(obs, witness, "address_history", page)[1]
                assert [v["txid"] for v in got["result"]] == sorted(e["txid"] for e in pending)
                print("Wallet history matched pinned Rust for all four directions, exact signed bytes, "
                      "pagination, pending order and reorg; balance and payout rotation still passed.")



if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: wallet_rpc_roundtrip.py RUST_NODE C_NODE")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
