"""Compare mining templates and drive the C node with the pinned Rust solo miner."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from follow_roundtrip import following, wait_tip, wait_until
from rpc_roundtrip import request, rpc_address
from sync_roundtrip import disk_utxos, node, rpc, rust_utxo_set, wallet

# Pinned Rust crypto::format_address_bech32m, v2, payout hash [0x42; 32].
DEV_V2 = "dxsl1zgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpqqdmqw8"
TEST_V2 = "txsl1zgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpq9qwjkf"
LEGACY_V2 = "xsl2:" + "42" * 32


def normalize(template):
    clone = dict(template)
    assert len(clone["header_hex"]) == 170
    assert clone["block_hex"].startswith(clone["header_hex"])
    for field in ("header_hex", "block_hex"):
        bits = clone[field]
        clone[field] = bits[:154] + "0" * 16 + bits[170:]  # wire nonce at byte 77
    return clone


def main(rust, binary):
    with tempfile.TemporaryDirectory(prefix="xsl-template-") as root:
        work = Path(root)
        reference, observer, native = (work / name for name in ("rust", "observer", "native"))
        for path in (reference, observer, native):
            path.mkdir()
        alice_file = work / "alice.json"
        alice, bob = wallet(rust, alice_file), wallet(rust, work / "bob.json")
        db, log = native / "chain.sqlite3", native / "node.log"

        def cli(port, directory, *args):
            run = subprocess.run([rust, *args, "--network", "devnet",
                                  "--rpc", f"127.0.0.1:{port}", "--data-dir", str(directory)],
                                 capture_output=True, text=True, timeout=60)
            assert run.returncode == 0, (run.stderr, run.stdout)
            return run.stdout

        def template(port, token, **params):
            payload = json.dumps({"method": "get_block_template", "params": params}).encode()
            return request("127.0.0.1", port, payload=payload, token=token)[:2]

        with node(rust, reference) as (ref, auth), \
                following(binary, db, [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")) as (_, peer):
            port, token = rpc_address(log), (native / ".cookie").read_text().strip()
            assert template(port, None, address=alice)[0] == 401
            for params in ({}, {"address": None}, {"address": 1}, {"address": False},
                           {"address": "not_an_address"}, {"address": TEST_V2}):
                actual, expected = template(port, token, **params), template(ref, auth, **params)
                assert actual == expected and not actual[1]["ok"], (actual, expected)
            for address in (DEV_V2[:-1] + "q", DEV_V2[:1].upper() + DEV_V2[1:],
                            LEGACY_V2 + "\0", "xsl3:" + "42" * 32, " " * 512):
                assert not template(port, token, address=address)[1]["ok"]
            # No DNS or public peers. Send the initial chain only to C; the
            # observer dials C, not the producer and not the mining client.
            cli(ref, reference, "mine", "--to", alice, "--blocks", "3")
            prefix = [rpc(ref, auth, "get_block", height=h, verbose=True) for h in range(1, 4)]
            for block in prefix:
                assert rpc(port, token, "submit_block", block_hex=block["raw_hex"])["became_tip"]
            cli(ref, reference, "send", "--wallet", str(alice_file), "--to", bob,
                "--amount", "0.25", "--coin", "1:0:0")
            [entry] = rpc(ref, auth, "mempool")["txs"]
            spend = rpc(ref, auth, "get_tx", txid=entry["txid"])
            assert rpc(port, token, "submit_tx", tx_hex=spend["raw_hex"],
                       fast_fluff=True)["fee"] == spend["fee"] > 0

            for address in (bob, DEV_V2, DEV_V2.upper(), LEGACY_V2, " \t" + DEV_V2 + "\n"):
                for _ in range(10):
                    rust_template = rpc(ref, auth, "get_block_template", address=address)
                    native_template = rpc(port, token, "get_block_template", address=address)
                    if native_template["timestamp"] == rust_template["timestamp"]:
                        break
                else:
                    raise AssertionError("could not capture templates in the same second")
                assert normalize(native_template) == normalize(rust_template), (
                    address, normalize(native_template), normalize(rust_template))
                assert native_template["height"] == 4
                assert native_template["prev_hash"] == prefix[-1]["hash"]
                assert native_template["tx_count"] == 2
                assert native_template["block_hex"].endswith(spend["raw_hex"])

            # Independently generated nonces; not timestamp/hash changes.
            nonces = {rpc(port, token, "get_block_template", address=bob)["header_hex"][154:]
                      for _ in range(8)}
            assert len(nonces) == 8

            with node(rust, observer, peer=f"127.0.0.1:{peer}", txindex=True) as (obs, witness):
                wait_until(lambda: rpc(obs, witness, "info")["tip_hash"] == prefix[-1]["hash"])
                stdout = cli(port, native, "mine", "--continuous", "--blocks", "1", "--to", bob)
                assert '"blocks_found": 1' in stdout
                mined = rpc(port, token, "get_block", height=4, verbose=True)
                assert mined["txids"][1:] == [spend["txid"]]
                assert mined["txs"][1]["fee"] == spend["fee"]
                assert mined["txs"][0]["outputs"][0]["amount"] == 100_000_000 + spend["fee"]
                wait_tip(db, mined)
                wait_until(lambda: rpc(obs, witness, "info")["tip_hash"] == mined["hash"])
                assert rpc(obs, witness, "get_block", height=4, verbose=True) == mined
                assert disk_utxos(db) == rust_utxo_set(obs, witness, [*prefix, mined])
                assert rpc(port, token, "mempool")["count"] == 0
            print("Pinned Rust solo miner accepted a C-issued template and submitted height 4 "
                  f"({mined['hash']}); independent Rust peer matched full block and UTXOs.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: template_rpc_roundtrip.py RUST_NODE C_NODE")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
