"""Native read-only balance versus pinned Rust using only synthetic wallet files."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from follow_roundtrip import following
from rpc_roundtrip import rpc_address
from sync_roundtrip import node, rpc, wallet


def main(rust, binary, cwallet):
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    secret = "isolated-fixture-passphrase"

    def command(program, command_args, use_env=env):
        return subprocess.run([program, *command_args], env=use_env, input="",
                              capture_output=True, text=True, timeout=100)

    def output(p):
        assert p.returncode == 0, (p.stdout, p.stderr)
        return p.stdout

    with tempfile.TemporaryDirectory(prefix="xsl-wallet-balance-") as temp:
        root = Path(temp)
        ref, native = root / "rust", root / "c"
        ref.mkdir()
        native.mkdir()
        alice, bob, encrypted = (root / n for n in ("alice.json", "bob.json", "encrypted.json"))
        pay, recipient = wallet(rust, alice), wallet(rust, bob)
        locked = dict(env, SCRUPLE_PASSPHRASE=secret)
        output(command(rust, ["wallet", "new", "--wallet", str(encrypted)], locked))
        log = native / "node.log"
        with node(rust, ref) as (ref_port, token), following(
            binary, native / "db", [], log, extra=("--rpc", "127.0.0.1:0")
        ):
            c_port = rpc_address(log)
            c_cookie = (native / ".cookie").read_text().strip()
            ref_opts = ["--network", "devnet", "--data-dir", str(ref), "--rpc", f"127.0.0.1:{ref_port}"]
            c_opts = ["--network", "devnet", "--data-dir", str(native), "--rpc", f"127.0.0.1:{c_port}"]

            def agree(path, required, use_env=env):
                args = ["balance", "--wallet", str(path)]
                before = path.read_bytes()
                listing_before = set(root.iterdir())
                actual = output(command(cwallet, args + c_opts, use_env))
                assert path.read_bytes() == before and set(root.iterdir()) == listing_before
                assert output(command(cwallet, args + ref_opts, use_env)) == actual
                assert path.read_bytes() == before
                expected = output(command(rust, args + ref_opts, use_env))
                assert actual == expected, (actual, expected)
                for fragment in required:
                    assert fragment in actual, actual
                return actual

            agree(encrypted, ["spendable: ℈0.00000000 XSL (0 grains, 0 UTXOs)"], locked)
            bad = command(cwallet, ["balance", "--wallet", str(encrypted), *c_opts],
                          dict(env, SCRUPLE_PASSPHRASE="wrong"))
            assert bad.returncode and not bad.stdout and "decryption failed" in bad.stderr
            empty = root / "empty.json"
            empty_payload = json.loads(alice.read_bytes())
            empty_payload["wallet"]["keys"] = []
            empty.write_text(json.dumps(empty_payload))
            agree(empty, ["Wallet has no addresses yet."])

            def mine_and_sync(count, first):
                output(command(rust, ["mine", "--blocks", str(count), "--to", pay, *ref_opts]))
                for height in range(first, first + count):
                    block = rpc(ref_port, token, "get_block", height=height)
                    assert rpc(c_port, c_cookie, "submit_block", block_hex=block["raw_hex"])["became_tip"]

            mine_and_sync(3, 1)
            agree(alice, ["200000000 grains, 2 UTXOs", "100000000 grains)"])
            # Legacy wallets can repeat an address. HD wallets cannot repeat
            # a derivation index in v0.0.7, so test deduplication in a valid
            # legacy payload rather than cloning indexed HD keys.
            copied = root / "legacy-duplicates.json"
            legacy = json.loads(alice.read_bytes())["wallet"]
            legacy.pop("master_seed_hex", None)
            legacy.pop("mnemonic_entropy_hex", None)
            for key in legacy["keys"]:
                key.pop("index", None)
            legacy["keys"] *= 2
            copied.write_text(json.dumps(legacy))
            agree(copied, ["200000000 grains, 2 UTXOs"])

            output(command(rust, ["send", "--wallet", str(alice), "--to", recipient,
                                  "--amount", "0.25", "--coin", "1:0:0", *ref_opts]))
            [entry] = rpc(ref_port, token, "mempool")["txs"]
            signed = rpc(ref_port, token, "get_tx", txid=entry["txid"])["raw_hex"]
            rpc(c_port, c_cookie, "submit_tx", tx_hex=signed, fast_fluff=True)
            payload = json.loads(alice.read_bytes())
            point1, point2 = (dict(height=h, tx_index=0, out_index=0) for h in (1, 2))
            payload["wallet"]["frozen_outpoints"] = [point1, point2]
            alice.write_text(json.dumps(payload))
            actual = agree(alice, ["0 grains, 0 UTXOs", "frozen:    ℈1.00000000",
                                   "pending:   ℈1.00000000", "immature:  ℈1.00000000"])
            assert len(actual.splitlines()) == 4

            # A competing spend kills a partially live pending transaction.
            # This synthetic record extends the actual spend with a missing outpoint.
            conflict = root / "conflict.json"
            dead = json.loads(alice.read_bytes())
            [record] = dead["wallet"]["tx_history"]
            record["spent_outpoints"].append(dict(height=42, tx_index=0, out_index=0))
            conflict.write_text(json.dumps(dead))
            actual = agree(conflict, ["frozen:    ℈2.00000000"])
            assert "pending:" not in actual
            replaced = root / "replaced.json"
            old = json.loads(alice.read_bytes())
            old["wallet"]["tx_statuses"] = {entry["txid"]: "replaced:" + "56" * 32}
            replaced.write_text(json.dumps(old))
            actual = agree(replaced, ["frozen:    ℈2.00000000"])
            assert "pending:" not in actual

            mine_and_sync(1, 4)
            actual = agree(alice, ["frozen:    ℈1.00000000", "immature:  ℈1."])
            assert "pending:" not in actual
            agree(bob, ["25000000 grains, 1 UTXOs"])
            wrong = root / "wrong.cookie"
            wrong.write_text("0" * 64)
            wrong.chmod(0o600)
            bad = command(cwallet, ["balance", "--wallet", str(bob), *c_opts, "--cookie", str(wrong)])
            assert bad.returncode and not bad.stdout, bad
    print("Native wallet balance matches pinned Rust for live, immature, frozen, pending, "
          "partially spent, replaced, confirmed, encrypted, and legacy duplicate-address wallets.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: wallet_balance_roundtrip.py RUST_NODE C_NODE C_WALLET")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
