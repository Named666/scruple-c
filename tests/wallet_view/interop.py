"""Differential read-only commands against the pinned Rust CLI, synthetic data only."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
from tempfile import TemporaryDirectory


def test(c, rust, root):
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    password = "interop-fixture-only"
    locked = dict(env, SCRUPLE_PASSPHRASE=password)

    def call(binary, action, path, extra=(), use_env=env, data=None):
        return sp.run(
            [*binary, action, "--wallet", str(path), *extra], env=use_env, input=data,
            stdout=sp.PIPE, stderr=sp.PIPE, timeout=30,
        )

    def match(action, path, extra=(), use_env=env, data=None):
        expected = call(rust, action, path, extra, use_env, data)
        actual = call(c, action, path, extra, use_env, data)
        assert expected.returncode == actual.returncode == 0, (action, extra)
        assert expected.stdout == actual.stdout, (action, extra, "output mismatch")

    def reject(action, path, extra=(), use_env=env):
        actual = call(c, action, path, extra, use_env, b"")
        assert actual.returncode != 0 and not actual.stdout, (action, extra)

    plain, encrypted, legacy = [root / n for n in ("plain.json", "encrypted.json", "legacy.json")]
    for p, use_env in [(plain, env), (encrypted, locked)]:
        assert call(rust, "new", p, use_env=use_env).returncode == 0
        assert call(rust, "new", p, use_env=use_env).returncode == 0
        files = set(root.iterdir())
        before = p.read_bytes()
        for network in ("mainnet", "testnet", "devnet"):
            match("list", p, ["--network", network], use_env)
        for index in (0, 1, 2):
            # Index 1 falls back to position 1 in this fixture ([0], [2]).
            match("pubkey", p, ["--index", str(index)], use_env)
        reject("pubkey", p, ["--index", "4294967295"], use_env)
        assert p.read_bytes() == before
        assert set(root.iterdir()) == files

    match("pubkey", encrypted, use_env=env, data=(password + "\n").encode())
    match("pubkey", encrypted, ["--passphrase", password], dict(locked, SCRUPLE_PASSPHRASE="wrong"))
    reject("list", encrypted, use_env=dict(locked, SCRUPLE_PASSPHRASE="wrong"))
    before = encrypted.read_bytes()
    blob = json.loads(before)
    cipher = blob["ciphertext_hex"]
    blob["ciphertext_hex"] = ("1" if cipher[0] == "0" else "0") + cipher[1:]
    damaged = root / "damaged.json"
    damaged.write_text(json.dumps(blob))
    reject("pubkey", damaged, use_env=locked)

    repeated = root / "duplicate-hd.json"
    envelope = json.loads(plain.read_bytes())
    envelope["wallet"]["keys"].append(envelope["wallet"]["keys"][0])
    repeated.write_text(json.dumps(envelope))
    before = repeated.read_bytes()
    # Older Rust builds did not impose this validation on all CLI loads.
    version = sp.check_output([rust[0], "--version"], timeout=5).strip()
    if version != b"scruple 0.0.6":
        expected = call(rust, "list", repeated)
        assert expected.returncode != 0 and not expected.stdout
        assert b"duplicate HD derivation index" in expected.stderr
    for action in ("list", "pubkey", "balance"):
        reject(action, repeated)
    assert repeated.read_bytes() == before

    wallet = json.loads(plain.read_bytes())["wallet"]
    wallet.pop("master_seed_hex", None)
    wallet.pop("mnemonic_entropy_hex", None)
    for k in wallet["keys"]:
        k.pop("index", None)
    wallet["pending_spent"] = [{"height": 21, "tx_index": 1, "out_index": 0}]
    wallet["tx_history"] = [{
        "txid_hex": f"{i:064x}", "direction": ("received", "sent", "mined")[i % 3],
        "recipient_address": wallet["keys"][0]["address"],
        "amount": 123456789 + i, "fee": i, "timestamp": i,
        "confirmed": i % 2 == 0,
    } for i in range(12)]
    wallet["tx_statuses"] = {f"{11:064x}": "dropped_reorg"}
    legacy.write_text(json.dumps(wallet))
    match("list", legacy)
    match("pubkey", legacy, ["--index", "1"])
    wallet["keys"][0]["addr_hash_hex"] = "00" * 32
    damaged.write_text(json.dumps(wallet))
    reject("list", damaged)
    damaged.write_text('{"keys":[],"k\\u0065ys":[]}')
    reject("pubkey", damaged)

    missing = root / "missing.json"
    match("list", missing)
    reject("pubkey", missing)
    assert not missing.exists()
    pipe = root / "pipe"
    os.mkfifo(pipe)
    reject("list", pipe)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        test([str(Path(sys.argv[1]).resolve())], [str(Path(sys.argv[2]).resolve()), "wallet"], Path(tmp))
    print("Wallet CLI: Rust plaintext, encrypted, legacy, three networks, history, and refusal cases match")
