"""Alternate C and pinned Rust on synthetic wallet files without exposing secrets."""
import json
import os
import select
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def exercise(c, rust, root):
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    protected = dict(env, SCRUPLE_PASSPHRASE="synthetic-append-fixture")
    deterministic = ["--entropy-hex", "53" * 32, "--no-mix-os-rng"]

    def call(binary, path, *args, action="new", settings=env):
        return subprocess.run(
            [*binary, action, "--wallet", str(path), *args],
            env=settings, input=b"", capture_output=True, timeout=45,
        )

    def ok(result, context):
        assert result.returncode == 0, context
        return result.stdout

    def reject_without_write(path, label, *args, settings=env):
        before = path.read_bytes()
        result = call(c, path, *args, settings=settings)
        assert result.returncode != 0 and not result.stdout, label
        assert path.read_bytes() == before, f"{label} modified source"

    def clone_wallet(path, value):
        path.touch(mode=0o600)
        path.write_bytes(value)

    seedfile = root / "seed.json"
    ok(call(rust, seedfile, *deterministic), "reference fixture creation")
    initial = json.loads(seedfile.read_bytes())["wallet"]
    pubkey = initial["keys"][0]["pubkey_hex"]
    recipient = initial["keys"][0]["address"]
    vault_addr = subprocess.run(
        [rust[0], "multisig", "address", "--threshold", "1", "--pubkey", pubkey],
        capture_output=True, timeout=30, env=env,
    )
    vault_hash = ok(vault_addr, "reference multisig fixture").decode().strip().split(":")[1]
    outpoint = {"height": 50, "tx_index": 1, "out_index": 0}
    txid = "a1" * 32
    initial.update({
        "pending_spent": [outpoint], "frozen_outpoints": [outpoint],
        "labels": {recipient: "fixture label"},
        "tx_history": [{"txid_hex": txid, "direction": "sent", "recipient_address": recipient,
                        "amount": 1000, "fee": 2, "timestamp": 123,
                        "confirmed": False, "spent_outpoints": [outpoint]}],
        "tx_statuses": {txid: "dropped_reorg"}, "pending_tx_raw": {txid: "abcd"},
        "multisig_vaults": [{"id": vault_hash, "name": "fixture vault", "threshold": 1,
                            "created_at": 5, "account": 3, "next_receive_index": 8,
                            "next_change_index": 3,
                            "cosigners": [{"label": "fixture desktop", "role": "desktop",
                                           "pubkey_hex": pubkey}]}],
    })
    arbitrary_payload = br'"future_payload" : { "unmodified" : ["\u0061", 123] }'
    arbitrary_outer = br'"future_envelope" : { "unmodified" : "\u0062" }'
    ref = root / "reference.json"
    actual = root / "actual.json"
    initial_wrapper = b'{"version":1,"encrypted":false,"wallet":' + json.dumps(initial).encode() + b"}\n"
    clone_wallet(ref, initial_wrapper)
    decorated = initial_wrapper.rstrip()[:-2] + b", " + arbitrary_payload + b"}, " + arbitrary_outer + b"}\n"
    clone_wallet(actual, decorated)
    added = ok(call(c, actual, settings=protected), "C append to Rust plaintext with env password")
    expected = ok(call(rust, ref), "Rust append reference")
    assert added.replace(os.fsencode(actual), b"PATH") == expected.replace(os.fsencode(ref), b"PATH")
    current = actual.read_bytes()
    assert arbitrary_payload in current and arbitrary_outer in current, "untouched bytes not preserved"
    value = json.loads(current)
    assert not value["encrypted"], "plaintext unexpectedly converted to encrypted"
    value["wallet"].pop("future_payload")
    value.pop("future_envelope")
    assert value == json.loads(ref.read_bytes()), "known existing fields or Rust-derived key differ"
    ok(call(rust, actual), "Rust appended to C-modified file")
    ok(call(rust, ref), "Rust appended second reference key")
    assert json.loads(actual.read_bytes()) == json.loads(ref.read_bytes()), "cross-client sequence differed"
    ok(call(c, actual), "C append after Rust mutation")
    ok(call(rust, ref), "third Rust reference key")
    assert json.loads(actual.read_bytes()) == json.loads(ref.read_bytes()), "final wallet differed"

    # Historical HD wallet with a joint index and missing branch cursors.
    migrated, migrated_ref = root / "older-hd.json", root / "older-hd-reference.json"
    historic = dict(initial, next_index=3)
    historic.pop("next_receive_index")
    historic.pop("next_change_index")
    bare = json.dumps(historic).encode()
    for path in (migrated, migrated_ref):
        clone_wallet(path, bare)
    ok(call(c, migrated), "historic bare HD wallet")
    ok(call(rust, migrated_ref), "historic Rust control")
    assert json.loads(migrated.read_bytes()) == json.loads(migrated_ref.read_bytes())
    # Rust returns an already-derived key when the cursor points to its index.
    m = json.loads(migrated.read_bytes())
    m["wallet"]["next_receive_index"] = 4
    migrated.write_text(json.dumps(m))
    count = len(m["wallet"]["keys"])
    assert b"[4]" in ok(call(c, migrated), "reuse existing address")
    assert len(json.loads(migrated.read_bytes())["wallet"]["keys"]) == count

    # Non-HD legacy wallets get a fresh, unindexed random key.
    legacy = root / "legacy.json"
    old = {k: v for k, v in initial.items() if k not in ("master_seed_hex", "mnemonic_entropy_hex")}
    old["keys"] = [{k: v for k, v in initial["keys"][0].items() if k != "index"}]
    clone_wallet(legacy, json.dumps(old).encode())
    assert b"[1]" in ok(call(c, legacy), "legacy random address")
    new_legacy = json.loads(legacy.read_bytes())["wallet"]["keys"]
    assert new_legacy[0] == old["keys"][0] and "index" not in new_legacy[1]
    assert ok(call(rust, legacy, "--index", "1", action="pubkey"), "Rust opens extended legacy").strip() == \
        new_legacy[1]["pubkey_hex"].encode()

    # Preserve the encrypted envelope, including unknown outer metadata.
    encrypted, enc_ref = root / "encrypted.json", root / "encrypted-reference.json"
    ok(call(c, encrypted, *deterministic, settings=protected), "C encrypted fixture")
    ok(call(rust, enc_ref, *deterministic, settings=protected), "Rust encrypted control")
    original = encrypted.read_bytes()
    encrypted.write_bytes(original.rstrip()[:-1] + b", " + arbitrary_outer + b"}\n")
    reject_without_write(encrypted, "wrong password", settings=dict(env, SCRUPLE_PASSPHRASE="wrong"))
    ok(call(c, encrypted, settings=protected), "C encrypted append")
    ok(call(rust, enc_ref, settings=protected), "Rust encrypted append")
    result = encrypted.read_bytes()
    assert arbitrary_outer in result, "encrypted outer metadata lost"
    previous, current = json.loads(original), json.loads(result)
    assert current["encrypted"] and "wallet" not in current
    for name in ("salt_hex", "nonce_hex", "ciphertext_hex"):
        assert current[name] != previous[name], "encrypted update did not refresh material"
    opts = ["--index", "2"]
    got = ok(call(rust, encrypted, *opts, action="pubkey", settings=protected), "Rust decrypts C append")
    want = ok(call(c, enc_ref, *opts, action="pubkey", settings=protected), "C decrypts Rust append")
    assert got == want

    # Change the wallet identity while a password prompt has the old file open.
    replacement = root / "replacement.json"
    snapshot = encrypted.read_bytes()
    clone_wallet(replacement, snapshot)
    replacement_inode = replacement.stat().st_ino
    with subprocess.Popen([*c, "new", "--wallet", str(encrypted)], env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            assert select.select([proc.stderr], [], [], 10)[0], "password prompt missing"
            assert b"Passphrase for" in os.read(proc.stderr.fileno(), 256)
            os.replace(replacement, encrypted)
            stdout, _ = proc.communicate(protected["SCRUPLE_PASSPHRASE"].encode() + b"\n", timeout=30)
            assert proc.returncode != 0 and not stdout, "concurrent replacement got overwritten"
            assert encrypted.stat().st_ino == replacement_inode and encrypted.read_bytes() == snapshot
        finally:
            if proc.poll() is None:
                proc.kill()


    invalid = root / "invalid.json"
    old = json.loads(ref.read_bytes())
    old["wallet"]["next_receive_index"] = 2**32 - 2
    clone_wallet(invalid, json.dumps(old).encode())
    reject_without_write(invalid, "HD counter overflow")
    old["wallet"]["keys"][0]["address"] = "damaged"
    invalid.write_text(json.dumps(old))
    reject_without_write(invalid, "damaged stored key")
    invalid.write_bytes(b'{"keys":[],"next_index":0,"next_index":1}')
    reject_without_write(invalid, "duplicate known field")
    invalid.chmod(0o644)
    invalid.write_bytes(initial_wrapper)
    reject_without_write(invalid, "insecure file permissions")
    assert not list(root.rglob("*.tmp.*")), "failed update left a temporary file"


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise([str(Path(sys.argv[1]).resolve())], [str(Path(sys.argv[2]).resolve()), "wallet"], Path(directory))
    print("Wallet append: cross-client address sequence, metadata, legacy, encryption and refusals passed")
