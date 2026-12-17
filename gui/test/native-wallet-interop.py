"""Cross-open native GUI and exact Rust release wallets; never read real wallets."""
import json
import os
import select
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

gui = str(Path(sys.argv[1]).resolve())
rust = str(Path(sys.argv[2]).resolve())
env = dict(os.environ, SCRUPLE_PASSPHRASE="native-wallet-fixture-only")


def run(args, label, data=b""):
    result = subprocess.run(args, check=False, input=data, capture_output=True, env=env, timeout=90)
    assert result.returncode == 0, label  # Never print captured mnemonic or wallet data.
    return result.stdout.strip()


with TemporaryDirectory(prefix="scruple-native-wallet-test-") as root:
    c_wallet, rust_wallet = (str(Path(root) / f"{name}.json") for name in ("c", "rust"))
    c_addr = run([gui, "create", c_wallet], "native create, reopen and append")
    found = run([rust, "wallet", "list", "--wallet", c_wallet], "Rust opens C encrypted wallet")
    assert c_addr in found and c_addr
    args = [rust, "wallet", "new", "--wallet", rust_wallet]
    run(args + ["--entropy-hex", "ae" * 32, "--no-mix-os-rng"], "Rust creates encrypted wallet")
    run(args, "Rust generates second address")
    os.chmod(rust_wallet, 0o600)
    rust_addr = run([gui, "open", rust_wallet], "C opens Rust encrypted wallet")
    found = run([rust, "wallet", "list", "--wallet", rust_wallet], "Rust lists its addresses")
    assert rust_addr in found and rust_addr

    # Upgrade disposable C plaintext wallets, including the legacy raw JSON shape.
    for raw in (False, True):
        upgrade = Path(root) / ("encrypt-raw.json" if raw else "encrypt-v1.json")
        run([gui, "coins-fixture", upgrade], "generate disposable plaintext wallet")
        fixture = json.loads(upgrade.read_bytes())
        fixture["wallet"]["c_port_future_metadata"] = {"mark": "retain bytes", "enabled": True}
        upgrade.write_text(json.dumps(fixture["wallet"] if raw else fixture, ensure_ascii=False))
        before = run([rust, "wallet", "list", "--wallet", upgrade], "Rust opens source plaintext wallet")
        address = run([gui, "encrypt-existing", upgrade], "native in-place encryption")
        after = run([rust, "wallet", "list", "--wallet", upgrade], "Rust opens upgraded native wallet")
        assert before.splitlines()[1:] == after.splitlines()[1:]
        assert address in after and b'retain bytes' not in upgrade.read_bytes()
        assert json.loads(upgrade.read_bytes())["encrypted"] is True
    print("In-place wallet encryption preserves native payloads and reopens in Rust.")

    for shape in ("hd", "non-hd"):
        legacy = Path(root) / f"backup-{shape}.json"
        data = {"keys": []}
        if shape == "hd":
            data["master_seed_hex"] = "b" * 128  # Disposable fixture only.
        legacy.write_text(json.dumps(data))
        legacy.chmod(0o600)
        # The regular encryption fixture requires at least one address for
        # its reopen check. Seed a disposable key first via the native build.
        with_key = Path(root) / f"seeded-{shape}.json"
        run([gui, "coins-fixture", with_key], "create disposable backup fixture key")
        data["keys"] = json.loads(with_key.read_bytes())["wallet"]["keys"]
        # Import it as a legacy key, not an HD child of the independent fixture seed.
        for key in data["keys"]:
            key["index"] = None
        legacy.write_text(json.dumps(data))
        run([gui, "encrypt-existing", legacy], "encrypt disposable legacy backup fixture")
        before = legacy.read_bytes()
        assert not run([gui, "legacy-backup", legacy, shape], "authenticated legacy backup classification")
        run([rust, "wallet", "list", "--wallet", legacy], "Rust opens legacy backup wallet")
        assert legacy.read_bytes() == before
    print("Legacy HD and non-HD backup reads passed without modifying wallets.")

    catalog = Path(root) / "wallets"
    catalog.mkdir()
    entries = ((Path(c_wallet), catalog / "Zebra.json"),
               (Path(rust_wallet), catalog / "alpha.json"))
    for src, dst in entries:
        dst.write_bytes(src.read_bytes())
        dst.chmod(0o600)
    plain = catalog / "Beta.json"
    plain.write_text('{"encrypted":false,"version":1,"wallet":{"keys":[]}}')
    plain.chmod(0o600)
    legacy = catalog / "raw.json"
    legacy.write_text('{"keys":[]}')
    legacy.chmod(0o600)
    for name, data, mode in (("broken.json", "[", 0o600),
                             ("not-wallet.json", '{"chain":"devnet"}', 0o600),
                             ("public.json", '{"keys":[]}', 0o644),
                             ("ignored.JSON", '{"keys":[]}', 0o600),
                             ("Zebra.json.lock", '{"keys":[]}', 0o600)):
        path = catalog / name
        path.write_text(data)
        path.chmod(mode)
    (catalog / "symlink.json").symlink_to(entries[0][1])
    (catalog / "sub.json").mkdir()
    os.mkfifo(catalog / "pipe.json", 0o600)
    before = {p.name: p.read_bytes() for p in catalog.iterdir() if p.is_file()}
    expected = b"alpha\t1\nBeta\t0\nraw\t0\nZebra\t1"
    assert run([gui, "catalog", catalog], "wallet catalog") == expected
    path_alias = str(catalog) + "/./alpha.json"
    assert run([gui, "catalog", catalog, path_alias], "one entry for explicit alias") == expected
    assert run([gui, "catalog", catalog, c_wallet], "explicit wallet included") == (
        b"alpha\t1\nBeta\t0\nc\t1\nraw\t0\nZebra\t1"
    )
    assert not run([gui, "catalog", catalog / "missing"], "missing catalog is empty")
    denied = Path(root) / "alternate"
    denied.symlink_to(catalog, target_is_directory=True)
    assert subprocess.run([gui, "catalog", denied], capture_output=True, env=env, timeout=10).returncode == 2
    assert {p.name: p.read_bytes() for p in catalog.iterdir() if p.is_file()} == before
    bulk = Path(root) / "catalog-limit"
    bulk.mkdir()
    for i in range(130):
        row = bulk / f"row-{i:03}.json"
        row.write_text('{"keys":[]}')
        row.chmod(0o600)
    rows = run([gui, "catalog", bulk], "wallet catalog bounded").splitlines()
    assert len(rows) == 129 and rows[-1] == b"limited"
    assert rows[:-1] == sorted(rows[:-1]) and len(set(rows[:-1])) == 128


    # Use only synthetic strings via stdin (never place entropy in argv).
    vectors = {
        "dice": ("123456" * 16 + "123").encode(),
        "coins": ("hT01" * 64).encode(),
        "hex": bytes(range(32)).hex().encode(),
        "text": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!?".encode(),
    }
    for kind, supplied in vectors.items():
        native_path = Path(root) / f"byoe-c-{kind}.json"
        rust_path = Path(root) / f"byoe-rust-{kind}.json"
        c_input = supplied if kind != "hex" else b"0x " + b" ".join(
            supplied[i:i + 2] for i in range(0, len(supplied), 2)
        )
        if kind == "dice":
            c_input = (" ".join(chr(i) for i in supplied)).encode()
        native_address = run([gui, "byoe", native_path, kind, "ok"], "native BYOE", data=c_input)
        run([rust, "wallet", "new", "--wallet", rust_path, "--entropy-stdin", kind, "--no-mix-os-rng"],
            "Rust exact BYOE creation", data=supplied)
        rust_list = run([rust, "wallet", "list", "--wallet", rust_path], "Rust BYOE address")
        native_list = run([rust, "wallet", "list", "--wallet", native_path], "Rust opens native BYOE")
        assert native_list.splitlines()[1:] == rust_list.splitlines()[1:]
        assert native_address and native_address in rust_list

    rejected = Path(root) / "never-created.json"
    for kind, sample, failure in (("dice", b"1" * 98, "short"), ("coins", b"H" * 255, "short"),
                                   ("hex", b"a" * 63, "invalid"), ("dice", b"7" * 99, "invalid"),
                                   ("text", b"abc" * 150, "short"), ("text", b"\xff" * 128, "invalid"),
                                   ("text", b"x" * 4097, "invalid")):
        assert not run([gui, "byoe", rejected, kind, failure], "bad BYOE rejected", data=sample)
        assert not rejected.exists() and not Path(str(rejected) + ".lock").exists()

    addresses = [run([gui, "byoe-mixed", Path(root) / f"mixed-{i}.json", "text", "ok"],
                     "weak text mixed with OS randomness", data=b"repeat repeat") for i in range(2)]
    assert addresses[0] and addresses[1] and addresses[0] != addresses[1]

    recovered = str(Path(root) / "c-recovered.json")
    control = str(Path(root) / "rust-recovered.json")
    c_addr = run([gui, "recover", recovered], "native recovery")
    words = (b"abandon " * 23) + b"art\n"  # Published all-zero entropy fixture.
    run([rust, "wallet", "recover", "--wallet", control, "--gap-limit", "20"],
        "official Rust recovery", data=words)
    c_list = run([rust, "wallet", "list", "--wallet", recovered], "Rust opens native restored wallet")
    rust_list = run([rust, "wallet", "list", "--wallet", control], "Rust opens its restored wallet")
    assert c_list.splitlines()[1:] == rust_list.splitlines()[1:]
    assert c_addr in rust_list
    for path in (recovered, control):
        before = Path(path).read_bytes()
        assert not run([gui, "backup-zero", path], "encrypted mnemonic recovery")
        assert Path(path).read_bytes() == before
    # Rust must honor the live C sidecar, even though C can update through
    # the borrowed lease. It should write normally as soon as C releases it.
    leased = Path(root) / "leased.json"
    with subprocess.Popen([gui, "lease", str(leased)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as holder:
        try:
            assert select.select([holder.stdout], [], [], 15)[0], "C lease fixture timed out"
            assert holder.stdout.readline() == b"lease-held\n", "C acquires lease and appends"
            before = leased.read_bytes()
            args = [rust, "wallet", "new", "--wallet", str(leased)]
            busy = subprocess.run(args, capture_output=True, env=env, timeout=15)
            assert busy.returncode != 0 and b"already open in another process" in busy.stderr.lower(), "Rust respects C lock"
            assert leased.read_bytes() == before
            holder.stdin.write(b"\n")
            holder.stdin.flush()
            assert holder.wait(timeout=10) == 0, "C releases its wallet lease"
            run(args, "Rust may write after C releases the lease")
            assert leased.read_bytes() != before
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait()
    # Disposable fixtures: old files without entropy, mismatched fields, and
    # an inaccessible mode must not reveal a phrase or mutate the wallet.
    synthetic = Path(root) / "synthetic.json"
    seed = "00" * 64
    for mode, payload, permissions in [
        ("missing", {"master_seed_hex": seed}, 0o600),
        ("missing", {"keys": []}, 0o600),
        ("invalid", {"master_seed_hex": seed, "mnemonic_entropy_hex": "00" * 32}, 0o600),
        ("invalid", {"mnemonic_entropy_hex": "00"}, 0o600),
        ("unsafe", {"master_seed_hex": seed}, 0o644),
    ]:
        raw = json.dumps(payload).encode()
        synthetic.write_bytes(raw)
        synthetic.chmod(permissions)
        assert not run([gui, f"backup-{mode}", str(synthetic)], f"backup {mode}")
        assert synthetic.read_bytes() == raw
print("Native wallet lifecycle and mnemonic backup matched official Rust wallet files.")
