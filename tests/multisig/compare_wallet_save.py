"""The only writes are to two disposable wallets created by official Rust."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

c, oracle, backup_oracle, rust, *gtk = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
with tempfile.TemporaryDirectory(prefix="scruple-synthetic-vault-save-") as root:
    keys = []
    env = {k: v for k, v in os.environ.items() if k != "SCRUPLE_PASSPHRASE"}
    for i in range(3):
        wallet = Path(root) / f"fixture-{i}.json"
        subprocess.run([rust, "wallet", "new", "--wallet", wallet], env=env,
                       capture_output=True, check=True, timeout=30)
        keys.append(subprocess.check_output([rust, "wallet", "pubkey", "--wallet", wallet],
                                            env=env, text=True, timeout=30).strip())
    backup = subprocess.check_output([backup_oracle, "rotating", *keys], env=env, timeout=20)
    address = subprocess.check_output([backup_oracle, "2"], input=backup, env=env, timeout=20).split()[0]
    for password in ("", "disposable-synthetic-vault-passphrase"):
        target = Path(root) / f"wallet-{bool(password)}.json"
        selected = dict(env, SCRUPLE_PASSPHRASE=password) if password else env
        args = [rust, "wallet", "new", "--wallet", target]
        if password:
            args.append("--encrypt")
        subprocess.run(args, env=selected, capture_output=True, check=True, timeout=30)
        original = subprocess.check_output([rust, "wallet", "pubkey", "--wallet", target], env=selected, timeout=30)
        subprocess.run([c, target, password], input=backup, check=True, env=env, timeout=45)
        actual = subprocess.check_output([rust, "wallet", "pubkey", "--wallet", target], env=selected, timeout=30)
        assert original == actual
        outer = json.loads(target.read_bytes())
        if password:
            assert outer["encrypted"] and "wallet" not in outer and "multisig_vaults" not in outer
        assert subprocess.check_output([oracle, target], env=selected, timeout=30).strip() == address
    if gtk:
        password = "disposable-gtk-vault-passphrase"
        selected = dict(env, SCRUPLE_PASSPHRASE=password)
        target = Path(root) / "gtk-wallet.json"
        backup_path = Path(root) / "backup.json"
        backup_path.write_bytes(backup)
        subprocess.run([rust, "wallet", "new", "--wallet", target, "--encrypt"],
                       env=selected, capture_output=True, check=True, timeout=30)
        original = subprocess.check_output([rust, "wallet", "pubkey", "--wallet", target],
                                           env=selected, timeout=30)
        subprocess.run([gtk[0], target, password, backup_path, address.decode(), root],
                       env=env, check=True, timeout=85)
        exported = (Path(root) / "exported.scruple-vault.json")
        assert exported.stat().st_mode & 0o777 == 0o600
        assert json.loads(exported.read_bytes()) == json.loads(backup)
        assert subprocess.check_output([backup_oracle, "2"], input=exported.read_bytes(),
                                       env=env, timeout=20).split()[0] == address
        assert subprocess.check_output([oracle, target], env=selected, timeout=30).strip() == address
        assert subprocess.check_output([rust, "wallet", "pubkey", "--wallet", target],
                                       env=selected, timeout=30) == original
print("Rust reopened both C-restored disposable wallets with the exact vault; wrong passphrase, missing lease, stale revision and no-op checked.")
