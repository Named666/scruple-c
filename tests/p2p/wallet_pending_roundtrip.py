"""Rust-readable, durable reservation for a synthetic signed spend. No broadcast."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(command, *, data=None, env=None):
    return subprocess.run(command, input=data, env=env, capture_output=True, text=True, timeout=30)


def main(rust, signer, reserve):
    signed = run([signer, "sign", *[v * 32 for v in ("01", "d2", "3c")]])
    assert signed.returncode == 0, signed.stderr
    raw, txid, _, _ = signed.stdout.splitlines()
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    encrypted = dict(env, SCRUPLE_PASSPHRASE="fixture-disposable")
    inputs = [dict(height=h, tx_index=0, out_index=0) for h in (1, 2, 3)]

    with tempfile.TemporaryDirectory(prefix="xsl-native-reserve-") as temp:
        path = Path(temp) / "wallet"
        args = ["--wallet", str(path)]

        def new(mode=env):
            result = run([rust, "wallet", "new", *args], env=mode)
            assert result.returncode == 0, result.stderr

        def stage(code, mode=env, unchanged=False):
            before = path.read_bytes()
            result = run([reserve, str(path)], data=raw + "\n", env=mode)
            assert result.returncode == 0 and result.stdout.splitlines() == [str(code)], result
            if unchanged:
                assert path.read_bytes() == before

        def rust_list(mode=env):
            result = run([rust, "wallet", "list", *args], env=mode)
            assert result.returncode == 0 and "pending_outgoing_utxos=3" in result.stdout, result.stderr

        new()
        outer = json.loads(path.read_bytes())
        outer["future_envelope"] = 3
        payload = outer["wallet"]
        payload["future_wallet"] = {"unknown": True}
        payload["pending_spent"] = []
        payload["frozen_outpoints"] = [inputs[0]]
        path.write_text(json.dumps(outer))
        stage(3, unchanged=True)
        payload["frozen_outpoints"] = []
        # Cover insertion of all missing and empty pending containers.
        payload.pop("pending_spent", None)
        payload.pop("pending_tx_raw", None)
        payload.pop("tx_history", None)
        path.write_text(json.dumps(outer))
        with open(str(path) + ".lock", "a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = path.read_bytes()
            result = run([reserve, str(path)], data=raw + "\n", env=env)
            assert result.returncode != 0 and path.read_bytes() == before
        stage(0)
        stage(2, unchanged=True)
        rust_list()
        current = json.loads(path.read_bytes())
        assert current["future_envelope"] == 3
        active = current["wallet"]
        assert active["future_wallet"] == {"unknown": True}
        assert active["pending_spent"] == inputs
        assert active["pending_tx_raw"] == {txid: raw}
        assert active["tx_history"] == [dict(txid_hex=txid, direction="sent",
            recipient_address="xsl2:" + "81" * 32, amount=149995000, fee=10000,
            timestamp=1701000000, confirmed=False, spent_outpoints=inputs)]

        path.unlink()
        new(encrypted)
        start = json.loads(path.read_bytes())
        stage(0, encrypted)
        stage(2, encrypted, unchanged=True)
        end = json.loads(path.read_bytes())
        assert end["encrypted"] and start["salt_hex"] != end["salt_hex"]
        rust_list(encrypted)
    print("Native durable reservation preserves wallet metadata and Rust reads pending inputs and history.")


if __name__ == "__main__":
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
