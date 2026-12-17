"""Synthetic native wallet-file output checked against a pinned Rust CLI."""
from __future__ import annotations
import fcntl
import json
import os
from pathlib import Path
import signal
import select
import stat
import subprocess
import sys
import termios
from tempfile import TemporaryDirectory


def exercise(c, rust, root):
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    password = "synthetic-test-only-password"
    locked = dict(env, SCRUPLE_PASSPHRASE=password)

    def call(binary, action, path, *args, data=None, use_env=env):
        return subprocess.run(
            [*binary, action, "--wallet", str(path), *args],
            input=data if data is not None else b"", capture_output=True, timeout=90, env=use_env,
        )

    def succeeds(result, label):
        # Do not leak generated phrases or private wallet JSON in test diagnostics.
        assert result.returncode == 0, label
        return result.stdout

    def fails(result, label):
        assert result.returncode != 0 and not result.stdout, label

    def compare_envelopes(a, b):
        assert json.loads(a.read_bytes()) == json.loads(b.read_bytes()), "wallet payload mismatch"

    deterministic = [
        ("hex", "52" * 32),
        ("dice", "123456" * 17),
        ("coins", "HT" * 128),
        ("text", "test-only deterministic wallet entropy string"),
    ]
    for kind, entropy in deterministic:
        cp, rp = root / f"c-{kind}.json", root / f"rust-{kind}.json"
        options = [f"--entropy-{kind}", entropy, "--no-mix-os-rng"]
        cout = succeeds(call(c, "new", cp, *options), kind)
        rout = succeeds(call(rust, "new", rp, *options), kind)
        assert cout.replace(os.fsencode(cp), b"PATH") == rout.replace(os.fsencode(rp), b"PATH"), kind
        compare_envelopes(cp, rp)
        assert stat.S_IMODE(cp.stat().st_mode) == 0o600, kind
    phrase = next(line.split(b"Mnemonic: ", 1)[1] for line in cout.splitlines() if b"Mnemonic:" in line)
    assert len(phrase.split()) == 24, "invalid synthetic backup length"

    # Recover the same phrase with both implementations, including a zero-key wallet.
    for width in (0, 4, 20):
        cp, rp = root / f"c-recovered-{width}.json", root / f"rust-recovered-{width}.json"
        opts = ["--gap-limit", str(width)] if width != 20 else []
        output = succeeds(call(c, "recover", cp, *opts, data=phrase + b"\n"), "C recovery")
        reference = succeeds(call(rust, "recover", rp, *opts, data=phrase + b"\n"), "Rust recovery")
        assert phrase not in output, "recovery output exposes phrase"
        # Both point to their own native rescan command after recovery.
        assert b"`scruple-c-wallet rescan --wallet " in output
        canonical = output.replace(b"`scruple-c-wallet rescan ", b"`scruple wallet rescan ", 1)
        assert canonical.replace(os.fsencode(cp), b"PATH") == reference.replace(os.fsencode(rp), b"PATH")
        compare_envelopes(cp, rp)
        assert stat.S_IMODE(cp.stat().st_mode) == 0o600

    encrypted = root / "private" / "wallet.json"
    succeeds(call(c, "recover", encrypted, "--encrypt", "--gap-limit", "4",
                  data=phrase + b"\n" + password.encode() + b"\n" + password.encode() + b"\n"),
             "encrypted recovery with confirmed passphrase")
    assert stat.S_IMODE(encrypted.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(encrypted.stat().st_mode) == 0o600
    outer = json.loads(encrypted.read_bytes())
    assert outer["encrypted"] and "wallet" not in outer
    for index in (0, 2, 4, 6):
        opts = ["--index", str(index)]
        observed = succeeds(call(rust, "pubkey", encrypted, *opts, use_env=locked), "decrypt in Rust")
        expected = succeeds(call(c, "pubkey", root / "c-recovered-4.json", *opts), "C public key")
        assert observed == expected, "encrypted recovery derived a different public key"
    fails(call(rust, "list", encrypted, use_env=dict(locked, SCRUPLE_PASSPHRASE="wrong")),
          "Rust accepted wrong password")

    new_encrypted = root / "random-encrypted.json"
    succeeds(call(c, "new", new_encrypted, use_env=locked), "OS-random encryption")
    succeeds(call(rust, "list", new_encrypted, use_env=locked), "Rust opens encrypted fresh wallet")

    original = encrypted.read_bytes()
    fails(call(c, "recover", encrypted, data=phrase + b"\n", use_env=locked), "recovery clobbered file")
    fails(call(c, "new", encrypted, "--encrypt", use_env=locked), "creation options modified existing file")
    assert encrypted.read_bytes() == original
    illegal = root / "already-there.json"
    illegal.symlink_to(root / "does-not-exist")
    fails(call(c, "new", illegal), "creation replaced a dangling symlink")
    assert illegal.is_symlink() and not illegal.exists()

    busy = root / "busy.json"
    sidecar = busy.with_suffix(".json.lock")
    fd = os.open(sidecar, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fails(call(c, "recover", busy, data=phrase + b"\n"), "creation bypassed lock")
        fails(call(rust, "recover", busy, data=phrase + b"\n"), "reference lock control")
        assert not busy.exists()
    finally:
        os.close(fd)
    succeeds(call(c, "recover", busy, "--gap-limit", "0", data=phrase + b"\n"), "released lock")
    malicious_lock = root / "link.json.lock"
    malicious_lock.symlink_to(sidecar)
    fails(call(c, "new", root / "link.json"), "symlink sidecar accepted")
    unsafe = root / "shared"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    fails(call(c, "new", unsafe / "wallet.json"), "wallet written in a writable shared directory")
    assert not (unsafe / "wallet.json").exists()
    dest = root / "invalid.json"
    fails(call(c, "recover", dest, data=b"invalid phrase\n"), "invalid mnemonic")
    fails(call(c, "recover", dest, "--gap-limit", "1025", data=phrase + b"\n"), "unbounded gap")
    fails(call(c, "recover", dest, "--encrypt", data=phrase + b"\none\ntwo\n"), "mismatched password")
    fails(call(c, "new", dest, "--no-mix-os-rng"), "OS entropy disabled without a substitute")
    fails(call(c, "new", dest, "--entropy-hex", "52" * 32, "--entropy-text", "test"), "multiple entropy sources")
    assert not dest.exists()
    assert not list(root.rglob("*.tmp.*")), "file publication left a temporary file"

    interrupted = root / "interrupted.json"
    master, slave = os.openpty()
    try:
        assert termios.tcgetattr(slave)[3] & termios.ECHO
        with subprocess.Popen([*c, "recover", "--wallet", str(interrupted)], stdin=slave,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
            try:
                assert select.select([proc.stderr], [], [], 10)[0], "terminal prompt did not start"
                assert b"recovery phrase" in os.read(proc.stderr.fileno(), 256)
                assert not termios.tcgetattr(slave)[3] & termios.ECHO
                proc.send_signal(signal.SIGINT)
                assert proc.wait(timeout=10) == 128 + signal.SIGINT
                assert termios.tcgetattr(slave)[3] & termios.ECHO
                assert not interrupted.exists()
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)



if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise([str(Path(sys.argv[1]).resolve())], [str(Path(sys.argv[2]).resolve()), "wallet"], Path(directory))
    print("Wallet new/recover: Rust payload, address, encryption and refusal fixtures passed")
