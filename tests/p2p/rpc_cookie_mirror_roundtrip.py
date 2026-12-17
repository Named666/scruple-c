"""Additional RPC cookie output, with only synthetic isolated credentials."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from follow_roundtrip import wait_until
from named_node_roundtrip import launched
from rpc_roundtrip import request
from sync_roundtrip import node


def main(binary, rust):
    with tempfile.TemporaryDirectory(prefix="xsl-rpc-mirror-") as tmp:
        root = Path(tmp)
        data, ref = root / "c", root / "rust"
        ref.mkdir()
        log = root / "node.log"
        target = root / "nested" / "client" / "rpc.cookie"
        rust_target = root / "r-mirror" / "rpc.cookie"
        cookie = data / ".cookie"
        flags = ("--network", "devnet", "--data-dir", str(data), "--no-listen",
                 "--no-dns-seeds", "--rpc", "127.0.0.1:0")
        env = dict(os.environ)
        env.pop("SCRUPLE_RPC_TOKEN", None)

        def check(path, expected):
            assert path.read_bytes() == expected
            assert path.stat().st_mode & 0o777 == 0o600

        with node(rust, ref, extra=("--rpc-cookie", str(rust_target))) as (rp, rt):
            wait_until(rust_target.exists)
            check(rust_target, rt.encode() + b"\n")
            assert request("127.0.0.1", rp, token=rt)[0] == 200

        with launched(binary, (*flags, "--rpc-cookie", str(target)), log, env) as cp:
            first = cookie.read_bytes()
            check(target, first)
            expected = first.decode().strip()
            cli = subprocess.run([rust, "info", "--network", "devnet", "--data-dir", str(ref),
                                  "--rpc", f"127.0.0.1:{cp}", "--cookie", str(target)],
                                 env=env, check=True, capture_output=True, text=True, timeout=15)
            assert request("127.0.0.1", cp, token=expected)[1]["result"]["tip_hash"] in cli.stdout
        with launched(binary, (*flags, "--rpc-cookie", str(target)), log, env) as cp:
            second = cookie.read_bytes()
            assert first != second
            check(target, second)
            assert request("127.0.0.1", cp, token=first.decode().strip())[0] == 401

        # Alias of the standard .cookie does not create a second output.
        with launched(binary, (*flags, "--rpc-cookie", str(data / "sub" / ".." / ".cookie")), log, env) as cp:
            third = cookie.read_bytes()
            assert request("127.0.0.1", cp, token=third.decode().strip())[0] == 200
        check(target, second)

        unrelated = root / "unrelated"
        sentinel = b"synthetic-unrelated-valid-looking-secret-fixture\n"
        unrelated.write_bytes(sentinel)
        unrelated.chmod(0o600)
        symlink = root / "linked-cookie"
        symlink.symlink_to(unrelated)
        linked_dir = root / "directory-alias"
        linked_dir.symlink_to(target.parent, target_is_directory=True)
        public_dir = root / "writable-by-others"
        public_dir.mkdir()
        public_dir.chmod(0o777)
        for path in (unrelated, symlink, linked_dir / "new-cookie", public_dir / "new-cookie",
                     data / "chain.sqlite3", target):
            failed = subprocess.run([binary, "node", *flags, "--rpc-cookie", str(path)], env=env,
                                    capture_output=True, text=True, timeout=10)
            assert failed.returncode == 1 and "RPC listening" not in failed.stderr
            assert cookie.read_bytes() == third
            assert unrelated.read_bytes() == sentinel and symlink.is_symlink()
        stable_dir = root / "stable-chain"
        stable = root / "stable" / "cookie"
        fixed = "synthetic-stable-cookie-mirror-fixture"
        static_flags = ("--network", "devnet", "--data-dir", str(stable_dir), "--no-listen",
                        "--no-dns-seeds", "--rpc", "127.0.0.1:0",
                        "--rpc-cookie", str(stable), "--rpc-token", fixed)
        for _ in range(2):
            with launched(binary, static_flags, log, env) as cp:
                check(stable, fixed.encode() + b"\n")
                assert request("127.0.0.1", cp, token=fixed)[0] == 200
        assert not any(root.rglob(".cookie-mirror.*"))
    print("Additional RPC cookie works with stock Rust; atomic rotation and unrelated/symlink guards passed.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: rpc_cookie_mirror_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(arg).resolve(strict=True)) for arg in sys.argv[1:]))
