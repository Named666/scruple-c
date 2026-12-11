"""Static cookie interoperability with synthetic, isolated credentials."""
import base64
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from named_node_roundtrip import launched
from rpc_roundtrip import request
from sync_roundtrip import node


def main(binary, rust):
    with tempfile.TemporaryDirectory(prefix="xsl-static-rpc-") as temp:
        root = Path(temp)
        data, ref = root / "c", root / "rust"
        ref.mkdir()
        log = root / "node.log"
        token_file = root / "rpc.token"
        token = "synthetic-operator-fixture/001-not-a-real-secret"
        env_token = "synthetic-env-fixture" * 4
        token_file.write_text(" \t" + token + "\r\n")
        token_file.chmod(0o600)
        flags = ("--network", "devnet", "--data-dir", str(data), "--no-listen",
                 "--no-dns-seeds", "--rpc", "127.0.0.1:0")
        env = {**os.environ, "SCRUPLE_RPC_TOKEN": env_token}

        def private_cookie(expected):
            cookie = data / ".cookie"
            assert cookie.read_bytes() == expected.encode("ascii") + b"\n"
            assert cookie.stat().st_mode & 0o777 == 0o600

        def check(port, expected, rejected=None):
            basic = base64.b64encode(("__cookie__:" + expected).encode()).decode()
            raw = request("127.0.0.1", port, token=expected)
            assert raw[0] == 200 and raw[1]["ok"]
            assert request("127.0.0.1", port, extra={"Authorization": "Basic " + basic})[:2] == raw[:2]
            assert request("127.0.0.1", port)[0] == 401
            if rejected:
                assert request("127.0.0.1", port, token=rejected)[0] == 401

        def denied(value):
            result = subprocess.run([binary, "node", *flags, "--rpc-token", str(value)], env=env,
                                    capture_output=True, text=True, timeout=8)
            assert result.returncode == 2 and "Invalid static RPC credential" in result.stderr
            assert not data.exists()

        denied("short")
        denied("a" * 31 + " " + "b" * 32)
        denied("z" * 513)
        denied(root / "missing.secret")
        weak = root / "wide"
        weak.write_text(token)
        weak.chmod(0o644)
        denied(weak)
        alias = root / "token-alias"
        alias.symlink_to(token_file)
        denied(alias)
        channel = root / "token-fifo"
        os.mkfifo(channel, 0o600)
        denied(channel)

        with node(rust, ref, extra=("--rpc-token", str(token_file))) as (port, rust_token):
            assert rust_token == token
            check(port, token, env_token)

        for _ in range(2):
            with launched(binary, (*flags, "--rpc-token", str(token_file)), log, env) as port:
                private_cookie(token)
                check(port, token, env_token)
        with launched(binary, flags, log, env) as port:
            private_cookie(env_token)
            check(port, env_token, token)
        maximum = "a" * 512
        with launched(binary, (*flags, "--rpc-token", maximum), log, env) as port:
            private_cookie(maximum)
            check(port, maximum, env_token)
            assert maximum not in log.read_text()
        with launched(binary, flags, log, {**env, "SCRUPLE_RPC_TOKEN": "  "}) as port:
            fresh = (data / ".cookie").read_text().strip()
            assert len(fresh) == 64 and fresh not in (token, env_token, maximum)
            check(port, fresh, maximum)
    print("Rust-compatible static cookies: private file, env/CLI precedence, restart, and dynamic fallback passed.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: static_rpc_token_roundtrip.py C_NODE RUST_NODE")
    main(*(str(Path(p).resolve(strict=True)) for p in sys.argv[1:]))
