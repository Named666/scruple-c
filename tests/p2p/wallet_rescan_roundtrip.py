"""Compare native HD recovery with pinned Rust after a receive coin is spent."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread

from follow_roundtrip import following
from rpc_roundtrip import rpc_address
from sync_roundtrip import node, rpc, wallet


def main(rust, binary, cwallet):
    env = dict(os.environ)
    env.pop("SCRUPLE_PASSPHRASE", None)
    locked = dict(env, SCRUPLE_PASSPHRASE="disposable-rescan-fixture-only")

    def command(cli, args, result=True, use_env=env):
        p = subprocess.run([*cli, *args], env=use_env, input="", capture_output=True,
                           text=True, timeout=150)
        assert (p.returncode == 0) == result, (args[0], p.stderr, p.stdout)
        return p.stdout

    rust_cli = [rust]
    rust_wallet = [rust, "wallet"]
    native_cli = [cwallet]

    def private_json(path, data):
        path.touch(mode=0o600)
        path.write_text(json.dumps(data))

    def opts(wallet_file, dir_, port, gap):
        return ["--wallet", str(wallet_file), "--network", "devnet", "--data-dir", str(dir_),
                "--rpc", f"127.0.0.1:{port}", "--gap-limit", str(gap)]

    with tempfile.TemporaryDirectory(prefix="xsl-wallet-rescan-") as temp:
        root = Path(temp)
        ref, native = root / "rust", root / "c"
        ref.mkdir()
        native.mkdir()
        full, other, compare, recover, encrypted = (
            root / n for n in ("full.json", "other.json", "rust.json", "native.json", "enc.json"))
        wallet(rust, full)
        payout = wallet(rust, other)
        original = full.read_bytes()
        log = native / "node.log"
        with node(rust, ref) as (rp, token), following(
            binary, native / "db", [], log, extra=("--rpc", "127.0.0.1:0")
        ):
            cp = rpc_address(log)
            cookie = (native / ".cookie").read_text().strip()
            command(rust_wallet, ["rescan", *opts(full, ref, rp, 7)])
            records = {k["index"]: k for k in json.loads(full.read_bytes())["wallet"]["keys"]}
            assert set(records) == set(range(14))
            ropts = ["--network", "devnet", "--data-dir", str(ref), "--rpc", f"127.0.0.1:{rp}"]

            def mine(count, address, heights):
                command(rust_cli, ["mine", "--blocks", str(count), "--to", address, *ropts])
                for height in heights:
                    block = rpc(rp, token, "get_block", height=height)
                    assert rpc(cp, cookie, "submit_block", block_hex=block["raw_hex"])["became_tip"]

            mine(1, records[4]["address"], [1])
            mine(2, payout, [2, 3])
            command(rust_cli, ["send", "--wallet", str(full), "--to", records[5]["address"],
                               "--send-max", "--coin", "1:0:0", *ropts])
            mine(1, payout, [4])
            recv_hash, change_hash = (records[i]["addr_hash_hex"] for i in (4, 5))
            assert rpc(cp, cookie, "utxos", addr_hashes=[recv_hash]) == []
            assert rpc(cp, cookie, "seen_addresses", addr_hashes=[recv_hash]) == [recv_hash]
            assert len(rpc(cp, cookie, "utxos", addr_hashes=[change_hash])) == 1

            # Case A: the used address at index 4 has no remaining UTXO. A gap
            # of three must still derive indices 6, 8, and 10.
            # Case B: also force both clients past a sparse preexisting index,
            # preserving its extra metadata despite stable reordering.
            for sparse in (False, True):
                a = json.loads(original)
                if sparse:
                    a["wallet"]["keys"].insert(0, records[12])
                private_json(compare, a)
                a["future_outer_metadata"] = {"keep": True}
                a["wallet"]["future_wallet_metadata"] = {"keep": True}
                if sparse:
                    a["wallet"]["keys"][0]["future_key_metadata"] = {"keep": True}
                private_json(recover, a)

                cargs, rargs = opts(recover, native, cp, 3), opts(compare, ref, rp, 3)
                wrong = root / "bad.cookie"
                wrong.touch(mode=0o600)
                wrong.write_text("0" * 64)
                before = recover.read_bytes()
                assert not command(native_cli, ["rescan", *cargs, "--cookie", str(wrong)], False)
                assert recover.read_bytes() == before

                for step in range(2):
                    native_summary = command(native_cli, ["rescan", *cargs]).splitlines()[1:]
                    rust_summary = command(rust_wallet, ["rescan", *rargs]).splitlines()[1:]
                    assert native_summary == rust_summary, (native_summary, rust_summary)
                    assert "  matched_utxos:      1" in native_summary
                    assert "  highest_used_index: 5" in native_summary
                    if step:
                        assert "  newly_derived:      0" in native_summary
                    now, expected = (json.loads(f.read_bytes()) for f in (recover, compare))
                    assert now.pop("future_outer_metadata") == {"keep": True}
                    assert now["wallet"].pop("future_wallet_metadata") == {"keep": True}
                    if sparse:
                        [key] = [k for k in now["wallet"]["keys"] if k["index"] == 12]
                        assert key.pop("future_key_metadata") == {"keep": True}
                    out = now["wallet"]
                    assert out["next_receive_index"] == 6 and out["next_change_index"] == 7
                    assert out == expected["wallet"], "parsed wallet mismatch"

            # The first RPC succeeds but the following seen query fails. A
            # successful UTXO reply alone must never cause a wallet rewrite.
            calls = []

            class MissingSeen(BaseHTTPRequestHandler):
                def do_POST(self):
                    body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    calls.append(body["method"])
                    result = (dict(ok=True, result=[]) if body["method"] == "utxos"
                              else dict(ok=False, error="method not found"))
                    payload = json.dumps(result).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, *args):
                    pass

            with HTTPServer(("127.0.0.1", 0), MissingSeen) as stub:
                serving = Thread(target=stub.serve_forever)
                serving.start()
                try:
                    before = recover.read_bytes()
                    assert not command(native_cli, ["rescan", *opts(
                        recover, native, stub.server_port, 3)], False)
                    assert calls == ["utxos", "seen_addresses"]
                    assert recover.read_bytes() == before
                finally:
                    stub.shutdown()
                    serving.join()

            command(rust_wallet, ["new", "--wallet", str(encrypted)], use_env=locked)
            old = json.loads(encrypted.read_bytes())
            command(native_cli, ["rescan", *opts(encrypted, native, cp, 2)], use_env=locked)
            new = json.loads(encrypted.read_bytes())
            assert new["encrypted"] and new["salt_hex"] != old["salt_hex"]
            assert new["nonce_hex"] != old["nonce_hex"]
            lines = command(rust_wallet, ["list", "--wallet", str(encrypted)], use_env=locked)
            assert "keys=4" in lines
    print("Native wallet rescan matches pinned Rust for spent-only receive, live change, sparse "
          "indices, counters, reruns, encrypted wallets, and safe RPC failure.")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("Usage: wallet_rescan_roundtrip.py RUST_NODE C_NODE C_WALLET")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
