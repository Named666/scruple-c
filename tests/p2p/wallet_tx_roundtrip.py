"""Native C multi-input SQIsign signing through isolated Rust and C node admission."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from follow_roundtrip import following
from rpc_roundtrip import rpc_address
from sync_roundtrip import node, rpc


def call(binary, *args, text=None):
    p = subprocess.run([binary, *args], input=text, capture_output=True, text=True, timeout=100)
    assert p.returncode == 0, (binary, p.stderr)
    return p.stdout.splitlines()


def main(rust, native, signer, oracle, submit):
    a, b = call(signer, "addresses")
    v1, v2 = "19" * 32, "81" * 32
    with tempfile.TemporaryDirectory(prefix="xsl-wallet-native-tx-") as temp:
        root = Path(temp)
        reference = root / "ref"
        local = root / "c"
        reference.mkdir()
        local.mkdir()
        log = local / "node.log"
        with node(rust, reference, txindex=True) as (rp, auth), following(
            native, local / "db", [], log, extra=("--rpc", "127.0.0.1:0", "--txindex")
        ):
            cp = rpc_address(log)
            cookie = (local / ".cookie").read_text().strip()

            def mine(addr):
                call(rust, "mine", "--to", addr, "--blocks", "1", "--network", "devnet",
                     "--rpc", f"127.0.0.1:{rp}", "--data-dir", str(reference))

            ids = []
            for height, payout in enumerate((a, b, a, "32" * 32), 1):
                mine("xsl1:" + payout)
                block = rpc(rp, auth, "get_block", height=height, verbose=True)
                assert rpc(cp, cookie, "submit_block", block_hex=block["raw_hex"])["became_tip"]
                if height < 4:
                    ids.append(block["txids"][0])

            out = call(signer, "reject", *ids)
            assert out == ["refusal cases passed"]
            raw_hex, txid, wtxid, digest = call(signer, "sign", *ids)
            raw = bytes.fromhex(raw_hex)
            # Rust independently hashes the creating outputs in canonical
            # ascending input order and validates both transaction IDs.
            prevouts = b"".join(bytes.fromhex(creating + "01" + payout)
                                + struct.pack("<Q", 100_000_000)
                                for creating, payout in zip(ids, [a, b, a]))
            lines = call(oracle, text=f"tx {raw_hex}\nsighash {(struct.pack('>I', len(raw)) + raw + prevouts).hex()}\n")
            assert lines == [f"{txid} {wtxid}", digest]
            # After the two (33+4)-byte outputs, there must be only two auth
            # entries (260 bytes each), even though three coins are spent.
            assert len(raw) == 3 + 3 * 3 + 2 * (33 + 4) + 1 + 2 * 260

            for port, token in ((cp, cookie), (rp, auth)):
                directory = local if port == cp else reference
                receipt = call(submit, f"127.0.0.1:{port}", str(directory / ".cookie"), txid,
                               text=raw_hex + "\n")
                assert receipt == ["verified"], receipt
                [entry] = rpc(port, token, "mempool")["txs"]
                assert (entry["txid"], entry["fee"], entry["bytes"]) == (txid, 10_000, len(raw))
                returned = rpc(port, token, "get_tx", txid=txid)
                assert returned["raw_hex"] == raw_hex
                assert [(p["height"], p["tx_index"], p["out_index"]) for p in returned["inputs"]] == [
                    (1, 0, 0), (2, 0, 0), (3, 0, 0)]
                assert [(o["addr_version"], o["addr_hash"], o["amount"]) for o in returned["outputs"]] == [
                    (1, v1, 149_995_000), (2, v2, 149_995_000)]

            mine("xsl1:" + "32" * 32)
            block = rpc(rp, auth, "get_block", height=5, verbose=True)
            assert block["txids"][1:] == [txid]
            assert rpc(cp, cookie, "submit_block", block_hex=block["raw_hex"])["became_tip"]
            assert rpc(cp, cookie, "info")["tip_hash"] == rpc(rp, auth, "info")["tip_hash"] == block["hash"]
            assert rpc(cp, cookie, "utxos", addr_hashes=[a, b]) == []
            native_results = rpc(cp, cookie, "utxos", addr_hashes=[v1, v2])
            assert native_results == rpc(rp, auth, "utxos", addr_hashes=[v1, v2])
            assert len(native_results) == 2
            assert all(u["utxo"]["txid"] == list(bytes.fromhex(txid)) for u in native_results)
            assert all(u["utxo"]["output"]["amount"] == 149_995_000 for u in native_results)
    print("C signed three inputs with two distinct SQIsign keys. Rust agreed on txid, wtxid and "
          "sighash, and both nodes admitted and confirmed the exact bytes at the same fee.")


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit("Usage: wallet_tx_roundtrip.py RUST_NODE C_NODE C_TX_PROBE RUST_ORACLE C_SUBMIT_PROBE")
    main(*[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]])
