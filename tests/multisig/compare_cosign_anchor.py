"""Compare pinned cosign anchor reads against independent isolated C and Rust devnets."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "p2p"))
from named_node_roundtrip import launched
from sync_roundtrip import node, rpc, wallet


@contextmanager
def lost_submit_receipt(upstream):
    attempts = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            if json.loads(raw)["method"] == "submit_tx":
                attempts.append(raw)
                self.close_connection = True
                return  # No reply and never forward this test request.
            target = HTTPConnection("127.0.0.1", upstream, timeout=5)
            try:
                target.request("POST", "/", raw, {"X-Scruple-Cookie": self.headers["X-Scruple-Cookie"],
                                                  "Content-Type": "application/json"})
                response = target.getresponse()
                body = response.read()
                self.send_response(response.status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                target.close()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"127.0.0.1:{server.server_port}", attempts
        finally:
            server.shutdown()
            thread.join()


def main(probe, rust, daemon, oracle, gtk=None, saved_gtk=None, hd_sign=None, submit=None):
    assert not (gtk and submit), "backend and GTK submit fixtures each require fresh devnets"
    with tempfile.TemporaryDirectory(prefix="scruple-cosign-anchor-") as tmp:
        root = Path(tmp)

        def exercise(port, data):
            alice, bob = data / "alice.json", data / "bob.json"
            env = {k: v for k, v in os.environ.items() if k not in ("SCRUPLE_PASSPHRASE", "SCRUPLE_TEST_SELECTED_VAULT", "SCRUPLE_TEST_COSIGN_JSON",
                "SCRUPLE_TEST_COSIGN_QR_PNG", "SCRUPLE_TEST_COSIGN_FINAL_HEX", "SCRUPLE_TEST_COSIGN_SUBMIT_ID", "SCRUPLE_TEST_COSIGN_SUBMIT_CANCEL_ONLY", "SCRUPLE_TEST_COSIGN_FILE", "SCRUPLE_TEST_COSIGN_SAVE_FILE", "SCRUPLE_TEST_COSIGN_COPY_CODE", "SCRUPLE_TEST_COSIGN_COPY_JSON",
                "SCRUPLE_TEST_COSIGN_MERGE", "SCRUPLE_TEST_COSIGN_MERGED_CODE", "SCRUPLE_TEST_COSIGN_WRONG_CODE")}
            payout, recipient = wallet(rust, alice), wallet(rust, bob)
            cookie = data / ".cookie"
            token = cookie.read_text().strip()
            endpoint = f"127.0.0.1:{port}"

            def call(*args, data=None, selected=None, json_review=False, file_review=False, copies=None, merge=None, save=None, finalize=None, desktop_submit=None, cancel_only=False, qr_png=None):
                call_env = dict(env, SCRUPLE_TEST_SELECTED_VAULT=selected) if selected else env.copy()
                if json_review:
                    call_env["SCRUPLE_TEST_COSIGN_JSON"] = "1"
                if file_review:
                    call_env["SCRUPLE_TEST_COSIGN_FILE"] = "1"
                if finalize is not None:
                    call_env["SCRUPLE_TEST_COSIGN_FINAL_HEX"] = finalize
                if qr_png is not None:
                    call_env["SCRUPLE_TEST_COSIGN_QR_PNG"] = str(qr_png)
                if desktop_submit is not None:
                    call_env["SCRUPLE_TEST_COSIGN_SUBMIT_ID"] = desktop_submit
                    if cancel_only:
                        call_env["SCRUPLE_TEST_COSIGN_SUBMIT_CANCEL_ONLY"] = "1"
                if save is not None:
                    call_env["SCRUPLE_TEST_COSIGN_SAVE_FILE"] = str(save)
                if copies is not None:
                    call_env["SCRUPLE_TEST_COSIGN_COPY_CODE"], call_env["SCRUPLE_TEST_COSIGN_COPY_JSON"] = copies
                if merge is not None:
                    (call_env["SCRUPLE_TEST_COSIGN_MERGE"], call_env["SCRUPLE_TEST_COSIGN_MERGED_CODE"],
                     call_env["SCRUPLE_TEST_COSIGN_WRONG_CODE"]) = merge
                result = subprocess.run(args, input=data, capture_output=True, text=True,
                                        env=call_env, timeout=90)
                assert result.returncode == 0, f"{Path(args[0]).name} failed ({result.returncode}): {result.stderr[-500:]}"
                return result.stdout.strip()

            def cli(*args):
                return call(rust, *args, "--network", "devnet", "--rpc", endpoint, "--data-dir", data)

            def info():
                value = rpc(port, token, "info")
                assert value["network"] == "devnet"
                return value

            def mine(to=payout):
                cli("mine", "--blocks", "1", "--threads", "2", "--to", to)

            def utxos(address):
                return rpc(port, token, "utxos", addr_hashes=[address.split(":")[1]])

            def check(coin, expected, variant="exact", render=False):
                before = info()
                code, rust_summary = call(oracle, "live", data=json.dumps(dict(coin, variant=variant))).splitlines()
                if expected == "bad-code":
                    code, expected = code + "=", "invalid"
                got = call(probe, endpoint, cookie, code)
                if gtk and render:
                    txid, digest, fee, size, amount, _, _ = rust_summary.split()
                    if expected == "ok":
                        phrases = (f"Transaction ID: {txid}", f"Signing digest: {digest}",
                                   f"Fee: {fee} grains", f"Estimated signed size: {size} bytes",
                                   "Complete authorizations: 0 of 1",
                                   f"0 of {coin['utxo']['output']['addr_version']} approvals",
                                   f"{amount} grains to {call(oracle, 'live-recipient')}",
                                   f"height {before['height']}", before["tip_hash"],
                                   "Fee rate:", "High fee: over 0.01 XSL and over 5% even counting all outputs.",
                                   "Pending spends were not checked.")
                    else:
                        phrases = ({"invalid": "Invalid request or wrong network",
                                    "missing": "An input is absent or spent",
                                    "immature": "A coinbase input is not yet mature"}[expected],)
                    call(gtk, endpoint, cookie, code, *phrases)
                    if expected == "ok":
                        call(gtk, endpoint, cookie, code, "returns to selected saved vault",
                             f"Returns to selected vault: {amount} grains; other outputs: 0 grains.",
                             "over 5% of all outputs (none outside the selected vault)",
                             selected="fixture-selected")
                        call(gtk, endpoint, cookie, code, "No input belongs to the selected vault.",
                             "Requested outputs (no change inferred):", selected="fixture-unrelated")
                        call(gtk, endpoint, cookie, code, "Local HD key already approved (vault slot #2)",
                             "Approvals by input owner:", selected="fixture-approved")
                        frames = call(oracle, "live-frames", data=code).splitlines()[::-1]
                        assert len(frames) > 2 and all(f.startswith("xslms1:c:") for f in frames)
                        call(gtk, endpoint, cookie, "\n".join([frames[0], *frames]), *phrases)
                        source = call(oracle, "export-json", data=code)
                        assert json.loads(source)["spent_inputs"]
                        call(gtk, endpoint, cookie, source, "Invalid request or wrong network")
                        call(gtk, endpoint, cookie, "\u2003" + json.dumps(json.loads(source), indent=2),
                             "PartialTx JSON has no network tag. Reviewed as private devnet.",
                             *phrases, json_review=True, copies=(code, source))
                        call(gtk, endpoint, cookie, '{"network":"devnet"}',
                             "Invalid Rust PartialTx JSON for private devnet review.", json_review=True)
                        print("Rendered Rust PartialTx JSON matched tagged review only after explicit private devnet selection.")
                        print("Copied exact reviewed Rust code and JSON; editing invalidated both export actions.")
                if expected == "ok":
                    expected = f"ok {before['height']} {before['tip_hash']} {rust_summary}"
                assert got == expected, (got, expected)
                after = info()
                assert (after["height"], after["tip_hash"], after["mempool_len"]) == (
                    before["height"], before["tip_hash"], before["mempool_len"])

            assert info()["height"] == 0 and not rpc(port, token, "peers")
            mine()
            reward, = utxos(payout)
            assert reward["utxo"]["is_coinbase"] and not reward["mature"]
            assert reward["outpoint"] == {"height": 1, "tx_index": 0, "out_index": 0}
            check(reward, "immature")
            vault = call(oracle, "live-vault-address")
            mine(vault)
            vault_reward, = utxos(vault)
            assert vault_reward["utxo"]["output"]["addr_version"] == 2
            check(vault_reward, "immature", render=True)
            assert info()["height"] == 2
            check(reward, "ok")
            check(reward, "bad-code")
            check(reward, "invalid", "mainnet", render=True)
            check(reward, "mismatch", "amount")
            check(reward, "mismatch", "txid")
            cli("send", "--wallet", alice, "--to", recipient, "--amount", "0.25", "--coin", "1:0:0")
            assert info()["mempool_len"] == 1
            check(reward, "ok")  # An active-chain anchor is not a mempool check.
            pending_code, _ = call(oracle, "live", data=json.dumps(dict(reward, variant="exact"))).splitlines()
            assert call(probe, endpoint, cookie, pending_code, "guard") == "guard-pending"
            assert info()["mempool_len"] == 1
            mine()
            assert info()["height"] == 3 and info()["mempool_len"] == 0
            check(reward, "missing", render=True)
            payment, = utxos(recipient)
            assert not payment["utxo"]["is_coinbase"] and payment["mature"]
            assert payment["outpoint"]["height"] == 3
            check(payment, "ok")
            check(vault_reward, "ok", render=True)
            unspent_code, _ = call(oracle, "live", data=json.dumps(dict(vault_reward, variant="exact"))).splitlines()
            assert call(probe, endpoint, cookie, unspent_code, "guard") == "guard-ok"
            print("Signing guard rejected the exact pending input and changed tip, and accepted an active unspent input.")
            values, return_summary, return_code = call(oracle, "live-return", data=json.dumps(vault_reward)).splitlines()
            signed_values, signed_summary, approved_code = call(
                oracle, "live-return-approved", data=json.dumps(vault_reward)).splitlines()
            assert (signed_values, signed_summary) == (values, return_summary) and approved_code != return_code
            change, external, address = values.split()
            snapshot = info()
            assert call(probe, endpoint, cookie, return_code) == (
                f"ok {snapshot['height']} {snapshot['tip_hash']} {return_summary}")
            complete, wire = call(oracle,"live-return-complete",data=json.dumps(vault_reward)).splitlines()
            assert complete != approved_code and bytes.fromhex(wire)
            if gtk or submit:
                large, _ = call(oracle, "live", data=json.dumps(dict(vault_reward, variant="large"))).splitlines()
                assert len(approved_code) <= 2953 < len(large)
            if gtk:
                image = data / "cosign-phone-qr.png"
                call(gtk, endpoint, cookie, approved_code, "1 of 2 approvals", "Checked private devnet tip:",
                     qr_png=image)
                decoded = subprocess.check_output(["zbarimg", "--quiet", "--raw", image], timeout=30)
                assert decoded.rstrip(b"\n").decode("ascii") == approved_code
                image.unlink()
                call(gtk, endpoint, cookie, large, "0 of 2 approvals", "Checked private devnet tip:",
                     qr_png="fallback")
                print("Rendered phone QR decoded to the exact incomplete Rust request; large requests used exact copy fallback.")
                wrong_code, _ = call(oracle, "live", data=json.dumps(dict(vault_reward, variant="exact"))).splitlines()
                assert wrong_code != return_code
                approved_json = call(oracle, "export-json", data=approved_code)
                expected_file = bytes.fromhex(call(oracle, "export-pretty-json-hex", data=approved_code))
                saved_file = data / "saved-partial.json"
                call(gtk, endpoint, cookie, approved_code, "1 of 2 approvals", "Checked private devnet tip:", save=saved_file)
                assert saved_file.read_bytes() == expected_file and saved_file.stat().st_mode & 0o777 == 0o600
                assert {p.name for p in data.iterdir() if "saved-partial" in p.name} == {saved_file.name}
                print("Rendered new PartialTx save matched Rust pretty JSON bytes and mode 0600; refused to overwrite.")
                valid_path = data / "rust-partial.json"
                valid_bytes = json.dumps(json.loads(approved_json), indent=2).encode("utf-8")
                valid_path.write_bytes(valid_bytes)
                call(gtk, endpoint, cookie, valid_path, "Reviewed as private devnet.", "1 of 2 approvals",
                     "Checked private devnet tip:", file_review=True, copies=(approved_code, approved_json))
                malformed = data / "malformed-partial.json"
                malformed.write_bytes(b"{not valid}")
                call(gtk, endpoint, cookie, malformed, "Invalid Rust PartialTx JSON", file_review=True)
                oversize = data / "oversize-partial.json"
                oversize.write_bytes(valid_bytes.ljust(4 * 1024 * 1024 + 1, b" "))
                call(gtk, endpoint, cookie, oversize, "within the 4 MiB limit", file_review=True)
                assert valid_path.read_bytes() == valid_bytes
                print("Rendered native picker opened exact Rust PartialTx JSON, rejected malformed and oversized files, and left source unchanged.")
                for response in (approved_code, approved_json):
                    rendered = call(gtk, endpoint, cookie, return_code, "0 of 2 approvals", "Checked private devnet tip:",
                                    merge=(response, approved_code, wrong_code))
                    if response == approved_code:
                        line = "Rendered spend approval camera preserved cancel and staged exact Rust code for explicit merge."
                        assert line in rendered, rendered
                        print(line)
                call(gtk, endpoint, cookie, complete, "2 of 2 approvals", "Checked private devnet tip:", finalize=wire)
                print("Rendered finalization matched Rust signed bytes exactly; incomplete or edited requests could not export and nothing broadcast.")
                after = info()
                assert (after["tip_hash"], after["mempool_len"]) == (snapshot["tip_hash"], snapshot["mempool_len"])
                print("Rendered merge added exactly one Rust approval from code and JSON, rejected changed spend, and left the node unchanged.")
            if hd_sign:
                good, wrong = data / "good-signer.json", data / "wrong-signer.json"
                call(oracle, "live-hd-wallet", good)
                call(oracle, "wrong-hd-wallet", wrong)
                images = [(p, p.read_bytes(), p.stat().st_ino) for p in (good, wrong)]
                signed = call(hd_sign, "hd-sign", good, endpoint, cookie, return_code, "sign")
                assert call(oracle, "check-live-hd-approval", data=f"{return_code}\n{signed}\n") == "verified"
                assert call(hd_sign, "hd-sign", good, endpoint, cookie, signed, "duplicate") == signed
                assert not call(hd_sign, "hd-sign", wrong, endpoint, cookie, return_code, "unrelated")
                assert all(p.read_bytes() == content and p.stat().st_ino == inode for p, content, inode in images)
                after = info()
                assert (after["tip_hash"], after["mempool_len"]) == (snapshot["tip_hash"], snapshot["mempool_len"])
                print("Rust verified one leased rotating-HD approval from C; duplicate, wrong wallet, password, tip, and digest checks passed.")
            if saved_gtk:
                for mode in ("match", "unrelated", "hd", "wrong-hd"):
                    matching = mode != "unrelated"
                    path = data / f"cosign-{mode}.json"
                    if mode in ("hd", "wrong-hd"):
                        call(oracle, "live-hd-wallet" if mode == "hd" else "wrong-hd-wallet", path)
                    else:
                        path.write_text(call(oracle, "live-wallet" if matching else "unrelated-wallet"))
                    path.chmod(0o600)
                    content, inode = path.read_bytes(), path.stat().st_ino
                    captions = (f"Returns to selected vault: {change} grains; other outputs: {external} grains.",
                                f"{address} (returns to selected saved vault)", "Approvals by input owner:") if matching else (
                                "No input belongs to the selected vault.", address, "Requested outputs (no change inferred):")
                    response = call(saved_gtk, path, endpoint, cookie, data, *captions, return_code, mode)
                    if mode == "hd":
                        assert call(oracle, "check-live-hd-approval", data=f"{return_code}\n{response}\n") == "verified"
                        print("Rendered fresh native passphrase approval matched Rust; cancel, wrong password and stale export stayed inert.")
                        call(saved_gtk, path, endpoint, cookie, data, *captions, approved_code, "approved-hd")
                        print("Rendered real Rust partial approval from the selected HD wallet without broadcasting.")
                    assert path.read_bytes() == content and path.stat().st_ino == inode
                after = info()
                assert (after["tip_hash"], after["mempool_len"]) == (snapshot["tip_hash"], snapshot["mempool_len"])
                print("Saved-vault review matched a Rust-generated rotated return; unrelated wallet stayed unclassified.")
                print("Rendered vault review distinguished matching, different, and unchecked Rust wallet HD keys.")
            if gtk:
                txid = signed_summary.split()[0]
                call(gtk, endpoint, cookie, complete, "2 of 2 approvals", "Checked private devnet tip:",
                     finalize=wire, selected="fixture-selected")
                call(gtk, endpoint, cookie, complete, "2 of 2 approvals", "Checked private devnet tip:",
                     finalize=wire, desktop_submit=txid, cancel_only=True)
                assert info()["mempool_len"] == 0
                call(gtk, endpoint, cookie, complete, "2 of 2 approvals", "Checked private devnet tip:",
                     finalize=wire, desktop_submit=txid)
                entry = rpc(port, token, "get_tx", txid=txid)
                assert entry["status"] == "mempool" and entry["raw_hex"] == wire and info()["mempool_len"] == 1
                mine()
                entry = rpc(port, token, "get_tx", txid=txid)
                assert entry["status"] == "confirmed" and entry["raw_hex"] == wire
                print("Rendered native private-devnet confirmation canceled inertly, then submitted and mined the exact Rust vault bytes.")
            if submit:
                assert call(submit, endpoint, cookie, large, wire, "exact", "blocked") == "blocked"
                for mode in ("digest", "stale", "bytes", "cancel"):
                    assert call(submit, endpoint, cookie, complete, wire, mode, "blocked") == "blocked"
                assert call(submit, endpoint, cookie, approved_code, wire, "exact", "blocked") == "blocked"
                assert info()["mempool_len"] == snapshot["mempool_len"] == 0
                # Loss is not proof of failure. Report uncertainty and issue no second RPC.
                with lost_submit_receipt(port) as (proxy, attempts):
                    assert call(submit, proxy, cookie, complete, wire, "exact", "uncertain") == signed_summary.split()[0]
                    assert len(attempts) == 1 and json.loads(attempts[0])["params"]["tx_hex"] == wire
                assert info()["mempool_len"] == 0
                txid = call(submit, endpoint, cookie, complete, wire, "exact", "accepted")
                assert txid == signed_summary.split()[0]
                entry = rpc(port, token, "get_tx", txid=txid)
                assert entry["status"] == "mempool" and entry["raw_hex"] == wire
                assert call(submit, endpoint, cookie, complete, wire, "exact", "blocked") == "blocked"
                assert info()["mempool_len"] == 1
                mine()
                entry = rpc(port, token, "get_tx", txid=txid)
                assert entry["status"] == "confirmed" and entry["raw_hex"] == wire
                print("Exact Rust vault bytes submitted once to this isolated devnet, observed in mempool and mined; invalid, stale, canceled and duplicate attempts blocked; lost receipt was not retried.")
            if hd_sign:
                for wallet_mode in ("live-stored-wallet", "legacy-stored-wallet"):
                    files = [(variant, data / f"{wallet_mode}-{variant}.json")
                             for variant in ("exact", "unrelated", "ambiguous")]
                    keys = [call(oracle, wallet_mode, path, variant).splitlines()
                            for variant, path in files]
                    assert keys[0] == keys[1] == keys[2]
                    pubkey, address = keys[0]
                    if wallet_mode == "legacy-stored-wallet":
                        mine(address)
                        mine()
                        coin, = utxos(address)
                        assert coin["mature"]
                        code, _ = call(oracle, "live", data=json.dumps(dict(coin, variant="legacy"))).splitlines()
                    else:
                        # The desktop submission above may consume the old rotating input. Use a fresh one.
                        mine(vault)
                        mine()
                        coins = [coin for coin in utxos(vault) if coin["mature"]]
                        newest = max(coins,key=lambda coin: coin["outpoint"]["height"])
                        _, _, code = call(oracle, "live-return", data=json.dumps(newest)).splitlines()
                    images = [(path,path.read_bytes(),path.stat().st_ino) for _,path in files]
                    before = info()
                    exact = files[0][1]
                    signed = call(hd_sign, "stored-sign", exact, endpoint, cookie, code, "sign", pubkey)
                    assert call(oracle, "check-live-stored-approval", data=f"{code}\n{signed}\n") == "verified"
                    assert call(hd_sign, "stored-sign", exact, endpoint, cookie, signed, "duplicate", pubkey) == signed
                    assert not call(hd_sign, "stored-sign", exact, endpoint, cookie, code, "unrelated", "00"*83)
                    for variant, path in files[1:]:
                        assert not call(hd_sign, "stored-sign", path, endpoint, cookie, code, variant, pubkey)
                    if saved_gtk:
                        signing = call(saved_gtk, exact, endpoint, cookie, data, "Matching stored key awaiting approval",
                                       "0 of 2 approvals", "Checked private devnet tip:", code, "stored-ready")
                        assert call(oracle, "check-live-stored-approval", data=f"{code}\n{signing}\n") == "verified"
                        call(saved_gtk, exact, endpoint, cookie, data, "Stored key already approved",
                             "1 of 2 approvals", "Checked private devnet tip:", signing, "stored-approved")
                        for _, path in files[1:]:
                            call(saved_gtk, path, endpoint, cookie, data, "0 of 2 approvals",
                                 "Checked private devnet tip:", "Approvals by input owner:", code, "stored-unavailable")
                        print("Rendered guarded stored-key approval verified by Rust; cancel, wrong passphrase, repeated or ambiguous keys did not export.")
                    assert all(path.read_bytes() == content and path.stat().st_ino == inode
                               for path,content,inode in images)
                    assert info()["mempool_len"] == before["mempool_len"] and info()["tip_hash"] == before["tip_hash"]
                print("Rust verified exact leased stored-key approvals in rotating and legacy vaults; absent, duplicate and wrong-key records stayed inert.")
            assert not rpc(port, token, "peers")

        cdir, rdir = root / "c", root / "rust"
        rdir.mkdir()
        with launched(daemon, ("--network", "devnet", "--data-dir", str(cdir),
                      "--rpc", "127.0.0.1:0", "--no-listen", "--no-dns-seeds", "--txindex"), root / "c.log") as port:
            exercise(port, cdir)
        with node(rust, rdir, txindex=True) as (port, _):
            exercise(port, rdir)
    print("Cosign review matched Rust transaction ID, digest, fees and outputs on independent C/Rust devnets; rejected wrong-network, malformed, mismatched, immature and spent claims.")


if __name__ == "__main__":
    main(*(str(Path(arg).resolve()) if arg != "-" else None for arg in sys.argv[1:]))
