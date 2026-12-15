"""Rust v0.0.7 binary QR fixtures and malformed, independently re-tagged bodies."""
import base64
import copy
import json
import subprocess
import sys


def run(program, *args, lines=()):
    return subprocess.run([program, *args], input="\n".join(lines) + "\n", text=True,
                          capture_output=True, check=True, timeout=60).stdout.splitlines()


def body(text):
    value = text.split(":")[2]
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))[:-8]


probe, oracle = sys.argv[1:]
valid = run(oracle)
assert len(valid) == 30
one = body(valid[0])
indexed = body(valid[2])
# Exact offsets from valid[0]: no descriptor, one input, UTXO flags at 40.
assert one[:7] == bytes([1, 0, 0, 1, 2, 128, 1]) and one[40] == 128


def edit(original, at, replacement):
    return original[:at] + replacement + original[at+len(replacement):]


changes = [b"", one[:-1], one+b"\0", edit(one,0,b"\x02"), edit(one,1,b"\x03"),
           edit(one,3,b"\0"), one[:2]+b"\x80\0"+one[3:], edit(one,40,b"\x81"),
           edit(one,40,b"\xc0"), edit(one,41,b"\xff"), edit(one,len(one)-1,b"\x01"),
           edit(indexed,3,b"\0"), edit(indexed,4,b"\x10"), indexed[:-10]]
# Last two signatures of valid[2] are (indexed, literal), with a one-byte count.
sig_count_at = len(indexed) - 292 - 179 - 1
assert indexed[sig_count_at] == 2
assert indexed[sig_count_at+1] == 1 and indexed[-292] == 0
assert one[-3:] == bytes([0xa8,0x46,0])
changes += [one[:-3]+b"\x01\x00", edit(indexed,sig_count_at+2,b"\xff"),
            edit(indexed,sig_count_at+3,b"\xff"), edit(indexed,len(indexed)-292,b"\x02"),
            edit(indexed,sig_count_at,b"\x03") + indexed[-292:]]
retag = run(oracle,"tag",lines=[v.hex() for v in changes])
cases = valid + retag + [valid[0]+"=", valid[0]+" ", "XSLMS1:P:"+valid[0][9:],
                         "xslms1:v:"+valid[0][9:], valid[0][:-6]+"AAAAAA"]
expected = run(oracle,"inspect",lines=cases)
actual = run(probe,lines=cases)
if actual != expected:
    raise AssertionError([(i,a,b) for i,(a,b) in enumerate(zip(actual,expected)) if a != b])
assert all(v == "invalid" for v in expected[len(valid):len(valid)+len(retag)])
print(f"{len(cases)} Rust v0.0.7 partial transaction decode/size cases matched.")

index_limit = run(oracle, "encode-index-limit")
assert len(index_limit) == 1
canonical = valid + index_limit
assert run(probe, "--encode", lines=canonical) == canonical
assert run(probe, "--encode", lines=retag) == ["invalid"] * len(retag)
print(f"{len(canonical)} byte-exact Rust cosign encodes matched, including descriptor indices 255 and 256.")

json_valid = canonical + run(oracle, "encode-json-max")
json_cases = json_valid + retag
assert run(probe, "--json", lines=json_cases) == run(oracle, "export-json", lines=json_cases)
print(f"{len(json_valid)} byte-exact Rust PartialTx JSON exports matched; malformed requests rejected.")
assert run(probe, "--pretty-json-hex", lines=json_cases) == run(oracle, "export-pretty-json-hex", lines=json_cases)
print(f"{len(json_valid)} byte-exact Rust PartialTx pretty JSON files matched.")

json_records = run(oracle, "export-json", lines=json_valid)
cases_json = json_records[:]
base = json.loads(json_records[2])
simple = json.loads(json_records[0])
assert len(base["signatures"]) == 2 and not simple["signatures"]

def mutate(record, edit, valid):
    row = copy.deepcopy(record)
    edit(row)
    json_records_mod.append((json.dumps(row, ensure_ascii=False), valid))

json_records_mod = [
    ("\u2003" + json_records[0] + "\u00a0", True),
    (json_records[0].replace('"spent_inputs":', '"outputs":[],"spent_inputs":'), False),
    (json_records[0].replace('"tx_index":', '"tx_index":0,"tx_index":'), False),
    (json_records[0].replace('"outputs":', '"\\u006futputs":'), True),
    ("null", False),
    (json_records[0] + "{}", False),
]
mutate(simple, lambda r: r.pop("signatures"), True)
mutate(simple, lambda r: r.update(signatures=None), False)
mutate(simple, lambda r: r.update(network="devnet"), False)
mutate(simple, lambda r: r["spent_inputs"][0].update(annotation="x"), False)
mutate(simple, lambda r: r["spent_inputs"][0]["outpoint"].update(annotation="x"), True)
mutate(simple, lambda r: r["spent_inputs"][0]["outpoint"].update(tx_index=2**32), False)
mutate(simple, lambda r: r["spent_inputs"][0]["utxo"].update(is_coinbase=1), False)
mutate(simple, lambda r: r["outputs"][0]["addr_hash"].append(0), False)
mutate(simple, lambda r: r["outputs"][0]["addr_hash"].__setitem__(0, 256), False)
mutate(simple, lambda r: r["outputs"][0].update(amount=-1), False)
mutate(simple, lambda r: r["outputs"][0].update(amount=2**64), False)
mutate(base, lambda r: r["multisig_descriptors"][0]["pubkeys"].reverse(), False)
mutate(base, lambda r: r["multisig_descriptors"][0]["pubkeys"].__setitem__(
    0,r["multisig_descriptors"][0]["pubkeys"][0].upper()), True)
mutate(base, lambda r: r["signatures"][0].update(sig_hex="not hex"), True)
mutate(base, lambda r: r["signatures"][0].update(sig_hex=17), False)
mutate(base, lambda r: r["signatures"][0].update(
    pubkey_hex="\u2002"+r["signatures"][0]["pubkey_hex"].upper()+"\u0085"), True)
mutate(base, lambda r: r["signatures"].append(dict(r["signatures"][0], sig_hex="bad")), False)
mutate(simple, lambda r: r.update(signatures=[
    {"addr_hash_hex": "bad", "pubkey_hex":"bad", "sig_hex":"malformed"}]), True)
mutate(simple, lambda r: r.update(signatures=[
    {"addr_hash_hex":"bad","pubkey_hex":"a","sig_hex":"malformed"},
    {"addr_hash_hex":"bad","pubkey_hex":"b","sig_hex":"malformed"}]), False)

cases_json += [row for row,_ in json_records_mod]
rust_imports = run(oracle, "import-json", lines=cases_json)
assert [row != "invalid" for row in rust_imports] == [True] * len(json_records) + [
    valid for _,valid in json_records_mod]
assert run(probe, "--import-json", lines=cases_json) == rust_imports
print(f"{len(cases_json)} Rust PartialTx JSON import cases matched, including raw signature limits before dropping malformed hex.")
