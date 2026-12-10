"""Differentially check C mempool admission against pinned Rust."""
import subprocess
import sys
CASES={"valid":"ok","low_fee":"fee","dust":"policy","zero":"consensus",
       "too_many_outputs":"policy","missing_utxo":"utxo","immature_coinbase":"utxo"}
def run(exe, lines):
    p=subprocess.run([exe],input="\n".join(lines)+"\n",text=True,capture_output=True,check=True,timeout=300)
    return p.stdout.splitlines()
def main():
    c_probe,rust=sys.argv[1:]
    lines=[]; expected={}
    for name,status in CASES.items():
        row=run(rust,[f"mempool_fixture {name}"])[0].split()
        if len(row)!=6: raise RuntimeError(f"malformed Rust fixture {name}: {row}")
        amount,coinbase,found,owner,rust_valid,txhex=row
        if (rust_valid=="1") != (name in ("valid","low_fee","dust","too_many_outputs")):
            raise RuntimeError(f"Rust consensus mismatch {name}: {row}")
        lines.append(f"{name} {amount} {coinbase} {found} {owner} {txhex}")
        expected[name]=status
    got={}
    for row in run(c_probe,lines):
        name,status,fee=row.split(); got[name]=status
        if name=="valid" and int(fee)<=0: raise RuntimeError("valid transaction has zero fee")
    if got!=expected: raise RuntimeError(f"C admission mismatch expected={expected} got={got}")
    print("C mempool consensus and policy outcomes match the pinned Rust oracle.")
if __name__=="__main__": main()
