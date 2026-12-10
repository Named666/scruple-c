"""Differentially check C mempool admission against pinned Rust."""
import subprocess
import sys

CASES = {
    "valid": ("ok", True),
    "low_fee": ("fee", True),
    "dust": ("policy", True),
    "zero": ("consensus", False),
    "too_many_outputs": ("policy", True),
    "missing_utxo": ("utxo", False),
    "immature_coinbase": ("utxo", False),
}

def run(exe, lines):
    p = subprocess.run([exe], input="\n".join(lines) + "\n", text=True,
                       capture_output=True, check=True, timeout=300)
    return p.stdout.splitlines()

def main():
    c_probe, rust = sys.argv[1:]
    inputs = []
    expectations = {}
    tx_sizes = {}
    for name, (expected_status, consensus_valid) in CASES.items():
        row = run(rust, [f"mempool_fixture {name}"])[0].split()
        if len(row) != 6:
            raise RuntimeError(f"malformed Rust fixture for {name}: {row}")
        amount, coinbase, found, owner, rust_valid, txhex = row
        if (rust_valid == "1") != consensus_valid:
            raise RuntimeError(f"Rust consensus oracle disagrees for {name}: {row}")
        inputs.append(f"{name} {amount} {coinbase} {found} {owner} {txhex}")
        expectations[name] = expected_status
        tx_sizes[name] = len(txhex) // 2

    got = {}
    for row in run(c_probe, inputs):
        name, status, first, second, count, size, fee, expired, after_expiry = row.split()
        got[name] = status
        accepted = expectations[name] == "ok"
        if int(first) != (0 if accepted else 4):
            raise RuntimeError(f"pool add result mismatch for {name}: {row}")
        if int(expired) != (1 if accepted else 0) or int(after_expiry) != 0:
            raise RuntimeError(f"expiry pruning mismatch for {name}: {row}")
        if accepted:
            if int(second) != 1 or int(count) != 1 or int(size) != tx_sizes[name]:
                raise RuntimeError(f"duplicate/index accounting mismatch for {name}: {row}")
            if int(fee) <= 0:
                raise RuntimeError(f"valid transaction returned zero fee: {row}")
        elif int(count) != 0 or int(size) != 0:
            raise RuntimeError(f"invalid transaction entered the pool: {row}")
    if got != {name: value[0] for name, value in CASES.items()}:
        raise RuntimeError(f"C validation mismatch: {got}")
    print("C mempool validation, insertion, duplicate handling, and byte accounting match Rust.")

if __name__ == "__main__":
    main()
