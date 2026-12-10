"""Compare C and Rust wallet child seed derivation over edge and ordinary indices."""
import subprocess
import sys


def run(executable, lines):
    result = subprocess.run(
        [executable], input="\n".join(lines) + "\n", text=True,
        capture_output=True, check=True, timeout=60
    )
    return result.stdout.splitlines()


def main():
    c_probe, rust = sys.argv[1:]
    masters = [
        bytes(range(64)),
        bytes([0] * 64),
        bytes([0xff] * 64),
        bytes((i * 37 + 11) & 0xff for i in range(64)),
    ]
    cases = [
        (0, 0), (0, 1), (1, 0), (1, 2),
        (0x12345678, 0x9abcdef0), (0xffffffff, 0xffffffff),
    ]
    inputs = [f"{m.hex()} {account} {index}"
              for m in masters for account, index in cases]
    c_rows = run(c_probe, inputs)
    rust_rows = run(rust, [
        f"wallet_hd_seed {m.hex()}:{account}:{index}"
        for m in masters for account, index in cases
    ])
    if len(c_rows) != len(rust_rows):
        raise RuntimeError("wallet HD probe output count mismatch")
    for i, (c_row, rust_row) in enumerate(zip(c_rows, rust_rows)):
        if c_row != rust_row:
            raise RuntimeError(
                f"wallet HD derivation differs at vector {i}: C={c_row}, Rust={rust_row}"
            )
    print(f"C and Rust wallet HD seed derivation match ({len(c_rows)} vectors).")


if __name__ == "__main__":
    main()
