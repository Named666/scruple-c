"""Compare deterministic C wallet BYOE entropy with the pinned Rust wallet."""
import subprocess
import sys


def run(executable, lines):
    p = subprocess.run([executable], input="\n".join(lines) + "\n", text=True,
                       capture_output=True, check=True, timeout=60)
    return p.stdout.splitlines()


def main():
    c_probe, rust = sys.argv[1:3]
    dice = "1 2 3 4 5 6 " * 16 + "1 2 3"
    dice = dice.replace(" ", "\u00a0", 2)
    coins = ("01HThT" * 42) + "0101"
    coins = coins.replace("H", "h").replace("T", "t")
    raw = bytes((i * 17 + 3) & 255 for i in range(32)).hex()
    vectors = [
        ("D", "wallet_entropy_dice", dice),
        ("C", "wallet_entropy_coins", coins),
        ("H", "wallet_entropy_hex", "  0X" + raw + "\u3000"),
        ("T", "wallet_entropy_text", ("Scruple BYOE Unicode π entropy " * 2)),
    ]
    c_rows = run(c_probe, [f"{kind} {value}" for kind, _, value in vectors])
    rust_rows = run(rust, [f"{mode} {value}" for _, mode, value in vectors])
    if c_rows != rust_rows:
        raise RuntimeError(f"BYOE deterministic mismatch: C={c_rows}, Rust={rust_rows}")

    invalid = [
        ("D", "wallet_entropy_dice", "123"),
        ("D", "wallet_entropy_dice", "1" * 98),
        ("C", "wallet_entropy_coins", "0" * 255),
        ("C", "wallet_entropy_coins", "0x"),
        ("H", "wallet_entropy_hex", "ab" * 31),
        ("T", "wallet_entropy_text", "short"),
    ]
    c_bad = run(c_probe, [f"{kind} {value}" for kind, _, value in invalid])
    rust_bad = run(rust, [f"{mode} {value}" for _, mode, value in invalid])
    if c_bad != rust_bad:
        raise RuntimeError(f"BYOE rejection mismatch: C={c_bad}, Rust={rust_bad}")

    for kind, _, value in [("d", "wallet_entropy_dice", "123"),
                           ("c", "wallet_entropy_coins", "01"),
                           ("h", "wallet_entropy_hex", raw),
                           ("t", "wallet_entropy_text", "short")]:
        result = run(c_probe, [f"{kind} {value}"])[0]
        if len(result) != 64 or any(ch not in "0123456789abcdef" for ch in result):
            raise RuntimeError(f"OS-random-mixed BYOE output malformed for {kind}")
    print(f"C and Rust BYOE entropy match ({len(vectors)} derivations, {len(invalid)} rejections); mixed RNG outputs are well-formed.")


if __name__ == "__main__":
    main()
