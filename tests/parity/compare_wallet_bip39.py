"""Compare C BIP39 entropy/mnemonic conversion with the Rust wallet's bip39 crate."""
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
    vectors = [
        bytes(32),
        bytes([0xff] * 32),
        bytes(range(32)),
        bytes((i * 29 + 7) & 0xff for i in range(32)),
    ]
    c_rows = run(c_probe, [v.hex() for v in vectors])
    if len(c_rows) != len(vectors):
        raise RuntimeError("C BIP39 probe output count mismatch")
    for entropy, row in zip(vectors, c_rows):
        phrase, recovered = row.rsplit(" ", 1)
        rust_phrase = run(rust, [f"wallet_bip39_encode {entropy.hex()}"])[0]
        rust_entropy = run(rust, [f"wallet_bip39_decode {phrase}"])[0]
        if phrase != rust_phrase or recovered != entropy.hex() or rust_entropy != entropy.hex():
            raise RuntimeError(
                f"BIP39 mismatch for {entropy.hex()}: C={phrase}, Rust={rust_phrase}"
            )
    print(f"C and Rust BIP39 English codec match ({len(vectors)} vectors).")


if __name__ == "__main__":
    main()
