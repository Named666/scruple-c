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
    c_probe, rust, seed_probe = sys.argv[1:]
    vectors = []
    for size in (16, 20, 24, 28, 32):
        vectors.extend([
            bytes(size),
            bytes([0xff] * size),
            bytes(range(size)),
            bytes((i * 29 + 7) & 0xff for i in range(size)),
        ])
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

    phrase = c_rows[0].rsplit(" ", 1)[0]
    passphrases = ["", "TREZOR", "é", "e\u0301", "ＴＲＥＺＯＲ"]
    phrases = [phrase, "  " + phrase.replace(" ", "\u00a0") + "  ",
               " ".join(word.translate(str.maketrans(
                   "abcdefghijklmnopqrstuvwxyz", "ａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ"))
                        for word in phrase.split())]
    pairs = [(phr, pwd) for phr in phrases for pwd in passphrases]
    c_seeds = run(seed_probe, [f"{phr}|{pwd}" for phr, pwd in pairs])
    rust_seeds = run(rust, [f"wallet_bip39_seed {phr}|{pwd}" for phr, pwd in pairs])
    if c_seeds != rust_seeds:
        raise RuntimeError(f"BIP39 NFKD seed mismatch: C={c_seeds}, Rust={rust_seeds}")
    if c_seeds[2] != c_seeds[3]:
        raise RuntimeError("canonically equivalent Unicode passphrases produced different seeds")
    if c_seeds[0] != c_seeds[len(passphrases)] or c_seeds[0] != c_seeds[2*len(passphrases)]:
        raise RuntimeError("NFKD-equivalent mnemonic phrases produced different seeds")
    print(f"C and Rust BIP39 NFKD seed derivation match ({len(pairs)} vectors).")


if __name__ == "__main__":
    main()
