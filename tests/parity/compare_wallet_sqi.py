"""Cross-check C and Rust SQIsign wallet formats and signing in both directions."""
import subprocess
import sys


def run(executable, lines=None):
    input_text = None if lines is None else "\n".join(lines) + "\n"
    return subprocess.run([executable], input=input_text, text=True, capture_output=True,
                          check=True, timeout=300).stdout.splitlines()


def main():
    c_wallet, c_verify, rust = sys.argv[1:]
    c_lines = run(c_wallet)
    fields = c_lines[0].split()
    if len(fields) != 4:
        raise RuntimeError("C wallet probe did not return public key, message, signature, secret key")
    public_key, message, c_signature, secret_key = fields
    key_seed = bytes([0x42]) * 32
    rust_public_key = run(rust, [f"sqi_key_seed {key_seed.hex()}"])[0]
    if public_key != rust_public_key:
        raise RuntimeError("C seeded keygen differs from Rust seed-0x42 golden key")

    # C-created signature and public key must be accepted by Rust.
    rust_verdict = run(rust, [f"signature {public_key}{message}{c_signature}"])
    if rust_verdict != ["yes"]:
        raise RuntimeError(f"Rust rejected C-generated key/signature: {rust_verdict}")

    # Rust must parse the C compact secret-key serialization, sign with it,
    # and produce bytes accepted by C's compressed-signature verifier.
    rust_signature = run(rust, [f"sqi_sign {secret_key}:{message}"])[0]
    c_verdict = run(c_verify, [f"signature {public_key}{message}{rust_signature}"])
    if c_verdict != ["yes"]:
        raise RuntimeError(f"C rejected Rust signature using C key: {c_verdict}")

    # The integrated wallet path must apply BIP39, HD derivation, seeded
    # C keygen, and v1 address hashing exactly as Rust does.
    if len(c_lines) != 3:
        raise RuntimeError("C wallet probe omitted mnemonic-derived key vectors")
    phrases = [("abandon " * 23) + "art",
               ("abandon " * 11) + "about"]
    for phrase, c_row in zip(phrases, c_lines[1:]):
        rust_derived = run(rust, [f"wallet_mnemonic_key {phrase}||0"])[0].split()
        if c_row.split() != rust_derived:
            raise RuntimeError(
                f"C mnemonic wallet key/address differ from Rust: "
                f"C={c_row}, Rust={' '.join(rust_derived)}"
            )

    print("C and Rust SQIsign signing and 12/24-word mnemonic wallet derivation match.")


if __name__ == "__main__":
    main()
