"""Differentially test C Bech32m and legacy address codecs against Rust."""
import subprocess
import sys


def run(executable, lines):
    result = subprocess.run([executable], input="\n".join(lines) + "\n",
                            text=True, capture_output=True, check=True, timeout=60)
    return result.stdout.splitlines()


def main():
    probe, rust = sys.argv[1:]
    hashes = [
        bytes(32),
        bytes([0xff] * 32),
        bytes(range(32)),
        bytes((i * 31 + 9) & 0xff for i in range(32)),
    ]
    vectors = [(net, ver, h) for net in range(3) for ver in (1, 2) for h in hashes]
    format_inputs = [f"F {net} {ver} {h.hex()}" for net, ver, h in vectors]
    formatted = run(probe, format_inputs)
    if len(formatted) != len(vectors):
        raise RuntimeError("C address formatter output count mismatch")

    parse_inputs = []
    expected = []
    for (net, ver, h), row in zip(vectors, formatted):
        bech, legacy = row.split()
        rust_bech = run(rust, [f"wallet_address_format {net}:{ver}:{h.hex()}"])[0]
        if bech != rust_bech:
            raise RuntimeError(f"Bech32m formatting differs: C={bech}, Rust={rust_bech}")
        parse_inputs.extend([f"P {bech}", f"P {legacy}", f"P {bech.upper()}",
                             f"P  {bech}  ", f"P \t{legacy}\t"])
        parse_expected = f"{net} {ver} {h.hex()}"
        legacy_expected = f"-1 {ver} {h.hex()}"
        expected.extend([parse_expected, legacy_expected, parse_expected,
                         parse_expected, legacy_expected])

        mixed = bech[:1].upper() + bech[1:]
        tampered = bech[:-1] + ("q" if bech[-1] != "q" else "p")
        parse_inputs.extend([f"P {mixed}", f"P {tampered}"])
        expected.extend(["invalid", "invalid"])

    parsed = run(probe, parse_inputs)
    if parsed != expected:
        for i, (got, want) in enumerate(zip(parsed, expected)):
            if got != want:
                raise RuntimeError(f"C address parse vector {i} mismatch: {got} != {want}")
        raise RuntimeError("C address parser output count mismatch")

    rust_parsed = run(rust, [
        f"wallet_address_parse {line[2:]}" for line in parse_inputs
    ])
    if rust_parsed != expected:
        for i, (got, want) in enumerate(zip(rust_parsed, expected)):
            if got != want:
                raise RuntimeError(f"Rust address parse vector {i} mismatch: {got} != {want}")
        raise RuntimeError("Rust address parser output count mismatch")
    print(f"C and Rust address codecs match ({len(vectors)} encodings, {len(parse_inputs)} parses).")


if __name__ == "__main__":
    main()
