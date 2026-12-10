"""Compare RandomX hashes and threshold outcomes through exact Rust reference."""
import subprocess
import sys


def run(binary, text):
    return subprocess.run(
        [binary], input=text, text=True, check=True, capture_output=True
    ).stdout.splitlines()


def main():
    c, rust = sys.argv[1:]
    genesis = run(rust, "genesis 2\n")[0].split()
    seed = bytes.fromhex(genesis[2])
    header = bytearray.fromhex(genesis[0][:170])
    cases = []
    for nonce in range(16):
        header[73:77] = bytes.fromhex("ffff7f20")  # easy target: about one in two passes
        header[77:85] = nonce.to_bytes(8, "little")
        cases.append((seed + header).hex())
    header[73:77] = bytes(4)
    cases.append((seed + header).hex())
    # Alternate three seeds through the two-entry cache, including cache hits.
    header[73:77] = bytes.fromhex("ffff7f20")
    for k in [1, 0, 2, 0, 1, 1, 2]:
        cases.append((bytes([k]) * 32 + header).hex())
    actual = run(c, "".join(f"{x}\n" for x in cases))
    expected = run(rust, "".join(f"proof {x}\n" for x in cases))
    if actual != expected:
        for i, (left, right) in enumerate(zip(actual, expected)):
            if left != right:
                raise SystemExit(f"proof case {i}: C {left}; Rust {right}")
        raise SystemExit("proof result count differs")
    assert {line.split()[-1] for line in actual} == {"valid", "high", "bounds"}
    print(f"{len(actual)} RandomX hash and target cases matched Rust")


if __name__ == "__main__":
    main()
