"""Compare valid and wrong-message verdicts with the pinned Scruple verifier."""
import subprocess
import sys


def call(executable, lines):
    return subprocess.run([executable], input="\n".join(lines)+"\n", text=True,
                          capture_output=True, check=True, timeout=180).stdout.splitlines()


def main():
    native, rust = sys.argv[1:]
    ids = list(range(1, 17))
    raw = call(rust, [f"sqi_fixture {i}" for i in ids])
    if len(raw) != len(ids):
        raise RuntimeError("missing Rust signature fixtures")
    cases, expected = [], []
    for i, fixture in zip(ids, raw):
        key, signature, _ = fixture.split()
        for value, verdict in [(i ^ 0x5a, "yes"), (i ^ 0x5b, "no")]:
            cases.append(f"signature {key}{(bytes([value])*32).hex()}{signature}")
            expected.append(verdict)
    for name, observed in [("Rust", call(rust, cases)), ("native", call(native, cases))]:
        if observed != expected:
            raise RuntimeError(f"{name} signature verdicts differ: {observed}")
    print(f"Native C reference adapter matched {len(cases)} Rust signature verdicts.")


if __name__ == "__main__":
    main()
