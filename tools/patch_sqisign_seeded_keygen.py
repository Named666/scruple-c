#!/usr/bin/env python3
"""Add a thread-local root-seed entry point to pinned SQIsign C sources."""
import pathlib
import subprocess
import sys


PINNED_COMMIT = "6d017708db403bf83977fa70770fc4f7f9e9ff21"


def replace_once(path, old, new):
    text = path.read_text()
    if new in text:
        return
    if text.count(old) != 1:
        raise SystemExit(f"expected one patch anchor in {path}")
    path.write_text(text.replace(old, new, 1))


def main():
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "sqisign-ref")
    commit = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    if commit != PINNED_COMMIT:
        raise SystemExit(f"expected SQIsign {PINNED_COMMIT}, got {commit}")

    prng_h = root / "src/common/generic/include/prng.h"
    replace_once(
        prng_h,
        "int prng_seed(void);\n",
        "int prng_seed(void);\n"
        "/* Scruple extension: consume this seed in the next prng_seed() call on this thread. */\n"
        "int scruple_prng_seed_with_bytes(const unsigned char seed[PRNG_SEED_BYTES]);\n",
    )

    prng_c = root / "src/common/generic/prng.c"
    replace_once(
        prng_c,
        "SQISIGN_THREAD_LOCAL prng_domain_ctx_t PRNG_default_domain;\n\n",
        "SQISIGN_THREAD_LOCAL prng_domain_ctx_t PRNG_default_domain;\n"
        "static SQISIGN_THREAD_LOCAL unsigned char scruple_seed_override[PRNG_SEED_BYTES];\n"
        "static SQISIGN_THREAD_LOCAL int scruple_seed_override_pending;\n\n"
        "int\n"
        "scruple_prng_seed_with_bytes(const unsigned char seed[PRNG_SEED_BYTES])\n"
        "{\n"
        "    if (seed == NULL || scruple_seed_override_pending)\n"
        "        return -1;\n"
        "    memcpy(scruple_seed_override, seed, PRNG_SEED_BYTES);\n"
        "    scruple_seed_override_pending = 1;\n"
        "    return 0;\n"
        "}\n\n",
    )
    replace_once(
        prng_c,
        "    if (randombytes(prng_root.seed, PRNG_SEED_BYTES) != 0) {\n"
        "        prng_clear();\n"
        "        return -1;\n"
        "    }\n",
        "    if (scruple_seed_override_pending) {\n"
        "        memcpy(prng_root.seed, scruple_seed_override, PRNG_SEED_BYTES);\n"
        "        sqisign_secure_clear(scruple_seed_override, sizeof(scruple_seed_override));\n"
        "        scruple_seed_override_pending = 0;\n"
        "    } else if (randombytes(prng_root.seed, PRNG_SEED_BYTES) != 0) {\n"
        "        prng_clear();\n"
        "        return -1;\n"
        "    }\n",
    )

    sig_h = root / "include/sig.h"
    replace_once(
        sig_h,
        "int sqisign_keypair(unsigned char *pk, unsigned char *sk);\n",
        "int sqisign_keypair(unsigned char *pk, unsigned char *sk);\n\n"
        "/* Scruple extension: use a supplied 48-byte SQIsign root seed once. */\n"
        "SQISIGN_API\n"
        "int scruple_sqisign_keypair_from_root_seed(unsigned char *pk, unsigned char *sk,\n"
        "                                            const unsigned char *seed48);\n",
    )

    sqisign_c = root / "src/sqisign.c"
    replace_once(
        sqisign_c,
        "#if defined(ENABLE_SIGN)\n#include <signature.h>\n#endif\n",
        "#if defined(ENABLE_SIGN)\n#include <signature.h>\n#include <prng.h>\n#endif\n",
    )
    replace_once(
        sqisign_c,
        "    return ret;\n}\n\nSQISIGN_API\nint\nsqisign_sign_signature",
        "    return ret;\n}\n\n"
        "SQISIGN_API\n"
        "int\n"
        "scruple_sqisign_keypair_from_root_seed(unsigned char *pk, unsigned char *sk,\n"
        "                                       const unsigned char *seed48)\n"
        "{\n"
        "    if (pk == NULL || sk == NULL || seed48 == NULL ||\n"
        "        scruple_prng_seed_with_bytes(seed48) != 0)\n"
        "        return -1;\n"
        "    return sqisign_keypair(pk, sk);\n"
        "}\n\n"
        "SQISIGN_API\n"
        "int\n"
        "sqisign_sign_signature",
    )
    print("Patched pinned SQIsign C source with thread-local seeded keygen API.")


if __name__ == "__main__":
    main()
