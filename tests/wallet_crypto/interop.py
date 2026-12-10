"""Test the C wallet AEAD using keyless Rust wallet files in both directions."""
import ctypes as c
import json
from pathlib import Path
import subprocess
import sys
import tempfile

PASS = "scruple-wallet-test-π\0fixture".encode()
TAG = 16
FILL = 0xA5


class Envelope(c.Structure):
    _fields_ = [
        ("version", c.c_uint32),
        ("kdf_m_cost", c.c_uint32),
        ("kdf_t_cost", c.c_uint32),
        ("kdf_p_cost", c.c_uint32),
        ("salt_hex", c.c_char * 33),
        ("nonce_hex", c.c_char * 25),
    ]

    @classmethod
    def parse(cls, doc):
        assert doc["encrypted"] is True and doc["kdf"] == "argon2id"
        return cls(*(doc[k] for k, t in cls._fields_[:4]),
                   *(doc[k].encode() for k, t in cls._fields_[4:]))

    def json_fields(self):
        return {k: (v.decode() if isinstance(v := getattr(self, k), bytes) else v)
                for k, _ in self._fields_}


def check(library, oracle):
    for name in ("xsl_wallet_encrypt", "xsl_wallet_decrypt"):
        fn = getattr(library, name)
        start = [c.c_void_p, c.c_size_t]
        end = [c.c_void_p, c.c_size_t]
        middle = [c.c_void_p, c.c_size_t, c.POINTER(Envelope)] if name.endswith("encrypt") else [
            c.POINTER(Envelope), c.c_void_p, c.c_size_t
        ]
        fn.argtypes = start + middle + end
        fn.restype = c.c_int
    library.xsl_wallet_crypto_wipe.argtypes = [c.c_void_p, c.c_size_t]
    library.xsl_wallet_crypto_wipe.restype = None

    def rust(*args):
        return subprocess.run([oracle, *args], check=True, capture_output=True).stdout.strip()

    with tempfile.TemporaryDirectory(prefix="scruple-wallet-interop-") as temp:
        rust_file = Path(temp) / "synthetic-rust-wallet.json"
        c_file = Path(temp) / "synthetic-c-wallet.json"
        expected = bytes.fromhex(rust("make", rust_file).decode())
        doc = json.loads(rust_file.read_text())
        meta = Envelope.parse(doc)
        ciphertext = bytes.fromhex(doc["ciphertext_hex"])
        out = (c.c_ubyte * len(expected))()
        decrypt = library.xsl_wallet_decrypt
        assert decrypt(PASS, len(PASS), c.byref(meta), ciphertext, len(ciphertext), out, len(out)) == 0
        assert bytes(out) == expected
        library.xsl_wallet_crypto_wipe(out, len(out))
        assert bytes(out) == bytes(len(out))

        sealed_values = []
        for _ in range(2):
            sealed = (c.c_ubyte * (len(expected) + TAG))()
            generated = Envelope()
            assert library.xsl_wallet_encrypt(PASS, len(PASS), expected, len(expected),
                                               c.byref(generated), sealed, len(sealed)) == 0
            sealed_values.append((generated.salt_hex, generated.nonce_hex))
            c_file.write_text(json.dumps({"encrypted": True, "kdf": "argon2id",
                                         **generated.json_fields(), "ciphertext_hex": bytes(sealed).hex()}))
            rust("check", c_file)
        assert all(a != b for a, b in zip(*sealed_values))

        expected_advanced = bytes.fromhex(rust("advanced", rust_file).decode())
        doc = json.loads(rust_file.read_text())
        meta = Envelope.parse(doc)
        ciphertext = bytes.fromhex(doc["ciphertext_hex"])
        assert len(expected_advanced) == len(out)
        assert decrypt(PASS, len(PASS), c.byref(meta), ciphertext, len(ciphertext), out, len(out)) == 0
        assert bytes(out) == expected_advanced

        def reject(want, params=meta, password=PASS, cipher=ciphertext, capacity=len(out)):
            c.memset(out, FILL, len(out))
            rc = decrypt(password, len(password), c.byref(params), cipher, len(cipher), out, capacity)
            assert rc == want, (rc, want)
            assert bytes(out) == bytes([FILL]) * len(out)

        reject(2, password=b"wrong")
        reject(2, cipher=ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]))
        altered = Envelope.parse(doc)
        altered.salt_hex = altered.salt_hex.lower()
        reject(2, altered)  # Salt decodes to same bytes, but AAD changed.
        altered = Envelope.parse(doc)
        altered.kdf_t_cost += 1
        reject(2, altered)
        altered = Envelope.parse(doc)
        altered.kdf_m_cost = 1048577
        reject(1, altered)
        altered = Envelope.parse(doc)
        altered.version = 2
        reject(1, altered)
        reject(1, cipher=ciphertext[:TAG - 1])
        reject(1, capacity=len(out) - 1)
        print("Wallet interop passed: Rust→C→Rust, variable costs, salt AAD, bad tag/password, no plaintext on failure.")


if __name__ == "__main__":
    shared, oracle = (str(Path(p).resolve()) for p in sys.argv[1:])
    check(c.CDLL(shared), oracle)
