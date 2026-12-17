"""Verify public backup-file preview against the official Rust type."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def call(path, *args, data=None):
    return subprocess.check_output([path, *args], input=data, timeout=20)


def test(c, oracle, rust):
    with tempfile.TemporaryDirectory(prefix="scruple-public-backup-preview-") as tmp:
        keys = []
        for i in range(3):
            wallet = Path(tmp) / f"fixture-{i}.json"
            subprocess.run([rust, "wallet", "new", "--wallet", wallet], check=True,
                           capture_output=True, timeout=30)
            keys.append(call(rust, "wallet", "pubkey", "--wallet", wallet).decode().strip())
    legacy = json.loads(call(oracle, "legacy", *keys))
    rotating = json.loads(call(oracle, "rotating", *keys))
    cases = []

    def add(obj, *, network="2", ok=True):
        cases.append((json.dumps(obj, ensure_ascii=False).encode(), network, ok))

    add(legacy)
    add(rotating)
    add(rotating, network="1", ok=False)
    custom = deepcopy(rotating)
    custom["network"] = "\u3000DeVnEt\u2009"
    custom["checksum_hex"] = "\r\t" + custom["checksum_hex"].upper() + "\u0085"
    custom["security_code"] = "\u202f" + custom["security_code"] + "\n"
    custom["vault"]["name"] = "Renamed ☀"
    custom["vault"]["cosigners"][0]["label"] = "Notes: {not keys}"
    custom["vault"]["cosigners"][0]["pubkey_hex"] = "\u2002" + keys[0].upper()
    custom["ignored"] = {"version": [1, 2, 3]}
    add(custom)

    fallback = deepcopy(legacy)
    for optional in ("account", "next_receive_index", "next_change_index"):
        fallback["vault"].pop(optional, None)
    fallback["vault"]["cosigners"][0]["pubkey_pool_b64"] = None
    fallback["vault"]["cosigners"][0]["backup_reserve_b64"] = "\u3000"
    add(fallback)
    for role in ("desktop", "phone", "offline_backup", "other"):
        candidate = deepcopy(legacy)
        candidate["vault"]["cosigners"][0]["role"] = role
        add(candidate)

    for path, value in (
        (("format",), "scruple-vault-config-v2"),
        (("network",), "testnet"),
        (("security_code",), "0000-0000" if rotating["security_code"] != "0000-0000" else "0000-0001"),
        (("checksum_hex",), "ff" * 32),
        (("vault", "id"), rotating["vault"]["id"].upper()),
        (("vault", "created_at"), None),
        (("vault", "name"), 13),
        (("vault", "account"), 2**32),
        (("vault", "threshold"), 16),
        (("vault", "next_change_index"), -1),
        (("vault", "cosigners"), []),
        (("vault", "cosigners", 0, "role"), "Phone"),
        (("vault", "cosigners", 0, "label"), False),
        (("vault", "cosigners", 0, "pubkey_hex"), keys[1]),
        (("vault", "cosigners", 0, "pubkey_pool_b64"), "AQ=="),
        (("vault", "cosigners", 0, "backup_reserve_b64"), "AR"),
    ):
        candidate = deepcopy(rotating)
        target = candidate
        for part in path[:-1]:
            target = target[part]
        target[path[-1]] = value
        add(candidate, ok=False)
    # Duplicate recognized fields are errors even when they agree.
    duplicate = json.dumps(rotating).encode().replace(b'"threshold": 1', b'"threshold": 1, "threshold": 1')
    assert duplicate != json.dumps(rotating).encode()
    cases += [(duplicate, "2", False), (b'[]', "2", False), (b'{"vault":', "2", False)]
    for i, (data, network, ok) in enumerate(cases):
        expected = call(oracle, network, data=data)
        actual = call(c, network, data=data)
        assert (expected != b"invalid\n") == ok, (i, expected)
        assert actual == expected, (i, expected, actual)
    print(f"Public backup JSON preview matched Rust v0.0.7 in {len(cases)} valid and invalid cases.")


    two = json.loads(call(oracle, "two", *keys))["vault"]
    customized = deepcopy(rotating["vault"])
    customized.update(name='Unicode 雪 with "quote" and \n', next_receive_index=2,
                      next_change_index=3, not_a_public_vault_field="not exported")
    customized["cosigners"][0].update(label="Paper ☀", private_key="not exported")
    private_marker = b"not exported"
    for vault in (legacy["vault"], fallback["vault"], customized, two):
        for network in ("0", "1", "2"):
            data = json.dumps(vault, ensure_ascii=False).encode()
            rust_json = json.loads(call(oracle, network, "export", data=data))
            actual = call(c, network, "export", data=data)
            parsed = json.loads(actual)
            assert private_marker not in actual
            assert set(parsed) == set(rust_json)
            assert {k: v for k, v in parsed.items() if k != "vault"} == {
                k: v for k, v in rust_json.items() if k != "vault"}
            assert json.loads(call(oracle, network, "export",
                                   data=json.dumps(parsed["vault"]).encode())) == rust_json
            assert call(c, network, data=actual) == call(oracle, network, data=actual)
            assert call(oracle, network, data=actual) != b"invalid\n"
            assert call(c, network, "cancel", data=data) == b"invalid\n"
    invalid = deepcopy(two)
    invalid["id"] = "00" * 32
    for obj in (invalid, {}, {"multisig_vaults": [two]}, [two]):
        assert call(c, "2", "export", data=json.dumps(obj).encode()) == b"invalid\n"
    print("Public backup export matched Rust v0.0.7 across 12 network/vault cases.")


if __name__ == "__main__":
    test(*(str(Path(arg).resolve()) for arg in sys.argv[1:]))
