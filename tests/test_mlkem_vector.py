"""One official NIST ML-KEM-768 key generation vector, run against the installed cryptography package.

A missing vector file fails the test; it is never skipped. This checks key generation only: the library takes no
fixed encapsulation randomness and does not import expanded private keys.
"""

import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

VECTOR = json.loads((pathlib.Path(__file__).parent / "vectors" / "mlkem768_keygen_tc26.json").read_text("utf-8"))
SEED = bytes.fromhex(VECTOR["d"] + VECTOR["z"])


def test_vector_records_its_official_source():
    assert (VECTOR["parameterSet"], VECTOR["tgId"], VECTOR["tcId"]) == ("ML-KEM-768", 2, 26)
    for name in ("prompt_url", "expected_url"):
        assert VECTOR[name].startswith("https://raw.githubusercontent.com/usnistgov/ACVP-Server/")


def test_keygen_matches_nist_public_key():
    expected = bytes.fromhex("".join(VECTOR["ek"]))
    assert len(expected) == 1184
    assert MLKEM768PrivateKey.from_seed_bytes(SEED).public_key().public_bytes_raw() == expected


def test_a_changed_seed_does_not_match():
    changed = bytes([SEED[0] ^ 1]) + SEED[1:]
    expected = bytes.fromhex("".join(VECTOR["ek"]))
    assert MLKEM768PrivateKey.from_seed_bytes(changed).public_key().public_bytes_raw() != expected


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
