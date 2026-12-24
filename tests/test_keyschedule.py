import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import hmac

import pytest

from hybrid_channel.keyschedule import derive_traffic_keys, next_key

MLKEM = bytes(range(0x00, 0x20))
X25519 = bytes(range(0x40, 0x60))
TRANSCRIPT = bytes(range(0x80, 0xA0))


def hkdf_by_hand(salt: bytes, key_material: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 written with hmac only, so expected values do not come from the code under test."""
    prk = hmac.digest(salt, key_material, "sha256")
    block, output, counter = b"", b"", 1
    while len(output) < length:
        block = hmac.digest(prk, block + info + bytes([counter]), "sha256")
        output += block
        counter += 1
    return output[:length]


def test_hkdf_by_hand_matches_rfc5869_case_1():
    okm = hkdf_by_hand(bytes(range(0x0D)), b"\x0b" * 22, bytes(range(0xF0, 0xFA)), 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_combiner_known_answer():
    # Labels are spelled out here on purpose: changing them in the package must fail this test.
    keys = derive_traffic_keys(MLKEM, X25519, TRANSCRIPT)
    salt = bytes(32)
    secret = MLKEM + X25519
    assert keys.client_to_server == hkdf_by_hand(
        salt, secret, b"hybrid-channel v1 client to server" + TRANSCRIPT, 32
    )
    assert keys.server_to_client == hkdf_by_hand(
        salt, secret, b"hybrid-channel v1 server to client" + TRANSCRIPT, 32
    )


def test_rekey_known_answer():
    first = next_key(MLKEM)
    assert first == hkdf_by_hand(bytes(32), MLKEM, b"hybrid-channel v1 rekey", 32)
    assert next_key(first) == hkdf_by_hand(bytes(32), first, b"hybrid-channel v1 rekey", 32)
    assert len({MLKEM, first, next_key(first)}) == 3


def test_every_input_and_the_order_change_both_keys():
    def flip(value):
        return bytes([value[0] ^ 1]) + value[1:]

    results = [
        derive_traffic_keys(MLKEM, X25519, TRANSCRIPT),
        derive_traffic_keys(flip(MLKEM), X25519, TRANSCRIPT),
        derive_traffic_keys(MLKEM, flip(X25519), TRANSCRIPT),
        derive_traffic_keys(MLKEM, X25519, flip(TRANSCRIPT)),
        derive_traffic_keys(X25519, MLKEM, TRANSCRIPT),
    ]
    assert len({key for keys in results for key in keys}) == 10


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("bad", [b"", bytes(31), bytes(33)])
def test_combiner_rejects_missing_or_wrong_length_inputs(position, bad):
    inputs = [MLKEM, X25519, TRANSCRIPT]
    inputs[position] = bad
    with pytest.raises(ValueError):
        derive_traffic_keys(*inputs)


@pytest.mark.parametrize("bad", [b"", bytes(31), bytes(33)])
def test_rekey_rejects_wrong_length_key(bad):
    with pytest.raises(ValueError):
        next_key(bad)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
