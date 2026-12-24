"""Key schedule: hybrid secret combiner, per-direction keys and the rekey step. All HKDF-SHA256."""

from __future__ import annotations

from typing import NamedTuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SECRET_SIZE = 32  # ML-KEM-768 secret, X25519 secret, transcript hash and AES-256 key are all 32 bytes

CLIENT_TO_SERVER = b"hybrid-channel v1 client to server"
SERVER_TO_CLIENT = b"hybrid-channel v1 server to client"
REKEY = b"hybrid-channel v1 rekey"


class TrafficKeys(NamedTuple):
    client_to_server: bytes
    server_to_client: bytes


def _check(name: str, value: bytes) -> None:
    if len(value) != SECRET_SIZE:
        raise ValueError(f"{name} must be {SECRET_SIZE} bytes, got {len(value)}")


def _hkdf(key_material: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=SECRET_SIZE, salt=None, info=info).derive(key_material)


def derive_traffic_keys(mlkem_secret: bytes, x25519_secret: bytes, transcript_hash: bytes) -> TrafficKeys:
    """Combine both shared secrets, ML-KEM first, into one AES-256 key per direction.

    Every length is checked, so an empty or missing secret is an error and never a weaker key.
    """
    _check("mlkem_secret", mlkem_secret)
    _check("x25519_secret", x25519_secret)
    _check("transcript_hash", transcript_hash)
    combined = mlkem_secret + x25519_secret
    return TrafficKeys(
        client_to_server=_hkdf(combined, CLIENT_TO_SERVER + transcript_hash),
        server_to_client=_hkdf(combined, SERVER_TO_CLIENT + transcript_hash),
    )


def next_key(current_key: bytes) -> bytes:
    """Derive the key that replaces current_key. One-way, but it does not heal a stolen current key."""
    _check("current_key", current_key)
    return _hkdf(current_key, REKEY)
