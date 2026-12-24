"""Static ML-DSA-65 identity keys: generate, save, load, fingerprint."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

PUBLIC_KEY_SIZE = 1952


class IdentityError(Exception):
    """An identity key could not be used, saved or loaded."""


def fingerprint(public_key: bytes) -> str:
    """Lowercase hex SHA-256 of a raw ML-DSA-65 public key."""
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise IdentityError(f"ML-DSA-65 public key must be {PUBLIC_KEY_SIZE} bytes, got {len(public_key)}")
    return hashlib.sha256(public_key).hexdigest()


class Identity:
    def __init__(self, private_key: MLDSA65PrivateKey):
        self._private_key = private_key
        self.public_bytes: bytes = private_key.public_key().public_bytes_raw()

    @classmethod
    def generate(cls) -> Identity:
        return cls(MLDSA65PrivateKey.generate())

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public_bytes)

    def sign(self, data: bytes, context: bytes) -> bytes:
        return self._private_key.sign(data, context)

    def save(self, path: str | os.PathLike, passphrase: bytes | None = None) -> None:
        """Write a PKCS8 PEM file, UNENCRYPTED if passphrase is None. Never overwrites a file.

        The file is created with mode 0600. Windows ignores that and uses the folder's permissions.
        """
        if passphrase is None:
            encryption = serialization.NoEncryption()
        elif passphrase:
            encryption = serialization.BestAvailableEncryption(passphrase)
        else:
            raise IdentityError("passphrase must not be empty")
        pem = self._private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
        )
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise IdentityError(f"refusing to overwrite existing file: {path}") from None
        with os.fdopen(fd, "wb") as f:
            f.write(pem)

    @classmethod
    def load(cls, path: str | os.PathLike, passphrase: bytes | None = None) -> Identity:
        pem = Path(path).read_bytes()
        try:
            key = serialization.load_pem_private_key(pem, passphrase)
        except (TypeError, ValueError, UnsupportedAlgorithm) as e:
            # TypeError: passphrase missing, or given for a plain file. ValueError: wrong passphrase or bad PEM.
            raise IdentityError(f"cannot load identity key: {e}") from e
        if not isinstance(key, MLDSA65PrivateKey):
            raise IdentityError("not an ML-DSA-65 private key")
        return cls(key)
