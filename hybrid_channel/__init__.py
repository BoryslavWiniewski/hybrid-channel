"""Authenticated hybrid post-quantum channel. Learning project: unaudited, not for production."""

from .identity import Identity, IdentityError, fingerprint

__all__ = ["Identity", "IdentityError", "fingerprint"]
