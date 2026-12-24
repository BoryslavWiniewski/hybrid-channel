import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hybrid_channel import Identity, IdentityError, fingerprint


def test_mlkem768_smoke():
    private = MLKEM768PrivateKey.generate()
    public = private.public_key()
    secret, ciphertext = public.encapsulate()
    assert (len(public.public_bytes_raw()), len(ciphertext), len(secret)) == (1184, 1088, 32)
    assert private.decapsulate(ciphertext) == secret
    # ML-KEM rejects implicitly: a changed ciphertext gives a different secret, not an error.
    changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert private.decapsulate(changed) != secret


def test_identity_signature_verifies_and_binds_data_and_context():
    identity = Identity.generate()
    public = MLDSA65PublicKey.from_public_bytes(identity.public_bytes)
    signature = identity.sign(b"transcript", b"client")
    assert len(signature) == 3309
    public.verify(signature, b"transcript", b"client")
    for sig, data, context in [
        (signature, b"other", b"client"),
        (signature, b"transcript", b"server"),
        (bytes([signature[0] ^ 1]) + signature[1:], b"transcript", b"client"),
    ]:
        with pytest.raises(InvalidSignature):
            public.verify(sig, data, context)


def test_fingerprint():
    first, second = Identity.generate(), Identity.generate()
    assert len(first.public_bytes) == 1952
    assert first.fingerprint == hashlib.sha256(first.public_bytes).hexdigest()
    assert first.fingerprint != second.fingerprint
    with pytest.raises(IdentityError):
        fingerprint(first.public_bytes[:-1])


@pytest.mark.parametrize(
    "passphrase, label",
    [(None, b"BEGIN PRIVATE KEY"), (b"correct horse", b"BEGIN ENCRYPTED PRIVATE KEY")],
)
def test_save_and_load(tmp_path, passphrase, label):
    path = tmp_path / "id.pem"
    identity = Identity.generate()
    identity.save(path, passphrase)
    assert label in path.read_bytes().splitlines()[0]
    loaded = Identity.load(path, passphrase)
    assert loaded.public_bytes == identity.public_bytes
    MLDSA65PublicKey.from_public_bytes(identity.public_bytes).verify(loaded.sign(b"m", b"c"), b"m", b"c")


@pytest.mark.parametrize("passphrase", [None, b"wrong"])
def test_encrypted_key_needs_the_right_passphrase(tmp_path, passphrase):
    path = tmp_path / "id.pem"
    Identity.generate().save(path, b"right")
    with pytest.raises(IdentityError):
        Identity.load(path, passphrase)


def test_empty_passphrase_is_refused(tmp_path):
    path = tmp_path / "id.pem"
    with pytest.raises(IdentityError):
        Identity.generate().save(path, b"")
    assert not path.exists()


def test_save_never_overwrites(tmp_path):
    path = tmp_path / "id.pem"
    path.write_bytes(b"keep me")
    with pytest.raises(IdentityError):
        Identity.generate().save(path)
    assert path.read_bytes() == b"keep me"


def test_load_rejects_garbage_and_other_key_types(tmp_path):
    path = tmp_path / "id.pem"
    path.write_bytes(b"not a key")
    with pytest.raises(IdentityError):
        Identity.load(path)
    path.write_bytes(
        X25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    with pytest.raises(IdentityError):
        Identity.load(path)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
