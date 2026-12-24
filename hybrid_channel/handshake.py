"""Three-message handshake that turns a connected socket into a Channel.

    client hello:  suite | ML-KEM-768 public key | X25519 public key
    server hello:  ML-KEM-768 ciphertext | X25519 public key | ML-DSA-65 public key | signature
    client auth:   ML-DSA-65 public key | signature

Each message has the same header as a record: type (1 byte) | body length (4 bytes, big endian).
The transcript is every byte sent so far, headers included. A signature covers the transcript up to
the signature itself. The traffic keys are bound to the hash of the complete transcript.
There is one suite and every message has one valid length, so no part can be skipped or negotiated away.
"""

from __future__ import annotations

import hashlib
import re
import socket
from contextlib import contextmanager

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .channel import HEADER, REKEY_AFTER, Channel, ChannelError, Deadline
from .identity import PUBLIC_KEY_SIZE, Identity, fingerprint
from .keyschedule import derive_traffic_keys

SUITE = b"hybrid-channel v1 X25519MLKEM768 MLDSA65 AES256GCM SHA256"
SERVER_CONTEXT = b"hybrid-channel v1 server signature"
CLIENT_CONTEXT = b"hybrid-channel v1 client signature"

CLIENT_HELLO = 0x10  # distinct from the record types
SERVER_HELLO = 0x11
CLIENT_AUTH = 0x12

MLKEM_PUBLIC_SIZE = 1184
MLKEM_CIPHERTEXT_SIZE = 1088
X25519_SIZE = 32
SIGNATURE_SIZE = 3309


class HandshakeError(ChannelError):
    """The handshake failed. The socket has been closed."""


def client_handshake(
    sock: socket.socket, identity: Identity, peer_fingerprint: str, rekey_after: int = REKEY_AFTER
) -> Channel:
    """Authenticate to a server and return the channel.

    Set a timeout on the socket first. When this returns, the server is authenticated but has not yet
    checked this client. If it refuses the client, that shows up as a ChannelError on a later call.
    """
    expected = _check_arguments(peer_fingerprint, rekey_after)
    with _close_on_failure(sock), _whole_handshake(sock) as deadline:
        mlkem_key = MLKEM768PrivateKey.generate()
        x25519_key = X25519PrivateKey.generate()
        transcript = bytearray()

        mlkem_public = mlkem_key.public_key().public_bytes_raw()
        x25519_public = x25519_key.public_key().public_bytes_raw()
        _send(sock, transcript, CLIENT_HELLO, SUITE + mlkem_public + x25519_public)

        ciphertext, peer_x25519, server_id, signature = _receive(
            sock, transcript, deadline, SERVER_HELLO, (MLKEM_CIPHERTEXT_SIZE, X25519_SIZE, PUBLIC_KEY_SIZE, SIGNATURE_SIZE)
        )
        _authenticate(server_id, expected, signature, transcript, SERVER_CONTEXT)
        mlkem_secret = mlkem_key.decapsulate(ciphertext)
        x25519_secret = x25519_key.exchange(X25519PublicKey.from_public_bytes(peer_x25519))

        _send_signed(sock, transcript, CLIENT_AUTH, identity.public_bytes, identity, CLIENT_CONTEXT)
        keys = derive_traffic_keys(mlkem_secret, x25519_secret, hashlib.sha256(transcript).digest())
        return Channel(sock, keys.client_to_server, keys.server_to_client, rekey_after)


def server_handshake(
    sock: socket.socket, identity: Identity, peer_fingerprint: str, rekey_after: int = REKEY_AFTER
) -> Channel:
    """Authenticate one client on an accepted connection and return the channel.

    Set a timeout on the socket first. When this returns, both sides are authenticated.
    """
    expected = _check_arguments(peer_fingerprint, rekey_after)
    with _close_on_failure(sock), _whole_handshake(sock) as deadline:
        transcript = bytearray()
        suite, peer_mlkem, peer_x25519 = _receive(
            sock, transcript, deadline, CLIENT_HELLO, (len(SUITE), MLKEM_PUBLIC_SIZE, X25519_SIZE)
        )
        if suite != SUITE:
            raise HandshakeError("unsupported suite")

        x25519_key = X25519PrivateKey.generate()
        mlkem_secret, ciphertext = MLKEM768PublicKey.from_public_bytes(peer_mlkem).encapsulate()
        x25519_secret = x25519_key.exchange(X25519PublicKey.from_public_bytes(peer_x25519))
        x25519_public = x25519_key.public_key().public_bytes_raw()
        _send_signed(
            sock, transcript, SERVER_HELLO, ciphertext + x25519_public + identity.public_bytes, identity, SERVER_CONTEXT
        )

        client_id, signature = _receive(sock, transcript, deadline, CLIENT_AUTH, (PUBLIC_KEY_SIZE, SIGNATURE_SIZE))
        _authenticate(client_id, expected, signature, transcript, CLIENT_CONTEXT)
        keys = derive_traffic_keys(mlkem_secret, x25519_secret, hashlib.sha256(transcript).digest())
        return Channel(sock, keys.server_to_client, keys.client_to_server, rekey_after)


def _check_arguments(peer_fingerprint: str, rekey_after: int) -> str:
    """Caller mistakes are a ValueError before anything is sent."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", peer_fingerprint):
        raise ValueError("peer_fingerprint must be 64 hex digits")
    if rekey_after < 1:
        raise ValueError("rekey_after must be at least 1")
    return peer_fingerprint.lower()


@contextmanager
def _whole_handshake(sock: socket.socket):
    """The socket's timeout is the time allowed for the whole handshake, not for each read."""
    deadline = Deadline(sock)
    try:
        yield deadline
    finally:
        deadline.restore()


@contextmanager
def _close_on_failure(sock: socket.socket):
    try:
        yield
    except TimeoutError:
        sock.close()
        raise HandshakeError("handshake failed: timed out") from None
    except OSError as e:
        sock.close()
        raise HandshakeError(f"handshake failed: {e}") from e
    except ValueError as e:
        # The library refused a peer's value, for example a malformed ML-KEM key or a low-order X25519 point.
        sock.close()
        raise HandshakeError(f"handshake failed: peer sent an invalid value ({e})") from e
    except BaseException:
        sock.close()
        raise


def _send(sock: socket.socket, transcript: bytearray, kind: int, body: bytes) -> None:
    message = HEADER.pack(kind, len(body)) + body
    transcript += message
    sock.sendall(message)


def _send_signed(
    sock: socket.socket, transcript: bytearray, kind: int, body: bytes, identity: Identity, context: bytes
) -> None:
    header = HEADER.pack(kind, len(body) + SIGNATURE_SIZE)
    signature = identity.sign(bytes(transcript) + header + body, context)
    _send(sock, transcript, kind, body + signature)


def _receive(
    sock: socket.socket, transcript: bytearray, deadline: Deadline, kind: int, sizes: tuple[int, ...]
) -> list[bytes]:
    """Read one message of exactly this type and size, add it to the transcript and split it into fields."""
    header = _read(sock, HEADER.size, deadline)
    got_kind, length = HEADER.unpack(header)
    if got_kind != kind:
        raise HandshakeError(f"expected message type {kind:#x}, got {got_kind:#x}")
    if length != sum(sizes):
        raise HandshakeError(f"message type {kind:#x} must be {sum(sizes)} bytes, got {length}")
    body = _read(sock, length, deadline)
    transcript += header + body
    fields, start = [], 0
    for size in sizes:
        fields.append(body[start : start + size])
        start += size
    return fields


def _authenticate(public_key: bytes, expected: str, signature: bytes, transcript: bytearray, context: bytes) -> None:
    """Check the pinned fingerprint, then the signature that ends the transcript."""
    if fingerprint(public_key) != expected:
        raise HandshakeError("unexpected peer fingerprint")
    signed = bytes(transcript[:-SIGNATURE_SIZE])
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, signed, context)
    except InvalidSignature:
        raise HandshakeError("peer signature is not valid") from None


def _read(sock: socket.socket, size: int, deadline: Deadline) -> bytes:
    data = bytearray()
    while len(data) < size:
        deadline.apply()
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise HandshakeError("connection cut during the handshake")
        data += chunk
    return bytes(data)
