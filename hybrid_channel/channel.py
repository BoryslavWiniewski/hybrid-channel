"""Encrypted records over a connected socket.

Record: type (1 byte) | body length (4 bytes, big endian) | body (AES-256-GCM ciphertext and tag).
The five header bytes are the associated data. The nonce is a per-direction counter and is never sent,
so a replayed, reordered or missing record fails to decrypt.
"""

from __future__ import annotations

import socket
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keyschedule import SECRET_SIZE, next_key

DATA = 0
CLOSE = 1
HEADER = struct.Struct(">BI")
TAG_SIZE = 16
MAX_MESSAGE_SIZE = 64 * 1024
REKEY_AFTER = 1024  # records per direction, close records included


class ChannelError(Exception):
    """The channel failed or is closed. It cannot be used again."""


class Deadline:
    """One time budget for several reads on a socket: the socket's own timeout, counted from now.

    Without it a peer that sends one byte just inside each timeout could keep a read open for hours.
    A socket with no timeout has no deadline. Call apply() before every recv and restore() at the end.
    """

    def __init__(self, sock: socket.socket):
        self._sock = sock
        self._limit = sock.gettimeout()
        self._end = time.monotonic() + self._limit if self._limit else None

    def apply(self) -> None:
        """Raise TimeoutError when the budget is used up, else shorten the socket timeout to what is left."""
        if self._end is None:
            return
        left = self._end - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        self._sock.settimeout(min(left, self._limit))

    def restore(self) -> None:
        try:
            self._sock.settimeout(self._limit)
        except OSError:  # the socket was closed after a failure
            pass


class _Direction:
    """Key and record counter for one direction."""

    def __init__(self, key: bytes, rekey_after: int):
        if len(key) != SECRET_SIZE:
            raise ValueError(f"key must be {SECRET_SIZE} bytes, got {len(key)}")
        self._key = key
        self._counter = 0
        self._rekey_after = rekey_after

    def _nonce(self) -> bytes:
        return self._counter.to_bytes(12, "big")

    def _advance(self) -> None:
        self._counter += 1
        if self._counter == self._rekey_after:
            self._key = next_key(self._key)
            self._counter = 0

    def seal(self, kind: int, plaintext: bytes) -> bytes:
        header = HEADER.pack(kind, len(plaintext) + TAG_SIZE)
        body = AESGCM(self._key).encrypt(self._nonce(), plaintext, header)
        self._advance()
        return header + body

    def open(self, header: bytes, body: bytes) -> bytes:
        plaintext = AESGCM(self._key).decrypt(self._nonce(), body, header)
        self._advance()
        return plaintext


class Channel:
    """Send and receive whole messages. Not thread-safe.

    Both sides must use the same rekey_after. The socket's timeout is the time allowed for one whole message to arrive, not for each byte. Any error while sending
    or receiving, including a timeout, closes the channel for good.
    """

    def __init__(self, sock: socket.socket, send_key: bytes, recv_key: bytes, rekey_after: int = REKEY_AFTER):
        if send_key == recv_key:
            raise ValueError("each direction needs its own key")
        if rekey_after < 1:
            raise ValueError("rekey_after must be at least 1")
        self._sock = sock
        self._sending = _Direction(send_key, rekey_after)
        self._receiving = _Direction(recv_key, rekey_after)
        self._closed = False
        self._peer_closed = False

    def send(self, message: bytes) -> None:
        """Send one message. A message over MAX_MESSAGE_SIZE is a ValueError and leaves the channel usable."""
        self._check_open()
        if len(message) > MAX_MESSAGE_SIZE:
            raise ValueError(f"message is {len(message)} bytes, limit is {MAX_MESSAGE_SIZE}")
        record = self._sending.seal(DATA, message)
        try:
            self._sock.sendall(record)
        except OSError as e:
            raise self._fail(f"send failed: {e}") from e

    def recv(self) -> bytes | None:
        """Return the next message, or None once the peer has closed the channel properly.

        A connection that ends without an authenticated close record raises ChannelError.
        """
        self._check_open()
        if self._peer_closed:
            return None
        deadline = Deadline(self._sock)  # the whole record must arrive within one timeout
        try:
            header = self._read(HEADER.size, deadline)
            kind, length = HEADER.unpack(header)
            if kind not in (DATA, CLOSE):
                raise self._fail("unknown record type")
            if not TAG_SIZE <= length <= MAX_MESSAGE_SIZE + TAG_SIZE:
                raise self._fail(f"record size {length} is out of range")
            body = self._read(length, deadline)
        finally:
            deadline.restore()
        try:
            plaintext = self._receiving.open(header, body)
        except InvalidTag:
            raise self._fail("record failed authentication") from None
        if kind == CLOSE:
            if plaintext:
                raise self._fail("close record is not empty")
            self._peer_closed = True
            return None
        return plaintext

    def close(self) -> None:
        """Tell the peer this is a normal end, then close the socket. Safe to call more than once.

        The close record is best effort: the peer may already be gone.
        """
        if self._closed:
            return
        try:
            self._sock.sendall(self._sending.seal(CLOSE, b""))
        except OSError:
            pass
        finally:
            self._closed = True
            self._sock.close()

    def _check_open(self) -> None:
        if self._closed:
            raise ChannelError("channel is closed")

    def _fail(self, reason: str) -> ChannelError:
        self._closed = True
        self._sock.close()
        return ChannelError(reason)

    def _read(self, size: int, deadline: Deadline) -> bytes:
        data = bytearray()
        while len(data) < size:
            try:
                deadline.apply()
                chunk = self._sock.recv(size - len(data))
            except OSError as e:
                raise self._fail(f"receive failed: {e}") from e
            if not chunk:
                raise self._fail("connection cut without an authenticated close")
            data += chunk
        return bytes(data)
