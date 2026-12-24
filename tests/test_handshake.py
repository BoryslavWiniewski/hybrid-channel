import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import hashlib
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from hybrid_channel import Channel, ChannelError, HandshakeError, Identity, client_handshake, server_handshake
from hybrid_channel.keyschedule import derive_traffic_keys

TIMEOUT = 5

# The wire format is spelled out here on purpose, not imported: changing it in the package must fail a test.
SUITE = b"hybrid-channel v1 X25519MLKEM768 MLDSA65 AES256GCM SHA256"
SERVER_CONTEXT = b"hybrid-channel v1 server signature"
CLIENT_CONTEXT = b"hybrid-channel v1 client signature"
HELLO, REPLY, AUTH = 0x10, 0x11, 0x12
KEM_PUBLIC, KEM_CIPHERTEXT, X25519, ID, SIGNATURE = 1184, 1088, 32, 1952, 3309

ALICE = Identity.generate()  # client
BOB = Identity.generate()  # server
MALLORY = Identity.generate()


@pytest.fixture
def pair():
    """Connected sockets with timeouts, all closed at the end."""
    opened = []

    def make():
        ends = socket.socketpair()
        for end in ends:
            end.settimeout(TIMEOUT)
        opened.extend(ends)
        return ends

    yield make
    for end in opened:
        end.close()


@pytest.fixture
def background():
    """Run a function in a thread. Every socket has a timeout, so every thread ends."""
    with ThreadPoolExecutor(4) as pool:
        yield pool.submit


def header(kind, length):
    return struct.pack(">BI", kind, length)


def frame(kind, body):
    return header(kind, len(body)) + body


def read_exactly(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "socket ended early"
        data += chunk
    return data


def read_frame(sock):
    head = read_exactly(sock, 5)
    return head + read_exactly(sock, struct.unpack(">BI", head)[1])


def hand_client(sock, me, signer=None, context=CLIENT_CONTEXT, edit=lambda body, reply: body):
    """A client written without the handshake module. The options turn it into an attacker."""
    kem, x25519 = MLKEM768PrivateKey.generate(), X25519PrivateKey.generate()
    hello = frame(HELLO, SUITE + kem.public_key().public_bytes_raw() + x25519.public_key().public_bytes_raw())
    sock.sendall(hello)
    reply = read_frame(sock)
    signed = hello + reply + header(AUTH, ID + SIGNATURE) + me.public_bytes
    signature = (signer or me).sign(signed, context)
    auth = frame(AUTH, edit(me.public_bytes + signature, reply))
    sock.sendall(auth)
    ciphertext, peer = reply[5 : 5 + KEM_CIPHERTEXT], reply[5 + KEM_CIPHERTEXT :][:X25519]
    return derive_traffic_keys(
        kem.decapsulate(ciphertext),
        x25519.exchange(X25519PublicKey.from_public_bytes(peer)),
        hashlib.sha256(hello + reply + auth).digest(),
    )


def hand_server(sock, me, signer=None, context=SERVER_CONTEXT, edit=lambda body: body, edit_signature=lambda s: s):
    """A server written without the handshake module. edit runs before signing, so the signature stays valid."""
    hello = read_frame(sock)
    kem_public = hello[5 + len(SUITE) :][:KEM_PUBLIC]
    kem_secret, ciphertext = MLKEM768PublicKey.from_public_bytes(kem_public).encapsulate()
    x25519 = X25519PrivateKey.generate()
    body = edit(ciphertext + x25519.public_key().public_bytes_raw() + me.public_bytes)
    signature = (signer or me).sign(hello + header(REPLY, len(body) + SIGNATURE) + body, context)
    reply = frame(REPLY, body + edit_signature(signature))
    sock.sendall(reply)
    auth = read_frame(sock)
    return derive_traffic_keys(
        kem_secret,
        x25519.exchange(X25519PublicKey.from_public_bytes(hello[-X25519:])),
        hashlib.sha256(hello + reply + auth).digest(),
    )


def assert_rejected(sock, call, reason):
    with pytest.raises(HandshakeError, match=reason):
        call()
    assert sock.fileno() == -1, "the socket must be closed"


def attack_server(pair, background, reason, pinned=ALICE, **options):
    """Run a hand-made client against the real server and expect a refusal."""
    ours, theirs = pair()
    background(hand_client, theirs, options.pop("me", ALICE), **options)
    assert_rejected(ours, lambda: server_handshake(ours, BOB, pinned.fingerprint), reason)


def attack_client(pair, background, reason, **options):
    """Run a hand-made server against the real client and expect a refusal."""
    ours, theirs = pair()
    background(hand_server, theirs, options.pop("me", BOB), **options)
    assert_rejected(ours, lambda: client_handshake(ours, ALICE, BOB.fingerprint), reason)


# Round trips


@pytest.mark.parametrize("rekey_after", [3, 1024])
def test_round_trip_both_ways_across_a_rekey(pair, background, rekey_after):
    client_sock, server_sock = pair()
    pending = background(server_handshake, server_sock, BOB, ALICE.fingerprint, rekey_after)
    client = client_handshake(client_sock, ALICE, BOB.fingerprint.upper(), rekey_after)
    server = pending.result(TIMEOUT)
    for i in range(rekey_after + 5):  # always crosses at least one rekey
        client.send(b"ping %d" % i)
        assert server.recv() == b"ping %d" % i
        server.send(b"pong %d" % i)
        assert client.recv() == b"pong %d" % i
    client.close()
    assert server.recv() is None


def test_real_server_talks_to_hand_made_client(pair, background):
    """Control for the attacks on the server, and an independent check of format, transcript and keys."""
    server_sock, client_sock = pair()
    pending = background(hand_client, client_sock, ALICE)
    server = server_handshake(server_sock, BOB, ALICE.fingerprint)
    keys = pending.result(TIMEOUT)
    client = Channel(client_sock, keys.client_to_server, keys.server_to_client)
    client.send(b"hello")
    assert server.recv() == b"hello"
    server.send(b"hi")
    assert client.recv() == b"hi"


def test_real_client_talks_to_hand_made_server(pair, background):
    """Control for the attacks on the client."""
    client_sock, server_sock = pair()
    pending = background(hand_server, server_sock, BOB)
    client = client_handshake(client_sock, ALICE, BOB.fingerprint)
    keys = pending.result(TIMEOUT)
    server = Channel(server_sock, keys.server_to_client, keys.client_to_server)
    client.send(b"hello")
    assert server.recv() == b"hello"
    server.send(b"hi")
    assert client.recv() == b"hi"


# Authentication


def test_unexpected_fingerprint_rejected_by_server(pair, background):
    attack_server(pair, background, "unexpected peer fingerprint", me=MALLORY)


def test_unexpected_fingerprint_rejected_by_client(pair, background):
    attack_client(pair, background, "unexpected peer fingerprint", me=MALLORY)


def test_refused_client_cannot_use_its_channel(pair, background):
    """The client finishes first, so it learns of the refusal from its next receive."""
    client_sock, server_sock = pair()
    pending = background(server_handshake, server_sock, BOB, ALICE.fingerprint)
    client = client_handshake(client_sock, MALLORY, BOB.fingerprint)
    with pytest.raises(HandshakeError, match="unexpected peer fingerprint"):
        pending.result(TIMEOUT)
    with pytest.raises(ChannelError):
        client.recv()


def test_expected_public_key_with_someone_elses_signature_rejected(pair, background):
    attack_server(pair, background, "signature is not valid", signer=MALLORY)
    attack_client(pair, background, "signature is not valid", signer=MALLORY)


def test_flipped_signature_bit_rejected(pair, background):
    def flip(data):
        return data[:-1] + bytes([data[-1] ^ 1])

    attack_server(pair, background, "signature is not valid", edit=lambda body, reply: flip(body))
    attack_client(pair, background, "signature is not valid", edit_signature=flip)


def test_missing_signature_rejected(pair, background):
    attack_server(pair, background, "must be 5261 bytes, got 1952", edit=lambda body, reply: body[:ID])
    attack_client(pair, background, "must be 6381 bytes, got 3072", edit_signature=lambda s: b"")


def test_zeroed_signature_rejected(pair, background):
    attack_server(pair, background, "signature is not valid", edit=lambda body, reply: body[:ID] + bytes(SIGNATURE))
    attack_client(pair, background, "signature is not valid", edit_signature=lambda s: bytes(SIGNATURE))


def test_reflected_signature_rejected(pair, background):
    """The server pins its own key here. Otherwise the fingerprint check would hide the signature check."""
    attack_server(
        pair,
        background,
        "signature is not valid",
        pinned=BOB,
        me=MALLORY,
        edit=lambda body, reply: reply[-(ID + SIGNATURE) :],
    )


def test_signature_made_for_the_other_role_rejected(pair, background):
    """Right key and right transcript, so only the ML-DSA context string can stop it."""
    attack_server(pair, background, "signature is not valid", context=SERVER_CONTEXT)
    attack_client(pair, background, "signature is not valid", context=CLIENT_CONTEXT)


def test_client_auth_replayed_from_another_session_rejected(pair, background):
    first, theirs = pair()
    recorded = []
    done = background(hand_client, theirs, ALICE, edit=lambda body, reply: recorded.append(body) or body)
    server_handshake(first, BOB, ALICE.fingerprint)
    done.result(TIMEOUT)
    attack_server(pair, background, "signature is not valid", me=MALLORY, edit=lambda body, reply: recorded[0])


def test_application_data_before_authentication_rejected(pair, background):
    ours, theirs = pair()

    def eager_client():
        body = MLKEM768PrivateKey.generate().public_key().public_bytes_raw()
        body += X25519PrivateKey.generate().public_key().public_bytes_raw()
        theirs.sendall(frame(HELLO, SUITE + body) + frame(0, b"data" * 8))

    background(eager_client)
    assert_rejected(ours, lambda: server_handshake(ours, BOB, ALICE.fingerprint), "expected message type 0x12, got 0x0")


# Downgrade: the ML-KEM part is omitted, truncated or replaced


def good_hello():
    return (
        SUITE,
        MLKEM768PrivateKey.generate().public_key().public_bytes_raw(),
        X25519PrivateKey.generate().public_key().public_bytes_raw(),
    )


@pytest.mark.parametrize(
    "change, reason",
    [
        (lambda suite, kem, x: suite + x, "must be 1273 bytes, got 89"),
        (lambda suite, kem, x: suite + kem[:-1] + x, "must be 1273 bytes, got 1272"),
        (lambda suite, kem, x: suite + b"\xff" * len(kem) + x, "peer sent an invalid value"),
        (lambda suite, kem, x: suite.replace(b"X25519MLKEM768", b"X25519ONLY----") + kem + x, "unsupported suite"),
        (lambda suite, kem, x: suite + kem + bytes(32), "peer sent an invalid value"),
    ],
    ids=["omitted", "truncated", "not-a-valid-key", "other-suite", "zero-x25519"],
)
def test_bad_client_hello_rejected(pair, change, reason):
    ours, theirs = pair()
    theirs.sendall(frame(HELLO, change(*good_hello())))
    assert_rejected(ours, lambda: server_handshake(ours, BOB, ALICE.fingerprint), reason)


@pytest.mark.parametrize(
    "edit, reason",
    [
        (lambda body: body[KEM_CIPHERTEXT:], "must be 6381 bytes, got 5293"),
        (lambda body: body[1:], "must be 6381 bytes, got 6380"),
        (lambda body: body[:KEM_CIPHERTEXT] + bytes(32) + body[KEM_CIPHERTEXT + 32 :], "peer sent an invalid value"),
    ],
    ids=["omitted", "truncated", "zero-x25519"],
)
def test_bad_server_hello_rejected_even_when_correctly_signed(pair, background, edit, reason):
    attack_client(pair, background, reason, edit=edit)


def replace_kem_key(message):
    start = 5 + len(SUITE)
    other = MLKEM768PrivateKey.generate().public_key().public_bytes_raw()
    return message[:start] + other + message[start + KEM_PUBLIC :]


def replace_kem_ciphertext(message):
    _, other = MLKEM768PrivateKey.generate().public_key().encapsulate()
    return message[:5] + other + message[5 + KEM_CIPHERTEXT :]


def unchanged(message):
    return message


@pytest.mark.parametrize(
    "on_hello, on_reply, accepted",
    [
        (unchanged, unchanged, True),
        (replace_kem_key, unchanged, False),
        (unchanged, replace_kem_ciphertext, False),
    ],
    ids=["control", "key", "ciphertext"],
)
def test_mlkem_part_replaced_in_transit_rejected(pair, background, on_hello, on_reply, accepted):
    """Two honest peers with a man in the middle who swaps in a well-formed ML-KEM value of their own."""
    client_sock, client_wire = pair()
    server_sock, server_wire = pair()

    def relay():
        with client_wire, server_wire:
            server_wire.sendall(on_hello(read_frame(client_wire)))
            client_wire.sendall(on_reply(read_frame(server_wire)))
            server_wire.sendall(read_frame(client_wire))

    background(relay)
    server = background(server_handshake, server_sock, BOB, ALICE.fingerprint)
    if accepted:
        client_handshake(client_sock, ALICE, BOB.fingerprint)
        assert isinstance(server.result(TIMEOUT), Channel)
        return
    assert_rejected(
        client_sock, lambda: client_handshake(client_sock, ALICE, BOB.fingerprint), "signature is not valid"
    )
    with pytest.raises(HandshakeError):
        server.result(TIMEOUT)


# Connection and caller errors


def test_cut_connection_and_silent_peer_rejected(pair):
    ours, theirs = pair()
    theirs.sendall(header(HELLO, 1273) + b"partial")
    theirs.close()
    assert_rejected(ours, lambda: server_handshake(ours, BOB, ALICE.fingerprint), "connection cut")

    ours, _silent = pair()
    ours.settimeout(0.05)
    assert_rejected(ours, lambda: server_handshake(ours, BOB, ALICE.fingerprint), "timed out")


def drip(sock, data, pause, stop):
    """Send one byte at a time, each well inside the socket timeout of the other side."""
    for i in range(len(data)):
        if stop.is_set():
            return
        try:
            sock.sendall(data[i : i + 1])
        except OSError:
            return
        time.sleep(pause)


def test_slow_peer_cannot_stretch_the_handshake_past_one_timeout(pair, background):
    """One byte every 0.1 s never trips a per-read timeout of 0.5 s; the whole handshake must still end in 0.5 s."""
    ours, theirs = pair()
    ours.settimeout(0.5)
    stop = threading.Event()
    background(drip, theirs, frame(HELLO, SUITE + bytes(KEM_PUBLIC + X25519)), 0.1, stop)
    started = time.monotonic()
    assert_rejected(ours, lambda: server_handshake(ours, BOB, ALICE.fingerprint), "timed out")
    stop.set()
    assert time.monotonic() - started < 2


def test_slow_peer_cannot_stretch_one_message_past_one_timeout(pair, background):
    client_sock, server_sock = pair()
    pending = background(server_handshake, server_sock, BOB, ALICE.fingerprint)
    client = client_handshake(client_sock, ALICE, BOB.fingerprint)
    server = pending.result(TIMEOUT)
    server_sock.settimeout(0.5)
    stop = threading.Event()
    background(drip, client_sock, bytes([0, 0, 0, 0, 40]) + bytes(40), 0.1, stop)
    started = time.monotonic()
    with pytest.raises(ChannelError, match="timed out"):
        server.recv()
    stop.set()
    assert time.monotonic() - started < 2
    assert server_sock.fileno() == -1


def test_socket_timeout_is_back_after_a_handshake_and_a_message(pair, background):
    client_sock, server_sock = pair()
    pending = background(server_handshake, server_sock, BOB, ALICE.fingerprint)
    client = client_handshake(client_sock, ALICE, BOB.fingerprint)
    server = pending.result(TIMEOUT)
    client.send(b"x")
    assert server.recv() == b"x"
    assert client_sock.gettimeout() == TIMEOUT
    assert server_sock.gettimeout() == TIMEOUT


@pytest.mark.parametrize("handshake", [client_handshake, server_handshake])
@pytest.mark.parametrize("pinned, rekey_after", [("", 10), ("ab" * 31, 10), ("zz" * 32, 10), ("ab" * 32, 0)])
def test_bad_arguments_rejected_before_anything_is_sent(pair, handshake, pinned, rekey_after):
    ours, theirs = pair()
    with pytest.raises(ValueError):
        handshake(ours, ALICE, pinned, rekey_after)
    theirs.settimeout(0.05)
    with pytest.raises(TimeoutError):
        theirs.recv(1)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
