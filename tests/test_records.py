import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import socket
import struct
import threading

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from hybrid_channel.channel import MAX_MESSAGE_SIZE, Channel, ChannelError
from hybrid_channel.keyschedule import next_key

KEY_A = bytes(range(32))
KEY_B = bytes(range(32, 64))
TIMEOUT = 5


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


def read_exactly(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "socket ended early"
        data += chunk
    return data


def read_record(sock):
    header = read_exactly(sock, 5)
    return header + read_exactly(sock, struct.unpack(">BI", header)[1])


def captured(pair, messages, rekey_after=1024, close=False):
    """The raw records a real sender puts on the wire."""
    ours, wire = pair()
    sender = Channel(ours, KEY_A, KEY_B, rekey_after)
    for message in messages:
        sender.send(message)
    if close:
        sender.close()
    return [read_record(wire) for _ in range(len(messages) + close)]


def receiver(pair, rekey_after=1024):
    """A channel plus the raw socket an attacker writes to."""
    ours, wire = pair()
    return Channel(ours, KEY_B, KEY_A, rekey_after), wire


def assert_dead(channel):
    with pytest.raises(ChannelError, match="channel is closed"):
        channel.recv()
    with pytest.raises(ChannelError, match="channel is closed"):
        channel.send(b"x")


@pytest.mark.parametrize("rekey_after", [1, 3, 1024])
def test_round_trip_both_ways_across_rekeys(pair, rekey_after):
    a_sock, b_sock = pair()
    a = Channel(a_sock, KEY_A, KEY_B, rekey_after)
    b = Channel(b_sock, KEY_B, KEY_A, rekey_after)
    for i in range(10):
        a.send(b"ping %d" % i)
        assert b.recv() == b"ping %d" % i
        if i % 2:  # the two directions rekey at different times
            b.send(b"pong %d" % i)
            assert a.recv() == b"pong %d" % i
    a.send(b"")
    assert b.recv() == b""


def test_wire_format_nonces_and_rekey_checked_without_the_channel(pair):
    messages = [b"m0", b"m1", b"m2", b"m3", b"m4"]
    records = captured(pair, messages, rekey_after=2)
    second = next_key(KEY_A)
    third = next_key(second)
    expected = [(KEY_A, 0), (KEY_A, 1), (second, 0), (second, 1), (third, 0)]
    for record, message, (key, counter) in zip(records, messages, expected, strict=True):
        assert record[:5] == struct.pack(">BI", 0, len(message) + 16)
        assert AESGCM(key).decrypt(counter.to_bytes(12, "big"), record[5:], record[:5]) == message


def test_untouched_records_are_accepted(pair):
    """Control for the attack tests: the same capture and replay setup works when nothing is changed."""
    channel, wire = receiver(pair)
    wire.sendall(b"".join(captured(pair, [b"one", b"two"], close=True)))
    assert [channel.recv(), channel.recv(), channel.recv()] == [b"one", b"two", None]


# byte 0: type, byte 4: length, byte 5: first ciphertext byte, byte -1: tag
@pytest.mark.parametrize("position", [0, 4, 5, -1])
def test_flipped_bit_rejected(pair, position):
    [record] = captured(pair, [b"pay 10 euro"])
    bad = bytearray(record)
    bad[position] ^= 1
    channel, wire = receiver(pair)
    wire.sendall(bytes(bad))
    with pytest.raises(ChannelError, match="failed authentication"):
        channel.recv()
    assert_dead(channel)


def test_replay_rejected(pair):
    [record] = captured(pair, [b"once"])
    channel, wire = receiver(pair)
    wire.sendall(record + record)
    assert channel.recv() == b"once"
    with pytest.raises(ChannelError, match="failed authentication"):
        channel.recv()
    assert_dead(channel)


def test_replay_rejected_after_rekey_resets_the_counter(pair):
    first, second = captured(pair, [b"m0", b"m1"], rekey_after=2)
    channel, wire = receiver(pair, rekey_after=2)
    wire.sendall(first + second + first)
    assert [channel.recv(), channel.recv()] == [b"m0", b"m1"]
    with pytest.raises(ChannelError, match="failed authentication"):
        channel.recv()


def test_reorder_and_gap_rejected(pair):
    first, second = captured(pair, [b"m0", b"m1"])
    channel, wire = receiver(pair)
    wire.sendall(second + first)
    with pytest.raises(ChannelError, match="failed authentication"):
        channel.recv()
    assert_dead(channel)


def test_record_reflected_to_its_sender_rejected(pair):
    ours, wire = pair()
    channel = Channel(ours, KEY_A, KEY_B)
    channel.send(b"hello")
    wire.sendall(read_record(wire))
    with pytest.raises(ChannelError, match="failed authentication"):
        channel.recv()


def test_authenticated_close_is_a_normal_end(pair):
    a_sock, b_sock = pair()
    a, b = Channel(a_sock, KEY_A, KEY_B), Channel(b_sock, KEY_B, KEY_A)
    a.send(b"last")
    a.close()
    a.close()
    assert_dead(a)
    assert b.recv() == b"last"
    assert b.recv() is None
    assert b.recv() is None
    b.close()


@pytest.mark.parametrize("kept", [0, 3, 5, -1])
def test_cut_connection_rejected(pair, kept):
    """Cut on a record boundary, inside the header, after the header and inside the body."""
    first, second = captured(pair, [b"m0", b"m1"])
    channel, wire = receiver(pair)
    wire.sendall(first + second[:kept])
    wire.close()
    assert channel.recv() == b"m0"
    with pytest.raises(ChannelError, match="connection cut"):
        channel.recv()
    assert_dead(channel)


def test_forged_close_rejected(pair):
    channel, wire = receiver(pair)
    wire.sendall(struct.pack(">BI", 1, 16) + bytes(16))
    with pytest.raises(ChannelError, match="failed authentication"):
        channel.recv()


@pytest.mark.parametrize("length", [0, 15, MAX_MESSAGE_SIZE + 17, 2**32 - 1])
def test_bad_length_rejected_from_the_header_alone(pair, length):
    channel, wire = receiver(pair)
    wire.sendall(struct.pack(">BI", 0, length))  # no body follows, so waiting for one would time out
    with pytest.raises(ChannelError, match="out of range"):
        channel.recv()
    assert_dead(channel)


def test_unknown_record_type_rejected(pair):
    channel, wire = receiver(pair)
    wire.sendall(struct.pack(">BI", 2, 16) + bytes(16))
    with pytest.raises(ChannelError, match="unknown record type"):
        channel.recv()


def test_size_limit_on_send(pair):
    a_sock, b_sock = pair()
    a, b = Channel(a_sock, KEY_A, KEY_B), Channel(b_sock, KEY_B, KEY_A)
    with pytest.raises(ValueError, match="limit"):
        a.send(bytes(MAX_MESSAGE_SIZE + 1))
    largest = b"x" * MAX_MESSAGE_SIZE
    thread = threading.Thread(target=a.send, args=(largest,), daemon=True)  # may exceed the socket buffer
    thread.start()
    assert b.recv() == largest
    thread.join(TIMEOUT)
    assert not thread.is_alive()


def test_timeout_closes_the_channel(pair):
    ours, _wire = pair()
    ours.settimeout(0.05)
    channel = Channel(ours, KEY_B, KEY_A)
    with pytest.raises(ChannelError, match="receive failed"):
        channel.recv()
    assert_dead(channel)


@pytest.mark.parametrize(
    "send_key, recv_key, rekey_after",
    [(KEY_A, KEY_A, 1024), (KEY_A[:16], KEY_B, 1024), (KEY_A, b"", 1024), (KEY_A, KEY_B, 0)],
)
def test_bad_setup_rejected(pair, send_key, recv_key, rekey_after):
    ours, _wire = pair()
    with pytest.raises(ValueError):
        Channel(ours, send_key, recv_key, rekey_after)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
