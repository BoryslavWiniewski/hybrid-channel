import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import os
import re
import socket
import subprocess
import threading
import time

import pytest

from hybrid_channel import ChannelError, Identity, server_handshake
from hybrid_channel.__main__ import MAX_TEXT_SIZE, main

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "hybrid_channel"]
LIMIT = 30  # seconds before a test gives up on a process
PASS_VAR = "HC_TEST_PASSPHRASE"


def environment(**extra):
    return {**os.environ, "PYTHONIOENCODING": "utf-8", **extra}


def run(*args, **env):
    return subprocess.run(
        [*CLI, *map(str, args)],
        cwd=ROOT, env=environment(**env), stdin=subprocess.DEVNULL,
        capture_output=True, encoding="utf-8", timeout=LIMIT,
    )


class Server:
    """A `serve` process. Its output goes to files, so reading it can never block."""

    def __init__(self, folder, args, env):
        self._out, self._err = folder / "serve.out", folder / "serve.err"
        with open(self._out, "wb") as out, open(self._err, "wb") as err:
            self.process = subprocess.Popen(
                [*CLI, "serve", "--port", "0", *map(str, args)],
                cwd=ROOT, env=environment(**env), stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            )

    @property
    def out(self):
        return self._out.read_text("utf-8")

    @property
    def err(self):
        return self._err.read_text("utf-8")

    def port(self):
        deadline = time.monotonic() + LIMIT
        while time.monotonic() < deadline:
            if match := re.match(r"listening on 127\.0\.0\.1:(\d+)\n", self.out):
                return int(match[1])
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        pytest.fail(f"serve did not start: {self.err}")

    def wait(self):
        return self.process.wait(LIMIT)


@pytest.fixture
def start_server(tmp_path):
    servers = []

    def start(*args, **env):
        servers.append(Server(tmp_path, args, env))
        return servers[-1]

    yield start
    for server in servers:
        if server.process.poll() is None:
            server.process.kill()
        server.process.wait(LIMIT)


@pytest.fixture
def keys(tmp_path):
    """Two key files and their fingerprints: (server file, server fp, client file, client fp)."""
    result = []
    for name in ("server.pem", "client.pem"):
        identity = Identity.generate()
        identity.save(tmp_path / name)
        result += [tmp_path / name, identity.fingerprint]
    return result


def test_two_processes_pass_messages_both_ways(tmp_path, start_server):
    prints = {}
    for name in ("server", "client"):
        made = run("keygen", "--out", tmp_path / f"{name}.pem")
        assert made.returncode == 0, made.stderr
        prints[name] = made.stdout.strip()
        assert prints[name] == Identity.load(tmp_path / f"{name}.pem").fingerprint
    server = start_server("--key", tmp_path / "server.pem", "--peer", prints["client"], "--timeout", 20)
    sent = run(
        "send", "--key", tmp_path / "client.pem", "--peer", prints["server"], "--port", server.port(),
        "--timeout", 20, "hello", "zażółć", "third message",
    )
    assert (sent.returncode, sent.stderr) == (0, "")
    assert sent.stdout.splitlines() == ["ack: hello", "ack: zażółć", "ack: third message"]
    assert server.wait() == 0, server.err
    assert server.out.splitlines()[1:] == ["received: hello", "received: zażółć", "received: third message"]


def test_control_characters_are_escaped_on_the_terminal(keys, start_server):
    server_key, server_fp, client_key, client_fp = keys
    server = start_server("--key", server_key, "--peer", client_fp, "--timeout", 20)
    sent = run("send", "--key", client_key, "--peer", server_fp, "--port", server.port(), "a\x1b[31m\nb")
    assert sent.returncode == 0, sent.stderr
    assert sent.stdout == "ack: a\\x1b[31m\\nb\n"
    assert server.wait() == 0
    assert server.out.splitlines()[1:] == ["received: a\\x1b[31m\\nb"]


def test_two_processes_keep_talking_across_the_default_rekey(keys, start_server):
    """The default rekey interval is 1024 records per direction, so this crosses it in both directions."""
    server_key, server_fp, client_key, client_fp = keys
    server = start_server("--key", server_key, "--peer", client_fp, "--timeout", 20)
    texts = [f"m{i}" for i in range(1100)]
    sent = run(
        "send", "--key", client_key, "--peer", server_fp, "--port", server.port(), "--timeout", 20, *texts
    )
    assert (sent.returncode, sent.stderr) == (0, "")
    assert sent.stdout.splitlines() == [f"ack: {t}" for t in texts]
    assert server.wait() == 0, server.err


def test_missing_ml_kem_in_the_backend_is_an_error_line_not_a_traceback(monkeypatch, capsys):
    from cryptography.exceptions import UnsupportedAlgorithm

    def broken(args):
        raise UnsupportedAlgorithm("no ML-KEM")

    monkeypatch.setattr("hybrid_channel.__main__.keygen", broken)
    assert main(["keygen", "--out", "unused.pem"]) == 1
    captured = capsys.readouterr()
    assert captured.err.startswith("error: this build of cryptography has no ML-KEM or ML-DSA")
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("wrong_side", ["server", "client"])
def test_unexpected_fingerprint_is_rejected(keys, start_server, wrong_side):
    server_key, server_fp, client_key, client_fp = keys
    stranger = Identity.generate().fingerprint
    server = start_server(
        "--key", server_key, "--peer", stranger if wrong_side == "client" else client_fp, "--timeout", 20
    )
    sent = run(
        "send", "--key", client_key, "--peer", stranger if wrong_side == "server" else server_fp,
        "--port", server.port(), "--timeout", 20, "secret",
    )
    assert sent.returncode == 1
    assert sent.stdout == ""
    assert sent.stderr.startswith("error: ")
    assert server.wait() == 1
    assert "received" not in server.out
    assert "unexpected peer fingerprint" in (sent.stderr if wrong_side == "server" else server.err)


@pytest.mark.parametrize(
    "reply, reason", [(b"ack: other", "does not match"), (None, "without acknowledging")]
)
def test_send_fails_without_the_right_acknowledgement(tmp_path, keys, reply, reason):
    _, _, client_key, client_fp = keys
    identity = Identity.generate()

    def bad_server(listener):
        sock, _ = listener.accept()
        sock.settimeout(LIMIT)
        channel = server_handshake(sock, identity, client_fp)
        channel.recv()
        if reply is not None:
            channel.send(reply)
            try:
                channel.recv()  # wait for the client to leave
            except ChannelError:
                pass
        channel.close()

    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(LIMIT)
        thread = threading.Thread(target=bad_server, args=(listener,), daemon=True)
        thread.start()
        sent = run(
            "send", "--key", client_key, "--peer", identity.fingerprint,
            "--port", listener.getsockname()[1], "--timeout", 20, "hello",
        )
        thread.join(LIMIT)
    assert sent.returncode == 1
    assert sent.stdout == ""
    assert reason in sent.stderr


def test_serve_times_out_without_a_client(keys, start_server):
    server = start_server("--key", keys[0], "--peer", keys[3], "--timeout", 0.5)
    assert server.wait() == 1
    assert "no client connected in time" in server.err


def test_serve_times_out_on_a_silent_client(keys, start_server):
    server = start_server("--key", keys[0], "--peer", keys[3], "--timeout", 3)
    with socket.create_connection(("127.0.0.1", server.port()), timeout=LIMIT):
        assert server.wait() == 1
    assert "timed out" in server.err


def test_send_times_out_on_a_silent_server(keys):
    with socket.create_server(("127.0.0.1", 0)) as listener:  # connects, but nobody ever answers
        sent = run(
            "send", "--key", keys[2], "--peer", keys[1],
            "--port", listener.getsockname()[1], "--timeout", 0.5, "hello",
        )
    assert sent.returncode == 1
    assert "timed out" in sent.stderr


def test_keygen_warns_about_a_plaintext_key_and_never_overwrites(tmp_path):
    path = tmp_path / "id.pem"
    made = run("keygen", "--out", path)
    assert made.returncode == 0
    assert "WARNING" in made.stderr and "UNENCRYPTED" in made.stderr
    before = path.read_bytes()
    assert b"BEGIN PRIVATE KEY" in before.splitlines()[0]
    again = run("keygen", "--out", path)
    assert again.returncode == 1
    assert "refusing to overwrite" in again.stderr
    assert path.read_bytes() == before


def test_passphrase_from_the_environment(tmp_path, keys, start_server):
    _, _, client_key, client_fp = keys
    path = tmp_path / "locked.pem"
    options = ("--passphrase-env", PASS_VAR)
    made = run("keygen", "--out", path, *options, **{PASS_VAR: "correct horse"})
    assert (made.returncode, made.stderr) == (0, "")
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in path.read_bytes().splitlines()[0]

    for extra, env in [((), {}), (options, {PASS_VAR: "wrong"}), (options, {PASS_VAR: ""})]:
        refused = run("serve", "--key", path, "--peer", client_fp, "--port", 0, "--timeout", 1, *extra, **env)
        assert refused.returncode == 1
        assert refused.stdout == ""  # it never started listening
        assert refused.stderr.startswith("error: ")

    server = start_server(
        "--key", path, "--peer", client_fp, "--timeout", 20, *options, **{PASS_VAR: "correct horse"}
    )
    sent = run("send", "--key", client_key, "--peer", made.stdout.strip(), "--port", server.port(), "hi")
    assert (sent.returncode, sent.stdout) == (0, "ack: hi\n")
    assert server.wait() == 0


def test_passphrase_from_a_prompt(tmp_path, monkeypatch, capsys):
    # In process, because getpass reads the console directly and a test process has none.
    answers = iter(["one", "two", "same", "same"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(answers))
    path = tmp_path / "id.pem"
    assert main(["keygen", "--out", str(path), "--passphrase-prompt"]) == 1
    assert "do not match" in capsys.readouterr().err
    assert not path.exists()
    assert main(["keygen", "--out", str(path), "--passphrase-prompt"]) == 0
    output = capsys.readouterr()
    assert output.err == ""
    assert Identity.load(path, b"same").fingerprint == output.out.strip()


def test_too_long_message_is_refused_before_connecting(keys, capsys):
    # In process, because Windows limits the length of a command line.
    arguments = ["send", "--key", str(keys[2]), "--peer", keys[1], "--port", "0", "x" * (MAX_TEXT_SIZE + 1)]
    assert main(arguments) == 1
    assert "over the limit" in capsys.readouterr().err


@pytest.mark.parametrize("peer", [[], ["--peer", "abc"]])
@pytest.mark.parametrize("command", [["serve"], ["send", "hello"]])
def test_a_valid_peer_fingerprint_is_required(keys, command, peer):
    result = run(*command, "--key", keys[0], *peer)
    assert result.returncode == 2
    assert "--peer" in result.stderr


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
