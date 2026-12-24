"""Command line: python -m hybrid_channel keygen | serve | send. Localhost TCP only."""

from __future__ import annotations

import argparse
import getpass
import os
import re
import socket
import sys

from cryptography.exceptions import UnsupportedAlgorithm

from .channel import MAX_MESSAGE_SIZE, ChannelError
from .handshake import client_handshake, server_handshake
from .identity import Identity, IdentityError

HOST = "127.0.0.1"
DEFAULT_PORT = 9750
DEFAULT_TIMEOUT = 60.0
ACK = b"ack: "  # an acknowledgement is this followed by the message itself
MAX_TEXT_SIZE = MAX_MESSAGE_SIZE - len(ACK)


class CliError(Exception):
    """Something to report to the user."""


def keygen(args: argparse.Namespace) -> None:
    passphrase = _passphrase(args, confirm=True)
    identity = Identity.generate()
    identity.save(args.out, passphrase)
    if passphrase is None:
        print(
            f"WARNING: {args.out} holds the private key UNENCRYPTED. Anyone who can read it can impersonate you. "
            "Use --passphrase-prompt or --passphrase-env to encrypt it.",
            file=sys.stderr,
        )
    print(identity.fingerprint)


def serve(args: argparse.Namespace) -> None:
    """Handle one connection: print each message and acknowledge it, until the peer closes."""
    identity = Identity.load(args.key, _passphrase(args))
    with socket.create_server((HOST, args.port)) as listener:
        listener.settimeout(args.timeout)
        print(f"listening on {HOST}:{listener.getsockname()[1]}", flush=True)
        try:
            sock, _ = listener.accept()
        except TimeoutError:
            raise CliError("no client connected in time") from None
    sock.settimeout(args.timeout)
    channel = server_handshake(sock, identity, args.peer)
    try:
        while (message := channel.recv()) is not None:
            if len(message) > MAX_TEXT_SIZE:
                raise CliError("message is too long to acknowledge")
            print(f"received: {_printable(message)}", flush=True)
            channel.send(ACK + message)
    finally:
        channel.close()


def send(args: argparse.Namespace) -> None:
    """Send each message and wait for its acknowledgement before sending the next."""
    messages = [text.encode("utf-8") for text in args.message]
    if any(len(message) > MAX_TEXT_SIZE for message in messages):
        raise CliError(f"a message is over the limit of {MAX_TEXT_SIZE} bytes")
    identity = Identity.load(args.key, _passphrase(args))
    sock = socket.create_connection((HOST, args.port), timeout=args.timeout)  # the timeout stays on the socket
    channel = client_handshake(sock, identity, args.peer)
    try:
        for message in messages:
            channel.send(message)
            reply = channel.recv()
            if reply is None:
                raise CliError("peer closed without acknowledging a message")
            if reply != ACK + message:
                raise CliError("acknowledgement does not match the message sent")
            print(_printable(reply), flush=True)
    finally:
        channel.close()


def _passphrase(args: argparse.Namespace, confirm: bool = False) -> bytes | None:
    if args.passphrase_env is not None:
        passphrase = os.environ.get(args.passphrase_env)
        if not passphrase:
            raise CliError(f"environment variable {args.passphrase_env} is not set or is empty")
    elif args.passphrase_prompt:
        passphrase = getpass.getpass("Passphrase: ")
        if confirm and getpass.getpass("Repeat passphrase: ") != passphrase:
            raise CliError("passphrases do not match")
    else:
        return None
    return passphrase.encode("utf-8")


def _printable(message: bytes) -> str:
    """Text for the terminal, with control characters escaped so a peer cannot send terminal commands."""
    text = message.decode("utf-8")
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)


def _fingerprint(value: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("must be 64 hex digits, as printed by keygen")
    return value


def _port(value: str) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 0 to 65535")
    return port


def _timeout(value: str) -> float:
    seconds = float(value)
    if not 0 < seconds <= 86400:
        raise argparse.ArgumentTypeError("must be more than 0 and at most 86400")
    return seconds


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hybrid_channel",
        description="Authenticated hybrid post-quantum channel over localhost. Unaudited, not for production.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    passphrase = argparse.ArgumentParser(add_help=False)
    source = passphrase.add_mutually_exclusive_group()
    source.add_argument("--passphrase-prompt", action="store_true", help="ask for the private key's passphrase")
    source.add_argument("--passphrase-env", metavar="VAR", help="read the passphrase from this environment variable")

    network = argparse.ArgumentParser(add_help=False)
    network.add_argument("--key", required=True, metavar="FILE", help="own private key file")
    network.add_argument(
        "--peer", required=True, type=_fingerprint, metavar="FINGERPRINT", help="the only peer to accept"
    )
    network.add_argument(
        "--timeout",
        type=_timeout,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help="limit for waiting for a connection, for the whole handshake and for each message (default %(default)s)",
    )

    p = commands.add_parser("keygen", parents=[passphrase], help="create an identity key and print its fingerprint")
    p.add_argument("--out", required=True, metavar="FILE", help="new private key file, never overwritten")
    p.set_defaults(run=keygen)

    p = commands.add_parser("serve", parents=[network, passphrase], help="receive and acknowledge, one connection")
    p.add_argument("--port", type=_port, default=DEFAULT_PORT, help="0 picks a free port (default %(default)s)")
    p.set_defaults(run=serve)

    p = commands.add_parser("send", parents=[network, passphrase], help="send messages and check each acknowledgement")
    p.add_argument("--port", type=_port, default=DEFAULT_PORT, help="port of serve (default %(default)s)")
    p.add_argument("message", nargs="+")
    p.set_defaults(run=send)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # Text the output encoding cannot show is escaped instead of stopping the program.
    sys.stdout.reconfigure(errors="backslashreplace")
    try:
        args.run(args)
    except UnicodeError:
        print("error: message is not valid UTF-8 text", file=sys.stderr)
        return 1
    except UnsupportedAlgorithm:
        print("error: this build of cryptography has no ML-KEM or ML-DSA; install cryptography 51 or later", file=sys.stderr)
        return 1
    except (CliError, ChannelError, IdentityError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
