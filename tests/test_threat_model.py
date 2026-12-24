"""Keeps docs/THREAT_MODEL.md complete and in step with the code. It cannot judge whether the text is right."""

import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import json

import pytest

from hybrid_channel.channel import REKEY_AFTER

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEXT = (ROOT / "docs" / "THREAT_MODEL.md").read_text("utf-8")


def section(title: str) -> str:
    """Body of one '## title' section, lower case, with line breaks removed."""
    _, found, rest = TEXT.partition(f"\n## {title}\n")
    assert found, f"section missing: {title}"
    return " ".join(rest.split("\n## ")[0].lower().split())


@pytest.mark.parametrize("topic", ["impersonation", "downgrade", "replayed", "reordered", "decrypting later"])
def test_says_what_it_protects_against(topic):
    assert topic in section("Protects against")


@pytest.mark.parametrize(
    "topic",
    [
        "traffic analysis",
        "identity exposure",
        "endpoint compromise",
        "no certificates or revocation",
        "no side-channel claims",
        "no audit",
        "denial of service",
        "does not heal",
        "authentication is not",
    ],
)
def test_says_what_it_does_not_protect_against(topic):
    assert topic in section("Does not protect against")


def test_status_and_related_work_are_stated():
    intro = " ".join(TEXT.split("\n## ")[0].split())
    for phrase in ("unaudited and not for production", "not novel", "Rosenpass", "PQ-WireGuard", "OQS-OpenSSL"):
        assert phrase in intro


def test_rekey_interval_matches_the_code():
    assert f"after {REKEY_AFTER} records" in section("Does not protect against")


def test_nist_statement_matches_the_vector_that_is_run():
    name = "mlkem768_keygen_tc26.json"
    vector = json.loads((ROOT / "tests" / "vectors" / name).read_text("utf-8"))
    text = section("What was checked with NIST vectors")
    assert f"ml-kem-768 key generation, tgid {vector['tgId']}, tcid {vector['tcId']}" in text
    assert name in text
    assert "encapsulation, decapsulation, ml-dsa-65 and aes-gcm were not run" in text


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
