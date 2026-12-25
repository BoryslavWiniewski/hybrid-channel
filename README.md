# hybrid-channel

A small learning project, not novel (see Rosenpass, PQ-WireGuard and OQS-OpenSSL for related work): a Python library and CLI for an authenticated channel using X25519 with ML-KEM-768, ML-DSA-65 and AES-256-GCM.

Unaudited and not for production; see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
NIST vectors: one official ML-KEM-768 key generation vector (tgId 2, tcId 26) is run in the tests; none were run for encapsulation, decapsulation, ML-DSA-65 or AES-GCM.
## Run
Python 3.10 or newer, from the repo root. On Linux or macOS use `.venv/bin/python`. `keygen` prints the fingerprint that the other side passes to `--peer`; run `send` in a second terminal within 60 seconds of `serve`.
```
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m hybrid_channel keygen --out server.pem
.venv\Scripts\python -m hybrid_channel keygen --out client.pem
.venv\Scripts\python -m hybrid_channel serve --key server.pem --peer CLIENT_FINGERPRINT
.venv\Scripts\python -m hybrid_channel send --key client.pem --peer SERVER_FINGERPRINT "hello" "second message"
.venv\Scripts\python -m pytest -q
```
## Credits
Lead: Borys. Design direction and code review. Built with Claude.
