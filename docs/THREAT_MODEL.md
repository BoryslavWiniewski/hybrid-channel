# Threat model

hybrid-channel is a small learning project. It is unaudited and not for production. The design is not novel and not a
standard: Rosenpass, PQ-WireGuard and OQS-OpenSSL are related earlier work. It borrows the secret ordering of the IETF
X25519MLKEM768 group but does not interoperate with TLS.

## Assumptions

- The attacker controls the network: they can read, change, drop, replay, reorder and inject bytes.
- Both endpoints, their operating systems and their random number generators are honest and working.
- Each side got the other's fingerprint over a channel the attacker could not change.
- The `cryptography` package and the primitives in it are correct.

## Protects against

These are design goals. The tests exercise specific attacks; they are not a proof.

- **Reading messages.** Records use AES-256-GCM with a separate key per direction.
- **Recording now, decrypting later.** Traffic keys depend on both ML-KEM-768 and X25519, so the design intends that
  an attacker must break both. Both key pairs are fresh for each connection, so a later theft of an identity key does
  not by itself reveal old traffic.
- **Impersonation.** Each side signs the handshake transcript with ML-DSA-65, and the other side checks the signature
  and the pinned SHA-256 fingerprint. There is no trust on first use.
- **Downgrade.** There is one fixed suite. A missing, shortened or replaced ML-KEM part ends the handshake.
- **Changed, replayed, reordered or missing records.** The receiver accepts only the next record in order. Any failure
  closes the channel for good.
- **Silent truncation.** A normal end needs an authenticated close record; a cut connection is reported as an error.

## Does not protect against

- **Traffic analysis.** Timing, number, direction and exact size of messages are visible. There is no padding.
- **Identity exposure.** Identity public keys are sent in clear, so an observer can see which two keys are talking.
- **Endpoint compromise.** Malware or another user with access to a machine can read messages and keys. `keygen` writes
  the private key unencrypted unless a passphrase is given. The file mode 0600 has no effect on Windows.
- **No certificates or revocation.** Nothing links a fingerprint to a person, and keys do not expire. If an identity
  key is stolen, the thief can impersonate its owner until every peer stops using that fingerprint.
- **A break of ML-DSA-65.** Key exchange is hybrid, authentication is not. An attacker who can forge ML-DSA-65
  signatures can impersonate a peer in new connections.
- **Theft of a current traffic key.** After 1024 records in a direction (the default), the next key is derived from the
  current one with HKDF. This is meant to protect earlier keys. It does not heal: a stolen key also gives every later
  key in that direction for that connection.
- **Keys left in memory.** Python cannot guarantee that old keys are erased.
- **Denial of service.** An attacker can cut or block connections. `serve` handles one connection and then exits, so any
  local process that connects first can use it up. The `--timeout` limits how long a peer may take for the whole
  handshake and for each message, so a peer that sends one byte at a time cannot hold the connection open for long, but
  it can still hold it for that long.
- **Deniability.** Handshake signatures can serve as evidence that an identity key took part in a connection.

There are no side-channel claims: resistance to timing, cache, power or fault attacks was not tested. There has been no
audit or formal analysis.

## Handshake and delivery limits

The client finishes the handshake before it knows whether the server accepted it. A successful `Channel.send` does not
show that the peer received the message. The CLI adds an authenticated acknowledgement for each message.

## What was checked with NIST vectors

One official NIST ACVP vector was run against the library: ML-KEM-768 key generation, tgId 2, tcId 26. It checks that a
fixed seed gives the expected public key. The source URLs are in `tests/vectors/mlkem768_keygen_tc26.json`.

NIST vectors for encapsulation, decapsulation, ML-DSA-65 and AES-GCM were not run by this project. One key generation
vector says nothing about the security of the protocol.
