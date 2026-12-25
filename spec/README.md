# Roviix relay and encrypted storage protocols

English · [简体中文](README.zh-CN.md)

This guide covers the relay envelope, signed device requests and encrypted storage formats. The client decides how to interpret decrypted content. The keys and messages in the test vectors are public examples. Never use them for real data.

## Device identity and encrypted frames

Devices use Ed25519 for identity and signatures, and X25519 for key agreement. The device ID is the first 32 lowercase hex characters of SHA-256 over the Ed25519 public key. For the short fingerprint, group its first 16 characters in fours.

In the formulas below, `||` concatenates bytes, strings are UTF-8 and `lp(s)` prefixes a string with its byte count as a big-endian unsigned 32-bit integer. Use unpadded base64url for relay binary fields. The [test vectors](fixtures/vectors.json) also use hex for byte comparisons.

```text
shared      = X25519(local_secret, peer_public)
pair_key    = HKDF-SHA256(shared, salt="roviix-pair-v1" || code, info="pair")
session_key = HKDF-SHA256(shared, salt="roviix-session-v1" || min_id || "|" || max_id, info="session")
aad         = u64_be(seq) || lp(from) || lp(to)
```

The pairing code is shared outside the relay. Devices use the pairing key during initial pairing and the session key for regular traffic. Frames use XChaCha20-Poly1305 with a random 24-byte nonce and the associated data above. Device signatures on writes cover the following bytes.

```text
"roviix-write-v1" || lp(home_id) || lp(to) || lp(verb) || lp(write_id) || SHA256(body_utf8)
```

## Relay v1

WebSocket messages are JSON text. The `t` field identifies each message.

| Message | Behavior |
| --- | --- |
| `challenge` | The server sends a random 16-byte nonce encoded as base64url. |
| `hello` | The device sends `id`, `pub` and `sig`, optionally `peers` and `v`. It signs `"roviix-relay-hello-v1" \|\| UTF8(nonce)`, using the nonce text exactly as sent. |
| `welcome` | The server reports `id`, `v`, enabled `caps` and declared peers currently `online`. |
| `frame` | The sender supplies `to`, `seq`, `nonce` and `ct`. The relay sets `from`. Optional fields include `exp`, `pri`, `slot`, `hint` and `pk`. |
| `ack` | The recipient sends `to` (original sender) and `seq`. The relay removes queued frames from that sender through this sequence and forwards the acknowledgement. |
| `push` | Registers delivery details such as `apns`, `la`, `lau`, `fcm` or `up`. |
| `door_bind`, `door_bound`, `door_open`, `door_data`, `door_close` | Optional TLS forwarding by server name. The destination device terminates TLS. |

## PDS requests and storage

The HTTP header is `Authorization: Roviix <device_id>.<unix_ms>.<sig_b64url>`. The signed bytes are shown below. Preserve the request target, including the original query string.

```text
"roviix-pds-v1" || lp(method) || lp(path_and_raw_query) || u64_be(unix_ms) || SHA256(body_bytes)
```

- [HTTP signatures](fixtures/pds/requests.json) and [membership examples](fixtures/pds/chains.json) cover authentication, admission, revocation and recovery.
- [Encrypted objects](fixtures/pds/seal.json) include example names and sealed bytes.
- [Project objects](fs_v2/PROTOCOL.md) describe the encrypted frame format.
- [Ledger](ledger/README.md) covers signed submissions, receipts and checkpoints.

License – Apache-2.0.
