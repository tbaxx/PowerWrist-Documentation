# Optional field encryption

[Back to the guide](../README.md)

PowerWrist can encrypt selected display fields and submitted text values using a
shared AES key. This is optional and independent of HTTP authentication.
PowerWrist enforces **HTTPS with TLS 1.3 minimum** for every endpoint, including
those using field encryption.

## Key and envelope

Configure the same **32-byte (256-bit, recommended)** or **16-byte (128-bit)**,
Base64-encoded AES key in PowerWrist Settings and your backend. The key is
shared through your configuration process, not sent to the backend in protocol
requests. Generate a random key; do not use a password's UTF-8 bytes or reuse
the HTTP authentication token as the AES key.

| Setting | Required format |
| --- | --- |
| Cipher | AES-256-CBC (32-byte key, recommended) or AES-128-CBC (16-byte key) |
| Plaintext encoding | UTF-8 |
| Padding | PKCS#7, 16-byte block size |
| IV | Fresh cryptographically random 16 bytes for **each field encryption** |
| Envelope | `Base64(IV):Base64(ciphertext)` |
| Base64 | Standard alphabet with padding; no embedded line breaks |
| Ciphertext length | Nonzero multiple of 16 bytes |

The two Base64 parts are separated by one literal colon. Do not Base64-encode
the entire envelope a second time. IVs are public and travel with the ciphertext;
the key does not.

## Backend to client

Set `encrypted: true` on each item that contains encrypted display fields.
Encrypt `text` and **every non-null** `nextPromptTitle` and
`nextPromptMessage` independently, with a fresh IV for each field. An optional
title or message can be omitted or null; if present as a string, even an empty
string, it must contain an encrypted envelope.

The flag applies to the entire item, so mixing encrypted text with a plaintext
title on that same item fails decryption. A response can contain a mixture of
encrypted and unencrypted items. Failure to decode or decrypt an item fails the
response, including fields the current screen would not display.

These fields remain ordinary JSON values:

- `id`, `icon`, and `encrypted`
- `nextPrompt` and `nextPromptProperties`
- `nextPromptInitialValue`, which remains an integer or null

The client needs a configured key to load an encrypted item. Missing keys and
detected decoding/decryption failures prevent the content from loading.

## Client to backend

On the item that opens a text screen, include `"encryptText"` in
`nextPromptProperties`. This is independent of `encrypted`: one controls text
submission and the other controls response fields.

The client encrypts the submitted string and appends the envelope as a single
state value. It blocks submission when the key is missing or invalid, with no
plaintext fallback. The backend must know from the validated state path that
this value requires decryption; there is no separate encrypted-input flag in the
request.

For a menu item `secure_note`, the requests are:

| Request | Backend responsibility |
| --- | --- |
| `POST ["secure_note"]` | Return one continuation item; no input is available yet |
| `POST ["secure_note", "<Base64(IV):Base64(ciphertext)>"]` | Decrypt the last value, validate it, then return the next content |

Earlier encrypted values remain in later state arrays. Do not decrypt the
whole request body or infer encryption merely from the presence of a colon.
PowerWrist's **Run Prompt Flow** Shortcuts action can also encrypt specified
1-based positions in a submitted `State` array with the same AES-CBC envelope
before sending.

Choice IDs, integers, confirmations, locations, and multiple-choice values are
not encrypted by `encryptText`. However, because PowerWrist treats choice `id`
values as opaque strings, a backend can encrypt choice IDs itself (with a fresh
random IV per response) and decrypt them on subsequent `POST` requests—for
example, to keep an intermediary cloud relay blind to entity IDs and menu
selections. See [Backend-encrypted choice IDs](patterns.md#backend-encrypted-choice-ids)
and the [on-prem relay architecture](onprem-relay.md).

## Python helpers

The optional [encryption.py](../examples/encryption.py) sample implements key
validation, encryption/decryption, and per-field item encryption using
PyCryptodome. Install it in a virtual environment from the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install pycryptodome
export POWERWRIST_AES_KEY="$(python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
.venv/bin/python examples/encryption.py
.venv/bin/python -m unittest discover -s examples -p 'test_*.py' -v
```

The script prints an encrypted result array. To integrate the helpers into your
backend, load the configured key once with `load_key`, use `encrypt_item` on
plaintext response items, and call `decrypt_text` only at paths that expect
encrypted text. Validate decrypted values before using them.
Do not encrypt an already encrypted item again.

The runnable [basic backend](../examples/backend.py) does not automatically
enable encryption when this environment variable is set. Keep its app encryption
setting empty unless you extend the relevant response and input paths.

The helpers follow PyCryptodome's
[CBC API](https://www.pycryptodome.org/src/cipher/classic#cbc-mode) and
[padding API](https://www.pycryptodome.org/src/util/util#crypto-util-padding-module).

## Interoperability fixtures

Use these public, synthetic fixtures to check your implementation. Both use
UTF-8 text and PKCS#7 padding, with ciphertexts independently generated using
OpenSSL. The [encryption tests](../examples/test_encryption.py) check both
directions against them.

### AES-256-CBC (recommended)

| Component | Value |
| --- | --- |
| Key, Base64 | `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=` |
| IV, hex | `101112131415161718191a1b1c1d1e1f` |
| Plaintext | `PowerWrist ✓` |
| Envelope | `EBESExQVFhcYGRobHB0eHw==:Ag1zTlHEqTA5CXrFdhft2w==` |

### AES-128-CBC (legacy)

| Component | Value |
| --- | --- |
| Key, Base64 | `AAECAwQFBgcICQoLDA0ODw==` |
| IV, hex | `101112131415161718191a1b1c1d1e1f` |
| Plaintext | `PowerWrist ✓` |
| Envelope | `EBESExQVFhcYGRobHB0eHw==:stjJlvaQN/K1XKNWJHKUPw==` |

The fixed keys and IV are for compatibility testing only. Encrypting that text
normally will produce a different envelope because the IV is random.

## Security boundaries

CBC with this envelope provides no message authentication: it has no MAC or
authentication tag. A wrong key or modified ciphertext may fail padding or UTF-8
checks, but detection is not guaranteed. Do not treat successful decryption as
proof of authenticity. PyCryptodome describes this limitation in its
[classic-mode documentation](https://www.pycryptodome.org/src/cipher/classic).

Field encryption leaves routing metadata and other state values visible to
systems that can inspect the HTTP payload. HTTPS (TLS 1.3 minimum) and backend
authorization remain necessary. Reject invalid encrypted input with a uniform
failure response; avoid exposing padding details or recording keys,
authentication values, coordinates, or user input in logs. Changing the cipher
mode or adding fields to the envelope would require coordinated client support.

### Cryptographic inventory

| Surface | Mechanism | Post-quantum / compliance notes |
| --- | --- | --- |
| Backend transport | HTTPS, TLS 1.3 minimum (`URLSession`) | Client enforces HTTPS-only URLs and TLS 1.3 minimum; iOS/watchOS 26.6 negotiates hybrid PQC key exchange (`X25519MLKEM768`) when supported by the server. Backend TLS termination and PKI certificates must be configured separately. |
| Optional device request signing | FIPS 204 ML-DSA-65 (`CryptoKit` / Secure Enclave) | Per-device NIST Level 3 post-quantum signatures (context `PowerWrist-Request-v1`, raw 1,952-byte public keys, 3,309-byte signatures) for saved custom backends only; private keys stay in each device's Secure Enclave and never sync through iCloud. See [Device request signing](device-signing.md). |
| Optional field encryption | AES-256-CBC or AES-128-CBC with PKCS#7 padding (`CommonCrypto`) | 32-byte (AES-256, CNSA 2.0 key size, recommended) or 16-byte (AES-128, legacy) shared key, random 16-byte IV per field, unauthenticated (no MAC). |
| Sync & distribution | CloudKit, WatchConnectivity, Apple code signing | Managed by Apple OS and distribution infrastructure. |
