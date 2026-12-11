# Device request signing

[Back to the guide](../README.md)

PowerWrist 2.3+ supports optional **per-device ECDSA P-256 request signing** for
custom backends. Each device (iPhone, iPad, Mac, and Apple Watch) generates and
keeps its own private key locally—backed by Apple's **Secure Enclave** on
supported hardware—and never syncs that private key through iCloud or Core Data.

Signing is **optional** and **disabled by default** until you enable it on a
device, so existing backends that rely only on a static header continue to work
unchanged. PowerWrist **never** sends device signature headers to the built-in
demo backend.

## Why use device signing?

- **No shared secret on the wire:** Only the per-request signature crosses the
  network; the backend stores only each device's **public** key.
- **Per-device revocation:** Revoke a lost or replaced Apple Watch by removing
  its single Key ID from your backend without affecting your iPhone or iPad.
- **Tamper, cross-endpoint, and stale-replay protection:** Every signature
  binds the HTTP method, target host authority, Key ID, Unix timestamp, random
  nonce, and SHA-256 digest of the exact request body.
- **Composable with static headers:** You can use device signing by itself, or
  keep a static header such as `x-api-key` for API Gateway edge rate limiting.

## Request headers

When device signing is enabled on the current device and the request targets a
saved custom backend, PowerWrist attaches four headers on both `GET` and `POST`:

| Header | Format | Meaning |
| --- | --- | --- |
| `X-PowerWrist-Key-Id` | 16 lowercase hex chars | First 8 bytes (16 hex chars) of `SHA-256(spki_der)` |
| `X-PowerWrist-Timestamp` | ASCII decimal integer | Unix epoch seconds (`Int64`) when signed |
| `X-PowerWrist-Nonce` | Printable ASCII (UUIDv4) | Random per-request nonce (1–128 chars, no whitespace) |
| `X-PowerWrist-Signature` | Base64 (64 raw bytes) | Raw `r \|\| s` ECDSA P-256 SHA-256 signature |

Treat HTTP header names case-insensitively on the backend.

## Public key format and `POWERWRIST_DEVICE_KEYS`

PowerWrist exports each device's public key as standard **RFC 5480
SubjectPublicKeyInfo (SPKI) DER**, Base64-encoded (91 bytes total: the 26-byte
uncompressed P-256 SPKI prefix followed by `0x04 || x(32) || y(32)`).

In iOS/iPadOS Settings (**Settings → Device Request Signing**), tapping **Copy
Public Keys JSON** (or **Share Public Keys JSON**) copies a compact single-line
JSON map ready for an environment variable such as `POWERWRIST_DEVICE_KEYS`:

```json
{"a3f8c21d4e9012bc":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...","9b14e07c5a1103ef":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."}
```

Backends can accept either compact Base64 SPKI DER strings or PEM-encoded
`PUBLIC KEY` blocks as map values.

## Canonical signing input

PowerWrist constructs the UTF-8 canonical string with single `\n` separators
and no trailing newline:

```text
{HTTP_METHOD}\n{HOST}\n{KEY_ID}\n{TIMESTAMP}\n{NONCE}\n{BODY_SHA256_HEX}
```

- **`HTTP_METHOD`**: Uppercase method (`GET` or `POST`).
- **`HOST`**: Normalized lowercase authority (`host` or `host:port`) from the
  request URL, omitting default ports (`:443` for `https`, `:80` for `http`) and
  preserving non-default ports (for example `api.example.com` or
  `api.example.com:8443`; IPv6 literals are bracketed such as
  `[2001:db8::1]`).
- **`KEY_ID`**: Exact string sent in `X-PowerWrist-Key-Id`.
- **`TIMESTAMP`**: Exact decimal string sent in `X-PowerWrist-Timestamp`.
- **`NONCE`**: Exact string sent in `X-PowerWrist-Nonce`.
- **`BODY_SHA256_HEX`**: Lowercase hexadecimal SHA-256 digest of the raw request
  body bytes. For `GET` (empty body), this is the SHA-256 of zero bytes:
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

The client signs those UTF-8 bytes with **ECDSA over NIST P-256 (`secp256r1`)
using SHA-256** and Base64-encodes the **64-byte raw `r || s`** representation
(32-byte big-endian `r` concatenated with 32-byte big-endian `s`, matching
CryptoKit's `rawRepresentation` and JWS `ES256`).

> **Why bind the host and Key ID while excluding the URL path?** Binding
> `HOST` and `KEY_ID` prevents a signature issued for one backend host (or key
> identifier) from being replayed against another endpoint. Meanwhile, API
> Gateway stages and reverse-proxy base paths often rewrite the request path
> seen by downstream handlers (for example, `/prod/` on the client vs `/` in
> Lambda), so omitting the path avoids brittle path-rewriting mismatches across
> deployment topologies.

## Backend verification checklist

1. Load the registered `{key_id: public_key}` map (for example from
   `POWERWRIST_DEVICE_KEYS`).
2. Look up `X-PowerWrist-Key-Id` in the map; reject unknown keys with HTTP `401`.
3. Validate `X-PowerWrist-Timestamp` is an integer within your allowed clock
   skew window (recommended default: **±60 seconds**).
4. Validate `X-PowerWrist-Nonce` is non-empty, ≤ 128 printable non-whitespace
   ASCII characters. For strict single-use replay prevention within the skew
   window, record seen nonces in a short-TTL store (e.g., DynamoDB or Redis).
5. Determine and normalize the expected `HOST` authority (lowercase, stripping
   default ports `:80` / `:443`): if an explicit `POWERWRIST_EXPECTED_HOST`
   environment variable is configured, use it to pin the host; otherwise fall
   back to the request's `Host` header (or API Gateway `requestContext.domainName`).
   Reject missing or malformed hosts with HTTP `401`.
6. Compute the SHA-256 hex digest of the raw request body bytes (decoding Base64
   first if API Gateway sets `isBase64Encoded: true`).
7. Rebuild `{METHOD}\n{HOST}\n{KEY_ID}\n{TIMESTAMP}\n{NONCE}\n{BODY_SHA256_HEX}`
   and verify the 64-byte raw `r || s` ECDSA P-256 SHA-256 signature against the
   registered public key. Return HTTP `401` on any failure without leaking
   internal details.

See [examples/backend.py](../examples/backend.py) for a dependency-free Python
verifier you can reuse directly in AWS Lambda or any Python server.

## Managing device keys in PowerWrist

Signing state is **per device** and deduced directly from whether that device
holds a local key:

- **iPhone, iPad, and Mac:** Enable, copy, rotate, or disable signing directly
  under **Settings → Device Request Signing**. Disabling deletes the device's
  private key; re-enabling later generates a fresh key pair that must be
  registered on your backend.
- **Paired Apple Watch (from iPhone Settings):** Because the Watch app has no
  Settings screen, iPhone Settings provides independent **Apple Watch** enable,
  rotate, and disable controls over WatchConnectivity. The Watch generates and
  keeps its own private key on-device and sends only its public key back to the
  iPhone.
  - **Setup note:** After enabling, rotating, or disabling Apple Watch signing
    from your iPhone, open PowerWrist on your Apple Watch near your iPhone once
    so the Watch updates its key and sends its public key back before you copy
    the JSON to your backend.
