# Device request signing

[Back to the guide](../README.md)

PowerWrist 2.3+ supports optional **per-device post-quantum ML-DSA-65 (FIPS 204)
request signing** for custom backends. Each device (iPhone, iPad, Mac, and Apple
Watch) generates and keeps its own private key locally inside Apple's **Secure
Enclave** and never syncs that private key through iCloud or Core Data. Physical
devices require Secure Enclave ML-DSA-65 hardware support (no software fallback
on devices).

Signing is **optional** and **disabled by default** until you enable it on a
device, so existing backends that rely only on a static header continue to work
unchanged. PowerWrist **never** sends device signature headers to the built-in
demo backend.

## Why use device signing?

- **Post-quantum security:** Uses NIST FIPS 204 **ML-DSA-65** (Security Level 3)
  anchored in the device's Secure Enclave hardware.
- **No shared secret on the wire:** Only the per-request signature crosses the
  network; the backend stores only each device's **public** key.
- **Per-device revocation:** Revoke a lost or replaced Apple Watch by removing
  its single Key ID from your backend without affecting your iPhone or iPad.
- **Tamper, cross-endpoint, and stale-replay protection:** Every signature
  binds the HTTP method, target host authority, Key ID, Unix timestamp, random
  nonce, SHA-256 digest of the exact request body, and a fixed FIPS 204
  domain-separation context string.
- **Composable with static headers:** You can use device signing by itself, or
  keep a static header such as `x-api-key` for edge rate limiting.

## Request headers

When device signing is enabled on the current device and the request targets a
saved custom backend, PowerWrist attaches four headers on both `GET` and `POST`:

| Header | Format | Meaning |
| --- | --- | --- |
| `X-PowerWrist-Key-Id` | 16 lowercase hex chars | First 8 bytes (16 hex chars) of `SHA-256(raw_public_key)` |
| `X-PowerWrist-Timestamp` | ASCII decimal integer | Unix epoch seconds (`Int64`) when signed |
| `X-PowerWrist-Nonce` | Printable ASCII (UUIDv4) | Random per-request nonce (1–128 chars, no whitespace) |
| `X-PowerWrist-Signature` | Base64 (3,309 raw bytes, ~4,412 chars) | Raw FIPS 204 ML-DSA-65 signature (context `PowerWrist-Request-v1`) |

Treat HTTP header names case-insensitively on the backend.

> **HTTP header size note:** Because a Base64-encoded ML-DSA-65 signature is
> ~4.4 KB, make sure your reverse proxy, load balancer, or API gateway permits
> individual request headers of at least 8 KB (standard Nginx and major cloud
> gateways default to 8–10 KB, which fits comfortably).

## Public key format and storage

PowerWrist exports each device's public key as its **raw 1,952-byte FIPS 204
ML-DSA-65 public key**, Base64-encoded (**2,604 ASCII characters**, matching
Apple CryptoKit's `MLDSA65.PublicKey.rawRepresentation` and Python
`cryptography`'s `MLDSA65PublicKey.from_public_bytes`).

In iOS/iPadOS Settings (**Settings → Device Request Signing**), tapping **Copy
Public Keys JSON** (or **Share Public Keys JSON**) exports a compact single-line
JSON map of `{key_id: base64_raw_public_key}`:

```json
{"e6ec4bae2f6d2718":"2pi+6CYv4NGL7TjNIO98xvLVKagi...","9b14e07c5a1103ef":"..."}
```

Because each ML-DSA-65 public key is ~2.6 KB in Base64, multi-device key maps
can quickly exceed tight environment-variable limits on serverless platforms.
Store the exported JSON in a **configuration file** (for example pointed to by
`POWERWRIST_DEVICE_KEYS_FILE` in the sample backend), a secret/parameter store,
object storage, or a database rather than a size-limited environment variable.

## Canonical signing input and context

PowerWrist constructs the UTF-8 canonical message with single `\n` separators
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

The client signs those UTF-8 bytes with **FIPS 204 ML-DSA-65** using the fixed
domain-separation context string:

```text
PowerWrist-Request-v1
```

(passed as the 21-byte UTF-8 `context` argument to `MLDSA65` sign/verify) and
Base64-encodes the resulting **3,309-byte** signature. Signatures created with
an empty or different context string must be rejected.

> **Why bind the host and Key ID while excluding the URL path?** Binding
> `HOST` and `KEY_ID` prevents a signature issued for one backend host (or key
> identifier) from being replayed against another endpoint. Meanwhile, API
> gateway stages and reverse-proxy base paths often rewrite the request path
> seen by downstream handlers (for example, `/prod/` on the client vs `/` on
> the backend), so omitting the path avoids brittle path-rewriting mismatches
> across deployment topologies.

## Backend verification checklist

1. Load the registered `{key_id: raw_public_key_b64}` map (for example from a
   JSON file pointed to by `POWERWRIST_DEVICE_KEYS_FILE`) and validate each
   decoded public key is exactly **1,952 bytes**.
2. Look up `X-PowerWrist-Key-Id` in the map; reject unknown keys with HTTP `401`.
3. Validate `X-PowerWrist-Timestamp` is an integer within your allowed clock
   skew window (recommended default: **±15 seconds**).
4. Validate `X-PowerWrist-Nonce` is non-empty, ≤ 128 printable non-whitespace
   ASCII characters. For strict single-use replay prevention within the skew
   window, record seen nonces in a short-TTL store (for example Redis or a
   database with TTL).
5. Determine and normalize the expected `HOST` authority (lowercase, stripping
   default ports `:80` / `:443`): if an explicit `POWERWRIST_EXPECTED_HOST`
   configuration value is set, use it to pin the host; otherwise fall back to
   the request's `Host` header. Reject missing or malformed hosts with HTTP
   `401`.
6. Compute the SHA-256 hex digest of the raw request body bytes.
7. Rebuild `{METHOD}\n{HOST}\n{KEY_ID}\n{TIMESTAMP}\n{NONCE}\n{BODY_SHA256_HEX}`
   and verify the Base64-decoded **3,309-byte** FIPS 204 ML-DSA-65 signature
   with context `b"PowerWrist-Request-v1"` against the registered public key.
   Return HTTP `401` on any failure without leaking internal details.

See [examples/backend.py](../examples/backend.py) for a working Python verifier
using `cryptography` (`MLDSA65PublicKey`).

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
  keeps its own private key on-device in its Secure Enclave and sends only its
  public key back to the iPhone.
  - **Setup note:** After enabling, rotating, or disabling Apple Watch signing
    from your iPhone, open PowerWrist on your Apple Watch near your iPhone once
    so the Watch updates its key and sends its public key back before you copy
    or share the JSON for your backend.
