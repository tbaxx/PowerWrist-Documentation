# Testing and troubleshooting

[Back to the guide](../README.md)

## Check a backend before connecting the app

Use the [example's curl requests](../examples/README.md#run-locally) as a starting
point, replacing the URL and authentication header with your own. Test both the
screen-entry POST and the submission POST for each flow.

| Check | Expected behavior |
| --- | --- |
| Initial GET | HTTP 200, JSON array with distinct, stable root IDs and required string fields |
| Nested choice | Full history retained; only selected choice IDs appended |
| Text input | Entry returns one continuation; submission appends text without that item's ID |
| Integer input | Opening item supplies initial value; final value is a decimal string in 0–100 |
| Confirmation | Entry has no action side effect; submission includes a trailing `"confirmed"` |
| Multiple choice | First option controls navigation even when unselected; selection occupies one state element |
| Location | Entry precedes submission; submission has two finite in-range coordinates |
| Final result | Final POST returns one item with user-facing text |
| Authentication | Applied to both GET and POST; unauthorized actions rejected by the backend |
| Invalid state | Wrong types, IDs, lengths, values, and unauthorized paths rejected |
| Repeated submission | Safe replay or a deliberate deduplication outcome |

For multiple choice, test IDs containing `&`, `%`, `+`, spaces, and Unicode.
In particular, distinguish raw `a&b` from raw `a%26b`, which are submitted as
`a%26b` and `a%2526b` respectively. Split before decoding, decode once, and
preserve literal plus signs.

For encryption, use the [known-answer fixtures](encryption.md#interoperability-fixtures)
as well as round trips. Test empty strings, Unicode, optional title/message
fields, malformed envelopes, and missing or invalid keys. Do not assume every
tampered envelope or wrong key can be detected by CBC.

## Check with PowerWrist

Save the intended full URL and authentication settings in the iPhone app. An
empty saved endpoint uses the demo service. Verify requests on both iPhone and
Apple Watch if you support both; a successful settings save or an iPhone
connection does not prove the watch can reach your backend.

Follow each flow from Home through its result. Test a non-default integer
initial value, a confirmation you leave without submitting, and a multiple-choice
selection that excludes the first option. Deny location permission to confirm
your flow does not depend on receiving a submission from every entry request.

Inspect only the diagnostics needed to troubleshoot: request method, route,
status, duration, and a backend-generated correlation ID. Avoid logging
authentication headers or complete state arrays. State can contain personal
text, credentials entered into prompts, and precise coordinates.

## Common symptoms

| Symptom | Likely cause and check |
| --- | --- |
| Invalid Endpoint / Invalid value for endpoint | Endpoint is not a valid `https://` URL with a host. Plain `http://` URLs are rejected in Settings and at request time. |
| HTTP status error (e.g., `HTTP 401: Unauthorized`) | A non-200 status reached the client. Check routing, authentication headers, device signature verification (key ID, raw 1,952-byte ML-DSA-65 public key, `PowerWrist-Request-v1` context, host authority, and ±15s clock skew), proxy behavior, and backend errors. A 201 or 204 is also rejected. |
| Invalid JSON payload or a decoding error | Response is not an array, required fields are missing, field types are wrong, or a prompt/property enum value is unsupported. |
| Invalid value for Prompt / PromptProperty | Check spelling and case against the [protocol enums](protocol.md#prompt-items). |
| Result is empty | The backend returned `[]`; check the exact state path sent to that screen. |
| Input appears but cannot continue | Its entry response was empty, required text is empty, a location is unavailable, or required text encryption cannot run. |
| Action happens before confirmation | The backend executes on `["restart"]` instead of waiting for `["restart","confirmed"]`. |
| Integer starts at zero | Initial value is missing/null, was put on the continuation item, or the client does not support the field. |
| Multiple choice follows an unexpected screen | The original first option's navigation fields control the next screen, including when it is unselected. |
| No Encryption Key | A response item is marked encrypted or text encryption is required, but the app has no configured key. |
| Invalid Ciphertext or Encryption Key | Check the shared key, standard Base64, 16-byte IV, nonempty block-aligned ciphertext, UTF-8, and encryption of all supplied display fields. |
| Timeout or connection failure | Respond within the 10-second request timeout; check device reachability, DNS, HTTPS certificate trust, and proxy latency. |
| Secure Enclave ML-DSA-65 signing is unavailable | Device signing on physical devices requires Secure Enclave ML-DSA-65 hardware support (no software fallback on devices). |
| iPhone works; watch does not | Verify the watch's saved connection settings, independent Watch device signing key registration, and network reachability separately. |

Raw decoding errors may be shown instead of a single generic JSON error.
On non-200 HTTP responses, PowerWrist 2.3+ displays the status code and a short
error message extracted from JSON (`error`, `message`, `detail`, or
`error_description`) or plain-text bodies (skipping HTML pages), so keep error
messages concise and free of sensitive details.

## Check the reference examples

From the repository root, run:

```sh
python3 -m unittest discover -s examples -p 'test_*.py' -v
```

This checks the reference backend's HTTP behavior, state validation, and flow
paths. Optional encryption checks require PyCryptodome (see its
[setup instructions](encryption.md#python-helpers)), and optional ML-DSA-65
device signing checks require `cryptography>=50`. These checks do not exercise
the native app, actual device networking, settings delivery, or location
permissions. Verify those through the client checks above.
