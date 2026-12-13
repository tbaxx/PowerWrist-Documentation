# PowerWrist backend developer guide

Build one HTTP endpoint that drives a sequence of choices, inputs, and results
in PowerWrist on iPhone, iPad, and Apple Watch. All clients use the same JSON
protocol. Your backend owns the flow, validates the submitted history, and
performs the requested actions.

## Start here

| Resource | Use it to |
| --- | --- |
| [Runnable backend](examples/README.md) | Try all six prompt types, pagination, sorting, and optional ML-DSA-65 signing with a Python sample |
| [Protocol reference](docs/protocol.md) | Implement requests, responses, navigation, and state parsing |
| [Prompt and UX patterns](docs/patterns.md) | Add pagination, in-list sorting, inline query shortcuts, and encrypted choice IDs |
| [On-prem relay architecture](docs/onprem-relay.md) | Reach private LAN services from Apple Watch without a VPN or open inbound ports |
| [OpenAPI specification](openapi.yaml) | Import the request and response schemas into API tooling |
| [Device request signing](docs/device-signing.md) | Authenticate each device with Secure Enclave–backed post-quantum ML-DSA-65 request signatures |
| [Encryption guide](docs/encryption.md) | Add compatible field encryption when your integration needs it |
| [Testing and troubleshooting](docs/testing.md) | Check your backend and diagnose client errors |

## Connect your backend

1. Expose one endpoint, for example `https://api.example.com/powerwrist`, that
   accepts both `GET` and `POST`. The path is your choice; PowerWrist uses the
   configured URL directly.
2. Return HTTP `200` with a JSON **array of prompt items**. Every item requires
   string `id` and `text` fields.
3. In the iPhone or iPad app's Settings, enter the full endpoint URL. If your
   backend requires authentication, enter its header name and complete header
   value and/or enable per-device ML-DSA-65 request signing (see
   [Device request signing](docs/device-signing.md)). Save the settings and
   verify the connection on each device you intend to use.
4. Leave the encryption key empty for an integration without field encryption.
   If you enable it, configure the same Base64-encoded 32-byte (AES-256,
   recommended) or 16-byte (AES-128) key in the app and backend. See
   [Encryption](docs/encryption.md).

Use HTTPS with a certificate trusted by the devices. The watch must be able to
reach the endpoint through its available network connection; a development
machine's `localhost` is not that machine's address on a physical device.
An empty saved endpoint selects the app's demo service.

## Understand the request flow

- **Initial load:** `GET` returns the root menu.
- **Navigation:** `POST` sends the entire current interaction history as an array
  of strings, such as `["temperature", "22"]`.
- **Response:** an item's `nextPrompt` selects the screen opened when the user
  continues from that item. Omit it to open a result screen.
- **Screen load:** every newly opened screen, including input and result screens,
  fetches its content. Input screens fetch **before** the user submits.

For example, setting a temperature has three requests:

| Request | Backend response | Client behavior |
| --- | --- | --- |
| `GET` | Menu item `temperature` with `nextPrompt: "integer"` and `nextPromptInitialValue: 21` | Shows the menu |
| `POST ["temperature"]` | One continuation item with no `nextPrompt` | Opens the integer input at 21 |
| `POST ["temperature", "22"]` | One result item whose `text` describes the outcome | Shows the result after the user submits 22 |

The continuation item's ID is **not** appended to the history. Its
`nextPrompt` controls where submission goes. Returning an empty array at the
input stage leaves no way to continue.

See the [complete temperature exchange](docs/protocol.md#worked-example-integer-input)
and [sample backend](examples/backend.py) for the actual payloads.

## Design for the client contract

| Screen | Value appended to state |
| --- | --- |
| `choice` | Selected item's ID |
| `text` | Entered text, or an encrypted text envelope when requested |
| `integer` | Decimal string in the fixed range 0–100 |
| `location` | Coordinate string: `"latitude,longitude"` |
| `confirm` | Literal string: `"confirmed"` (pre-2.3 clients sent `""`) |
| `multiChoice` | Sorted, individually percent-encoded selected IDs joined by `&` |

Validate each path and value on the server, including authorization for the
action. State is supplied by the client and is not proof of prior steps.
Keep menu and continuation requests free of side effects; commit an action
only when the expected final input arrives. Protect actions against duplicate
submissions: the protocol supplies no request ID or exactly-once guarantee.

The client accepts only HTTP `200` as success and uses a 10-second request timeout.
Return one item for a final result; the result screen displays only the first
item's text, rendering inline Markdown (`**bold**`, `*italic*`, `` `code` ``,
and `[links](https://...)` on iOS/iPadOS) while preserving newlines (`\n`).
On non-`200` responses, PowerWrist 2.3+ displays the HTTP status code and a short
error message extracted from JSON (`error`, `message`, `detail`, or
`error_description`) or plain-text error bodies (falling back to the HTTP status
text). Keep error bodies concise and free of sensitive details.

## Repository scope

This repository documents the backend integration contract and provides sample
code. It does not require access to the PowerWrist app source or its build tools.
The existing [privacy policy](https://tbaxx.github.io/PowerWrist-Documentation/) is maintained separately from the
developer guide.

Documentation and examples are available under the [MIT license](LICENSE).
