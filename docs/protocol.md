# Protocol reference

[Back to the guide](../README.md)

## HTTP contract

Implement `GET` and `POST` on the **same configured URL**. A path such as
`/powerwrist` is valid; the app does not append a path or force the root path.
The `/` path in [OpenAPI](../openapi.yaml) represents that configured endpoint.

| Property | Contract |
| --- | --- |
| Transport | HTTPS with TLS 1.3 minimum (client rejects `http://` and TLS 1.2) |
| Initial request | `GET`, with no request body |
| Subsequent requests | `POST`, with `Content-Type: application/json` |
| POST body | A JSON array of strings containing the complete current path |
| Successful response | HTTP `200`, with a JSON array of prompt items |
| Authentication | One optional user-configured HTTP header and/or optional per-device ML-DSA-65 signature headers, sent on both methods |
| Timeout | Client request timeout is 10 seconds; respond promptly |
| Failure | Non-`200` responses show the HTTP status code and a short JSON/plain-text error message if provided |

Send `Content-Type: application/json` with responses. Do not return an object
wrapper such as `{"prompts": [...]}`, an HTML page, or a `204` response.
No special `Accept` header, session identifier, or client-platform field is
required by this protocol.

The app supports a configured header such as `X-API-Key: <token>` or
`Authorization: Bearer <token>`. Supply the complete value in Settings; the app
does not add `Bearer`. Choose a dedicated authentication header rather than
overriding `Content-Type` or another transport header. Your backend decides how
to validate it and authorize requests.

For stronger post-quantum per-device authentication without sending a static
secret over the wire, PowerWrist 2.3+ also supports optional **Device Request
Signing** using per-device Secure Enclave ML-DSA-65 (FIPS 204) keys
(`X-PowerWrist-Key-Id`, `X-PowerWrist-Timestamp`, `X-PowerWrist-Nonce`,
`X-PowerWrist-Signature`). Device signing applies only to saved custom backends
(never the demo backend) and can be used alone or alongside a static header.
See [Device request signing](device-signing.md).

## State

State is a positional array, not a map or a list of typed events:

```json
["rooms", "kitchen", "brightness", "75"]
```

The last element is the latest selection or input. Earlier elements remain
unchanged. Choice selections append an item ID; input screens append a value
instead of the continuation item's ID.

The app uses an empty history for the initial `GET`; it does not send `POST []`
as part of a normal flow. Home starts a new root load. Do not require an earlier
request to have created a server session: validate and interpret the full history
on each POST. In particular, PowerWrist's **Run Prompt Flow** Shortcuts action
sends a completed state array in a single direct `POST` without issuing earlier
intermediate requests. Backend storage is still appropriate for user data,
authorization, and action deduplication.

## Prompt items

Every successful body is an array of these objects:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string, required | Stable item identifier; use distinct IDs within each response (keep root menu IDs stable across `GET` requests for Shortcuts and Spotlight) |
| `text` | string, required | Display text, or an encrypted envelope when `encrypted` is true |
| `icon` | string, optional | SF Symbol name, for example `thermometer.medium`; omit or use `null` rather than `""` |
| `encrypted` | boolean, optional | Encrypts `text` and any supplied title/message fields; absent or null means false |
| `nextPrompt` | string, optional | One of the six screen types below; absent or null opens a result screen |
| `nextPromptProperties` | array of strings, optional | `encryptText` and/or `requireNonEmptyText` for the next text screen |
| `nextPromptTitle` | string, optional | Title of the next screen; defaults to this item's `text` |
| `nextPromptMessage` | string, optional | Context for the next screen; keep it short for the watch |
| `nextPromptInitialValue` | integer, optional | Initial value for the next integer screen; absent or null means 0 |

Optional fields may be omitted or null. Unknown fields are ignored, but unknown
`nextPrompt` or `nextPromptProperties` values fail decoding. Incorrect types or a
missing required field also fail the response. Use the exact case shown here.
Keep `nextPromptInitialValue` a JSON integer even when `encrypted` is true.

An empty response array is valid and shows an empty state on menus, text,
integer, confirmation, and result screens (location still acquires coordinates
but offers no continuation action). On any input screen, an empty response
provides no way to continue. Prefer a nonempty result with useful text when
there is an outcome to explain.

## Navigation and continuation items

A selected item describes **which screen to open next**. Opening that screen
makes a request with the current state. Its response has a different role
depending on that screen:

| Screen being opened | How it uses the new response |
| --- | --- |
| Root or `choice` | Displays items; selecting one appends its ID and uses its navigation fields |
| `text`, `integer`, `location` | Uses returned items as continuations for the entered value |
| `confirm` | Shows the first returned item's text and uses returned items as continuations |
| `multiChoice` | Displays selectable options; the first returned item controls continuation |
| Result (no `nextPrompt`) | Displays only the first returned item's text; navigation fields in this response do not start another step |

For text, integer, location, and confirmation screens, return **one continuation
item**. The app creates a Next action per returned item, so returning several
can create indistinguishable actions. The input screen's title, message, input
properties, and integer initial value come from the item that **opened** it.
The continuation item's navigation fields apply to the screen after submission.

To collect another input, give the continuation item a `nextPrompt`, along with
the next screen's title, message, or properties. To finish, omit its `nextPrompt`.
Neither case appends the continuation item's ID.

## Worked example: integer input

The user wants to set a temperature. This is the full exchange, with no hidden
requests or placeholder state elements.

**1. Initial `GET` response**

```json
[
  {
    "id": "temperature",
    "text": "Set temperature",
    "icon": "thermometer.medium",
    "nextPrompt": "integer",
    "nextPromptTitle": "Temperature",
    "nextPromptMessage": "Choose a value from 0 to 100.",
    "nextPromptInitialValue": 21
  }
]
```

**2. Selecting the menu item opens the integer screen**

Request: `POST` with body `["temperature"]`.

Response:

```json
[
  {
    "id": "submit_temperature",
    "text": "Continue"
  }
]
```

The screen starts at 21 using the menu item's initial value. The continuation
has no `nextPrompt`, so submitting the integer will open a result screen.
This request must not change the temperature.

**3. Submitting 22 opens the result screen**

Request: `POST` with body `["temperature", "22"]`.

Response, after the backend validates the value and performs the action:

```json
[
  {
    "id": "temperature_result",
    "text": "Temperature set to 22."
  }
]
```

The result screen displays `Temperature set to 22.` and makes no additional
request based on that response.

## Screen-specific behavior

### Choice

Use `nextPrompt: "choice"` on the item that opens a menu. Return its choices on
the subsequent POST. A selected choice appends its ID.

For example, selecting `rooms`, then `kitchen`, produces `["rooms"]`, then
`["rooms", "kitchen"]`. Each selected item's `nextPrompt` decides whether
the next response is presented as another menu, an input, or a result.

### Text

Use `nextPrompt: "text"`. Return one continuation item when that screen opens.
Submitting appends the entered string, including an empty string unless
`requireNonEmptyText` is set on the item that opened the screen.

- `requireNonEmptyText` prevents submission of a zero-length string. It does
  not trim whitespace or replace server validation.
- `encryptText` encrypts the submitted text using the configured key. A missing
  or invalid key blocks continuation; the client does not fall back to plaintext.
- Neither property encrypts other state values. See [Encryption](encryption.md).

Example final state: `["note", "Remember milk"]`.

### Integer

Use `nextPrompt: "integer"`. The stepper has a fixed range of **0–100** and
step size 1. The protocol has no fields for a custom range or step.

Set `nextPromptInitialValue` on the item opening this screen, as in the worked
example. Omission or null starts at zero; out-of-range initial values are clamped
to the nearest limit. The value initializes when the screen opens and does not
reset user edits on reload. Older clients that do not support this field start
at zero.

Submission appends a decimal **string**, such as `"22"`, not a JSON number.
Validate the range again on the backend.

### Location

Use `nextPrompt: "location"` and return one continuation item on entry.
When the screen opens, the client sends the entry POST while requesting location
access and acquiring a coordinate. The user continues to submit a string such as
`"59.3293,18.0686"`.

Parse two finite decimal numbers separated by a comma: latitude first,
longitude second. Validate latitude in −90…90 and longitude in −180…180.
There is no accuracy, altitude, or timestamp in the payload. If a coordinate is
unavailable—or if the entry response was empty—the client cannot submit this
step. Treat the value as client input, not as trusted evidence of presence.

### Confirmation

Use `nextPrompt: "confirm"`. On entry, return one continuation item whose
`text` describes what the user will confirm (rendered as plain text, not
Markdown). The opening item's `nextPromptTitle` sets the navigation title, and
`nextPromptMessage` is displayed above the confirmation text on iPhone, iPad,
and Apple Watch. On iOS/iPadOS, tapping **Next** prompts for Touch ID or Face ID
(with device passcode fallback) before proceeding; on watchOS, tapping **Next**
proceeds immediately.

For a menu item `restart`, the entry request is `["restart"]`. Return a
confirmation description without performing the action. Only the next state,
`["restart", "confirmed"]`, represents confirmation. The `"confirmed"` value
is significant: do not drop it or substitute the continuation item's ID.
(Pre-2.3 clients sent an empty string `""` instead of `"confirmed"`.)

### Multiple choice

Use `nextPrompt: "multiChoice"`. The entry POST returns selectable items.
At least one must be selected before Next is available.

The client sorts the **raw** selected IDs, percent-encodes each ID, then joins
them with `&` into **one state string**. Ampersands inside an ID become `%26`;
literal percent signs become `%25`. A literal `+` remains a plus.

For a menu item `features`, selecting IDs `a&b` and `c+d` produces:

```json
["features", "a%26b&c+d"]
```

On the backend, split on literal `&` **before** percent-decoding each component,
and decode exactly once. Use URI percent-decoding, not form decoding: Python's
`urllib.parse.unquote` preserves `+`, while `unquote_plus` changes it to a space.
The [sample backend](../examples/backend.py) includes a decoder.

The **first item in the original options array** controls the next screen,
regardless of which options were selected. Its ID is not separately added to
state. Give all options the same continuation fields for clarity, or set them
on the first item; omit `nextPrompt` to finish at a result. Keep the first
option's role stable if you reorder the response.

### Result

Omitting or setting `nextPrompt` to null opens a result screen, which makes
one more POST with the current state. Perform the intended action at this
request, then return one item with the result in `text`.

For a root menu item `status` with no `nextPrompt`, selecting it sends
`["status"]`; the returned first item's text is the displayed status.
Returning `nextPrompt` in that result response does not resume navigation.
When the same final state is invoked via PowerWrist's **Run Prompt Flow**
Shortcuts action, all returned items' `text` values are joined with `\n`—so
returning a single result item keeps interactive and Shortcuts output identical.

On iPhone, iPad, and Apple Watch, the result screen renders inline Markdown in
`text` while preserving explicit newlines (`\n`), supporting `**bold**`,
`*italic*`, `` `code` ``, `~~strikethrough~~`, and `[links](https://...)`
(tappable on iOS and iPadOS). Plain text continues to work unchanged, and older
clients display the raw string safely. Keep block-level Markdown (headings,
tables, fenced code blocks) out of result text, as only inline syntax is
interpreted.

## Validation, errors, and repeated requests

Validate the history's length, allowed IDs, value formats, and authorization
before executing an action. Do not trust a submitted history because your menu
would normally have prevented it.

Use HTTP errors such as `400` for malformed state, `401`/`403` for access
failures, or `500` for a server failure. PowerWrist 2.3+ displays the HTTP
status code along with a short message extracted from JSON (`error`, `message`,
`detail`, or `error_description`) or plain-text bodies (skipping HTML pages and
falling back to the HTTP status text), but does not implement status-specific
recovery such as a login flow or a `Retry-After` countdown. A JSON error object
returned with `200` will fail prompt-array decoding.

For an expected business outcome that the user should read, return `200` and a
result item, for example “That device is currently unavailable.” Do this at a
result step; a response to a menu or input load is interpreted by that screen,
not automatically converted into a result.

Users can revisit flows or submit an action again, and a response can be lost
after your backend has committed an action. Keep intermediate requests read-only
and implement appropriate deduplication for final actions. There is no
protocol-provided idempotency key. Prefer setting a desired value over toggling
it when repeated execution would otherwise reverse the outcome.
