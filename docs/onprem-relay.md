# On-prem relay architecture (no VPN, no open ports)

[Back to the guide](../README.md)

Controlling private LAN devices or self-hosted services from Apple Watch
introduces two practical constraints:

- **No VPN on Apple Watch over cellular:** watchOS does not support
  general-purpose VPN clients on LTE/5G, so PowerWrist cannot tunnel directly
  into a private network.
- **No inbound ports on-prem:** exposing home or internal services via port
  forwarding increases attack surface and often fails behind CGNAT or
  restrictive firewalls.

You can solve both by pairing a **public serverless HTTPS relay** with an
**outbound-only on-premises worker**. PowerWrist talks over standard HTTPS to a
public cloud endpoint from anywhere, while your on-prem worker initiates *all*
connections outward from behind your firewall—turning an asynchronous request
queue and an ephemeral response store into a synchronous HTTP request/response
bridge.

## Architecture overview

The pattern needs four generic building blocks (shown below with AWS as a
concrete reference stack):

| Role | Responsibility | Concrete AWS stack |
| --- | --- | --- |
| **Public HTTPS endpoint & relay function** | Terminates TLS 1.3+, authenticates requests, serves `GET` directly, and bridges `POST` requests | API Gateway + Lambda |
| **FIFO request queue** | Buffers `{guid, request}` jobs until the on-prem worker picks them up | SQS FIFO (e.g. `powerwrist-requests.fifo`) |
| **Ephemeral response store** | Holds transient `{guid, response}` objects keyed by request UUID | S3 bucket (e.g. `powerwrist-responses`) |
| **Outbound-only on-prem worker** | Long-polls the queue outbound, runs private LAN actions, and writes responses back | Non-root container on a LAN host |

```mermaid
flowchart TB
    subgraph CLIENT["Client (Wi-Fi or Apple Watch Cellular — no VPN)"]
        APP(["PowerWrist App<br/>iPhone & Apple Watch<br/>HTTPS TLS 1.3 · Optional E2E Encryption"])
    end

    subgraph CLOUD["Public Cloud Relay (Zero Plaintext When Encrypted)"]
        EDGE{{"Public HTTPS Endpoint<br/>(e.g. API Gateway)<br/>Auth Header Validation"}}
        RELAY["Relay Function<br/>(e.g. Lambda)<br/>GET: Root Menu · POST: Bridge"]
        CLEANUP["Cleanup Function<br/>Async Object Delete"]
        QUEUE[/"FIFO Request Queue<br/>(e.g. SQS FIFO)"/]
        STORE[("Ephemeral Response Store<br/>(e.g. S3 Bucket)<br/>Keyed by UUIDv4 guid")]
    end

    FW["On-Prem Firewall / NAT<br/>Inbound Blocked (Zero Open Ports)<br/>Outbound Only"]

    subgraph ONPREM["Private LAN / Home Network"]
        WORKER[["Outbound On-Prem Worker<br/>Non-root Container"]]
        LAN["Private LAN Services & Devices<br/>Unreachable from Public Internet"]
    end

    APP -->|"1. HTTPS GET / or POST /"| EDGE
    EDGE -->|"2. Invoke"| RELAY
    RELAY -->|"3. POST: Enqueue {guid, request}"| QUEUE
    RELAY -.->|"7. Poll every ~0.25s for Key = guid"| STORE
    RELAY -->|"8. Async delete"| CLEANUP
    CLEANUP -.->|"Delete temp object"| STORE

    QUEUE ~~~ FW
    STORE ~~~ FW
    FW ~~~ WORKER

    RELAY -->|"9a. JSON prompt array"| EDGE
    EDGE -->|"9b. HTTP 200"| APP

    WORKER ==>|"4. Outbound long-poll (e.g. 20s)<br/>Receive & acknowledge message"| FW
    FW ==> QUEUE
    WORKER -->|"5. Local LAN request"| LAN
    WORKER ==>|"6. Outbound PutObject (guid)"| FW
    FW ==> STORE
```

## Request lifecycle

1. **Fast path on `GET`:** The relay function returns the root menu immediately
   without touching the queue, response store, or on-prem worker. This keeps the
   initial screen instant even if the LAN worker is busy.
2. **Enqueue on `POST`:** The relay validates that the root flow ID is allowed,
   generates a UUIDv4 `guid`, and enqueues `{"guid": guid, "request": state}`
   onto the FIFO queue (using `guid` for both message group ID and deduplication
   ID so independent requests never block one another).
3. **Outbound pickup:** Inside your private network, the worker maintains a
   continuous outbound long-poll against the queue (for example,
   `WaitTimeSeconds=20` with SQS). Because the connection is already open, pickup
   happens in milliseconds—no cron polling interval, and no inbound ports.
4. **Local execution & upload:** The worker deletes the queue message, validates
   the full `state`, calls the private LAN service, and writes
   `{"guid": guid, "response": prompts}` to the ephemeral response store under
   key `guid`.
5. **Synchronous return & cleanup:** Meanwhile, the relay polls the response
   store at a short interval (for example, every `0.25s`) until `guid` appears,
   reads the response, triggers asynchronous deletion of the temporary object,
   and returns HTTP `200` with the JSON prompt array to PowerWrist.

## Keeping the cloud relay blind (zero plaintext)

When you pair this architecture with PowerWrist's [optional field
encryption](encryption.md) and [backend-encrypted choice
IDs](patterns.md#backend-encrypted-choice-ids), the cloud relay never sees user
data or holds the AES key:

- **Pre-encrypt the static root menu** stored in the relay function so `GET`
  returns ciphertext for `text`, `nextPromptTitle`, and `nextPromptMessage`
  while keeping only opaque root IDs (like `"1"`, `"2"`) unencrypted.
- **Encrypt every response item and choice ID** inside the on-prem worker using
  fresh random IVs.
- **Set `encryptText`** on text input prompts so entered text arrives in the
  queue already encrypted.

API Gateway, Lambda, SQS, and S3 only relay opaque ciphertext and UUIDs. Keep in
mind that AES-CBC is unauthenticated, so the public edge must still enforce
TLS 1.3 and HTTP authentication, and the on-prem worker must strictly validate
decrypted tokens.

## Practical design considerations

### Stay inside PowerWrist's 10-second timeout

PowerWrist enforces a **10-second HTTP request timeout**. Budget every hop:

- Keep the relay's polling loop bounded (for example, stop after 8–9 seconds and
  return HTTP `504` rather than letting the function hang).
- Use a short poll interval (`0.2s–0.25s`) on the response store so finished
  responses return immediately.
- Use long-polling on the worker (`WaitTimeSeconds=20`) so queued requests are
  delivered as soon as they arrive.
- Set tight timeouts on downstream LAN calls inside the worker.

### Clean up ephemeral responses reliably

Async cleanup removes temporary objects immediately after the relay reads them,
but a crashed invocation or timed-out client can still leave an object behind.
Add a **storage lifecycle expiration rule** (for example, expire objects after 1
day) on the response bucket as an automatic safety net.

### Scope permissions and isolate the worker

- **Public edge auth:** validate your configured authentication header (such as
  `X-API-Key` or `Authorization`) and/or verify [per-device ML-DSA-65 request
  signatures](device-signing.md) at the public edge on **both** `GET` and `POST`
  so unauthenticated callers cannot enqueue jobs.
- **Least-privilege IAM:** grant the relay function only `sqs:SendMessage` on
  the request queue, `s3:GetObject` on the response bucket, and invoke
  permission on the cleanup function. Grant the on-prem worker only
  `sqs:ReceiveMessage`/`sqs:DeleteMessage` and `s3:PutObject` (plus any secrets
  store read access it needs).
- **Non-root container:** run the on-prem worker as a non-root user with no
  publicly exposed ports.

### Acknowledge timing and idempotency

Deleting the queue message **before** processing prevents a crash or timeout
from re-running a non-idempotent LAN action automatically, at the cost of
dropping that single attempt if the worker dies mid-request (the user simply
retries on the watch). Regardless of when you delete the message, design final
actions to be idempotent or deduplicated—see
[Validation, errors, and repeated requests](protocol.md#validation-errors-and-repeated-requests).
