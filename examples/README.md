# Example backend

[Back to the guide](../README.md)

[backend.py](backend.py) is a Python 3.10+ reference backend that runs with the
standard library alone for static-header authentication, and uses the optional
`cryptography>=50` package (with FIPS 204 ML-DSA-65 support) when device request
signing is enabled. It demonstrates all six prompt types, a direct result, a
continuation response before input, pagination and in-list sorting, header
authentication, device signature verification, and state validation.
All actions are simulations; it does not persist notes, change devices, or
restart services.

## Run locally

From the repository root:

```sh
export POWERWRIST_API_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
python3 examples/backend.py
```

The endpoint is `http://127.0.0.1:8080/powerwrist`. Keep that terminal open.
In another terminal, set `POWERWRIST_API_KEY` to the same generated value, then
try these requests:

```sh
curl --fail-with-body http://127.0.0.1:8080/powerwrist \
  -H "X-API-Key: $POWERWRIST_API_KEY"

curl --fail-with-body http://127.0.0.1:8080/powerwrist \
  -H "X-API-Key: $POWERWRIST_API_KEY" \
  -H 'Content-Type: application/json' \
  --data '["temperature"]'

curl --fail-with-body http://127.0.0.1:8080/powerwrist \
  -H "X-API-Key: $POWERWRIST_API_KEY" \
  -H 'Content-Type: application/json' \
  --data '["temperature","22"]'
```

The second response is the continuation item. The third response displays
`Simulation: temperature set to 22.`.

## Connect PowerWrist

Make the service reachable through an HTTPS endpoint with a certificate trusted
by your devices. Configure your reverse proxy to forward the chosen public path
to the sample's `/powerwrist` path. For device testing, enter that full HTTPS URL
in PowerWrist Settings, set header name `X-API-Key` and its value to the same
generated token, leave the encryption key empty, and save.

The server binds to loopback by default. `POWERWRIST_HOST` and
`POWERWRIST_PORT` can change the listening address and port for your development
setup. Python's built-in HTTP server is for local development; use your
production server/framework, HTTPS, and operational controls for deployment.

## Flow map

Each row shows successive POST bodies after selecting a root item.

| Menu item | Entry POST | Submission POST |
| --- | --- | --- |
| Room status | `["rooms"]` → room choices | `["rooms","kitchen"]` → result |
| Browse devices | `["devices"]` → sorted page 1 (with `sort` & `page:1`) | `["devices","sort","sort:battery","page:1","kitchen_lamp"]` → Markdown details |
| Preview a note | `["note"]` → continuation | `["note","Remember milk"]` → result |
| Set temperature | `["temperature"]` → continuation | `["temperature","22"]` → simulated result |
| Preview check-in | `["check_in"]` → continuation | `["check_in","59.3293,18.0686"]` → result |
| Preview restart | `["restart"]` → confirmation text | `["restart","confirmed"]` → simulated result |
| Choose features | `["features"]` → options | `["features","a%26b&c+d"]` → result |
| Service status | `["status"]` → result | No further request |

The first feature option is `a&b`. Even selecting only `plain` uses that first
option's continuation, while submitting `["features","plain"]`. The first option's
ID is never inserted into state unless it is part of the encoded selection.

## Adapt the example

Replace the simulated final results in `process_state` with your own authorized
operations. Keep entry requests read-only. Add durable action deduplication
where a repeated submission could cause an unwanted second action. The sample's
single API key authenticates one integration; it is not a multi-user
authorization model. You can also save the `{key_id: public_key}` JSON map
exported from PowerWrist's **Settings → Device Request Signing** to a file and
set `POWERWRIST_DEVICE_KEYS_FILE` to its path to verify per-device FIPS 204
ML-DSA-65 request signatures (alone or alongside `POWERWRIST_API_KEY`; requires
`cryptography>=50`), and optionally set `POWERWRIST_EXPECTED_HOST` to pin the
expected `host[:port]` authority when running behind a reverse proxy.
See [device request signing](../docs/device-signing.md).

The sample limits request bodies to 16 KiB. Notes must be nonblank and at most
500 characters after trimming surrounding whitespace. Those are example
validation choices, not PowerWrist protocol limits. The basic backend does not
implement field encryption. Optional encryption helpers live in
[encryption.py](encryption.py), with setup and compatibility details in the
[encryption guide](../docs/encryption.md).

## Run checks

```sh
python3 -m unittest discover -s examples -p 'test_*.py' -v
```

The checks exercise the sample's HTTP contract and complete state paths without
contacting any external service. Optional encryption checks (`pycryptodome`) and
ML-DSA-65 device signing checks (`cryptography>=50`) run when those dependencies
are installed; otherwise they are reported as skipped.
