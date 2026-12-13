"""Small, read-only PowerWrist reference backend.

Runs with the Python standard library alone for static-header authentication,
and uses ``cryptography>=50`` (FIPS 204 ML-DSA-65) when device request signing
is enabled via ``POWERWRIST_DEVICE_KEYS_FILE``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

ENDPOINT = "/powerwrist"
MAX_BODY_BYTES = 16_384
DEFAULT_MAX_SKEW_SECONDS = 15
TIMESTAMP_RE = re.compile(r"^\d{1,16}$")

MLDSA65_PUBLIC_KEY_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309
SIGNATURE_CONTEXT = b"PowerWrist-Request-v1"
ROOMS = (
    ("kitchen", "Kitchen", "fork.knife"),
    ("office", "Office", "desktopcomputer"),
)
ROOMS_BY_ID = {room_id: label for room_id, label, _icon in ROOMS}
FEATURES = {"a&b": "Feature A & B", "c+d": "Feature C + D", "plain": "Plain feature"}
FEATURE_ICONS = {"a&b": "a.circle", "c+d": "c.circle", "plain": "star.circle"}
DEVICES_PAGE_SIZE = 3
PAGE_TOKEN_RE = re.compile(r"^page:([1-9]\d*)$")
DEFAULT_DEVICE_SORT = "name"
DEVICE_SORT_OPTIONS = (
    ("name", "Name (A–Z)", "Name (A–Z)", "textformat.abc"),
    ("battery", "Lowest battery", "Battery (Lowest)", "battery.25"),
    ("status", "Offline first", "Status (Offline first)", "exclamationmark.triangle"),
)
DEVICE_SORT_BY_KEY = {
    key: (short_label, menu_label, icon)
    for key, short_label, menu_label, icon in DEVICE_SORT_OPTIONS
}
DEVICES = (
    {"id": "hallway_sensor", "name": "Hallway Sensor", "room": "hallway", "status": "online", "battery": 84},
    {"id": "kitchen_lamp", "name": "Kitchen Lamp", "room": "kitchen", "status": "online", "battery": None},
    {"id": "porch_camera", "name": "Porch Camera", "room": "porch", "status": "offline", "battery": 12},
    {"id": "office_thermostat", "name": "Office Thermostat", "room": "office", "status": "online", "battery": 45},
    {"id": "garage_sensor", "name": "Garage Sensor", "room": "garage", "status": "offline", "battery": 5},
    {"id": "balcony_plug", "name": "Balcony Plug", "room": "balcony", "status": "online", "battery": None},
)
DEVICES_BY_ID = {device["id"]: device for device in DEVICES}


def result(item_id: str, text: str) -> list[dict]:
    return [{"id": item_id, "text": text}]


def menu() -> list[dict]:
    return [
        {"id": "rooms", "text": "Room status", "icon": "house.fill",
         "nextPrompt": "choice", "nextPromptTitle": "Choose a room"},
        {"id": "devices", "text": "Browse devices", "icon": "list.bullet",
         "nextPrompt": "choice", "nextPromptTitle": "Devices"},
        {"id": "note", "text": "Preview a note", "icon": "note.text",
         "nextPrompt": "text", "nextPromptTitle": "Note",
         "nextPromptMessage": "Enter a short note.",
         "nextPromptProperties": ["requireNonEmptyText"]},
        {"id": "temperature", "text": "Set temperature", "icon": "thermometer.medium",
         "nextPrompt": "integer", "nextPromptTitle": "Temperature",
         "nextPromptMessage": "Choose a value from 0 to 100.",
         "nextPromptInitialValue": 21},
        {"id": "check_in", "text": "Preview check-in", "icon": "location.fill",
         "nextPrompt": "location", "nextPromptTitle": "Check-in",
         "nextPromptMessage": "Confirm your location."},
        {"id": "restart", "text": "Preview restart", "icon": "arrow.clockwise",
         "nextPrompt": "confirm", "nextPromptTitle": "Restart?",
         "nextPromptMessage": "This is a simulation."},
        {"id": "features", "text": "Choose features", "icon": "checklist",
         "nextPrompt": "multiChoice", "nextPromptTitle": "Features"},
        {"id": "status", "text": "Service status", "icon": "server.rack"},
    ]


def decode_selected_ids(value: str) -> list[str]:
    """Split before URI decoding; preserve literal plus signs and decode once."""
    if not value or re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise ValueError("Invalid selection encoding")
    selected = [unquote(part, encoding="utf-8", errors="strict")
                for part in value.split("&")]
    if any(not item for item in selected) or len(set(selected)) != len(selected):
        raise ValueError("Selections must be nonempty and distinct")
    return selected


def device_sort_key(device: dict, sort_by: str):
    tiebreaker = (device["name"].lower(), device["id"])
    if sort_by == "battery":
        battery = device["battery"]
        return ((battery is None, battery if battery is not None else 0), tiebreaker)
    if sort_by == "status":
        return (0 if device["status"] == "offline" else 1, tiebreaker)
    return tiebreaker


def build_device_sort_menu(current_sort: str) -> list[dict]:
    return [
        {
            "id": f"sort:{key}",
            "text": menu_label,
            "icon": "checkmark.circle.fill" if key == current_sort else icon,
            "nextPrompt": "choice",
            "nextPromptTitle": "Devices",
        }
        for key, _short_label, menu_label, icon in DEVICE_SORT_OPTIONS
    ]


def build_devices_page(page: int, sort_by: str) -> list[dict]:
    ordered = sorted(DEVICES, key=lambda device: device_sort_key(device, sort_by))
    start = page * DEVICES_PAGE_SIZE
    end = start + DEVICES_PAGE_SIZE
    page_items = ordered[start:end]

    prompts: list[dict] = []
    if page == 0 and page_items:
        short_label = DEVICE_SORT_BY_KEY[sort_by][0]
        prompts.append({
            "id": "sort",
            "text": f"Sort: {short_label}",
            "icon": "arrow.up.arrow.down",
            "nextPrompt": "choice",
            "nextPromptTitle": "Sort By",
            "nextPromptMessage": "Choose sort order",
        })

    for device in page_items:
        metadata = []
        if device["battery"] is not None:
            metadata.append(f'{device["battery"]}%')
        metadata.append(device["status"])
        prompts.append({
            "id": device["id"],
            "text": f'{device["name"]} [{" · ".join(metadata)}]',
            "icon": "exclamationmark.triangle" if device["status"] == "offline" else "checkmark.circle.fill",
            "nextPromptTitle": device["name"],
        })

    if end < len(ordered):
        next_page = page + 1
        prompts.append({
            "id": f"page:{next_page}",
            "text": f"More devices (page {next_page + 1})…",
            "icon": "ellipsis.circle",
            "nextPrompt": "choice",
            "nextPromptTitle": f"Devices (Page {next_page + 1})",
        })

    return prompts


def process_devices_state(tail: list[str]) -> list[dict]:
    page = 0
    sort_by = DEFAULT_DEVICE_SORT
    while tail:
        page_match = PAGE_TOKEN_RE.match(tail[0])
        if page_match:
            page = int(page_match.group(1))
            tail = tail[1:]
            continue
        if tail[0] == "sort":
            if len(tail) == 1:
                return build_device_sort_menu(sort_by)
            if tail[1].startswith("sort:") and tail[1][5:] in DEVICE_SORT_BY_KEY:
                sort_by = tail[1][5:]
                page = 0
                tail = tail[2:]
                continue
        break

    if not tail:
        return build_devices_page(page, sort_by)
    if len(tail) == 1 and tail[0] in DEVICES_BY_ID:
        device = DEVICES_BY_ID[tail[0]]
        lines = [
            f'**{device["name"]}**',
            f'Room: `{device["room"]}`',
            f'Status: {device["status"]}',
        ]
        if device["battery"] is not None:
            lines.append(f'Battery: {device["battery"]}%')
        return result("device_result", "\n".join(lines))
    raise ValueError("Invalid devices state")


def process_state(state: object) -> list[dict]:
    """Validate the entire path. No requests in this sample change external data."""
    if (not isinstance(state, list) or not state
            or not all(isinstance(item, str) for item in state)):
        raise ValueError("State must be a nonempty array of strings")

    if state[0] == "devices":
        return process_devices_state(state[1:])

    if state == ["status"]:
        return result("status_result", "Example service is available.")

    if len(state) == 1:
        action = state[0]
        if action == "rooms":
            return [
                {"id": room_id, "text": label, "icon": icon}
                for room_id, label, icon in ROOMS
            ]
        if action == "features":
            # The original first option controls navigation after any selection.
            # No option has nextPrompt, so submission opens the result screen.
            return [
                {"id": item_id, "text": text, "icon": FEATURE_ICONS[item_id]}
                for item_id, text in FEATURES.items()
            ]
        if action in {"note", "temperature", "check_in"}:
            return result("submit_" + action, "Continue")
        if action == "restart":
            return result("confirm_restart", "Simulate restarting the service?")
        raise ValueError("Unknown action")

    if len(state) != 2:
        raise ValueError("Unexpected state length")
    action, value = state

    if action == "rooms" and value in ROOMS_BY_ID:
        return result("room_result", f"{ROOMS_BY_ID[value]}: all systems ready.")
    if action == "note" and 1 <= len(value.strip()) <= 500:
        return result("note_result", f"Note preview: {value}")
    if action == "temperature" and re.fullmatch(r"(?:0|[1-9][0-9]?|100)", value):
        # In a real integration, authorize and set the desired value here.
        return result("temperature_result", f"Simulation: temperature set to {value}.")
    if action == "restart" and value == "confirmed":
        # A real non-idempotent action needs durable deduplication here.
        return result("restart_result", "Restart simulation complete.")
    if action == "check_in":
        try:
            latitude, longitude = map(float, value.split(","))
        except ValueError:
            raise ValueError("Expected latitude,longitude") from None
        if (math.isfinite(latitude) and math.isfinite(longitude)
                and -90 <= latitude <= 90 and -180 <= longitude <= 180):
            return result("location_result", f"Location preview: {latitude:.4f}, {longitude:.4f}.")
        raise ValueError("Invalid coordinates")
    if action == "features":
        selected = decode_selected_ids(value)
        if all(item in FEATURES for item in selected):
            names = ", ".join(FEATURES[item] for item in selected)
            return result("features_result", f"Selected: {names}.")
    raise ValueError("Invalid state or value")


def _import_mldsa65():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError as exc:
        raise RuntimeError(
            "Install cryptography>=50 (with FIPS 204 ML-DSA-65 support) to verify device signatures."
        ) from exc
    return MLDSA65PublicKey, InvalidSignature


def parse_mldsa65_public_key(encoded: str):
    """Parse a Base64-encoded raw 1,952-byte FIPS 204 ML-DSA-65 public key."""
    if not isinstance(encoded, str):
        return None
    cleaned = "".join(encoded.split())
    if not cleaned:
        return None
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except ValueError:
        return None
    if len(raw) != MLDSA65_PUBLIC_KEY_BYTES:
        return None
    MLDSA65PublicKey, _ = _import_mldsa65()
    try:
        return MLDSA65PublicKey.from_public_bytes(raw)
    except Exception:
        return None


def normalize_host(raw_host: str | None) -> str | None:
    """Normalize a host[:port] authority to lowercase, omitting default ports 80/443."""
    if not isinstance(raw_host, str):
        return None
    cleaned = raw_host.strip().lower()
    if not cleaned or any(ord(c) <= 32 or ord(c) >= 127 or c in "/?@#" for c in cleaned):
        return None
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket <= 1:
            return None
        host_part = cleaned[: end_bracket + 1]
        rest = cleaned[end_bracket + 1 :]
        if not rest:
            return host_part
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    elif ":" in cleaned:
        host_part, _, port_str = cleaned.partition(":")
        if not host_part or ":" in port_str:
            return None
    else:
        return cleaned

    if not port_str.isdigit():
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None
    if port in (80, 443):
        return host_part
    return f"{host_part}:{port}"


def verify_device_signature(
    device_keys: dict[str, object],
    method: str,
    headers,
    body_bytes: bytes,
    *,
    expected_host: str | None = None,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
    now: int | None = None,
) -> bool:
    """Verify PowerWrist X-PowerWrist-* ML-DSA-65 headers over METHOD/HOST/KEY_ID/TIMESTAMP/NONCE/SHA256(BODY)."""
    key_id = (headers.get("X-PowerWrist-Key-Id") or "").strip()
    timestamp_str = (headers.get("X-PowerWrist-Timestamp") or "").strip()
    nonce = (headers.get("X-PowerWrist-Nonce") or "").strip()
    signature_b64 = (headers.get("X-PowerWrist-Signature") or "").strip()

    if expected_host is not None and expected_host.strip():
        host = normalize_host(expected_host)
    else:
        host = normalize_host(headers.get("Host"))
    if not host:
        return False

    public_key = device_keys.get(key_id)
    if public_key is None or not TIMESTAMP_RE.match(timestamp_str):
        return False
    if not nonce or len(nonce) > 128 or not all(33 <= ord(c) <= 126 for c in nonce):
        return False
    current_time = int(time.time() if now is None else now)
    if abs(current_time - int(timestamp_str)) > max_skew_seconds:
        return False
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except ValueError:
        return False
    if len(signature) != MLDSA65_SIGNATURE_BYTES:
        return False

    _, InvalidSignature = _import_mldsa65()
    body_sha256 = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{method.upper()}\n{host}\n{key_id}\n{timestamp_str}\n{nonce}\n{body_sha256}".encode("utf-8")
    try:
        public_key.verify(signature, canonical, context=SIGNATURE_CONTEXT)
        return True
    except InvalidSignature:
        return False


def parse_device_keys_json(raw: str) -> dict[str, object]:
    data = json.loads(raw)
    if not isinstance(data, dict) or not data:
        raise ValueError("Device keys JSON must be a non-empty object")
    parsed: dict[str, object] = {}
    for key_id, encoded in data.items():
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("Device key IDs must be non-empty strings")
        public_key = parse_mldsa65_public_key(encoded)
        if public_key is None:
            raise ValueError(f"Invalid ML-DSA-65 public key for key ID {key_id!r}")
        parsed[key_id.strip()] = public_key
    return parsed


def load_device_keys_file(path: str | os.PathLike[str]) -> dict[str, str]:
    raw = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict) or not data:
        raise ValueError("POWERWRIST_DEVICE_KEYS_FILE must contain a non-empty JSON object")
    # Validate eagerly so misconfigured files fail at startup.
    parse_device_keys_json(raw)
    return data


def make_handler(
    api_key: str,
    device_keys: dict[str, str] | None = None,
    expected_host: str | None = None,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
) -> type[BaseHTTPRequestHandler]:
    if not api_key and not device_keys:
        raise ValueError("An API key or device public keys are required")
    expected_key = api_key.encode("utf-8") if api_key else None
    parsed_device_keys: dict[str, object] | None = None
    if device_keys is not None:
        parsed_device_keys = parse_device_keys_json(json.dumps(device_keys))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            # Do not log credentials, request bodies, coordinates, or user input.
            pass

        def send_json(self, status: int, payload: object):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def authorize(self, method: str, body_bytes: bytes = b"") -> bool:
            if self.path != ENDPOINT:
                self.send_json(404, {"error": "Not found"})
                return False
            if expected_key is not None:
                supplied = self.headers.get("X-API-Key", "").encode("utf-8")
                if not hmac.compare_digest(supplied, expected_key):
                    self.send_json(401, {"error": "Unauthorized"})
                    return False
            if parsed_device_keys is not None and not verify_device_signature(
                parsed_device_keys, method, self.headers, body_bytes,
                expected_host=expected_host,
                max_skew_seconds=max_skew_seconds,
            ):
                self.send_json(401, {"error": "Unauthorized"})
                return False
            return True

        def do_GET(self):
            if self.authorize("GET"):
                self.send_json(200, menu())

        def do_POST(self):
            if self.path != ENDPOINT:
                self.send_json(404, {"error": "Not found"})
                return
            if expected_key is not None:
                supplied = self.headers.get("X-API-Key", "").encode("utf-8")
                if not hmac.compare_digest(supplied, expected_key):
                    self.send_json(401, {"error": "Unauthorized"})
                    return
            media_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                self.send_json(415, {"error": "Expected application/json"})
                return
            if self.headers.get("Transfer-Encoding"):
                self.send_json(400, {"error": "Transfer-Encoding is unsupported by this example"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.send_json(400, {"error": "Invalid Content-Length"})
                return
            if not 0 < length <= MAX_BODY_BYTES:
                self.send_json(413, {"error": "Body is empty or exceeds the example limit"})
                return
            body_bytes = self.rfile.read(length)
            if parsed_device_keys is not None and not verify_device_signature(
                parsed_device_keys, "POST", self.headers, body_bytes,
                expected_host=expected_host,
                max_skew_seconds=max_skew_seconds,
            ):
                self.send_json(401, {"error": "Unauthorized"})
                return
            try:
                state = json.loads(body_bytes)
                response = process_state(state)
            except (ValueError, UnicodeError):
                self.send_json(400, {"error": "Invalid JSON state or value"})
                return
            self.send_json(200, response)

    return Handler


def main():
    api_key = os.environ.get("POWERWRIST_API_KEY", "")
    device_keys_file = os.environ.get("POWERWRIST_DEVICE_KEYS_FILE", "").strip()
    device_keys = load_device_keys_file(device_keys_file) if device_keys_file else None
    if not api_key and not device_keys:
        raise SystemExit(
            "Set POWERWRIST_API_KEY and/or POWERWRIST_DEVICE_KEYS_FILE before starting the example."
        )
    expected_host = os.environ.get("POWERWRIST_EXPECTED_HOST", "").strip() or None
    host = os.environ.get("POWERWRIST_HOST", "127.0.0.1")
    port = int(os.environ.get("POWERWRIST_PORT", "8080"))
    with ThreadingHTTPServer(
        (host, port),
        make_handler(api_key, device_keys=device_keys, expected_host=expected_host),
    ) as server:
        print(f"Example backend listening at http://{host}:{port}{ENDPOINT}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
