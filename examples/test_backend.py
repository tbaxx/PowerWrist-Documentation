"""Contract and flow checks for the reference backend, using loopback HTTP."""

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

from backend import (
    ENDPOINT,
    MAX_BODY_BYTES,
    decode_selected_ids,
    load_device_keys_file,
    make_handler,
    normalize_host,
    parse_device_keys_json,
    verify_device_signature,
)

API_KEY = "test-only-token"


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(API_KEY))
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, method="GET", body=None, headers=None, path=ENDPOINT):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=2)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = json.loads(response.read())
            return response.status, dict(response.getheaders()), payload
        finally:
            connection.close()

    def post(self, state):
        status, headers, payload = self.request(
            "POST", json.dumps(state).encode("utf-8"),
            {"X-API-Key": API_KEY, "Content-Type": "application/json"},
        )
        self.assertEqual(status, 200, payload)
        self.assertTrue(headers["Content-Type"].startswith("application/json"))
        self.assertIsInstance(payload, list)
        self.assertTrue(payload)
        for item in payload:
            self.assertIsInstance(item["id"], str)
            self.assertIsInstance(item["text"], str)
        return payload

    def test_root_menu_has_all_six_screen_types_and_a_direct_result(self):
        status, headers, items = self.request(headers={"X-API-Key": API_KEY})
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual({item.get("nextPrompt") for item in items},
                         {None, "choice", "text", "integer", "location", "confirm", "multiChoice"})
        self.assertEqual(len(items), len({item["id"] for item in items}))
        for item in items:
            self.assertIsInstance(item.get("icon"), str)
            self.assertTrue(item["icon"])
        temperature = next(item for item in items if item["id"] == "temperature")
        self.assertEqual(temperature["nextPromptInitialValue"], 21)

    def test_all_choice_and_multichoice_items_have_sf_symbols(self):
        for state in (
            ["rooms"],
            ["devices"],
            ["devices", "page:1"],
            ["devices", "sort"],
            ["features"],
        ):
            with self.subTest(state=state):
                items = self.post(state)
                for item in items:
                    self.assertIsInstance(item.get("icon"), str)
                    self.assertTrue(item["icon"])

    def test_complete_input_paths_use_values_instead_of_continuation_ids(self):
        cases = [
            ("note", "Remember milk", "Note preview: Remember milk"),
            ("temperature", "22", "Simulation: temperature set to 22."),
            ("check_in", "59.3293,18.0686", "Location preview: 59.3293, 18.0686."),
            ("restart", "confirmed", "Restart simulation complete."),
        ]
        for action, value, expected_text in cases:
            with self.subTest(action=action):
                continuation = self.post([action])
                self.assertEqual(len(continuation), 1)
                self.assertNotIn("nextPrompt", continuation[0])
                result = self.post([action, value])
                self.assertEqual(result[0]["text"], expected_text)
                status, _, _ = self.request(
                    "POST", json.dumps([action, continuation[0]["id"], value]),
                    {"X-API-Key": API_KEY, "Content-Type": "application/json"},
                )
                self.assertEqual(status, 400)

    def test_confirmation_entry_describes_action_without_claiming_completion(self):
        self.assertEqual(self.post(["restart"])[0]["text"],
                         "Simulate restarting the service?")

    def test_choice_path_and_direct_result(self):
        self.assertEqual({item["id"] for item in self.post(["rooms"])}, {"kitchen", "office"})
        self.assertEqual(self.post(["rooms", "kitchen"])[0]["text"],
                         "Kitchen: all systems ready.")
        self.assertEqual(self.post(["status"])[0]["text"], "Example service is available.")

    def test_devices_pagination_sorting_and_details(self):
        page0 = self.post(["devices"])
        self.assertEqual([item["id"] for item in page0], [
            "sort", "balcony_plug", "garage_sensor", "hallway_sensor", "page:1",
        ])
        self.assertEqual(page0[0]["text"], "Sort: Name (A–Z)")
        self.assertEqual(page0[-1]["text"], "More devices (page 2)…")

        page1 = self.post(["devices", "page:1"])
        self.assertEqual([item["id"] for item in page1], [
            "kitchen_lamp", "office_thermostat", "porch_camera",
        ])

        sort_menu = self.post(["devices", "sort"])
        self.assertEqual([item["id"] for item in sort_menu], [
            "sort:name", "sort:battery", "sort:status",
        ])
        self.assertEqual(sort_menu[0]["icon"], "checkmark.circle.fill")

        by_battery = self.post(["devices", "sort", "sort:battery"])
        self.assertEqual(by_battery[0]["text"], "Sort: Lowest battery")
        self.assertEqual([item["id"] for item in by_battery[1:-1]], [
            "garage_sensor", "porch_camera", "office_thermostat",
        ])

        by_battery_p1 = self.post(["devices", "sort", "sort:battery", "page:1"])
        self.assertEqual([item["id"] for item in by_battery_p1], [
            "hallway_sensor", "balcony_plug", "kitchen_lamp",
        ])

        # Re-sorting from page 2 resets back to page 1
        by_status = self.post(["devices", "page:1", "sort", "sort:status"])
        self.assertEqual(by_status[0]["text"], "Sort: Offline first")
        self.assertEqual([item["id"] for item in by_status[1:3]], [
            "garage_sensor", "porch_camera",
        ])

        # Active sort icon updates when re-opening Sort By
        status_menu = self.post(["devices", "sort", "sort:status", "sort"])
        self.assertEqual(status_menu[0]["icon"], "textformat.abc")
        self.assertEqual(status_menu[2]["icon"], "checkmark.circle.fill")

        # Selecting a device after sorting and paging opens Markdown details
        detail = self.post(["devices", "sort", "sort:battery", "page:1", "kitchen_lamp"])
        self.assertEqual(detail[0]["text"], "**Kitchen Lamp**\nRoom: `kitchen`\nStatus: online")
        battery_detail = self.post(["devices", "garage_sensor"])
        self.assertEqual(
            battery_detail[0]["text"],
            "**Garage Sensor**\nRoom: `garage`\nStatus: offline\nBattery: 5%",
        )

    def test_multiple_choice_with_special_ids_and_unselected_first_option(self):
        options = self.post(["features"])
        self.assertEqual(options[0]["id"], "a&b")
        self.assertNotIn("nextPrompt", options[0])
        self.assertEqual(self.post(["features", "a%26b&c+d"])[0]["text"],
                         "Selected: Feature A & B, Feature C + D.")
        self.assertEqual(self.post(["features", "plain"])[0]["text"],
                         "Selected: Plain feature.")

    def test_selection_decoding_splits_first_and_decodes_once(self):
        self.assertEqual(decode_selected_ids("a%2526b&a%26b&c+d&Hej%20%F0%9F%91%8B"),
                         ["a%26b", "a&b", "c+d", "Hej 👋"])
        for value in ("", "plain&", "plain&plain", "%", "%GG", "%FF"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    decode_selected_ids(value)

    def test_invalid_paths_types_and_values_are_rejected(self):
        invalid = [
            None, {}, [], ["unknown"], ["temperature", 22], ["temperature", True],
            ["temperature", "-1"], ["temperature", "101"], ["temperature", "21.5"],
            ["temperature", " 22"], ["temperature", "٢٢"], ["temperature", "22", "extra"],
            ["rooms", "bedroom"], ["restart", ""], ["restart", "yes"], ["note", ""], ["note", "   "],
            ["note", "x" * 501], ["check_in", "NaN,0"], ["check_in", "0,inf"],
            ["check_in", "91,0"], ["check_in", "0,-181"], ["check_in", "0,0,0"],
            ["features", "unknown"], ["features", ""], ["features", "plain&plain"],
            ["devices", "page:0"], ["devices", "unknown"], ["devices", "sort", "bad"],
            ["devices", "sort", "sort:unknown"], ["devices", "garage_sensor", "extra"],
        ]
        for state in invalid:
            with self.subTest(state=state):
                status, _, _ = self.request(
                    "POST", json.dumps(state),
                    {"X-API-Key": API_KEY, "Content-Type": "application/json"},
                )
                self.assertEqual(status, 400)

    def test_integer_and_coordinate_boundaries(self):
        for value in ("0", "100"):
            self.post(["temperature", value])
        for value in ("-90,-180", "90,180", "0,0"):
            self.post(["check_in", value])

    def test_missing_and_wrong_authentication_fail_on_both_methods(self):
        for method in ("GET", "POST"):
            for headers in ({}, {"X-API-Key": "wrong"}):
                with self.subTest(method=method, headers=headers):
                    self.assertEqual(self.request(method, headers=headers)[0], 401)

    def test_header_names_are_case_insensitive(self):
        self.assertEqual(self.request(headers={"x-api-key": API_KEY})[0], 200)

    def test_invalid_json_and_content_type(self):
        self.assertEqual(self.request("POST", b"not json",
                         {"X-API-Key": API_KEY, "Content-Type": "application/json"})[0], 400)
        self.assertEqual(self.request("POST", b"[]", {"X-API-Key": API_KEY})[0], 415)

    def test_body_limit_and_invalid_length(self):
        headers = {"X-API-Key": API_KEY, "Content-Type": "application/json"}
        self.assertEqual(self.request("POST", b"x" * (MAX_BODY_BYTES + 1), headers)[0], 413)
        self.assertEqual(self.request("POST", b"", headers)[0], 413)
        self.assertEqual(self.request("POST", b"", dict(headers, **{"Content-Length": "bad"}))[0], 400)

    def test_wrong_path_is_not_a_redirect(self):
        self.assertEqual(self.request(headers={"X-API-Key": API_KEY}, path="/")[0], 404)

    def test_repeated_final_requests_are_stable_in_the_simulation(self):
        state = ["temperature", "22"]
        self.assertEqual(self.post(state), self.post(state))


try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    HAS_MLDSA65 = True
except ImportError:
    MLDSA65PrivateKey = None
    HAS_MLDSA65 = False


@unittest.skipUnless(HAS_MLDSA65, "cryptography>=50 with ML-DSA-65 support is required")
class DeviceSigningTests(unittest.TestCase):
    # Authentic vectors generated directly by Apple CryptoKit MLDSA65.PrivateKey
    # with FIPS 204 domain-separation context "PowerWrist-Request-v1".
    KEY_ID = "e6ec4bae2f6d2718"
    PUBLIC_KEY_B64 = "2pi+6CYv4NGL7TjNIO98xvLVKagi+wwXN2ZUo7T4D7oGZaRM6P31VOa6R3IL7kP+4NHk0LPfkqpkAKCnPM8E/ruQM3/UiwovA9F6pw+WoAY/6pPU1qXHcnpKER5n4RYIRWuPoz6CDOXIqIc1lkXAOvYiM/UAjtZyNRD9TGtGWjXG/NSWQLr3QlBbWin1h/B4oHmksRIx1uSU4zxMujncC3lJLesmGXgTGyAmsNFqEqR3SKi8/rvNlyGNo65wcKC9ktodKi5XfB+j43AsIn/U26bzuOlFf1dBZWbOMwBZyJBkMIy2tLQZ0ys3/PrFrHt5BBA3slKRK9//UdzGg/OMtU5edEq/hvO1VUEflwfSO70OZusnvGV82XLL0XgeX7vn3h+ZKzWIq3TIUGR8mgTguUHUlCd9FCssa55Tt3gQTEIoHH5IzuUULekHRfkUFoO7yvoFX7jfyy0Mt2va6qTWr9o88ZfQ/V0muvhyULJImuU6WFV0sFAdlOMQk3+n+mURD6VUKIWmndz2hf+9MiB13/h7jQuweKu/2O95gswT6ErQykpQ20mCAQQq9PrgALJ48TM1kXdlC5y1+s/TFKdguRRZ84fCASsy1A4ItA7WWQ0ZG0QZNvLm8AJDWJB8uxye/4DhFW3lecMI/58XWt4cKBf98bHrX6+SPbUK71AV6UY/Hvla0xPDY9lyAZfjm+yqdDFZsUMiuql6m8ThQR9RxYyakzZ1z1cEgzijksL1bsSSQOyZ145UtV4xvLuNBOTMYH6HBIEUh507JGCwX08znjRWjTciHm+UVFBX701lVFj3Ul29eNDNFR5VN5ZiF0mQ5vqyi+9UMhcOc4dCJmg/KuFokVV4368R5rwh6uz3ufYv/9pHc79KiYvj5VYar4c4uhyDBgKA8YFVyxM0tgx8BDofsNy7Eng4pgd4bJdQevqXhaMK0tYlupPMnfM8liGTlsLhj0KM+87Wufu+vetBuVP2eYAcbLbfyUD3zbKcVd5lN1zLobWZZVZaVAq/iGRFd1D5Q25uPbIzwE6yrbrw2LsDDK5Kw5OsbF/pjDwsHxhBeQa/Q3kP2YgECi78IyaBjVi1X1p/WbrbvQdJ2JfTV++P28wiJF8pmjaj83nHs+8VKtTcBsODj8jhG683XFdgRHo9kW8V/DwZ9cYhEb+x+CzQPTsLPpnROHLbnxzhKc2WJ7BNgJHJrVHAlDDHdTnaFBrWbK/ct9aDURoOKWhAlRmKoh+D0WeSP4/SaD4Rwt4W48OGizTem+suE7MG9IioGhIJFD9CFjPSIkr9UWnnXt+OA0xSozUO/VE2qbIUTZmwB9fPlQXegJIAw8lLsa24hrjq+zorH6wGs/H52vBQkW2O9rG7Hik04oL1AxWeZLghXL8ggACByi10vc5eWD+F76gD36gfTjaDa2gP8yg7nHEiBqk8TZkYovjgU4g3IEPEQmRg5zKrEa4z0t7Ej5oapXKi9Q3VSALpQH9zgJMQMR5xmhEgaEJQdscipyeXkWalKgeVoasITTIaRwHT6pfzjkOUw4xKn7PCAGHwHGRE20VmjDEA1dIDihrcT5kq6YbwBY5RPSOz8O941paOR0zfEgHWNNe/WhpS0oPAhh5Cbsq8Mcd5WJzltqsYV56/qO2x0awP6E/xdAss2Inia8ZhoYB51wJsZfS80+22IQSwegliL+EavoUSk/9bdeyhg2zDA/IjvKzh3QQIPE+J1TfttZBLf5ixTpgEWKk7xlVSQBVi5/QZhFKdSK7Md9vZbgShwV7YJRZTMU4FkmQITWVm8fWaBQKVD7CKFOU2+5BJk+J+fxzVDrDXLA2ZKdzCbFuIjMjUIy7EFcwcFQSq3TZVedtxTXmlymXm0ST4PuXagp01Ukpy6ws6azzNXbWt33gk+4YIKfwRvLchEd0RK0PnKFrGu6pUeFm49O4wXnbI4QafY5Fd+qUuYHwXkOIz2l8fE6F0NFQ/7ipEFWXD+Wb1fy4yQh+nBtt2NYOdtJ4f12nAASGmXkI7eG3ugIfyKIj0/TCXTRZAzE3KLQ6b7Xa0rYXtS1hpVh56HBY+u1VR9Qsa1AvipnHUz0P40+4Lxj+jLEC1ZP0FbrJylFwizkwEISOQo5ZrkSe+y8yCsAzm7Xb5Z7a90qe1unU75tuf9QmWD7vMa7uv3sWFHTv1WZSYyXobGXl6ZMwdWOO3xefkW91e2cRBwoKUpg7gdOrbuUlt11t26hzFQwWMz2xVkmgUrg1uH0pkyHytd3uee4aApfZ2n1hYSE25+rnmzje/74pwqsGGTL4oXZS9H/g+T+KO2qEEy/NLA1+LqpeCarvUvu1TF7SjuzKchrQ2FYn5v/S9L0zMUnmN0AYCqgmL+tYrKjpH0xBj3liXxE/zNKWxHvjvztohw52zPQEn9RvLtoNEyClE6Befd0SX0o4vbhj2BA7waDg69DCufU1E4HoexJgMmH7OFxH/JrWm4bncM5GhePavXz2FdkYjiBpnHdkQTQ9y43Oqtz1TqOmLXXGsT0PkiXnkyavLRee7Pau8Ouvy1/DcV5xN0hPT0z7XgzsXBhnKe2cg2NdFYg9vT5ue7n/V3DbK7RnKgCQtfu616cI="
    HOST = "api.example.com"
    TIMESTAMP = 1765440000
    NONCE = "550e8400-e29b-41d4-a716-446655440000"
    GET_SIG = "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"
    POST_SIG = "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"

    def test_verifies_apple_cryptokit_get_and_post_signatures(self):
        alias_id = "0123456789abcdef"
        keys = parse_device_keys_json(
            json.dumps({self.KEY_ID: self.PUBLIC_KEY_B64, alias_id: self.PUBLIC_KEY_B64})
        )
        get_headers = {
            "Host": "API.Example.COM:443",
            "X-PowerWrist-Key-Id": self.KEY_ID,
            "X-PowerWrist-Timestamp": str(self.TIMESTAMP),
            "X-PowerWrist-Nonce": self.NONCE,
            "X-PowerWrist-Signature": self.GET_SIG,
        }
        self.assertTrue(
            verify_device_signature(keys, "GET", get_headers, b"", now=self.TIMESTAMP)
        )
        self.assertTrue(
            verify_device_signature(keys, "GET", get_headers, b"", now=self.TIMESTAMP + 15)
        )
        self.assertFalse(
            verify_device_signature(keys, "GET", get_headers, b"", now=self.TIMESTAMP + 16)
        )
        self.assertFalse(
            verify_device_signature(keys, "GET", get_headers, b"", now=self.TIMESTAMP - 16)
        )
        # Wrong host or missing host is rejected
        self.assertFalse(
            verify_device_signature(
                keys, "GET", dict(get_headers, Host="other.example.com"), b"", now=self.TIMESTAMP
            )
        )
        no_host = {k: v for k, v in get_headers.items() if k != "Host"}
        self.assertFalse(
            verify_device_signature(keys, "GET", no_host, b"", now=self.TIMESTAMP)
        )
        # Key ID substitution is rejected even when both key IDs share the same public key
        self.assertFalse(
            verify_device_signature(
                keys,
                "GET",
                dict(get_headers, **{"X-PowerWrist-Key-Id": alias_id}),
                b"",
                now=self.TIMESTAMP,
            )
        )
        # Explicit expected_host pins verification regardless of incoming Host header
        self.assertTrue(
            verify_device_signature(
                keys,
                "GET",
                dict(get_headers, Host="spoofed.example"),
                b"",
                expected_host="API.Example.COM:443",
                now=self.TIMESTAMP,
            )
        )
        self.assertFalse(
            verify_device_signature(
                keys,
                "GET",
                get_headers,
                b"",
                expected_host="other.example.com",
                now=self.TIMESTAMP,
            )
        )
        self.assertFalse(
            verify_device_signature(
                keys,
                "GET",
                get_headers,
                b"",
                expected_host="https://api.example.com/path",
                now=self.TIMESTAMP,
            )
        )

        post_headers = dict(get_headers, **{"X-PowerWrist-Signature": self.POST_SIG})
        self.assertTrue(
            verify_device_signature(keys, "POST", post_headers, b'["status"]', now=self.TIMESTAMP)
        )
        self.assertFalse(
            verify_device_signature(keys, "POST", post_headers, b'["rooms"]', now=self.TIMESTAMP)
        )

    def test_rejects_signature_created_without_required_context(self):
        import base64
        import hashlib

        priv = MLDSA65PrivateKey.generate()
        raw_pub = priv.public_key().public_bytes_raw()
        key_id = hashlib.sha256(raw_pub).hexdigest()[:16]
        keys = parse_device_keys_json(
            json.dumps({key_id: base64.b64encode(raw_pub).decode("ascii")})
        )
        empty_hash = hashlib.sha256(b"").hexdigest()
        canonical = f"GET\n{self.HOST}\n{key_id}\n{self.TIMESTAMP}\n{self.NONCE}\n{empty_hash}".encode("utf-8")

        sig_no_ctx = priv.sign(canonical)
        headers = {
            "Host": self.HOST,
            "X-PowerWrist-Key-Id": key_id,
            "X-PowerWrist-Timestamp": str(self.TIMESTAMP),
            "X-PowerWrist-Nonce": self.NONCE,
            "X-PowerWrist-Signature": base64.b64encode(sig_no_ctx).decode("ascii"),
        }
        self.assertFalse(verify_device_signature(keys, "GET", headers, b"", now=self.TIMESTAMP))

        sig_with_ctx = priv.sign(canonical, context=b"PowerWrist-Request-v1")
        headers["X-PowerWrist-Signature"] = base64.b64encode(sig_with_ctx).decode("ascii")
        self.assertTrue(verify_device_signature(keys, "GET", headers, b"", now=self.TIMESTAMP))

    def test_loads_and_validates_device_keys_json_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            keys_file = Path(tmpdir) / "device-keys.json"
            keys_file.write_text(json.dumps({self.KEY_ID: self.PUBLIC_KEY_B64}), encoding="utf-8")
            loaded = load_device_keys_file(keys_file)
            self.assertEqual(loaded, {self.KEY_ID: self.PUBLIC_KEY_B64})

            bad_file = Path(tmpdir) / "bad.json"
            bad_file.write_text(json.dumps({self.KEY_ID: "not-a-valid-key"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_device_keys_file(bad_file)

    def test_normalize_host_edge_cases(self):
        self.assertEqual(normalize_host("API.Example.COM"), "api.example.com")
        self.assertEqual(normalize_host("api.example.com:443"), "api.example.com")
        self.assertEqual(normalize_host("127.0.0.1:80"), "127.0.0.1")
        self.assertEqual(normalize_host("127.0.0.1:8080"), "127.0.0.1:8080")
        self.assertEqual(normalize_host("[2001:DB8::1]:443"), "[2001:db8::1]")
        self.assertEqual(normalize_host("[2001:DB8::1]:8443"), "[2001:db8::1]:8443")
        for invalid in (
            None,
            "",
            "   ",
            "https://api.example.com",
            "api.example.com/powerwrist",
            "api.example.com:0",
            "api.example.com:70000",
            "api.example.com:abc",
            ":443",
            "[]:443",
            "::1",
        ):
            self.assertIsNone(normalize_host(invalid))

    def test_handler_enforces_device_signatures_when_configured(self):
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(
                "",
                device_keys={self.KEY_ID: self.PUBLIC_KEY_B64},
                expected_host=self.HOST,
                max_skew_seconds=10**10,
            ),
        )
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            conn = http.client.HTTPConnection(*server.server_address, timeout=2)
            try:
                conn.request("GET", ENDPOINT)
                self.assertEqual(conn.getresponse().status, 401)
            finally:
                conn.close()

            conn = http.client.HTTPConnection(*server.server_address, timeout=2)
            try:
                conn.request(
                    "GET",
                    ENDPOINT,
                    headers={
                        "X-PowerWrist-Key-Id": self.KEY_ID,
                        "X-PowerWrist-Timestamp": str(self.TIMESTAMP),
                        "X-PowerWrist-Nonce": self.NONCE,
                        "X-PowerWrist-Signature": self.GET_SIG,
                    },
                )
                self.assertEqual(conn.getresponse().status, 200)
            finally:
                conn.close()

            conn = http.client.HTTPConnection(*server.server_address, timeout=2)
            try:
                conn.request(
                    "POST",
                    ENDPOINT,
                    body=b'["status"]',
                    headers={
                        "Content-Type": "application/json",
                        "X-PowerWrist-Key-Id": self.KEY_ID,
                        "X-PowerWrist-Timestamp": str(self.TIMESTAMP),
                        "X-PowerWrist-Nonce": self.NONCE,
                        "X-PowerWrist-Signature": self.POST_SIG,
                    },
                )
                self.assertEqual(conn.getresponse().status, 200)
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        # Without expected_host, the handler verifies against the incoming Host header.
        fallback_server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(
                "",
                device_keys={self.KEY_ID: self.PUBLIC_KEY_B64},
                max_skew_seconds=10**10,
            ),
        )
        fallback_thread = threading.Thread(
            target=fallback_server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        fallback_thread.start()
        try:
            # Signature for api.example.com must fail against 127.0.0.1:<port> Host header
            conn = http.client.HTTPConnection(*fallback_server.server_address, timeout=2)
            try:
                conn.request(
                    "GET",
                    ENDPOINT,
                    headers={
                        "X-PowerWrist-Key-Id": self.KEY_ID,
                        "X-PowerWrist-Timestamp": str(self.TIMESTAMP),
                        "X-PowerWrist-Nonce": self.NONCE,
                        "X-PowerWrist-Signature": self.GET_SIG,
                    },
                )
                self.assertEqual(conn.getresponse().status, 401)
            finally:
                conn.close()

            # Matching Host header succeeds
            conn = http.client.HTTPConnection(*fallback_server.server_address, timeout=2)
            try:
                conn.request(
                    "GET",
                    ENDPOINT,
                    headers={
                        "Host": self.HOST,
                        "X-PowerWrist-Key-Id": self.KEY_ID,
                        "X-PowerWrist-Timestamp": str(self.TIMESTAMP),
                        "X-PowerWrist-Nonce": self.NONCE,
                        "X-PowerWrist-Signature": self.GET_SIG,
                    },
                )
                self.assertEqual(conn.getresponse().status, 200)
            finally:
                conn.close()
        finally:
            fallback_server.shutdown()
            fallback_server.server_close()
            fallback_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
