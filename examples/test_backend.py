"""Contract and flow checks for the reference backend, using loopback HTTP."""

import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

from backend import (
    ENDPOINT,
    MAX_BODY_BYTES,
    decode_selected_ids,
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
        temperature = next(item for item in items if item["id"] == "temperature")
        self.assertEqual(temperature["nextPromptInitialValue"], 21)

    def test_complete_input_paths_use_values_instead_of_continuation_ids(self):
        cases = [
            ("note", "Remember milk", "Note preview: Remember milk"),
            ("temperature", "22", "Simulation: temperature set to 22."),
            ("check_in", "59.3293,18.0686", "Location preview: 59.3293, 18.0686."),
            ("restart", "", "Restart simulation complete."),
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
            ["rooms", "bedroom"], ["restart", "yes"], ["note", ""], ["note", "   "],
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


class DeviceSigningTests(unittest.TestCase):
    # Authentic vectors generated directly by Apple CryptoKit P256.Signing.PrivateKey
    KEY_ID = "3080cbe6af1f9131"
    PUBLIC_KEY_B64 = (
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
        "HFRAw1zc+xfDKBjKIRccb3xko4+MmiIVpMsDZv1wQrw5BsCjEEcDYpCYGG4OR9v/vsG7q1nScJiN38JI7sgQgg=="
    )
    HOST = "api.example.com"
    TIMESTAMP = 1765440000
    NONCE = "550e8400-e29b-41d4-a716-446655440000"
    GET_SIG = "2gPIfRevGMlYJnxngXzEnmSliT9PuVOvyWlYneVrXNZJClezsPPtQsdeP7y6ifdXzoeoZCMsvog76goE82Kjxg=="
    POST_SIG = "TlLRrUq6IhkLU3LZa9e/MzN+SbAtoNiXIG6pk0U01BItGmTUkvz7a8Zvf6P4tA2N6YBoPMQ4VG9692pErMKVbw=="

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
        self.assertFalse(
            verify_device_signature(keys, "GET", get_headers, b"", now=self.TIMESTAMP + 120)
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
