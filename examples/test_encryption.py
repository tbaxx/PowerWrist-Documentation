"""Optional encryption checks, including an independent UTF-8 compatibility vector."""

import base64
import importlib.util
import unittest
from unittest.mock import patch

HAS_CRYPTO = importlib.util.find_spec("Crypto") is not None
if HAS_CRYPTO:
    from encryption import decrypt_text, encrypt_item, encrypt_text, load_key

KEY_B64 = "AAECAwQFBgcICQoLDA0ODw=="
KEY = bytes(range(16))
KEY_256_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
KEY_256 = bytes(range(32))
IV = bytes(range(16, 32))
# Independently generated with OpenSSL AES-128-CBC / AES-256-CBC and default PKCS#7 padding.
ENVELOPE = "EBESExQVFhcYGRobHB0eHw==:stjJlvaQN/K1XKNWJHKUPw=="
ENVELOPE_256 = "EBESExQVFhcYGRobHB0eHw==:Ag1zTlHEqTA5CXrFdhft2w=="


@unittest.skipUnless(HAS_CRYPTO, "Install pycryptodome for optional encryption checks")
class EncryptionTests(unittest.TestCase):
    def test_known_answer_decrypts_to_utf8_text(self):
        self.assertEqual(decrypt_text(load_key(KEY_B64), ENVELOPE), "PowerWrist ✓")
        self.assertEqual(decrypt_text(load_key(KEY_256_B64), ENVELOPE_256), "PowerWrist ✓")

    def test_known_answer_encrypts_with_the_fixture_iv(self):
        with patch("encryption.os.urandom", return_value=IV):
            self.assertEqual(encrypt_text(KEY, "PowerWrist ✓"), ENVELOPE)
            self.assertEqual(encrypt_text(KEY_256, "PowerWrist ✓"), ENVELOPE_256)

    def test_round_trips_empty_unicode_and_block_boundaries(self):
        for key in (KEY, KEY_256):
            for text in ("", "a" * 15, "a" * 16, "a" * 17, "Hej 👋 Ελληνικά 日本語"):
                with self.subTest(key_bytes=len(key), text=text):
                    self.assertEqual(decrypt_text(key, encrypt_text(key, text)), text)

    def test_every_encryption_uses_a_fresh_iv(self):
        envelopes = [encrypt_text(KEY, "same text") for _ in range(8)]
        self.assertEqual(len({value.split(":")[0] for value in envelopes}), 8)

    def test_all_display_fields_are_encrypted_without_mutating_input(self):
        plain = {"id": "test", "text": "Display", "nextPrompt": "integer",
                 "nextPromptTitle": "Title", "nextPromptMessage": "",
                 "nextPromptInitialValue": 21}
        encrypted = encrypt_item(KEY, plain)
        self.assertTrue(encrypted["encrypted"])
        for field in ("text", "nextPromptTitle", "nextPromptMessage"):
            self.assertEqual(decrypt_text(KEY, encrypted[field]), plain[field])
        for field in ("id", "nextPrompt", "nextPromptInitialValue"):
            self.assertEqual(encrypted[field], plain[field])
        self.assertEqual(plain["text"], "Display")
        self.assertEqual(len({encrypted[field].split(":")[0] for field in
                              ("text", "nextPromptTitle", "nextPromptMessage")}), 3)

    def test_absent_and_null_optional_fields_remain_absent_or_null(self):
        item = encrypt_item(KEY, {"id": "test", "text": "Display", "nextPromptTitle": None})
        self.assertIsNone(item["nextPromptTitle"])
        self.assertNotIn("nextPromptMessage", item)

    def test_key_validation_matches_settings(self):
        self.assertEqual(load_key(KEY_B64), KEY)
        self.assertEqual(load_key(KEY_256_B64), KEY_256)
        for encoded in ("not base64!", "", base64.b64encode(b"x" * 15).decode(),
                        base64.b64encode(b"x" * 24).decode(),
                        base64.b64encode(b"x" * 31).decode(),
                        base64.b64encode(b"x" * 33).decode()):
            with self.subTest(encoded=encoded):
                with self.assertRaises(ValueError):
                    load_key(encoded)
        with self.assertRaises(ValueError):
            encrypt_text(b"short", "hello")

    def test_malformed_envelopes_are_rejected(self):
        iv, ciphertext = ENVELOPE.split(":")
        for envelope in ("", "no separator", "a:b:c", ":" + ciphertext,
                         iv + ":", "AA==:" + ciphertext, iv + ":AQID", iv + ":not base64!"):
            with self.subTest(envelope=envelope):
                with self.assertRaises(ValueError):
                    decrypt_text(KEY, envelope)

    def test_cbc_does_not_authenticate_the_envelope(self):
        # Flip one IV bit: the first plaintext letter changes P -> Q, with valid
        # padding and UTF-8. Successful decryption cannot prove authenticity.
        iv, ciphertext = ENVELOPE.split(":")
        modified = bytearray(base64.b64decode(iv))
        modified[0] ^= 1
        envelope = base64.b64encode(modified).decode() + ":" + ciphertext
        self.assertEqual(decrypt_text(KEY, envelope), "QowerWrist ✓")


if __name__ == "__main__":
    unittest.main()
