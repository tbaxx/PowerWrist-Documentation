"""Optional PowerWrist field-encryption helpers; requires pycryptodome."""

import base64
import json
import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


VALID_KEY_SIZES = (16, 32)


def load_key(encoded: str) -> bytes:
    key = base64.b64decode(encoded, validate=True)
    if len(key) not in VALID_KEY_SIZES:
        raise ValueError("PowerWrist Settings requires a 16-byte (AES-128) or 32-byte (AES-256) AES key")
    return key


def check_key(key: bytes):
    if len(key) not in VALID_KEY_SIZES:
        raise ValueError("Expected a 16-byte (AES-128) or 32-byte (AES-256) AES key")


def encrypt_text(key: bytes, text: str) -> str:
    check_key(key)
    iv = os.urandom(AES.block_size)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    ciphertext = cipher.encrypt(pad(text.encode("utf-8"), AES.block_size, style="pkcs7"))
    return base64.b64encode(iv).decode("ascii") + ":" + base64.b64encode(ciphertext).decode("ascii")


def decrypt_text(key: bytes, envelope: str) -> str:
    check_key(key)
    try:
        iv_part, ciphertext_part = envelope.split(":")
        iv = base64.b64decode(iv_part, validate=True)
        ciphertext = base64.b64decode(ciphertext_part, validate=True)
        if len(iv) != AES.block_size or not ciphertext or len(ciphertext) % AES.block_size:
            raise ValueError("Invalid envelope lengths")
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        return unpad(cipher.decrypt(ciphertext), AES.block_size, style="pkcs7").decode("utf-8")
    except (ValueError, UnicodeError):
        # Do not expose padding/decryption details in an HTTP response or log.
        raise ValueError("Invalid encrypted text") from None


def encrypt_item(key: bytes, item: dict) -> dict:
    """Encrypt a plaintext item's text and any non-null title/message fields."""
    encrypted = dict(item)
    encrypted["text"] = encrypt_text(key, item["text"])
    for field in ("nextPromptTitle", "nextPromptMessage"):
        if item.get(field) is not None:
            encrypted[field] = encrypt_text(key, item[field])
    encrypted["encrypted"] = True
    return encrypted


def main():
    encoded_key = os.environ.get("POWERWRIST_AES_KEY", "")
    if not encoded_key:
        raise SystemExit("Set POWERWRIST_AES_KEY to a Base64-encoded 32-byte (AES-256) or 16-byte (AES-128) key.")
    key = load_key(encoded_key)
    item = {"id": "encrypted_result", "text": "Example encrypted result."}
    print(json.dumps([encrypt_item(key, item)]))


if __name__ == "__main__":
    main()
