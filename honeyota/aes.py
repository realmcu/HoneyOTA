"""AES helpers used by Realtek OTA traffic."""

from __future__ import annotations

from Crypto.Cipher import AES


# The default OTA AES-256 key baked into the Realtek Android DFU SDK
# (libRtkAesJni.so, the "use default key" branch).
DEFAULT_OTA_AES_KEY = bytes.fromhex(
    "4e46f8c5092b29e29a971a0cd1f610fb1f6763df807a7e70960d4cd3118e601a"
)


class AesKeyError(ValueError):
    pass


def parse_aes_key(value: str) -> bytes:
    """Parse a 16/24/32-byte key from hex (spaces/colons are ignored)."""
    text = "".join(ch for ch in value if ch not in " :-_\t\r\n")
    try:
        key = bytes.fromhex(text)
    except ValueError as exc:
        raise AesKeyError("AES key must be hexadecimal") from exc
    if len(key) not in (16, 24, 32):
        raise AesKeyError(
            f"AES key must be 16, 24 or 32 bytes, got {len(key)} bytes"
        )
    return key


def encrypt_blocks(data: bytes, key: bytes = DEFAULT_OTA_AES_KEY) -> bytes:
    """AES-ECB encrypt complete 16-byte blocks, leaving a short tail as-is.

    The device-side dfu_hw_aes_decrypt_image() uses exactly this rule: every
    complete 16-byte block is decrypted, the remaining <16 bytes are left
    unchanged.
    """
    if len(key) not in (16, 24, 32):
        raise AesKeyError(
            f"AES key must be 16, 24 or 32 bytes, got {len(key)} bytes"
        )
    full = len(data) // 16 * 16
    if full == 0:
        return bytes(data)
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data[:full]) + bytes(data[full:])


def decrypt_blocks(data: bytes, key: bytes = DEFAULT_OTA_AES_KEY) -> bytes:
    if len(key) not in (16, 24, 32):
        raise AesKeyError(
            f"AES key must be 16, 24 or 32 bytes, got {len(key)} bytes"
        )
    full = len(data) // 16 * 16
    if full == 0:
        return bytes(data)
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.decrypt(data[:full]) + bytes(data[full:])


def encrypt_start_header(
    header: bytes, key: bytes = DEFAULT_OTA_AES_KEY
) -> bytes:
    """Encrypt the 16-byte START_DFU control block (12-byte header + 4 pad)."""
    block = bytes(header[:16]).ljust(16, b"\x00")
    return encrypt_blocks(block, key)

