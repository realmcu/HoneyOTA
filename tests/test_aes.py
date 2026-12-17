import unittest

from honeyota.aes import (
    AesKeyError,
    DEFAULT_OTA_AES_KEY,
    decrypt_blocks,
    encrypt_blocks,
    encrypt_start_header,
    parse_aes_key,
)


class AesTests(unittest.TestCase):
    def test_default_key_length(self):
        self.assertEqual(len(DEFAULT_OTA_AES_KEY), 32)

    def test_start_header_matches_android_log(self):
        # Control header of app_MP_1.8.2.31, padded to 16 bytes and encrypted.
        header = bytes.fromhex("0900010993270000DC000100")
        expected = bytes.fromhex("3100077007BEFC578A8997E43D446441")
        self.assertEqual(encrypt_start_header(header), expected)

    def test_tail_longer_than_16_is_preserved(self):
        data = bytes(range(24))
        encrypted = encrypt_blocks(data)
        self.assertEqual(encrypted[:16], encrypt_blocks(data[:16]))
        self.assertEqual(encrypted[16:], data[16:])
        self.assertEqual(decrypt_blocks(encrypted), data)

    def test_short_input_is_unchanged(self):
        self.assertEqual(encrypt_blocks(b"\x01\x02\x03"), b"\x01\x02\x03")

    def test_parse_key(self):
        self.assertEqual(parse_aes_key("00" * 32), bytes(32))
        self.assertEqual(len(parse_aes_key(":".join(["00"] * 16))), 16)
        with self.assertRaises(AesKeyError):
            parse_aes_key("zz")
        with self.assertRaises(AesKeyError):
            parse_aes_key("00" * 8)


if __name__ == "__main__":
    unittest.main()

