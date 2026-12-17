import struct
import unittest

from honeyota.aes import encrypt_blocks
from honeyota.firmware import FirmwareImage, Target
from honeyota.targets import (
    PROFILES,
    TargetProfile,
    parse_device_info,
    same_device_address,
)


def fake_image(target, control_header):
    return FirmwareImage(
        target=target,
        image_id=0x2793,
        image_name="APP",
        version=0,
        version_text="0.0.0.0",
        image_size=0,
        payload_length=0,
        header_length=1024,
        control_header=control_header,
        ota_bytes=b"",
        data_offset=12 if target is Target.RTL8762D else 0,
        mp_wrapped=False,
        file_sha256="",
        image_sha256="",
    )


class DeviceInfoTests(unittest.TestCase):
    def test_62d_device_info(self):
        raw = bytearray(12)
        raw[0] = 0x09
        raw[3] = 0x03  # AES + buffer check
        struct.pack_into("<H", raw, 4, 2048)
        raw[6] = 1  # 4 KiB temp bank
        info = parse_device_info(bytes(raw), Target.RTL8762D)
        self.assertIsNotNone(info)
        self.assertEqual(info.target, Target.RTL8762D)
        self.assertTrue(info.aes_enabled)
        self.assertTrue(info.buffer_check_enabled)
        self.assertEqual(info.max_buffer, 2048)
        self.assertEqual(info.temp_bank_size, 4096)

    def test_73g_device_info(self):
        raw = bytearray(14)
        raw[0] = 0x13
        raw[2] = 0x13  # AES + buffer check + normal OTA
        struct.pack_into("<H", raw, 6, 247)
        struct.pack_into("<H", raw, 10, 196)
        info = parse_device_info(bytes(raw), Target.RTL87X3G)
        self.assertIsNotNone(info)
        self.assertEqual(info.target, Target.RTL87X3G)
        self.assertTrue(info.aes_enabled)
        self.assertTrue(info.buffer_check_enabled)
        self.assertTrue(info.normal_ota)
        self.assertEqual(info.mtu, 247)
        self.assertEqual(info.image_ctrl_header_offset, 196)

    def test_unknown_device_info(self):
        self.assertIsNone(parse_device_info(b"\x00" * 16, None))
        self.assertIsNone(parse_device_info(b"\x09" * 4, Target.RTL8762D))


class TargetProfileTests(unittest.TestCase):
    def test_block_checksum(self):
        self.assertEqual(TargetProfile.block_checksum(b"\x01\x02\x03\x04"), 0x0206)
        self.assertEqual(TargetProfile.block_checksum(b""), 0)

    def test_packet_size(self):
        p62 = PROFILES[Target.RTL8762D]
        self.assertEqual(p62.packet_size(247, True), 240)
        self.assertEqual(p62.packet_size(247, False), 240)
        self.assertEqual(p62.packet_size(23, True), 16)
        p73 = PROFILES[Target.RTL87X3G]
        self.assertEqual(p73.packet_size(247, True), 240)

    def test_62d_framing(self):
        p62 = PROFILES[Target.RTL8762D]
        image = fake_image(
            Target.RTL8762D, bytes.fromhex("0900010993270000DC000100")
        )
        self.assertEqual(p62.data_start_offset, 12)
        self.assertEqual(
            p62.receive_image_payload(image),
            struct.pack("<HI", 0x2793, 12),
        )
        self.assertEqual(p62.valid_fw_payload(image), struct.pack("<H", 0x2793))
        self.assertEqual(
            p62.start_payload(image, aes_enabled=True),
            bytes.fromhex("3100077007BEFC578A8997E43D446441"),
        )
        self.assertEqual(
            p62.start_payload(image, aes_enabled=False),
            bytes.fromhex("0900010993270000DC00010000000000"),
        )

    def test_73g_framing(self):
        p73 = PROFILES[Target.RTL87X3G]
        header = bytes(range(16))
        image = fake_image(Target.RTL87X3G, header)
        self.assertEqual(p73.data_start_offset, 0)
        self.assertEqual(
            p73.receive_image_payload(image),
            struct.pack("<HI", 0x2793, 0),
        )
        self.assertEqual(
            p73.valid_fw_payload(image), struct.pack("<H", 0x2793) + b"\x01"
        )
        payload = p73.start_payload(image, aes_enabled=True)
        self.assertEqual(payload[:16], encrypt_blocks(header))
        self.assertEqual(payload[16:], bytes(16))

    def test_encode_block_packets(self):
        p62 = PROFILES[Target.RTL8762D]
        block = bytes(range(40))
        packets = p62.encode_block_packets(block, 16, aes_enabled=True)
        self.assertEqual(len(packets), 3)
        self.assertEqual(packets[0], encrypt_blocks(block[:16]))
        self.assertEqual(packets[1], encrypt_blocks(block[16:32]))
        self.assertEqual(packets[2], block[32:40])


class DeviceAddressMatchTests(unittest.TestCase):
    def test_exact_address_match_ignores_case_and_colons(self):
        self.assertTrue(
            same_device_address("02:55:13:A7:97:61", "02:55:13:a7:97:61")
        )
        self.assertTrue(
            same_device_address("02:55:13:A7:97:61", "025513A79761")
        )

    def test_same_last_six_hex_digits_matches(self):
        self.assertTrue(
            same_device_address("02:55:13:A7:97:61", "C2:55:13:A7:97:61")
        )
        self.assertFalse(
            same_device_address("02:55:13:A7:97:61", "03:22:33:44:55:01")
        )

    def test_name_is_not_a_fallback(self):
        self.assertFalse(same_device_address("02:55:13:A7:97:61", "Watch"))
        self.assertFalse(same_device_address("", "Watch"))
        self.assertFalse(same_device_address("02:55:13:A7:97:61", "61"))


if __name__ == "__main__":
    unittest.main()

