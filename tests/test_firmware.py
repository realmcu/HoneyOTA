import hashlib
import struct
import unittest

from honeyota.firmware import (
    FirmwareError,
    Target,
    parse_62d,
    parse_73g,
    parse_firmware,
)


def make_62d_image(
    payload=b"\x5a" * 32,
    version=0xF8002081,
    image_id=0x2793,
    ic_type=9,
):
    payload_len = len(payload)
    image = bytearray(1024 + payload_len)
    image[0] = ic_type
    struct.pack_into("<H", image, 4, image_id)
    struct.pack_into("<H", image, 6, 0)  # crc16 == 0 selects the SHA-256 path
    struct.pack_into("<I", image, 8, payload_len)
    struct.pack_into("<I", image, 0x60, version)
    image[1024:] = payload
    digest = hashlib.sha256(
        bytes(image[12:372])
        + bytes(image[404:752])
        + bytes(image[1008:1024 + payload_len])
    ).digest()
    image[372:404] = digest
    return bytes(image)


def make_mp_package(image, image_id, version):
    package = bytearray(512 + len(image))
    package[0:3] = b"\x01\x00\x00"  # TLV 0x0001, length 0
    offset = 3

    def add_tlv(tlv_id, value):
        nonlocal offset
        struct.pack_into("<H", package, offset, tlv_id)
        package[offset + 2] = len(value)
        package[offset + 3:offset + 3 + len(value)] = value
        offset += 3 + len(value)

    add_tlv(0x14, struct.pack("<I", len(image)))
    add_tlv(0x12, struct.pack("<H", image_id))
    add_tlv(0x02, struct.pack("<I", version))
    struct.pack_into("<H", package, offset, 0x0000)  # terminator
    package[512:512 + len(image)] = image
    return bytes(package)


def make_73g_image(payload=b"\x33" * 32, image_id=0x2793, ic_type=0x13,
                   version=0x00030C01):
    payload_len = len(payload)
    image = bytearray(1024 + payload_len)
    image[:6] = b"IMGHDR"
    control = 196
    struct.pack_into("<I", image, control, 0)
    image[control + 4] = ic_type
    image[control + 5] = 0
    struct.pack_into("<H", image, control + 6, image_id)
    struct.pack_into("<I", image, control + 8, 1024)
    struct.pack_into("<I", image, control + 12, payload_len)
    major = version & 0xFF
    minor = (version >> 8) & 0xFF
    patch = (version >> 16) & 0xFFFF
    struct.pack_into(
        "<Q", image, 280, (major << 56) | (minor << 48) | (patch << 32)
    )
    struct.pack_into("<I", image, 288, 0x12345678)
    image[1024:] = payload
    return bytes(image)


class Firmware62DTests(unittest.TestCase):
    def test_parse_raw_image(self):
        data = make_62d_image()
        image = parse_62d(data)
        self.assertEqual(image.target, Target.RTL8762D)
        self.assertEqual(image.image_id, 0x2793)
        self.assertEqual(image.image_name, "APP")
        self.assertEqual(image.version, 0xF8002081)
        self.assertEqual(image.version_text, "1.8.2.31")
        self.assertEqual(image.payload_length, 32)
        self.assertEqual(image.data_offset, 12)
        self.assertEqual(image.control_header, data[:12])
        self.assertFalse(image.mp_wrapped)

    def test_parse_mp_wrapped(self):
        data = make_62d_image()
        package = make_mp_package(data, 0x2793, 0xF8002081)
        image = parse_62d(package)
        self.assertTrue(image.mp_wrapped)
        self.assertEqual(image.version_text, "1.8.2.31")
        self.assertEqual(image.image_id, 0x2793)

    def test_corrupt_sha_rejected(self):
        data = bytearray(make_62d_image())
        data[1024] ^= 0xFF
        with self.assertRaises(FirmwareError):
            parse_62d(bytes(data))

    def test_wrong_ic_type_rejected(self):
        with self.assertRaises(FirmwareError):
            parse_62d(make_62d_image(ic_type=0x13))


class Firmware73GTests(unittest.TestCase):
    def test_parse_raw_image(self):
        data = make_73g_image()
        image = parse_73g(data)
        self.assertEqual(image.target, Target.RTL87X3G)
        self.assertEqual(image.image_id, 0x2793)
        self.assertEqual(image.image_name, "MCUAPP")
        self.assertEqual(image.version, 0x00030C01)
        self.assertEqual(image.version_text, "1.12.3")
        self.assertEqual(image.data_offset, 0)
        self.assertEqual(image.control_header, data[196:212])
        self.assertFalse(image.mp_wrapped)

    def test_parse_mp_wrapped(self):
        data = make_73g_image()
        package = make_mp_package(data, 0x2793, 0)
        image = parse_73g(package)
        self.assertTrue(image.mp_wrapped)
        self.assertEqual(image.version_text, "1.12.3")

    def test_auto_detect(self):
        self.assertEqual(parse_firmware(make_73g_image()).target, Target.RTL87X3G)
        self.assertEqual(parse_firmware(make_62d_image()).target, Target.RTL8762D)
        self.assertEqual(
            parse_firmware(make_mp_package(make_73g_image(), 0x2793, 0)).target,
            Target.RTL87X3G,
        )
        self.assertEqual(
            parse_firmware(
                make_mp_package(make_62d_image(), 0x2793, 0xF8002081)
            ).target,
            Target.RTL8762D,
        )

    def test_short_image_rejected(self):
        with self.assertRaises(FirmwareError):
            parse_73g(b"IMGHDR" + b"\x00" * 100)


if __name__ == "__main__":
    unittest.main()

