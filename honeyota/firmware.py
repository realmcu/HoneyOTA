"""Parsers for RTL8762D and RTL87x3G OTA images."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Target(str, Enum):
    RTL8762D = "62d"
    RTL87X3G = "73g"

    @property
    def display_name(self) -> str:
        return "RTL8762D" if self is Target.RTL8762D else "RTL8773G"


class FirmwareError(ValueError):
    pass


RTL62D_IMAGE_NAMES = {
    0x278D: "SCCD",
    0x278E: "OCCD",
    0x278F: "FactoryCode",
    0x2790: "OTA Header",
    0x2791: "SecureBoot",
    0x2792: "RomPatch",
    0x2793: "APP",
    0x2794: "AppData1",
    0x2795: "AppData2",
    0x2796: "AppData3",
    0x2797: "AppData4",
    0x2798: "AppData5",
    0x2799: "AppData6",
    0xFFFD: "UserData2",
    0xFFFE: "UserData1",
}

RTL73G_IMAGE_NAMES = {
    0x2793: "MCUAPP",
    0x2794: "DSP System",
    0x2795: "DSP APP",
    0x2796: "APP Config",
    0x2797: "DSP Config",
    0x2798: "ANC/VPData",
    0x279C: "Sys Patch",
    0x279D: "Stack Patch",
    0xFFFE: "USER_DATA1",
}

RTL73G_IMAGE_CAPACITY = {
    0x2793: 0x180000,
    0x2794: 0x0009E000,
    0x2795: 0x00040000,
    0x2796: 0x00002000,
    0x2797: 0x0000A000,
    0x2798: 0x00032000,
    0x279C: 0x00022000,
    0x279D: 0x00032000,
    0xFFFE: 0x00B2F000,
}

RTL62D_IMAGE_CAPACITY = {
    0x2790: 0x00001000,
    0x2791: 0x00001000,
    0x2792: 0x0000A000,
    0x2793: 0x00100000,
    0x2794: 0x00020000,
    0x2795: 0x00020000,
    0x2796: 0x00020000,
    0x2797: 0x00020000,
    0x2798: 0x00020000,
    0x2799: 0x00020000,
    0xFFFD: 0x00080000,
    0xFFFE: 0x00080000,
}


@dataclass(frozen=True)
class FirmwareImage:
    target: Target
    image_id: int
    image_name: str
    version: int
    version_text: str
    image_size: int
    payload_length: int
    header_length: int
    control_header: bytes
    ota_bytes: bytes
    data_offset: int
    mp_wrapped: bool
    file_sha256: str
    image_sha256: str
    extra: dict[str, Any] = field(default_factory=dict)


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def format_62d_version(value: int) -> str:
    return (
        f"{value & 0xF}.{(value >> 4) & 0xFF}."
        f"{(value >> 12) & 0x7FFF}.{(value >> 27) & 0x1F}"
    )


def format_73g_version(value: int) -> str:
    return (
        f"{value & 0xFF}.{(value >> 8) & 0xFF}."
        f"{(value >> 16) & 0xFFFF}"
    )


def _parse_mp_tlvs(data: bytes) -> dict[int, bytes]:
    if len(data) < 512 or data[0] != 0x01 or data[1] != 0x00:
        raise FirmwareError("not a Realtek MP package (missing 01 00 header)")
    tlvs: dict[int, bytes] = {}
    offset = 0
    terminated = False
    while offset + 2 <= 512:
        tlv_id = _u16(data, offset)
        if tlv_id in (0x0000, 0xFFFF):
            terminated = True
            break
        if offset + 3 > 512:
            raise FirmwareError("MP TLV header truncated")
        length = data[offset + 2]
        if offset + 3 + length > 512 or tlv_id in tlvs:
            raise FirmwareError(
                f"MP TLV length out of range or duplicate: 0x{tlv_id:04x}"
            )
        tlvs[tlv_id] = bytes(data[offset + 3:offset + 3 + length])
        offset += 3 + length
    if not terminated:
        raise FirmwareError("MP TLV list has no terminator")
    return tlvs


def _mp_number(tlvs: dict[int, bytes], tlv_id: int) -> int | None:
    value = tlvs.get(tlv_id)
    if value is None:
        return None
    result = 0
    for i, byte in enumerate(value):
        result |= byte << (8 * i)
    return result


def _mp_image(data: bytes) -> tuple[bytes, dict[int, bytes], int | None, int | None]:
    tlvs = _parse_mp_tlvs(data)
    image_size = _mp_number(tlvs, 0x14)
    if image_size is None:
        raise FirmwareError("MP TLV 0x14 (image size) is missing")
    if image_size > len(data) - 512:
        raise FirmwareError(
            f"MP image size {image_size} exceeds remaining {len(data) - 512} bytes"
        )
    image = bytes(data[512:512 + image_size])
    return (
        image,
        tlvs,
        _mp_number(tlvs, 0x12),
        _mp_number(tlvs, 0x02),
    )


def _looks_like_mp(data: bytes) -> bool:
    return len(data) >= 514 and data[0] == 0x01 and data[1] == 0x00


def parse_62d(data: bytes) -> FirmwareImage:
    if _looks_like_mp(data):
        image, tlvs, mp_image_id, mp_version = _mp_image(data)
        mp_wrapped = True
    else:
        if len(data) >= 6 and data[:6] == b"IMGHDR":
            raise FirmwareError("IMGHDR is an RTL8773G image, not RTL8762D")
        image = bytes(data)
        tlvs = {}
        mp_image_id = None
        mp_version = None
        mp_wrapped = False

    if len(image) < 1024:
        raise FirmwareError("RTL8762D image is shorter than 1 KiB")

    ic_type = image[0]
    if ic_type not in (9, 5):
        raise FirmwareError(
            f"unexpected RTL8762D ic_type 0x{ic_type:02x} (expected 0x09)"
        )
    image_id = _u16(image, 4)
    crc16 = _u16(image, 6)
    payload_length = _u32(image, 8)
    if image_id not in RTL62D_IMAGE_NAMES:
        raise FirmwareError(f"unsupported RTL8762D image id 0x{image_id:04x}")
    expected = 1024 + payload_length
    if len(image) != expected:
        raise FirmwareError(
            f"RTL8762D image length mismatch: header says {expected}, "
            f"file has {len(image)}"
        )
    capacity = RTL62D_IMAGE_CAPACITY.get(image_id)
    if capacity is not None and len(image) > capacity:
        raise FirmwareError(
            f"RTL8762D image {len(image)} exceeds partition capacity {capacity}"
        )
    if mp_image_id is not None and mp_image_id != image_id:
        raise FirmwareError(
            f"MP image id 0x{mp_image_id:04x} != header image id 0x{image_id:04x}"
        )

    version = _u32(image, 0x60)
    if mp_wrapped and mp_version is not None and mp_version != version:
        raise FirmwareError(
            f"MP version 0x{mp_version:08x} != header version 0x{version:08x}"
        )

    sha_valid: bool | None = None
    if crc16 == 0:
        stored = image[372:404]
        digest = hashlib.sha256(
            image[12:372] + image[404:752] + image[1008:1024 + payload_length]
        ).digest()
        sha_valid = stored == digest
        if not sha_valid and image_id in (0x2790, 0x2791, 0x2792, 0x2793):
            raise FirmwareError("RTL8762D image SHA-256 does not match header")

    return FirmwareImage(
        target=Target.RTL8762D,
        image_id=image_id,
        image_name=RTL62D_IMAGE_NAMES[image_id],
        version=version,
        version_text=format_62d_version(version),
        image_size=len(image),
        payload_length=payload_length,
        header_length=1024,
        control_header=image[:12],
        ota_bytes=image,
        data_offset=12,
        mp_wrapped=mp_wrapped,
        file_sha256=hashlib.sha256(data).hexdigest(),
        image_sha256=hashlib.sha256(image).hexdigest(),
        extra={
            "ic_type": ic_type,
            "crc16": crc16,
            "flags": _u16(image, 2),
            "sha_valid": sha_valid,
            "mp_tlvs": tlvs,
        },
    )


def parse_73g(data: bytes) -> FirmwareImage:
    if data[:6] == b"IMGHDR":
        image = bytes(data)
        tlvs: dict[int, bytes] = {}
        mp_image_id = None
        mp_wrapped = False
    elif _looks_like_mp(data):
        image, tlvs, mp_image_id, _ = _mp_image(data)
        mp_wrapped = True
    else:
        raise FirmwareError(
            "not an RTL8773G IMGHDR image or Realtek MP package"
        )

    if len(image) < 1024 or image[:6] != b"IMGHDR":
        raise FirmwareError("missing RTL8773G IMGHDR header")

    control_offset = 196
    control_header = image[control_offset:control_offset + 16]
    flags = _u32(image, control_offset)
    ic_type = image[control_offset + 4]
    secure_version = image[control_offset + 5]
    image_id = _u16(image, control_offset + 6)
    header_length = _u32(image, control_offset + 8)
    payload_length = _u32(image, control_offset + 12)
    if image_id not in RTL73G_IMAGE_NAMES:
        raise FirmwareError(f"unsupported RTL8773G image id 0x{image_id:04x}")
    if ic_type != 0x13:
        raise FirmwareError(
            f"unexpected RTL8773G ic_type 0x{ic_type:02x} (expected 0x13)"
        )
    expected = 1024 + payload_length
    if len(image) != expected:
        raise FirmwareError(
            f"RTL8773G image length mismatch: header says {expected}, "
            f"file has {len(image)}"
        )
    capacity = RTL73G_IMAGE_CAPACITY.get(image_id, 0x180000)
    if len(image) > capacity:
        raise FirmwareError(
            f"RTL8773G image {len(image)} exceeds partition capacity {capacity}"
        )
    if mp_image_id is not None and mp_image_id != image_id:
        raise FirmwareError(
            f"MP image id 0x{mp_image_id:04x} != header image id 0x{image_id:04x}"
        )

    version64 = _u64(image, 280)
    version = (
        ((version64 >> 56) & 0xFF)
        | (((version64 >> 48) & 0xFF) << 8)
        | (((version64 >> 32) & 0xFFFF) << 16)
    )
    commit_id = _u32(image, 288)

    # The watch hashes header[0x80..0x400) + payload with the not-ready bit
    # cleared, then compares against header[0x60..0x80).  Recompute it so
    # MP-wrapped images also validate.
    ota = bytearray(image)
    covered = bytearray(image[0x80:1024 + payload_length])
    covered[0xC5 - 0x80] &= 0xBF
    ota[0x60:0x80] = hashlib.sha256(covered).digest()
    ota_bytes = bytes(ota)

    return FirmwareImage(
        target=Target.RTL87X3G,
        image_id=image_id,
        image_name=RTL73G_IMAGE_NAMES[image_id],
        version=version,
        version_text=format_73g_version(version),
        image_size=len(ota_bytes),
        payload_length=payload_length,
        header_length=1024,
        control_header=control_header,
        ota_bytes=ota_bytes,
        data_offset=0,
        mp_wrapped=mp_wrapped,
        file_sha256=hashlib.sha256(data).hexdigest(),
        image_sha256=hashlib.sha256(ota_bytes).hexdigest(),
        extra={
            "ic_type": ic_type,
            "flags": flags,
            "secure_version": secure_version,
            "commit_id": commit_id,
            "version64": version64,
            "mp_tlvs": tlvs,
        },
    )


def parse_firmware(
    data: bytes, target: Target | None = None
) -> FirmwareImage:
    if target is Target.RTL8762D:
        return parse_62d(data)
    if target is Target.RTL87X3G:
        return parse_73g(data)

    if data[:6] == b"IMGHDR":
        return parse_73g(data)
    if _looks_like_mp(data):
        try:
            return parse_73g(data)
        except FirmwareError as first:
            try:
                return parse_62d(data)
            except FirmwareError as second:
                raise FirmwareError(
                    f"unknown firmware format (73G: {first}; 62D: {second})"
                ) from second
    return parse_62d(data)


def load_firmware(
    path: str | Path, target: Target | None = None
) -> FirmwareImage:
    file_path = Path(path)
    data = file_path.read_bytes()
    return parse_firmware(data, target)

