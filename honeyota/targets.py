"""Target-specific BLE UUIDs, device-info parsing and DFU framing."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from .aes import DEFAULT_OTA_AES_KEY, encrypt_blocks, encrypt_start_header
from .firmware import FirmwareImage, Target


DFU_SERVICE_UUID = "00006287-3c17-d293-8e48-14fe2e4da212"
DFU_DATA_UUID = "00006387-3c17-d293-8e48-14fe2e4da212"
DFU_CONTROL_UUID = "00006487-3c17-d293-8e48-14fe2e4da212"

OTA_SERVICE_UUID = "0000d0ff-3c17-d293-8e48-14fe2e4da212"
OTA_ENTER_UUID = "0000ffd1-0000-1000-8000-00805f9b34fb"
APP_VERSION_UUID = "0000ffd4-0000-1000-8000-00805f9b34fb"
DEVICE_INFO_UUID = "0000fff1-0000-1000-8000-00805f9b34fb"


@dataclass(frozen=True)
class DeviceInfo:
    target: Target
    raw: bytes
    ic_type: int
    aes_enabled: bool
    buffer_check_enabled: bool
    normal_ota: bool
    mtu: int | None = None
    max_buffer: int | None = None
    temp_bank_size: int | None = None
    image_ctrl_header_offset: int | None = None


def parse_device_info(
    raw: bytes, target: Target | None = None
) -> DeviceInfo | None:
    """Parse the FFF1 device-info record of either target family."""
    data = bytes(raw)
    if target in (None, Target.RTL87X3G):
        if len(data) >= 14 and data[0] == 0x13:
            ctrl_offset = struct.unpack_from("<H", data, 10)[0]
            if ctrl_offset == 196:
                mode = data[2]
                mtu = struct.unpack_from("<H", data, 6)[0]
                return DeviceInfo(
                    target=Target.RTL87X3G,
                    raw=data,
                    ic_type=0x13,
                    aes_enabled=bool(mode & 0x02),
                    buffer_check_enabled=bool(mode & 0x01),
                    normal_ota=bool(mode & 0x10),
                    mtu=mtu if mtu else None,
                    image_ctrl_header_offset=ctrl_offset,
                )
    if target in (None, Target.RTL8762D):
        if len(data) >= 12 and data[0] in (5, 9):
            mode = data[3]
            max_buffer = struct.unpack_from("<H", data, 4)[0]
            temp_4k = data[6]
            return DeviceInfo(
                target=Target.RTL8762D,
                raw=data,
                ic_type=data[0],
                aes_enabled=bool(mode & 0x02),
                buffer_check_enabled=bool(mode & 0x01),
                normal_ota=True,
                max_buffer=max_buffer if max_buffer else None,
                temp_bank_size=temp_4k * 4096 if temp_4k else None,
            )
    return None


def detect_target(name: str | None) -> Target | None:
    upper = (name or "").strip().upper()
    if "8762" in upper:
        return Target.RTL8762D
    if "WATCH" in upper or "BETGT" in upper or upper.startswith("JW"):
        return Target.RTL87X3G
    return None


def _address_bytes(address: str) -> bytes:
    hex_text = "".join(
        ch for ch in address if ch in "0123456789abcdefABCDEF"
    )
    if len(hex_text) != 12:
        return b""
    return bytes.fromhex(hex_text)


def _contains_address(blob: bytes, address: bytes) -> bool:
    if not address:
        return False
    direct = address
    reverse = address[::-1]
    for offset in range(0, max(0, len(blob) - 5)):
        chunk = blob[offset:offset + 6]
        if chunk == direct or chunk == reverse:
            return True
    return False


def same_device_address(reference: str, candidate: str) -> bool:
    """Match a device by exact address or its last 6 hex digits.

    Advertised names are intentionally ignored: several devices in the same
    environment may share a generic name such as "Watch".
    """

    def compact(value: str) -> str:
        return "".join(
            ch for ch in value if ch in "0123456789abcdefABCDEF"
        ).lower()

    ref = compact(reference)
    cand = compact(candidate)
    if not ref or not cand:
        return False
    if ref == cand:
        return True
    return len(ref) >= 6 and len(cand) >= 6 and cand[-6:] == ref[-6:]


@dataclass(frozen=True)
class TargetProfile:
    target: Target
    dfu_service: str = DFU_SERVICE_UUID
    dfu_data: str = DFU_DATA_UUID
    dfu_control: str = DFU_CONTROL_UUID
    ota_service: str = OTA_SERVICE_UUID
    ota_enter: str = OTA_ENTER_UUID
    device_info: str = DEVICE_INFO_UUID
    app_version: str = APP_VERSION_UUID

    @property
    def display_name(self) -> str:
        return self.target.display_name

    def match_ota_advertisement(self, adv, normal_address: str) -> bool:
        """Whether an advertisement after the OTA switch belongs to our device."""
        manufacturer = adv.manufacturer_data.get(0x005D)
        addr_match = manufacturer is not None and _contains_address(
            manufacturer, _address_bytes(normal_address)
        )
        if self.target is Target.RTL87X3G:
            name = (adv.local_name or "").strip()
            return name == "BeTgt" and addr_match
        service_match = any(
            uuid.lower() == self.dfu_service
            for uuid in (adv.service_uuids or [])
        )
        return service_match or addr_match

    def start_payload(
        self,
        image: FirmwareImage,
        aes_enabled: bool,
        key: bytes = DEFAULT_OTA_AES_KEY,
    ) -> bytes:
        if self.target is Target.RTL8762D:
            block = bytes(image.control_header[:12]).ljust(16, b"\x00")
            return encrypt_start_header(block, key) if aes_enabled else block
        block = bytes(image.control_header[:16]).ljust(32, b"\x00")
        if aes_enabled:
            block = encrypt_start_header(block[:16], key) + block[16:]
        return block

    @property
    def receive_image_offset(self) -> int:
        return 12 if self.target is Target.RTL8762D else 0

    def receive_image_payload(self, image: FirmwareImage) -> bytes:
        return struct.pack("<H", image.image_id) + struct.pack(
            "<I", self.receive_image_offset
        )

    def valid_fw_payload(self, image: FirmwareImage) -> bytes:
        base = struct.pack("<H", image.image_id)
        # RTL87x3G expects (image_id, flag=1); RTL8762D expects image_id only.
        return base + b"\x01" if self.target is Target.RTL87X3G else base

    @property
    def data_start_offset(self) -> int:
        return 12 if self.target is Target.RTL8762D else 0

    def wire_data(self, image: FirmwareImage) -> bytes:
        return image.ota_bytes[self.data_start_offset:]

    def image_total_length(self, image: FirmwareImage) -> int:
        return len(image.ota_bytes)

    @staticmethod
    def block_checksum(data: bytes) -> int:
        """XOR of big-endian 16-bit words, matching dfu_check_buf_crc()."""
        checksum = 0
        for i in range(0, len(data) - 1, 2):
            checksum ^= (data[i] << 8) | data[i + 1]
        return checksum & 0xFFFF

    def packet_size(self, mtu: int | None, aes_enabled: bool) -> int:
        usable = max(20, (mtu or 23) - 3)
        base = min(240 if self.target is Target.RTL8762D else 512, usable)
        if aes_enabled:
            base = max(16, (base // 16) * 16)
        return base

    def encode_block_packets(
        self,
        block: bytes,
        packet_size: int,
        aes_enabled: bool,
        key: bytes = DEFAULT_OTA_AES_KEY,
    ) -> list[bytes]:
        """Split a plaintext buffer into BLE packets and optionally encrypt them.

        The device decrypts each DFU data write independently, so encryption
        happens at packet granularity (complete 16-byte blocks only).
        """
        packet_size = max(1, packet_size)
        packets: list[bytes] = []
        for offset in range(0, len(block), packet_size):
            packet = block[offset:offset + packet_size]
            packets.append(encrypt_blocks(packet, key) if aes_enabled else packet)
        return packets


PROFILES = {
    Target.RTL8762D: TargetProfile(target=Target.RTL8762D),
    Target.RTL87X3G: TargetProfile(target=Target.RTL87X3G),
}


def profile_for(target: Target) -> TargetProfile:
    return PROFILES[target]

