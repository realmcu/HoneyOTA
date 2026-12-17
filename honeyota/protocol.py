"""Realtek normal/silent DFU protocol for RTL8762D and RTL87x3G."""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from typing import Callable

from .aes import DEFAULT_OTA_AES_KEY, AesKeyError
from .ble_transport import (
    BleConnection,
    BleDevice,
    find_ota_device,
    scan,
)
from .firmware import FirmwareImage, Target
from .targets import (
    APP_VERSION_UUID,
    PROFILES,
    DeviceInfo,
    TargetProfile,
    parse_device_info,
    same_device_address,
)


class OtaError(RuntimeError):
    pass


class OtaCancelled(OtaError):
    pass


@dataclass(frozen=True)
class OtaResult:
    success: bool
    verified: bool
    message: str
    version: int | None = None
    version_text: str | None = None


LogFn = Callable[[str], None]
ProgressFn = Callable[[int, int, str], None]


NOTIFY_OPCODE = 0x10
SUCCESS = 0x01

OP_START_DFU = 0x01
OP_RECEIVE_IMAGE = 0x02
OP_VALID_FW = 0x03
OP_ACTIVE_RESET = 0x04
OP_REPORT_TARGET_INFO = 0x06
OP_CONN_PARA_UPDATE = 0x07
OP_BUFFER_CHECK_EN = 0x09
OP_REPORT_BUFFER_CRC = 0x0A


class DfuClient:
    def __init__(
        self,
        image: FirmwareImage,
        *,
        target: Target | None = None,
        silent: bool = False,
        aes_mode: str = "auto",
        aes_key: bytes = DEFAULT_OTA_AES_KEY,
        postcheck: bool = True,
        scan_timeout: float = 30.0,
        packet_delay: float | None = None,
        log: LogFn | None = None,
        progress: ProgressFn | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> None:
        self.image = image
        self.target = target or image.target
        if self.target is not image.target:
            raise OtaError(
                f"firmware is {image.target.display_name}, target is "
                f"{self.target.display_name}"
            )
        if aes_mode not in ("auto", "on", "off"):
            raise OtaError("aes_mode must be auto, on or off")
        if len(aes_key) not in (16, 24, 32):
            raise AesKeyError("AES key must be 16, 24 or 32 bytes")

        self.profile: TargetProfile = PROFILES[self.target]
        self.silent = silent
        self.aes_mode = aes_mode
        self.aes_key = aes_key
        self.postcheck = postcheck
        self.scan_timeout = scan_timeout
        self.packet_delay = packet_delay
        self.log: LogFn = log or (lambda _msg: None)
        self.progress: ProgressFn = progress or (lambda _c, _t, _m: None)
        self._cancel = cancel_event or asyncio.Event()
        self._notify_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._conn: BleConnection | None = None
        self._normal_address = ""
        self._normal_name = ""
        self._device_info: DeviceInfo | None = None
        self._aes_enabled = False
        self._reported_mtu = 0

    def cancel(self) -> None:
        self._cancel.set()

    def _check_cancel(self) -> None:
        if self._cancel.is_set():
            raise OtaCancelled("OTA cancelled")

    def _on_notify(self, data: bytes) -> None:
        self._notify_queue.put_nowait(data)

    async def _drain_notifications(self) -> None:
        while not self._notify_queue.empty():
            try:
                self._notify_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

    async def run(self, device: BleDevice) -> OtaResult:
        self._normal_address = device.address
        self._normal_name = device.name
        conn = BleConnection(device)
        try:
            self.log(f"Connecting to {device.name or '?'} ({device.address})")
            await conn.connect()
            if not conn.has_service(self.profile.dfu_service):
                raise OtaError(
                    f"device has no DFU service {self.profile.dfu_service}"
                )

            await self._read_device_info(conn)

            if not self.silent:
                await self._switch_to_ota_mode(conn)
                await conn.disconnect()
                await asyncio.sleep(2.0)
                self.log("Scanning for OTA-mode advertisement...")
                ota_device = await find_ota_device(
                    self.profile,
                    self._normal_address,
                    timeout=self.scan_timeout,
                )
                self.log(
                    f"OTA mode device: {ota_device.name or '?'} "
                    f"({ota_device.address}, RSSI {ota_device.rssi})"
                )
                conn = BleConnection(ota_device)
                await conn.connect()
            else:
                self.log("Silent OTA: using the existing normal connection")

            self._conn = conn
            verified = await self._transfer(conn)
            return OtaResult(
                success=True,
                verified=verified,
                message=(
                    "升级成功，版本已核验"
                    if verified
                    else "升级完成，设备版本待核验"
                ),
                version=self.image.version,
                version_text=self.image.version_text,
            )
        finally:
            if self._conn is not None:
                self._conn = None
            try:
                await conn.disconnect()
            except Exception:
                pass

    async def _read_device_info(self, conn: BleConnection) -> None:
        char = conn.find_characteristic(self.profile.device_info)
        if char is None:
            self._aes_enabled = self.aes_mode == "on"
            self.log(
                "Device info characteristic FFF1 not found; "
                f"AES={'on' if self._aes_enabled else 'off'}"
            )
            return
        try:
            raw = await conn.read(char)
        except Exception as exc:
            self.log(f"Could not read FFF1: {exc}")
            return
        info = parse_device_info(raw, self.target)
        self._device_info = info
        if info is None:
            self._aes_enabled = self.aes_mode == "on"
            self.log(
                f"Unrecognized FFF1 for {self.target.display_name}: {raw.hex()}; "
                f"AES={'on' if self._aes_enabled else 'off'}"
            )
            return
        if info.target is not self.target:
            raise OtaError(
                f"device reports {info.target.display_name}, "
                f"firmware is {self.target.display_name}"
            )
        self.log(
            f"Device: {info.target.display_name} ic=0x{info.ic_type:02x} "
            f"AES={'on' if info.aes_enabled else 'off'} "
            f"bufferCheck={'on' if info.buffer_check_enabled else 'off'}"
        )
        if self.aes_mode == "auto":
            self._aes_enabled = info.aes_enabled
        elif self.aes_mode == "on":
            self._aes_enabled = True
            if not info.aes_enabled:
                self.log("Warning: forcing AES on but device reports AES off")
        else:
            self._aes_enabled = False
            if info.aes_enabled:
                self.log("Warning: forcing AES off but device reports AES on")
        self.log(f"OTA AES: {'enabled' if self._aes_enabled else 'disabled'}")
        if info.mtu:
            self._reported_mtu = max(self._reported_mtu, info.mtu)

    async def _switch_to_ota_mode(self, conn: BleConnection) -> None:
        char = conn.find_characteristic(self.profile.ota_enter)
        if char is None:
            raise OtaError("device has no OTA enter characteristic (FFD1)")
        self.log("Writing FFD1=1 to enter dedicated OTA mode")
        for attempt in range(1, 4):
            self._check_cancel()
            try:
                await conn.write(char, b"\x01", response=False)
            except Exception as exc:
                self.log(f"FFD1 write ended with: {exc}")
            if not conn.is_connected:
                return
            if await conn.wait_disconnected(8.0):
                self.log("Device disconnected for OTA mode")
                return
            self.log(f"Device did not reboot (attempt {attempt}/3)")
            await asyncio.sleep(2.0)
        raise OtaError("device did not enter OTA mode")

    async def _command(
        self,
        conn: BleConnection,
        opcode: int,
        payload: bytes,
        *,
        expected_length: int,
        timeout: float = 30.0,
    ) -> bytes:
        await self._drain_notifications()
        frame = bytes([opcode]) + payload
        self.log(f"DFU command 0x{opcode:02x} ({len(frame)} bytes)")
        await conn.write(self.profile.dfu_control, frame, response=True)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            self._check_cancel()
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise OtaError(
                    f"timeout waiting for DFU response 0x{opcode:02x}"
                )
            try:
                response = await asyncio.wait_for(
                    self._notify_queue.get(), remaining
                )
            except asyncio.TimeoutError as exc:
                raise OtaError(
                    f"timeout waiting for DFU response 0x{opcode:02x}"
                ) from exc
            if (
                len(response) >= 3
                and response[0] == NOTIFY_OPCODE
                and response[1] == opcode
            ):
                if len(response) != expected_length:
                    raise OtaError(
                        f"DFU response 0x{opcode:02x} length {len(response)}, "
                        f"expected {expected_length}"
                    )
                if response[2] != SUCCESS:
                    raise OtaError(
                        f"DFU opcode 0x{opcode:02x} rejected: "
                        f"status 0x{response[2]:02x}"
                    )
                return response

    async def _write_control(
        self, conn: BleConnection, opcode: int, payload: bytes
    ) -> None:
        await conn.write(
            self.profile.dfu_control, bytes([opcode]) + payload, response=True
        )

    async def _enable_buffer_check(self, conn: BleConnection) -> int:
        response = await self._command(
            conn, OP_BUFFER_CHECK_EN, b"", expected_length=7
        )
        buffer_size = struct.unpack_from("<H", response, 3)[0]
        mtu = struct.unpack_from("<H", response, 5)[0]
        if buffer_size == 0:
            raise OtaError("device did not enable DFU buffer checking")
        self.log(f"Device buffer size={buffer_size}, reported MTU={mtu}")
        if mtu:
            self._reported_mtu = max(self._reported_mtu, mtu)
        return buffer_size

    async def _report_buffer_crc(
        self, conn: BleConnection, length: int, crc: int
    ) -> int:
        response = await self._command(
            conn,
            OP_REPORT_BUFFER_CRC,
            struct.pack("<HH", length, crc),
            expected_length=7,
        )
        return struct.unpack_from("<I", response, 3)[0]

    async def _transfer(self, conn: BleConnection) -> bool:
        self._check_cancel()
        profile = self.profile
        if conn.find_characteristic(profile.dfu_data) is None:
            raise OtaError("device has no DFU data characteristic")
        if conn.find_characteristic(profile.dfu_control) is None:
            raise OtaError("device has no DFU control point characteristic")
        await conn.start_notify(profile.dfu_control, self._on_notify)
        self.log("DFU control-point notifications enabled")
        link_mtu = conn.mtu_size
        self.log(f"Link MTU={link_mtu}")

        if self.target is Target.RTL8762D:
            buffer_size = await self._enable_buffer_check(conn)
            try:
                await self._command(
                    conn,
                    OP_CONN_PARA_UPDATE,
                    struct.pack("<HHHH", 6, 17, 0, 500),
                    expected_length=9,
                    timeout=10.0,
                )
                self.log("Connection parameters updated")
            except OtaError as exc:
                self.log(f"Connection parameter update skipped: {exc}")
            try:
                target_info = await self._command(
                    conn,
                    OP_REPORT_TARGET_INFO,
                    struct.pack("<H", self.image.image_id),
                    expected_length=11,
                )
                current_version = struct.unpack_from("<I", target_info, 3)[0]
                self.log(f"Device current image version=0x{current_version:08x}")
            except OtaError as exc:
                self.log(f"Report-target-info skipped: {exc}")
            start = profile.start_payload(
                self.image, self._aes_enabled, self.aes_key
            )
            await self._command(
                conn, OP_START_DFU, start, expected_length=3
            )
            await self._write_control(
                conn, OP_RECEIVE_IMAGE,
                profile.receive_image_payload(self.image),
            )
        else:
            start = profile.start_payload(
                self.image, self._aes_enabled, self.aes_key
            )
            await self._command(
                conn, OP_START_DFU, start, expected_length=3
            )
            await self._write_control(
                conn, OP_RECEIVE_IMAGE,
                profile.receive_image_payload(self.image),
            )
            buffer_size = await self._enable_buffer_check(conn)

        reported = self._reported_mtu
        mtu = min(link_mtu, reported) if reported else link_mtu
        mtu = max(23, mtu)
        if reported:
            self.log(f"Effective MTU={mtu} (device reported {reported})")
        data = profile.wire_data(self.image)
        total = profile.image_total_length(self.image)
        packet_size = profile.packet_size(mtu, self._aes_enabled)
        packet_delay = self.packet_delay
        if packet_delay is None:
            packet_delay = 0.010 if self.target is Target.RTL8762D else 0.002
        self.log(
            f"Transfer: {len(data)} bytes, block={buffer_size}, "
            f"packet={packet_size}, AES={'on' if self._aes_enabled else 'off'}"
        )

        offset = 0
        while offset < len(data):
            self._check_cancel()
            block = data[offset:offset + buffer_size]
            packets = profile.encode_block_packets(
                block, packet_size, self._aes_enabled, self.aes_key
            )
            wire_block = b"".join(packets)
            for packet_index, packet in enumerate(packets):
                self._check_cancel()
                try:
                    await conn.write(profile.dfu_data, packet, response=False)
                except Exception as exc:
                    failed_offset = (
                        profile.data_start_offset
                        + offset
                        + packet_index * packet_size
                    )
                    raise OtaError(
                        f"data write failed at offset {failed_offset}: {exc}"
                    ) from exc
                if packet_delay > 0:
                    await asyncio.sleep(packet_delay)
            crc = profile.block_checksum(wire_block)
            confirmed = await self._report_buffer_crc(
                conn, len(wire_block), crc
            )
            expected = profile.data_start_offset + offset + len(block)
            if confirmed != expected:
                raise OtaError(
                    f"device confirmed offset {confirmed}, expected {expected}"
                )
            offset += len(block)
            self.progress(expected, total, "正在传输固件")

        self.log("Transfer complete, validating firmware")
        await self._command(
            conn,
            OP_VALID_FW,
            profile.valid_fw_payload(self.image),
            expected_length=3,
            timeout=120.0,
        )
        self.log("Firmware validated, activating image")
        try:
            await conn.write(profile.dfu_control, bytes([OP_ACTIVE_RESET]), response=True)
        except Exception as exc:
            self.log(f"Active-image write ended with disconnect: {exc}")
        if await conn.wait_disconnected(20.0):
            self.log("Device disconnected for reboot")
        else:
            self.log("Device did not disconnect after activation; continuing")
        await conn.disconnect()
        self._conn = None

        if not self.postcheck:
            return False
        return await self._postcheck()

    async def _postcheck(self) -> bool:
        self.log("Waiting for device to reboot...")
        await asyncio.sleep(3.0)
        for attempt in range(1, 8):
            self._check_cancel()
            conn = await self._reconnect_normal()
            if conn is not None:
                try:
                    char = conn.find_characteristic(self.profile.app_version)
                    if char is not None:
                        raw = await conn.read(char)
                        if len(raw) >= 4:
                            version = struct.unpack_from("<I", raw, 0)[0]
                            self.log(
                                f"Read back app version 0x{version:08x} "
                                f"({self._format_version(version)})"
                            )
                            return version == self.image.version
                    self.log("Could not read app version characteristic FFD4")
                except Exception as exc:
                    self.log(f"Version read attempt {attempt} failed: {exc}")
                finally:
                    await conn.disconnect()
            await asyncio.sleep(2.0)
        return False

    def _format_version(self, value: int) -> str:
        if self.target is Target.RTL8762D:
            return (
                f"{value & 0xF}.{(value >> 4) & 0xFF}."
                f"{(value >> 12) & 0x7FFF}.{(value >> 27) & 0x1F}"
            )
        return (
            f"{value & 0xFF}.{(value >> 8) & 0xFF}."
            f"{(value >> 16) & 0xFFFF}"
        )

    async def _reconnect_normal(self) -> BleConnection | None:
        candidates: list[BleDevice] = [
            BleDevice(address=self._normal_address, name=self._normal_name)
        ]
        try:
            devices = await scan(timeout=5.0)
            for dev in devices:
                # Only the exact address or the stable last 6 hex digits may
                # match. Never fall back to the advertised name: several
                # watches may be named "Watch" in the same environment.
                if same_device_address(self._normal_address, dev.address):
                    candidates.append(dev)
        except Exception:
            pass
        seen: set[str] = set()
        for candidate in candidates:
            key = candidate.address.lower()
            if key in seen:
                continue
            seen.add(key)
            conn = BleConnection(candidate, timeout=8.0)
            try:
                await conn.connect()
                return conn
            except Exception:
                try:
                    await conn.disconnect()
                except Exception:
                    pass
        return None

