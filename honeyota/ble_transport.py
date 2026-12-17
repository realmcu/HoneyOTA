"""BLE scan/connect helpers built on bleak (Windows + Linux)."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData


@dataclass
class BleDevice:
    address: str
    name: str
    rssi: int | None = None
    service_uuids: list[str] = field(default_factory=list)
    manufacturer_data: dict[int, bytes] = field(default_factory=dict)
    device: BLEDevice | None = None


def _adv_to_device(device: BLEDevice, adv: AdvertisementData) -> BleDevice:
    return BleDevice(
        address=device.address,
        name=(adv.local_name or device.name or "").strip(),
        rssi=adv.rssi,
        service_uuids=list(adv.service_uuids or []),
        manufacturer_data=dict(adv.manufacturer_data or {}),
        device=device,
    )


async def scan(
    timeout: float = 8.0, filter_text: str | None = None
) -> list[BleDevice]:
    results = await BleakScanner.discover(timeout=timeout, return_adv=True)
    devices = [_adv_to_device(dev, adv) for dev, adv in results.values()]
    if filter_text:
        needle = filter_text.strip().lower()
        devices = [
            d for d in devices
            if needle in d.name.lower() or needle in d.address.lower()
        ]
    devices.sort(key=lambda d: (d.name == "", -(d.rssi if d.rssi is not None else -999)))
    return devices


def _looks_like_address(text: str) -> bool:
    compact = re.sub(r"[^0-9a-fA-F]", "", text)
    return len(compact) == 12


async def resolve_device(
    selector: str, timeout: float = 8.0
) -> BleDevice:
    devices = await scan(timeout=timeout, filter_text=selector)
    exact = [d for d in devices if d.address.lower() == selector.lower()]
    if exact:
        return exact[0]
    if len(devices) == 1:
        return devices[0]
    if len(devices) > 1:
        names = ", ".join(f"{d.name or '?'} ({d.address})" for d in devices[:8])
        raise RuntimeError(f"multiple devices match '{selector}': {names}")
    if _looks_like_address(selector):
        return BleDevice(address=selector, name="")
    raise RuntimeError(f"no BLE device matches '{selector}'")


async def find_ota_device(
    profile,
    normal_address: str,
    timeout: float = 30.0,
) -> BleDevice:
    """Find the device after the FFD1=1 switch / reboot."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    last_error: Exception | None = None
    while loop.time() < deadline:
        remaining = max(1.0, min(6.0, deadline - loop.time()))
        try:
            results = await BleakScanner.discover(
                timeout=remaining, return_adv=True
            )
            for device, adv in results.values():
                if profile.match_ota_advertisement(adv, normal_address):
                    return _adv_to_device(device, adv)
        except Exception as exc:  # keep scanning across adapter hiccups
            last_error = exc
        await asyncio.sleep(0.5)
    suffix = f": {last_error}" if last_error else ""
    raise RuntimeError(
        f"OTA-mode advertisement not found within {timeout:.0f}s{suffix}"
    )


class BleConnection:
    def __init__(
        self,
        device: BleDevice | str,
        *,
        timeout: float = 30.0,
    ) -> None:
        target = device.device if isinstance(device, BleDevice) and device.device else (
            device.address if isinstance(device, BleDevice) else device
        )
        self._timeout = timeout
        self._disconnected = asyncio.Event()
        self.client = BleakClient(
            target,
            disconnected_callback=self._on_disconnect,
            timeout=timeout,
        )

    def _on_disconnect(self, _client: BleakClient) -> None:
        self._disconnected.set()

    @property
    def is_connected(self) -> bool:
        return bool(self.client.is_connected)

    @property
    def mtu_size(self) -> int:
        try:
            return int(self.client.mtu_size) or 23
        except Exception:
            return 23

    async def connect(self) -> None:
        self._disconnected.clear()
        await asyncio.wait_for(self.client.connect(), self._timeout)
        # Trigger service discovery immediately, not on first characteristic use.
        _ = self.client.services
        # BlueZ returns 23 until AcquireWrite/AcquireNotify is called.  This is
        # the workaround used by bleak's own mtu_size example; WinRT already
        # reports the negotiated value and has no _acquire_mtu().
        backend = getattr(self.client, "_backend", None)
        acquire = getattr(backend, "_acquire_mtu", None)
        if acquire is not None:
            try:
                await asyncio.wait_for(acquire(), 10.0)
            except Exception:
                pass

    async def disconnect(self) -> None:
        try:
            if self.client.is_connected:
                await asyncio.wait_for(self.client.disconnect(), 10.0)
        except Exception:
            pass
        finally:
            self._disconnected.set()

    async def wait_disconnected(self, timeout: float) -> bool:
        try:
            await asyncio.wait_for(self._disconnected.wait(), timeout)
            return True
        except asyncio.TimeoutError:
            return False

    def has_service(self, uuid: str) -> bool:
        return any(
            str(service.uuid).lower() == uuid.lower()
            for service in self.client.services
        )

    def find_characteristic(self, uuid: str) -> str | None:
        for service in self.client.services:
            for char in service.characteristics:
                if str(char.uuid).lower() == uuid.lower():
                    return str(char.uuid)
        return None

    async def read(self, uuid: str) -> bytes:
        return bytes(
            await asyncio.wait_for(self.client.read_gatt_char(uuid), 10.0)
        )

    async def write(
        self, uuid: str, data: bytes, *, response: bool = False
    ) -> None:
        await asyncio.wait_for(
            self.client.write_gatt_char(uuid, data, response=response), 10.0
        )

    async def start_notify(
        self, uuid: str, callback: Callable[[bytes], Awaitable[None] | None]
    ) -> None:
        def _cb(_char, data: bytearray) -> None:
            result = callback(bytes(data))
            if asyncio.iscoroutine(result):
                asyncio.create_task(result)

        await asyncio.wait_for(self.client.start_notify(uuid, _cb), 10.0)

    async def stop_notify(self, uuid: str) -> None:
        try:
            await asyncio.wait_for(self.client.stop_notify(uuid), 5.0)
        except Exception:
            pass

