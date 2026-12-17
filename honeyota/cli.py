"""Command-line interface for HoneyOTA."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .aes import DEFAULT_OTA_AES_KEY, parse_aes_key
from .ble_transport import resolve_device, scan
from .firmware import FirmwareError, Target, load_firmware
from .protocol import DfuClient, OtaCancelled, OtaError
from .targets import parse_device_info


def _target(value: str) -> Target | None:
    value = value.strip().lower()
    if value in ("auto", ""):
        return None
    if value in ("62d", "8762", "8762d", "rtl8762d"):
        return Target.RTL8762D
    if value in ("73g", "8773", "8773g", "87x3g", "rtl87x3g"):
        return Target.RTL87X3G
    raise argparse.ArgumentTypeError(f"unknown target: {value}")


def _print_image(image) -> None:
    print(f"Target:      {image.target.display_name}")
    print(f"Image:       0x{image.image_id:04x} ({image.image_name})")
    print(f"Version:     {image.version_text} (0x{image.version:08x})")
    print(f"Image size:  {image.image_size} bytes")
    print(f"Payload:     {image.payload_length} bytes")
    print(f"MP wrapped:  {'yes' if image.mp_wrapped else 'no'}")
    print(f"Data offset: {image.data_offset}")
    print(f"Control hdr: {image.control_header.hex().upper()}")
    print(f"File SHA256: {image.file_sha256}")


def cmd_scan(args: argparse.Namespace) -> int:
    devices = asyncio.run(scan(args.timeout, args.filter))
    if args.json:
        print(json.dumps([asdict(d) for d in devices], indent=2))
        return 0
    if not devices:
        print("No BLE devices found.")
        return 1
    print(f"{'RSSI':>5}  {'NAME':<22} {'ADDRESS':<18} SERVICES")
    for dev in devices:
        svc = ",".join(dev.service_uuids[:2]) if dev.service_uuids else "-"
        print(
            f"{dev.rssi if dev.rssi is not None else 0:>5}  "
            f"{(dev.name or '?')[:22]:<22} {dev.address:<18} {svc}"
        )
        if args.verbose and dev.manufacturer_data:
            print(
                "       manufacturer: "
                + ", ".join(
                    f"0x{k:04x}={v.hex()}"
                    for k, v in dev.manufacturer_data.items()
                )
            )
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    try:
        image = load_firmware(args.firmware, _target(args.target))
    except (FirmwareError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        data = {
            "target": image.target.value,
            "image_id": image.image_id,
            "image_name": image.image_name,
            "version": image.version,
            "version_text": image.version_text,
            "image_size": image.image_size,
            "payload_length": image.payload_length,
            "mp_wrapped": image.mp_wrapped,
            "data_offset": image.data_offset,
            "control_header": image.control_header.hex(),
            "file_sha256": image.file_sha256,
            "image_sha256": image.image_sha256,
            "extra": image.extra,
        }
        print(json.dumps(data, indent=2, default=str))
        return 0
    _print_image(image)
    return 0


def _progress_printer():
    last = -1

    def report(current: int, total: int, message: str) -> None:
        nonlocal last
        if total <= 0:
            return
        pct = int(current * 100 / total)
        if pct == 100 or pct >= last + 5:
            last = pct
            print(f"[{pct:3d}%] {current}/{total} {message}", flush=True)

    return report


def cmd_ota(args: argparse.Namespace) -> int:
    try:
        image = load_firmware(args.firmware, _target(args.target))
    except (FirmwareError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    try:
        key = parse_aes_key(args.key) if args.key else DEFAULT_OTA_AES_KEY
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Firmware: {Path(args.firmware).name}")
    _print_image(image)
    print()
    if not args.yes:
        answer = input(
            f"Flash {image.version_text} to {args.device} "
            f"in {args.mode} mode? [y/N] "
        ).strip().lower()
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return 2

    async def run() -> int:
        device = await resolve_device(args.device, args.scan_time)
        print(f"Device: {device.name or '?'} ({device.address})")
        client = DfuClient(
            image,
            silent=args.mode == "silent",
            aes_mode=args.aes,
            aes_key=key,
            postcheck=not args.no_postcheck,
            scan_timeout=args.scan_timeout,
            packet_delay=args.packet_delay,
            log=lambda msg: print(msg, flush=True),
            progress=_progress_printer(),
        )
        try:
            result = await client.run(device)
        except asyncio.CancelledError:
            raise OtaCancelled("OTA cancelled")
        print()
        print(
            f"{'SUCCESS' if result.success else 'FAILED'}: {result.message}"
        )
        print(
            f"Version: {result.version_text} "
            f"(0x{(result.version or 0):08x}), verified={result.verified}"
        )
        return 0 if result.success else 1

    try:
        return asyncio.run(run())
    except KeyboardInterrupt:
        print("\nCancelled by user.", file=sys.stderr)
        return 130
    except (OtaCancelled, OtaError, RuntimeError) as exc:
        print(f"\nerror: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"\nerror: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


def cmd_gui(_args: argparse.Namespace) -> int:
    try:
        from .gui import run_gui
    except Exception as exc:
        print(f"error: cannot start GUI: {exc}", file=sys.stderr)
        return 1
    run_gui()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="honeyota",
        description=(
            "HoneyOTA: RTL8762D / RTL8773G BLE OTA tool (normal and silent OTA, "
            "Windows and Linux)"
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan BLE devices")
    p_scan.add_argument("--timeout", type=float, default=8.0)
    p_scan.add_argument("--filter", default=None)
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("-v", "--verbose", action="store_true")
    p_scan.set_defaults(func=cmd_scan)

    p_inspect = sub.add_parser("inspect", help="inspect an OTA firmware file")
    p_inspect.add_argument("firmware")
    p_inspect.add_argument("--target", default="auto")
    p_inspect.add_argument("--json", action="store_true")
    p_inspect.set_defaults(func=cmd_inspect)

    p_ota = sub.add_parser("ota", help="perform an OTA update")
    p_ota.add_argument("--device", required=True, help="BLE address or name")
    p_ota.add_argument("--firmware", required=True, help="app_MP.bin / app.bin")
    p_ota.add_argument(
        "--target", default="auto", type=str, help="auto, 62d or 73g"
    )
    p_ota.add_argument(
        "--mode", choices=("normal", "silent"), default="normal"
    )
    p_ota.add_argument(
        "--aes",
        choices=("auto", "on", "off"),
        default="auto",
        help="AES-ECB OTA encryption (auto uses FFF1)",
    )
    p_ota.add_argument(
        "--key",
        default=None,
                help="AES key in hex (default: built-in OTA AES key)",
    )
    p_ota.add_argument("--no-postcheck", action="store_true")
    p_ota.add_argument("--scan-time", type=float, default=8.0)
    p_ota.add_argument("--scan-timeout", type=float, default=30.0)
    p_ota.add_argument("--packet-delay", type=float, default=None)
    p_ota.add_argument("-y", "--yes", action="store_true")
    p_ota.set_defaults(func=cmd_ota)

    p_gui = sub.add_parser("gui", help="open the graphical interface")
    p_gui.set_defaults(func=cmd_gui)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FirmwareError, OtaError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

