# HoneyOTA

HoneyOTA is a cross-platform (Windows / Linux) Python tool for Realtek
RTL8762D (62D) and RTL8773G (73G) BLE OTA updates. It provides both a
command line interface and a Tkinter GUI, and supports normal OTA (switch to
the dedicated OTA image) as well as silent OTA (DFU on the existing normal
connection).

## Features

- Targets: `RTL8762D` (62D) and `RTL8773G` (73G), auto-detected from firmware
- Modes: `normal` (FFD1 OTA-mode switch + DFU) and `silent` (DFU on the
  current connection)
- Firmware parsing: 62D `app.bin` / `app_MP.bin`, 73G raw `IMGHDR` /
  MP-wrapped packages, header/version/SHA-256 validation
- AES-256-ECB OTA encryption (auto/on/off, default Realtek OTA key, custom key)
- MTU negotiation, buffer-size + CRC block verification, post-OTA version
  readback (FFD4)
- CLI and Tkinter GUI sharing the same protocol implementation

## Requirements

- Python 3.10+
- `bleak` (BLE backend: BlueZ on Linux, WinRT on Windows)
- `pycryptodome`
- Linux: Bluetooth/BlueZ, Tkinter (`sudo apt install python3-tk`)
- Windows: BLE-capable Bluetooth adapter, Bluetooth permission for the
  terminal/app

## Installation

```bash
cd HoneyOTA
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt      # Linux
```

Windows:

```powershell
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

Optional editable install (adds the `honeyota` command):

```bash
.venv/bin/pip install -e .
.venv/bin/honeyota --help
```

You can also run without installing: `python honeyota.py ...`

## CLI Usage

Scan for BLE devices:

```bash
python honeyota.py scan --timeout 8 --filter WB
```

Inspect an OTA firmware file:

```bash
python honeyota.py inspect app_MP.bin --target auto
```

Normal OTA (62D):

```bash
python honeyota.py ota \
  --device WB-8762D \
  --firmware app_MP_1.8.4.31.bin \
  --target 62d --mode normal -y
```

Silent OTA (62D, DFU on the normal connection):

```bash
python honeyota.py ota \
  --device WB-8762D \
  --firmware app_MP_1.8.5.31.bin \
  --target 62d --mode silent -y
```

73G OTA:

```bash
python honeyota.py ota \
  --device Watch-XXXX \
  --firmware watch_rtl8773g_app_mp.bin \
  --target 73g --mode normal -y
```

Common options:

- `--target auto|62d|73g`
- `--mode normal|silent`
- `--aes auto|on|off` (auto uses the device FFF1 record)
- `--key <hex>` (16/24/32-byte AES key; default is the built-in OTA key)
- `--no-postcheck` skip the FFD4 version readback after reboot
- `--packet-delay <seconds>` override the BLE write pacing

## GUI

```bash
python honeyota.py gui
```

The GUI provides device scanning/filtering, target/mode/AES selection, firmware
selection and parsing summary, progress bar, log view and cancel.

## How It Works

62D normal OTA:

1. Connect to the advertising device, read FFF1 (AES / buffer-check / MTU).
2. Write `FFD1=1`; the device resets into OTA mode and advertises `BeeTgt`.
3. Connect to the OTA-mode device and run DFU:
   `BUFFER_CHECK_EN (0x09)` -> `CONN_PARA_UPDATE (0x07)` ->
   `REPORT_TARGET_INFO (0x06)` -> `START_DFU (0x01)` ->
   `RECEIVE_FW_IMAGE (0x02)` -> data + `REPORT_BUFFER_CRC (0x0A)` ->
   `VALID_FW (0x03)` -> `ACTIVE_IMAGE_RESET (0x04)`.
4. Reconnect and verify the FFD4 application version.

62D silent OTA skips step 2 and runs DFU on the existing normal connection.

73G normal OTA broadcasts `BeTgt` (matched by manufacturer data 0x005D
containing the original address); silent OTA runs DFU on the current link.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Layout

```text
honeyota/
  aes.py            AES-ECB helpers (block-wise encryption)
  firmware.py       62D / 73G image parsers
  targets.py        UUIDs, device info, per-target DFU framing
  ble_transport.py  bleak scan/connect wrapper (BlueZ + WinRT)
  protocol.py       DFU state machine (normal + silent)
  cli.py            command line interface
  gui.py            Tkinter GUI
honeyota.py         launcher script
tests/              unit tests
```

