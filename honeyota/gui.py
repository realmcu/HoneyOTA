"""Tkinter GUI for HoneyOTA (Windows and Linux)."""

from __future__ import annotations

import asyncio
import queue
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from .aes import DEFAULT_OTA_AES_KEY, parse_aes_key
from .ble_transport import BleDevice, scan
from .firmware import FirmwareError, Target, load_firmware
from .protocol import DfuClient, OtaResult


class OtaGui:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("HoneyOTA")
        self.root.geometry("980x760")
        self.root.minsize(840, 620)

        self.events: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self.devices: dict[str, BleDevice] = {}
        self._firmware_path: str | None = None
        self._firmware_image = None
        self._client: DfuClient | None = None
        self._worker: threading.Thread | None = None
        self._busy = False
        self._scanning = False

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll_events)
        self._scan()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        main = ttk.Frame(self.root, padding=10)
        main.pack(fill=tk.BOTH, expand=True)

        top = ttk.LabelFrame(main, text="设备", padding=8)
        top.pack(fill=tk.X)

        ttk.Label(top, text="名称过滤").grid(row=0, column=0, sticky="w")
        self.filter_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.filter_var, width=22).grid(
            row=0, column=1, padx=(4, 8), sticky="w"
        )
        self.scan_btn = ttk.Button(top, text="扫描", command=self._scan)
        self.scan_btn.grid(row=0, column=2, padx=(0, 12))

        ttk.Label(top, text="目标").grid(row=0, column=3, sticky="w")
        self.target_var = tk.StringVar(value="自动")
        self.target_combo = ttk.Combobox(
            top,
            textvariable=self.target_var,
            state="readonly",
            width=14,
            values=("自动", "RTL8762D (62D)", "RTL8773G (73G)"),
        )
        self.target_combo.grid(row=0, column=4, padx=(4, 12))

        ttk.Label(top, text="模式").grid(row=0, column=5, sticky="w")
        self.mode_var = tk.StringVar(value="普通升级")
        self.mode_combo = ttk.Combobox(
            top,
            textvariable=self.mode_var,
            state="readonly",
            width=12,
            values=("普通升级", "静默升级"),
        )
        self.mode_combo.grid(row=0, column=6, padx=(4, 12))

        ttk.Label(top, text="AES").grid(row=0, column=7, sticky="w")
        self.aes_var = tk.StringVar(value="自动")
        self.aes_combo = ttk.Combobox(
            top,
            textvariable=self.aes_var,
            state="readonly",
            width=8,
            values=("自动", "开启", "关闭"),
        )
        self.aes_combo.grid(row=0, column=8, padx=(4, 0))

        ttk.Label(top, text="AES Key (hex, 留空=默认)").grid(
            row=1, column=0, sticky="w", pady=(8, 0)
        )
        self.key_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.key_var, width=70).grid(
            row=1, column=1, columnspan=8, padx=(4, 0), pady=(8, 0), sticky="we"
        )

        dev_frame = ttk.LabelFrame(main, text="扫描结果", padding=8)
        dev_frame.pack(fill=tk.BOTH, expand=False, pady=(8, 0))
        columns = ("name", "address", "rssi", "services")
        self.device_tree = ttk.Treeview(
            dev_frame, columns=columns, show="headings", height=7
        )
        for col, title, width in (
            ("name", "名称", 190),
            ("address", "地址", 160),
            ("rssi", "RSSI", 60),
            ("services", "服务", 420),
        ):
            self.device_tree.heading(col, text=title)
            self.device_tree.column(col, width=width, anchor="w")
        self.device_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        dev_scroll = ttk.Scrollbar(
            dev_frame, orient=tk.VERTICAL, command=self.device_tree.yview
        )
        self.device_tree.configure(yscrollcommand=dev_scroll.set)
        dev_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.device_tree.bind("<<TreeviewSelect>>", self._on_device_selected)

        fw_frame = ttk.LabelFrame(main, text="固件", padding=8)
        fw_frame.pack(fill=tk.X, pady=(8, 0))
        self.fw_var = tk.StringVar()
        ttk.Entry(fw_frame, textvariable=self.fw_var).pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )
        ttk.Button(fw_frame, text="浏览...", command=self._browse_firmware).pack(
            side=tk.LEFT, padx=(8, 0)
        )
        self.fw_info_var = tk.StringVar(value="尚未选择固件")
        ttk.Label(fw_frame, textvariable=self.fw_info_var).pack(
            side=tk.TOP, anchor="w", pady=(6, 0)
        )

        action = ttk.Frame(main)
        action.pack(fill=tk.X, pady=(10, 0))
        self.start_btn = ttk.Button(action, text="开始升级", command=self._start_ota)
        self.start_btn.pack(side=tk.LEFT)
        self.cancel_btn = ttk.Button(
            action, text="取消", command=self._cancel_ota, state=tk.DISABLED
        )
        self.cancel_btn.pack(side=tk.LEFT, padx=(8, 0))
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(action, textvariable=self.status_var).pack(
            side=tk.LEFT, padx=(12, 0)
        )

        self.progress = ttk.Progressbar(main, maximum=100, mode="determinate")
        self.progress.pack(fill=tk.X, pady=(6, 0))

        log_frame = ttk.LabelFrame(main, text="日志", padding=8)
        log_frame.pack(fill=tk.BOTH, expand=True, pady=(8, 0))
        self.log_text = tk.Text(
            log_frame, height=12, wrap="word", state=tk.DISABLED
        )
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        log_scroll = ttk.Scrollbar(
            log_frame, orient=tk.VERTICAL, command=self.log_text.yview
        )
        self.log_text.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    # -------------------------------------------------------------- helpers
    def _log(self, message: str) -> None:
        self.events.put(("log", message))

    def _progress(self, current: int, total: int, message: str) -> None:
        self.events.put(("progress", (current, total, message)))

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        self.start_btn.configure(state=state)
        self.scan_btn.configure(state=state)
        self.target_combo.configure(state="disabled" if busy else "readonly")
        self.mode_combo.configure(state="disabled" if busy else "readonly")
        self.aes_combo.configure(state="disabled" if busy else "readonly")
        self.cancel_btn.configure(state=tk.NORMAL if busy else tk.DISABLED)

    def _append_log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"[{stamp}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _selected_target(self) -> Target | None:
        value = self.target_var.get()
        if value.startswith("RTL8762D"):
            return Target.RTL8762D
        if value.startswith("RTL8773G"):
            return Target.RTL87X3G
        return None

    def _selected_mode(self) -> str:
        return "silent" if self.mode_var.get() == "静默升级" else "normal"

    def _selected_aes(self) -> str:
        value = self.aes_var.get()
        return {"开启": "on", "关闭": "off"}.get(value, "auto")

    def _selected_aes_key(self) -> bytes:
        text = self.key_var.get().strip()
        return parse_aes_key(text) if text else DEFAULT_OTA_AES_KEY

    def _on_device_selected(self, _event: Any) -> None:
        selection = self.device_tree.selection()
        if selection:
            device = self.devices.get(selection[0])
            if device:
                self.status_var.set(
                    f"已选择 {device.name or '?'} ({device.address})"
                )

    def _browse_firmware(self) -> None:
        path = filedialog.askopenfilename(
            title="选择 OTA 固件",
            filetypes=[("Firmware", "*.bin;*.BIN"), ("All files", "*.*")],
        )
        if not path:
            return
        self.fw_var.set(path)
        self._load_firmware(path)

    def _load_firmware(self, path: str) -> None:
        try:
            image = load_firmware(path, self._selected_target())
        except (FirmwareError, OSError) as exc:
            self._firmware_path = None
            self._firmware_image = None
            self.fw_info_var.set(f"固件无效：{exc}")
            self._log(f"固件检查失败：{exc}")
            return
        self._firmware_path = path
        self._firmware_image = image
        self.fw_info_var.set(
            f"{image.target.display_name} / {image.image_name} / "
            f"版本 {image.version_text} / {image.image_size} 字节 / "
            f"SHA256 {image.file_sha256[:16]}..."
        )
        self._log(
            f"已加载固件：{Path(path).name} "
            f"{image.target.display_name} {image.image_name} "
            f"{image.version_text} ({image.image_size} bytes)"
        )

    # ---------------------------------------------------------------- actions
    def _scan(self) -> None:
        if self._busy or self._scanning:
            return
        self._scanning = True
        self.scan_btn.configure(state=tk.DISABLED)
        self.status_var.set("正在扫描...")

        def worker() -> None:
            try:
                devices = asyncio.run(
                    scan(timeout=8.0, filter_text=self.filter_var.get() or None)
                )
                self.events.put(("scan_done", devices))
            except Exception as exc:
                self.events.put(("scan_error", exc))

        threading.Thread(target=worker, daemon=True).start()

    def _start_ota(self) -> None:
        if self._busy:
            return
        selection = self.device_tree.selection()
        if not selection:
            messagebox.showwarning("未选择设备", "请先从扫描结果中选择一个设备")
            return
        device = self.devices.get(selection[0])
        if device is None:
            return
        if not self.fw_var.get().strip():
            messagebox.showwarning("未选择固件", "请先选择 OTA 固件文件")
            return
        try:
            image = load_firmware(
                self.fw_var.get().strip(), self._selected_target()
            )
            key = self._selected_aes_key()
        except (FirmwareError, OSError, ValueError) as exc:
            messagebox.showerror("参数错误", str(exc))
            return
        self._firmware_image = image
        mode = self._selected_mode()
        mode_text = "静默升级" if mode == "silent" else "普通升级"
        if not messagebox.askyesno(
            "确认升级",
            f"设备：{device.name or '?'} ({device.address})\n"
            f"固件：{Path(self.fw_var.get()).name}\n"
            f"目标：{image.target.display_name} / {image.image_name}\n"
            f"版本：{image.version_text}\n"
            f"模式：{mode_text}\n\n"
            "开始升级？",
        ):
            return

        self._set_busy(True)
        self.progress["value"] = 0
        self.status_var.set("正在连接设备...")
        self._log(f"开始 OTA：{device.address}，{mode_text}，目标 {image.target.display_name}")
        client = DfuClient(
            image,
            silent=mode == "silent",
            aes_mode=self._selected_aes(),
            aes_key=key,
            postcheck=True,
            log=self._log,
            progress=self._progress,
        )
        self._client = client

        def worker() -> None:
            try:
                result = asyncio.run(client.run(device))
                self.events.put(("ota_done", result))
            except Exception as exc:
                self.events.put(("ota_error", exc))

        self._worker = threading.Thread(target=worker, daemon=True)
        self._worker.start()

    def _cancel_ota(self) -> None:
        if self._client is not None:
            self._client.cancel()
            self.status_var.set("正在取消...")
            self._log("请求取消 OTA")
            self.cancel_btn.configure(state=tk.DISABLED)

    # ------------------------------------------------------------- event loop
    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "log":
                    self._append_log(str(payload))
                elif kind == "progress":
                    current, total, message = payload
                    pct = int(current * 100 / total) if total else 0
                    self.progress["value"] = max(0, min(100, pct))
                    self.status_var.set(f"{message} {pct}%")
                elif kind == "scan_done":
                    self._on_scan_done(payload)
                elif kind == "scan_error":
                    self._on_scan_error(payload)
                elif kind == "ota_done":
                    self._on_ota_done(payload)
                elif kind == "ota_error":
                    self._on_ota_error(payload)
        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(100, self._poll_events)

    def _on_scan_done(self, devices: list[BleDevice]) -> None:
        self._scanning = False
        self.scan_btn.configure(state=tk.NORMAL if not self._busy else tk.DISABLED)
        self.devices.clear()
        for item in self.device_tree.get_children():
            self.device_tree.delete(item)
        for dev in devices:
            item = self.device_tree.insert(
                "",
                tk.END,
                values=(
                    dev.name or "?",
                    dev.address,
                    dev.rssi if dev.rssi is not None else 0,
                    ",".join(dev.service_uuids[:2]) or "-",
                ),
            )
            self.devices[item] = dev
        self.status_var.set(f"扫描完成，发现 {len(devices)} 个设备")
        self._log(f"扫描完成，发现 {len(devices)} 个设备")

    def _on_scan_error(self, error: Exception) -> None:
        self._scanning = False
        self.scan_btn.configure(state=tk.NORMAL if not self._busy else tk.DISABLED)
        self.status_var.set("扫描失败")
        self._log(f"扫描失败：{error}")

    def _on_ota_done(self, result: OtaResult) -> None:
        self._client = None
        self._set_busy(False)
        self.progress["value"] = 100
        self.status_var.set(result.message)
        self._log(
            f"OTA 结束：{result.message}，版本 {result.version_text}，"
            f"核验={result.verified}"
        )
        if result.verified:
            messagebox.showinfo(
                "升级成功",
                f"升级成功，设备当前版本 {result.version_text}",
            )
        else:
            messagebox.showwarning(
                "升级完成",
                f"设备已重启，但未能自动核验版本。\n"
                f"目标版本：{result.version_text}\n"
                f"{result.message}",
            )

    def _on_ota_error(self, error: Exception) -> None:
        self._client = None
        self._set_busy(False)
        self.status_var.set("升级失败")
        self._log(f"升级失败：{error}")
        messagebox.showerror("升级失败", str(error))

    def _on_close(self) -> None:
        if self._busy:
            if not messagebox.askyesno("退出", "OTA 正在进行，确定要退出吗？"):
                return
            if self._client is not None:
                self._client.cancel()
        self.root.destroy()


def run_gui() -> None:
    root = tk.Tk()
    try:
        ttk.Style().theme_use("clam")
    except tk.TclError:
        pass
    OtaGui(root)
    root.mainloop()

