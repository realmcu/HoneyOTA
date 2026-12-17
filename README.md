# HoneyOTA

HoneyOTA 是一个跨平台（Windows / Linux）的 Python 工具，用于 Realtek
RTL8762D（62D）与 RTL8773G（73G）的 BLE OTA 升级。提供命令行和 Tkinter
图形界面两种方式，支持普通 OTA（切换到专用 OTA 模式）和静默 OTA（在现有
正常连接上执行 DFU）。

## 功能特性

- 支持目标：`RTL8762D`（62D）与 `RTL8773G`（73G），固件类型自动识别
- 支持模式：`normal`（写 FFD1 切换 OTA 模式后执行 DFU）与 `silent`
  （在现有正常连接上执行 DFU）
- 固件解析：62D 的 `app.bin` / `app_MP.bin`，73G 的裸 `IMGHDR` /
  MP 包装包，校验头部、版本以及 SHA-256
- AES-256-ECB OTA 加密（`auto` / `on` / `off`，内置默认 OTA 密钥，也支持自定义密钥）
- MTU 协商、buffer 大小与分块 CRC 校验、升级后通过 FFD4 回读版本
- 命令行与 Tkinter 图形界面共用同一套协议实现

## 环境要求

- Python 3.10+
- `bleak`（Linux 使用 BlueZ，Windows 使用 WinRT）
- `pycryptodome`
- Linux：Bluetooth / BlueZ，以及 Tkinter（`sudo apt install python3-tk`）
- Windows：支持 BLE 的蓝牙适配器，并给终端/程序授予蓝牙权限

## 安装

```bash
cd HoneyOTA
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt      # Linux
```

Windows：

```powershell
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

可选的可编辑安装（会生成 `honeyota` 命令）：

```bash
.venv/bin/pip install -e .
.venv/bin/honeyota --help
```

不安装也可以直接运行：`python honeyota.py ...`

## 命令行用法

扫描 BLE 设备：

```bash
python honeyota.py scan --timeout 8 --filter WB
```

查看 OTA 固件信息：

```bash
python honeyota.py inspect app_MP.bin --target auto
```

普通 OTA（62D）：

```bash
python honeyota.py ota \
  --device WB-8762D \
  --firmware app_MP_1.8.4.31.bin \
  --target 62d --mode normal -y
```

静默 OTA（62D，在正常连接上直接跑 DFU）：

```bash
python honeyota.py ota \
  --device WB-8762D \
  --firmware app_MP_1.8.5.31.bin \
  --target 62d --mode silent -y
```

73G OTA：

```bash
python honeyota.py ota \
  --device Watch-XXXX \
  --firmware watch_rtl8773g_app_mp.bin \
  --target 73g --mode normal -y
```

常用参数：

- `--target auto|62d|73g`：目标型号，`auto` 按固件自动识别
- `--mode normal|silent`：普通升级 / 静默升级
- `--aes auto|on|off`：`auto` 根据设备 FFF1 信息自动决定
- `--key <hex>`：16/24/32 字节 AES 密钥，默认使用内置 OTA 密钥
- `--no-postcheck`：跳过升级重启后的 FFD4 版本回读
- `--packet-delay <seconds>`：调整 BLE 数据包发送间隔

## 图形界面

```bash
python honeyota.py gui
```

图形界面提供：设备扫描与过滤、目标/模式/AES 选择、固件选择与解析信息展示、
进度条、日志窗口以及取消升级。

## 工作原理

62D 普通 OTA：

1. 连接广播设备，读取 FFF1（AES / buffer check / MTU）。
2. 写 `FFD1=1`，设备复位进入 OTA 模式并广播 `BeeTgt`。
3. 连接 OTA 模式设备并执行 DFU：
   `BUFFER_CHECK_EN (0x09)` -> `CONN_PARA_UPDATE (0x07)` ->
   `REPORT_TARGET_INFO (0x06)` -> `START_DFU (0x01)` ->
   `RECEIVE_FW_IMAGE (0x02)` -> 数据传输 + `REPORT_BUFFER_CRC (0x0A)` ->
   `VALID_FW (0x03)` -> `ACTIVE_IMAGE_RESET (0x04)`。
4. 重新连接，回读 FFD4 校验应用版本。

62D 静默 OTA 跳过第 2 步，直接在现有的正常连接上执行 DFU。

73G 普通 OTA 会广播 `BeTgt`（通过 manufacturer data 0x005D 包含原设备地址来匹配）；
静默 OTA 在当前连接上执行 DFU。

## 测试

```bash
python -m unittest discover -s tests -v
```

## 目录结构

```text
honeyota/
  aes.py            AES-ECB 辅助函数（按块加密）
  firmware.py       62D / 73G 固件解析
  targets.py        UUID、设备信息、各型号 DFU 组包
  ble_transport.py  bleak 扫描/连接封装（BlueZ + WinRT）
  protocol.py       DFU 状态机（normal + silent）
  cli.py            命令行接口
  gui.py            Tkinter 图形界面
honeyota.py         启动脚本
tests/              单元测试
```

