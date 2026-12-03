# Mini-Proxifier

[![Build Windows Binaries](https://github.com/Fuyaoyao-main/mini-proxifier/actions/workflows/build.yml/badge.svg)](https://github.com/Fuyaoyao-main/mini-proxifier/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

一个轻量级、开源的 Windows **进程级透明代理桌面应用**（迷你版 Proxifier）—— 基于 **纯 Go（零 CGO） + WinDivert 2.2 + Microsoft WebView2** 构建，单文件仅约 **8 MB**。

> 适用于不想开启全局 TUN 虚拟网卡、但希望将特定桌面程序或命令行进程（例如不支持环境变量代理的 Go/Electron/原生应用）精准路由到固定 SOCKS5 / HTTP 代理通道的场景。

---

## 核心特性

- **纯进程级分流，零虚拟网卡、不改系统 DNS**：仅在内核态拦截命中规则进程的出站 TCP 流量；入站下载流量、本地回环 (`127.0.0.1`)、局域网私有 IP 及未命中进程全部零介入。
- **WinDivert 2.2 `streamdump` 地址翻转 NAT**：直接复用 Windows 原生 TCP 协议栈，支持 IPv4 / IPv6，无需用户态 lwIP/gVisor 协议栈开销。
- **内置 TLS SNI & HTTP Host 域名嗅探**：自动从首包无损提取明文域名，通过 SOCKS5 (`ATYP=0x03`) 或 HTTP CONNECT 交给上游代理做远程 DNS 解析，规避本地 DNS 污染。
- **系统代理接管模式（零轮询守卫）**：可选在引擎运行时自动关闭 Windows 系统代理，并通过 `RegNotifyChangeKeyValue` 实时防止上游代理客户端重启时重新勾回；停止或退出时可自动还原原状态，便于将多浏览器与桌面软件的分流 100% 收口在 Mini-Proxifier 规则表内。
- **代理进程 UDP 443（QUIC）自动阻断**：针对命中代理/阻断规则的进程自动丢弃 UDP 443，迫使 Chrome / Electron 瞬间回退 TCP 443 走代理与 SNI 分流；直连进程（如 Edge）零介入，完整保留原生 HTTP/3 加速。
- **Proxifier 风格原生桌面 GUI + 系统托盘**：
  - **实时连接监控与 60s 流量折线图**：按进程/PID 实时追踪域名、匹配规则、代理通道、上传/下载字节与连接耗时，点击连接可一键创建规则；
  - **可视化分流规则（保存即热重载）**：支持规则启用开关、优先级排序、`Default` 兜底策略，以及**本机运行中进程选择器**；
  - **代理服务器管理 & 一键端到端测速**：支持 SOCKS5 / HTTP CONNECT（含账密认证）与真实 HTTPS 探测延迟测量；
  - **高分屏锐利渲染（Per-Monitor V2 DPI）**：完整支持 125% / 150% / 200% Windows 缩放，系统托盘常驻、关窗隐入托盘、托盘右键启停与安全退出卸载驱动。
- **双形态交付**：提供图形界面版 `MiniProxifier.exe` 与纯命令行版 `mini-proxifier.exe`，附带 `stop-emergency.bat` 一键驱动清理脚本。

---

## 快速开始

### 1. 准备 WinDivert 2.2 驱动（仅需一次）

本仓库不捆绑第三方内核驱动二进制。请从官方页面下载 **WinDivert 2.2.2**：

1. 访问 [basil00/WinDivert Releases (v2.2.2)](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 下载 `WinDivert-2.2.2-A.zip`。
2. 解压出 `x64\WinDivert.dll` 和 `x64\WinDivert64.sys`，放到 `MiniProxifier.exe` 同级目录。
   > 注：由于 `WinDivert64.sys` 为网络包过滤驱动，部分杀毒软件可能将其提示为 PUA，必要时可将程序目录添加到安全软件排除项。

### 2. 配置与启动

1. 确保本地上游代理端口已开启（例如 Clash / Mihomo / v2rayN / sing-box 的本地 SOCKS5 或 HTTP 端口，且处于**非 TUN 模式**）。
2. 复制 `config.example.json` 为 `config.json` 并按需修改（首次运行 `MiniProxifier.exe` 时若不存在 `config.json` 也会自动生成默认配置）。
3. 双击 **`MiniProxifier.exe`**（或运行 `run-gui-admin.bat` 授予管理员权限）：
   - 以标准用户启动时，可自由编辑规则与测速代理，点击「提权启动接管」即可触发 UAC 提权并开始拦截；
   - 点击窗口右上角 `X` 默认最小化到右下角系统托盘运行；右键托盘图标选择 **「退出并卸载驱动」** 即可彻底退出并释放 WinDivert 句柄。

---

## 从源码构建（Windows amd64）

前置依赖：**Go 1.25+**、**Node.js 20+**（无需 GCC / CGO）。

```powershell
# 一键构建前端、生成 Windows DPI Manifest/图标资源、运行全部测试并编译 GUI + CLI
.\build.ps1
```

或分步执行：

```powershell
# 1. 构建前端（产物输出至 internal/ui/dist）
cd frontend
npm ci
npm run build
cd ..

# 2. 生成 Windows Per-Monitor V2 DPI 清单与图标资源（可选但推荐）
$env:CGO_ENABLED = "0"
go run github.com/akavel/rsrc@v0.10.2 `
  -arch amd64 `
  -manifest "cmd/mini-proxifier-gui/MiniProxifier.manifest" `
  -ico "MiniProxifier.ico" `
  -o "cmd/mini-proxifier-gui/rsrc_windows_amd64.syso"

# 3. 运行单元测试
go vet ./...
go test -v ./...

# 4. 编译桌面版（隐藏控制台窗口）与命令行版
go build -trimpath -ldflags "-H windowsgui -s -w" -o MiniProxifier.exe ./cmd/mini-proxifier-gui
go build -trimpath -ldflags "-s -w" -o mini-proxifier.exe ./cmd/mini-proxifier
```

---

## 项目结构

```text
mini-proxifier/
├── cmd/
│   ├── mini-proxifier-gui/   # 原生 WebView2 桌面应用入口 + Windows DPI Manifest
│   └── mini-proxifier/       # 轻量命令行版入口
├── frontend/                 # React + TypeScript + Vite 桌面前端源码
├── internal/
│   ├── app/                  # 引擎生命周期管理与配置热重载协调器
│   ├── config/               # JSON 配置加载、校验、原子保存与规则匹配器
│   ├── console/              # Windows 控制台 QuickEdit 防冻结与异步日志
│   ├── engine/               # WinDivert SOCKET + NETWORK 透明反射 NAT 引擎
│   ├── proc/                 # Win32 进程名/路径解析、TCP 表兜底、运行中进程扫描与提权
│   ├── server/               # 本地 loopback HTTP REST API + SSE 实时推送服务
│   ├── sniff/                # TLS ClientHello SNI & HTTP Host 无损嗅探
│   ├── sysproxy/             # Windows 系统代理读写、WinINet 刷新与注册表守卫
│   ├── telemetry/            # 实时连接表、60s 流量速率采样器与日志环形缓冲
│   ├── tray/                 # 纯 Go Win32 系统托盘、Per-Monitor V2 DPI 与图标渲染
│   ├── ui/                   # go:embed 嵌入式前端资源包装
│   ├── upstream/             # SOCKS5 / HTTP CONNECT 拨号器与端到端测速器
│   └── windivert/            # 纯 Go WinDivert 2.2 ABI 动态绑定（80 字节精确对齐）
├── third_party/windivert/    # WinDivert 2.2 官方头文件参考 (LGPLv3 / GPLv2)
├── config.example.json       # 示例配置模板
├── build.ps1                 # 一键构建脚本
├── run-gui-admin.bat         # 提权启动桌面版
└── stop-emergency.bat        # 一键停止并卸载 WinDivert 驱动急救脚本
```

---

## 开源协议与致谢

- 本项目源码基于 [MIT License](LICENSE) 开源。
- 内核态包拦截驱动基于 [WinDivert](https://github.com/basil00/WinDivert)（LGPLv3 / GPLv2），`third_party/windivert/windivert.h` 保留其原始版权与协议声明。
- Windows 原生 WebView2 纯 Go 绑定使用 [jchv/go-webview2](https://github.com/jchv/go-webview2)（MIT）。
