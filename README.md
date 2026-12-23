# Mini-Proxifier

[![Build Windows Binaries](https://github.com/Fuyaoyao-main/mini-proxifier/actions/workflows/build.yml/badge.svg)](https://github.com/Fuyaoyao-main/mini-proxifier/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Mini-Proxifier 是 Windows 上按进程规则选择 TCP 直连、代理或阻断的轻量级开源桌面工具（基于 **纯 Go 零 CGO + WinDivert 2.2 + Microsoft WebView2**）。

> **适用边界与透明说明**：运行时，WinDivert 会将匹配过滤条件的非回环出站单播 TCP 和 UDP 交给本程序做进程判定（DHCP/DHCPv6、广播、组播、Link-Local 与 mDNS/SSDP/LLMNR/NetBIOS 等接口作用域流量在内核层直接跳过，不经用户态重注入），因此未命中代理规则的普通出站流量也会经由本程序快速回注（入站与回环流量不经过用户态）。UDP 仅支持针对规则的放行、阻断与 DNS 转发。可选的系统 DNS 分流（默认关闭）开启后会影响使用 Windows 共享解析服务（`svchost.exe` / Dnscache）的应用。部分瞬时连接若无法解析进程归属，会按 `unresolved_owner_policy` 策略处理（默认直连，可设为阻断），请勿将其当作内核级断网保护或强制隔离工具。

---

## 核心特性

- **进程级 TCP 分流（SOCKS5 / HTTP CONNECT）**：按进程名、完整路径通配符及目标端口自上而下匹配，支持 `proxy`、`direct`、`block` 三种动作与多方案管理；内置 `NtQuerySystemInformation` 回退机制以识别受保护的 Windows 系统服务进程。
- **WinDivert 2.2 `streamdump` 地址翻转 NAT**：复用 Windows 原生 TCP 协议栈，支持 IPv4 / IPv6（若本机 IPv6 监听不可用，自动收窄过滤器为 IPv4-only 并在界面明示，或启用严格双栈模式拒绝启动），并在内核过滤层直接放过 DHCP/广播/组播/链路本地流量以兼容多网卡与虚拟机环境。
- **无损 TLS SNI & HTTP Host 域名嗅探**：支持跨 TCP 分片增补读取，仅在确认完整合法主机名后交由上游代理远程解析，未确认时安全回退原目标 IP，且完整回放首包字节。
- **可选防泄露与高可用 DNS 增强（显式配置、边界透明）**：
  - 代理进程 UDP 443（QUIC）阻断与公网非 DNS UDP 阻断（显式 `block` 规则始终优先于代理兼容性开关）；
  - 代理进程 UDP/TCP 53 DNS 经由上游 DoH 或 TCP-over-Proxy 转发，内置遵循 TTL/SOA 规范且区分递归/DNSSEC 标志的内存缓存、Singleflight 并发查询合并、三档策略可控的公共 DoH 故障转移（默认仅同服务商回退）与诚实汇报主备状态的启动异步探活；
  - 可选 Windows 共享 DNS（`svchost.exe`）接管（**默认关闭**，开启前明示影响范围，UDP 与 TCP 逐条查询共用同一分流判定）；
  - 可选 Windows 手动代理开关（`HKCU\...\ProxyEnable`）接管守卫：先注册监听就绪再修改开关，停止与启动失败回滚均检测外部并发改写冲突后再还原，且跨会话严格隔离恢复责任。
- **代理节点管理与一键切换**：
  - 支持经由代理查询节点出口 IP / 地理归属 / ASN 及检测 Google `.com.hk` 区域重定向；
  - 代理卡片展示规则与方案引用徽标，支持一键批量切换默认代理、活跃规则、系统 DNS 及所有方案引用。
- **本机受控管理接口与凭据保护**：
  - 管理界面仅绑定本机回环地址，禁用开发跨域放行，校验 `Host` 与跨来源保护，通过 WebView2 原生通道交换 `HttpOnly + SameSite=Strict` 会话与 CSRF 令牌；
  - 上游代理密码落盘使用当前用户范围的 Windows DPAPI 加密，API 响应永不回传密码原文。
- **原生桌面 GUI + 系统托盘 + 命令行双形态**：实时连接监控、60s 流量折线图、运行中进程选择器、分阶段代理连通性测速、容量轮换日志与真实状态回报的驱动急救脚本。

查看各版本详细变更记录请见 [CHANGELOG.md](CHANGELOG.md)。

---

## 快速开始

### 1. 准备 WinDivert 2.2 驱动（仅需一次）

本仓库不捆绑第三方内核驱动二进制。请从官方发布页下载 **WinDivert 2.2.2**：

1. 访问 [basil00/WinDivert Releases (v2.2.2)](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 下载 `WinDivert-2.2.2-A.zip`，并核对官方发布页文件摘要与数字签名。
2. 解压出 `x64\WinDivert.dll` 和 `x64\WinDivert64.sys`，放到 `MiniProxifier.exe` 同级目录（程序仅从可执行文件所在受控目录按绝对路径安全加载，不回退系统搜索路径）。
3. 建议将程序放在受控只读目录中；默认情况下，用户可写的配置文件与轮换日志会自动存放在 `%LOCALAPPDATA%\MiniProxifier\`（若程序同级已存在便携版 `config.json` 则优先沿用）。请勿将整个用户可写目录添加到安全软件排除项。

### 2. 配置与启动

1. 确保本地上游代理端口已开启（例如 Clash / Mihomo / v2rayN / sing-box 的本地 SOCKS5 或 HTTP 端口，且处于**非 TUN 模式**）。
2. 双击 **`MiniProxifier.exe`**（或运行 `run-gui-admin.bat` 授予管理员权限）：
   - 以标准用户启动时，可编辑规则与测速代理，点击「提权启动接管」会携带当前绝对配置路径发起 UAC 提权，待新实例确认加载完成后原实例自动退出；
   - 点击窗口右上角 `X` 默认最小化到系统托盘；右键托盘图标选择 **「退出 Mini-Proxifier」** 即可干净释放自身 WinDivert 句柄并还原手动代理开关。
   - 若遇到异常残留驱动，可使用界面「立即清理驱动」或管理员运行 `stop-emergency.bat`，每一步停止与注销结果都会如实报告。

---

## 从源码构建（Windows amd64）

前置依赖：**Go 1.25+**、**Node.js 22+**（发行版编译无需 GCC / CGO；竞态测试 `go test -race` 需启用 CGO 与兼容 C 编译器）。

```powershell
# 一键构建前端、生成 Windows DPI Manifest/图标资源、运行 vet/测试并编译 GUI + CLI
.\build.ps1
```

---

## 开源协议与致谢

- 本项目源码基于 [MIT License](LICENSE) 开源。
- 内核态包拦截驱动基于 [WinDivert](https://github.com/basil00/WinDivert)（LGPLv3 / GPLv2），`third_party/windivert/windivert.h` 保留其原始版权与协议声明。
- Windows 原生 WebView2 纯 Go 绑定使用 [jchv/go-webview2](https://github.com/jchv/go-webview2)（MIT）。
