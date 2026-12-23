# Changelog

All notable changes to **Mini-Proxifier** are documented in this file.

## [0.6.0] - 2026-12-22

### Added
- **代理节点出口检测与 Google 区域/香港跳转识别**：
  - 新增 `POST /api/proxies/check-node` 接口与前端节点检测面板（`ProxyNodeInspector`），通过指定上游代理查询出口 IP、国家/地区、城市、ASN/ISP 等信息（支持多数据源自动回退）。
  - 支持检测 `www.google.com` 是否发生 `.com.hk` 重定向及页面底部地区标识（含 `O3yKUb` 区域页脚）。
- **一键切换代理与引用统计徽标**：
  - 代理列表卡片展示当前节点的引用计数徽标（默认代理、活跃规则、系统 DNS 及各方案引用情况）。
  - 新增一键批量切换弹窗（`ProxySwitchModal`），支持带变更预览地批量迁移默认代理、活跃代理规则、系统 DNS 及所有已保存方案中的代理引用。
- **DNS / DoH 高可用与抗抖动增强**：
  - 新增并发单问题 UDP DNS **Singleflight 合并**，将并发重复查询与重传合并至同一上游请求，降低代理建连压力与队列拥塞。
  - 新增公共 DoH **多端点自动故障转移（Failover）与指数冷却恢复**（严格经由同一上游代理，零泄露；自定义私有 DoH 地址不会回退至公共端点），并支持陈旧连接快速重试。
  - 引擎启动时异步探测上游 DoH 端点连通性与延迟并在日志中反馈。
- **WinDivert 过滤表达式用户态校验与真机求值测试**：
  - 绑定 `WinDivertHelperCompileFilter` / `WinDivertHelperEvalFilter`，补充 40 项真机数据包求值测试用例覆盖 DHCP/DHCPv6、广播、组播、链路本地与常规单播流。

### Fixed
- **修复多网卡环境下虚拟网卡 DHCP 续租超时掉 `169.254.x.x` 与局域网发现错路由**：
  - 将依赖出站接口上下文（`IfIdx`）的流量直接下推至 WinDivert `NETWORK` 内核过滤表达式中跳过：DHCP/DHCPv6（UDP `67/68/546/547` 双向端口）、有限广播（`255.255.255.255`）、IPv4/IPv6 组播（`224.0.0.0/4`, `ff00::/8`）、Link-Local（`169.254.0.0/16`, `fe80::/10`）、未指定地址（`0.0.0.0`, `::`）以及 NetBIOS/SSDP/mDNS/LLMNR（`137/138/1900/5353/5355`），避免经 `WinDivertSend` 出站重注入丢失 `IfIdx` 导致 VMware VMnet 等虚拟网卡 DHCP 失败。
- **受保护 Windows 系统服务进程识别**：
  - 新增基于 `NtQuerySystemInformation`（`SystemProcessIdInformation`）的回退路径解析受保护进程（PPL）完整镜像路径，并自动映射 NT 设备路径为盘符路径，消除 `OpenProcess` 拒绝访问导致的归属丢失。
- **磁盘日志脱敏保留错误原因**：
  - 在继续隐藏单连接目标域名/IP 隐私的前提下，于磁盘错误日志中保留脱敏后的错误原因，提升离线排障可读性。

### Changed
- 全仓库版本号统一升级至 `0.6.0`（Go 版本常量、构建脚本、GitHub Actions、Windows Manifest 与前端包/初始状态）。
- GitHub Actions 构建流程补齐前端 `proxySwitch.test.mjs` 单元测试。

---

## [0.5.1] - 2026-12-13

- 修复 R01–R12 审计发现：DPAPI 加密边界、引擎启动竞态与致命错误中止、系统代理守卫状态与冲突检测、DNS 缓存问题隔离与 `Age` 扣减、跨进程配置文件写入锁与 SHA-256 冲突校验、NAT 活跃连接保护、以及默认磁盘日志隐私脱敏。

## [0.5.0] - 2026-12-13

- 全面安全与可靠性加固：管理 API 仅限回环 + WebView2 原生通道会话/CSRF、DPAPI 凭据加密、IPv4-only 自动降级与严格双栈模式、系统代理守卫与冲突检测、共享系统 DNS 可选接管与统一 UDP/TCP 分流、多段 HTTP/TLS SNI 嗅探、TTL/SOA DNS 缓存与轮换日志。

## [0.4.1] - 2026-12-13

- 修复 DNS 与 WebRTC UDP 泄露问题，新增白名单配置向导模式。

## [0.3.1] - 2026-12-03

- 引擎停止时主动关闭活跃转发套接字，新增规则拖拽排序与指定位置插入。

## [0.3.0] - 2026-12-03

- 新增 Windows 系统代理开关接管守卫与代理进程 UDP 443（QUIC）阻断。

## [0.2.0] - 2026-12-01

- 首个开源版本：基于纯 Go + WinDivert 2.2 + WebView2 的 Windows 进程级透明代理工具。
