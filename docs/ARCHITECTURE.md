# Subseek Agent 架构与接口契约

> 本文档与主控端 `subseek/docs/ARCHITECTURE.md` 同步，定义 `github.com/AoiTrace/subseek-agent` 的模块边界、Master-Agent 协议契约以及 `github.com/iluobei/Xray-core-mmwx` 实测集成规范。

- **许可证**：本仓库所有自研源码均为 **MIT License**（`LICENSE`）。`github.com/iluobei/Xray-core-mmwx`（MPL-2.0）仅作为未修改的外部 Go Module 依赖通过 `replace` 引入，详见 `THIRD_PARTY_NOTICES.md`。
- **Go 工具链**：Go `1.27`（WSL2 `kali-linux` 实测 `go1.27.4`）。

---

## 1. 模块分片边界

| 分片 | 目录 | 职责 |
| :--- | :--- | :--- |
| **A1** | `internal/protocol/`, `internal/control/` | 统一 JSON 信封、HMAC-SHA256 + Timestamp + Nonce 鉴权、WS / HTTP / Pull 三模式客户端、最多 5 个备用主控地址故障转移、独立 `agent_domain`。 |
| **A2** | `internal/xray/`, `internal/limiter/` | `embedded`（`Xray-core-mmwx`）与 `external`（systemd Xray gRPC）在线热切换、`confdir` 合并、GeoData 校验、`RateWriter` 自定义 `Dispatcher`、`VisionLimiterHook` 桥接、用户并发连接/在线 IP 追踪与流量增量采集。 |
| **A3** | `internal/nginx/`, `internal/forward/`, `internal/probe/`, `internal/ops/` | Nginx 配置与证书原子部署（`nginx -t` + 回滚）、`nftables` → `iptables` → `relay` 自动回退转发器、16 并发 Reality SNI 探测、`/proc/net/dev` 采集、SSE 流式运维白名单执行与自升级。 |
| **A4** | `cmd/subseek-agent/`, `internal/config/` | CLI 参数、配置持久化、优雅关闭、角色控制（`full` / `monitor_only` / `lite_landing`）。 |

---

## 2. Master ↔ Agent 协议契约摘要

- **鉴权 Header**：`X-Subseek-Agent-Token`、`X-Subseek-Timestamp`（`±300s`）、`X-Subseek-Nonce`、`X-Subseek-Signature`（`HMAC-SHA256(secret, ts + "\n" + nonce + "\n" + method + "\n" + path + "\n" + sha256hex(body))`）。
- **连接模式**：`ws`（`/api/agent/ws`）、`http`（`/api/agent/heartbeat`, `/api/agent/commands`, `/api/agent/report`）、`pull`（`/api/agent/config`）。最多配置 5 个备用主控 URL，连续 3 次失败自动轮询切换。
- **核心消息 `type`**：
  - 上行：`agent.register`, `agent.heartbeat`, `stats.report`, `ops.stream`, `xray.inbounds.scan_result`, `reality.probe_result`, `forward.status`
  - 下行：`agent.register_ack`, `xray.mode.switch`, `xray.config.sync`, `xray.inbounds.scan`, `ratelimit.push`, `ops.exec`, `reality.probe`, `nginx.deploy`, `forward.sync`
- **角色约束**：
  - `full`：全功能。
  - `monitor_only`：禁装/禁启 Xray，保留指标与转发。
  - `lite_landing`：轻量探针模式（适配 128MB NAT/家宽落地机），仅保留心跳、低并发探测、转发/反向隧道与 Agent 自升级。

---

## 3. `Xray-core-mmwx` 实测集成规格

### 3.1 `go.mod` 依赖（已在 WSL2 验证通过 `go mod download`）

```go
require github.com/xtls/xray-core v0.0.0-20261223065905-117a3a45a664

replace github.com/xtls/xray-core => github.com/iluobei/Xray-core-mmwx v0.0.0-20261223065905-117a3a45a664
```

- 上游仓库：`https://github.com/iluobei/Xray-core-mmwx`
- 实测 commit：`117a3a45a66484fba8b1e0e92a2a69cf7e7432df`（`2026-12-23T06:59:05Z`，Go `1.27`，含 naive CONNECT 502 修复）

### 3.2 `VisionLimiterHook`（`proxy/vision_limiter_hook.go`）

```go
package proxy // github.com/xtls/xray-core/proxy

type VisionLimiterFunc func(email string, rawConn net.Conn) net.Conn
func SetVisionLimiterHook(fn VisionLimiterFunc)
```

- 触发点仅在 `proxy/proxy.go:292`（`VisionReader`，`clientSide = w.isUplink`）与 `proxy/proxy.go:359`（`VisionWriter`，`clientSide = !w.isUplink`）。出站侧 `clientSide=false` 不重复包裹，杜绝双倍扣桶。
- 回调返回 `nil` 或原 `rawConn` 时保持零拷贝 splice 直通（零开销）。
- 在 `core.Instance.Start()` 前注册一次；热限速通过 `limiter.Registry` 内部并发安全结构更新。

### 3.3 自定义 `Dispatcher` 与 `stats.OnlineMap`

- 接口：`features/routing.Dispatcher`（`Dispatch`、`DispatchLink`、`DispatcherType()`）与 `transport.Link{Reader buf.Reader, Writer buf.Writer}`。
- 注入点：`core/xray.go` `initInstanceWithConfig` 按 `config.App` 创建并注册 `features.Feature`。用 `serial.LoadJSONConfig` 加载后替换 `*dispatcher.Config` 的 `TypedMessage` 为本仓库注册的 `RateLimitDispatcherConfig`，工厂经 `core.RequireFeatures` 获取 `(outbound.Manager, routing.Router, policy.Manager, stats.Manager, dns.Client)` 并委托 `*app/dispatcher.DefaultDispatcher`。
- 限速策略：仅对 `speed_limit_bps > 0` 的用户包装 `RateWriter`；未限速直通。在 `Dispatch`/`DispatchLink` 中执行并发连接数与在线 IP 上限校验（`reject` / `kick_oldest`）。
- 统计接口：`features/stats.Manager`（计数器 `"user>>>" + email + ">>>traffic>>>uplink|downlink"`，在线表 `"user>>>" + email + ">>>online"` 即 `stats.OnlineMap`）。注意 `ForEach` / `Visit*` 持有读锁，回调内禁止写回同一 map。
- 入/出站热操作：`core.Instance.GetFeature(inbound.ManagerType()).(inbound.Manager)` / `outbound.ManagerType()` 或 `app/proxyman/command` 服务（`AddInbound`/`RemoveInbound`/`AlterInbound`）。

### 3.4 扩展协议一览（`infra/conf` ↔ `proxy/<name>`）

- `anytls` (`proxy/anytls`)：入/出站，支持 `paddingScheme`
- `snell` (`proxy/snell`)：入/出站，支持 v4/v5/v6、`obfsMode` 与 `shadowTls`（互斥）；注意 `SnellServerConfig.fillInboundFields()` 逻辑
- `mieru` (`proxy/mieru`)：仅入站；源码 `server.go` 同时支持 `TCP` 与 `UDP`（`udp_associate.go`）
- `naive` (`proxy/naive`)：仅入站；强制 TLS + TCP + ALPN (`h2`/`http/1.1`)，不支持 REALITY/WS/gRPC/XHTTP
- `hysteria` (`proxy/hysteria` + `proxy/hysteria/account` + `transport/internet/hysteria`)：入/出站
- `ssh` (`proxy/ssh`)：入/出站，密码/公钥至少一项
- `wireguard` (`proxy/wireguard`)：入/出站，导出 `CreateNetTUN` / `KernelTunSupported` / `ValidateDeviceUsers`
- `masque` (`proxy/masque` + `transport/internet/masque`)：入/出站，transport 专属于 `masque`
