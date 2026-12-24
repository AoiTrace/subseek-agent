<div align="center">
  <h1>Subseek Agent</h1>
  <p><a href="https://github.com/AoiTrace/subseek">Subseek</a> 主控面板的高性能轻量受控端（内嵌扩展 Xray 内核、零拷贝热限速、三引擎端口转发与网络质量探针）</p>
  <p>
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-0EA5E9.svg" /></a>
    <a href="https://github.com/AoiTrace/subseek-agent/releases"><img alt="Releases" src="https://img.shields.io/github/v/release/AoiTrace/subseek-agent?color=6366F1" /></a>
    <a href="https://github.com/AoiTrace/subseek-agent/pkgs/container/subseek-agent"><img alt="GHCR" src="https://img.shields.io/badge/GHCR-aoitrace%2Fsubseek--agent-2496ED?logo=docker&logoColor=white" /></a>
  </p>
</div>

---

## 项目简介

**`subseek-agent`** 是部署在远程代理节点、中转入口机或 NAT/家宽落地机上的轻量级受控守护进程，与 **[Subseek 主控端](https://github.com/AoiTrace/subseek)** 协同工作。程序采用纯 Go 静态编译（`CGO_ENABLED=0`），以 **MIT License** 开源。

---

## 核心能力

- **内嵌扩展 Xray ↔ 外置 Xray 在线热切换**：
  - `embedded` 模式直接在进程内运行扩展 Xray 内核（作为外部未修改 MPL-2.0 Go Module 引入，上报真实 `embedded-xray/<version>`），无需宿主机单独安装 Xray，原生支持 **VLESS（Reality / XHTTP）、VMess、Trojan、Shadowsocks / SS2022、Hysteria2、AnyTLS（含 Reality）、Snell（v4–v6）、Mieru（TCP/UDP）、Naive、SSH、WireGuard、SOCKS5、HTTP**；切换时自动停用外置服务、合并 `confdir` 并校验下载 `geoip.dat` / `geosite.dat`。
  - `external` 模式支持通过本地 gRPC 管理宿主机独立 `xray` 服务。
- **零拷贝实时热限速与设备/IP 管控（`internal/limiter` & `internal/xray`）**：
  - 自定义 `RateLimitDispatcher` 支持对**已建立的长连接中途动态热调速**，秒级响应主控推送；
  - 挂载 `VisionLimiterHook` 对 `xtls-rprx-vision` 流精确控速——**当用户未设置限速时钩子直接返回 `nil`，保持 Linux 内核 `splice` 零拷贝直通、零额外开销**；
  - 精确统计单用户活跃并发连接数与在线客户端 IP 列表，超限时支持 `reject`（拒绝新连接）或 `kick_oldest`（踢出最早 IP）。
- **三引擎端口转发与客户端真实 IP 透传（`internal/forward`）**：
  - 支持 `nftables → iptables → relay` 自动探测与优雅回退，规则重同步（Resync）时无损保留尚未刷新的流量增量；
  - 支持 PROXY Protocol Sticky IP 连接保持，以及跨跳真实来源 IP 透传（TCP `PROXY Protocol v1/v2`、`TOA` 能力探测回退，UDP `UOA "SSUO"` 首跳帧封装/中继透传/落地还原）。
- **反向隧道与精简落地模式（`internal/tunnel`）**：
  - 支持 `full`（完整节点）、`monitor_only`（仅监控与转发）、`lite_landing`（精简落地，适配 96MB～128MB 内存 NAT/家宽机器，经反向隧道提供出口能力）三种运行角色严格权限隔离。
- **链路吞吐测速与网络/流媒体解锁探测（`internal/linktest` & `internal/netcheck`）**：
  - 支持转发链逐跳延迟探测、`iperf3` 与内置 `builtin-tcp` 流吞吐测速；
  - 按主控调度执行电信/联通/移动三网 Ping 采集、回程 ASN 线路识别、**24 项流媒体/AI/平台解锁检测**及 REALITY 域名池 16 并发握手优选探测。
- **高可用控制通道与原子 Nginx/证书部署（`internal/control` & `internal/nginx`）**：
  - 支持 `ws`（WebSocket）、`http`、`pull` 三种主控通信模式、HMAC-SHA256 时间窗防重放签名及最多 5 个备用主控 URL 自动故障切换；
  - 证书与 Nginx 配置采用预检（`nginx -t`）+ 失败原子回滚机制，避免错误配置导致服务中断。

---

## 安装与部署

> 推荐直接在 **Subseek 主控面板 → 服务管理 → 添加服务器** 中复制自动生成的一键安装命令（已自动填入 `--master-url`、`--token` 与 `--secret`）。

### 方式 1：Linux 一键安装脚本（systemd，支持 `amd64` / `arm64`）

```bash
curl -fsSL https://raw.githubusercontent.com/AoiTrace/subseek-agent/main/install.sh | sudo bash -s -- \
  install \
  --master-url "https://panel.example.com" \
  --token "<SERVER_TOKEN>" \
  --secret "<HMAC_SECRET>" \
  --role full \
  --mode ws \
  --xray-mode embedded
```

常用运维子命令：

```bash
# 升级到最新版本（自动校验 SHA-256 并在失败时回滚原二进制）
curl -fsSL https://raw.githubusercontent.com/AoiTrace/subseek-agent/main/install.sh | sudo bash -s -- upgrade

# 查看运行状态
curl -fsSL https://raw.githubusercontent.com/AoiTrace/subseek-agent/main/install.sh | sudo bash -s -- status

# 卸载服务
curl -fsSL https://raw.githubusercontent.com/AoiTrace/subseek-agent/main/install.sh | sudo bash -s -- uninstall
```

### 方式 2：Docker Compose（Host 网络模式）

由于代理入站与转发端口由主控动态编排，容器需使用 `network_mode: host` 并授予 `NET_ADMIN` / `NET_RAW`（用于 `nftables` / `iptables` 与 ICMP Ping 探测）：

```bash
curl -fsSLO https://raw.githubusercontent.com/AoiTrace/subseek-agent/main/docker-compose.yml

export SUBSEEK_AGENT_MASTER_URL="https://panel.example.com"
export SUBSEEK_AGENT_TOKEN="<SERVER_TOKEN>"
export SUBSEEK_AGENT_SECRET="<HMAC_SECRET>"
export SUBSEEK_AGENT_ROLE="full"   # full | monitor_only | lite_landing
export SUBSEEK_AGENT_MODE="ws"     # ws | http | pull

docker compose up -d
```

---

## 配置文件与环境变量参考

默认配置文件路径为 `/etc/subseek-agent/agent.yaml`（通过 `-config` 指定），核心字段均可由环境变量覆盖：

| YAML 字段 | 对应环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `master_url` | `SUBSEEK_AGENT_MASTER_URL` | — | 主控面板地址（如 `https://panel.example.com`） |
| `backup_master_urls` | `SUBSEEK_AGENT_BACKUP_URLS` | 空 | 逗号分隔的备用主控地址列表（自动故障切换） |
| `agent_domain` | `SUBSEEK_AGENT_DOMAIN` | 空 | 可选独立 Agent 通信域名 |
| `token` | `SUBSEEK_AGENT_TOKEN` | — | 服务器注册令牌 |
| `secret` | `SUBSEEK_AGENT_SECRET` | — | 主从通信 HMAC-SHA256 签名密钥 |
| `role` | `SUBSEEK_AGENT_ROLE` | `full` | 节点角色：`full` / `monitor_only` / `lite_landing` |
| `mode` | `SUBSEEK_AGENT_MODE` | `ws` | 通信模式：`ws` / `http` / `pull` |
| `xray_mode` | `SUBSEEK_AGENT_XRAY_MODE` | `embedded` | 内核模式：`embedded`（内嵌） / `external`（外置 gRPC） |
| `forward_engine` | `SUBSEEK_AGENT_FORWARD_ENGINE` | `auto` | 转发引擎：`auto` / `nftables` / `iptables` / `relay` |
| `geodata_dir` | `SUBSEEK_AGENT_GEODATA_DIR` | `/var/lib/subseek-agent/geodata` | `geoip.dat` 与 `geosite.dat` 存放目录 |

---

## 从源码构建与测试

```bash
# 编译静态二进制
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=0.1.0" -o subseek-agent ./cmd/subseek-agent

# 运行静态检查与全量竞态测试
go vet ./...
go test -race ./...
```

---

## 目录结构

```text
.
├── cmd/subseek-agent/     # Agent 进程入口与指令分发循环
├── docs/ARCHITECTURE.md   # Master ↔ Agent 跨仓协议契约说明
├── internal/
│   ├── config/            # YAML/JSON 配置加载、环境变量覆盖与角色权限守卫
│   ├── control/           # WS/HTTP/Pull 客户端与多主控故障切换 (Failover)
│   ├── forward/           # nftables/iptables/relay 三引擎转发与 PROXY/TOA/UOA 透传
│   ├── limiter/           # 动态速率桶、中途热限速包装器与连接/在线 IP 注册表
│   ├── linktest/          # 逐跳 TCP 探测与 iperf3 / builtin-tcp 链路测速
│   ├── netcheck/          # 三网 Ping、回程 ASN 识别、被墙检测与 24 项流媒体/AI 解锁
│   ├── netguard/          # 安全 HTTP 下载器（防 SSRF / 防 DNS 重绑定 / 大小上限）
│   ├── nginx/             # 证书与 Nginx 配置预检及原子回滚部署器
│   ├── ops/               # 流式远程运维执行器（服务启停、Geodata 更新、自升级）
│   ├── probe/             # 系统硬件/物理网卡采集与 REALITY 域名池并发优选探测
│   ├── protocol/          # 消息信封编码与 HMAC-SHA256 防重放鉴权
│   ├── tunnel/            # 反向隧道服务端/客户端与精简落地 SOCKS5 出站
│   └── xray/              # 内嵌扩展 Xray 实例管理、RateLimitDispatcher、Vision 钩子与外置 gRPC
├── Dockerfile             # 多阶段静态构建镜像
├── docker-compose.yml     # Host 网络部署编排模板
└── install.sh             # systemd 一键安装 / 校验升级 / 状态 / 卸载脚本
```

---

## 许可证与第三方声明

本仓库源码基于 **[MIT License](LICENSE)** 开源。

内嵌模式所引用的外部未修改代理内核模块遵循 Mozilla Public License 2.0（MPL-2.0），详细说明与源码来源见 **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)**。
