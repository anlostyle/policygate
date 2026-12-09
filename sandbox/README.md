# PolicyGate 双模式全栈隔离沙箱 (`lite` + `full`)

本目录提供一套 **100% 隔离、可复现、对生产网络零影响** 的全栈端到端测试沙箱，用于在修改 PolicyGate 控制面、外部订阅编译管线或透明代理网关能力时，进行完整的离线与真实数据面回归验收。

## 模式说明

| 模式 | 启动命令 | 包含组件 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **`lite`**（默认） | `./sandbox.sh up --mode lite` | `sandbox-policygate`、`sandbox-gateway`（真实 `sing-box 1.12.25` + SSH）、`sandbox-agh`（真实 AdGuard Home）、`sandbox-mock-services`、`sandbox-mock-proxy` | 控制面功能验收、AdGuard Home 在线配置、外部订阅融合、三端渲染校验、SSH 远端校验与重载、WebSocket 实时日志、基础链路体检（无需特权网络能力） |
| **`full`** | `./sandbox.sh up --mode full` | `lite` 全部组件 + `sandbox-router`（PBR Exclude NAT 模拟主路由）+ `sandbox-client`（测试终端）+ `sandbox_transit` 中转子网 + 真实 `nftables` `pbr_return` 与 `TProxy` | 全链路网络数据面验收：5/5 全绿一键链路体检、外网 UDP/53 `dstnat` 源 IP 修复、PBR 去 NAT 真实客户端源 IP 还原、`TProxy` 加密隧道回环、AdGuard Home `fallback_dns` 故障转移 |

> `sandbox.sh` 会自动检测宿主是否安装了 `docker compose`；在未安装 Compose 插件的精简 Docker 宿主机上，将自动回退到原生 `docker network` + `docker build` + `docker run` 编排，开箱即用。

## 隔离拓扑与安全边界

- **独立子网**：仅使用私有隔离桥接网段 `172.28.10.0/24`（`policygate_sandbox_lan`）与 `172.28.90.0/24`（`policygate_sandbox_transit`，仅 `full` 模式），绝不触碰宿主机局域网或任何生产设备。
- **仅本机回环暴露**：PolicyGate Web 控制台默认仅绑定 `127.0.0.1:18080`（可通过 `SANDBOX_PORT` 环境变量覆盖）。
- **临时密钥与运行态隔离**：每次 `./sandbox.sh up` 自动在 `.runtime/` 下生成临时 `ed25519` SSH 密钥对（`0600` 权限）并拷贝种子配置；`./sandbox.sh down` 自动销毁所有容器、隔离网络与 `.runtime/` 目录。`.runtime/` 已加入 `.gitignore`，永不进入 Git。
- **沙箱专用凭据**（仅用于本地隔离测试）：
  - AdGuard Home：`http://172.28.10.3`，账号 `admin`，密码 `sandbox-pass`
  - 沙箱订阅令牌：`sandbox-local-sub-token`

### 容器地址规划

| 容器名称 | `sandbox_lan` (`172.28.10.0/24`) | `sandbox_transit` (`172.28.90.0/24`) | 角色 |
| :--- | :--- | :--- | :--- |
| `sandbox-gateway` | `172.28.10.2` | `172.28.90.2` (`full`) | 真实 `sing-box 1.12.25` 代理网关 + OpenSSH + `nftables` (`pbr_return` + `TProxy`) |
| `sandbox-agh` | `172.28.10.3` | — | 真实 `adguard/adguardhome:v0.107.75`（上游 `172.28.10.2:1053`，备用 `172.28.10.60:5353`） |
| `sandbox-policygate` | `172.28.10.50` | — | 当前仓库构建的 PolicyGate 控制面（宿主机 `127.0.0.1:18080`） |
| `sandbox-mock-services` | `172.28.10.60` | — | 纯 Python 3.12 标准库模拟服务：外部订阅（`:8090`）、本地 `generate_204`/`echo`（`:80`/`:8090`）、UDP DNS（`:5353`）、模拟 `conn-agent`（`:9105`） |
| `sandbox-mock-proxy` | `172.28.10.61` | — | 真实 `sing-box 1.12.25` 多协议服务端（Trojan `:10443` / Shadowsocks `:10838` / VMess `:10086`） |
| `sandbox-router` (`full`) | `172.28.10.254` | `172.28.90.254` | PBR Exclude-NAT 模拟主路由（无 SNAT/MASQUERADE） |
| `sandbox-client` (`full`) | `172.28.10.88` | — | 局域网测试客户端（默认路由指向 `172.28.10.254`，DNS 指向 `172.28.10.3`） |

## 快速使用

```bash
cd sandbox

# 1. Lite 模式（控制面 + 网关 + AdGuard Home + 模拟服务）
./sandbox.sh up --mode lite
./sandbox.sh smoke --mode lite
./sandbox.sh down

# 2. Full 模式（完整 PBR Exclude-NAT + nftables TProxy + pbr_return 数据面）
./sandbox.sh up --mode full
./sandbox.sh smoke --mode full
./sandbox.sh down
```

### 常用运维命令

```bash
./sandbox.sh status                    # 查看当前模式与容器状态
./sandbox.sh logs sandbox-gateway      # 查看指定容器日志
SANDBOX_PORT=18090 ./sandbox.sh up     # 自定义本机回环端口
SANDBOX_ENGINE=docker ./sandbox.sh up  # 强制使用原生 docker 编排（跳过 docker compose）
```

## 自动化冒烟测试覆盖项 (`smoke_test.py`)

1. **基础可用性**：`/health`、`/`、`/api/features` 全部 HTTP 200。
2. **AdGuard Home 面板接入与实时 API**：连通性测试、保存配置（校验 `0600` `/secrets/agh.env`）、状态校验（`aaaa_disabled` / `cache_optimistic`）、域名重写增删改查、快速查询日志（`< 1s`）。
3. **外部订阅、三端编译与原子发布**：拉取多协议模拟订阅（含 `Subscription-Userinfo` 与信息节点正则过滤）、脱敏与凭证零泄露断言、预演与发布（含真实 `sing-box check`、`mihomo -t`、Surge 校验与远端 SSH 校验重载）、验证 `/sub` 三端产物（且 Surge 绝不出现不支持协议回退为 `= direct`）。
4. **WebSocket 实时日志**：验证 `/api/runtime/logs/ws?level=info` 返回 `HTTP 101 Switching Protocols`。
5. **一键链路体检 (`POST /api/diagnostics/run`)**：`lite` 模式验证 4 项 `ok` + `pbr_return=skipped`；`full` 模式验证 **5/5 全绿**。
6. **`full` 模式真实网络层验证**：
   - 从 `sandbox-client` 验证 AdGuard Home 域名重写与 RealIP 解析（无 FakeIP）。
   - 验证外网 UDP/53 请求（`dig @198.51.100.53`）经 `pbr_return` `dstnat` 拦截后返回正常且无源地址不匹配。
   - 验证端到端 `sandbox-client` -> `sandbox-router` (Exclude NAT) -> `sandbox-gateway` (`TProxy`) -> 加密代理隧道 -> `sandbox-mock-proxy` -> `sandbox-mock-services /echo` 全链路，并在 `/api/clash/connections` 中证实网关记录的源 IP 为真实客户端 `172.28.10.88`。
   - 临时停止网关 `sing-box`，验证 AdGuard Home 自动切换至 `fallback_dns` 解析未缓存域名，随后恢复网关并确认自愈。
