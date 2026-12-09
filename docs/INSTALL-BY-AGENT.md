# PolicyGate AI Agent 辅助安装操作手册（Runbook）

> **致 AI Agent（任意具备终端与文件读写能力的 AI 编程助手）**：当你被用户要求安装或接入 PolicyGate 时，请**严格遵循本手册的分阶段步骤、`[AUTO]` / `[NEED_HUMAN]` 边界与安全红线**执行，不得跳步、不得猜测网络参数、不得索取或回显任何敏感凭据。

---

## 💬 给用户的「一句话启动提示词」

如果你希望由 AI Agent 替你完成整套安装，只需将下方提示词（连同仓库地址或本地目录）发送给任意具备终端与文件读写能力的 AI Agent / AI 编程助手：

```text
请先阅读当前仓库的 docs/INSTALL-BY-AGENT.md，严格按照其中的 [AUTO] / [NEED_HUMAN] 标记和安全红线，分阶段引导我完成 PolicyGate 的环境预检、容器启动、网页初始化引导、首次切管和全链路验收。
```

---

## 🧭 适用边界与支持矩阵

在开始前，Agent 与用户应先核对当前网络架构所属的兼容级别：

| 支持级别 | 适用架构与拓扑 | 说明与需要跳过的步骤 |
| :--- | :--- | :--- |
| **✅ 官方实测推荐架构**<br>（开箱全功能） | **UniFi 主路由（PBR + Exclude NAT）**<br>+ **OpenWrt / ImmortalWrt `momo`（`sing-box 1.12.x`，RealIP + sniffer，无 FakeIP）**<br>+ **已有 AdGuard Home**<br>+ **Docker 宿主机运行 PolicyGate**（配套 `extras/pbr-return` 与 `extras/conn-agent`） | 全功能开箱支持：真实客户端源 IP 还原、容器流量归因、RealIP 链路体检、远程 `sing-box check` 与发布后自动重载。 |
| **🟡 兼容可用架构**<br>（按需微调，跳过部分步骤） | 1. **其他支持 PBR + Exclude NAT 的主路由**（RouterOS / OPNsense / 爱快）+ OpenWrt `sing-box 1.12.x`<br>2. **传统旁路由模式**（DHCP 网关直指 OpenWrt / Linux `sing-box 1.12.x`，无主路由 PBR）<br>3. **纯客户端策略与外部订阅融合模式**（无透明代理网关） | - 其他 PBR 主路由：原理一致，主路由侧按自身固件语法配置 PBR 与去 NAT。<br>- 传统旁路由：在网页引导或「系统设置」选择 `side_router`，自动跳过 `pbr_return`。<br>- 纯客户端模式：选择 `client_only`，无需网关即可融合外部订阅并生成三端配置，后续随时可热切换。 |
| **❌ 当前 v0.1 暂不支持 / 不推荐** | 1. **FakeIP 架构**（如 MSM / MosDNS FakeIP 静态路由方案）<br>2. **纯 Mihomo 透明网关作为主网关** | - FakeIP：PolicyGate 一键体检会主动告警 `198.18.0.0/15`、`28.0.0.0/8` 污染。<br>- 纯 Mihomo 主网关：当前 `singbox-overlay.json` 与远端校验默认面向 `sing-box 1.12.x`（原生双内核网关容器计划在后续版本推出）。 |

---

## 🚨 Agent 执行契约与安全红线（必读）

### 标记约定
- **`[AUTO]`**：Agent 可在获得本任务授权后直接执行（只读探测、本地目录准备、编写未追踪的 `docker-compose.override.yml`、容器构建启动、健康检查与只读诊断 API 调用）。
- **`[NEED_HUMAN]`**：Agent **必须在此暂停**，向用户输出清晰的问题清单、浏览器操作指引或精确的变更方案与回滚命令，**等待用户明确回复确认后**才能继续下一步。

### 五条不可逾越的安全与工程红线
1. **绝不在聊天中收集敏感凭据**：**禁止**要求用户在对话中粘贴外部订阅 URL、AdGuard Home 账号密码、`clash_api.secret`、UniFi API Key 或 SSH 私钥原文。所有敏感凭据一律引导用户在 PolicyGate 网页端（4 步初始化引导 / 「系统设置」）直接填写（自动 `0600` 落盘且热生效）。
2. **绝不泄露或提交机密文件**：**禁止**在终端输出、日志、`echo`、`cat` 回显或 `git add` 中包含 `secrets/` 目录下的任何文件或 `.env` 文件内容。
3. **绝不修改受 Git 追踪的 `docker-compose.yml`**：如需自定义端口映射、额外网络或挂载卷，**必须**创建本地未追踪的 `docker-compose.override.yml`（或使用 `.env` 的 `POLICYGATE_PORT`），保持仓库工作区干净。
4. **网络/路由变更前必须先展示方案并获确认**：在对路由器、防火墙、`extras/pbr-return` 或任何网络规则执行写入或部署前，**必须**先展示完整配置内容/Diff 以及**精确回滚命令**（例如 `/etc/init.d/pbr-return stop` 或在 UniFi 控制台关闭 PBR / Exclude NAT），取得用户明确同意后方可执行。
5. **绝不猜测网络参数与凭据**：**禁止**凭空猜测局域网 IP、端口、VLAN 接口名（如 `br0-lan.90`）、SSH 用户名或服务重启命令——必须先通过 Phase 0 询问用户，或通过 Phase 1 只读探测核实。

---

## Phase 0 `[NEED_HUMAN]` — 环境摸底提问模板

Agent 接手任务后，第一步向用户发送如下精简问卷（若用户已在初始指令中说明部分信息，仅追问缺失项）：

> 请确认以下基础环境信息（**请勿在聊天中发送任何密码、密钥或外部订阅链接**）：
>
> 1. **部署模式**：你属于以下哪一种？
>    - A. 主路由 PBR + OpenWrt `momo` / `sing-box 1.12.x`（`pbr_router`）
>    - B. 传统旁路由 + OpenWrt / Linux `sing-box 1.12.x`（`side_router`）
>    - C. 仅多端订阅与外部订阅整合，无透明代理网关（`client_only`）
> 2. **Docker 宿主机**：运行 PolicyGate 的宿主机局域网 IP（以及希望映射的端口，默认 `8080`）？
> 3. **代理网关（仅模式 A/B）**：OpenWrt / `sing-box` 网关的局域网 IP 与 Clash API 端口（常见为 `9095`）？
> 4. **网关 SSH（可选）**：是否计划启用 PolicyGate 内置 SSH 密钥管理，以支持远程 `sing-box check`、发布后自动重载与 `pbr-return` 只读体检？
> 5. **真实源 IP 还原（仅模式 A）**：UniFi Exclude NAT 与 `extras/pbr-return` 是已经配置好、计划本次一并部署，还是暂不启用？若本次部署，请告知中转 VLAN 接口名与 UniFi 侧中转网关 IP（例如 `br0-lan.90` / `10.20.0.1`）。

**⏸️ 检查点**：等待用户回复后进入 Phase 1。

---

## Phase 1 `[AUTO]` — 只读环境预检

Agent 根据 Phase 0 获得的地址信息，在 Docker 宿主机执行**纯只读**预检（不得修改任何配置或系统状态）：

1. **检查 Docker 与 Compose 环境**：
   ```bash
   docker --version
   docker compose version
   docker info >/dev/null && echo "Docker daemon OK"
   ```
2. **检查目标宿主机端口（默认 `8080`）是否被占用**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   ss -ltnp 2>/dev/null | grep ":${PORT} " || lsof -iTCP:"${PORT}" -sTCP:LISTEN 2>/dev/null || echo "Port ${PORT} is free"
   ```
   > 若 `8080` 已被占用，在 Phase 2 通过 `.env` 设置 `POLICYGATE_PORT=<空闲端口>`（或使用 `docker-compose.override.yml`），不要修改受追踪的 `docker-compose.yml`。请向用户明确说明：浏览器访问地址走宿主机端口映射，而 `SUB_BASE_URL` 是网关与局域网客户端实际访问的订阅地址（仅当流量经宿主机端口映射进入时两者端口才需一致；若通过 Docker bridge 直连容器 `8080` 端口或经过反向代理，则以实际入口地址与端口为准）。
3. **探测代理网关 Clash API 连通性（仅模式 A/B，只读）**：
   ```bash
   curl -sS --connect-timeout 5 -o /dev/null -w "HTTP %{http_code}\n" "http://<GATEWAY_IP>:<CLASH_PORT>/version" || echo "Clash API unreachable"
   ```
   > **注意**：在首次切管前，`GET :9095/version` 返回 `HTTP 401` 属于正常现象，仅代表网关当前正在运行的旧配置启用了鉴权密钥；切管后 PolicyGate 模板的 `clash_api.secret` 既可设为强密钥，也可设为空字符串 `""`（用于信任内网的无鉴权 Clash API）。
   > 若代理网关仅在 Docker bridge 网络内可达（宿主机无法直接路由访问），可跳过宿主机侧 `curl`，待 Phase 3 在网页初始化引导中直接点击 **「测试网关连接」** 验证。
4. **（仅当宿主机已具备只读免密 SSH 时）对 OpenWrt `momo` / `sing-box` 执行只读探查**：
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 root@<GATEWAY_IP> '
     echo "=== init scripts ==="
     ls -1 /etc/init.d/momo /etc/init.d/sing-box 2>/dev/null || true
     echo "=== listening ports (7895/1053/7890/9095) ==="
     ss -lntup 2>/dev/null | grep -E ":(7895|1053|7890|9095)\b" || netstat -lntup 2>/dev/null | grep -E ":(7895|1053|7890|9095)\b" || true
     echo "=== cache.db & momo runtime paths ==="
     ls -ld /etc/momo/run /var/lib/sing-box 2>/dev/null || true
     echo "=== sing-box version ==="
     sing-box version 2>/dev/null | head -n 2 || true
   '
   ```
   > **严禁**打印远端正在运行的完整代理配置文件，避免泄露节点密码或 `clash_api.secret`。

Agent 向用户简要汇报 Phase 1 预检结果（Docker 版本、宿主机端口可用性、Clash API 连通性结果，以及**若执行了步骤 4（可选）**检测到的网关入站端口、缓存目录与服务脚本名；采用网页端内置 SSH 密钥管理时可跳过步骤 4，待 Phase 3 通过 **「一键检测并自动匹配」** 自动探测），若无阻塞项直接进入 Phase 2。

---

## Phase 2 `[AUTO]` — 准备目录、构建启动与接口冒烟

PolicyGate 默认采用 **「先启动容器 → 网页端 4 步初始化引导（热生效）」** 流程，**无需**手工创建 `.env`、手工复制 `singbox-overlay.json` 或挂载 `/root/.ssh:ro`：

1. **初始化持久化目录（权限 `700`）**：
   ```bash
   mkdir -p data secrets && chmod 700 secrets
   ```
   - 默认 Compose 服务名为 `policygate`，容器监听端口为 `8080`。仅当目标端口或监听地址需要调整时，可在 `.env` 中设置 `POLICYGATE_PORT=18080`（或绑定本机回环 `POLICYGATE_PORT=127.0.0.1:18080`），**切勿编辑受追踪的 `docker-compose.yml`**。
   - 如需在本地 `docker-compose.override.yml` 中覆盖端口、额外网络或挂载卷，注意 Compose 对普通 `ports:` 列表默认执行**追加合并**而非替换；如需彻底替换默认端口映射，请使用 `ports: !override`（Compose v2.24+），或直接改用 `.env` 中的 `POLICYGATE_PORT`：
     ```yaml
     services:
       policygate:
         ports: !override
           - "127.0.0.1:18080:8080"
     ```
   - 若用户明确要求无头预配置模式（Power User），可按 `.env.example` 写入非敏感参数，敏感字段仍留待用户在网页端或本地 `0600` 文件中录入。
2. **校验 Compose 配置并后台构建启动**：
   ```bash
   docker compose config -q && docker compose up -d --build
   ```
   > 启动前先执行 `docker compose config`（或 `docker compose config -q`）快速核验最终合并后的服务名、端口映射与挂载路径是否符合预期。
3. **等待健康检查通过（`GET /health` → `200`）**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   for i in $(seq 1 24); do
     if curl -fsS "http://127.0.0.1:${PORT}/health"; then
       echo ""
       break
     fi
     sleep 5
   done
   docker compose ps
   ```
4. **只读接口冒烟验证**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   curl -fsS "http://127.0.0.1:${PORT}/api/setup/status" && echo ""
   curl -fsS "http://127.0.0.1:${PORT}/api/features" && echo ""
   curl -fsS "http://127.0.0.1:${PORT}/api/settings" && echo ""
   ```
   - 确认以上脱敏端点均返回 HTTP `200` 与合法 JSON（空白新实例 `/api/setup/status` 应显示 `"needs_setup": true`）。
   - 若启动失败，仅查看 `docker compose logs --tail=50 policygate` 排查原因并汇报摘要。

---

## Phase 3 `[NEED_HUMAN]` — 网页端 4 步初始化引导与首次两步切管

容器健康启动后，Agent **不得代填敏感凭据**，而是向用户输出如下清晰指引（访问 `http://<宿主机IP>:<端口>`），并附带 Phase 1 探测到的网关端口/缓存路径/重载命令（若已执行步骤 4）供用户参考：

> PolicyGate 已健康启动，请在浏览器打开 **`http://<宿主机IP>:<端口>`**，跟随自动弹出的 **4 步初始化引导**完成配置（所有设置均以 `0600` 权限落盘于 `./secrets/`，后续随时可在 **「系统设置」** 热修改，无需重启容器）：
>
> 1. **第 1 步（运行模式与访问地址）**：
>    - 选择对应的运行模式（`pbr_router` / `side_router` / `client_only`）。
>    - 确认 `SUB_BASE_URL` 为网关和局域网客户端可达的地址（例如 `http://<宿主机IP>:<端口>`，或反向代理 / Docker bridge 内部可达地址，切勿保留 `localhost` / `127.0.0.1`）。
> 2. **第 2 步（代理网关对接，纯客户端模式自动跳过）**：
>    - 选择 **OpenWrt momo（推荐，极简接入）** 或 **通用 Linux / Docker sing-box**，只需填入网关局域网 IP（如 `192.168.1.2`），系统自动映射 Clash API、SSH 与重载命令。
>    - 若使用 **通用 Linux / Docker `sing-box`**，请在高级连接参数中确认或填写实际的自定义网关重载命令（如 `systemctl reload sing-box` 或对应的容器重载命令）。
>    - **（可选，推荐）一键授权 SSH 并自动匹配**：点击 **「一键生成 SSH 密钥」** → 复制单行 Dropbear（或 OpenSSH）授权命令在网关粘贴执行 → 回到网页点击 **「一键检测并自动匹配」**，自动写入 `/secrets/ssh/known_hosts`、读取真实端口并测试 Clash API（若网关启用了鉴权密钥，界面会自动提示并展开密钥输入框）。
>    - 若暂不配置 SSH，可直接点击 IP 旁的 **「测试网关连接」**；最后点击 **「保存并下一步」** 统一保存连接配置与 `sing-box` / 客户端模板（高级参数默认折叠，按需展开即可）。
> 3. **第 3 步（DNS 与可选集成，全部可选）**：
>    - 按需配置并测试 **AdGuard Home**、**外部订阅拉取代理**（如 `http://<网关IP>:7890`）、**UniFi 设备名称同步**与 **Docker 容器归属探针**。
> 4. **第 4 步（添加首个订阅与首次两步切管）**：
>    - 可直接在此添加首个外部订阅并拉取节点，完成后点击 **「完成配置并进入面板」**。
>    - **⚠️ 首次切管务必分两步执行**：
>      1. 进入 **「预演与发布」** 运行预演校验，点击「发布到线上」前**先取消勾选「发布后重载网关」**，让 PolicyGate 先生成并托管最新的 `sing-box` 订阅。
>      2. 进入 **「节点与订阅 → 客户端订阅链接」** 复制 `sing-box (代理网关)` 链接，填入 OpenWrt `momo` / `sing-box` 订阅配置并手动重载一次；切管完成后，日常发布即可直接勾选「发布后重载网关」。
>
> 完成后请回复「已完成初始化与切管」，我将继续下一阶段。

**⏸️ 检查点**：等待用户确认完成后继续。若用户不使用 UniFi PBR + `pbr-return`（如 `side_router` 或 `client_only` 模式），直接跳至 Phase 5。

---

## Phase 4 `[NEED_HUMAN]` + `[AUTO]`（可选）— UniFi Exclude NAT + `extras/pbr-return` 真实 IP 还原

> **适用范围**：仅模式 A（`pbr_router`）且尚未部署 `pbr-return` 时执行；若已部署或跳过，请直接进入 Phase 5。

### 4.1 `[NEED_HUMAN]` UniFi 控制台 GUI 配置（人类操作）

Agent 指导用户在 UniFi Network 控制台完成以下操作：
1. **中转网络与 PBR**（若尚未创建）：在 *Settings → Routing → Policy-Based Routes* 将目标局域网网段/设备的流量指向 OpenWrt 中转 VLAN 接口地址（如 `10.20.0.2`）。
2. **Exclude NAT（关键）**：前往 *Settings → Routing → NAT*，对中转 VLAN 出向流量添加 **Exclude NAT / Masquerade** 规则，确保 OpenWrt 收到的报文保留局域网终端真实源 IP（如 `192.168.1.88`）。

### 4.2 `[AUTO]` 准备 `extras/pbr-return/pbr-return.env` 并展示变更计划

Agent 根据 Phase 0 获得的拓扑参数准备 `extras/pbr-return/pbr-return.env`（不直接执行 `deploy.sh`），随后**向用户完整展示**：
1. 即将写入远端 OpenWrt `/etc/pbr-return.env` 的参数内容（`ROUTER_SSH`、`PBR_IFACE`、`PBR_GW`、`LAN_SUBNET`、`LAN_IP`、`DNS_PORT`）；
2. `./deploy.sh` 将执行的操作清单（写入 `/usr/sbin/pbr-return.sh`、`/etc/init.d/pbr-return`、`/etc/hotplug.d/iface/90-pbr-return`，注册 `fw4` include 并加入 `/etc/sysupgrade.conf`）；
3. **精确回滚命令**：
   - OpenWrt 侧立即停用对称回程与 DNS DNAT：`/etc/init.d/pbr-return stop`
   - UniFi 侧立即恢复主路由直连：在 UniFi Network 控制台关闭对应 PBR 规则（或停用 Exclude NAT）。

### 4.3 `[NEED_HUMAN]` 确认后执行部署 `[AUTO]`

**⏸️ 检查点**：等待用户明确回复「确认部署 `pbr-return`」后，Agent 方可执行：

```bash
cd extras/pbr-return
chmod +x deploy.sh
./deploy.sh
```

若 `./deploy.sh` 输出非零状态码或规则异常，立即提示用户并给出 `/etc/init.d/pbr-return stop` 回滚选项。

---

## Phase 5 `[AUTO]` — 全链路自动验收与汇报

Agent 调用 PolicyGate 只读非破坏性诊断接口执行 5 项并发体检：

```bash
PORT="${POLICYGATE_PORT:-8080}"
curl -fsS -X POST "http://127.0.0.1:${PORT}/api/diagnostics/run"
```

> 若 `.env` 中启用了 `ADMIN_AUTH_TOKEN`，由用户在本地补充 `-H "X-Admin-Token: ..."` 或直接在浏览器 **「实时总览 → 一键链路体检」** 点击运行并告知结果，Agent **不得要求用户在聊天中发送 `ADMIN_AUTH_TOKEN`**。

### 5 项检查结果解析与排障映射

Agent 逐项读取返回 JSON 中 `checks[]` 的 `id`、`status`（`ok` / `warn` / `error` / `skipped`）和 `summary`：

| 检查项 `id` | 正常预期 (`ok`) | 出现 `warn` / `error` 时的标准排查建议 |
| --- | --- | --- |
| `agh` | AdGuard Home 在线且上游/后备配置正常 | 在「系统设置」或「DNS 管理」测试连通性；确认 AdGuard Home 上游指向 OpenWrt `sing-box` `:1053` 且已配置国内 `fallback_dns`（如 `223.5.5.5`）。 |
| `dns_realip` | 返回真实公网 IP，无 FakeIP 段命中 | **严禁使用 FakeIP**：若命中 `198.18.0.0/15` 或 `28.0.0.0/8`，检查 OpenWrt / AdGuard Home 上游是否仍残留其他 FakeIP DNS 服务（如 MosDNS/MSM FakeIP），务必切换回 RealIP；若处于内网/离线环境导致默认探测失败，可在 **「系统设置」** 中直接自定义 `DIAG_DOMESTIC_DOMAIN`、`DIAG_OVERSEAS_DOMAIN` 与 `DIAG_DNS_SERVER`。 |
| `gateway_proxy` | 网关 Clash API 可达，主策略组延迟探测正常（`client_only` 模式为 `skipped`） | 在「系统设置」点击「测试网关连接」，核对 Clash API 地址与密钥（或勾选清空密钥使用无鉴权模式）；确认网关已完成首次切管加载 PolicyGate 订阅。 |
| `pbr_return` | 检测到 `nftables pbr_return` 表与 `ip rule`（`side_router` / `client_only` 模式默认 `skipped`） | 若启用了 `pbr_router` + 网关 SSH 却返回异常，检查 `extras/pbr-return/deploy.sh` 是否已部署，并在 OpenWrt 执行 `/usr/sbin/pbr-return.sh status` 排查接口名 `PBR_IFACE` 与网关 `PBR_GW`。 |
| `conn_agents` | 已配置的宿主机探针均在线（未配置时为 `skipped`） | 检查宿主机 `extras/conn-agent` 容器运行状态与 `http://<宿主机IP>:9105/health` 是否可达，并在「系统设置」核对探针配置。 |

### 最终验收报告输出模板（严禁包含任何密钥/Token/真实订阅链接）

Agent 完成 Phase 5 后，向用户输出简洁明了的验收报告，内容包括：
1. **部署模式与容器状态**：运行模式（`pbr_router` / `side_router` / `client_only`）、容器健康状态、`http://<宿主机IP>:<端口>` 访问入口；
2. **核心功能就绪情况**：订阅与节点编译发布状态、AdGuard Home / SSH / UniFi / `pbr-return` / `conn-agent` 各自启用状态（并提醒所有项后续均可在 **「系统设置」** 热修改）；
3. **5 项全链路体检明细表**：逐项列出 `status`、`latency_ms` 与 `summary`；
4. **遗留 `warn`/`error` 与建议动作**（若有）；
5. **应急回滚速查**：
   - 策略版本回滚：Web 控制台 **「预演与发布 → 历史版本」** 一键回滚；
   - 停用 OpenWrt 回程规则：`/etc/init.d/pbr-return stop`；
   - 紧急旁路直连：UniFi 控制台临时禁用 PBR 规则。

---

## 🔗 相关文档

- [README.md](../README.md) — 项目概览、快速开始与兼容矩阵
- [纯手动安装指南](INSTALL-MANUAL.md) — 适合人类逐步手工执行的安装指南
- [UniFi PBR + OpenWrt (`sing-box`) + AdGuard Home 同拓扑部署指南](UNIFI-PBR-TOPOLOGY.md) — 完整底层网络架构与排障参考
- [外部订阅使用指南](EXTERNAL-SUBSCRIPTIONS.md) — 订阅格式、三端协议兼容性、正则过滤与密钥隔离
