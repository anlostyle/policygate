# PolicyGate 纯手动安装指南

本指南面向希望**亲自逐步执行命令与配置**的用户，提供两条清晰的落地路线：

- **路线 A（推荐）**：一键启动容器后，通过网页端 **4 步初始化引导**快速接入已有 **UniFi 主路由 + OpenWrt `momo`（`sing-box 1.12.x`）**、传统旁路由或纯客户端订阅模式（所有设置均可在 **「系统设置」** 中随时热修改，无需重启容器）。
- **路线 B**：**从零搭建**完整的「UniFi PBR + Exclude NAT + OpenWrt `sing-box` + AdGuard Home + PolicyGate」RealIP 同拓扑环境。

> 如果你希望由任意具备终端与文件读写能力的 **AI Agent / AI 编程助手** 替你完成预检与部署，请改用 [AI Agent 辅助安装操作手册](INSTALL-BY-AGENT.md)。

---

## 🧭 适用边界与支持矩阵

开始前请先确认你的网络架构属于以下哪一档：

| 支持级别 | 适用架构与拓扑 | 说明与差异 |
| :--- | :--- | :--- |
| **✅ 官方实测推荐架构**<br>（开箱全功能） | **UniFi 主路由（PBR + Exclude NAT）**<br>+ **OpenWrt / ImmortalWrt `momo`（`sing-box 1.12.x`，RealIP + sniffer，无 FakeIP）**<br>+ **已有 AdGuard Home**<br>+ **Docker 宿主机运行 PolicyGate**（配套 `extras/pbr-return` 与 `extras/conn-agent`） | 全功能开箱支持：真实客户端源 IP 还原、容器流量归因、RealIP 链路体检、远程 `sing-box check` 与发布后自动重载。 |
| **🟡 兼容可用架构**<br>（按需微调，跳过部分步骤） | 1. **其他支持 PBR + Exclude NAT 的主路由**（RouterOS / OPNsense / 爱快）+ OpenWrt `sing-box 1.12.x`<br>2. **传统旁路由模式**（DHCP 网关直指 OpenWrt / Linux `sing-box 1.12.x`，无主路由 PBR）<br>3. **纯客户端策略与外部订阅融合模式**（无透明代理网关） | - 其他 PBR 主路由：原理一致，主路由侧自行配置 PBR 与去 NAT。<br>- 传统旁路由：在初始化引导或「系统设置」中选择「传统旁路由 + `sing-box` 网关」，默认跳过 `pbr_return` 探测。<br>- 纯客户端模式：选择「仅多端订阅与外部订阅整合」，零网关依赖；后续随时可在「系统设置」切换为网关模式。 |
| **❌ 当前 v0.1 暂不支持 / 不推荐** | 1. **FakeIP 架构**（如 MSM / MosDNS FakeIP 静态路由方案）<br>2. **纯 Mihomo 透明网关作为主网关** | - FakeIP：PolicyGate 一键体检会主动告警 `198.18.0.0/15`、`28.0.0.0/8`。<br>- 纯 Mihomo 主网关：当前 `singbox-overlay.json` 与远端校验默认面向 `sing-box 1.12.x`（原生双内核网关容器计划在后续版本推出）。 |

> 下文示例统一使用 RFC1918 地址：`192.168.1.1`（UniFi 主路由）、`192.168.1.2`（OpenWrt `momo` / `sing-box` 网关）、`192.168.1.3`（AdGuard Home）、`192.168.1.50`（Docker 宿主机）、`10.20.0.1` / `br0-lan.90`（Transit VLAN）。操作时请替换为你的实际网段。

---

## 路线 A：快速接入（推荐，网页端 4 步初始化引导）

### 第 1 步：拉取仓库并直接启动容器

在运行 Docker 的宿主机上执行（**无需先创建 `.env` 或手动复制模板**）：

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
docker compose up -d --build
```

> **若宿主机 `8080` 端口已被占用，或需要自定义网络/额外卷挂载**：
> - 请勿直接修改受 Git 追踪的 `docker-compose.yml`（默认服务名为 `policygate`，容器端口为 `8080`）；
> - 仅调整端口或监听地址时，可新建 `.env` 写入 `POLICYGATE_PORT=18080`（或 `POLICYGATE_PORT=127.0.0.1:18080`）。注意：浏览器访问走宿主机映射端口，而 `SUB_BASE_URL` 是网关与局域网设备拉取订阅的地址（仅当流量经宿主机端口映射进入时两者端口才需一致，Docker bridge 直连或反代场景按实际入口填写）；
> - 需要自定义额外端口、网络或挂载卷时，请在仓库根目录新建本地 `docker-compose.override.yml`（已被 `.gitignore` 忽略）。若要在 override 中替换默认 `ports` 映射，注意普通 `ports:` 会追加而非覆盖，需使用 `ports: !override`（Compose v2.24+），修改后建议先执行 `docker compose config` 核验。

确认容器已健康运行：

```bash
docker compose ps
curl -fsS http://127.0.0.1:${POLICYGATE_PORT:-8080}/health
```

### 第 2 步：在浏览器完成 4 步初始化引导

打开浏览器访问 **`http://192.168.1.50:8080`**（替换为你的宿主机局域网 IP 与端口），空白实例会自动进入 **4 步初始化引导**（后续每一项都可在 **「系统设置」** 随时修改并热生效，无需重启容器）：

1. **第 1 步 · 运行模式与访问地址**：
   - 选择你的运行模式（`主路由 PBR + sing-box 网关` / `传统旁路由 + sing-box 网关` / `仅多端订阅与外部订阅整合`）。
   - 核对 `SUB_BASE_URL`：默认自动填充浏览器当前地址；若看到 `localhost` 或 `127.0.0.1` 提示，请改为宿主机局域网 IP（如 `http://192.168.1.50:8080`），确保 OpenWrt 网关与手机客户端可访问。
2. **第 2 步 · 代理网关对接（纯客户端模式自动跳过）**：
   - **选择网关类型**：选择 **OpenWrt momo（推荐，极简接入）** 或 **通用 Linux / Docker sing-box**。
   - **填写网关局域网 IP（唯一必填）**：例如 `192.168.1.2`，系统自动映射 Clash API 地址（`http://<IP>:9095`）、SSH 目标（`root@<IP>`）与重载命令（如 `/etc/init.d/momo restart`）。
     - 若暂不配置 SSH，可直接点击 IP 旁的 **「测试网关连接」** 验证 Clash API（若返回 `401` 或已启用鉴权，界面会自动展开 Clash API 密钥输入框）。
   - **（可选，推荐）一键授权 SSH 并自动匹配**：
     - 点击 **「一键生成 SSH 密钥」**（自动以 `0600` 权限生成在 `./secrets/ssh/id_ed25519`，**无需修改 `docker-compose.yml` 挂载 `/root/.ssh:ro`**）。
     - 一键复制 **OpenWrt Dropbear**（或通用 OpenSSH）单行授权命令并在网关终端粘贴执行。
     - 点击 **「一键检测并自动匹配」**，PolicyGate 会自动验证 SSH 并写入 `known_hosts`、读取网关真实 `config.json` 中的 `TProxy` / `DNS` / `Mixed` 与 Clash API 端口并完成连通性测试。
   - 如需调整自定义端口、重载脚本或模板缓存路径，可按需展开底部的 **「高级连接与模板参数（一般无需修改）」**；最后点击 **「保存并下一步」** 统一保存连接设置与 `sing-box` / 客户端模板（`0600`）。
3. **第 3 步 · DNS 与可选集成（全部可选）**：
   - **AdGuard Home**：填入地址（如 `http://192.168.1.3:3000`）与账密，测试通过后保存（自动以 `0600` 落盘 `/secrets/agh.env`，热生效）。
   - **外部订阅拉取代理（`SUB_FETCH_PROXY`）**：如宿主机无法直连外部订阅，点击一键填入网关混合代理（如 `http://192.168.1.2:7890`）。
   - **更多可选集成**：按需展开配置 UniFi 设备名称同步（自动以 `0600` 落盘 `/secrets/unifi.env`）和 `CONN_AGENTS` 容器归属探针。
4. **第 4 步 · 添加首个外部订阅并进入面板**：
   - 可直接在此粘贴首个外部订阅地址并点击 **「拉取并保存」**，查看解析后的节点数与过滤结果（或稍后在 **「节点与订阅」** 中添加外部订阅及自建节点）。
   - 点击 **「完成配置并进入面板」**。

### 第 3 步：首次预演发布与网关两步切管（重要）

首次将现有代理网关切换为 PolicyGate 托管订阅时，请严格按以下**两步顺序**操作，避免网关在订阅未就绪前重启：

1. **第一步（先仅发布，不重载网关）**：
   - 前往 **「预演与发布」**，点击 **「1. 运行预演校验」**（确认策略编译、`sing-box check`、`mihomo -t` 与 Surge 白名单校验通过）。
   - 在点击 **「2. 发布到线上」** 前，**先取消勾选「发布后重载网关」**，完成首次发布，让 PolicyGate 正式生成并托管 `/sub?token=...&target=singbox`。
2. **第二步（将订阅链接切入网关并手动重载一次）**：
   - 前往 **「节点与订阅 → 客户端订阅链接」**（或在引导第 4 步）复制 **`sing-box (代理网关)`** 完整链接。
   - 打开 OpenWrt LuCI 中的 `momo`（或 `sing-box`）订阅设置，粘贴该链接并手动应用重载一次。
   - 切管完成后，手机与电脑客户端可复制 **`Mihomo (Clash 通用)`** 或 **`Surge (通用)`** 链接导入；此后日常在 PolicyGate 修改策略时，即可直接勾选 **「发布后重载网关」** 实现一键远程校验与自动生效。

### 第 4 步：（可选）UniFi Exclude NAT + `extras/pbr-return` 真实源 IP 还原

若你的 UniFi 主路由尚未开启去 NAT 或 OpenWrt 尚未配置对称回程，请按以下两步启用真实客户端 IP 还原（传统旁路由与纯客户端模式跳过此步）：

1. **UniFi 控制台操作**：
   - 在 *Settings → Routing → Policy-Based Routes* 确保目标设备/网段流量导向 OpenWrt 中转 VLAN 接口 IP（如 `10.20.0.2`）。
   - 在 *Settings → Routing → NAT* 为中转 VLAN 出向流量添加 **Exclude NAT / Masquerade** 规则，防止客户端源 IP 被 NAT 改写为 UniFi 网关 IP。
2. **部署 `extras/pbr-return`**：
   ```bash
   cd extras/pbr-return
   cp pbr-return.env.example pbr-return.env
   # 编辑 pbr-return.env，填写 ROUTER_SSH、PBR_IFACE、PBR_GW、LAN_SUBNET、LAN_IP、DNS_PORT
   chmod +x deploy.sh
   ./deploy.sh
   ```
   > `deploy.sh` 会自动安装脚本、注册 `fw4` 防火墙 include 并写入 `/etc/sysupgrade.conf`，详见 [`extras/pbr-return/README.md`](../extras/pbr-return/README.md)。

### 附录：可选的无头 `.env` 预配置与旧部署迁移

若你需要通过自动化脚本或 GitOps 预先注入配置（无需交互式引导），可在启动前复制 [`.env.example`](../.env.example) 为 `.env`：

```bash
cp .env.example .env
mkdir -p data secrets && chmod 700 secrets
cp examples/singbox-overlay.example.json secrets/singbox-overlay.json
cp examples/client-overlay.example.json secrets/client-overlay.json
chmod 600 secrets/*.json
```

- 当检测到已有 `data/live/policy.yaml`、已设置 `GATEWAY_API_URL` 或已有节点/订阅时，PolicyGate 会自动跳过首次初始化引导（你仍可随时进入 **「系统设置」** 修改任意项或重新打开引导）。
- 如需迁移已有只读 SSH 密钥挂载（`./secrets/ssh:/root/.ssh:ro`），请写在本地 `docker-compose.override.yml` 中；面板托管的 `/secrets/ssh/id_ed25519` 优先级高于 `/root/.ssh`，两者均可平滑兼容。
- `secrets/singbox-overlay.json` 中的 `experimental.clash_api.secret` 如用于无鉴权可信内网网关，可直接设为空字符串 `""`。

---

## 路线 B：从零搭建完整 RealIP 同拓扑

如果你还没有配置 UniFi PBR、OpenWrt `sing-box`（或 `momo`）和 AdGuard Home，希望从零搭建整套「**零单点故障 + 全程 RealIP + 真实源 IP**」架构，请按以下顺序推进，具体每层的详细参数与原理请直接配合阅读 [**同拓扑实战部署指南**](UNIFI-PBR-TOPOLOGY.md)：

1. **第一步 · UniFi 主路由侧**：创建中转 VLAN（如 VLAN 90 / `10.20.0.0/24`）→ 配置 Policy-Based Routes 指向 OpenWrt 中转 IP（`10.20.0.2`）→ 配置 **Exclude NAT** 保留局域网终端真实源 IP（见 [同拓扑指南·第一步](UNIFI-PBR-TOPOLOGY.md#第一步配置-unifi-主路由中转-vlan--pbr--exclude-nat)）。
2. **第二步 · OpenWrt 网关侧**：安装配置 `sing-box 1.12.x`（或 `momo`），确保启用 TProxy（`7895`）、DNS（`1053`）与 Clash API（`0.0.0.0:9095`），随后部署 `extras/pbr-return` 解决对称回程与硬编码 UDP/53 劫持（见 [同拓扑指南·第二步](UNIFI-PBR-TOPOLOGY.md#第二步配置-openwrt-sing-box-网关并部署-pbr-return)）。
3. **第三步 · AdGuard Home 侧**：将局域网 DHCP DNS 指向 AdGuard Home（`192.168.1.3`），上游 DNS 设为 OpenWrt `sing-box` 的 `192.168.1.2:1053`、后备 DNS 设为 `223.5.5.5`、开启乐观缓存（`cache_optimistic: true`），严禁引入 FakeIP（见 [同拓扑指南·第三步](UNIFI-PBR-TOPOLOGY.md#第三步配置-adguard-homerealip-dns-入口)）。
4. **第四步 · 启动 PolicyGate 并完成网页初始化与切管**：按上文 **路线 A 第 1–3 步** 启动容器、完成 4 步初始化引导并执行两步切管。
5. **第五步 · 可选观测增强**：在 **「系统设置」** 中直接配置 UniFi 设备名同步与 `extras/conn-agent` 容器归属探针（即改即生效，无需重启容器）。

---

## 🛠️ 验收与回滚速查表

### 1. 一键链路体检标准

打开 Web 控制台 **「实时总览 → 一键链路体检」**（或调用 `POST /api/diagnostics/run`），核对 5 项结果：

| 检查项 | 预期状态 | 异常排查要点 |
| --- | --- | --- |
| **AdGuard Home (`agh`)** | `ok` | 在「系统设置」或「DNS 管理」测试连通性；确认 AGH 上游 `:1053` 与国内后备 `223.5.5.5`。 |
| **RealIP DNS 纯净度 (`dns_realip`)** | `ok` | 若告警 `198.18.0.0/15` 或 `28.0.0.0/8`，说明链路中混入了 FakeIP DNS 服务，需停用 FakeIP。 |
| **代理网关连通性 (`gateway_proxy`)** | `ok`（纯客户端模式为 `skipped`） | 在「系统设置」点击「测试网关连接」，核对 Clash API 地址与密钥（无鉴权时可显式清空为 `""`）。 |
| **对称回程 (`pbr_return`)** | `ok`（传统旁路由/纯客户端模式默认 `skipped`） | 在 OpenWrt 执行 `/usr/sbin/pbr-return.sh status` 检查 `nftables` 表与 `ip rule`，或在「系统设置」调整探测模式。 |
| **容器探针 (`conn_agents`)** | `ok`（未配置时为 `skipped`） | 检查宿主机 `curl -s http://<宿主机IP>:9105/health` 并在「系统设置」核对探针列表。 |

### 2. 应急回滚操作

| 故障场景 | 立即回滚方法 |
| --- | --- |
| **新发布的路由/节点策略异常** | 打开 **「预演与发布 → 历史版本」**，选择上一个稳定提交，一键恢复或直接回滚发布。 |
| **`pbr-return` 规则导致回程或 DNS 异常** | SSH 登录 OpenWrt 执行：`/etc/init.d/pbr-return stop`（立即清空 `pbr_return` 表与策略路由，不影响基础网络）。 |
| **OpenWrt 代理网关维护或宕机，需全网秒级恢复直连** | 在 UniFi Network 控制台临时禁用 PBR 规则，所有终端即刻经主路由直连出网，配合 AdGuard Home 的 `fallback_dns` 保持解析不断网。 |

---

## 🔗 相关文档

- [README.md](../README.md) — 项目概览、快速开始与兼容矩阵
- [AI Agent 辅助安装操作手册](INSTALL-BY-AGENT.md) — 让任意具备终端与文件读写能力的 AI Agent 分阶段引导安装
- [UniFi PBR + OpenWrt (`sing-box`) + AdGuard Home 同拓扑部署指南](UNIFI-PBR-TOPOLOGY.md) — 完整网络底层架构解析
- [外部订阅使用指南](EXTERNAL-SUBSCRIPTIONS.md) — 订阅格式、协议三端兼容性与正则过滤规则
