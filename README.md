# PolicyGate

![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)
![Version](https://img.shields.io/badge/Release-v0.1-emerald.svg)
![Targets](https://img.shields.io/badge/Targets-sing--box%201.12%20%7C%20Mihomo%20%7C%20Surge%205-indigo.svg)

PolicyGate 是面向私有网络的代理控制面与策略编译器，通过单一可读的 `policy.yaml` 统一管理自建节点与外部订阅。发布前自动执行 `sing-box check`、`mihomo -t` 与 Surge 白名单校验并原子发布，同时在 Web 控制台中集成网关运行控制、设备/容器流量归因与 AdGuard Home DNS 管理。

## 快速开始

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
docker compose up -d --build
```

启动后访问 `http://<宿主机IP>:8080`，按初始化向导完成基础配置即可使用；所有设置均可在「系统设置」中随时修改并即时热生效，无需重启容器（无头部署可参考 [`.env.example`](.env.example)）。

## 安装文档

- [AI Agent 辅助安装手册 (`docs/INSTALL-BY-AGENT.md`)](docs/INSTALL-BY-AGENT.md)：适合交给具备终端与文件读写能力的 AI 助手按步骤执行预检、启动与验收，可将以下提示词直接发给助手：
  ```text
  请阅读 docs/INSTALL-BY-AGENT.md，按其中的 [AUTO] 与 [NEED_HUMAN] 步骤协助我完成 PolicyGate 的预检、部署、初始化与链路验收。
  ```
- [手动安装指南 (`docs/INSTALL-MANUAL.md`)](docs/INSTALL-MANUAL.md)：涵盖快速接入与从零搭建完整 RealIP 同拓扑的手动配置步骤。

## 支持拓扑

| 级别 | 拓扑与架构 | 说明 |
| :--- | :--- | :--- |
| 推荐 | UniFi 主路由（PBR + Exclude NAT）+ OpenWrt `momo`（`sing-box 1.12.x`，RealIP）+ AdGuard Home | 开箱支持真实客户端源 IP 还原、容器流量归因、链路体检与远程 `sing-box check` 热重载。 |
| 兼容 | 其他 PBR 主路由、传统旁路由（`sing-box 1.12.x`），或纯客户端多端订阅整合模式 | 其他 PBR 主路由需自行配置去 NAT；旁路由跳过 `pbr-return`；纯客户端模式无网关依赖且可随时切换。 |
| 暂不支持 | FakeIP 方案（如 MosDNS FakeIP 静态路由）、纯 Mihomo 透明代理主网关 | 链路体检会主动告警 FakeIP 网段冲突；当前网关模板与远端校验默认面向 `sing-box 1.12.x`。 |

## 架构

```mermaid
flowchart TB
    subgraph Sources["节点来源"]
        AS["外部订阅 (YAML / JSON / URI)"]
        MN["自建节点 (VLESS / Hysteria2 / Trojan / TUIC / SS)"]
    end
    subgraph Control["PolicyGate 控制面 (Docker)"]
        UI["Web 控制台 (总览 / 路由 / DNS / 设置)"]
        ENG["编译校验引擎 (sing-box check / mihomo -t / Surge)"]
        STAT["流量归因与诊断 (SQLite WAL / 体检 / 日志)"]
    end
    subgraph LAN["私有网络 (RealIP)"]
        GW["OpenWrt 网关 (sing-box 1.12.x + pbr-return)"]
        AGH["AdGuard Home (RealIP 乐观缓存)"]
        CLI["客户端 (Mihomo / Surge)"]
        CA["conn-agent (可选容器流量探针)"]
    end
    AS --> ENG
    MN --> ENG
    UI <--> ENG
    ENG -->|"/sub 原子发布"| GW
    ENG -->|"/sub 原子发布"| CLI
    STAT <-->|"Clash API / WS"| GW
    STAT <-->|"AdGuard Home API"| AGH
    STAT <-->|"容器归因"| CA
```

## 主要功能

- **Web 控制台与热更新设置**：涵盖初始化向导、运行时总览、节点测速与配置热修改，保存后无需重启容器即可生效。
- **外部订阅与自建节点融合**：支持 Clash YAML、`sing-box` JSON 与 Base64/明文 URI，覆盖主流协议，支持信息节点过滤、代理拉取、定时刷新与去重。
- **三端编译与预演发布**：从单一 `policy.yaml` 生成 `sing-box`、`Mihomo`、`Surge` 及按设备 WireGuard 变体，发布前自动校验并支持 Git 版本 Diff 与回滚。
- **路由规则工作台**：内置 `geosite.dat` 倒排索引与规则集目录配对，支持域名反向查询、三端命中模拟与阴影规则冲突检测。
- **实时观测与链路体检**：集成 Clash API 实时连接与日志流，提供覆盖 AdGuard Home、RealIP 纯净度、网关、`pbr-return` 与 `conn-agent` 的非破坏性链路体检。
- **设备与容器流量归因**：基于 SQLite WAL 记录增量连接统计，支持按设备（可选 UniFi 同步）、Docker 容器（`conn-agent`）及兜底泄露域名分析。
- **AdGuard Home 集成与密钥隔离**：支持在网页端零入侵接入已有 AdGuard Home（查询日志检索、内网重写与规则测试）；敏感凭据隔离存放于 `0600` 权限目录且接口不回显。

## 文档与组件

- [AI Agent 辅助安装手册](docs/INSTALL-BY-AGENT.md)：面向 AI 助手的分阶段预检、部署与验收 Runbook。
- [手动安装指南](docs/INSTALL-MANUAL.md)：包含网页引导接入、`.env` 无头部署及完整 RealIP 拓扑搭建步骤。
- [UniFi PBR 同拓扑指南](docs/UNIFI-PBR-TOPOLOGY.md)：Exclude NAT、对称回程、RealIP DNS 与故障回滚说明。
- [外部订阅指南](docs/EXTERNAL-SUBSCRIPTIONS.md)：订阅格式、协议兼容性、正则过滤与代理拉取说明。
- [`extras/pbr-return/`](extras/pbr-return/README.md)：OpenWrt/ImmortalWrt 对称 PBR 回程与 UDP/53 DNAT 部署脚本。
- [`extras/conn-agent/`](extras/conn-agent/README.md)：无 eBPF 纯用户态 Docker 容器流量归因探针（可选）。
- [`sandbox/`](sandbox/README.md)：包含 `lite` 控制面与 `full` `nftables` 数据面模式的隔离测试沙箱。
- [`examples/`](examples/)：策略文件、Overlay、环境变量与扩展配置示例模板。

## 开源协议

基于 [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) 开源，详见 [LICENSE](LICENSE)。
