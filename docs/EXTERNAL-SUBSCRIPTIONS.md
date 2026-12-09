# 外部订阅（External Subscriptions）使用指南

PolicyGate 原生支持将多个第三方 **外部订阅** 与 **自建节点** 统一融合治理：一次配置，自动解析、过滤、去重并按地区规则编排，最终同时输出至 `sing-box 1.12.x`、`Mihomo` 与 `Surge`。

---

## 📦 支持的订阅格式（自动识别）

PolicyGate 拉取远端订阅后会自动识别以下三种主流格式，无需手动指定：

1. **Clash / Mihomo YAML**（包含 `proxies:` 列表，推荐在订阅配置中使用 `clash-verge` 或 `mihomo` User-Agent 获取最完整节点参数）
2. **`sing-box` JSON**（包含 `outbounds:` 数组，自动过滤 `direct` / `block` / `dns` / `selector` / `urltest` 等内置非代理出站）
3. **Base64 编码或明文 URI 列表**（每行一条节点链接）

遇到个别不支持或格式损坏的节点条目（例如旧版 `ssr`、`snell`）时，PolicyGate 会安全跳过并记录跳过数量与原因，**绝不会导致整份订阅解析失败**。

---

## 🧩 协议支持与三端兼容性矩阵

所有外部订阅与自建节点都会先归一化为标准的 **`sing-box` 1.12.x** 出站结构，再按各客户端实际能力精准渲染：

| 协议 / 传输特性 | `sing-box 1.12.x` | `Mihomo` (Clash) | `Surge 5` | 说明 |
| --- | :---: | :---: | :---: | --- |
| `Trojan` (TCP / WebSocket) | ✅ | ✅ | ✅ | Surge 严格尊重 `tls.insecure`（不再硬编码跳过校验） |
| `Trojan` (gRPC) | ✅ | ✅ | ⏭️ 自动跳过 | Surge 不支持 Trojan gRPC，自动从 Surge 组中剔除 |
| `VMess` (TCP / WebSocket) | ✅ | ✅ | ✅ | Surge 自动启用 `vmess-aead=true` |
| `VMess` (gRPC) | ✅ | ✅ | ⏭️ 自动跳过 | 自动从 Surge 剔除，绝不退化为 `= direct` |
| `Shadowsocks` (AEAD / simple-obfs) | ✅ | ✅ | ✅ | 完整保留 `obfs-local` / `simple-obfs` 插件与 `udp-relay=true` |
| `Shadowsocks` (SS2022 / v2ray-plugin) | ✅ | ✅ | ⏭️ 自动跳过 | 完整支持 `sing-box` 与 `Mihomo`，自动从 Surge 剔除 |
| `VLESS` (TLS / Reality / Vision) | ✅ | ✅ | ⏭️ 自动跳过 | 完整保留 `reality-opts` / `flow` / `client-fingerprint` |
| `Hysteria2`（无 obfs） | ✅ | ✅ | ✅ | 支持 `sni` / `insecure` / `mport` 多端口跳跃 / 带宽参数 |
| `Hysteria2`（含 salamander obfs） | ✅ | ✅ | ⏭️ 自动跳过 | Surge 5 原生不含 salamander 混淆，自动剔除 |
| `TUIC v5` | ✅ | ✅ | ⏭️ 自动跳过 | 支持 `congestion_control` / `udp_relay_mode` / `alpn` / `disable_sni` |
| `AnyTLS` | ✅ | ✅ | ⏭️ 自动跳过 | 适配 `sing-box 1.12.x` 与 `Mihomo`，支持 `utls` 与空闲会话参数 |

> **关键安全保障**：Surge 渲染采用严格的**能力白名单**机制，任何不兼容节点均会被安全剔除并同步更新策略组，彻底杜绝节点被错误回落为 `= direct` 导致流量直连泄露的问题。

---

## 🧹 信息节点过滤、前缀与去重

- **默认排除正则**（每个订阅均可自定义编辑）：
  ```regex
  (剩余|流量|到期|过期|官网|群组|频道|通知|重置|维护|客服|套餐|失效|失联|地址|Expire|Traffic|Reset|Website)
  ```
  自动剔除订阅源附带的流量提示、到期提醒与官网公告条目。
- **可选包含正则**：例如填写 `香港|日本|新加坡|美国|台湾`，只保留关心的地区节点。
- **节点名称前缀**：多订阅源并存时建议设置前缀（如 `[外部订阅 A] `、`[备用订阅] `），既便于区分来源，也避免名称冲突。
- **确定性全局去重**：自建节点与所有已启用订阅合并时，若存在同名节点，会自动按稳定顺序编号为 `节点名 #2`、`节点名 #3`，确保 `sing-box` 与 `Mihomo` 校验始终通过。
- **地区自动归类**：在订阅卡片点击 **「预览节点」**，可即时查看每个节点命中的地区分组及三端兼容徽章。

---

## 🌐 代理拉取与定时同步

- **代理拉取（`use_proxy`）**：当部分无法直连的远端订阅地址在直连环境下访问受限时，在 `.env` 中配置 `SUB_FETCH_PROXY`（例如 `http://192.168.1.2:7890`），并在对应订阅编辑页勾选「通过代理网关拉取」即可。
- **定时刷新与自动发布**：
  - 每个订阅支持独立设置刷新周期（默认每 `12` 小时，`0` 表示仅手动同步）。
  - 每次同步后若检测到节点集合变化，PolicyGate 会自动标记 **「草稿有未发布改动」**，待你在 **「预演与发布」** 确认后上线。
  - 若开启 **「自动发布」**（默认关闭），仅当同步检测到节点差异时才会自动运行完整校验并原子切换线上配置。

---

## 🔒 密钥隔离与防泄露设计

- 订阅链接（含用户 Token）**仅保存在 `SECRETS_DIR/subscriptions.json`**（文件权限 `0600`）。
- 解析后的节点出站配置（含节点密码/UUID）**仅保存在 `SECRETS_DIR/subscriptions_cache/<id>.json`**（目录 `0700`、文件 `0600`）。
- 仅非敏感元数据（`Subscription-Userinfo` 流量/到期信息、协议计数、同步状态、脱敏错误）保存在 `DATA_DIR/cache/subscriptions_meta.json`。
- 所有 REST API 响应与日志均经过脱敏处理：**永不返回原始订阅 URL，永不返回节点密钥**；编辑订阅时将 URL 留空即可保留原链接不变。
