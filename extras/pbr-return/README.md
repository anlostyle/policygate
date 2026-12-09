# pbr-return：UniFi PBR + OpenWrt (`sing-box`) 对称回程与 DNS DNAT 辅助脚本

当你在家庭网络中采用 **UniFi 策略路由（PBR）+ 关闭源地址转换（Exclude NAT）** 将局域网流量导向 OpenWrt `sing-box` 旁路/代理网关时，网关能看到每个局域网设备的真实源 IP（从而支持精准的流量归属分析与设备别名识别）。

但此时会出现两个经典网络问题：

1. **非对称路由（Asymmetric Routing）**：请求包经由 UniFi PBR 转发到 OpenWrt 的中转 VLAN 接口（例如 `br0-lan.90`），但 OpenWrt 回复给局域网主机时，默认主路由表会直接走 LAN 口发回，导致 UniFi 状态防火墙丢包或 TCP 断连。
2. **直连外网 UDP/53 DNS 查询无回包**：部分终端/IoT 设备硬编码 `8.8.8.8:53` 等外部 DNS，经 PBR 抵达 OpenWrt 后若未在 `dstnat` 阶段做 DNAT 劫持至 `sing-box` 的 `:1053`，无连接 UDP 回包会丢失 conntrack 标记。

`pbr-return` 使用独立的 `ct mark` 位（默认 `0x1000`，不与 `sing-box` TProxy 标记冲突）和独立路由表（默认 `table 90`），同时解决上述两个问题。

## 快速部署

```bash
cp pbr-return.env.example pbr-return.env
# 按实际拓扑编辑 pbr-return.env（ROUTER_SSH / PBR_IFACE / PBR_GW / LAN_SUBNET / LAN_IP）
chmod +x deploy.sh
./deploy.sh
```

## 状态检查与回滚

```bash
# 在 OpenWrt 上检查规则状态
/usr/sbin/pbr-return.sh status

# 临时停用（不影响 OpenWrt 基础网络）
/etc/init.d/pbr-return stop
```

部署完成后，可在 PolicyGate 面板的 **「实时总览 → 一键链路体检」** 中验证 `pbr_return` 状态是否为绿色正常。
