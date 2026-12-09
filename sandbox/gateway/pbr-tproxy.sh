#!/bin/sh
# Configure real nftables pbr_return + TProxy + symmetric return routing in full mode.
set -eu

PBR_GW="${PBR_GW:-172.28.90.254}"
PBR_TABLE="${PBR_TABLE:-90}"
PBR_MARK="${PBR_MARK:-0x1000}"
PBR_PREF="${PBR_PREF:-2000}"
TPROXY_TABLE="${TPROXY_TABLE:-100}"
TPROXY_MARK="${TPROXY_MARK:-0x1}"
TPROXY_PREF="${TPROXY_PREF:-1000}"
TPROXY_PORT="${TPROXY_PORT:-7895}"
LAN_SUBNET="${LAN_SUBNET:-172.28.10.0/24}"
LAN_IP="${LAN_IP:-172.28.10.2}"
DNS_PORT="${DNS_PORT:-1053}"

# Wait briefly for transit NIC (172.28.90.x) when attached dynamically
TRANSIT_IFACE=""
LAN_IFACE=""
for _ in $(seq 1 20); do
  TRANSIT_IFACE="$(ip -4 -o addr show | awk '$4 ~ /^172\.28\.90\./ {print $2; exit}')"
  LAN_IFACE="$(ip -4 -o addr show | awk '$4 ~ /^172\.28\.10\./ {print $2; exit}')"
  if [ -n "$TRANSIT_IFACE" ] && [ -n "$LAN_IFACE" ]; then
    break
  fi
  sleep 0.5
done

if [ -z "$TRANSIT_IFACE" ]; then
  echo "ERROR: transit interface (172.28.90.x) not found for full mode" >&2
  exit 1
fi

echo "[gateway] Configuring full-mode PBR return + TProxy (lan=${LAN_IFACE}, transit=${TRANSIT_IFACE})"

# Relax rp_filter and enable forwarding for symmetric PBR + TProxy
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w "net.ipv4.conf.${LAN_IFACE}.rp_filter=0" >/dev/null 2>&1 || true
sysctl -w "net.ipv4.conf.${TRANSIT_IFACE}.rp_filter=0" >/dev/null 2>&1 || true

# Policy routing table 100: deliver TProxy-marked packets locally
ip route replace local default dev lo table "$TPROXY_TABLE"
if ! ip rule show | grep -q "fwmark ${TPROXY_MARK}/${TPROXY_MARK} lookup ${TPROXY_TABLE}"; then
  ip rule add pref "$TPROXY_PREF" fwmark "${TPROXY_MARK}/${TPROXY_MARK}" lookup "$TPROXY_TABLE"
fi

# Policy routing table 90: symmetric PBR return via sandbox-router transit IP
ip route replace default via "$PBR_GW" dev "$TRANSIT_IFACE" table "$PBR_TABLE"
if ! ip rule show | grep -q "fwmark ${PBR_MARK}/${PBR_MARK} lookup ${PBR_TABLE}"; then
  ip rule add pref "$PBR_PREF" fwmark "${PBR_MARK}/${PBR_MARK}" lookup "$PBR_TABLE"
fi

# Load pbr_return (mangle + dstnat + output) and sandbox_tproxy (after dstnat at priority -90)
nft -f - <<EOF
table inet pbr_return
delete table inet pbr_return
table inet pbr_return {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "$TRANSIT_IFACE" ct direction original ct mark set ct mark | $PBR_MARK counter
        iifname != "$TRANSIT_IFACE" ct direction reply ct mark & $PBR_MARK == $PBR_MARK meta mark set meta mark | $PBR_MARK counter
    }
    chain dstnat {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "$TRANSIT_IFACE" fib daddr type { local, broadcast, anycast, multicast } return
        iifname "$TRANSIT_IFACE" ip saddr $LAN_SUBNET meta l4proto udp th dport 53 counter dnat ip to $LAN_IP:$DNS_PORT
    }
    chain output {
        type route hook output priority mangle; policy accept;
        ct direction reply ct mark & $PBR_MARK == $PBR_MARK meta mark set meta mark | $PBR_MARK counter
    }
}

table inet sandbox_tproxy
delete table inet sandbox_tproxy
table inet sandbox_tproxy {
    chain prerouting {
        type filter hook prerouting priority -90; policy accept;
        iifname != "$TRANSIT_IFACE" return
        fib daddr type { local, broadcast, anycast, multicast } return
        ip daddr { 127.0.0.0/8, 172.28.0.0/16, 224.0.0.0/4, 255.255.255.255 } return
        meta l4proto tcp tproxy ip to :$TPROXY_PORT meta mark set meta mark | $TPROXY_MARK counter accept
        meta l4proto udp tproxy ip to :$TPROXY_PORT meta mark set meta mark | $TPROXY_MARK counter accept
    }
}
EOF

echo "[gateway] nftables pbr_return + sandbox_tproxy loaded successfully"
