#!/bin/sh
# Simulates a PBR + Exclude-NAT main router forwarding sandbox-client (172.28.10.88)
# non-LAN traffic via sandbox-gateway transit IP (172.28.90.2) WITHOUT SNAT/MASQUERADE.
set -eu

CLIENT_IP="${CLIENT_IP:-172.28.10.88}"
LAN_SUBNET="${LAN_SUBNET:-172.28.10.0/24}"
GATEWAY_TRANSIT_IP="${GATEWAY_TRANSIT_IP:-172.28.90.2}"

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

if [ -z "$TRANSIT_IFACE" ] || [ -z "$LAN_IFACE" ]; then
  echo "ERROR: router requires both sandbox_lan (172.28.10.254) and sandbox_transit (172.28.90.254)" >&2
  exit 1
fi

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w "net.ipv4.conf.${LAN_IFACE}.rp_filter=0" >/dev/null 2>&1 || true
sysctl -w "net.ipv4.conf.${TRANSIT_IFACE}.rp_filter=0" >/dev/null 2>&1 || true
# Disable ICMP redirects so client traffic always transits cleanly via router
sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null 2>&1 || true
sysctl -w "net.ipv4.conf.${LAN_IFACE}.send_redirects=0" >/dev/null 2>&1 || true

# Policy-based routing (Exclude NAT — zero SNAT/MASQUERADE!)
ip route replace default via "$GATEWAY_TRANSIT_IP" dev "$TRANSIT_IFACE" table 100
ip rule del pref 100 2>/dev/null || true
ip rule del pref 110 2>/dev/null || true
ip rule add pref 100 from "${CLIENT_IP}/32" to "$LAN_SUBNET" lookup main
ip rule add pref 110 from "${CLIENT_IP}/32" lookup 100

echo "[router] Exclude-NAT PBR active (lan=${LAN_IFACE}, transit=${TRANSIT_IFACE}, client=${CLIENT_IP} -> ${GATEWAY_TRANSIT_IP})"

trap 'exit 0' TERM INT
while :; do
  sleep 3600 &
  wait $!
done
