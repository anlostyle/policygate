#!/bin/sh
# Sandbox LAN client (172.28.10.88) routing non-LAN traffic via sandbox-router (172.28.10.254).
set -eu

ROUTER_LAN_IP="${ROUTER_LAN_IP:-172.28.10.254}"
AGH_IP="${AGH_IP:-172.28.10.3}"

ip route replace default via "$ROUTER_LAN_IP"
printf 'nameserver %s\noptions ndots:0\n' "$AGH_IP" > /etc/resolv.conf 2>/dev/null || true

echo "[client] Ready (default via ${ROUTER_LAN_IP}, dns=${AGH_IP})"

trap 'exit 0' TERM INT
while :; do
  sleep 3600 &
  wait $!
done
