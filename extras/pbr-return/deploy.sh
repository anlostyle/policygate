#!/usr/bin/env bash
# Deploy symmetric PBR return routing (pbr-return) to an OpenWrt / ImmortalWrt gateway.
# Usage:
#   cp pbr-return.env.example pbr-return.env && $EDITOR pbr-return.env
#   ./deploy.sh [ssh-target]
set -euo pipefail

D="$(cd "$(dirname "$0")" && pwd)"
ENV_LOCAL="$D/pbr-return.env"

if [[ ! -f "$ENV_LOCAL" ]]; then
  echo "Missing $ENV_LOCAL. Copy pbr-return.env.example to pbr-return.env and edit it first." >&2
  exit 1
fi

# shellcheck disable=SC1090
source "$ENV_LOCAL"

H="${1:-${ROUTER_SSH:-}}"
if [[ -z "$H" ]]; then
  echo "Usage: $0 <root@router-ip> (or set ROUTER_SSH in pbr-return.env)" >&2
  exit 1
fi

SSH="ssh -o BatchMode=yes -o ConnectTimeout=8"

push() {
  $SSH "$H" "umask 022; cat > '$2' && chmod $3 '$2'" < "$1"
}

sh -n "$D/pbr-return.sh"
sh -n "$D/90-pbr-return.hotplug"

push "$ENV_LOCAL" /etc/pbr-return.env 644
push "$D/pbr-return.sh" /usr/sbin/pbr-return.sh 755
push "$D/pbr-return.init" /etc/init.d/pbr-return 755
push "$D/90-pbr-return.hotplug" /etc/hotplug.d/iface/90-pbr-return 644

# Register fw4 include, preserve across sysupgrade, enable & restart
$SSH "$H" '
set -e
uci -q delete firewall.pbr_return || true
uci set firewall.pbr_return=include
uci set firewall.pbr_return.type=script
uci set firewall.pbr_return.path=/usr/sbin/pbr-return.sh
uci set firewall.pbr_return.fw4_compatible=1
uci set firewall.pbr_return.enabled=1
uci commit firewall
for f in /etc/pbr-return.env /usr/sbin/pbr-return.sh /etc/init.d/pbr-return /etc/hotplug.d/iface/90-pbr-return; do
  grep -qxF "$f" /etc/sysupgrade.conf || echo "$f" >> /etc/sysupgrade.conf
done
/etc/init.d/pbr-return enable && /etc/init.d/pbr-return restart
/usr/sbin/pbr-return.sh status
'
