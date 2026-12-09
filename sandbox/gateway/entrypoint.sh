#!/bin/sh
set -eu

SANDBOX_MODE="${SANDBOX_MODE:-lite}"
CFG_PATH="/etc/sing-box/config.json"
PID_FILE="/run/sing-box.pid"
PAUSE_FILE="/run/sing-box.paused"

# Trust ephemeral sandbox Root CA inside this container for offline HTTPS delay probes
if [ -f /sandbox-tls/ca.crt ]; then
  cp /sandbox-tls/ca.crt /usr/local/share/ca-certificates/sandbox-ca.crt
  update-ca-certificates >/dev/null 2>&1 || true
fi

# Configure ephemeral SSH daemon for PolicyGate remote check & reload
mkdir -p /root/.ssh /run/sshd
chmod 700 /root/.ssh
if [ -f /sandbox-ssh/authorized_keys ]; then
  cp /sandbox-ssh/authorized_keys /root/.ssh/authorized_keys
  chown root:root /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
fi

cat > /etc/ssh/sshd_config.d/sandbox.conf <<'EOF'
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
ChallengeResponseAuthentication no
UsePAM no
StrictModes no
EOF

ssh-keygen -A >/dev/null 2>&1
/usr/sbin/sshd

# In full mode, apply real nftables pbr_return + TProxy rules
if [ "$SANDBOX_MODE" = "full" ]; then
  /usr/local/bin/pbr-tproxy.sh
fi

# Seed initial sing-box config if absent
if [ ! -f "$CFG_PATH" ]; then
  cp /etc/sing-box/bootstrap-config.json "$CFG_PATH"
fi

rm -f "$PAUSE_FILE"

# Graceful shutdown handler
STOP_REQUESTED=0
cleanup() {
  STOP_REQUESTED=1
  if [ -f "$PID_FILE" ]; then
    PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
      kill "$PID" 2>/dev/null || true
    fi
  fi
}
trap cleanup TERM INT

# Supervised sing-box loop (supports reload and pause/resume for fallback tests)
while [ "$STOP_REQUESTED" -eq 0 ]; do
  if [ -f "$PAUSE_FILE" ]; then
    sleep 0.3
    continue
  fi
  /usr/local/bin/sing-box run -c "$CFG_PATH" &
  SB_PID=$!
  echo "$SB_PID" > "$PID_FILE"
  wait "$SB_PID" || true
  rm -f "$PID_FILE"
  if [ "$STOP_REQUESTED" -eq 0 ]; then
    sleep 0.3
  fi
done
