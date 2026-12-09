#!/bin/sh
# Sandbox gateway reload & service control helper (/usr/local/bin/gateway-reload).
set -eu

SUB_URL="${POLICYGATE_SUB_URL:-http://172.28.10.50:8080/sub?token=sandbox-local-sub-token&target=singbox}"
CFG_PATH="/etc/sing-box/config.json"
PID_FILE="/run/sing-box.pid"
PAUSE_FILE="/run/sing-box.paused"

stop_singbox() {
  touch "$PAUSE_FILE"
  if [ -f "$PID_FILE" ]; then
    PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
      kill "$PID" 2>/dev/null || true
      i=0
      while [ "$i" -lt 30 ] && kill -0 "$PID" 2>/dev/null; do
        sleep 0.1
        i=$((i + 1))
      done
      kill -9 "$PID" 2>/dev/null || true
    fi
  fi
}

start_singbox() {
  rm -f "$PAUSE_FILE"
}

case "${1:-reload}" in
  stop)
    stop_singbox
    echo "sing-box stopped"
    exit 0
    ;;
  start)
    start_singbox
    echo "sing-box resumed"
    exit 0
    ;;
  reload)
    TMP_CFG="$(mktemp /tmp/singbox-reload-XXXXXX.json)"
    trap 'rm -f "$TMP_CFG"' EXIT
    curl -fsS --max-time 10 "$SUB_URL" -o "$TMP_CFG"
    /usr/local/bin/sing-box check -c "$TMP_CFG"
    chmod 600 "$TMP_CFG"
    mv "$TMP_CFG" "$CFG_PATH"
    trap - EXIT
    rm -f "$PAUSE_FILE"
    OLD_PID=""
    if [ -f "$PID_FILE" ]; then
      OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
      if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        kill "$OLD_PID" 2>/dev/null || true
        i=0
        while [ "$i" -lt 40 ] && kill -0 "$OLD_PID" 2>/dev/null; do
          sleep 0.1
          i=$((i + 1))
        done
      fi
    fi
    # Wait for supervised sing-box to start with a fresh PID and serve Clash API
    i=0
    while [ "$i" -lt 60 ]; do
      NEW_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
      if [ -n "$NEW_PID" ] && [ "$NEW_PID" != "$OLD_PID" ] && kill -0 "$NEW_PID" 2>/dev/null; then
        if curl -s -m 1 http://127.0.0.1:9095/version >/dev/null 2>&1; then
          echo "sing-box config reloaded (pid=${NEW_PID})"
          exit 0
        fi
      fi
      sleep 0.1
      i=$((i + 1))
    done
    echo "ERROR: sing-box did not come back up after reload" >&2
    exit 1
    ;;
  *)
    echo "Usage: $0 {reload|stop|start}" >&2
    exit 1
    ;;
esac
