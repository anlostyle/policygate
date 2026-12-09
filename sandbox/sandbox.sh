#!/usr/bin/env bash
# PolicyGate Dual-Profile Full-Stack Isolated Sandbox Runner (lite + full).
# Automatically uses `docker compose` when available, or falls back seamlessly
# to native `docker network` + `docker build` + `docker run` commands.
#
# Usage:
#   ./sandbox.sh up     [--mode lite|full]
#   ./sandbox.sh smoke  [--mode lite|full]
#   ./sandbox.sh status
#   ./sandbox.sh logs   [container]
#   ./sandbox.sh down
#
# Environment overrides:
#   SANDBOX_PORT=18080        Host loopback port (bound strictly to 127.0.0.1)
#   SANDBOX_ENGINE=auto       auto | compose | docker
set -euo pipefail

SANDBOX_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SANDBOX_DIR/.." && pwd)"
RUNTIME_DIR="$SANDBOX_DIR/.runtime"
SANDBOX_PORT="${SANDBOX_PORT:-18080}"
SANDBOX_ENGINE="${SANDBOX_ENGINE:-auto}"

LAN_NET="policygate_sandbox_lan"
TRANSIT_NET="policygate_sandbox_transit"
ALL_CONTAINERS=(
  sandbox-client
  sandbox-router
  sandbox-policygate
  sandbox-agh
  sandbox-gateway
  sandbox-mock-proxy
  sandbox-mock-services
)

usage() {
  cat <<'EOF'
PolicyGate Isolated Sandbox (lite + full)

Usage:
  ./sandbox.sh up [--mode lite|full]     Build, seed, and start the sandbox
  ./sandbox.sh smoke [--mode lite|full]  Run the automated E2E smoke suite
  ./sandbox.sh status                    Show running sandbox containers & mode
  ./sandbox.sh logs [service]            Tail logs for all or one container
  ./sandbox.sh down                      Stop containers, remove networks, wipe .runtime/

Environment:
  SANDBOX_PORT=18080                     Loopback UI port (127.0.0.1:<port>)
  SANDBOX_ENGINE=auto                    auto | compose | docker
EOF
}

detect_engine() {
  if [[ "$SANDBOX_ENGINE" == "compose" ]]; then
    if ! docker compose version >/dev/null 2>&1; then
      echo "ERROR: SANDBOX_ENGINE=compose requested, but 'docker compose' is unavailable." >&2
      exit 1
    fi
    echo "compose"
    return
  fi
  if [[ "$SANDBOX_ENGINE" == "docker" ]]; then
    echo "docker"
    return
  fi
  if docker compose version >/dev/null 2>&1; then
    echo "compose"
  else
    echo "docker"
  fi
}

cleanup_containers_and_networks() {
  if docker compose version >/dev/null 2>&1; then
    docker compose \
      -f "$SANDBOX_DIR/docker-compose.sandbox.yml" \
      -f "$SANDBOX_DIR/docker-compose.full.yml" \
      --profile full \
      down --remove-orphans -v >/dev/null 2>&1 || true
  fi
  for c in "${ALL_CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$TRANSIT_NET" >/dev/null 2>&1 || true
  docker network rm "$LAN_NET" >/dev/null 2>&1 || true
}

prepare_runtime() {
  local mode="$1"
  rm -rf "$RUNTIME_DIR"
  mkdir -p \
    "$RUNTIME_DIR/ssh" \
    "$RUNTIME_DIR/tls" \
    "$RUNTIME_DIR/agh/conf" \
    "$RUNTIME_DIR/agh/work" \
    "$RUNTIME_DIR/policygate/data" \
    "$RUNTIME_DIR/policygate/secrets"

  printf '%s\n' "$mode" > "$RUNTIME_DIR/mode"

  # Generate ephemeral sandbox-only SSH keypair (never committed, deleted on down)
  if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -q -t ed25519 -N "" -f "$RUNTIME_DIR/ssh/id_ed25519" -C "policygate-sandbox"
  else
    echo "ERROR: ssh-keygen is required to generate ephemeral sandbox SSH keys." >&2
    exit 1
  fi
  chmod 600 "$RUNTIME_DIR/ssh/id_ed25519"
  cp "$RUNTIME_DIR/ssh/id_ed25519.pub" "$RUNTIME_DIR/ssh/authorized_keys"
  chmod 644 "$RUNTIME_DIR/ssh/authorized_keys"
  cat > "$RUNTIME_DIR/ssh/config" <<'EOF'
Host 172.28.10.2
  User root
  IdentityFile /root/.ssh/id_ed25519
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
EOF
  chmod 600 "$RUNTIME_DIR/ssh/config"

  # Generate ephemeral sandbox-only Root CA + leaf cert for offline https://www.gstatic.com/generate_204 delay probes
  if command -v openssl >/dev/null 2>&1; then
    cat > "$RUNTIME_DIR/tls/ca.ext" <<'EOF'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF
    cat > "$RUNTIME_DIR/tls/gstatic.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:www.gstatic.com,DNS:gstatic.com,IP:172.28.10.60
EOF
    openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
      -keyout "$RUNTIME_DIR/tls/ca.key" \
      -out "$RUNTIME_DIR/tls/ca.crt" \
      -subj "/CN=PolicyGate Sandbox Root CA" >/dev/null 2>&1
    openssl req -new -newkey rsa:2048 -nodes \
      -keyout "$RUNTIME_DIR/tls/gstatic.key" \
      -out "$RUNTIME_DIR/tls/gstatic.csr" \
      -subj "/CN=www.gstatic.com" >/dev/null 2>&1
    openssl x509 -req -days 7 \
      -in "$RUNTIME_DIR/tls/gstatic.csr" \
      -CA "$RUNTIME_DIR/tls/ca.crt" \
      -CAkey "$RUNTIME_DIR/tls/ca.key" \
      -CAcreateserial \
      -extfile "$RUNTIME_DIR/tls/gstatic.ext" \
      -out "$RUNTIME_DIR/tls/gstatic.crt" >/dev/null 2>&1
    chmod 600 "$RUNTIME_DIR/tls/ca.key" "$RUNTIME_DIR/tls/gstatic.key"
    chmod 644 "$RUNTIME_DIR/tls/ca.crt" "$RUNTIME_DIR/tls/gstatic.crt"
    rm -f "$RUNTIME_DIR/tls/gstatic.csr" "$RUNTIME_DIR/tls/ca.srl" "$RUNTIME_DIR/tls/ca.ext" "$RUNTIME_DIR/tls/gstatic.ext"
  else
    echo "ERROR: openssl is required to generate ephemeral sandbox TLS certificates." >&2
    exit 1
  fi

  # Seed AdGuard Home configuration
  cp "$SANDBOX_DIR/agh/AdGuardHome.yaml" "$RUNTIME_DIR/agh/conf/AdGuardHome.yaml"
  chmod 644 "$RUNTIME_DIR/agh/conf/AdGuardHome.yaml"

  # Seed PolicyGate data & secrets
  cp "$SANDBOX_DIR/seed/policy.yaml" "$RUNTIME_DIR/policygate/data/policy.yaml"
  cp "$SANDBOX_DIR/seed/singbox-overlay.json" "$RUNTIME_DIR/policygate/secrets/singbox-overlay.json"
  cp "$SANDBOX_DIR/seed/client-overlay.json" "$RUNTIME_DIR/policygate/secrets/client-overlay.json"
  cp "$SANDBOX_DIR/seed/tokens.json" "$RUNTIME_DIR/policygate/secrets/tokens.json"
  chmod 700 "$RUNTIME_DIR/policygate/secrets"
  chmod 600 "$RUNTIME_DIR/policygate/secrets/"*.json
}

start_with_compose() {
  local mode="$1"
  export SANDBOX_PORT
  export SANDBOX_MODE="$mode"
  if [[ "$mode" == "full" ]]; then
    export DIAG_PBR_PROBE_ENABLED="1"
    docker compose \
      -f "$SANDBOX_DIR/docker-compose.sandbox.yml" \
      -f "$SANDBOX_DIR/docker-compose.full.yml" \
      --profile full \
      up -d --build
  else
    export DIAG_PBR_PROBE_ENABLED="0"
    docker compose \
      -f "$SANDBOX_DIR/docker-compose.sandbox.yml" \
      up -d --build
  fi
}

start_with_native_docker() {
  local mode="$1"
  local diag_pbr="0"
  if [[ "$mode" == "full" ]]; then
    diag_pbr="1"
  fi

  echo "==> Building sandbox images (native docker engine)..."
  docker build -t policygate-sandbox-mock-services:local "$SANDBOX_DIR/mock-services"
  docker build -t policygate-sandbox-mock-proxy:local "$SANDBOX_DIR/mock-proxy"
  docker build -t policygate-sandbox-gateway:local "$SANDBOX_DIR/gateway"
  docker build -t policygate-sandbox-panel:local -f "$REPO_ROOT/Dockerfile" "$REPO_ROOT"
  if [[ "$mode" == "full" ]]; then
    docker build -t policygate-sandbox-router:local "$SANDBOX_DIR/router"
    docker build -t policygate-sandbox-client:local "$SANDBOX_DIR/client"
  fi

  echo "==> Creating isolated Docker networks..."
  docker network create --driver bridge --subnet 172.28.10.0/24 --gateway 172.28.10.1 "$LAN_NET" >/dev/null
  if [[ "$mode" == "full" ]]; then
    docker network create --driver bridge --subnet 172.28.90.0/24 --gateway 172.28.90.1 "$TRANSIT_NET" >/dev/null
  fi

  echo "==> Starting sandbox containers (mode=${mode})..."
  docker run -d \
    --name sandbox-mock-services \
    --network "$LAN_NET" --ip 172.28.10.60 \
    -v "$RUNTIME_DIR/tls/gstatic.crt:/sandbox-tls/gstatic.crt:ro" \
    -v "$RUNTIME_DIR/tls/gstatic.key:/sandbox-tls/gstatic.key:ro" \
    policygate-sandbox-mock-services:local >/dev/null

  docker run -d \
    --name sandbox-mock-proxy \
    --network "$LAN_NET" --ip 172.28.10.61 \
    policygate-sandbox-mock-proxy:local >/dev/null

  if [[ "$mode" == "full" ]]; then
    docker create \
      --name sandbox-gateway \
      --network "$LAN_NET" --ip 172.28.10.2 \
      --cap-add NET_ADMIN --cap-add NET_RAW \
      --sysctl net.ipv4.ip_forward=1 \
      --sysctl net.ipv4.conf.all.rp_filter=0 \
      --sysctl net.ipv4.conf.default.rp_filter=0 \
      -e SANDBOX_MODE=full \
      -e POLICYGATE_SUB_URL="http://172.28.10.50:8080/sub?token=sandbox-local-sub-token&target=singbox" \
      -v "$RUNTIME_DIR/ssh/authorized_keys:/sandbox-ssh/authorized_keys:ro" \
      -v "$RUNTIME_DIR/tls/ca.crt:/sandbox-tls/ca.crt:ro" \
      policygate-sandbox-gateway:local >/dev/null
    docker network connect --ip 172.28.90.2 "$TRANSIT_NET" sandbox-gateway
    docker start sandbox-gateway >/dev/null
  else
    docker run -d \
      --name sandbox-gateway \
      --network "$LAN_NET" --ip 172.28.10.2 \
      -e SANDBOX_MODE=lite \
      -e POLICYGATE_SUB_URL="http://172.28.10.50:8080/sub?token=sandbox-local-sub-token&target=singbox" \
      -v "$RUNTIME_DIR/ssh/authorized_keys:/sandbox-ssh/authorized_keys:ro" \
      -v "$RUNTIME_DIR/tls/ca.crt:/sandbox-tls/ca.crt:ro" \
      policygate-sandbox-gateway:local >/dev/null
  fi

  docker run -d \
    --name sandbox-agh \
    --network "$LAN_NET" --ip 172.28.10.3 \
    -v "$RUNTIME_DIR/agh/conf:/opt/adguardhome/conf" \
    -v "$RUNTIME_DIR/agh/work:/opt/adguardhome/work" \
    adguard/adguardhome:v0.107.75 >/dev/null

  docker run -d \
    --name sandbox-policygate \
    --network "$LAN_NET" --ip 172.28.10.50 \
    -p "127.0.0.1:${SANDBOX_PORT}:8080" \
    -e DATA_DIR=/data \
    -e SECRETS_DIR=/secrets \
    -e TZ="${TZ:-Asia/Shanghai}" \
    -e SUB_BASE_URL="http://172.28.10.50:8080" \
    -e GATEWAY_DRIVER=legacy_ssh \
    -e GATEWAY_API_URL="http://172.28.10.2:9095" \
    -e ROUTER_SSH="root@172.28.10.2" \
    -e GATEWAY_RELOAD_CMD="/usr/local/bin/gateway-reload" \
    -e GATEWAY_LOCAL_CHECK_URL="http://127.0.0.1:9095/version" \
    -e SUB_FETCH_PROXY="http://172.28.10.2:7890" \
    -e CONN_AGENTS="172.28.10.50=http://172.28.10.60:9105" \
    -e DIAG_DOMESTIC_DOMAIN="domestic.sandbox.test" \
    -e DIAG_OVERSEAS_DOMAIN="overseas.sandbox.test" \
    -e DIAG_DNS_SERVER="172.28.10.3:53" \
    -e DIAG_PBR_PROBE_ENABLED="$diag_pbr" \
    -e AUTO_WARMUP_RULESETS=0 \
    -e RULESET_AUTO_REFRESH=0 \
    -e VPS_AUTO_REFRESH=0 \
    -e SUB_AUTO_REFRESH=0 \
    -e TRAFFIC_COLLECTOR_ENABLED=1 \
    -v "$RUNTIME_DIR/policygate/data:/data" \
    -v "$RUNTIME_DIR/policygate/secrets:/secrets" \
    -v "$RUNTIME_DIR/ssh:/sandbox-ssh:ro" \
    policygate-sandbox-panel:local \
    sh -c "mkdir -p /root/.ssh && chmod 700 /root/.ssh && cp /sandbox-ssh/id_ed25519 /root/.ssh/id_ed25519 && cp /sandbox-ssh/config /root/.ssh/config && chmod 600 /root/.ssh/id_ed25519 /root/.ssh/config && exec uvicorn app.main:app --host 0.0.0.0 --port 8080" >/dev/null

  if [[ "$mode" == "full" ]]; then
    docker create \
      --name sandbox-router \
      --network "$LAN_NET" --ip 172.28.10.254 \
      --cap-add NET_ADMIN --cap-add NET_RAW \
      --sysctl net.ipv4.ip_forward=1 \
      --sysctl net.ipv4.conf.all.rp_filter=0 \
      --sysctl net.ipv4.conf.default.rp_filter=0 \
      --sysctl net.ipv4.conf.all.send_redirects=0 \
      policygate-sandbox-router:local >/dev/null
    docker network connect --ip 172.28.90.254 "$TRANSIT_NET" sandbox-router
    docker start sandbox-router >/dev/null

    docker run -d \
      --name sandbox-client \
      --network "$LAN_NET" --ip 172.28.10.88 \
      --cap-add NET_ADMIN \
      --dns 172.28.10.3 \
      policygate-sandbox-client:local >/dev/null
  fi
}

wait_ready() {
  local base_url="http://127.0.0.1:${SANDBOX_PORT}"
  echo "==> Waiting for PolicyGate (${base_url}/health) and gateway Clash API..."
  for i in $(seq 1 60); do
    if curl -fsS --max-time 2 "${base_url}/health" >/dev/null 2>&1 \
      && curl -fsS --max-time 2 "${base_url}/api/clash/version" >/dev/null 2>&1; then
      echo "==> Sandbox ready at ${base_url}"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: Sandbox did not become ready within 60s." >&2
  docker ps -a --filter "name=sandbox-" >&2 || true
  docker logs --tail 40 sandbox-policygate >&2 || true
  docker logs --tail 40 sandbox-gateway >&2 || true
  exit 1
}

cmd="${1:-}"
if [[ -z "$cmd" || "$cmd" == "-h" || "$cmd" == "--help" ]]; then
  usage
  exit 0
fi
shift

MODE=""
EXTRA_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --mode=*)
      MODE="${1#*=}"
      shift
      ;;
    *)
      EXTRA_ARG="$1"
      shift
      ;;
  esac
done

case "$cmd" in
  up)
    MODE="${MODE:-lite}"
    if [[ "$MODE" != "lite" && "$MODE" != "full" ]]; then
      echo "ERROR: Invalid --mode '$MODE' (expected 'lite' or 'full')." >&2
      exit 1
    fi
    ENGINE="$(detect_engine)"
    echo "==> Starting PolicyGate sandbox (mode=${MODE}, engine=${ENGINE}, port=127.0.0.1:${SANDBOX_PORT})"
    cleanup_containers_and_networks
    prepare_runtime "$MODE"
    if [[ "$ENGINE" == "compose" ]]; then
      start_with_compose "$MODE"
    else
      start_with_native_docker "$MODE"
    fi
    wait_ready
    ;;
  down)
    echo "==> Tearing down PolicyGate sandbox..."
    cleanup_containers_and_networks
    rm -rf "$RUNTIME_DIR"
    echo "==> Sandbox stopped and .runtime/ cleaned."
    ;;
  status)
    cur_mode="stopped"
    if [[ -f "$RUNTIME_DIR/mode" ]]; then
      cur_mode="$(cat "$RUNTIME_DIR/mode")"
    fi
    echo "Sandbox mode: ${cur_mode} (port: 127.0.0.1:${SANDBOX_PORT})"
    docker ps -a --filter "name=sandbox-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    ;;
  logs)
    if [[ -n "$EXTRA_ARG" ]]; then
      docker logs -f --tail 100 "$EXTRA_ARG"
    else
      for c in "${ALL_CONTAINERS[@]}"; do
        if docker inspect "$c" >/dev/null 2>&1; then
          echo "===== ${c} ====="
          docker logs --tail 30 "$c" 2>&1 || true
        fi
      done
    fi
    ;;
  smoke)
    if [[ -z "$MODE" ]]; then
      if [[ -f "$RUNTIME_DIR/mode" ]]; then
        MODE="$(cat "$RUNTIME_DIR/mode")"
      else
        MODE="lite"
      fi
    fi
    if [[ "$MODE" != "lite" && "$MODE" != "full" ]]; then
      echo "ERROR: Invalid --mode '$MODE' (expected 'lite' or 'full')." >&2
      exit 1
    fi
    python3 "$SANDBOX_DIR/smoke_test.py" \
      --mode "$MODE" \
      --base-url "http://127.0.0.1:${SANDBOX_PORT}" \
      --runtime-dir "$RUNTIME_DIR"
    ;;
  *)
    echo "ERROR: Unknown command '$cmd'" >&2
    usage
    exit 1
    ;;
esac
