#!/bin/sh
set -eu

mkdir -p /etc/mock-proxy

# Generate an ephemeral self-signed sandbox TLS keypair using sing-box itself
if [ ! -f /etc/mock-proxy/cert.pem ] || [ ! -f /etc/mock-proxy/key.pem ]; then
  RAW_PAIR="$(/usr/local/bin/sing-box generate tls-keypair mock-proxy.sandbox.local)"
  printf '%s\n' "$RAW_PAIR" | awk '/-----BEGIN.*PRIVATE KEY-----/,/-----END.*PRIVATE KEY-----/' > /etc/mock-proxy/key.pem
  printf '%s\n' "$RAW_PAIR" | awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' > /etc/mock-proxy/cert.pem
  chmod 600 /etc/mock-proxy/key.pem
fi

cat > /etc/mock-proxy/config.json <<'EOF'
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "type": "hosts",
        "tag": "sandbox-hosts",
        "predefined": {
          "www.gstatic.com": "172.28.10.60",
          "echo.sandbox.test": "172.28.10.60",
          "domestic.sandbox.test": "172.28.10.60",
          "overseas.sandbox.test": "172.28.10.60",
          "mock-proxy.sandbox.local": "172.28.10.61"
        }
      },
      {
        "type": "udp",
        "tag": "mock-dns",
        "server": "172.28.10.60",
        "server_port": 5353
      }
    ],
    "final": "sandbox-hosts"
  },
  "inbounds": [
    {
      "type": "trojan",
      "tag": "trojan-in",
      "listen": "0.0.0.0",
      "listen_port": 10443,
      "users": [
        {
          "name": "sandbox",
          "password": "sandbox-trojan-pass"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "mock-proxy.sandbox.local",
        "certificate_path": "/etc/mock-proxy/cert.pem",
        "key_path": "/etc/mock-proxy/key.pem"
      }
    },
    {
      "type": "shadowsocks",
      "tag": "ss-in",
      "listen": "0.0.0.0",
      "listen_port": 10838,
      "method": "aes-128-gcm",
      "password": "sandbox-ss-pass"
    },
    {
      "type": "vmess",
      "tag": "vmess-in",
      "listen": "0.0.0.0",
      "listen_port": 10086,
      "users": [
        {
          "name": "sandbox",
          "uuid": "11111111-2222-3333-4444-555555555555",
          "alterId": 0
        }
      ]
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "rules": [
      {
        "ip_cidr": [
          "198.51.100.60/32"
        ],
        "action": "route-options",
        "override_address": "172.28.10.60"
      },
      {
        "domain": [
          "echo.sandbox.test",
          "www.gstatic.com"
        ],
        "action": "route-options",
        "override_address": "172.28.10.60"
      }
    ],
    "default_domain_resolver": "sandbox-hosts",
    "final": "direct"
  }
}
EOF

/usr/local/bin/sing-box check -c /etc/mock-proxy/config.json
exec /usr/local/bin/sing-box run -c /etc/mock-proxy/config.json
