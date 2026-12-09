FROM debian:bookworm-slim
ARG TARGETARCH
ARG SINGBOX_VERSION=1.12.25

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      iproute2 \
      nftables \
      openssh-server \
      procps \
      tar && \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}.tar.gz" \
      | tar -xz -C /tmp && \
    mv "/tmp/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}/sing-box" /usr/local/bin/sing-box && \
    chmod +x /usr/local/bin/sing-box && \
    rm -rf /tmp/* /var/lib/apt/lists/* && \
    /usr/local/bin/sing-box version && \
    mkdir -p /run/sshd /etc/sing-box /var/lib/sing-box /root/.ssh

COPY bootstrap-config.json /etc/sing-box/bootstrap-config.json
COPY gateway-reload.sh /usr/local/bin/gateway-reload
COPY pbr-tproxy.sh /usr/local/bin/pbr-tproxy.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod +x /usr/local/bin/gateway-reload /usr/local/bin/pbr-tproxy.sh /usr/local/bin/entrypoint.sh

EXPOSE 22 1053/udp 7890 7895 9095

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
