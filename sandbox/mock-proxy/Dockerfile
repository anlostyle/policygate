FROM debian:bookworm-slim
ARG TARGETARCH
ARG SINGBOX_VERSION=1.12.25

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar && \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}.tar.gz" \
      | tar -xz -C /tmp && \
    mv "/tmp/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}/sing-box" /usr/local/bin/sing-box && \
    chmod +x /usr/local/bin/sing-box && \
    rm -rf /tmp/* /var/lib/apt/lists/* && \
    /usr/local/bin/sing-box version

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 10443 10838 10086

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
