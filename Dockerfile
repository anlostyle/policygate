# Stage 1: Build React + Vite + Tailwind frontend
FROM node:22-slim AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: Extract official Mihomo binary
FROM metacubex/mihomo:latest AS mihomo-stage

# Stage 3: Download official sing-box 1.12.25 binary
FROM debian:bookworm-slim AS singbox-stage
ARG TARGETARCH
ARG SINGBOX_VERSION=1.12.25
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar && \
    curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}.tar.gz" \
      | tar -xz -C /tmp && \
    mv "/tmp/sing-box-${SINGBOX_VERSION}-linux-${TARGETARCH}/sing-box" /usr/local/bin/sing-box && \
    chmod +x /usr/local/bin/sing-box && \
    /usr/local/bin/sing-box version

# Stage 4: Single-container Python 3.12 + Node.js + mihomo + sing-box + git + ssh runtime
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    SECRETS_DIR=/secrets \
    FRONTEND_DIST_DIR=/app/frontend/dist \
    ENGINE_DIR=/app/backend/engine \
    MIHOMO_BIN=/usr/local/bin/mihomo \
    SINGBOX_BIN=/usr/local/bin/sing-box \
    NODE_BIN=node

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      git \
      openssh-client \
      ca-certificates \
      curl \
      nodejs && \
    rm -rf /var/lib/apt/lists/*

COPY --from=mihomo-stage /mihomo /usr/local/bin/mihomo
COPY --from=singbox-stage /usr/local/bin/sing-box /usr/local/bin/sing-box
RUN chmod +x /usr/local/bin/mihomo /usr/local/bin/sing-box

WORKDIR /app

# Install Python backend dependencies
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

# Copy backend code, rendering engine (generator.js + render_bridge.js), and built frontend
COPY backend/app /app/backend/app
COPY backend/engine /app/backend/engine
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

RUN mkdir -p /data /secrets && chmod 700 /secrets

WORKDIR /app/backend
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
