FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LISTEN_PORT=9105 \
    DOCKER_SOCK=/var/run/docker.sock

RUN apk add --no-cache iproute2

WORKDIR /app
COPY app.py /app/app.py

EXPOSE 9105

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"LISTEN_PORT\", \"9105\")}/health', timeout=2).read()" || exit 1

CMD ["python3", "/app/app.py"]
