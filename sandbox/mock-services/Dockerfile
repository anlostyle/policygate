FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY server.py /app/server.py

EXPOSE 80 8090 9105 5353/udp

CMD ["python3", "/app/server.py"]
