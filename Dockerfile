FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MAITX_DATA_DIR=/data \
    HOST=0.0.0.0 \
    PORT=8090

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY maitx /app/maitx

RUN pip install --no-cache-dir . \
    && mkdir -p /data \
    && useradd -r -u 10001 -d /app maitx \
    && chown -R maitx:maitx /app /data

USER maitx

VOLUME ["/data"]
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=3)" || exit 1

CMD ["python", "-m", "maitx.server"]
