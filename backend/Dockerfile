FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
# Official sing-box binary, same version as the app's libbox (checksum pinned, keep in sync with CI).
ARG SING_BOX_VERSION=1.13.14
ARG SING_BOX_SHA256=f48703461a15476951ac4967cdad339d9629a500502d697
RUN curl -fsSL --retry 5 --retry-delay 3 -o /tmp/sb.tgz \
      "https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-amd64.tar.gz" \
    && echo "${SING_BOX_SHA256}  /tmp/sb.tgz" | sha256sum -c - \
    && mkdir -p /tmp/sb && tar -xzf /tmp/sb.tgz -C /tmp/sb \
    && install -m 0755 "$(find /tmp/sb -name sing-box -type f | head -1)" /usr/local/bin/sing-box \
    && rm -rf /tmp/sb /tmp/sb.tgz
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY kalan ./kalan
COPY config.docker.json ./config.json
RUN mkdir -p /app/data /app/public
VOLUME ["/app/data", "/app/public"]
EXPOSE 8787
HEALTHCHECK --interval=60s --timeout=10s --retries=3 \
  CMD curl -fs http://127.0.0.1:8787/v1/health || exit 1
CMD ["python", "-m", "kalan", "run", "--config", "/app/config.json"]
