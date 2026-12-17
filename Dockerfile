# CipherPeek in a container: dashboard + replay demo + tunnel proxy.
#
# What this image runs: the TLS relay (9051), the client proxy (9050) with its
# mode-control port (9052), and the FastAPI dashboard (8080). The replay demo
# (a saved capture played through the Signal Equalizer) works headlessly.
#
# What it does NOT do: live packet capture. tshark on the tunnel needs raw
# sockets and the host network, which a plain container does not get. Run the
# live capture on the host (scripts/demo.sh), or see docs/DOCKER.md for the
# Linux-only --network host + NET_RAW option.
#
# Python 3.11: requirements.txt pins scikit-learn<1.8 because the committed
# models/artifacts/model.joblib is a scikit-learn 1.7 pickle.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MPLBACKEND=Agg \
    MPLCONFIGDIR=/tmp/mpl

# openssl generates the self-signed tunnel certificate on first start.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# A Windows checkout (git autocrlf) can rewrite shell scripts to CRLF,
# which breaks the entrypoint shebang. Strip CR so the image always works.
RUN find /app -type f -name '*.sh' -exec sed -i 's/\r$//' {} +

RUN useradd --create-home --uid 10001 cipherpeek \
    && mkdir -p /app/var /app/certs \
    && chown -R cipherpeek:cipherpeek /app/var /app/certs \
    && chmod +x /app/scripts/docker_entrypoint.sh

USER 10001

# Inside the container every service listens on 0.0.0.0 so Docker's port
# forwarding can reach it. What the host exposes is decided by the publish
# address in docker-compose.yml, which is 127.0.0.1 by default.
EXPOSE 8080 9050

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=3)"]

ENTRYPOINT ["/app/scripts/docker_entrypoint.sh"]
