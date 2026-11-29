# bearscan on Kali Linux with every external tool it drives.
# Usage: docker run --rm -v "$PWD:/scan:ro" ghcr.io/cristhianzl/bearscan scan --no-review
FROM kalilinux/kali-rolling

ARG TARGETARCH
ENV PIPX_HOME=/opt/pipx \
    PIPX_BIN_DIR=/usr/local/bin \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git openssl pipx python3 python3-venv \
        gitleaks trufflehog testssl.sh sslscan whatweb \
    && rm -rf /var/lib/apt/lists/*

RUN pipx install semgrep

RUN set -eu; \
    asset="osv-scanner_linux_${TARGETARCH}"; \
    base="https://github.com/google/osv-scanner/releases/latest/download"; \
    cd /tmp; \
    curl -fsSLO "${base}/${asset}"; \
    curl -fsSL "${base}/osv-scanner_SHA256SUMS" | grep " ${asset}\$" | sha256sum -c -; \
    install -m 0755 "${asset}" /usr/local/bin/osv-scanner; \
    rm "${asset}"

# Mounted repositories belong to the host user; let git read them anyway.
RUN git config --system --add safe.directory '*'

COPY pyproject.toml uv.lock README.md LICENSE /opt/bearscan-src/
COPY src /opt/bearscan-src/src
RUN pipx install /opt/bearscan-src && rm -rf /opt/bearscan-src

LABEL org.opencontainers.image.title="bearscan" \
      org.opencontainers.image.description="Defensive AppSec scanner on Kali Linux with gitleaks, trufflehog, semgrep, osv-scanner, testssl.sh, sslscan, and whatweb" \
      org.opencontainers.image.source="https://github.com/cristhianzl/bearscan" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /scan
ENTRYPOINT ["bearscan"]
CMD ["scan", "--no-review"]
