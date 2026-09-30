# GhostRecon — containerized for consistent auto-installed-tool behavior.
# The external Go tools (subfinder/nuclei/katana/waybackurls/
# interactsh-client) auto-download on first use per-machine, which used to
# mean inconsistent availability/versions across different dev machines and
# CI runners. Building once from this image removes that variable.

FROM python:3.12-slim AS base

LABEL org.opencontainers.image.title="GhostRecon" \
      org.opencontainers.image.description="AI-powered bug bounty recon, analysis & report engine"

# ca-certificates: HTTPS downloads of external tool binaries at first use.
# git: pip VCS installs, if any dependency ever needs one.
# build-essential: C-extension wheels without a prebuilt binary for this platform.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Optional visual-evidence support (playwright + headless Chromium) — see
# core/screenshot.py. Comment this out for a smaller image if you don't
# need XSS/clickjacking screenshots.
RUN pip install --no-cache-dir playwright \
    && playwright install --with-deps chromium

COPY . .

# subfinder/nuclei/katana/waybackurls/interactsh-client auto-install into
# ~/.ghostrecon/tools on first use (core/tool_installer.py). Mount this as
# a volume to persist them across container runs instead of re-downloading
# on every `docker run`.
VOLUME ["/root/.ghostrecon"]

ENTRYPOINT ["python", "ghostrecon.py"]
CMD ["--help"]
