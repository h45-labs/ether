# Multi-arch compatible Debian image for headless Ether security engine
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

LABEL org.opencontainers.image.title="Ether" \
      org.opencontainers.image.description="Reactive Telemetry & Process Supervisor Substrate for Cybersecurity Tooling & Autonomous AI Agents" \
      org.opencontainers.image.url="https://github.com/h45-labs/ether" \
      org.opencontainers.image.source="https://github.com/h45-labs/ether"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    ETHER_DATA_DIR=/home/ether/.ether

# Install core security tools supervised by Ether:
# - nmap, gobuster, whois, ffuf, sqlmap: standard CLI tool adapters
# - libxml-writer-perl: required by nikto for XML report output
# - libcap2-bin: provides setcap for granting fine-grained Linux capabilities to scanners
# - ca-certificates, curl, unzip, git, tar: required for binary extraction and tool setup
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    gobuster \
    whois \
    ffuf \
    sqlmap \
    perl \
    libnet-ssleay-perl \
    libxml-writer-perl \
    libcap2-bin \
    ca-certificates \
    curl \
    unzip \
    tar \
    git \
    && git init /opt/nikto \
    && git -C /opt/nikto fetch --depth 1 https://github.com/sullo/nikto.git 312645d873478a77986627ab1fc8cffe595e85d4 \
    && git -C /opt/nikto checkout --detach FETCH_HEAD \
    && ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && git init /opt/exploitdb \
    && git -C /opt/exploitdb fetch --depth 1 https://gitlab.com/exploit-database/exploitdb.git 8a926a9b85beb3bccd6e8016211fdb73e904b52b \
    && git -C /opt/exploitdb checkout --detach FETCH_HEAD \
    && ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit \
    && apt-get purge -y --auto-remove git \
    && rm -rf /var/lib/apt/lists/* \
    && setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap

# Install subfinder binary from official ProjectDiscovery release (multi-arch)
ARG SUBFINDER_VERSION=2.6.6
ARG SUBFINDER_SHA256_AMD64=6fda32fe1f5750e63fa07c112b1b615d033e425c6dc6659ed8ec61035eb8eba2
ARG SUBFINDER_SHA256_ARM64=3e3a08f7656e57824d7efc93703249ec46bbf5e716b0f287ec8947fa3a2bc9eb
RUN ARCH="$(dpkg --print-architecture)" && \
    case "${ARCH}" in \
        amd64) SUBFINDER_ARCH="amd64"; SUBFINDER_SHA256="${SUBFINDER_SHA256_AMD64}" ;; \
        arm64) SUBFINDER_ARCH="arm64"; SUBFINDER_SHA256="${SUBFINDER_SHA256_ARM64}" ;; \
        *) echo "Unsupported architecture for subfinder: ${ARCH}" && exit 1 ;; \
    esac && \
    curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${SUBFINDER_ARCH}.zip" -o /tmp/subfinder.zip && \
    echo "${SUBFINDER_SHA256}  /tmp/subfinder.zip" | sha256sum -c - && \
    unzip -q /tmp/subfinder.zip -d /tmp/subfinder_bin && \
    mv /tmp/subfinder_bin/subfinder /usr/local/bin/subfinder && \
    chmod +x /usr/local/bin/subfinder && \
    rm -rf /tmp/subfinder*

# Install nuclei binary from official ProjectDiscovery release (multi-arch)
ARG NUCLEI_VERSION=3.3.7
ARG NUCLEI_SHA256_AMD64=725ef892fcffd1b03ad4f0874942fc4b623c0419b6b6c6c91fe4a5a65671f77c
ARG NUCLEI_SHA256_ARM64=a07744736613c73fa2c3aef63e176941e3de95fa76feb4870551a1c444ce7704
RUN ARCH="$(dpkg --print-architecture)" && \
    case "${ARCH}" in \
        amd64) NUCLEI_ARCH="amd64"; NUCLEI_SHA256="${NUCLEI_SHA256_AMD64}" ;; \
        arm64) NUCLEI_ARCH="arm64"; NUCLEI_SHA256="${NUCLEI_SHA256_ARM64}" ;; \
        *) echo "Unsupported architecture for nuclei: ${ARCH}" && exit 1 ;; \
    esac && \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NUCLEI_ARCH}.zip" -o /tmp/nuclei.zip && \
    echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c - && \
    unzip -q /tmp/nuclei.zip -d /tmp/nuclei_bin && \
    mv /tmp/nuclei_bin/nuclei /usr/local/bin/nuclei && \
    chmod +x /usr/local/bin/nuclei && \
    rm -rf /tmp/nuclei*

# Create unprivileged system user/group (UID/GID 1000) with home directory
RUN groupadd -g 1000 ether && \
    useradd -u 1000 -g ether -m -s /bin/bash ether && \
    mkdir -p /home/ether/.ether && \
    chmod 700 /home/ether/.ether && \
    chown -R ether:ether /home/ether

COPY --from=ghcr.io/astral-sh/uv:0.10.2@sha256:94a23af2d50e97b87b522d3cea24aaf8a1faedec1344c952767434f69585cbf9 /uv /usr/local/bin/uv

WORKDIR /app

# Copy packaging manifests, lockfile, source code, and bundled assets
COPY pyproject.toml uv.lock README.md ./
COPY src/ ./src/
COPY tools/ ./tools/

# Install locked Python dependencies from uv.lock with hash verification, then ether package
RUN uv export --frozen --no-dev --no-emit-project -o /tmp/requirements.lock.txt && \
    pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock.txt && \
    pip install --no-cache-dir --no-deps . && \
    rm -f /tmp/requirements.lock.txt

# Create persistent storage directory for session graphs and telemetry logs
VOLUME ["/home/ether/.ether"]

WORKDIR /home/ether
USER ether

# Default headless entrypoint
ENTRYPOINT ["python3", "-m", "ether"]
