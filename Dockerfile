# Drydock image. Seven stages:
#   frontend  Node LTS: npm ci, tsc, Tailwind CLI, vendored htmx (no Node in the final image)
#   build     uv: installs the locked dependencies and drydock into /app/.venv
#   age       the age CLI and its batchpass plugin for archive encryption, checksummed
#   rclone    the rclone binary for remote storage, checksummed
#   trivy     the Trivy binary for security scans, checksummed
#   grype     the Grype binary for security scans, checksummed
#   runtime   Python slim, uid 10001, works with a read-only root filesystem
# Every base image is pinned by version and multi-arch index digest. frontend, age,
# rclone, trivy and grype produce the same files for every architecture, so they run on
# the build platform: a multi-arch build emulates only the build and runtime stages.

# FRONTEND

FROM --platform=$BUILDPLATFORM node:24.21.0-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20 AS frontend
WORKDIR /build
COPY package.json package-lock.json ./
# Install scripts stay off: every native tool used here ships as a prebuilt optional package.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json ./
COPY tools ./tools
COPY frontend ./frontend
# Tailwind scans the templates for class names.
COPY src/drydock/templates ./src/drydock/templates
RUN npm run build

# BUILD

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.0@sha256:cdc6093146eb3ff6a40107b38f008b789e050e77ad87865e381d9917da55a168 /uv /bin/uv
ENV UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_NO_CACHE=1
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
COPY --from=frontend /build/src/drydock/static/ ./src/drydock/static/
RUN uv sync --locked --no-dev --no-editable \
 && test -s /app/.venv/lib/python3.15/site-packages/drydock/static/css/app.css \
 && test -s /app/.venv/lib/python3.15/site-packages/drydock/static/js/app.js \
 && test -s /app/.venv/lib/python3.15/site-packages/drydock/static/vendor/fonts/atkinson-hyperlegible-next-latin-wght-normal.woff2 \
 && test -s /app/.venv/lib/python3.15/site-packages/drydock/static/vendor/htmx/htmx.min.js

# AGE

# age v1.4.0 encrypts archives (see README.md). The release tarball is checked against
# the SHA-256 pinned here for each architecture; only age and age-plugin-batchpass are kept.
FROM --platform=$BUILDPLATFORM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS age
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd ;; \
      arm64) sum=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436 ;; \
      *) echo "no pinned age release for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    url="https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-$TARGETARCH.tar.gz"; \
    python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], "/tmp/age.tgz")' "$url"; \
    echo "$sum  /tmp/age.tgz" | sha256sum -c -; \
    mkdir /opt/age; \
    tar -xzf /tmp/age.tgz -C /opt/age --no-same-owner --strip-components=1 age/age age/age-plugin-batchpass; \
    chmod 0755 /opt/age/age /opt/age/age-plugin-batchpass

# RCLONE

# rclone v1.76.1 runs as `rclone rcd` for remote storage (storage/rclone_rc.py). The release
# zip is checked against the SHA-256 pinned here for each architecture, copied from the
# release's SHA256SUMS (identical on downloads.rclone.org and GitHub); a mismatch fails the
# build. Only the rclone binary is kept.
FROM --platform=$BUILDPLATFORM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS rclone
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum=76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31 ;; \
      arm64) sum=3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698 ;; \
      *) echo "no pinned rclone release for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    url="https://github.com/rclone/rclone/releases/download/v1.76.1/rclone-v1.76.1-linux-$TARGETARCH.zip"; \
    python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], "/tmp/rclone.zip")' "$url"; \
    echo "$sum  /tmp/rclone.zip" | sha256sum -c -; \
    mkdir /opt/rclone; \
    python -c 'import shutil, sys, zipfile; shutil.copyfileobj(zipfile.ZipFile("/tmp/rclone.zip").open(sys.argv[1]), open("/opt/rclone/rclone", "xb"))' "rclone-v1.76.1-linux-$TARGETARCH/rclone"; \
    chmod 0755 /opt/rclone/rclone

# TRIVY

# Trivy v0.77.0 scans the images the hosts' containers use (drydock/scans.py). The release
# tarball is checked against the SHA-256 pinned here for each architecture, copied from the
# release's checksums file; only the trivy binary is kept.
FROM --platform=$BUILDPLATFORM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS trivy
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) arch=64bit; sum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;; \
      arm64) arch=ARM64; sum=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; \
      *) echo "no pinned trivy release for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-$arch.tar.gz"; \
    python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], "/tmp/trivy.tgz")' "$url"; \
    echo "$sum  /tmp/trivy.tgz" | sha256sum -c -; \
    mkdir /opt/trivy; \
    tar -xzf /tmp/trivy.tgz -C /opt/trivy --no-same-owner trivy; \
    chmod 0755 /opt/trivy/trivy

# GRYPE

# Grype v0.124.0, the second scanner (drydock/scans.py). Checked like Trivy, against the
# release's checksums file; only the grype binary is kept.
FROM --platform=$BUILDPLATFORM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS grype
ARG TARGETARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe ;; \
      arm64) sum=aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145 ;; \
      *) echo "no pinned grype release for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    url="https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_$TARGETARCH.tar.gz"; \
    python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], "/tmp/grype.tgz")' "$url"; \
    echo "$sum  /tmp/grype.tgz" | sha256sum -c -; \
    mkdir /opt/grype; \
    tar -xzf /tmp/grype.tgz -C /opt/grype --no-same-owner grype; \
    chmod 0755 /opt/grype/grype

# RUNTIME

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS runtime
# Debian fixes the pinned base image does not carry yet, each named: OpenSSL for
# CVE-2026-107494 and CVE-2026-124709 (fixed in 3.5.10-1~deb13u1), libzstd1 for
# CVE-2026-124851 (fixed in 1.5.7+dfsg-1+deb13u1), passwd and login.defs for
# CVE-2026-150246 (fixed in 1:4.17.5-0+deb13u1), and glibc's 2.41-12+deb13u6 security
# update. Drop each once the base image has it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade \
      libssl3t64 openssl openssl-provider-legacy libzstd1 passwd login.defs libc6 libc-bin \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' libssl3t64)" ge 3.5.10-1~deb13u1 \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' openssl)" ge 3.5.10-1~deb13u1 \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' openssl-provider-legacy)" ge 3.5.10-1~deb13u1 \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' libzstd1)" ge 1.5.7+dfsg-1+deb13u1 \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' libc6)" ge 2.41-12+deb13u6 \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' passwd)" ge 1:4.17.5-0+deb13u1 \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' login.defs)" ge 1:4.17.5-0+deb13u1 \
 && dpkg --compare-versions "$(dpkg-query -W -f '${Version}' libc-bin)" ge 2.41-12+deb13u6 \
 && rm -rf /var/lib/apt/lists/*
# pip is never used at runtime, and its vendored packages only add scan findings.
RUN rm -r /usr/local/lib/python3.*/site-packages/pip /usr/local/lib/python3.*/site-packages/pip-*.dist-info \
      /usr/local/lib/python3.*/ensurepip /usr/local/bin/pip* \
 && groupadd --gid 10001 drydock \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin drydock \
 && mkdir -p /data /run/drydock \
 && chown 10001:10001 /data /run/drydock \
 && chmod 0700 /data /run/drydock
COPY --from=build /app/.venv /app/.venv
COPY --from=age /opt/age /opt/age
COPY --from=rclone /opt/rclone /opt/rclone
COPY --from=trivy /opt/trivy /opt/trivy
COPY --from=grype /opt/grype /opt/grype
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/data/tmp
# The About page shows the commit the image was built from (empty when the build was given
# none) and when this layer ran, which is when anything in the image last changed.
ARG DRYDOCK_COMMIT=""
RUN echo "$DRYDOCK_COMMIT $(date -u +%Y-%m-%dT%H:%M:%SZ)" > /app/build-info
USER 10001:10001
# Not /data: uvicorn puts its working directory on sys.path, which must not be writable.
WORKDIR /app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4); sys.exit(0 if r.status == 200 else 1)"]
# Exec form: uvicorn is PID 1 and receives SIGTERM directly. Trusted proxies come from
# the FORWARDED_ALLOW_IPS environment variable, not from a CLI argument.
CMD ["uvicorn", "drydock.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--proxy-headers", "--timeout-graceful-shutdown", "30"]
