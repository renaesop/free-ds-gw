# syntax=docker/dockerfile:1
#
# Nightly evaluation build of ARTEX from upstream main.
#
# This image is intentionally the *dev / degraded* shape used by the nightly
# evaluation: the backend is built without the embedded Next.js UI and runs
# with agent sandboxing disabled (ARTEX_SANDBOX=off, configured by Compose).
# Agent Bash/Python tools therefore execute in this container, not in a
# per-task worker container, so the harness needs no Docker socket.

ARG ARTEX_REPO=https://github.com/BaaRai/ARTEX.git
ARG ARTEX_REF=main
ARG ARTEX_VERSION=nightly

FROM golang:1.26.12-bookworm AS build

ARG ARTEX_REPO
ARG ARTEX_REF
ARG ARTEX_VERSION
ARG ARTEX_REVISION=

WORKDIR /src
# ARG ARTEX_REVISION is part of this layer's cache key: a new upstream commit
# always re-fetches the source instead of silently reusing an older clone.
RUN set -eux; \
    git init /src/artex; \
    cd /src/artex; \
    git remote add origin "${ARTEX_REPO}"; \
    target="${ARTEX_REVISION:-${ARTEX_REF}}"; \
    git fetch --depth 1 origin "$target"; \
    git checkout --detach FETCH_HEAD; \
    actual="$(git rev-parse HEAD)"; \
    if [ -n "${ARTEX_REVISION}" ] && [ "$actual" != "${ARTEX_REVISION}" ]; then \
      echo "ARTEX revision mismatch: requested ${ARTEX_REVISION}, got ${actual}" >&2; exit 1; \
    fi; \
    printf '%s\n' "$actual" > /src/artex-revision; \
    echo "ARTEX source revision $actual"
WORKDIR /src/artex
RUN go mod download
RUN set -eux; \
    rev="$(cat /src/artex-revision)"; \
    echo "ARTEX build revision $rev"; \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags="-s -w -X main.version=${ARTEX_VERSION} -X main.revision=${rev}" \
      -o /out/artex ./cmd/artex

FROM debian:bookworm-slim

ARG ARTEX_VERSION=nightly

# Tools available to the agent's Bash tool (sandbox off => they run here).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget git jq openssl procps \
      python3 python3-requests python3-yaml python3-bs4 \
      nmap netcat-openbsd dnsutils iputils-ping sqlmap \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 artex-exec \
    && useradd --uid 10001 --gid 10001 --no-create-home \
       --home-dir /app/data/exec-home --shell /usr/sbin/nologin artex-exec \
    && mkdir -p /app /app/data /app/keys /app/skills /shared \
    && chown -R 10001:10001 /app /shared \
    && chmod 0711 /app

COPY --from=build /out/artex /app/artex
COPY --from=build /src/artex/skills/ /app/skills/
COPY --from=build /src/artex-revision /app/artex-revision
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod 0755 /app/artex /app/entrypoint.sh && chown -R 10001:10001 /app

ENV ARTEX_NIGHTLY_VERSION=${ARTEX_VERSION} \
    ARTEX_SKILL_DIR=/app/skills \
    HOME=/app/data/exec-home \
    XDG_CACHE_HOME=/app/data/exec-home/.cache

WORKDIR /app
USER 10001:10001
EXPOSE 8787 8788

ENTRYPOINT ["/app/entrypoint.sh"]
