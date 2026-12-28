#!/usr/bin/env bash
# Run the ARTEX backend in its dev/degraded shape and mirror its console to the
# shared volume so the evaluator can read the one-time setup token printed on
# stderr. No frontend dev server is started: the nightly evaluator only uses
# the JSON API.
set -euo pipefail

umask 022
mkdir -p /shared
: >> /shared/artex.log
chmod 0644 /shared/artex.log

# Mirror full stdout/stderr into the shared log for the evaluator, but redact
# the one-time setup token on the Docker/GitHub Actions console stream.
# GNU tee writes the full line to the shared file immediately; sed -u keeps the
# redacted console stream line-buffered so the evaluator can read the token
# before the process exits.
exec > >(tee -a /shared/artex.log | sed -u -E 's/(Setup token for the \/setup page: )[0-9A-Za-z]+/\1[REDACTED]/g') 2>&1

exec /app/artex -addr :8787 -proxy 127.0.0.1:8788
