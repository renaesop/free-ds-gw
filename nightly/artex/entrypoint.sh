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

# Mirror full stdout/stderr into the shared log for the evaluator, but keep the
# one-time setup token out of Docker/GitHub Actions console logs.
exec > >(awk '
  {
    print >> "/shared/artex.log";
    fflush();
    if ($0 ~ /Setup token for the \/setup page:/) {
      print "[auth] setup token written to shared log only (redacted)";
    } else {
      print;
    }
    fflush();
  }
') 2>&1

exec /app/artex -addr :8787 -proxy 127.0.0.1:8788
