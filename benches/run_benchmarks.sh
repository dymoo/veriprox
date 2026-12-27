#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target
tools/native blood build veriprox.server.main -o target/veriprox
tools/native blood build veriprox.bench.main -o target/veriprox-bench
exec python3 benches/compare.py --concurrency "${CONCURRENCY:-32}" --duration "${DURATION:-5}" \
    --repeats "${REPEATS:-3}" "$@"
