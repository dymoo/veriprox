#!/usr/bin/env bash
# Reproducible local benchmark harness comparing Blood `veriprox` (WAF-off and WAF-on)
# against `caddy` (when installed), using the pure-Blood `veriprox-bench` origin & loadgen.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.blood/bin:$PATH"
CONCURRENCY="${CONCURRENCY:-32}"
DURATION="${DURATION:-5}"

TMPDIR_BENCH="$(mktemp -d /tmp/veriprox-blood-bench.XXXXXX)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR_BENCH"
}
trap cleanup EXIT

rss_mib() {
  local pid="$1"
  if [ -r "/proc/$pid/status" ]; then
    awk '/^VmRSS:/ { printf "%.2f", $2 / 1024.0 }' "/proc/$pid/status"
  else
    echo "n/a"
  fi
}

wait_tcp() {
  local port="$1"
  for _ in $(seq 1 50); do
    if (echo >/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: port $port did not open" >&2
  return 1
}

if [ ! -x "$ROOT/veriprox" ] || [ ! -x "$ROOT/veriprox-bench" ]; then
  echo "Building release Blood binaries..."
  (cd "$ROOT" && blood build veriprox.server.main -o ./veriprox && blood build veriprox.bench.main -o ./veriprox-bench)
fi

# 1. Start pure-Blood keep-alive origin on :19001
"$ROOT/veriprox-bench" --mode origin --port 19001 >/dev/null 2>&1 &
ORIGIN_PID=$!
PIDS+=("$ORIGIN_PID")
wait_tcp 19001

# Config A: veriprox WAF-off (access logs off for apples-to-apples throughput)
cat >"$TMPDIR_BENCH/waf_off.json" <<'EOF'
{
  "version": "v1",
  "listeners": {
    "http": "127.0.0.1:18080",
    "admin": "127.0.0.1:12019",
    "metrics": "127.0.0.1:12020"
  },
  "limits": {
    "max_header_bytes": 16384,
    "max_header_count": 64,
    "max_request_line_bytes": 8192,
    "max_body_bytes": 2097152,
    "max_chunk_size": 1048576,
    "max_keepalive_requests": 1000000,
    "max_connections": 64
  },
  "waf": { "enabled": false },
  "observability": { "emit_access_logs": false },
  "routes": [
    {
      "id": "bench",
      "hosts": ["api.example.com", "127.0.0.1", "localhost"],
      "path_prefixes": ["/"],
      "gate": { "type": "public" },
      "require_host_eq_sni": false,
      "scrub_identity_headers": true,
      "waf": { "enabled": false, "mode": "allow" },
      "upstream": { "endpoints": ["127.0.0.1:19001"], "keepalive": true }
    }
  ]
}
EOF

# Config B: veriprox WAF-on (full Day-0 O(n) WAF active)
cat >"$TMPDIR_BENCH/waf_on.json" <<'EOF'
{
  "version": "v1",
  "listeners": {
    "http": "127.0.0.1:18081",
    "admin": "127.0.0.1:12029",
    "metrics": "127.0.0.1:12030"
  },
  "limits": {
    "max_header_bytes": 16384,
    "max_header_count": 64,
    "max_request_line_bytes": 8192,
    "max_body_bytes": 2097152,
    "max_chunk_size": 1048576,
    "max_keepalive_requests": 1000000,
    "max_connections": 64
  },
  "waf": { "enabled": true, "default_action": "block" },
  "observability": { "emit_access_logs": false },
  "routes": [
    {
      "id": "bench",
      "hosts": ["api.example.com", "127.0.0.1", "localhost"],
      "path_prefixes": ["/"],
      "gate": { "type": "public" },
      "require_host_eq_sni": false,
      "scrub_identity_headers": true,
      "waf": { "enabled": true, "mode": "block" },
      "upstream": { "endpoints": ["127.0.0.1:19001"], "keepalive": true }
    }
  ]
}
EOF

echo "=== Live Smoke Check (WAF-on proxy + Admin API + Metrics) ==="
"$ROOT/veriprox" --config "$TMPDIR_BENCH/waf_on.json" --serve >/dev/null 2>&1 &
VP_ON_PID=$!
PIDS+=("$VP_ON_PID")
wait_tcp 18081
wait_tcp 12029
wait_tcp 12030

echo "Proxy 200 OK: $(curl -sS -H 'Host: api.example.com' http://127.0.0.1:18081/bench)"
echo "Proxy SQLi status: $(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: api.example.com' 'http://127.0.0.1:18081/bench?q=%27%20OR%20%271%27=%271')"
echo "Admin /health: $(curl -sS http://127.0.0.1:12029/health)"
echo "Metrics head:"
curl -sS http://127.0.0.1:12030/metrics | grep -E '^veriprox_(requests_total|waf_decisions_total)' | head -n 6

echo ""
echo "=== Benchmark 1: Blood veriprox (WAF-on), c=$CONCURRENCY, d=${DURATION}s ==="
"$ROOT/veriprox-bench" --mode loadgen --target 127.0.0.1:18081 --host api.example.com --path /bench -c "$CONCURRENCY" -d "$DURATION"
echo "veriprox (WAF-on) RSS MiB: $(rss_mib "$VP_ON_PID")"
kill "$VP_ON_PID" 2>/dev/null || true

echo ""
echo "=== Benchmark 2: Blood veriprox (WAF-off), c=$CONCURRENCY, d=${DURATION}s ==="
"$ROOT/veriprox" --config "$TMPDIR_BENCH/waf_off.json" --serve >/dev/null 2>&1 &
VP_OFF_PID=$!
PIDS+=("$VP_OFF_PID")
wait_tcp 18080
"$ROOT/veriprox-bench" --mode loadgen --target 127.0.0.1:18080 --host api.example.com --path /bench -c "$CONCURRENCY" -d "$DURATION"
echo "veriprox (WAF-off) RSS MiB: $(rss_mib "$VP_OFF_PID")"
kill "$VP_OFF_PID" 2>/dev/null || true

if command -v caddy >/dev/null 2>&1; then
  echo ""
  echo "=== Benchmark 3: $(caddy version), c=$CONCURRENCY, d=${DURATION}s ==="
  cat >"$TMPDIR_BENCH/Caddyfile" <<'EOF'
{
  admin off
  auto_https off
}
:18082 {
  reverse_proxy 127.0.0.1:19001
}
EOF
  caddy run --config "$TMPDIR_BENCH/Caddyfile" --adapter caddyfile >/dev/null 2>&1 &
  CADDY_PID=$!
  PIDS+=("$CADDY_PID")
  wait_tcp 18082
  "$ROOT/veriprox-bench" --mode loadgen --target 127.0.0.1:18082 --host api.example.com --path /bench -c "$CONCURRENCY" -d "$DURATION"
  echo "caddy RSS MiB: $(rss_mib "$CADDY_PID")"
  kill "$CADDY_PID" 2>/dev/null || true
fi
