#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d /tmp/veriprox-bench.XXXXXX)"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$TMP_DIR"' EXIT

VERIPROX="$ROOT_DIR/target/release/veriprox"
LOADGEN="$ROOT_DIR/target/release/veriprox-loadgen"
UPSTREAM="$ROOT_DIR/target/release/bench-upstream"

CONCURRENCY="${CONCURRENCY:-32}"
DURATION="${DURATION:-5}"

"$UPSTREAM" --gen-cert "$TMP_DIR/cert.pem" "$TMP_DIR/key.pem"

# Start fast keep-alive upstream origin
"$UPSTREAM" 127.0.0.1:19080 &
UP_PID=$!
sleep 0.3

run_veriprox_suite() {
  local label="$1"
  local waf_enabled="$2"
  local cfg_path="$TMP_DIR/veriprox-${label}.json"
  cat > "$cfg_path" <<EOF
{
  "version": "v1",
  "listeners": {
    "http": "127.0.0.1:18080",
    "https": {
      "listen": "127.0.0.1:18443",
      "enable_http3": true,
      "quic_listen": "127.0.0.1:18443",
      "alt_svc_max_age": 3600,
      "cert_pem_path": "$TMP_DIR/cert.pem",
      "key_pem_path": "$TMP_DIR/key.pem",
      "self_signed_dev": false
    },
    "admin": "127.0.0.1:12019"
  },
  "limits": {
    "max_keepalive_requests": 1000000
  },
  "waf": {
    "enabled": ${waf_enabled},
    "default_action": "block"
  },
  "routes": [
    {
      "id": "bench",
      "hosts": ["app.example.com"],
      "path_prefixes": ["/"],
      "gate": { "type": "public" },
      "require_host_eq_sni": true,
      "scrub_identity_headers": true,
      "upstream": {
        "endpoints": ["127.0.0.1:19080"],
        "keepalive": true,
        "response_header_timeout_ms": 5000
      }
    }
  ]
}
EOF

  RUST_LOG=error "$VERIPROX" --config "$cfg_path" >/dev/null 2>&1 &
  local pid=$!
  sleep 0.5

  echo "=== veriprox (${label}) HTTP/1.1 ==="
  "$LOADGEN" --proto h1 --addr 127.0.0.1:18080 --host app.example.com --path /ping --concurrency "$CONCURRENCY" --duration-secs "$DURATION" --pid "$pid"

  echo "=== veriprox (${label}) HTTP/2 (TLS) ==="
  "$LOADGEN" --proto h2 --addr 127.0.0.1:18443 --host app.example.com --path /ping --ca-cert "$TMP_DIR/cert.pem" --concurrency "$CONCURRENCY" --duration-secs "$DURATION" --pid "$pid"

  echo "=== veriprox (${label}) HTTP/3 (QUIC) ==="
  "$LOADGEN" --proto h3 --addr 127.0.0.1:18443 --host app.example.com --path /ping --ca-cert "$TMP_DIR/cert.pem" --concurrency "$CONCURRENCY" --duration-secs "$DURATION" --pid "$pid"

  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  sleep 0.3
}

run_caddy_suite() {
  if ! command -v caddy >/dev/null 2>&1; then
    echo "caddy not installed; skipping Caddy comparison"
    return
  fi

  local caddyfile="$TMP_DIR/Caddyfile"
  cat > "$caddyfile" <<EOF
{
  admin off
  auto_https off
  servers {
    protocols h1 h2 h3
  }
}

http://127.0.0.1:18081 {
  reverse_proxy 127.0.0.1:19080
}

https://app.example.com:18444 {
  bind 127.0.0.1
  tls $TMP_DIR/cert.pem $TMP_DIR/key.pem
  reverse_proxy 127.0.0.1:19080
}
EOF

  caddy run --config "$caddyfile" --adapter caddyfile >/dev/null 2>&1 &
  local pid=$!
  sleep 0.7

  echo "=== caddy v2.11.9 HTTP/1.1 ==="
  "$LOADGEN" --proto h1 --addr 127.0.0.1:18081 --host app.example.com --path /ping --concurrency "$CONCURRENCY" --duration-secs "$DURATION" --pid "$pid"

  echo "=== caddy v2.11.9 HTTP/2 (TLS) ==="
  "$LOADGEN" --proto h2 --addr 127.0.0.1:18444 --host app.example.com --path /ping --ca-cert "$TMP_DIR/cert.pem" --concurrency "$CONCURRENCY" --duration-secs "$DURATION" --pid "$pid"

  echo "=== caddy v2.11.9 HTTP/3 (QUIC) ==="
  "$LOADGEN" --proto h3 --addr 127.0.0.1:18444 --host app.example.com --path /ping --ca-cert "$TMP_DIR/cert.pem" --concurrency "$CONCURRENCY" --duration-secs "$DURATION" --pid "$pid"

  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

run_veriprox_suite "waf-off" "false"
run_veriprox_suite "waf-on" "true"
run_caddy_suite
