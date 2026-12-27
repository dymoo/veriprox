#!/usr/bin/env python3
"""Compare HTTP/1.1 proxies against one loopback origin and load generator."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HOST = "api.example.com"


def port():
    with socket.socket() as fd:
        fd.bind(("127.0.0.1", 0))
        return fd.getsockname()[1]


def addr(number):
    return f"127.0.0.1:{number}"


@contextlib.contextmanager
def process(cmd, listener, directory):
    env = dict(os.environ, HOME=directory, XDG_CONFIG_HOME=directory, XDG_DATA_HOME=directory, RUST_LOG="error")
    with tempfile.TemporaryFile() as log:
        p = subprocess.Popen(cmd, stdout=log, stderr=log, env=env)
        try:
            for _ in range(150):
                if p.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read(2048).decode())
                try:
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", listener, timeout=2)) as c:
                        c.request("GET", "/bench", headers={"Host": HOST})
                        res = c.getresponse()
                        if res.status != 200 or res.read() != b"ok":
                            raise RuntimeError(f"unexpected response {res.status} during preflight")
                        break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("listener did not become ready")
            yield p
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
                    raise


def proxy(name, args, cfg_file, listener, upstream):
    if name == "Caddy":
        cfg_file.write_text("{\n admin off\n auto_https off\n persist_config off\n}\n"
                            f":{listener} {{\n bind 127.0.0.1\n reverse_proxy {addr(upstream)}\n}}\n")
        return [shutil.which("caddy"), "run", "--config", cfg_file, "--adapter", "caddyfile"]
    enabled = name.endswith("on")
    cfg = {
        "version": "v1",
        "listeners": {"http": addr(listener), "admin": addr(port()), "metrics": addr(port())},
        "limits": {"max_keepalive_requests": 1000000, "max_connections": 64},
        "observability": {"emit_access_logs": False},
        "waf": {"enabled": enabled, "default_action": "block"},
        "routes": [{"id": "bench", "hosts": [HOST], "path_prefixes": ["/"], "gate": {"type": "public"},
                    "require_host_eq_sni": False, "scrub_identity_headers": True,
                    "waf": {"enabled": enabled, "mode": "block"},
                    "upstream": {"endpoints": [addr(upstream)], "keepalive": True,
                                 "response_header_timeout_ms": 5000}}],
    }
    cfg_file.write_text(json.dumps(cfg))
    if name.startswith("Rust"):
        return [args.rust, "--config", cfg_file]
    return [args.blood, "--serve", "--config", cfg_file]


def run(args):
    candidates = ["Blood WAF-on", "Blood WAF-off"]
    if args.rust:
        candidates += ["Rust WAF-on", "Rust WAF-off"]
    if not args.skip_caddy and shutil.which("caddy"):
        candidates.append("Caddy")
    data = {c: [] for c in candidates}
    rng = random.Random(42)
    origin = port()
    with tempfile.TemporaryDirectory() as d, process([args.bench, "--mode", "origin", "--port", str(origin)], origin, d):
        for i in range(args.repeats):
            rng.shuffle(candidates)
            for name in candidates:
                target = port()
                cmd = proxy(name, args, Path(d, "bench.conf"), target, origin)
                with process(cmd, target, d) as p:
                    load = [args.bench, "--mode", "loadgen", "--target", addr(target), "--host", HOST,
                            "--path", "/bench", "-c", str(args.concurrency), "-d"]
                    result = subprocess.check_output(load + [str(args.duration)], timeout=args.duration + 15)
                    row = json.loads(result)
                    rss = next(line for line in Path(f"/proc/{p.pid}/status").read_text().splitlines()
                               if line.startswith("VmRSS:"))
                    row["rss_mib"] = round(int(rss.split()[1]) / 1024, 2)
                    if row["errors"] or row["requests"] == 0:
                        raise RuntimeError(f"{name}: {row}")
                    data[name].append(row)
                    print(f"Round {i+1} {name} {row['rps']:,.0f} req/s", file=sys.stderr)
    medians = {name: {key: statistics.median(row[key] for row in rows)
                      for key in ["rps", "p50_us", "p95_us", "p99_us", "rss_mib"]}
               for name, rows in data.items()}
    print(json.dumps({"connections": args.concurrency, "seconds": args.duration,
                      "medians": medians, "runs": data}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--blood", default="target/veriprox")
    parser.add_argument("--bench", default="target/veriprox-bench")
    parser.add_argument("--rust", help="Optional archived da97573 release binary")
    parser.add_argument("--skip-caddy", action="store_true")
    parser.add_argument("--concurrency", type=int, default=32, choices=range(1, 65))
    parser.add_argument("--duration", type=int, default=5)
    parser.add_argument("--repeats", type=int, default=3)
    opts = parser.parse_args()
    if min(opts.repeats, opts.duration) < 1:
        parser.error("duration and repeats must be positive")
    run(opts)
