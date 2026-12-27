#!/usr/bin/env python3
"""Opt-in, offline tenant isolation and reload exercise for a release binary."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import threading

from live import admin, configuration, connect, exchange, origin, request, route, running


def soak(clients, requests, changes):
    with origin("one") as first, origin("two") as second:
        cfg = configuration(first.server_port, https=True)
        cfg["limits"].update(max_connections=max(24, clients + 2), max_keepalive_requests=requests + 1)
        cfg["observability"]["emit_access_logs"] = False
        cfg["routes"] = [route(first.server_port), route(second.server_port)]
        for i, policy in enumerate(cfg["routes"]):
            policy.update(id=f"site-{i}", hosts=[f"site-{i}.example.test"], require_host_eq_sni=False)
        barrier = threading.Barrier(clients + 1, timeout=10)

        def client(i):
            expected = (b"one", b"two")[i % 2]
            host = cfg["routes"][i % 2]["hosts"][0]
            with closing(connect(cfg, "https" if (i // 2) % 2 else "http", timeout=8)) as conn:
                barrier.wait()
                original = None
                for visit in range(requests):
                    status, body, _ = exchange(conn, host=host, path=f"/v/{i}/{visit}")
                    if visit == 0:
                        original = conn.sock
                    if (status, body) != (200, expected) or original is None or conn.sock is not original:
                        raise AssertionError(f"client {i} lost its connection or tenant at request {visit}")

        def publish():
            barrier.wait()
            for generation in range(2, changes + 2):
                good = {"waf": {"max_trace_entries": 128 + generation % 64}}
                status, result = admin(cfg, "/config", good, "PATCH")
                if status != 200 or result["generation"] != generation:
                    raise AssertionError(f"valid update {generation} failed")
                bad = {"limits": {"max_connections": 0}}
                if admin(cfg, "/config", bad, "PATCH")[0] != 422 or admin(cfg)[1]["generation"] != generation:
                    raise AssertionError(f"failed to preserve generation {generation}")

        with running(cfg), ThreadPoolExecutor(max_workers=clients + 1) as pool:
            readers = [pool.submit(client, i) for i in range(clients)]
            pool.submit(publish).result()
            for future in readers:
                future.result()
            total = clients * requests
            if len(first.calls) != total // 2 or len(second.calls) != total // 2:
                raise AssertionError("wrong origin counts")
            _, metrics, _ = request(cfg, "metrics", path="/metrics")
            samples = metrics.decode().splitlines()
            expected = {"requests_total": total, "config_reloads_ok_total": changes,
                        "config_reloads_rejected_total": changes, "config_generation": changes + 1}
            for name, value in expected.items():
                if f"veriprox_{name} {value}" not in samples:
                    raise AssertionError(f"unexpected {name} sample")
            print(json.dumps(expected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--requests", type=int, default=1000, help="requests per client")
    parser.add_argument("--changes", type=int, default=25, help="pairs of valid and invalid updates")
    args = parser.parse_args()
    if not 4 <= args.clients <= 32 or args.clients % 2 or min(args.requests, args.changes) < 1:
        parser.error("choose 4–32 even clients and positive request and change counts")
    soak(args.clients, args.requests, args.changes)
