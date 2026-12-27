#!/usr/bin/env python3
"""Local release contracts. All listeners and test origins bind loopback."""
import base64
import concurrent.futures
import contextlib
import copy
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

BINARY = Path(os.environ.get("VERIPROX", "./veriprox")).resolve()
HOST = "api.example.test"
MEDIA = bytes(range(256)) * 24000


def address(port):
    return f"127.0.0.1:{port}"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *unused):
        pass

    def respond(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Origin", self.server.name)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size)
        self.server.calls.append((self.path, self.headers, body))
        if self.path == "/probe":
            self.respond(b"ok", self.server.probe_status)
        elif self.path in ("/pair-a", "/pair-b"):
            mine, other = (self.server.waiting, self.server.release) if self.path == "/pair-a" else (self.server.release, self.server.waiting)
            mine.set()
            self.respond(self.path.encode(), 200 if other.wait(3) else 503)
        elif self.path == "/hold":
            self.server.waiting.set()
            self.server.release.wait(5)
            self.respond(self.server.name.encode())
        elif self.path == "/echo":
            self.respond(body)
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"9\r\ndata: 1\n\n\r\n")
            self.wfile.flush()
            self.server.release.wait(5)
            self.wfile.write(b"9\r\ndata: 2\n\n\r\n0\r\n\r\n")
        elif self.path == "/media/":
            interval = self.headers.get("Range")
            lo, hi = 0, len(MEDIA) - 1
            if interval is not None:
                lo, hi = (int(v) for v in interval.removeprefix("bytes=").split("-"))
                if not 0 <= lo <= hi < len(MEDIA):
                    self.respond(b"", 416)
                    return
            self.send_response(206 if interval else 200)
            self.send_header("Content-Length", str(hi - lo + 1))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", '"fixture"')
            if interval:
                self.send_header("Content-Range", f"bytes {lo}-{hi}/{len(MEDIA)}")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(MEDIA[lo:hi+1])
        elif self.path == "/socket" and self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            self.send_response_only(101, "Switching Protocols")
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
            self.end_headers()
            self.wfile.write(b"\x81\x02hi")
            frame = self.rfile.read(8)
            if len(frame) == 8 and frame[:2] == b"\x81\x82":
                self.wfile.write(b"\x81\x02" + bytes([frame[6] ^ frame[2], frame[7] ^ frame[3]]))
            self.close_connection = True
        elif self.path == "/fail":
            self.respond(b"temporarily unavailable", 503)
        else:
            self.respond(self.server.name.encode())

    do_HEAD = do_GET
    do_POST = do_GET


@contextlib.contextmanager
def origin(name, tls=None, handler=Origin):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    server.waiting = threading.Event()
    server.release = threading.Event()
    server.calls = []
    server.probe_status = 200
    server.name = name
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.release.set()
        server.shutdown()
        thread.join(2)
        server.server_close()


def route(port, gate="public"):
    return dict(id="api", hosts=[HOST, "localhost"], gate={"type": gate},
                upstream={"endpoints": [address(port)]})


def configuration(port, https=False):
    ports = set()
    while len(ports) < 4:
        ports.add(free_port())
    http_port, admin, metrics, secure = ports
    listeners = dict(http=address(http_port), admin=address(admin), metrics=address(metrics))
    if https:
        listeners["https"] = dict(listen=address(secure), self_signed_dev=True)
    return dict(version="v1", listeners=listeners, limits=dict(max_connections=12, idle_timeout_ms=5000),
                routes=[route(port)], observability=dict(metrics_allowed_cidrs=["127.0.0.1/32"], graceful_shutdown_secs=2))


def port_of(cfg, kind):
    listener = cfg["listeners"][kind]
    if kind == "https":
        listener = listener["listen"]
    return int(listener.rsplit(":", 1)[1])


def connect(cfg, kind="http", source="127.0.0.1", timeout=4):
    port = port_of(cfg, kind)
    if kind == "https":
        # Pinning the actual trust path is covered by the dedicated origin test.
        return http.client.HTTPSConnection("localhost", port, timeout=timeout, context=ssl._create_unverified_context())
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout, source_address=(source, 0))


def exchange(conn, method="GET", path="/", body=None, host=HOST, **headers):
    conn.request(method, path, body=body, headers={"Host": host, **headers})
    response = conn.getresponse()
    return response.status, response.read(), response.headers


def request(cfg, kind="http", **kwargs):
    source = kwargs.pop("source", "127.0.0.1")
    with contextlib.closing(connect(cfg, kind, source)) as conn:
        return exchange(conn, **kwargs)


def admin(cfg, path="/health", data=None, method=None):
    status, body, _ = request(cfg, "admin", path=path, method=method or ("POST" if data is not None else "GET"),
                              body=None if data is None else json.dumps(data), **{"Content-Type": "application/json"})
    return status, json.loads(body)


def eventually(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition did not become true before the deadline")


@contextlib.contextmanager
def running(cfg, *args, env=None):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "config.json"
        path.write_text(json.dumps(cfg))
        with (Path(d) / "stderr").open("w+b") as log:
            p = subprocess.Popen([BINARY, "--config", path, "--serve", *args], stderr=log, env=env)
            try:
                def ready():
                    if p.poll() is not None:
                        raise AssertionError(f"proxy exited during startup ({p.returncode})")
                    try:
                        return admin(cfg)[0] == 200
                    except OSError:
                        return False
                eventually(ready)
                yield p, log
            except BaseException:
                log.seek(0)
                print(log.read(4096).decode(errors="replace"), file=sys.stderr)
                raise
            finally:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=6)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                        raise
            if p.returncode != 0:
                raise AssertionError(f"unclean exit {p.returncode}")


def tls_fixture(directory):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                    "-keyout", "key.pem", "-out", "cert.pem", "-days", "1"],
                   cwd=directory, check=True, capture_output=True)
    cert = str(Path(directory) / "cert.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, str(Path(directory) / "key.pem"))
    return context, cert


class Live(unittest.TestCase):
    def test_access_jwks(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

        def b64(raw):
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")

        def number(n, size):
            return b64(n.to_bytes(size, "big"))

        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ec_key = ec.generate_private_key(ec.SECP256R1())
        r = rsa_key.public_key().public_numbers()
        e = ec_key.public_key().public_numbers()
        keys = [
            dict(kid="a", kty="RSA", alg="RS256", n=number(r.n, 256), e=number(r.e, 3)),
            dict(kid="b", kty="EC", alg="ES256", crv="P-256", x=number(e.x, 32), y=number(e.y, 32)),
        ]

        def signed(kid, **overrides):
            claims = dict(iss="https://example-team.cloudflareaccess.com", sub="test-user",
                          aud=["docs"], exp=int(time.time()) + 120)
            claims.update(overrides)
            header = dict(alg="RS256" if kid == "a" else "ES256", typ="JWT", kid=kid)
            msg = ".".join(b64(json.dumps(v).encode()) for v in [header, claims])
            if kid == "a":
                signature = rsa_key.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256())
            else:
                pair = utils.decode_dss_signature(ec_key.sign(msg.encode(), ec.ECDSA(hashes.SHA256())))
                signature = b"".join(part.to_bytes(32, "big") for part in pair)
            return {"Cf-Access-Jwt-Assertion": msg + "." + b64(signature)}

        class KeyServer(Origin):
            def do_GET(self):
                self.server.calls.append(self.path)
                self.respond(json.dumps({"keys": keys}).encode())

        with tempfile.TemporaryDirectory() as d, origin("app") as app:
            ctx, cert = tls_fixture(d)
            with origin("keys", ctx, KeyServer) as jwks:
                cfg = configuration(app.server_port)
                cfg["routes"][0]["gate"] = dict(type="access_gated", team_name="example-team",
                                                 aud_tags=["docs"], require_tunnel=True,
                                                 jwks_url=f"https://{address(jwks.server_port)}/certs",
                                                 jwks_ca_pem_path=cert)
                with running(cfg) as (_, log):
                    self.assertEqual(request(cfg)[0], 401)
                    self.assertEqual(request(cfg, source="127.0.0.2", **signed("b"))[0], 403)
                    self.assertFalse(jwks.calls)
                    for kid in ("a", "b"):
                        self.assertEqual(request(cfg, **signed(kid))[0], 200)
                        self.assertIsNone(app.calls[-1][1].get("Cf-Access-Jwt-Assertion"))
                        self.assertEqual(request(cfg, **signed(kid, aud="docs"))[0], 200)
                        self.assertEqual(request(cfg, **signed(kid, aud=["elsewhere"]))[0], 401)
                        self.assertEqual(request(cfg, **signed(kid, exp=1))[0], 401)
                        self.assertEqual(request(cfg, **signed(kid, iss="https://example.test"))[0], 401)
                    self.assertEqual(jwks.calls, ["/certs"])
                    self.assertEqual(len(app.calls), 4)
                    log.seek(0)
                    self.assertNotIn(b"eyJ", log.read())

    def test_reload_peer_and_metrics(self):
        with origin("one") as a, origin("two") as b:
            cfg = configuration(a.server_port)
            cfg["routes"][0]["gate"] = {"type": "owner_only"}
            with running(cfg) as (_, log), contextlib.closing(connect(cfg)) as client:
                self.assertEqual(exchange(client)[:2], (200, b"one"))
                first = client.sock
                self.assertIsNotNone(first)
                self.assertEqual(request(cfg, source="127.0.0.2", **{"X-Forwarded-For": "127.0.0.1"})[0], 403)
                next_cfg = copy.deepcopy(cfg)
                next_cfg["routes"][0]["upstream"]["endpoints"] = [address(b.server_port)]
                self.assertEqual(admin(cfg, "/load", next_cfg)[1]["generation"], 2)
                self.assertEqual(exchange(client)[:2], (200, b"two"))
                self.assertIs(first, client.sock)
                broken = copy.deepcopy(cfg)
                broken["listeners"]["http"] = "0.0.0.0:8080"
                self.assertEqual(admin(cfg, "/load", broken)[0], 422)
                self.assertEqual(admin(cfg)[1]["generation"], 2)
                self.assertEqual(exchange(client, path="/media/file%20name?api_key=opaque-test-value",
                                          **{"X-Authentik-User": "ignored", "Authorization": "test-private-header"})[:2],
                                 (200, b"two"))
                self.assertIs(first, client.sock)
                self.assertEqual(b.calls[-1][0], "/media/file%20name?api_key=opaque-test-value")
                self.assertIsNone(b.calls[-1][1].get("X-Authentik-User"))
                self.assertEqual(b.calls[-1][1].get("X-Forwarded-For"), "127.0.0.1")
                self.assertEqual(admin(cfg, "/config", {"emit_access_logs": False}, "PATCH")[0], 200)
                self.assertEqual(request(cfg, "metrics", path="/metrics", source="127.0.0.2")[0], 403)
                self.assertEqual(request(cfg, "metrics", path="/config")[0], 404)
                status, text, _ = request(cfg, "metrics", path="/metrics")
                self.assertEqual(status, 200)
                for value in [b"veriprox_http_requests_total{", b"veriprox_http_request_duration_seconds_bucket{",
                              b"veriprox_config_reloads_rejected_total 1", b"veriprox_config_generation 3",
                              b'veriprox_client_profiles_total{class=', b"veriprox_process_resident_memory_bytes "]:
                    self.assertIn(value, text)
                _, om, _ = request(cfg, "metrics", path="/metrics", Accept="application/openmetrics-text")
                self.assertTrue(om.rstrip().endswith(b"# EOF"))
                log.seek(0)
                content = log.read()
                self.assertIn(b"[REDACTED]", content)
                self.assertNotIn(b"test-private-header", content)
                self.assertNotIn(b"opaque-test-value", content)


    def test_streaming_and_upgrade(self):
        with origin("app") as a:
            cfg = configuration(a.server_port, https=True)
            cfg["routes"][0]["upstream"]["flush_immediately"] = True
            with running(cfg):
                self.assertEqual(request(cfg, "https", host="localhost")[:2], (200, b"app"))
                self.assertEqual(request(cfg, "https")[0], 421)
                self.assertEqual(request(cfg, path="/media/")[:2], (200, MEDIA))
                status, part, fields = request(cfg, path="/media/", Range="bytes=37-65549")
                self.assertEqual(status, 206)
                self.assertEqual(fields["Content-Range"], f"bytes 37-65549/{len(MEDIA)}")
                self.assertEqual(fields["Accept-Ranges"], "bytes")
                self.assertEqual(fields["ETag"], '"fixture"')
                self.assertEqual(part, MEDIA[37:65550])
                head, body, fields = request(cfg, path="/media/", method="HEAD")
                self.assertEqual((head, body, fields["Content-Length"]), (200, b"", str(len(MEDIA))))
                with contextlib.closing(connect(cfg)) as conn:
                    conn.request("POST", "/echo", [b"first", b"second"], {"Host": HOST}, encode_chunked=True)
                    self.assertEqual(conn.getresponse().read(), b"firstsecond")
                    self.assertEqual(exchange(conn)[:2], (200, b"app"))
                with contextlib.closing(connect(cfg, timeout=2)) as conn:
                    conn.request("GET", "/events", headers={"Host": HOST})
                    response = conn.getresponse()
                    self.assertEqual(response.read(9), b"data: 1\n\n")
                    a.release.set()
                    self.assertEqual(response.read(), b"data: 2\n\n")
                with socket.create_connection(("127.0.0.1", port_of(cfg, "http")), 3) as sock:
                    key = base64.b64encode(os.urandom(16)).decode()
                    sock.sendall((f"GET /socket HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\n"
                                  "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                                  f"Sec-WebSocket-Key: {key}\r\n\r\n").encode())
                    with sock.makefile("rb") as f:
                        self.assertIn(b"101 Switching Protocols", f.readline())
                        while f.readline() not in (b"\r\n", b""):
                            pass
                        self.assertEqual(f.read(4), b"\x81\x02hi")
                        mask = os.urandom(4)
                        sock.sendall(b"\x81\x82" + mask + bytes(b ^ m for b, m in zip(b"ok", mask)))
                        self.assertEqual(f.read(4), b"\x81\x02ok")

    def test_worker_limit_and_startup_failure(self):
        with origin("app") as a:
            cfg = configuration(a.server_port)
            cfg["limits"]["max_connections"] = 2
            with running(cfg), contextlib.closing(connect(cfg)) as first, contextlib.closing(connect(cfg)) as second:
                self.assertEqual(exchange(first)[0], 200)
                self.assertEqual(exchange(second)[0], 200)
                with self.assertRaises((OSError, http.client.RemoteDisconnected)):
                    request(cfg)
                self.assertEqual(admin(cfg)[0], 200)
                first.close()
                eventually(lambda: b"veriprox_active_connections 1\n" in request(cfg, "metrics", path="/metrics")[1])
                self.assertEqual(request(cfg)[0], 200)
                with tempfile.TemporaryDirectory() as d:
                    path = Path(d, "config.json")
                    conflict = configuration(a.server_port)
                    conflict["listeners"]["metrics"] = cfg["listeners"]["metrics"]
                    path.write_text(json.dumps(conflict))
                    result = subprocess.run([BINARY, "--config", path, "--serve"], capture_output=True, timeout=4)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(b'"event":"listening"', result.stderr)

    def test_nested_merge_patch(self):
        with origin("app") as a:
            cfg = configuration(a.server_port)
            with running(cfg):
                patch = {"waf": {"throttle_threshold": 27}, "observability": {"emit_access_logs": False}}
                self.assertEqual(admin(cfg, "/config", patch, "PATCH")[0], 200)
                live = admin(cfg, "/config")[1]
                self.assertEqual(live["waf"]["throttle_threshold"], 27)
                self.assertFalse(live["observability"]["emit_access_logs"])
                self.assertEqual(admin(cfg, "/config", {"waf": {"throttle_threshold": None}}, "PATCH")[0], 200)
                self.assertEqual(admin(cfg, "/config")[1]["waf"]["throttle_threshold"], 40)
                self.assertEqual(admin(cfg, "/config", {"waf": {"typo": True}}, "PATCH")[0], 422)
                self.assertEqual(admin(cfg)[1]["generation"], 3)
                self.assertEqual(admin(cfg, "/config", {"routes": []}, "PATCH")[0], 200)
                self.assertEqual(request(cfg)[0], 404)

    def test_loki_redaction_and_runtime_toggle(self):
        with origin("app") as a, origin("sink") as sink:
            cfg = configuration(a.server_port)
            cfg["observability"].update(emit_access_logs=False, loki_push_url=f"http://{address(sink.server_port)}/push")
            with running(cfg):
                self.assertEqual(request(cfg, path="/silent")[0], 200)
                self.assertEqual(admin(cfg, "/config", {"emit_access_logs": True}, "PATCH")[0], 200)
                self.assertEqual(request(cfg, path="/healthz")[0], 200)
                for _ in range(3):
                    self.assertEqual(request(cfg, path="/visible?token=private-value",
                                             Cookie="sid=private-cookie", Authorization="private-header")[0], 200)
                eventually(lambda: bool(sink.calls))
            entries = []
            for path, headers, body in sink.calls:
                self.assertEqual(path, "/push")
                self.assertEqual(headers["Content-Type"], "application/json")
                self.assertNotIn(b"private-", body)
                for stream in json.loads(body)["streams"]:
                    entries.extend(json.loads(value[1]) for value in stream["values"])
            self.assertEqual([v["path"] for v in entries], ["/visible"] * 3)
            self.assertTrue(all(v["redacted_query"] == "token=[REDACTED]" for v in entries))

    def test_shared_slot_and_graceful_drain(self):
        with origin("app") as a:
            cfg = configuration(a.server_port)
            cfg["routes"][0]["swarm"] = dict(enabled=True, max_in_flight=1, tarpit_delay_ms=30)
            with running(cfg) as (proc, _), concurrent.futures.ThreadPoolExecutor(1) as executor:
                held = executor.submit(request, cfg, path="/hold")
                self.assertTrue(a.waiting.wait(3))
                try:
                    self.assertEqual(admin(cfg, "/swarm/status")[1]["in_flight_total"], 1)
                    start = time.monotonic()
                    self.assertEqual(request(cfg)[0], 429)
                    self.assertGreaterEqual(time.monotonic() - start, 0.025)
                    proc.send_signal(signal.SIGTERM)
                    time.sleep(0.15)
                    self.assertIsNone(proc.poll())
                finally:
                    a.release.set()
                self.assertEqual(held.result(timeout=3)[:2], (200, b"app"))
                self.assertEqual(proc.wait(timeout=4), 0)

    def test_connector_and_waf_signals(self):
        class Connector(Origin):
            def do_GET(self):
                self.respond(b"cloudflared_tunnel_ha_connections 2\n")

        with origin("app") as app, origin("connector", handler=Connector) as connector:
            cfg = configuration(app.server_port)
            cfg["tunnels"] = [dict(name="fixture", tunnel_id="00000000-0000-0000-0000-000000000001",
                                   ha_connections=4, metrics=address(connector.server_port))]
            cfg["routes"][0]["waf"] = {"mode": "block", "schema": {"query_param_types": {"count": "int"}}}
            cfg["trust"] = {"redact_paths": True, "omit_request_headers": True}
            with running(cfg) as (_, log):
                self.assertEqual(request(cfg, path="/hidden-media-path?count=text")[0], 403)
                self.assertEqual(len(app.calls), 0)
                status, traces = admin(cfg, "/waf/traces")
                self.assertEqual(status, 200)
                self.assertEqual(traces[0]["path"], "[REDACTED]")
                self.assertEqual(traces[0]["redacted_query"], "")
                def metrics():
                    return request(cfg, "metrics", path="/metrics")[1]
                eventually(lambda: b'veriprox_tunnel_ha_connections{tunnel="fixture"} 2' in metrics())
                self.assertIn(b'rule="invalid_query_type"', metrics())
                log.seek(0)
                self.assertNotIn(b"hidden-media-path", log.read())

    def test_health_affinity_and_passive_ejection(self):
        with origin("one") as a, origin("two") as b:
            cfg = configuration(a.server_port)
            up = cfg["routes"][0]["upstream"]
            up["endpoints"].append(address(b.server_port))
            up["health"] = dict(health_uri="/probe", health_interval_secs=1, fail_duration_secs=1, sticky_cookie="sid")
            with running(cfg):
                eventually(lambda: a.calls and b.calls)
                self.assertEqual({request(cfg)[1] for _ in range(2)}, {b"one", b"two"})
                results = {request(cfg, Cookie="sid=sticky")[1] for _ in range(4)}
                self.assertEqual(len(results), 1)
                pinned = results.pop()
                other = b"one" if pinned == b"two" else b"two"
                self.assertEqual(request(cfg, path="/fail", Cookie="sid=sticky")[0], 503)
                self.assertEqual(request(cfg, Cookie="sid=sticky")[1], other)
                a.probe_status = 503
                eventually(lambda: f'endpoint="{address(a.server_port)}"' in request(cfg, "metrics", path="/metrics")[1].decode())
                eventually(lambda: all(request(cfg)[1] == b"two" for _ in range(3)))
                a.probe_status = 200
                eventually(lambda: any(request(cfg)[1] == b"one" for _ in range(2)))

    def protocol(self, version):
        curl = os.environ.get("VERIPROX_CURL", "curl")
        flag = "--http2" if version == "2" else "--http3-only"
        with origin("app") as a:
            cfg = configuration(a.server_port, https=True)
            cfg["listeners"]["https"]["enable_http3"] = version == "3"
            port = port_of(cfg, "https")
            with running(cfg) as (_, log):
                def get(path, send=None, host=HOST, span=None):
                    command = [curl, "--silent", "--show-error", "--max-time", "8",
                               "--insecure", "--noproxy", "*", flag, "--resolve", f"{HOST}:{port}:127.0.0.1",
                               "-H", f"Host: {host}", "--write-out", "\n%{http_version}:%{response_code}"]
                    if span is not None:
                        command += ["--range", span]
                    if send is not None:
                        command += ["--data-binary", "@-"]
                    result = subprocess.run(command + [f"https://{HOST}:{port}{path}"], input=send, capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr.decode())
                    payload, details = result.stdout.rsplit(b"\n", 1)
                    negotiated, status = details.decode().split(":")
                    self.assertEqual(negotiated, version)
                    return int(status), payload
                status, _, hdrs = request(cfg, "https", host="localhost")
                self.assertEqual(status, 200)
                if version == "3":
                    self.assertIn(f'h3=":{port}"', hdrs["Alt-Svc"])
                else:
                    self.assertNotIn("Alt-Svc", hdrs)
                self.assertEqual(get("/"), (200, b"app"))
                base = f"https://{HOST}:{port}"
                reuse = subprocess.run([curl, "-ksS", flag, "--max-time", "5", "--noproxy", "*",
                                        "--resolve", f"{HOST}:{port}:127.0.0.1",
                                        "-w", ":%{http_version}:%{num_connects};", base + "/one", base + "/two"],
                                       capture_output=True, check=True)
                self.assertEqual(reuse.stdout.decode(), f"app:{version}:1;app:{version}:0;")
                parallel = subprocess.run([curl, "-ksS", flag, "--max-time", "6", "--noproxy", "*",
                                           "--parallel", "--parallel-max-host", "1",
                                           "--resolve", f"{HOST}:{port}:127.0.0.1",
                                           "-w", ":%{http_version}:%{conn_id}:%{response_code};",
                                           base + "/pair-a", base + "/pair-b"], capture_output=True, check=True)
                self.assertEqual(parallel.stdout.count(f":{version}:0:200;".encode()), 2, parallel.stdout)
                self.assertEqual(parallel.stdout.count(b"/pair-a"), 1)
                self.assertEqual(parallel.stdout.count(b"/pair-b"), 1)
                self.assertEqual(get("/", host="localhost")[0], 421)
                self.assertEqual(get("/echo", b"v" * 131072), (200, b"v" * 131072))
                status, received = get("/media/")
                self.assertEqual(status, 200)
                status, part = get("/media/", span="65539-2097155")
                self.assertEqual(status, 206)
                self.assertTrue(part == MEDIA[65539:2097156])
                self.assertEqual(len(received), len(MEDIA))
                self.assertTrue(received == MEDIA)
                metrics = request(cfg, "metrics", path="/metrics")[1]
                self.assertIn(f'protocol="http{version}"'.encode(), metrics)
                log.seek(0)
                events = [json.loads(line) for line in log if b'"route_id"' in line]
                fp = "q" if version == "3" else "t"
                self.assertTrue(any(e["ja4"].startswith(fp + "13") and e["ja4h"].startswith("ge" + version + "0")
                                    for e in events))

    def test_h2(self):
        self.protocol("2")

    def test_h3(self):
        self.protocol("3")

    def test_kubernetes_reconciliation(self):
        with origin("base") as base, origin("one") as a, origin("two") as b, tempfile.TemporaryDirectory() as d:
            ctx, certificate = tls_fixture(d)
            root = Path(d)
            root.joinpath("ca.crt").write_bytes(Path(certificate).read_bytes())
            root.joinpath("namespace").write_text("apps")
            root.joinpath("token").write_text("fixture-v1")
            state = dict(token="fixture-v1", port=a.server_port, ready=False)
            name = dict(namespace="apps", name="docs")
            backend = dict(service=dict(name="docs", port=dict(number=80)))
            resources = {
                "services": [dict(metadata=name, spec=dict(ports=[dict(name="web", port=80)]))],
                "ingresses": [dict(metadata=name, spec=dict(ingressClassName="veriprox", rules=[
                    dict(host="docs.example.test", http=dict(paths=[
                        dict(path="/", pathType="Prefix", backend=backend)
                    ]))
                ]))],
                "edgepolicies": [dict(metadata=name, spec=dict(targetRef=dict(kind="Ingress", name="docs"),
                                                              gate=dict(mode="public")))],
                "wafpolicies": [],
                "tunnelroutes": [],
            }

            class Api(Origin):
                def do_GET(self):
                    if self.headers.get("Authorization") != "Bearer " + state["token"]:
                        self.respond(b"{}", 401)
                        return
                    resource = self.path.split("/")[-1]
                    self.server.calls.append(resource)
                    if not state["ready"]:
                        self.respond(b"{}", 503)
                        return
                    if resource == "endpointslices":
                        items = [dict(metadata=dict(name="docs-local", namespace="apps",
                                                    labels={"kubernetes.io/service-name": "docs"}),
                                      addressType="IPv4", ports=[dict(name="web", port=state["port"])],
                                      endpoints=[dict(addresses=["127.0.0.1"], conditions=dict(ready=True))])]
                    else:
                        items = resources[resource]
                    self.respond(json.dumps({"items": items}).encode())

            with origin("kube", ctx, Api) as api:
                cfg = configuration(base.server_port)
                with running(cfg, "--k8s", "--k8s-interval-secs", "1", "--k8s-credentials-dir", d,
                             "--k8s-api", f"https://{address(api.server_port)}") as (_, log):
                    self.assertEqual(admin(cfg, "/readyz")[0], 503)
                    state["ready"] = True
                    eventually(lambda: admin(cfg, "/readyz")[0] == 200)
                    self.assertEqual(request(cfg, host="docs.example.test")[:2], (200, b"one"))
                    self.assertEqual(request(cfg)[:2], (200, b"base"))
                    gen = admin(cfg)[1]["generation"]
                    self.assertGreater(gen, 1)
                    state["ready"] = False
                    state["port"] = b.server_port
                    count = len(api.calls)
                    eventually(lambda: len(api.calls) > count)
                    self.assertEqual(admin(cfg)[1]["generation"], gen)
                    self.assertEqual(request(cfg, host="docs.example.test")[:2], (200, b"one"))
                    state["token"] = "fixture-v2"
                    root.joinpath("token").write_text(state["token"])
                    state["ready"] = True
                    eventually(lambda: admin(cfg)[1]["generation"] > gen)
                    self.assertEqual(request(cfg, host="docs.example.test")[:2], (200, b"two"))
                    count = len(api.calls)
                    eventually(lambda: len(api.calls) >= count + 6)
                    self.assertEqual(admin(cfg)[1]["generation"], gen + 1)
                    log.seek(0)
                    self.assertNotIn(b"fixture-v", log.read())

    def test_certificate_rotation(self):
        with origin("app") as a, tempfile.TemporaryDirectory() as before, tempfile.TemporaryDirectory() as after:
            _, first = tls_fixture(before)
            _, second = tls_fixture(after)
            cert = Path(before, "live.crt")
            key = Path(before, "live.key")
            cert.write_bytes(Path(first).read_bytes())
            key.write_bytes(Path(before, "key.pem").read_bytes())
            cfg = configuration(a.server_port, https=True)
            cfg["listeners"]["https"].update(self_signed_dev=False, enable_http3=True,
                                               cert_pem_path=str(cert), key_pem_path=str(key))
            port = port_of(cfg, "https")

            def check(ca, flag):
                cmd = [os.environ.get("VERIPROX_CURL", "curl"), "--silent", "--max-time", "3",
                       "--noproxy", "*", "--cacert", ca, flag, "--resolve", f"localhost:{port}:127.0.0.1",
                       f"https://localhost:{port}/"]
                res = subprocess.run(cmd, capture_output=True)
                return res.returncode == 0 and res.stdout == b"app"

            with running(cfg) as (p, _), contextlib.closing(connect(cfg, "https")) as established:
                self.assertEqual(exchange(established, host="localhost")[0], 200)
                original = established.sock
                self.assertTrue(check(first, "--http3-only"))
                key.write_bytes(Path(after, "key.pem").read_bytes())
                p.send_signal(signal.SIGHUP)
                eventually(lambda: b"veriprox_config_reloads_rejected_total 1" in
                           request(cfg, "metrics", path="/metrics")[1])
                self.assertTrue(check(first, "--http2"))
                self.assertTrue(check(first, "--http3-only"))
                cert.write_bytes(Path(second).read_bytes())
                p.send_signal(signal.SIGHUP)
                eventually(lambda: check(second, "--http2"))
                eventually(lambda: check(second, "--http3-only"))
                self.assertEqual(exchange(established, host="localhost")[0], 200)
                self.assertIs(established.sock, original)

    def test_pinned_origin(self):
        with tempfile.TemporaryDirectory() as d:
            def pem(name):
                return str(Path(d) / name)
            def openssl(*args):
                subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-subj", "/CN=Local verification CA", "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
                    "-addext", "basicConstraints=critical,CA:TRUE")
            for name, usage in [("origin", "serverAuth"), ("client", "clientAuth")]:
                openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-subj", f"/CN={name}.example.test", "-keyout", name + ".key", "-out", name + ".csr")
                Path(d, "extensions").write_text(f"subjectAltName=DNS:{name}.example.test\nextendedKeyUsage={usage}\n")
                openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                        "-CAcreateserial", "-extfile", "extensions", "-days", "1", "-out", name + ".pem")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(pem("origin.pem"), pem("origin.key"))
            context.load_verify_locations(pem("ca.pem"))
            context.verify_mode = ssl.CERT_REQUIRED
            with origin("pinned", context) as a:
                cfg = configuration(a.server_port)
                up = cfg["routes"][0]["upstream"]
                up.update(mtls=dict(server_name="origin.example.test", server_ca_pem_path=pem("ca.pem"),
                                    client_cert_pem_path=pem("client.pem"), client_key_pem_path=pem("client.key")),
                          health_check_path="/probe", preserve_original_host_header="X-Original-Host")
                with running(cfg):
                    self.assertEqual(request(cfg)[:2], (200, b"pinned"))
                    observed = next(h for path, h, _ in a.calls if path == "/")
                    self.assertEqual(observed["Host"], "origin.example.test")
                    self.assertEqual(observed["X-Original-Host"], HOST)
                    eventually(lambda: b'veriprox_upstream_mtls_probe_success{route="api"} 1' in
                               request(cfg, "metrics", path="/metrics")[1])
                    bad = copy.deepcopy(cfg)
                    bad["routes"][0]["upstream"]["mtls"]["client_key_pem_path"] = pem("missing")
                    self.assertEqual(admin(cfg, "/load", bad)[0], 422)
                    self.assertEqual(admin(cfg)[1]["generation"], 1)
                    bad = copy.deepcopy(cfg)
                    bad["routes"][0]["upstream"]["mtls"]["server_name"] = "different.example.test"
                    self.assertEqual(admin(cfg, "/load", bad)[0], 200)
                    self.assertIn(request(cfg)[0], (502, 503))
                    self.assertEqual(len([p for p, _, _ in a.calls if p == "/"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
