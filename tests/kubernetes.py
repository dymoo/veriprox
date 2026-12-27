#!/usr/bin/env python3
"""Optional real API integration. Uses only disposable loopback envtest processes."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import unittest

import yaml

from live import admin, configuration, eventually, free_port, request, running

ROOT = Path(__file__).resolve().parents[1]
NS = "veriprox-system"


@contextlib.contextmanager
def daemon(command, directory):
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(command, cwd=directory, stdout=log, stderr=log)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            elif process.returncode:
                # Use only the exit code. Logs may contain ephemeral fixture data.
                raise RuntimeError(f"{Path(command[0]).name} exited with {process.returncode}")


def certificates(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True, timeout=15)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=loopback",
            "-keyout", "ca.key", "-out", "ca.crt", "-days", "1",
            "-addext", "basicConstraints=critical,CA:TRUE")
    for name, purpose, subject in [("apiserver", "serverAuth", "/CN=localhost"),
                                   ("fixture", "clientAuth", "/O=system:masters/CN=fixture")]:
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                "-subj", subject, "-keyout", f"{name}.key", "-out", f"{name}.csr")
        (root / "signing.cnf").write_text(f"extendedKeyUsage={purpose}\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-CAcreateserial", "-extfile", "signing.cnf", "-days", "1", "-out", f"{name}.crt")
    openssl("genrsa", "-out", "sa.key", "2048")


@unittest.skipUnless(os.environ.get("KUBEBUILDER_ASSETS"), "set KUBEBUILDER_ASSETS to the envtest binary directory")
class Kubernetes(unittest.TestCase):
    def test_local_api(self):
        assets = Path(os.environ["KUBEBUILDER_ASSETS"]).resolve()
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
            root = Path(d)
            certificates(root)
            ports = set()
            while len(ports) < 3:
                ports.add(free_port())
            etcd_port, peer_port, api_port = ports
            etcd = f"http://127.0.0.1:{etcd_port}"
            peer = f"http://127.0.0.1:{peer_port}"
            url = f"https://127.0.0.1:{api_port}"
            stack.enter_context(daemon([
                assets / "etcd", "--data-dir", str(root / "data"), "--listen-client-urls", etcd,
                "--advertise-client-urls", etcd, "--listen-peer-urls", peer,
                "--initial-advertise-peer-urls", peer, "--initial-cluster", f"default={peer}",
                "--initial-cluster-token", secrets.token_hex(8),
            ], root))
            def etcd_ready():
                try:
                    with socket.create_connection(("127.0.0.1", etcd_port), timeout=1):
                        return True
                except OSError:
                    return False
            eventually(etcd_ready, 10)
            api = stack.enter_context(daemon([
                assets / "kube-apiserver", "--bind-address=127.0.0.1", "--advertise-address=127.0.0.1",
                f"--secure-port={api_port}", f"--etcd-servers={etcd}", "--authorization-mode=RBAC",
                "--anonymous-auth=false", "--service-cluster-ip-range=192.0.2.0/24",
                "--endpoint-reconciler-type=none",
                "--tls-cert-file=apiserver.crt", "--tls-private-key-file=apiserver.key",
                "--client-ca-file=ca.crt", "--service-account-key-file=sa.key",
                "--service-account-signing-key-file=sa.key", "--service-account-issuer=https://kubernetes.default.svc",
                f"--cert-dir={root}",
            ], root))
            # No inherited cluster selection. Pass a concrete loopback server
            # and local credentials on every invocation, including readiness.
            kube = [assets / "kubectl", "--kubeconfig=/dev/null", "--server", url,
                    "--certificate-authority", root / "ca.crt", "--client-certificate", root / "fixture.crt",
                    "--client-key", root / "fixture.key", f"--cache-dir={root / 'cache'}", "--request-timeout=8s"]

            def command(*args, stdin=None, check=True):
                return subprocess.run([*kube, *args], cwd=root, input=stdin, capture_output=True,
                                      env={"PATH": os.environ["PATH"], "HOME": d, "NO_PROXY": "*"},
                                      check=check, text=True, timeout=25)

            def ready():
                if api.poll() is not None:
                    raise RuntimeError("test API exited during initialization")
                return command("get", "--raw", "/readyz", check=False).returncode == 0
            eventually(ready, 30)
            rendered = subprocess.check_output([assets / "kubectl", "kustomize", ROOT / "k8s"], text=True)
            docs = list(yaml.safe_load_all(rendered))
            # No operator runs here. The Prometheus objects are validated separately.
            standard = [doc for doc in docs if doc["apiVersion"] != "monitoring.coreos.com/v1"]
            command("create", "-f", "-", stdin=yaml.safe_dump_all(standard))
            command("wait", "--for=condition=Established", "--timeout=15s", "crd", "--all")
            command("create", "service", "clusterip", "webhooks", "--tcp=8080:9080", "-n", NS)
            slice_obj = dict(apiVersion="discovery.k8s.io/v1", kind="EndpointSlice",
                             metadata=dict(name="webhooks-a", namespace=NS,
                                           labels={"kubernetes.io/service-name": "webhooks"}),
                             addressType="IPv4", ports=[dict(port=9080, name="8080-9080", protocol="TCP")],
                             endpoints=[dict(addresses=["198.51.100.17"], conditions=dict(ready=True))])
            service = json.loads(command("get", "service", "webhooks", "-n", NS, "-o", "json").stdout)
            slice_obj["ports"][0]["name"] = service["spec"]["ports"][0].get("name", "")
            command("create", "-f", "-", stdin=json.dumps(slice_obj))
            command("create", "-f", ROOT / "k8s/examples/gateway-and-policies.yaml")
            token = command("create", "token", "veriprox-controller", "-n", NS, "--duration=10m").stdout.strip()
            credentials = root / "service-account"
            credentials.mkdir(mode=0o700)
            (credentials / "token").write_text(token)
            (credentials / "namespace").write_text(NS)
            (credentials / "ca.crt").write_bytes((root / "ca.crt").read_bytes())
            cfg = configuration(free_port())
            cfg["routes"] = []
            with running(cfg, "--k8s", "--k8s-api", url, "--k8s-credentials-dir", str(credentials),
                         "--k8s-interval-secs", "1"):
                eventually(lambda: admin(cfg, "/readyz")[0] == 200, 15)
                live = admin(cfg, "/config")[1]
                self.assertEqual(len(live["routes"]), 1)
                route = live["routes"][0]
                self.assertEqual(route["upstream"]["endpoints"], ["198.51.100.17:9080"])
                self.assertEqual(route["gate"]["type"], "tunnel_only")
                self.assertEqual(route["waf"]["schema"]["max_json_depth"], 12)
                self.assertEqual(len(live["tunnels"]), 1)
                # Remove the controller's scoped grant in this disposable
                # API and require retention of the last successful snapshot.
                initial = admin(cfg)[1]["generation"]
                command("delete", "rolebinding", "veriprox-controller", "-n", NS)

                def failures():
                    metrics = request(cfg, "metrics", path="/metrics")[1].decode()
                    return next(int(line.split()[-1]) for line in metrics.splitlines()
                                if line.startswith("veriprox_k8s_reconcile_errors_total "))

                eventually(lambda: failures() > 0, 10)
                command("delete", "ingress", "webhooks-ingress", "-n", NS)
                previous = failures()
                eventually(lambda: failures() > previous, 10)
                self.assertEqual(admin(cfg)[1]["generation"], initial)
                self.assertEqual(admin(cfg, "/config")[1]["routes"], live["routes"])
                binding = next(d for d in docs if d["kind"] == "RoleBinding")
                command("create", "-f", "-", stdin=json.dumps(binding))
                eventually(lambda: admin(cfg, "/config")[1]["routes"] == [], 10)
                self.assertEqual(admin(cfg)[1]["generation"], initial + 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
