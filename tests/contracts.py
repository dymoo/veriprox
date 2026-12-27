#!/usr/bin/env python3
"""Compare the built CLI with the manifests without contacting a cluster."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("VERIPROX", ROOT / "veriprox")).resolve()


def run(*args):
    return subprocess.check_output([str(x) for x in args], cwd=ROOT, text=True)


def main():
    schema = json.loads(run(BIN, "--schema"))
    jsonschema.Draft202012Validator.check_schema(schema)
    sample = ROOT / "examples/standalone.json"
    jsonschema.validate(json.loads(sample.read_text()), schema)
    assert json.loads(run(BIN, "--validate", "--config", sample))["ok"]
    assert json.loads(run(BIN, "--acme-plan", "--config", sample))["mode"] == "external"
    decision = json.loads(run(BIN, "--config", sample, "--explain", "GET", "console.internal.example.com", "/"))
    assert decision["route_id"] == "owner-internal-console"
    assert run(BIN, "--version").startswith("veriprox ")
    crds = run(BIN, "--k8s-crds")
    assert crds == (ROOT / "k8s/crds.yaml").read_text()
    custom = {d["spec"]["names"]["kind"]: d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
              for d in yaml.safe_load_all(crds)}
    for obj in yaml.safe_load_all((ROOT / "k8s/examples/gateway-and-policies.yaml").read_text()):
        if obj["kind"] in custom:
            jsonschema.validate(obj, custom[obj["kind"]])
    docs = list(yaml.safe_load_all(run("kubectl", "kustomize", "k8s")))
    by_name = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    data = by_name["ConfigMap", "veriprox-base-config"]["data"]["config.json"]
    cfg = json.loads(data)
    jsonschema.validate(cfg, schema)
    pod = by_name["Deployment", "veriprox"]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    assert "--serve" in container["args"] and "--k8s" in container["args"]
    assert cfg["listeners"]["admin"] is None
    assert all(p["name"] != "admin" for p in container["ports"])
    assert cfg["listeners"]["metrics"] == "0.0.0.0:2020"
    assert all(container[p]["httpGet"]["port"] == "metrics" for p in ("livenessProbe", "readinessProbe"))
    assert ("ClusterRole", "veriprox-controller") not in by_name
    assert all(r["verbs"] == ["list"] for r in by_name["Role", "veriprox-controller"]["rules"])
    assert pod["terminationGracePeriodSeconds"] > cfg["observability"]["graceful_shutdown_secs"]
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "k8s.json"
        config.write_text(data)
        assert json.loads(run(BIN, "--config", config, "--validate"))["ok"]
        connector = Path(directory) / "tunnel.yml"
        connector.write_text(run(BIN, "--config", sample, "--cloudflared-config", "edge-web"))
        generated = yaml.safe_load(connector.read_text())
        assert generated["ingress"][-1] == {"service": "http_status:404"}
        assert generated["ingress"][1]["originRequest"]["access"]["required"]
        assert "mcp.internal.example.com" not in connector.read_text()
        run("cloudflared", "tunnel", "--config", connector, "ingress", "validate")
    print(f"Checked CLI output, {len(docs)} Kubernetes objects, three CRDs and cloudflared ingress")


if __name__ == "__main__":
    main()
