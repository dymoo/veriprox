#!/usr/bin/env python3
"""Generate the JSON Schema and structural Kubernetes CRDs from Blood fields."""
import argparse
import copy
import json
from pathlib import Path
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "packages/veriprox_core"
KUBE = ROOT / "packages/veriprox_k8s"
STRUCTS = {}
for src in [CORE / "config.blood", CORE / "lib.blood", KUBE / "crds.blood"]:
    for name, fields in re.findall(r"^pub struct (\w+) \{\n(.*?)^\}", src.read_text(), re.S | re.M):
        STRUCTS[name] = fields


class Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def value_schema(typename, kube):
    t = typename.replace("veriprox.core.", "")
    if t.startswith("Option<"):
        inner = value_schema(t[7:-1], kube)
        return inner if kube else {"anyOf": [inner, {"type": "null"}]}
    if t.startswith("Vec<"):
        return {"type": "array", "items": value_schema(t[4:-1], kube)}
    if t == "Map<str, str>":
        return {"type": "object", "additionalProperties": {"type": "string"}}
    if t in ["str", "bool"]:
        return {"type": "string" if t == "str" else "boolean"}
    if t in ["u16", "u32", "u64"]:
        result = {"type": "integer", "minimum": 0}
        if not kube or t != "u64":
            result.update(maximum=2 ** int(t[1:]) - 1)
        return result
    if t not in STRUCTS:
        raise ValueError(f"unknown field type {t}")
    return schema(t, True) if kube else {"$ref": "#/$defs/" + t}


def schema(name, kube=False):
    props = {}
    required = []
    alias_groups = []
    result = {"type": "object", "properties": props}
    if not kube:
        result["additionalProperties"] = False
    alias = None
    for line in STRUCTS[name].splitlines():
        line = line.strip()
        if line.startswith("@std.Json(alias"):
            alias = line.split('"')[1]
            continue
        if not line.startswith("pub "):
            continue
        field, decl = line[4:].split(": ", 1)
        field = field.removeprefix("r#")
        t, default, _ = decl.partition(" = ")
        if kube and field in ("jwks_url", "jwks_ca_pem_path"):
            continue
        item = value_schema(t, kube)
        if name == "SecurityGateConfig" and field == "type":
            item["enum"] = ["public", "internal_only", "owner_only", "tunnel_only", "access_gated"]
        if name == "RouteWafConfig" and field == "mode" or field == "default_action":
            item["enum"] = ["allow", "shadow_log", "throttle", "block", "abort"]
        if field == "version":
            item["enum"] = ["v1"]
        if field == "transport":
            item["enum"] = ["quic", "http2"]
        if field == "query_param_types":
            item["additionalProperties"]["enum"] = ["string", "int", "bool", "uuid", "alphanumeric"]
        if field == "response_headers" and not kube:
            item = {"oneOf": [item, value_schema("Map<str, str>", False)]}
        if name == "RouteConfig" and field == "hosts" or field == "endpoints":
            item["minItems"] = 1
            required.append(field)
        if name == "TargetRef" and field == "kind":
            item["enum"] = ["Ingress"]
        if not default:
            if alias:
                alias_groups.append({"oneOf": [{"required": [field]}, {"required": [alias]}]})
            else:
                required.append(field)
        props[field] = item
        if alias:
            props[alias] = copy.deepcopy(item)
            alias = None
    if alias_groups:
        result["allOf"] = alias_groups
    if name == "RouteConfig":
        result["oneOf"] = [{"required": [f], "properties": {f: {"type": "object"}}}
                           for f in ["upstream", "redirect"]]
    if name == "EdgePolicySpec":
        required.append("gate")
        result["oneOf"] = [{"required": ["targetRef"]}, {"required": ["hosts"]}]
    if name == "SecurityGateConfig" and kube:
        result["oneOf"] = [{"required": ["type"]}, {"required": ["mode"]}]
    if required:
        result["required"] = required
    return result


def crd(kind, plural, short):
    body = {"type": "object", "required": ["spec"], "properties": {
        "apiVersion": {"type": "string"}, "kind": {"type": "string"},
        "metadata": {"type": "object"}, "spec": schema(kind + "Spec", True)}}
    return {
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": plural + ".veriprox.io"},
        "spec": {"group": "veriprox.io", "scope": "Namespaced",
                 "names": {"plural": plural, "singular": kind.lower(), "kind": kind, "shortNames": [short]},
                 "versions": [{"name": "v1alpha1", "served": True, "storage": True,
                               "schema": {"openAPIV3Schema": body}}]}}


def outputs():
    defs = {n: schema(n) for n in STRUCTS if n.endswith("Config") or n == "HeaderPair"}
    contract = {"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "Veriprox v1",
                "$ref": "#/$defs/ProxyConfig", "$defs": defs}
    doc = json.dumps(contract, indent=2)
    bundle = yaml.dump_all([crd("EdgePolicy", "edgepolicies", "vpep"),
                            crd("WafPolicy", "wafpolicies", "vpwp"),
                            crd("TunnelRoute", "tunnelroutes", "vptr")],
                           Dumper=Dumper, sort_keys=False, width=110)
    yield CORE / "schema.blood", f'''namespace veriprox.core

// Generated by tools/contracts.py from the configuration types.
pub fn config_json_schema() -> str {{
    r##"{doc}"##
}}
'''
    yield KUBE / "bundle.blood", f'''namespace veriprox.k8s

// Generated by tools/contracts.py from EdgePolicySpec, WafPolicySpec and TunnelRouteSpec.
pub fn emit_crd_yaml_bundle() -> str fails {{ yaml.Error }} {{
    let doc = r#"{bundle}"#
    let _ = yaml.parse_all(doc)?
    doc
}}
'''
    yield ROOT / "k8s/crds.yaml", bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    checking = parser.parse_args().check
    stale = []
    for path, expected in outputs():
        if checking:
            if not path.exists() or path.read_text() != expected:
                stale.append(str(path.relative_to(ROOT)))
        else:
            path.write_text(expected)
    if stale:
        sys.exit("Regenerate contracts with python3 tools/contracts.py (" + ", ".join(stale) + ")")
