# Operating Veriprox

## Install and check

Download the Linux archive and its checksum file from the same [release](https://github.com/dymoo/veriprox/releases). Verify the digest against the one pinned in your deployment repository. The archive contains the executable, a JSON Schema, notices and the source revision. The generic build targets Debian 12 or a compatible Linux x86-64 system with glibc 2.36 or newer.

```sh
grep ' veriprox-linux-x86_64.tar.gz$' SHA256SUMS | sha256sum -c -
tar -xzf veriprox-linux-x86_64.tar.gz
cd veriprox-linux-x86_64
./veriprox --version
./veriprox --config standalone.json --validate
```

The standalone example contains placeholder domains and backends. For a working local origin see [the quick start](../README.md#run-locally). Run as an unprivileged account. Give it access only to the config, certificates and service credentials it needs. Keep the admin port out of the public Service and firewall. Avoid passing credential values on the command line.

## Gates and origins

Routes support `hosts`, `exact_paths`, `path_prefixes`, `deny_paths` and `methods`. With both positive path lists empty the route covers the entire host. An exact path wins over a prefix of the same length. Prefixes match path segment boundaries. Preserve the trailing slash where the origin depends on it. Request paths are decoded for decisions and escaped again for the wire. Query ordering is preserved.

| Gate | Evidence required |
| --- | --- |
| `owner_only` | The accepted peer belongs to `trust.owner_cidrs`. |
| `internal_only` | The accepted peer belongs to `trust.internal_cidrs`. |
| `tunnel_only` | A trusted transport peer from `trust.tunnel_cidrs`. |
| `access_gated` | A verified assertion for the team and audience. By default the tunnel peer is required as well. |
| `public` | An explicitly public route outside the protected hostname prefixes. |

Forwarded IP headers grant no access. A loopback gate trusts processes that can reach that loopback interface. Keep the connector and proxy in a dedicated trust boundary and prefer Access for public browser traffic. Use an explicit peer list, especially in containers. `require_host_eq_sni` binds an HTTPS authority to its actual handshake. It does not turn a plaintext listener into TLS. Disable `listeners.http` with `null` when only HTTPS should serve.

An example pinned origin follows. Bind the expected name to the exact DNS SAN. The CA bundle is specific to the origin and the private key is never placed in the JSON.

```json
{
  "endpoints": ["192.0.2.10:8443", "192.0.2.11:8443"],
  "mtls": {
    "server_name": "origin.example.test",
    "server_ca_pem_path": "/etc/veriprox/origin/ca.pem",
    "client_cert_pem_path": "/etc/veriprox/origin/client.pem",
    "client_key_pem_path": "/etc/veriprox/origin/client.key"
  },
  "preserve_original_host_header": "X-Original-Host",
  "health": {
    "health_uri": "/health",
    "health_interval_secs": 15,
    "fail_duration_secs": 30,
    "sticky_cookie": "session"
  }
}
```

The server sets the upstream Host to the expected SNI unless an equivalent override is supplied. It rebuilds forwarded peer, scheme and Host data. Set `keepalive: false` for a backend requiring a fresh socket. Responses stream as data arrives, including SSE. Use an exact or prefix route with `request_headers` for narrowly scoped application headers. A mounted `bearer_file` is permitted only with an Access gate and a pinned origin. Its contents replace the inbound Authorization value. Never put a bearer in static headers.

## Certificates and QUIC

Supply `listeners.https.cert_pem_path` and `key_pem_path` as a matching pair. Let an existing DNS-01 issuer or cert-manager own renewal. Mount the containing directory so atomic replacements are visible. The optional `--acme-plan` command describes the external issuer inputs. Veriprox does not contact the DNS provider or need its token.

The server checks the PEM files every 30 seconds and immediately on `SIGHUP`. A mismatched, expired or unreadable replacement leaves the last usable identity active. Established sessions retain the old context. New TCP and QUIC handshakes adopt the new material. Monitor `veriprox_tls_server_cert_not_after_seconds` and rejected reloads. An operator rotating the *origin client identity* should reload the validated policy to retire old pooled sessions.

HTTP/3 requires UDP in addition to TCP. When `enable_http3` is true, `quic_listen` defaults to the TLS address. Set `advertised_http3_port` to the public UDP port when a load balancer maps ports. A bind failure stops startup. Confirm the negotiated wire protocol with curl built with HTTP/3.

```sh
curl --http2 -fsS -w '%{http_version}\n' https://api.example.test/health
curl --http3-only -fsS -w '%{http_version}\n' https://api.example.test/health
```

## Cloudflare

Keep the official connector responsible for edge protocol updates, HA and credentials. The optional generator uses the configured loopback HTTP listener. Review its output as a candidate, preserving unrelated routes, private routes and recovery paths in the operator's authoritative configuration.

```sh
./veriprox --config examples/standalone.json --cloudflared-config edge-web > connector.yml
cloudflared tunnel --config connector.yml ingress validate
```

Only explicitly listed `ingress_hostnames` with consistent eligible gates are emitted. Access routes include host, team and audience checks. The final rule returns 404. The generator does not enroll tunnels, create DNS records, accept arbitrary edge addresses or supply credentials. List the mounted credential file path in `credentials_file`. Keep credential provisioning in the existing secret manager.

For public Access gates, signing keys come from the configured team's `/cdn-cgi/access/certs` over HTTPS. A trusted key mirror can be selected only in operator configuration. Use a CA bundle for a privately issued mirror. Signature, issuer, audience, subject and time checks precede forwarding. Optional connector `metrics` may point at an official connector's loopback metrics socket, for example `127.0.0.1:2000`. The gauge reflects the observed count. A missing or unreadable configured scrape produces zero. Keep an existing external scrape when its listener is on another interface.

## Observability and request limits

Traffic metrics use controlled labels. Scrape `/metrics` with `Accept: application/openmetrics-text` for OpenMetrics. Use the dedicated listener for collection and `/readyz` and `/healthz` for probes. The exporter never exposes the admin config. Monitor the supplied [rules](../k8s/prometheus-rules.yaml) and [Grafana panels](../k8s/grafana-dashboard.yaml). Supplement them with `veriprox_loki_dropped_total` and `veriprox_k8s_reconcile_errors_total`.

The default sink emits redacted JSON lines to stderr. For sensitive paths set both `trust.redact_paths` and `trust.omit_request_headers` to true, and disable admin access where paths encode private information. Configure extra application-specific sensitive keys for routes that retain query data. Local config and the admin API can contain path prefixes. Health-check suppression applies to matching successful paths. Optional `observability.loki_push_url` accepts batched Loki JSON. Use HTTPS for any remote destination, or send stderr through the existing log collector. Delivery is bounded, best effort and has no durable spool.

Start WAF evaluation in `shadow_log` for a new service. Monitor false positives before enforcing policy. A query schema accepts `int`, `bool`, `uuid`, `alphanumeric` and `string`. Set explicit body and inspection limits. The proxy buffers request bodies and streams responses. Avoid sizing the body ceiling independently of worker and memory limits.

Swarm limits are shared within one process. Replicas have independent budgets. A principal is based on subnet and TLS profile. NAT, tunnel and shared browser profiles can group multiple people. MCP inspection expects a single JSON-RPC request, with method and tool lists and a byte ceiling. A denied tool takes precedence. Profile classes and WAF scores are signals, not authentication credentials.

## Kubernetes

The [Kustomize directory](../k8s) is an operator template. Review the rendered output before applying through the deployment system.

```sh
kubectl kustomize k8s > rendered.yaml
./veriprox --k8s-crds | cmp - k8s/crds.yaml
```

* Supply the `veriprox-tls` Secret with `tls.crt` and `tls.key`. Select the desired ingress Service type and verify the TCP and UDP mappings. The example LoadBalancer preserves the transport peer using `externalTrafficPolicy: Local`.
* Replace documentation CIDRs with the intended owner, internal and scraper peers. Align the NetworkPolicy with the monitoring namespace, API, DNS and backend target ports. The monitoring objects require Prometheus Operator CRDs. Check that the image tag is pullable or mirror the verified release image to a registry available to the cluster.
* The ServiceAccount has namespace-scoped list permission for Services, EndpointSlices, Ingresses, EdgePolicies, WafPolicies and TunnelRoutes. Configure the watched namespace and the corresponding RoleBinding together. `--k8s-namespace '*'` requires separately provisioned cluster-wide access.
* Set `ingressClassName: veriprox`. Unattached Ingress routes default to `internal_only`. Exact and Prefix paths use named or numeric Service ports. Ready, serving, non-terminating addresses are joined by Service name, namespace and port name. Service DNS is the fallback when no ready slice is available. ExternalName backends are refused.
* The controller reads its mounted token on each poll, validates the API certificate against the mounted CA, and compiles the snapshot together with the static base. Rejected snapshots keep the previous generation. A no-op poll does not churn connections. Store lasting changes in the source configuration or Kubernetes resources because reconciliation can replace local admin edits.
* The sample controller uses the namespace from the projected ServiceAccount directory. `--k8s-api` and `--k8s-credentials-dir` support an explicit HTTPS test environment. The binary defaults to an interval of five seconds. TunnelRoute records describe external connectors and do not create Cloudflare infrastructure.

## Rollback

Save `GET /config` in a protected location before a policy change. Restore it with `POST /load`. For static listeners, resource ceilings and issuer changes, restart or roll back the deployment. Stop admitting traffic before termination. `SIGTERM` and `SIGINT` mark the service unready, stop admission and drain existing work within the configured shutdown budget. Give the supervisor additional time for final control-plane I/O and log delivery.
