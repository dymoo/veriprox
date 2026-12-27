# Blood HTTP/3 and QUIC sources

These are the runtime sources of [anomalyco/blood](https://github.com/anomalyco/blood/tree/427981f4d5a53da52eaa1f70b75170bd23c2de46/pkg) at v0.0.25. See [LICENSE](LICENSE) for the upstream MIT license. The upstream package hashes are recorded below.

| Directory | Upstream package | Blood package hash (BLAKE3) |
| --- | --- | --- |
| quic | pkg/quic | c89e175cda8b74633c0dbe0b72e1dde8eafd1f04438d5eb45b60371d7c05ea61 |
| h3 | pkg/http/h3 | cf7bcdb064aec370f216039b5c7790a481b67a03c190db989a755237af24396b |

The 0.0.25 external package loader does not recognize Nix store paths as system header roots. QUIC needs ngtcp2 and OpenSSL headers. Workspace membership lets the native build use those headers. Blood requires the external HTTP package and this local HTTP/3 package to have distinct namespace roots.

When updating, copy the non-test Blood sources and the QUIC C adapter from those packages, retain the license, remove repository-specific batch declarations, mark the external HTTP and TLS dependencies as Blood sources and rename the HTTP/3 namespace to `vp_h3`. Preserve the small `server_name` extension through both servers, the QUIC connection and its native binding. It reads the connection's actual SNI through OpenSSL. The endpoint adapters also surface the current peer address and pending output size so that peer gates follow validated migration and response writers can apply backpressure. A single bounded ClientHello record is consumed on peer connection for the same profiler used over TCP. The server context swap supports file-based certificate rotation. Open connections keep the original context until close.
