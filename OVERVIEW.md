# Aether — Containerized Pod Sandboxing & Orchestration

**Aether** is a lightweight, zero-external-dependency application container sandboxing and orchestration platform built 100% on `webergency-stack-core`. It enables operators to bundle, run, scale, and monitor applications (called **Pods**) written in JavaScript/TypeScript runtimes (**Node.js**, **Bun**, or **Deno**) or arbitrary container images within isolated, kernel-hardened sandboxes.

Aether specializes in **strict egress network filtering**, **multi-replica zero-downtime orchestration**, and **real-time observability**, combining Linux network namespacing, `cgroups v2`, atomic `nftables` firewall transactions, and an intercepting DNS whitelist proxy.

---

## Architecture & Core Components

The repository is structured as a zero-dependency Rust workspace (`aether-common`, `aether-daemon`, `aether-sandbox`, `aether-bundler`, `aether-cli`, `aether-ingress`):

```
aether/
├── aether-common/       # Shared domain models, exit-code diagnostics & configuration schemas
├── aether-daemon/       # System orchestration daemon & HTTP/SSE REST control API (127.0.0.1:8585)
├── aether-sandbox/      # Per-namespace runner, intercepting DNS proxy & atomic nftables enforcer
├── aether-bundler/      # Packaging CLI that detects runtimes, generates Dockerfiles & builds images
├── aether-cli/          # Declarative CLI, 60fps POSIX termios TUI & stdio MCP server
├── aether-ingress/      # Standalone native :80/:443 TLS ingress, ACMEv2, Root CA & SNI passthrough
└── sandbox/             # Workspace for sandbox test packages & builds
```

### 1. [`aether-daemon`](aether-daemon) (Rust — Zero External Deps)
The core controller runs as a system daemon built entirely on `webergency-stack-core`:
*   **Orchestration & Sandboxing**: Spins up pods and ephemeral agentic tasks using **Podman** containers inside dedicated **Linux Network Namespaces** (`aether_ns_<id>`) and `cgroups v2` slices, supporting `oci` (default), `gvisor` (`runsc`), and `krun` (`crun-krun`/`libkrun` microVM) isolation backends. Note: stock Ubuntu 26.04 lacks apt packages for `crun-krun`/`libkrun`; prefer `gvisor` on stock Ubuntu/non-KVM hosts or install them manually via PPA/source before running `sudo aether runtime install krun`. Configures virtual ethernet pairs (`veth_host_` and `veth_sandbox_`) and routing tables using batched kernel Netlink / `ip -batch` operations.
*   **Daemon REST API & SSE Control Plane**: Exposes an HTTP/1.1 & streaming Server-Sent Events (SSE) API on `127.0.0.1:8585` powered by `webergency_stack_core::net::http::HttpServer`, including runtime inspection/installation (`GET /api/runtime/status`, `POST /api/runtime/install`), preflight diagnostics (`GET /api/doctor`), artifact garbage collection (`POST /api/gc`), and native ingress management (`GET /api/ingress/status`, `POST /api/ingress/routes`, `DELETE /api/ingress/routes/:host`, `GET /api/ingress/ca`), secured with Bearer tokens, Argon2id cookie sessions with CSRF Origin verification, pinned-IP SSRF-safe job webhooks, and AES-256-GCM secret encryption (`crypto.rs`).
*   **Readiness Probe Gating & Instant Reloads**: Probes each replica's health endpoint asynchronously, filters upstream pools via `select_ready_replica_ports` so only ready replicas receive traffic (with graceful fallback if all replicas are still warming up), and triggers `SIGHUP` reloads in `aether-ingress` on lifecycle/route/certificate changes (zero external Nginx or Certbot).
*   **Crash Root-Cause Diagnostics**: Automatically classifies container and worker exit codes via `diagnose_exit_code` (e.g., `137` OOM Killed / `SIGKILL`, `139` Segmentation Fault / `SIGSEGV`, `134` Abort / `SIGABRT`, `143` Graceful Termination / `SIGTERM`, `126` Permission Denied, `127` Command Not Found, `1` Unhandled Application Exception, `0` Clean Exit).

### 2. [`aether-sandbox`](aether-sandbox) (Rust — Zero External Deps)
The in-namespace supervisor and egress firewall controller:
*   **Strict Egress DNS Proxying**: Runs an intercepting DNS server inside the container namespace that evaluates every DNS query against the pod's `allowedDomains` wildcard list (e.g., `*.ramp.global`) and port rules.
*   **Atomic `nftables` Transactions**: Enforces default-deny outbound packet filtering using single-transaction `nft -f -` table replacement and batched dynamic IP/port set updates—eliminating subprocess lock contention during concurrent rollouts or high-rate DNS lookups.
*   **Multi-Worker Process Supervision**: In `process` replica mode, spawns and supervises up to 32 worker processes across stepped ports (`port + idx * port_step`), tagging stdout/stderr lines by replica and recording exit diagnostics.

### 3. [`aether-bundler`](aether-bundler) (Rust — Zero External Deps)
A packaging CLI built on `webergency_stack_core::cli::CliApp`. It reads configuration block definitions under `"container"` in `package.json` or `aether.yml`:
1.  **Auto-detects the JS Runtime**: Resolves to Node.js, Bun, or Deno based on lockfiles or manifest overrides.
2.  **Generates Dockerfiles**: Creates standardized build contexts matching the designated runtime.
3.  **Produces `pod.json`**: Translates metadata (ports, replicas, allowed domains/IPs, health checks, and volume mounts) into the schema read by `aether-daemon` and `aether-sandbox`.
4.  **Compiles Images**: Invokes `podman` or `docker` on the host to compile the package into a container image.

### 4. [`aether-cli`](aether-cli) (Rust — Zero External Deps)
A unified CLI, 60fps Terminal User Interface, and stdio Model Context Protocol (MCP) server built 100% on `webergency_stack_core::cli::{CliApp, tui}` (zero `crossterm` or third-party TUI dependencies). It communicates with `aether-daemon` (`127.0.0.1:8585`) to provide:
*   **Interactive TUI (`aether`)**:
    *   Real-time host & per-instance CPU/memory sparklines, replica health badges, and crash root-cause diagnostics (`diagnose_exit_code`) in the `Instances` inspector.
    *   **Fuzzy Command Palette (`Ctrl+P` or `:`)** for instant keyboard-driven execution of lifecycle, scaling, and maintenance actions.
    *   **Context-Aware Help Modal (`?`)** documenting all TUI keybindings.
    *   **Hierarchical Process Tree (`t`)** rendered with `cli::tui::TreeView` (`├─`, `└─`) inspecting container namespaces and child worker PIDs.
    *   **Live Regex Log Filtering (`/` in TUI, `aether logs --grep <REGEX>` in CLI)** powered by `LogViewer` and `RegexMatcher`.
    *   **Platform View (`7:Platform`)** with clickable/keyboard sub-tabs (`1`–`5`, `[`/`]`) for `Runtimes` (install, Doctor preflight, GC dry-run/run), `Tasks`, `Jobs`, `Schedules` (showing `timezone`, pause/resume, trigger, delete), and `Usage` (quota summary + recent receipts).
*   **Scriptable CLI**: Full lifecycle management (`ps`, `start`, `stop`, `restart`, `scale`, `replicas`, `logs`, `allow`, `disallow`, `egress`, `backup`, `restore`, `prune`, `doctor`, `gc`, `ingress`, `runtime status`, `runtime install <gvisor|krun>`, `run`, `task`, `job`, `schedule`, `usage`, `receipts`) with `--json` and `--yaml` output modes.
*   **MCP Server (`aether mcp`)**: Exposes sandboxes, async jobs (with pinned-IP HMAC-signed webhooks), recurring timezone-aware cron schedules (IANA TZif/POSIX + fixed offsets, defaulting to **UTC**), and tenant usage metering as stdio JSON-RPC tools for AI agents with `oci`, `gvisor`, and `krun` isolation modes.

### 5. [`aether-ingress`](crates/aether-ingress) (Rust — Zero External Deps)
The sole native edge proxy, running independently as `aether-ingress.service` on `:80`/`:443` (zero external Nginx or Certbot):
*   **HTTP/1.1 Keep-Alive, RFC 9113 HTTP/2 Multiplexing, Framed IPC & Resilient Upstream Retries**: Persistent **HTTP/1.1 client Keep-Alive** (`60s` idle, `1000` req/conn), **RFC 9113 HTTP/2 multiplexing** (ALPN `h2`, `128` concurrent streams, RFC 7541 HPACK, flow-controlled 16 KiB `DATA` streaming), a persistent owner-only (`0600`) **Unix-domain-socket control protocol** (`/run/aether/ingress.sock`, 4-byte BE length-prefixed JSON `v: 1` with `SIGHUP` fallback) pushing `Reload`, `ServiceState` (`Starting`/`Ready`/`Draining`/`Stopped`), `CertsChanged`, and live `Status` telemetry, plus **multi-replica failover**, passive failure cooldowns, idempotent early-reset retries, and **event-driven request holding** (waking held requests in `<1ms` as soon as a service reports `Ready`, failing fast with `503` on `Stopped` or queue cap). `ingress` is always enabled (`ingress.enabled` removed).
*   **Hardened TLS 1.2 + TLS 1.3, Forward-Secret Resumption & Dynamic SNI**: Terminates TLS with ACMEv2 (`http-01` & `dns-01` for `cloudflare`, `hetzner`, and `webhook`), custom PEM bundles, or the built-in Root CA (`self_ca`). Defaults to `tls_allow_v12: true` (set `false` for TLS 1.3-only), `tls_prefer_server_ciphers: false`, `tls_session_tickets: false` (legacy TLS 1.2 RFC 5077 stateless tickets strictly off), `tls_session_resumption: true` (disableable), `tls_session_cache_ttl_secs: 600` (10m, validated `60..=7200`), and `tls_session_cache_capacity: 4096` (validated `1..=65536`). **TLS 1.3 (`psk_dhe_ke`)** provides forward-secret ephemeral ECDHE on resume, a 1-hour auto-rotating 2-slot STEK key ring (zeroized on retirement), SNI-bound AAD (safe with multi-domain `ServerCertResolver`), and zero 0-RTT early data (replay-immune). **TLS 1.2** uses a stateful RFC 5246 server-side LRU Session-ID cache (`4096` entries, `10m` TTL) requiring RFC 7627 Extended Master Secret (EMS), SNI binding, volatile zeroization of `master_secret` on eviction/expiry/drop, and NO legacy RFC 5077 stateless tickets. TLS 1.3 enforces AEAD-only ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`) and `X25519MLKEM768` / `X25519` / `secp256r1` groups. TLS 1.2 is restricted strictly to the 6 ECDHE+AEAD suites (`ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`, `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-CHACHA20-POLY1305`, `ECDHE-RSA-CHACHA20-POLY1305`) with zero CBC/weak suites, RFC 5746 Renegotiation Info, and the RFC 8446 downgrade sentinel.
*   **Hot-File RAM Cache, Dynamic Compression & Streaming Static/Hybrid**: Promotes frequently requested small assets (`static_cache_enabled: true`, `static_cache_max_bytes: 32 MiB`, `static_cache_max_file_bytes: 256 KiB`, `static_cache_min_hits: 2`) into `HotFileCache` using a 2-hit admission filter (bounded 8,192-key hit table with halving decay), strict LRU global byte budget, and `(mtime, size)` staleness checks, while larger files remain in the OS page cache and stream from disk in 64 KiB chunks. Supports dynamic `zstd` / `br` (Brotli, RFC 7932) / `gzip` compression (`compression_enabled: true`, `compression_min_bytes: 1024`, `compression_max_bytes: 10 MiB`) for compressible MIME types (`text/*`, `application/javascript`, `application/json`, `application/xml`, `application/wasm`, `image/svg+xml`, `font/ttf`, `font/otf`, etc.) with pre-compressed sidecar priority (`.zst`/`.br`/`.gz`), `Range` bypass, `Vary: Accept-Encoding`, encoding-scoped `ETag` (`-zst`/`-br`/`-gz`), and known-length proxied response compression (skipping SSE, WebSocket, chunked, and binary responses). Also supports `Accept-Ranges: bytes`, resume-from-offset (`Range` + `If-Range` + `416`), `ETag` + RFC 7231 IMF-fixdate `Last-Modified` (`304 Not Modified`), tiered `Cache-Control`, WebSocket tunneling, and L4 SNI TLS passthrough (e.g. **Atlas** on `127.0.0.1:7443`).
*   **Zero Tech-Leak, Security Headers `always`, Auto-CSP & Auto-CSRF**: Strips `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Runtime`, `X-Generator`, `X-Drupal-Cache`, `X-Envoy-Upstream-Service-Time`, and `Via` when `strip_server_headers: true`. Always applies HSTS (`max-age=31536000; includeSubDomains; preload`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, opt-in `X-Frame-Options` / `COOP` / `CORP`, and `extra_headers` across static, proxied, and error responses. Synthesizes `Content-Security-Policy` from each instance's `domains` + `allowedDomains` (with raw `csp` or structured `csp_directives` overrides) and supports opt-in CSRF checks (`csrf_protection`, `auto_csrf`, `csrf_trusted_origins`, `csrf_exempt_paths`, Bearer exemption, `Sec-Fetch-Site: cross-site`, and `Origin`/`Referer` validation).

### 6. [`sandbox`](sandbox) (Packages & Builds)
Contains sample applications and sandbox configurations (`api-service-node`, `dns-resolver-bun`, `hello-world`) for testing bundling, egress filtering, and multi-replica routing.

---

## Core Security Mechanism: How Sandboxing Works

When `aether-daemon` starts a pod:
1.  **Namespace & cgroup v2 Isolation**: Linux network namespaces (`aether_ns_<id>`) alongside UTS, IPC, PID, and User namespaces isolate the workload and enforce CPU/memory limits.
2.  **Batched Veth & Routing Setup**:
    *   Host-side `veth_host_<id>` (`10.200.<id>.1/30`) and sandbox-side `veth_sandbox_<id>` (`10.200.<id>.2/30`) are provisioned atomically.
3.  **Atomic `nftables` & DNS Interception**:
    *   The sandbox's `/etc/resolv.conf` points to the embedded DNS proxy on `10.200.<id>.1:53`.
    *   Authorized domain resolutions batch-insert resolved IPs and allowed destination ports into the namespace's `nftables` sets via `nft -f -`.
    *   All unauthorized DNS queries or direct IP connections are dropped and recorded in `egress.log`.
