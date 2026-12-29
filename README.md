# Aether

High-performance, zero-external-dependency container sandboxing and orchestration engine written in Rust on top of `webergency-stack-core`.

Aether provides zero-downtime blue-green deployments, kernel-level network isolation (`oci`, `gvisor`, `krun`), strict egress DNS filtering with atomic `nftables` transactions, dynamic multi-replica scaling, readiness probe traffic gating, crash root-cause diagnostics, and a built-in native TLS ingress (`aether-ingress` with HTTP/1.1 Keep-Alive, RFC 9113 HTTP/2 multiplexing, and instant `SIGHUP` reloads — zero external Nginx or Certbot). Operated via **TUI + CLI + REST API** (plus MCP) — no web dashboard.

---

## Key Features

- **Zero External `crates.io` Dependencies**: All workspace crates (`aether-common`, `aether-daemon`, `aether-sandbox`, `aether-bundler`, `aether-cli`, and `aether-ingress`) are built 100% on `webergency-stack-core` (`HttpServer`, `HttpClient`, `cli::CliApp`, `cli::tui`, `security`, `storage`, `sys`).
- **Zero-Downtime Blue-Green Deployments**: Atomic cutovers with candidate readiness verification; old containers are only terminated once the new generation passes health checks.
- **Multi-Replica Scaling**: Run up to 32 worker processes (`mode: process`) or isolated container pods (`mode: pod`) per instance with automatic port assignment and load balancing.
- **Built-in Native Edge (`aether-ingress`) & Readiness-Gated Routing**:
  - Sole edge proxy on `:80`/`:443` — zero external Nginx or Certbot required.
  - Only replicas passing readiness checks (`select_ready_replica_ports`) are admitted into the active upstream pool (with automatic fallback to all configured ports if no replica is ready yet).
  - Supports **HTTP/1.1 client Keep-Alive** (`60s` idle, `1000` req/conn), **RFC 9113 HTTP/2 multiplexing** (ALPN `h2`, `128` concurrent streams, RFC 7541 HPACK, flow-controlled 16 KiB `DATA` streaming), and **`SIGHUP` instant reload** (`systemctl reload aether-ingress` / automatic daemon notification).
- **Crash Root-Cause Diagnostics (`diagnose_exit_code`)**: Automatically translates raw container/worker exit codes into actionable root-cause classifications (`137` OOM Killed / `SIGKILL`, `139` Segmentation Fault / `SIGSEGV`, `134` Abort / `SIGABRT`, `143` Graceful `SIGTERM`, `126` Permission Denied, `127` Command Not Found, `1` Unhandled Application Exception, `0` Clean Exit) surfaced in `aether ps`, `aether replicas`, and the TUI `Instances` inspector.
- **Atomic `nftables` & Batched Netlink Networking**: Replaces shell-by-shell firewall invocations with single-transaction `nft -f -` atomic table replacement, batched DNS IP set updates, and batched `ip -batch` veth/namespace setup.
- **Strict Egress DNS Sandboxing**: Custom local DNS proxy filters queries against wildcard domain whitelists (e.g. `*.ramp.global`) and port ranges, dynamically updating kernel `nftables` sets while logging every allowed/blocked attempt to `egress.log`.
- **Interactive 60fps TUI, Declarative CLI, REST API & MCP**: Built on `webergency_stack_core::cli::tui` with a Fuzzy Command Palette (`Ctrl+P` / `:`), Help Modal (`?`), Hierarchical Process Tree (`t` via `TreeView`), and Live Regex Log Filtering (`/` in TUI and `aether logs --grep <REGEX>`).
- **On-Demand Isolation Runtimes (`oci`, `gvisor`, `krun`)**: Inspect with `aether runtime status` and install with `aether runtime install <gvisor|krun>` (or rely on automatic first-use installation with `auto_install_isolation: true`). On stock Ubuntu 26.04 (which lacks apt packages for `crun-krun`/`libkrun`), prefer `gvisor` or install `crun-krun`/`libkrun` manually before running `sudo aether runtime install krun`.
- **Concurrent Async Job Worker Pool & Pinned-IP Webhooks**: Runs up to `job_worker_concurrency` (default `4`) jobs concurrently with a 10-second graceful drain on shutdown. Completion webhooks resolve DNS once and connect directly to the pinned IP (TLS SNI verified, zero redirects, CRLF/NUL/invalid headers rejected, body snippet capped at 4 KiB). Recurring cron schedules support **IANA timezones** (TZif v1–v4 + POSIX TZ footer, DST-safe) and fixed offsets via `--timezone` / `--tz` (defaulting to **UTC**).

---

## Architecture Overview

```
                        ┌───────────────────────────────┐
                        │      Incoming HTTP/S Traffic  │
                        └───────────────┬───────────────┘
                                        │
                                        ▼
                        ┌───────────────────────────────┐
                        │      aether-ingress Edge      │
                        │ (HTTP/1.1 Keep-Alive, HTTP/2  │
                        │  h2, TLS 1.2/1.3, SIGHUP)     │
                        └───────┬───────────────┬───────┘
            Replica 0           │               │           Replica 1
     (10.200.X.2:8080)          │               │    (10.200.X.2:8081)
                                ▼               ▼
                  ┌───────────────────────────────────────────┐
                  │          Aether Linux Namespace           │
                  │   ┌───────────────────────────────────┐   │
                  │   │      aether-sandbox Runner        │   │
                  │   │   - Local DNS Whitelist Proxy     │   │
                  │   │   - Atomic nftables (`nft -f -`)  │   │
                  │   │   - Process / Worker Supervisor   │   │
                  │   └───────────────┬───────────────────┘   │
                  │                   │                       │
                  │       ┌───────────┴───────────┐           │
                  │       ▼                       ▼           │
                  │  [Worker 0]              [Worker 1]       │
                  │  (Port 8080)             (Port 8081)      │
                  └───────────────────────────────────────────┘
```

The Aether platform consists of six zero-dependency Rust crates:

| Component | Binary | Built On (`webergency-stack-core`) | Description |
| :--- | :--- | :--- | :--- |
| **`aether-common`** | *(lib)* | `codec`, `obs`, `security` | Shared manifest schemas, replica descriptors, and `diagnose_exit_code` crash analyzer. |
| **`aether-daemon`** | `aether-daemon` | `net::http::HttpServer`, `rt`, `sys`, `storage`, `security` | Systemd backend daemon (`aether-daemon.service`, `KillMode=process`) managing namespaces, batched veth/nftables rules, readiness-gated routing, health checks, concurrent async jobs, and the REST/SSE API (`http://127.0.0.1:8585`). TLS terminates in `aether-ingress.service` (zero external Nginx/Certbot). |
| **`aether-sandbox`** | `aether-sandbox` | `net`, `rt`, `sys`, `codec` | In-namespace supervisor running the intercepting DNS whitelist proxy, atomic `nft -f -` packet filter, and multi-worker process supervisor. |
| **`aether-cli`** | `aether` | `cli::CliApp`, `cli::tui`, `net::http::HttpClient` | Interactive 60fps POSIX `termios` TUI (`UiCanvas`, `CommandPalette`, `TreeView`, `LogViewer`) and scriptable CLI. |
| **`aether-bundler`** | `aether-bundler` | `cli::CliApp`, `codec`, `storage` | Packaging CLI that detects Node.js/Bun/Deno runtimes, generates Dockerfiles and `pod.json` manifests, and builds container images. |
| **`aether-ingress`** | `aether-ingress` | `net::tls`, `net::http`, `security::crypto` | Sole native `:80`/`:443` TLS ingress (`aether-ingress.service`, independent of `aether-daemon.service`) with dynamic SNI, ACMEv2 (`http-01` & `dns-01` for `cloudflare`/`hetzner`/`webhook`), custom PEMs, built-in Root CA, HTTP/1.1 Keep-Alive, RFC 9113 HTTP/2 multiplexing, instant `SIGHUP` reload, static/hybrid serving, WebSocket tunneling, and L4 SNI TLS passthrough (e.g. **Atlas** on `127.0.0.1:7443`). |

### Canonical Install Layout & Schema Conventions

- Binaries: `/usr/local/lib/aether/{aether-daemon,aether-sandbox,aether-cli,aether-bundler,aether-ingress}`
- CLI symlink: `/usr/local/bin/aether` -> `/usr/local/lib/aether/aether-cli`
- Systemd units: `aether-daemon.service` with `KillMode=process` (restarting the daemon leaves active workloads running) and independent `aether-ingress.service` with `ExecReload=/bin/kill -HUP $MAINPID` (restarting the daemon never drops public `:80`/`:443` connections)
- TLS termination: **Built-in `aether-ingress.service` on `:80`/`:443`** (zero external Nginx or Certbot); `aether-daemon` binds `http://127.0.0.1:8585`
- Config schema: **`snake_case` YAML** (`/etc/aether/aether.yml`) / **`camelCase` JSON API** (`job_worker_concurrency: 4`, `auto_install_isolation: true`)

---

## Multi-Replica Configuration

Instances can be configured with multiple replicas directly in their manifest (`manifest.yaml`, `aether.yml`, or `package.json` under `"container"`).

### Shorthand Syntax

```yaml
name: "api-service"
version: "1.0.0"
port: 8080
replicas: 3
```

### Full Configuration Syntax

```yaml
name: "api-service"
version: "1.0.0"
port: 8080
replicas:
  count: 3
  mode: process        # "process" (workers in 1 container) or "pod" (separate containers)
  port_step: 1         # Port increment between replicas (e.g. 8080, 8081, 8082)
  hash: ip             # Upstream load-balancing algorithm

health_check:
  path: "/health"
  interval_secs: 5
  timeout_secs: 2
  retries: 3

restart_policy:
  policy: "on-failure"
  max_retries: 5
```

### Replica Modes

| Mode | Key | Resource Usage | Isolation | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Process Mode** | `process` | Very Low | Process-level | Runs `N` worker processes inside a single container and namespace. Workers listen on `port + (worker_idx * port_step)`. |
| **Pod Mode** | `pod` | Standard | Kernel-level | Spawns `N` independent container instances with isolated filesystems and namespaces. |

### Readiness Probe Gating & Instant Reloads

Aether decouples container startup from ingress traffic admission using `select_ready_replica_ports`:
- Only replicas whose health check reports `HEALTHY` are admitted into the active `aether-ingress` upstream pool (falling back to all configured replica ports only during initial bootstrap before the first replica reports ready).
- Whenever instances start, stop, scale, update, or swap static releases, `aether-daemon` notifies `aether-ingress` via `SIGHUP` for instant, zero-drop route/certificate reload (`systemctl reload aether-ingress`).

---

## Crash Root-Cause Diagnostics (`diagnose_exit_code`)

When a container or replica exits, Aether automatically inspects the exit status using `diagnose_exit_code` and displays both the numeric code and its root-cause summary in `aether ps`, `aether replicas`, and the TUI `Instances` detail pane:

| Exit Code | Signal / Category | Diagnostic Summary |
| :---: | :--- | :--- |
| `0` | Clean Exit | Clean exit (`EXITED (0)`) |
| `1` | Application Error | Unhandled application exception or general error (`EXIT 1`) |
| `126` | Execution Error | Command invoked cannot execute (permission denied or not executable) |
| `127` | Execution Error | Command or binary not found in container `$PATH` |
| `134` | `SIGABRT` (Signal 6) | Process aborted (`SIGABRT` — native assertion failure or panic) |
| `137` | `SIGKILL` (Signal 9) | Killed by kernel **OOM Killer** (exceeded `memory.max` cgroup limit) or forced `SIGKILL` |
| `139` | `SIGSEGV` (Signal 11) | **Segmentation Fault** (`SIGSEGV` — invalid memory access in native addon/runtime) |
| `143` | `SIGTERM` (Signal 15) | Graceful termination via `SIGTERM` |

---

## CLI & Interactive TUI Reference

### Interactive Terminal Interface (`aether`)

Launch the interactive 60fps TUI built on `webergency_stack_core::cli::tui`:

```bash
aether
```

#### Interactive TUI Keybindings & Features
- **Fuzzy Command Palette (`Ctrl+P` or `:`)**: Search and execute any instance or system command (start, stop, restart, scale, prune, toggle views) with live fuzzy filtering.
- **Context-Aware Help Modal (`?`)**: Opens a categorized keyboard shortcut reference modal (`HelpModalSpec`).
- **Hierarchical Process Tree (`t`)**: Toggles an interactive `TreeView` displaying the container namespace root and all child worker PIDs, ports, and memory usage.
- **Live Regex Log Filtering (`/`)**: Filters streaming container logs in real time using `LogViewer` and `RegexMatcher` with match highlighting.
- **Instance Inspector**: Displays per-replica health badges, uptime, CPU/memory gauges, and `diagnose_exit_code` crash explanations for stopped/failed instances.
- **Platform View (`7:Platform`)**: Press `7` (or pick from the Command Palette) to manage `Runtimes | Tasks | Jobs | Schedules | Usage` via sub-tabs `1`–`5` or `[`/`]`, with async refresh (`R`), runtime install (`i`), inline Doctor preflight (`d`), GC dry-run/run (`g`/`G`), task stop (`x`), job cancel/delete (`c`/`x`), and schedule pause/resume/trigger/delete (`p`/`t`/`x`).

### Instance Lifecycle & Crash Inspection

```bash
# List all instances with status, health, replica counts, and exit-code diagnostics
aether ps

# Start, stop, restart (zero-downtime blue-green), or remove an instance
aether start <id_or_name>
aether stop <id_or_name>
aether restart <id_or_name>
aether remove <id_or_name>
```

### Dynamic Scaling & Replica Inspection

```bash
# Scale to 4 replicas via zero-downtime blue-green rollout
aether scale <id_or_name> 4

# Scale and switch to pod isolation mode
aether scale <id_or_name> 3 --mode pod

# Inspect individual replica endpoints, ports, PIDs, and health
aether replicas <id_or_name>
```

### Per-Replica & Regex-Filtered Logs

```bash
# View last 50 lines from all replicas
aether logs <id_or_name> -n 50

# Stream live logs in real time via SSE
aether logs <id_or_name> -f

# Filter logs for a specific replica index
aether logs <id_or_name> --replica 0 -n 100

# Filter historical or live streaming logs with a regular expression
aether logs <id_or_name> --grep "ERROR|WARN|timeout"
aether logs <id_or_name> -f --grep "status=5[0-9]{2}"
```

### Egress Network Allowlisting & Activity Tracking

```bash
# View current allowlist
aether allow <id_or_name>

# Dynamically allow domains (with optional wildcards) and IP/CIDRs (with optional port ranges)
aether allow <id_or_name> google.com *.ramp.global:443 10.0.0.0/8:5432

# Disallow domains or subnets (add --restart for immediate blue-green connection flush)
aether disallow <id_or_name> google.com --restart

# Inspect or stream allowed/blocked outbound DNS & IP telemetry
aether egress <id_or_name> -f --blocked
```

### Isolation Runtimes (`oci`, `gvisor`, `krun`)

```bash
# Check availability of oci, gvisor (runsc), and krun (libkrun)
aether runtime status

# Explicitly install gvisor or krun (also auto-installed on first use when auto_install_isolation: true)
# Note: stock Ubuntu 26.04 lacks apt packages for crun-krun/libkrun — prefer gvisor on stock
# Ubuntu or non-KVM hosts, or install crun-krun/libkrun manually before installing krun.
aether runtime install gvisor
aether runtime install krun
```

### System Maintenance, Preflight Diagnostics & Encrypted Backups

```bash
# Run host and daemon preflight checks (falls back to local checks if daemon is unreachable; exits 1 on fail)
aether doctor
aether doctor --local --json

# Reclaim stale task containers, netns, nft tables, static temp dirs, and orphaned job logs
aether gc --dry-run
aether gc --json

# Clean up obsolete build caches, untagged images, and orphaned namespaces
aether prune

# Create and restore AES-256-GCM passphrase-encrypted instance backups
aether backup <id_or_name> --passphrase "your-passphrase"
aether restore /var/lib/aether/backups/<id>_backup.tar.gz --passphrase "your-passphrase"
```

### Native TLS Ingress (`aether-ingress`)

`aether-ingress` is the sole native edge proxy, running independently as `aether-ingress.service` on `:80`/`:443` (zero external Nginx or Certbot) with dynamic SNI, ACMEv2 (`http-01` & `dns-01` via `cloudflare`, `hetzner`, or `webhook`), custom PEM bundles, a built-in Root CA (`self_ca`), streaming static/hybrid serving, WebSocket tunneling, and L4 SNI TLS passthrough (for example, fronting sibling service **Atlas** on `127.0.0.1:7443`).

- **HTTP/1.1 Keep-Alive, RFC 9113 HTTP/2 Multiplexing & `SIGHUP` Instant Reload**:
  - **HTTP/1.1 client Keep-Alive**: Persistent connections with `60s` idle timeout and up to `1000` requests per connection.
  - **RFC 9113 HTTP/2 multiplexing**: Negotiated via ALPN `h2`, supporting up to `128` concurrent streams per connection, RFC 7541 HPACK header compression, and flow-controlled 16 KiB `DATA` frame streaming.
  - **`SIGHUP` & framed Unix-socket IPC (`control_socket`)**: `aether-daemon` and `aether-sandbox` push `Reload`, `ServiceState` (`Starting`/`Ready`/`Draining`/`Stopped`), `CertsChanged`, and `Status` queries over an owner-only (`0600`) 4-byte length-prefixed JSON Unix socket (`/run/aether/ingress.sock`, with automatic `SIGHUP` fallback). `aether-ingress` is always enabled (the obsolete `ingress.enabled` flag has been removed).
  - **Resilient upstream retries, failover & request holding**: Automatically fails over across healthy replicas with passive failure cooldowns, retries connect-phase failures for all methods (and early post-write resets for idempotent methods only), and holds requests during cold starts/rollouts up to `upstream_hold_timeout_secs` (capped at `upstream_max_held_requests`) — waking waiters in `<1ms` as soon as the service pushes `Ready` and failing fast with `503` on `Stopped`.
- **Streaming Static Serving & Hot-File RAM Cache**: Streams large files directly from disk in 64 KiB chunks (keeping them in the OS page cache), plus 64 KiB streaming for proxied upstream bodies, with `Accept-Ranges: bytes`, resume-from-offset (`Range: bytes=OFFSET-`, `bytes=START-END`, `bytes=-SUFFIX`), `If-Range` conditional resume (`ETag` or RFC 7231 IMF-fixdate `Last-Modified`), `416 Range Not Satisfiable` (`Content-Range: bytes */TOTAL`), strong `ETag` + `Last-Modified` + `304 Not Modified`, and configurable `Cache-Control` tiers (`cache_control_immutable`, `cache_control_html`, `cache_control_default`). Frequently requested small files are promoted into an in-memory `HotFileCache` (`static_cache_enabled: true`, `static_cache_max_bytes: 32 MiB`, `static_cache_max_file_bytes: 256 KiB`, `static_cache_min_hits: 2`) guarded by a 2-hit admission filter (bounded 8,192-key hit table with halving decay), strict LRU global byte budget, and `(mtime, size)` staleness validation.
- **Dynamic Compression (`zstd` / `br` / `gzip`)**: Compresses responses in the `1024` B–`10 MiB` range (`compression_enabled: true`, `compression_min_bytes: 1024`, `compression_max_bytes: 10 MiB`) for compressible MIME types (`text/*`, `application/javascript`, `application/json`, `application/xml`, `application/wasm`, `image/svg+xml`, `font/ttf`, `font/otf`, etc.) using pure-Rust `core` codecs including RFC 7932 Brotli (`br`). Honors `Accept-Encoding` quality weights with server tie-break priority `zstd` → `br` → `gzip`; pre-compressed sidecars (`.zst`/`.br`/`.gz`) take priority over dynamic compression; `Range` requests bypass compression; responses emit `Vary: Accept-Encoding` and encoding-scoped `ETag`s (`-zst`/`-br`/`-gz`). Known-length proxied responses are compressed when eligible, while SSE (`text/event-stream`), WebSocket (`101`), chunked/unknown-length, and binary responses stream untouched.
- **Hardened TLS 1.2 + TLS 1.3, Forward-Secret Resumption & Zero Tech-Leak Stripping**: Supports TLS 1.3 plus hardened TLS 1.2 (`tls_allow_v12: true`, disableable via `false` for TLS 1.3-only), client cipher preference by default (`tls_prefer_server_ciphers: false`), and forward-secret session resumption enabled by default (`tls_session_resumption: true`, `tls_session_cache_ttl_secs: 600` [validated `60..=7200`], `tls_session_cache_capacity: 4096` [validated `1..=65536`], `tls_session_tickets: false`). **TLS 1.3 (`psk_dhe_ke`)** uses ephemeral ECDHE on resume, a 1-hour auto-rotating 2-slot STEK key ring (zeroized on retirement), SNI-bound AAD (safe with multi-domain `ServerCertResolver`), and zero 0-RTT early data (replay-immune). **TLS 1.2** uses a stateful RFC 5246 server-side LRU Session-ID cache (`4096` entries, `10m` TTL) requiring RFC 7627 Extended Master Secret (EMS), SNI binding, volatile zeroization of `master_secret` on eviction/expiry/drop, and NO legacy RFC 5077 stateless tickets. TLS 1.3 uses AEAD-only ciphers (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`) and `X25519MLKEM768` / `X25519` / `secp256r1`. TLS 1.2 is locked strictly to the 6 ECDHE+AEAD suites (`ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`, `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-CHACHA20-POLY1305`, `ECDHE-RSA-CHACHA20-POLY1305`) with zero CBC/weak suites, RFC 5746 Renegotiation Info, and the RFC 8446 downgrade sentinel. Strips fingerprinting headers (`strip_server_headers: true`: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Runtime`, `X-Generator`, `X-Drupal-Cache`, `X-Envoy-Upstream-Service-Time`, `Via`) on every proxied, static, redirect, and error response.
- **Security Headers `always`, Auto-CSP & Auto-CSRF**: Applies `Strict-Transport-Security` (`max-age=31536000; includeSubDomains; preload` on TLS), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, opt-in `X-Frame-Options` / `COOP` / `CORP`, and validated `extra_headers` on static (`200`/`206`/`304`), proxied (`2xx`–`5xx`), and error responses. Auto-generates `Content-Security-Policy` from each instance's `domains` + `allowedDomains` (overridable via raw `csp` or structured `csp_directives`) and provides opt-in CSRF protection (`csrf_protection`, `auto_csrf`, `csrf_trusted_origins`, `csrf_exempt_paths`, Bearer-without-Cookie exemption, `Sec-Fetch-Site: cross-site`, and `Origin`/`Referer` verification).

```bash
# Inspect redacted ingress config, routes, and X.509 certificate summaries (GET /api/ingress/status)
aether ingress status
aether ingress status --json

# Add/update an L7 HTTP route (POST /api/ingress/routes)
aether ingress route add atlas.example.com http://127.0.0.1:7443 --cert-mode acme

# Add/update an L4 SNI TLS passthrough route for Atlas
aether ingress route add atlas.example.com tcp://127.0.0.1:7443 --tls-passthrough

# Optional hybrid/static & upstream flags
aether ingress route add app.example.com https://127.0.0.1:8443 --static-root /var/www/app --insecure-upstream --no-websocket --json

# Remove a route (DELETE /api/ingress/routes/:host)
aether ingress route remove atlas.example.com

# Print the built-in Root CA PEM (GET /api/ingress/ca)
aether ingress ca-cert
```

---

## License

Apache-2.0 or MIT. See LICENSE for details.
