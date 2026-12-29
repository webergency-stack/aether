# Aether — Usage Guide

This guide walks you through building, configuring, and running the components of the Aether container sandboxing and orchestration environment.

---

## Prerequisites

Before starting, ensure you have the following installed on your host system:
1. **Rust Toolchain**: `cargo`, `rustc` (for compiling the Daemon, Sandbox, CLI, and Bundler).
2. **Podman** (preferred) or **Docker** (for compiling container images).
3. **Curl, Git, Tar, and Unzip** (on the host system, used by the Bundler to download remote sources).
4. **Built-in `aether-ingress`** (included in the workspace — zero external Nginx or Certbot required; terminates TLS on `:80`/`:443` while `aether-daemon` binds `http://127.0.0.1:8585`).

Aether is controlled exclusively via **TUI + CLI + REST API** (plus MCP stdio server). There is no web dashboard.

---

## 1. Compiling & Installing

Build the Rust workspace from `aether/`:

```bash
cargo build --release
```

### Canonical Install Layout

Install the compiled binaries into `/usr/local/lib/aether/` and symlink the CLI into `/usr/local/bin/aether`:

```bash
sudo install -d /usr/local/lib/aether
sudo install -m 0755 target/release/aether-daemon  /usr/local/lib/aether/aether-daemon
sudo install -m 0755 target/release/aether-sandbox /usr/local/lib/aether/aether-sandbox
sudo install -m 0755 target/release/aether-cli     /usr/local/lib/aether/aether-cli
sudo install -m 0755 target/release/aether-bundler /usr/local/lib/aether/aether-bundler
sudo install -m 0755 target/release/aether-ingress /usr/local/lib/aether/aether-ingress
sudo ln -sfn /usr/local/lib/aether/aether-cli /usr/local/bin/aether
```

When running under systemd, configure `aether-daemon.service` with `KillMode=process` so restarting the daemon never terminates running container or sandbox worker processes. Run `aether-ingress.service` independently of `aether-daemon.service` (enabled by default; includes `ExecReload=/bin/kill -HUP $MAINPID`) as the sole `:80`/`:443` edge proxy — zero external Nginx or Certbot needed.

### Isolation Runtimes (`oci`, `gvisor`, `krun`)

Aether supports `oci` (default), `gvisor`, and `krun`. Inspect or install optional isolation runtimes with:

```bash
aether runtime status
aether runtime install gvisor
aether runtime install krun
```

When `auto_install_isolation: true` is set in `/etc/aether/aether.yml` (under `task_policy`), Aether automatically installs `gvisor` or `krun` on first use.

> **Ubuntu 26.04 note for `krun`:** Stock Ubuntu 26.04 does not include apt packages for `crun-krun` or `libkrun`. Use `gvisor` on stock Ubuntu or non-KVM hosts, or install `crun-krun`/`libkrun` manually from a PPA/source build before running `sudo aether runtime install krun`.

---

## 2. Launching the System

Follow these steps to run the complete environment:

### Step 1: Start the Daemon & Ingress
The daemon controls routing tables, namespaces, concurrent async jobs (`job_worker_concurrency`, default `4`), and exposes the HTTP controller API on `http://127.0.0.1:8585` (TLS terminates exclusively in the built-in `aether-ingress.service` on `:80`/`:443`).
```bash
# Note: Because the daemon configures veth link interfaces and nftables,
# it runs as root under systemd (aether-daemon.service, KillMode=process).
sudo /usr/local/lib/aether/aether-daemon
```

### Step 2: Bundle a Pod Application
Use the `aether-bundler` executable (source at `crates/aether-bundler`, built to `target/release/aether-bundler`) to build a pod from `aether/`. The source can be local or remote:

```bash
# Run from aether/ after `cargo build --release`

# Option A: Bundle a local directory
./target/release/aether-bundler sandbox/packages/hello-world --overwrite

# Option B: Bundle a remote Git repository
./target/release/aether-bundler https://github.com/expressjs/express.git

# Option C: Bundle a remote NPM package name
./target/release/aether-bundler express --keep-tmp
```

#### Bundler Arguments & Flags:
*   `[positional path/url]` (First argument, defaults to `.`): The local directory path, Git repository URL, Zip/Tarball HTTP URL, or NPM registry package name.
*   `--overwrite`: Overwrites any pre-existing `Dockerfile` in the builds output folder.
*   `--keep-tmp`: Retains the temporary download folder in `/tmp/aether-build-...` instead of deleting it on exit (useful for debugging generated config files).
*   `--no-build`: Bypasses compiling the container image locally. Used when you only want to generate config files or package/upload bundles.
*   `--upload <target>`: Compresses the builds directory to `.tar.gz` and uploads it to the configured target in `.aether`.
*   `--export-image`: Runs `podman save` / `docker save` to export the image tarball and packages it inside the upload bundle.

---

## 3. Configuration Files (`.aether` & `/etc/aether/aether.yml`)

**Schema convention:** YAML configuration files use **`snake_case`**, while the REST JSON API uses **`camelCase`**. Key daemon settings under `task_policy` in `/etc/aether/aether.yml` include:

```yaml
task_isolation: oci            # Default isolation runtime: oci | gvisor | krun
task_policy:
  auto_install_isolation: true # Auto-install gvisor/krun on first use
  job_worker_concurrency: 4    # Concurrent async job workers (10s graceful drain on shutdown)
ingress:
  http_bind: "0.0.0.0:80"      # Always enabled as the sole native edge proxy (aether-ingress.service)
  https_bind: "0.0.0.0:443"
  control_socket: "/run/aether/ingress.sock" # Framed 4-byte len-prefixed JSON IPC (0600, SIGHUP fallback)
  upstream_connect_timeout_ms: 3000
  upstream_retry_attempts: 3
  upstream_retry_backoff_ms: 50
  upstream_hold_timeout_secs: 15 # Hold requests during cold start/rollout & wake instantly on Ready
  upstream_max_held_requests: 512
  cert_mode: auto              # auto | acme | custom | self_ca
  acme_challenge: http-01      # http-01 | dns-01
  acme_dns_provider: cloudflare # cloudflare | hetzner | webhook (for dns-01)
  cert_storage_dir: "/var/lib/aether/certs"
  hsts_max_age: 31536000
  security:
    hsts_max_age: 31536000
    hsts_include_subdomains: true
    hsts_preload: true
    x_content_type_options: "nosniff"
    referrer_policy: "strict-origin-when-cross-origin"
    permissions_policy: "geolocation=(), microphone=(), camera=(), payment=()"
    # Optional opt-in headers (set null on defaulted headers to disable):
    # x_frame_options: "SAMEORIGIN"
    # cross_origin_opener_policy: "same-origin"
    # cross_origin_resource_policy: "same-site"
    strip_server_headers: true # Strips Server, X-Powered-By, X-AspNet-Version, X-Runtime, X-Generator, Via, etc.
    tls_session_tickets: false     # Keep legacy TLS 1.2 RFC 5077 stateless tickets strictly off
    tls_session_resumption: true   # TLS 1.3 rotating-STEK psk_dhe_ke (no 0-RTT) + TLS 1.2 stateful EMS Session-ID cache
    tls_session_cache_ttl_secs: 600 # 10m TTL (validated 60..=7200 when tls_session_resumption is true)
    tls_session_cache_capacity: 4096 # Max LRU entries (validated 1..=65536 when tls_session_resumption is true)
    tls_allow_v12: true        # TLS 1.2 (6 ECDHE+AEAD suites only) + TLS 1.3; false = TLS 1.3 only
    tls_prefer_server_ciphers: false # Honor client cipher order (ssl_prefer_server_ciphers off)
    compression_enabled: true  # Dynamic zstd/gzip compression (1 KiB–10 MiB)
    compression_min_bytes: 1024
    compression_max_bytes: 10485760
    static_cache_enabled: true # Hot-file RAM cache (2-hit admission, LRU budget, mtime+size check)
    static_cache_max_bytes: 33554432
    static_cache_max_file_bytes: 262144
    static_cache_min_hits: 2
    auto_csp: true             # Synthesizes CSP from each instance's domains + allowedDomains
    # csp: "default-src 'self'; object-src 'none'; base-uri 'self'"  # Raw override (wins verbatim)
    # csp_directives:          # Structured per-directive overrides (example matching Ramp Global):
    #   connect_src: ["*.ramp.global", "*.sentry.io", "*.amazonaws.com", "*.mapbox.com"]
    #   font_src: ["'self'", "data:", "https://fonts.gstatic.com"]
    #   img_src: ["'self'", "data:", "blob:", "https://*.amazonaws.com", "https://*.mapbox.com"]
    #   media_src: ["'self'", "blob:", "https://*.amazonaws.com"]
    #   worker_src: ["'self'", "blob:"]
    #   frame_src: ["'self'", "https://www.youtube-nocookie.com", "https://view.officeapps.live.com", "https://*.amazonaws.com"]
    #   script_src: ["'self'", "'unsafe-inline'", "*.ramp.global"]
    #   style_src: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"]
    #   object_src: ["'none'"]
    #   base_uri: ["'self'"]
    #   form_action: ["'self'", "*.ramp.global"]
    #   frame_ancestors: ["'self'"]
    csrf_protection: false     # Enable Sec-Fetch-Site + Origin/Referer checks on POST/PUT/PATCH/DELETE
    auto_csrf: true            # Derive https://<domain> trusted origins from instance domains
    csrf_trusted_origins: []   # Extra exact or wildcard origins (e.g. "https://*.ramp.global")
    csrf_exempt_paths: []      # Exact or trailing-* prefix paths exempt from CSRF checks
    # extra_headers: {}        # Custom headers (CR/LF/NUL rejected; RFC 9110 header names enforced)
    cache_control_immutable: "public, max-age=31536000, immutable"
    cache_control_html: "no-cache, must-revalidate"
    cache_control_default: "public, max-age=3600"
  routes:
    - host: "atlas.example.com"
      upstream: "http://127.0.0.1:7443"
    - host: "atlas-tls.example.com"
      upstream: "tcp://127.0.0.1:7443"
      tls_passthrough: true
```

#### `aether-ingress` HTTP/2, Keep-Alive, Reload, Streaming Static Serving & Hardening Notes
- **HTTP/1.1 Keep-Alive, RFC 9113 HTTP/2 & `SIGHUP` Instant Reload**: Persistent **HTTP/1.1 client Keep-Alive** (`60s` idle timeout, `1000` req/conn), **RFC 9113 HTTP/2 multiplexing** (ALPN `h2`, `128` concurrent streams, RFC 7541 HPACK, flow-controlled 16 KiB `DATA` streaming), and instant **`SIGHUP` reload** (`systemctl reload aether-ingress` or automatic daemon notification when instances/routes/certs change) with zero dropped connections.
- **Hot-file RAM cache (`HotFileCache`)**: Controlled by `static_cache_enabled: true`, `static_cache_max_bytes: 33554432` (32 MiB), `static_cache_max_file_bytes: 262144` (256 KiB), and `static_cache_min_hits: 2`. Uses a 2-hit admission filter backed by a bounded **8,192-key hit table with halving decay** (when full, all counters halve and zeros drop), a strict LRU global byte budget, and `(mtime, size)` staleness validation on every lookup. Files larger than `static_cache_max_file_bytes` stay in the OS page cache and stream from disk in 64 KiB chunks.
- **Disk streaming & byte-range resume**: Static assets (and proxied upstream response bodies) stream in **64 KiB chunks** without buffering full payloads in RAM. Static responses always include `Accept-Ranges: bytes`, support `Range: bytes=OFFSET-`, `bytes=START-END`, and `bytes=-SUFFIX`, honor `If-Range` conditional resume (matching strong `ETag` or RFC 7231 IMF-fixdate `Last-Modified`; mismatch returns full `200 OK`), and return `416 Range Not Satisfiable` with `Content-Range: bytes */TOTAL` for invalid ranges.
- **Conditional caching, pre-compressed sidecars & dynamic compression**: Strong `ETag` and `Last-Modified` enable `304 Not Modified` via `If-None-Match` and `If-Modified-Since`. Serving priority for non-`Range` requests is: (1) `HotFileCache`, (2) pre-compressed `.zst`/`.br`/`.gz` sidecars inside `static_root` (`zstd` → `br` → `gzip`), (3) dynamic `zstd` / `br` (Brotli, RFC 7932) / `gzip` compression (`compression_enabled: true`, `compression_min_bytes: 1024`, `compression_max_bytes: 10 MiB`, `q=` weights respected with tie-break `zstd` → `br` → `gzip`) for compressible MIME types (`text/*`, `application/javascript`, `application/json`, `application/xml`, `application/wasm`, `image/svg+xml`, `font/ttf`, `font/otf`, etc., only when smaller than raw), and (4) raw file from cache or 64 KiB disk stream. Compressed responses carry `Vary: Accept-Encoding` and encoding-scoped `ETag`s (`-zst`/`-br`/`-gz`); `Range` requests bypass compression to preserve exact byte offsets. Proxied upstream responses with known `Content-Length` in range and compressible MIME types are compressed dynamically, while SSE (`text/event-stream`), WebSocket (`101`), chunked/unknown-length, `HEAD`, `204`/`304`/`1xx`, already-encoded, and binary responses stream untouched. Cache lifetimes use `cache_control_immutable` (hashed assets under `/assets/`, `/_nuxt/`, `/_next/static/`), `cache_control_html` (`.html` / SPA fallback), and `cache_control_default` (other assets).
- **Hardened TLS 1.2 + TLS 1.3 & Forward-Secret Session Resumption**: Keeps `tls_allow_v12: true` (set `false` for TLS 1.3-only), `tls_prefer_server_ciphers: false`, `tls_session_tickets: false` (legacy TLS 1.2 RFC 5077 stateless tickets stay strictly off), `tls_session_resumption: true` (disableable via `false`), `tls_session_cache_ttl_secs: 600` (10m, validated `60..=7200`), and `tls_session_cache_capacity: 4096` (validated `1..=65536`). **TLS 1.3 (`psk_dhe_ke`)** performs forward-secret ephemeral ECDHE on resume with a 1-hour auto-rotating STEK (2-slot key ring, zeroized on retirement), SNI-bound AAD (safe with multi-domain `ServerCertResolver`), and zero 0-RTT early data (replay-immune). **TLS 1.2** uses a stateful RFC 5246 server-side LRU Session-ID cache (`4096` entries, `10m` TTL) requiring RFC 7627 Extended Master Secret (EMS), SNI binding, volatile zeroization of `master_secret` on eviction/expiry/drop, and NO legacy RFC 5077 stateless tickets. TLS 1.3 enforces AEAD-only ciphers and `X25519MLKEM768` / `X25519` / `secp256r1` key exchange. TLS 1.2 allows only the 6 ECDHE+AEAD suites (`ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`, `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-CHACHA20-POLY1305`, `ECDHE-RSA-CHACHA20-POLY1305`) with zero CBC/weak suites, RFC 5746 Renegotiation Info, and the RFC 8446 downgrade sentinel.
- **Security headers `always` & overrides**: Configured headers (HSTS on TLS, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, opt-in `X-Frame-Options`/`COOP`/`CORP`, `Content-Security-Policy`, and `extra_headers`) are applied to static (`200`/`206`/`304`), proxied (`2xx`–`5xx`), and ingress error (`403`/`404`/`413`/`416`/`429`/`502`/`503`) responses, deduplicating any upstream copies. Per-route (`ingress.routes[].security`) and per-instance (`container.ingress.security`) blocks override the global `ingress.security` policy; JSON APIs use `camelCase` (`securityHeaders` / `security`, `cspDirectives`, etc.) with dual-case `FromJson` accepting explicit `null` to disable defaulted headers.
- **Auto-CSP & Auto-CSRF**: With `auto_csp: true`, Aether builds `default-src`, `connect-src` (including `wss:` and `allowedDomains`), `font-src`, `img-src`, `object-src 'none'`, `base-uri 'self'`, and `form-action` from each instance's normalized `domains` and `allowedDomains` (stripping scheme/path/port, preserving bracketed IPv6 and `*.domain` wildcards, skipping bare `*`). When `csrf_protection: true`, state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) exempt `csrf_exempt_paths` and stateless `Authorization: Bearer ...` requests (no `Cookie:` header), reject `Sec-Fetch-Site: cross-site`, and validate `Origin` (or `Referer` origin fallback) against auto-derived `https://<domain>` and `csrf_trusted_origins`, returning `403 Forbidden` on failure.

You can also place an extensionless `.aether` file containing YAML or JSON in your project root, parent workspace directory, or home directory (`~/.aether`).

The `.aether` config supports registry scope credentials and remote storage targets:

```yaml
# Example `.aether` configuration (YAML syntax)
npmrc:
  # Fallback registry credentials
  default:
    registry: "https://registry.npmjs.org/"
    token: "default_npm_token"
  # Organization/scope specific credentials
  "@my-org":
    registry: "https://npm.pkg.github.com/"
    token: "gh_org_token"

storage:
  # S3 compatible bucket (Wasabi, AWS, Hetzner, etc.)
  my-s3:
    type: "s3"
    endpoint: "https://s3.eu-central-1.wasabisys.com"
    bucket: "aether-pods"
    region: "eu-central-1"
    access_key_id: "access_key"
    secret_access_key: "secret_key"

  # HTTP PUT upload with Authorization header
  my-http:
    type: "http"
    url: "https://api.example.com/upload"
    method: "PUT"
    headers:
      Authorization: "Bearer api_key_123"
```

---

## 4. Monitoring & Managing Pods

Once the daemon is running and pods are built, manage them via **TUI + CLI + REST API** (plus `aether mcp`):

### Option A: Interactive 60fps TUI
Start the POSIX `termios` terminal interface to inspect active processes, log tails, socket connections, and the **`7:Platform`** view (`Runtimes | Tasks | Jobs | Schedules | Usage` — switch tabs with `1`–`5` or `[`/`]`, run Doctor with `d`, GC dry-run/apply with `g`/`G`, and manage tasks/jobs/schedules asynchronously):
```bash
aether
```

### Option B: CLI & REST API / MCP
Script any operation against `http://127.0.0.1:8585` using `aether` subcommands (`aether ps`, `aether logs`, `aether job submit`, `aether schedule create --timezone <tz>`, `aether runtime status`, `aether doctor [--local] [--json]`, `aether gc [--dry-run] [--json]`, `aether ingress status`, `aether ingress route add/remove`, `aether ingress ca-cert`, etc.), direct REST calls with a Bearer token (`GET /api/doctor`, `POST /api/gc`, `GET /api/ingress/status`, `POST /api/ingress/routes`, `DELETE /api/ingress/routes/:host`, `GET /api/ingress/ca`, etc.), or the stdio MCP server (`aether mcp`). Cron schedules default to **UTC** and support IANA timezones (TZif/POSIX, DST-safe) plus fixed offsets via `--timezone` / `--tz`; job webhooks use single-lookup pinned-IP delivery with zero redirects.

```bash
# Manage native TLS ingress (supports L7 HTTP/HTTPS and L4 SNI TLS passthrough for Atlas on 127.0.0.1:7443)
aether ingress status [--json]
aether ingress route add atlas.example.com http://127.0.0.1:7443 [--cert-mode auto|acme|custom|self_ca] [--static-root <dir>] [--insecure-upstream] [--no-websocket] [--json]
aether ingress route add atlas.example.com tcp://127.0.0.1:7443 --tls-passthrough
aether ingress route remove atlas.example.com [--json]
aether ingress ca-cert
```

---

## 5. Egress Allowlisting & Network Security

Aether enforces a zero-trust network sandbox. Outbound requests are blocked at both the DNS and Linux kernel packet filtering (`nftables`) layers by default.

### Inspecting Current Allowlist
```bash
aether allowlist <id_or_name>
```
Displays a table of allowed domains and IP/CIDR subnets:
```
Instance Allowlist (Egress): pod-test

  Allowed Domains:
    • *.ramp.global
    • google.com

  Allowed IPs & CIDR Subnets:
    • 123.232.22.21
    • 10.0.0.0/8
```

### Authorizing Destinations (`aether allow`)
Pass any mix of domains, wildcard patterns, individual IP addresses, or CIDR subnets, with optional port numbers, comma-separated lists, and ranges:
```bash
aether allow <id_or_name> google.com *.ramp.global:443 123.232.22.21:8000-8080 api.example.com:80,443,8000-8080 10.0.0.0/8:5432
```
- **Optional Port Numbers & Ranges**: Suffix any domain or IP with `:port`, `:start-end`, or comma-separated lists (e.g. `domain:80,443,8000-8080`). Traffic is restricted to those destination ports; entries without ports permit all ports (`1–65535`).
- **Live Hot-Reload**: Automatically detected by `aether-sandbox` on the next DNS request without restarting your containers.
- **Strict Subdomain Matching**: Bare domains like `google.com` match that exact domain only. To authorize all subdomains, explicitly use wildcard notation such as `*.google.com`.
- **Dynamic Kernel Insertion**: Newly resolved IPs for whitelisted domains are added to the container's `nftables` sets in $O(1)$ time.

### Revoking Destinations (`aether disallow` / `aether deny`)
```bash
# Standard revocation
aether disallow <id_or_name> google.com 123.232.22.21

# Revocation with instant zero-downtime blue-green restart
aether disallow <id_or_name> google.com --restart
```
- **IP / CIDR Revocation**: Directly deleted from the kernel `nftables` set in real time.
- **Domain Revocation**: Immediately rejected at the DNS interception proxy.
- **When to Use `--restart`**: If the application already established persistent HTTP Keep-Alive connection pools, WebSockets, or gRPC streams to a previously allowed domain, passing `--restart` spins up a pristine candidate container with an empty firewall table, cleanly severing all established connections with zero downtime to incoming traffic.

### Monitoring Egress Network Activity (`aether egress` & `egress.log`)

Aether writes all outbound connection attempts to `/var/lib/aether/instances/<id>/egress.log` in real time, recording exact timestamps, destination targets, protocols, and allow/block decisions:

```bash
# View recent egress events (last 50 lines)
aether egress <id_or_name>

# Stream live network activity in real time
aether egress <id_or_name> -f

# Filter for blocked attempts only (useful to diagnose denied endpoints)
aether egress <id_or_name> --blocked

# Filter for allowed attempts only
aether egress <id_or_name> --allowed

# Filter by DNS domain lookups or direct IP connections
aether egress <id_or_name> --dns
aether egress <id_or_name> --ip

# Show raw unformatted log lines
aether egress <id_or_name> --raw
```

