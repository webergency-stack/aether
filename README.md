# Aether

High-performance, zero-external-dependency container sandboxing and orchestration engine written in Rust on top of `webergency-stack-core`.

Aether provides zero-downtime blue-green deployments, kernel-level network isolation, strict egress DNS filtering with atomic `nftables` transactions, dynamic multi-replica scaling, readiness probe traffic gating, crash root-cause diagnostics, and instant Nginx reverse-proxy failover.

---

## Key Features

- **Zero External `crates.io` Dependencies**: All 5 workspace crates (`aether-common`, `aether-daemon`, `aether-sandbox`, `aether-bundler`, `aether-cli`) are built 100% on `webergency-stack-core` (`HttpServer`, `HttpClient`, `cli::CliApp`, `cli::tui`, `security`, `storage`, `sys`).
- **Zero-Downtime Blue-Green Deployments**: Atomic cutovers with candidate readiness verification; old containers are only terminated once the new generation passes health checks.
- **Multi-Replica Scaling**: Run up to 32 worker processes (`mode: process`) or isolated container pods (`mode: pod`) per instance with automatic port assignment and load balancing.
- **Nginx Instant Upstream Failover & Readiness Gating**:
  - Only replicas passing readiness checks (`select_ready_replica_ports`) are admitted into the active Nginx upstream pool (with automatic fallback to all configured ports if no replica is ready yet).
  - In-flight requests automatically retry alternate healthy replicas within milliseconds via `proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;`, `proxy_next_upstream_tries 2;`, and `proxy_next_upstream_timeout 500ms;`.
- **Crash Root-Cause Diagnostics (`diagnose_exit_code`)**: Automatically translates raw container/worker exit codes into actionable root-cause classifications (`137` OOM Killed / `SIGKILL`, `139` Segmentation Fault / `SIGSEGV`, `134` Abort / `SIGABRT`, `143` Graceful `SIGTERM`, `126` Permission Denied, `127` Command Not Found, `1` Unhandled Application Exception, `0` Clean Exit) surfaced in `aether ps`, `aether replicas`, and the TUI `Instances` inspector.
- **Atomic `nftables` & Batched Netlink Networking**: Replaces shell-by-shell firewall invocations with single-transaction `nft -f -` atomic table replacement, batched DNS IP set updates, and batched `ip -batch` veth/namespace setup.
- **Strict Egress DNS Sandboxing**: Custom local DNS proxy filters queries against wildcard domain whitelists (e.g. `*.ramp.global`) and port ranges, dynamically updating kernel `nftables` sets while logging every allowed/blocked attempt to `egress.log`.
- **Interactive 60fps TUI & Declarative CLI**: Built on `webergency_stack_core::cli::tui` with a Fuzzy Command Palette (`Ctrl+P` / `:`), Help Modal (`?`), Hierarchical Process Tree (`t` via `TreeView`), and Live Regex Log Filtering (`/` in TUI and `aether logs --grep <REGEX>`).

---

## Architecture Overview

```
                        ┌───────────────────────────────┐
                        │      Incoming HTTP/S Traffic  │
                        └───────────────┬───────────────┘
                                        │
                                        ▼
                        ┌───────────────────────────────┐
                        │      Nginx Reverse Proxy      │
                        │ (Readiness-Gated & 500ms Retry│
                        │  tries=2 on 502/503/504/err)  │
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

The Aether platform consists of five zero-dependency Rust crates:

| Component | Binary | Built On (`webergency-stack-core`) | Description |
| :--- | :--- | :--- | :--- |
| **`aether-common`** | *(lib)* | `codec`, `obs`, `security` | Shared manifest schemas, replica descriptors, and `diagnose_exit_code` crash analyzer. |
| **`aether-daemon`** | `aether-daemon` | `net::http::HttpServer`, `rt`, `sys`, `storage`, `security` | Systemd backend daemon managing namespaces, batched veth/nftables rules, readiness-gated Nginx upstreams, health checks, and the REST/SSE API (`127.0.0.1:8585`). |
| **`aether-sandbox`** | `aether-sandbox` | `net`, `rt`, `sys`, `codec` | In-namespace supervisor running the intercepting DNS whitelist proxy, atomic `nft -f -` packet filter, and multi-worker process supervisor. |
| **`aether-cli`** | `aether` | `cli::CliApp`, `cli::tui`, `net::http::HttpClient` | Interactive 60fps POSIX `termios` TUI (`UiCanvas`, `CommandPalette`, `TreeView`, `LogViewer`) and scriptable CLI. |
| **`aether-bundler`** | `aether-bundler` | `cli::CliApp`, `codec`, `storage` | Packaging CLI that detects Node.js/Bun/Deno runtimes, generates Dockerfiles and `pod.json` manifests, and builds container images. |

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

### Readiness Probe Gating & Instant Nginx Upstream Failover

Aether de-couples container startup from Nginx traffic admission using `select_ready_replica_ports`:
- Only replicas whose health check reports `HEALTHY` are written into the active Nginx `upstream` block (falling back to all configured replica ports only during initial bootstrap before the first replica reports ready).
- Multi-replica upstreams are configured for sub-second failover:

```nginx
upstream aether_inst_1 {
    ip_hash;
    server 10.200.1.2:8080 max_fails=2 fail_timeout=5s;
    server 10.200.1.2:8081 max_fails=2 fail_timeout=5s;
    server 10.200.1.2:8082 max_fails=2 fail_timeout=5s;
}

location / {
    proxy_pass http://aether_inst_1;
    proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;
    proxy_next_upstream_tries 2;
    proxy_next_upstream_timeout 500ms;
}
```

If a replica terminates mid-request or returns `502`/`503`/`504`, Nginx immediately retries a healthy peer within `500ms` (`tries=2`), ensuring zero client-perceived dropped requests.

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

Launch the interactive 60fps dashboard built on `webergency_stack_core::cli::tui`:

```bash
aether
```

#### Interactive TUI Keybindings & Features
- **Fuzzy Command Palette (`Ctrl+P` or `:`)**: Search and execute any instance or system command (start, stop, restart, scale, prune, toggle views) with live fuzzy filtering.
- **Context-Aware Help Modal (`?`)**: Opens a categorized keyboard shortcut reference modal (`HelpModalSpec`).
- **Hierarchical Process Tree (`t`)**: Toggles an interactive `TreeView` displaying the container namespace root and all child worker PIDs, ports, and memory usage.
- **Live Regex Log Filtering (`/`)**: Filters streaming container logs in real time using `LogViewer` and `RegexMatcher` with match highlighting.
- **Instance Inspector**: Displays per-replica health badges, uptime, CPU/memory gauges, and `diagnose_exit_code` crash explanations for stopped/failed instances.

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

### System Maintenance & Encrypted Backups

```bash
# Clean up obsolete build caches, untagged images, and orphaned namespaces
aether prune

# Create and restore AES-256-GCM passphrase-encrypted instance backups
aether backup <id_or_name> --passphrase "your-passphrase"
aether restore /var/lib/aether/backups/<id>_backup.tar.gz --passphrase "your-passphrase"
```

---

## License

Apache-2.0 or MIT. See LICENSE for details.
