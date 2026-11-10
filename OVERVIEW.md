# Aether — Containerized Pod Sandboxing & Orchestration

**Aether** is a lightweight, zero-external-dependency application container sandboxing and orchestration platform built 100% on `webergency-stack-core`. It enables operators to bundle, run, scale, and monitor applications (called **Pods**) written in JavaScript/TypeScript runtimes (**Node.js**, **Bun**, or **Deno**) or arbitrary container images within isolated, kernel-hardened sandboxes.

Aether specializes in **strict egress network filtering**, **multi-replica zero-downtime orchestration**, and **real-time observability**, combining Linux network namespacing, `cgroups v2`, atomic `nftables` firewall transactions, and an intercepting DNS whitelist proxy.

---

## Architecture & Core Components

The repository is structured as a zero-dependency Rust workspace (`aether-common`, `aether-daemon`, `aether-sandbox`, `aether-bundler`, `aether-cli`) alongside an optional web dashboard:

```
aether/
├── aether-common/       # Shared domain models, exit-code diagnostics & configuration schemas
├── aether-daemon/       # System orchestration daemon & HTTP/SSE control API (127.0.0.1:8585)
├── aether-sandbox/      # Per-namespace runner, intercepting DNS proxy & atomic nftables enforcer
├── aether-bundler/      # Packaging CLI that detects runtimes, generates Dockerfiles & builds images
├── aether-cli/          # Declarative CLI & 60fps POSIX termios TUI built on webergency-stack-core
├── aether-dashboard/    # Preact + Vite + TS web monitoring dashboard
└── sandbox/             # Workspace for sandbox test packages & builds
```

### 1. [`aether-daemon`](aether-daemon) (Rust — Zero External Deps)
The core controller runs as a system daemon built entirely on `webergency-stack-core`:
*   **Orchestration & Sandboxing**: Spins up pods using **Podman** containers inside dedicated **Linux Network Namespaces** (`aether_ns_<id>`) and `cgroups v2` slices. Configures virtual ethernet pairs (`veth_host_` and `veth_sandbox_`) and routing tables using batched kernel Netlink / `ip -batch` operations.
*   **Daemon Control API**: Exposes an HTTP/1.1 & streaming Server-Sent Events (SSE) API on `127.0.0.1:8585` powered by `webergency_stack_core::net::http::HttpServer`, secured with Ed25519 canonical request verification (`RequestVerifier`) and AES-256-GCM envelope secret storage (`SecretVault`).
*   **Readiness Probe Gating & Nginx Instant Failover**: Probes each replica's health endpoint asynchronously, filters upstream pools via `select_ready_replica_ports` so only ready replicas receive traffic (with graceful fallback if all replicas are still warming up), and configures Nginx with instant sub-second failover (`proxy_next_upstream error timeout invalid_header http_502 http_503 http_504`, `proxy_next_upstream_tries 2`, `proxy_next_upstream_timeout 500ms`).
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
A unified CLI and 60fps Terminal User Interface built 100% on `webergency_stack_core::cli::{CliApp, tui}` (zero `crossterm` or third-party TUI dependencies). It communicates with `aether-daemon` (`127.0.0.1:8585`) to provide:
*   **Interactive TUI (`aether`)**:
    *   Real-time host & per-instance CPU/memory sparklines, replica health badges, and crash root-cause diagnostics (`diagnose_exit_code`) in the `Instances` inspector.
    *   **Fuzzy Command Palette (`Ctrl+P` or `:`)** for instant keyboard-driven execution of lifecycle, scaling, and maintenance actions.
    *   **Context-Aware Help Modal (`?`)** documenting all TUI keybindings.
    *   **Hierarchical Process Tree (`t`)** rendered with `cli::tui::TreeView` (`├─`, `└─`) inspecting container namespaces and child worker PIDs.
    *   **Live Regex Log Filtering (`/` in TUI, `aether logs --grep <REGEX>` in CLI)** powered by `LogViewer` and `RegexMatcher`.
*   **Scriptable CLI**: Full lifecycle management (`ps`, `start`, `stop`, `restart`, `scale`, `replicas`, `logs`, `allow`, `disallow`, `egress`, `backup`, `restore`, `prune`) with `--json` and `--yaml` output modes.

### 5. [`aether-dashboard`](aether-dashboard) (Preact + Vite + TypeScript)
A real-time Web GUI dashboard for browser-based administrative monitoring of host sparklines, container processes, socket transitions, and logs.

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
