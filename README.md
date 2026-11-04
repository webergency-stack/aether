# Aether

High-performance, lightweight container sandboxing and orchestration engine written in Rust.

Aether provides zero-downtime deployments, kernel-level network isolation, strict egress DNS filtering, dynamic multi-replica scaling, and transparent reverse-proxy failover for modern web services.

---

## Key Features

- **Zero-Downtime Blue-Green Deployments**: Atomic cutovers with candidate health verification; old containers are only terminated once the new generation responds healthy.
- **Multi-Replica Scaling**: Run up to 32 worker processes or container pods per instance with automatic port assignment and load balancing.
- **Dual Replica Modes**:
  - **Process Mode (`mode: process`)**: Super lightweight; runs multiple worker processes inside a single hardened namespace sharing memory and network boundaries.
  - **Pod Mode (`mode: pod`)**: Strict isolation; runs independent container pods per replica with dedicated namespace sandboxes.
- **Consistent Hash Routing**: Balance traffic with Nginx using `ip_hash`, consistent hashing on custom HTTP headers (`header:<Name>`), cookies (`cookie:<Name>`), request URIs (`uri`), or standard round-robin.
- **Two-Tier Failover & Upstream Retries**: In-flight requests automatically retry alternate healthy replicas upon network timeout, 502, 503, or 504 errors within milliseconds.
- **Per-Replica Health Monitoring**: Background health engine probes every replica endpoint individually, tracking composite health states: `HEALTHY`, `DEGRADED (M/N)`, and `UNHEALTHY`.
- **Per-Replica Log Isolation**: Filter live streaming and historical container logs by worker or replica index (`--replica <N>`).
- **Strict Egress DNS Sandboxing**: Custom local DNS proxy filters queries against wildcard domain whitelists (e.g. `*.ramp.global`) and updates kernel `nftables` sets dynamically; non-whitelisted egress is blocked.
- **Interactive TUI & Full CLI Suite**: Inspect live process trees, real-time metrics, per-replica status badges, and logs via a responsive terminal UI (`aether`) or scriptable CLI.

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
                        │   (Hash Routing & 2-Tier)     │
                        └───────┬───────────────┬───────┘
            Replica 0           │               │           Replica 1
     (10.200.X.2:8080)          │               │    (10.200.X.2:8081)
                                ▼               ▼
                  ┌───────────────────────────────────────────┐
                  │          Aether Linux Namespace           │
                  │   ┌───────────────────────────────────┐   │
                  │   │      aether-sandbox Runner        │   │
                  │   │   - Local DNS Whitelist Proxy     │   │
                  │   │   - nftables Packet Filter        │   │
                  │   │   - Process / Worker Supervisor   │   │
                  │   └───────────────┬───────────────────┘   │
                  │                   │                       │
                  │       ┌───────────┴───────────┐           │
                  │       ▼                       ▼           │
                  │  [Worker 0]              [Worker 1]       │
                  │  (Port 8080)             (Port 8081)      │
                  └───────────────────────────────────────────┘
```

The Aether platform consists of four primary components:

| Component | Language | Description |
| :--- | :--- | :--- |
| **`aether-daemon`** | Rust | Systemd backend service that manages network namespaces, veth interfaces, nftables rules, dynamic Nginx upstreams, background health checks, and the HTTP REST API (`127.0.0.1:8585`). |
| **`aether-sandbox`** | Rust | Namespace wrapper that boots user workloads, runs the egress DNS proxy, enforces kernel packet filters, and manages worker processes. |
| **`aether-cli`** | Rust | Terminal User Interface (TUI) and comprehensive CLI tool for managing instances, viewing metrics, tailing logs, and dynamically scaling replicas. |
| **`aether-bundler`** | Rust | Packaging CLI that detects Node.js/Bun/Deno runtimes, generates Dockerfiles and `pod.json` manifests, and compiles container images. |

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

Host-wide CPU and memory caps live in `/etc/aether/aether.yml`. When those keys are omitted, instances get 1 CPU and 512m. Set `cpu_limit: null` or `memory_limit: null` to leave that dimension uncapped. A limit on the instance overrides the host default.

### Replica Modes

| Mode | Key | Resource Usage | Isolation | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Process Mode** | `process` | Very Low | Process-level | Runs $N$ worker processes inside a single container and namespace. Workers listen on `port + (worker_idx * port_step)`. |
| **Pod Mode** | `pod` | Standard | Kernel-level | Spawns $N$ independent container instances with isolated filesystems and namespaces. |

### Load Balancing & Hash Routing

Aether configures Nginx upstream blocks with the chosen load balancing strategy:

- **`round-robin`** *(default)*: Distributes incoming requests sequentially across healthy replicas.
- **`ip` / `hash: ip`**: Uses Nginx `ip_hash;` to route requests consistently based on the client's IP address.
- **`header:<Name>`**: Uses `hash $http_<name> consistent;` (e.g., `header:X-User-ID`, `header:Authorization`) for consistent ketama ring distribution.
- **`cookie:<Name>`**: Uses `hash $cookie_<name> consistent;` (e.g., `cookie:session_id`) to bind clients to specific replicas based on cookies.
- **`uri`**: Uses `hash $request_uri consistent;` to route identical request paths to the same replica for cache locality.

### Two-Tier Upstream Retry Architecture

All multi-replica upstreams are guarded with Nginx upstream failover directives:

```nginx
upstream aether_inst_1 {
    ip_hash;
    server 10.200.1.2:8080 max_fails=3 fail_timeout=10s;
    server 10.200.1.2:8081 max_fails=3 fail_timeout=10s;
    server 10.200.1.2:8082 max_fails=3 fail_timeout=10s;
}

location / {
    proxy_pass http://aether_inst_1;
    proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;
    proxy_next_upstream_tries 3;
    proxy_next_upstream_timeout 5s;
}
```

If a replica crashes or fails to respond within the timeout, Nginx seamlessly re-dispatches the client's request to another healthy replica in the pool before an error is returned.

---

## CLI Reference

Aether provides both an interactive TUI and scriptable CLI subcommands.

### Interactive Terminal Interface

Launch the interactive dashboard to inspect live CPU/memory metrics, active sockets, logs, and replicas:

```bash
aether
```

### Instance Lifecycle

```bash
# List all registered instances with status, uptime, health, and replica counts
aether ps

# Start an instance (spawns replicas according to manifest)
aether start <id_or_name>

# Stop an instance cleanly
aether stop <id_or_name>

# Restart an instance (automatically performs zero-downtime blue-green rollout if running)
aether restart <id_or_name>

# Remove an instance and clean up associated resources
aether remove <id_or_name>
```

### Dynamic Scaling

Scale replica counts on the fly without stopping your application:

```bash
# Scale to 4 replicas (executes zero-downtime blue-green rollout if running)
aether scale <id_or_name> 4

# Scale and switch to pod isolation mode
aether scale <id_or_name> 3 --mode pod

# Scale down to a single instance
aether scale <id_or_name> 1
```

- **Running Instance**: Executes a blue-green rollout: boots the candidate sandbox with the new replica count, verifies all replica health endpoints, updates the Nginx upstream atomically, and terminates the old sandbox.
- **Stopped Instance**: Updates `config.json` and registry in-place so the next `aether start` launches with the updated count.

### Inspecting Replicas

Inspect individual replica endpoints, assigned ports, PIDs, and live health statuses:

```bash
aether replicas <id_or_name>
```

Output:
```
Replicas for instance sbkfkv (3 replicas, mode: process, hash: ip):
INDEX   PORT    STATUS    HEALTH       PROCESS PID   CONTAINER ID
0       8080    RUNNING   ● HEALTHY    32810         aether-sbkfkv-candidate
1       8081    RUNNING   ● HEALTHY    32811         aether-sbkfkv-candidate
2       8082    RUNNING   ● HEALTHY    32812         aether-sbkfkv-candidate
```

### Per-Replica Logs

View logs from all replicas or isolate output to a single worker:

```bash
# View last 50 lines from all replicas
aether logs <id_or_name> -n 50

# Stream logs live in real time
aether logs <id_or_name> -f

# Filter logs exclusively for worker / replica 0
aether logs <id_or_name> --replica 0 -n 100

# Stream real-time logs for replica 2
aether logs <id_or_name> -r 2 -f
```

### Egress Network Allowlisting

Manage strict outbound network access policies for instances dynamically without service interruptions:

```bash
# View current allowlist (domains and IP/CIDR subnets)
aether allowlist <id_or_name>
# Or shorthand:
aether allow <id_or_name>

# Allow one or more domains and/or IP/CIDR subnets (with optional ports/ranges)
aether allow <id_or_name> google.com *.ramp.global:443 123.232.22.21:8000-8080 api.example.com:80,443,8000-8080 10.0.0.0/8:5432

# Disallow one or more domains or IP/CIDR subnets (alias: aether deny)
aether disallow <id_or_name> google.com 123.232.22.21:8000-8080

# Disallow with immediate zero-downtime blue-green restart (cleanses transient learned IPs and severs keep-alive TCP pools)
aether disallow <id_or_name> google.com --restart
```

#### How Allowlisting Works:
- **Unified Classification**: Aether automatically differentiates domains (`google.com`, `*.ramp.global`) from IP/CIDRs (`1.2.3.4`, `10.0.0.0/8`) using `is_ip_or_cidr()`. There is no need for separate flags.
- **Port Numbers & Ranges**: Both domains and IP/CIDRs support optional port specifications via `:port`, `:start-end`, or comma-separated combinations (e.g. `domain:80,443,8000-8080`, `1.1.1.1:443`, `10.0.0.0/8:5432,8000-8080`). When ports are specified, egress packets are restricted strictly to those destination ports via kernel `nftables` sets; omitting the port permits all ports (`1–65535`).
- **Dynamic Hot-Reloading**: When a domain or IP is added via `aether allow`, the embedded DNS proxy in `aether-sandbox` detects the update on the fly on the very next DNS lookup. Newly matched domains resolve upstream, and their IP addresses are dynamically added to the running container's `nftables` sets with **zero restart and zero downtime**.
- **Strict Domain Matching**: Bare domain entries like `google.com` match that exact domain only. To authorize all subdomains, explicitly specify wildcard notation such as `*.google.com`.
- **Why `--restart` in `aether disallow`**:
  - Disallowing an **IP/CIDR** immediately deletes it from the kernel `nftables` set on the fly.
  - Disallowing a **Domain** immediately refuses all future DNS resolutions at the DNS layer. However, transient IP addresses previously learned from DNS remain in the kernel table, and existing open TCP keep-alive sockets (e.g. Node.js `fetch` agent pools, WebSockets) remain established until closed.
  - Adding `--restart` triggers an instant zero-downtime blue-green rollout, booting a fresh container with an empty firewall table and terminating all stale TCP connections.

### Egress Network Activity Tracking (`aether egress`)

Aether logs every outbound domain lookup and direct IP connection attempt with exact timestamps, target addresses, protocols, and allow/block decisions into a dedicated, rotated `/var/lib/aether/instances/<id>/egress.log`:

```bash
# View recent egress activity (default: last 50 lines)
aether egress <id_or_name>

# Stream live network activity in real time
aether egress <id_or_name> -f

# Filter to show only BLOCKED attempts (useful to see what your app is trying to reach)
aether egress <id_or_name> --blocked

# Filter to show only ALLOWED attempts
aether egress <id_or_name> --allowed

# Filter by protocol / event type
aether egress <id_or_name> --dns
aether egress <id_or_name> --ip

# Display raw log lines without column formatting
aether egress <id_or_name> --raw
```

**Sample Output:**
```text
[2026-09-10 14:30:15] [DNS] ALLOWED   domain="google.com"            ips="142.250.180.206"               client="10.200.1.2:53412"
[2026-09-10 14:30:18] [DNS] BLOCKED   domain="evil.com"              reason="not in allowlist"           client="10.200.1.2:53414"
[2026-09-10 14:30:20] [IP ] ALLOWED   dst="142.250.180.206:443"      proto="TCP"                         client="10.200.1.2:48120"
[2026-09-10 14:31:00] [IP ] BLOCKED   dst="1.1.1.1:80"               proto="TCP" reason="firewall drop"  client="10.200.1.2:48122"
```

### System Maintenance

```bash
# Clean up obsolete build caches, untagged images, and orphaned namespaces
aether prune

# Back up one instance. Without --passphrase, secrets are left out.
aether backup <id_or_name>

# Include environment variables in a passphrase-encrypted payload that restores on another host
aether backup <id_or_name> --passphrase "your-passphrase"

# Restore an archive. Pass the same passphrase when the backup includes secrets.
aether restore /var/lib/aether/backups/<id>_backup.tar.gz --passphrase "your-passphrase"
```

---

## Health Monitoring & Degradation Tracking

The daemon runs an asynchronous health check loop for all running instances:

1. **Endpoint Probing**: Queries `http://10.200.X.Y:PORT<health_path>` every `interval_secs` (default: 5s) for each replica.
2. **Status Determination**:
   - `HEALTHY`: 100% of replicas returned HTTP 2xx or 3xx.
   - `DEGRADED (M/N)`: At least one replica is healthy, but $M$ of $N$ replicas failed or timed out.
   - `UNHEALTHY`: All replicas failed health checks or are unreachable.
3. **Visibility**:
   - In `aether ps`: Displayed in the `HEALTH` column (`HEALTHY`, `DEGRADED (2/3)`, `UNHEALTHY`).
   - In `aether replicas`: Visual bullet indicators per replica (`● HEALTHY`, `■ UNHEALTHY`).
   - In TUI: Status badge in the instance header and replica cards.

---

## Installation & Deployment

### Quick Install (Self-Extracting Bundle)

To install or upgrade Aether on a host system:

```bash
sudo ./aether-installer.sh
```

The installer will:
1. Detect system package managers (`apt`, `dnf`, `yum`) and install required packages (`podman`, `nftables`, `iproute2`, `nginx`, `certbot`, `openssl`, `logrotate`).
2. Deploy binaries (`aether-daemon`, `aether-sandbox`, `aether-cli`, `aether-bundler`) to `/usr/local/lib/aether/`.
3. Symlink `/usr/local/bin/aether` to the CLI binary.
4. Initialize the 256-bit AES-GCM master encryption key in `/etc/aether/master.key`.
5. Register and start the `aether-daemon.service` systemd service.

### Building from Source

Prerequisites: Rust 1.75+, `cargo-zigbuild` (for cross-compilation), Podman or Docker.

```bash
# Compile native binaries
./dev/build-binaries.sh --native

# Cross-compile Linux amd64 binaries
./dev/build-binaries.sh --arch amd64

# Package the self-extracting installer
./dev/package-installer.sh
```

### Development Scripts (`dev/`)

| Script | Purpose |
| :--- | :--- |
| `dev/build-binaries.sh` | Compiles binaries across crates for native or `--arch amd64`. |
| `dev/package-installer.sh` | Packages compiled release binaries into `aether-installer.sh`. |
| `dev/upload-and-install.sh` | Deploys `aether-installer.sh` to remote staging server via SSH. |
| `dev/run-remote.sh "<cmd>"` | Runs arbitrary commands on the staging server. |
| `dev/bump-version.sh` | Increments crate versions across the workspace in lockstep. |

---

## Security Model

Aether is designed for zero-trust sandbox execution:

1. **Network Isolation**: Each instance operates inside an isolated network namespace (`aether_ns_<id>`) connected via a dedicated veth pair (`10.200.<id>.1/30`).
2. **Strict Egress Filtering**: Outbound traffic is blocked by default. Only domain names matching the manifest's `allowedDomains` whitelist are resolved by the embedded DNS proxy and dynamically added to the `nftables` whitelist set.
3. **Encrypted Secrets**: Environment variables and sensitive instance state are encrypted at rest using AES-256-GCM keyed against the host master key.
4. **No Public Socket Exposure**: Container applications bind inside their network namespace; only Nginx terminates external TLS/HTTP traffic.

---

## License

Apache-2.0 or MIT. See LICENSE for details.
