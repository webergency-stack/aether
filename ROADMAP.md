# Aether Project Roadmap & Architecture Evolution

This document outlines the architectural roadmap for **Aether**, detailing completed and upcoming milestones that elevate Aether into a resilient, zero-dependency, enterprise-grade container orchestration platform built on `webergency-stack-core`. It also records evaluated architectural patterns and the rationale behind choosing or deferring them.

---

## 1. Evaluated & Deferred Architectural Decisions

To maintain focus, developer velocity, and maximum workload compatibility, the following technologies were thoroughly evaluated and intentionally deferred:

### A. eBPF (Extended Berkeley Packet Filter) Network Filtering
- **Concept**:
  Injecting sandboxed bytecode programs into Linux kernel `cgroup2` socket hooks (`sock_ops`, `cgroup/connect4`) to inspect packet destinations and DNS queries at the syscall boundary, bypassing `nftables` and `veth` interfaces completely.
- **Why It Was Evaluated**:
  eBPF offers bare-metal wire-speed packet filtering, sub-millisecond connection handling, and eliminates the need for virtual ethernet pairs and NAT routing.
- **Why It Is Deferred (Not Implementing)**:
  1. **Disproportionate Complexity**: Writing, verifying, compiling (via LLVM/Aya), and debugging in-kernel bytecode programs adds massive maintenance overhead compared to userspace orchestrators.
  2. **Kernel Version & Host Portability**: eBPF features (especially cgroup socket hooks) vary significantly across host Linux kernel versions, distributions (Ubuntu, Debian, RHEL), and cloud environments, creating fragile deployment constraints.
  3. **Diminishing Returns**: For typical application workloads (tens to hundreds of containers per node), atomic `nftables` (`nft -f -`) and batched Netlink commands deliver 95% of the performance benefit at 5% of the complexity.

### B. UNIX Domain Socket (`.sock`) Ingress Routing
- **Concept**:
  Mounting a shared volume into the container (`/run/aether/sockets/<id>.sock`) and having Nginx reverse-proxy to the UNIX socket rather than TCP loopback (`http://10.200.X.2:PORT`).
- **Why It Was Evaluated**:
  UNIX sockets bypass the TCP/IP network stack entirely, eliminating TCP handshakes, port exhaustion, and NAT translation.
- **Why It Is Deferred (Not Implementing)**:
  1. **Workload Incompatibility**: Off-the-shelf container images and standard application frameworks (Node.js/Express, Python/FastAPI, Go, Next.js, Dockerfiles) expect to bind to a standard TCP port (`0.0.0.0:8080`). Forcing socket binding breaks universal compatibility.
  2. **Host Filesystem Permissions**: Managing filesystem permissions (`chmod`/`chown`), SELinux contexts (`:Z`), and namespace socket ownership across container boundaries introduces subtle security and mounting failure modes.

---

## 2. Strategic Roadmap & Milestone Status

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              AETHER ROADMAP                             │
├───────────────────┬───────────────────┬───────────────────┬─────────────┤
│   Phase 1: HA     │   Phase 2: Net    │   Phase 3: DX     │  Phase 4:   │
│  & Zero-Downtime  │   Modernization   │   & Observability │ Clustering  │
│   [COMPLETED]     │ [2.1 COMPLETED]   │ [3.1/3.2 DONE]    │ (Long-Term) │
└───────────────────┴───────────────────┴───────────────────┴─────────────┘
```

---

### Phase 1: High Availability & Zero-Downtime Routing — **Completed**
*Goal: Turn sub-second crash recovery into genuine 99.999% availability with zero client-perceived dropped requests.*

1. **[Completed] Multi-Replica Scaling (`replicas: N`)**:
   - Supports up to 32 replicas per instance in both `process` mode (multi-worker supervisor inside a shared namespace) and `pod` mode (isolated container namespaces), plus live `aether scale <id> <count>` zero-downtime blue-green scaling.
2. **[Completed] Nginx Instant Upstream Failover (`proxy_next_upstream`)**:
   - Configures Nginx upstreams with fast active failover retries:
     ```nginx
     proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;
     proxy_next_upstream_tries 2;
     proxy_next_upstream_timeout 500ms;
     ```
   - If one replica terminates mid-request, Nginx retries a healthy peer within `500ms` (`tries 2`). Users experience zero dropped requests.
3. **[Completed] Readiness & Liveness Probe Traffic Gating (`select_ready_replica_ports`)**:
   - De-couples container startup from Nginx traffic admission: only replicas passing readiness probes (`ReplicaHealth::Healthy`) are included in the active Nginx upstream pool via `select_ready_replica_ports`, automatically pulling unready or crashing replicas out of rotation.

---

### Phase 2: Modernized Kernel Networking — **Phase 2.1 Completed**
*Goal: Eliminate subprocess churn, remove global lock contention, and ensure leak-free network lifecycles.*

1. **[Completed] Phase 2.1 — Atomic `nftables` & Batched Netlink Transactions**:
   - Replaced individual `nft` and `ip` shell invocations with single-transaction `nft -f -` atomic table flush/replace rulesets, batched DNS IP/port set updates, and `ip -batch -` veth/namespace provisioning.
   - Drops firewall and namespace setup overhead to `< 5ms` and eliminates lock contention during concurrent pod rollouts.
2. **[Planned] Phase 2.2 — Podman Netavark Native Network Integration**:
   - Transition network namespace lifecycle to Podman’s native Netavark driver (`podman network create`), ensuring 100% automated cleanup of network links when containers exit.

---

### Phase 3: Observability & Developer Experience — **Phases 3.1 & 3.2 Completed**
*Goal: Production-grade telemetry, real-time log streaming, and actionable diagnostics.*

1. **[Completed] Phase 3.1 — Interactive Real-Time Log Regex Filtering & TUI Modernization**:
   - Migrated `aether-cli` and `aether-daemon` to 100% zero-dependency `webergency-stack-core` (`HttpServer`, `HttpClient::post_stream_lines`, `cli::CliApp`, `cli::tui`).
   - Added real-time regex log filtering in both the CLI (`aether logs --grep <REGEX>`) and the interactive TUI (`/` via `LogViewer` + `RegexMatcher`), alongside a Fuzzy Command Palette (`Ctrl+P` / `:`), Help Modal (`?`), and Hierarchical Process Tree (`t` via `TreeView`).
2. **[Completed] Phase 3.2 — Crash Root-Cause Analytics (`diagnose_exit_code`)**:
   - Automatically diagnoses container and worker exits across `aether ps`, `aether replicas`, and the TUI `Instances` inspector—distinguishing `Exit 137 (OOM Killed / SIGKILL)`, `Exit 139 (Segmentation Fault / SIGSEGV)`, `Exit 134 (SIGABRT)`, `Exit 143 (SIGTERM)`, `Exit 126 (Permission Denied)`, `Exit 127 (Command Not Found)`, `Exit 1 (Application Exception)`, and `Exit 0 (Clean Exit)`.
3. **[Planned] Phase 3.3 — Prometheus / OpenTelemetry Metrics Exporter**:
   - Expose `/metrics` endpoint with per-container CPU, RAM RSS, network I/O, HTTP request latencies, and uptime gauges.

---

### Phase 4: Multi-Node Clustering & Mesh (Aether Swarm) — **Planned**
*Goal: Coordinate deployments across multiple physical servers.*

1. **WireGuard Host-to-Host Mesh**:
   - Connect multiple Aether nodes over encrypted WireGuard overlays (`wg0`).
2. **Distributed Control Plane**:
   - Replicate instance registries and route traffic across multiple servers with geographic redundancy.
