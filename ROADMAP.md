# Aether Project Roadmap & Architecture Evolution

This document outlines the architectural roadmap for **Aether**, detailing upcoming milestones to elevate Aether into a resilient, enterprise-grade container orchestration platform. It also records evaluated architectural patterns and the rationale behind choosing or deferring them.

---

## 1. Evaluated & Deferred Architectural Decisions

To maintain focus, developer velocity, and maximum workload compatibility, the following technologies were thoroughly evaluated and intentionally deferred:

### A. eBPF (Extended Berkeley Packet Filter) Network Filtering
- **Concept**:
  Injecting sandboxed bytecode programs into Linux kernel `cgroup2` socket hooks (`sock_ops`, `cgroup/connect4`) to inspect packet destinations and DNS queries at the syscall boundary, bypassing `iptables` and `veth` interfaces completely.
- **Why It Was Evaluated**:
  eBPF offers bare-metal wire-speed packet filtering, sub-millisecond connection handling, and eliminates the need for virtual ethernet pairs and NAT routing.
- **Why It Is Deferred (Not Implementing)**:
  1. **Disproportionate Complexity**: Writing, verifying, compiling (via LLVM/Aya), and debugging in-kernel bytecode programs adds massive maintenance overhead compared to userspace orchestrators.
  2. **Kernel Version & Host Portability**: eBPF features (especially cgroup socket hooks) vary significantly across host Linux kernel versions, distributions (Ubuntu, Debian, RHEL), and cloud environments, creating fragile deployment constraints.
  3. **Diminishing Returns**: For typical application workloads (tens to hundreds of containers per node), modern `nftables` or Netlink delivers 95% of the performance benefit at 5% of the complexity.

### B. UNIX Domain Socket (`.sock`) Ingress Routing
- **Concept**:
  Mounting a shared volume into the container (`/run/aether/sockets/<id>.sock`) and having Nginx reverse-proxy to the UNIX socket rather than TCP loopback (`http://10.200.X.2:PORT`).
- **Why It Was Evaluated**:
  UNIX sockets bypass the TCP/IP network stack entirely, eliminating TCP handshakes, port exhaustion, and NAT translation, yielding ~2x raw throughput and lower latency.
- **Why It Is Deferred (Not Implementing)**:
  1. **Workload Incompatibility**: Off-the-shelf container images and standard application frameworks (Node.js/Express, Python/FastAPI, Go, Next.js, Dockerfiles) expect to bind to a standard TCP port (`0.0.0.0:8080`). Forcing socket binding breaks universal compatibility.
  2. **Host Filesystem Permissions**: Managing filesystem permissions (`chmod`/`chown`), SELinux contexts (`:Z`), and namespace socket ownership across container boundaries introduces subtle security and mounting failure modes.

---

## 2. Strategic Roadmap: Stepping Up to the Next Level

The immediate roadmap focuses on features that provide the highest return on investment: **High Availability (99.999% reliability)**, **cleaner kernel networking**, and **superior developer observability**.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              AETHER ROADMAP                             │
├───────────────────┬───────────────────┬───────────────────┬─────────────┤
│   Phase 1: HA     │   Phase 2: Net    │   Phase 3: DX     │  Phase 4:   │
│  & Zero-Downtime  │   Modernization   │   & Observability │ Clustering  │
│   (Immediate)     │   (Near-Term)     │   (Mid-Term)      │ (Long-Term) │
└───────────────────┴───────────────────┴───────────────────┴─────────────┘
```

---

### Phase 1: High Availability & Zero-Downtime Routing (Next Focus)
*Goal: Turn sub-second crash recovery into genuine 99.999% availability with zero client-perceived dropped requests.*

1. **Multi-Replica Scaling (`replicas: N`)**:
   - Allow instances to define `replicas: 2+` in registry / manifest.
   - Run multiple isolated pods per instance behind a shared upstream pool.
2. **Nginx Instant Upstream Failover (`proxy_next_upstream`)**:
   - Configure Nginx upstream with active retries:
     ```nginx
     proxy_next_upstream error timeout invalid_header http_502 http_503;
     proxy_next_upstream_tries 2;
     proxy_next_upstream_timeout 500ms;
     ```
   - If one replica terminates mid-request, Nginx retries the second replica within **2 milliseconds**. Users experience zero downtime.
3. **Readiness & Liveness Probe Traffic Gating**:
   - De-couple container startup from Nginx traffic admission: only route traffic to a container once its readiness probe passes (`200 OK`).
   - Automatically pull unready or crashing replicas out of the active Nginx upstream pool.

---

### Phase 2: Modernized Kernel Networking
*Goal: Eliminate subprocess churn, remove global lock contention, and ensure leak-free network lifecycles.*

1. **Atomic `nftables` / Rust Netlink API**:
   - Replace 20+ individual `iptables` and `ip` shell command executions with a single atomic `nftables` transaction or in-memory Netlink socket call (`rtnetlink`).
   - Drops network setup time from 300ms to **< 5ms**.
   - Eliminates `/run/xtables.lock` contention during concurrent pod rollouts.
2. **Podman Netavark Native Network Integration**:
   - Transition network namespace lifecycle to Podman’s native Netavark driver (`podman network create`), ensuring 100% automated cleanup of network links when containers exit.

---

### Phase 3: Observability & Developer Experience
*Goal: Production-grade telemetry, real-time log streaming, and actionable diagnostics.*

1. **Interactive Real-Time Log Streaming**:
   - Add SSE and WebSocket streaming for container stdout/stderr with real-time regex filtering and auto-scroll in Aether CLI and Dashboard.
2. **Crash Root-Cause Analytics**:
   - Automatically diagnose crash exits in the CLI (e.g. distinguishing `Exit 137 (OOM Killer)` from `Exit 1 (Unhandled Exception)` or `Exit 139 (Segmentation Fault)`).
3. **Prometheus / OpenTelemetry Metrics Exporter**:
   - Expose `/metrics` endpoint with container CPU, RAM RSS, network IO, HTTP request latencies, and uptime gauges.

---

### Phase 4: Multi-Node Clustering & Mesh (Aether Swarm)
*Goal: Coordinate deployments across multiple physical servers.*

1. **WireGuard Host-to-Host Mesh**:
   - Connect multiple Aether nodes over encrypted WireGuard overlays (`wg0`).
2. **Distributed Control Plane**:
   - Replicate instance registries and route traffic across multiple servers with geographic redundancy.
