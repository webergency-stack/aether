# Aether — Containerized Pod Sandboxing & Orchestration

**Aether** is a lightweight, local application container sandboxing and orchestration environment. It allows developers to bundle, run, and monitor applications (called **Pods**) written in JavaScript/TypeScript runtimes (**Node.js**, **Bun**, or **Deno**) within isolated, highly restricted sandboxes.

Aether specializes in **strict egress network filtering**, combining kernel-level namespacing with a custom DNS proxy to ensure sandboxed apps can only resolve and connect to explicitly authorized domains and IP addresses.

---

## Architecture & Core Components

The repository is structured as a multi-component workspace:

```
aether/
├── aether-daemon/       # Rust-based system agent & API manager
├── aether-bundler/      # Rust-based tool to compile & build pod containers
├── aether-dashboard/    # Preact + Vite + TS web monitoring dashboard
├── aether-cli/          # Rust Crossterm-based terminal UI (TUI)
└── sandbox/             # Workspace for sandbox test packages & builds
```

### 1. [aether-daemon](file:///Users/tomaskorenko/Projects/Github/webergency/aether/aether-daemon) (Rust)
The core controller runs as a system daemon written in Rust. It performs two main roles:
*   **Orchestration & Sandboxing**: Spins up pods using **Podman** containers running inside custom **Linux Network Namespaces** (labeled `aether_ns_`) to isolate network traffic, mount points, users, and process IDs. It creates a pair of virtual ethernet interfaces (`veth_host_` and `veth_sandbox_`) for each pod, assigns routing tables, and limits networking.
*   **Daemon Control API**: Exposes an HTTP JSON API (`localhost:3000`) powered by native zero-dependency async routing containing status, metrics, control, and historical usage endpoints.
*   **Strict Egress DNS Proxying**: Inside the daemon's sandbox runner ([main.rs](file:///Users/tomaskorenko/Projects/Github/webergency/aether/aether-sandbox/src/main.rs)), it sets up a local DNS server inside the namespace that intercepts all requests. It evaluates incoming lookup requests against the pod's `allowedDomains` wildcard matches (e.g., `*.ramp.global`) and explicitly authorized IP lists. If resolved successfully and allowed, it inserts allowed IPs into the pod's `nftables` kernel set dynamically; otherwise, the request is blocked.

### 2. [aether-bundler](file:///Users/tomaskorenko/Projects/Github/webergency/aether/aether-bundler) (Rust)
A packaging command-line tool. It reads configuration block definitions under the `"container"` key in a pod's `package.json`:
1.  **Auto-detects the JS Runtime**: Resolves to Node.js, Bun, or Deno based on lockfiles or config overrides.
2.  **Generates Dockerfiles**: Creates standardized build contexts matching the designated runtime.
3.  **Produces `pod.json`**: Translates metadata (ports, domains, IPs, and volume mounts) into a schema read by the daemon sandbox runner.
4.  **Compiles Images**: Invokes `podman` or `docker` on the host to compile the package into a container image.

### 3. [aether-dashboard](file:///Users/tomaskorenko/Projects/Github/webergency/aether/aether-dashboard) (Preact + Vite + TypeScript)
A real-time Web GUI dashboard for administrative management. It offers:
*   **System Resource Graphs**: Sparkline charts illustrating CPU and RSS memory usage history for the host and individual pods.
*   **Dynamic Process Lists**: Shows child processes running inside each container namespace.
*   **Network Connection Logs**: Track socket transitions (`LISTEN`, `STARTED`, and `STOPPED` states) with detail timelines.
*   **Container Logs & Control Panels**: View running standard streams (`stdout`/`stderr`) and control pod actions (start, stop).

### 4. [aether-cli](file:///Users/tomaskorenko/Projects/Github/webergency/aether/aether-cli) (Rust)
A Terminal User Interface (TUI) client built in Rust using `crossterm`. It polls the daemon's Axum API to render:
*   Real-time system CPU & memory usage statistics.
*   The list of active pods, status, and associated system process IDs.
*   Live terminal log outputs and active socket connections for the currently selected pod.

### 5. [sandbox](file:///Users/tomaskorenko/Projects/Github/webergency/aether/sandbox) (Packages & Builds)
Contains demo applications and sandbox configs:
*   [api-service-node](file:///Users/tomaskorenko/Projects/Github/webergency/aether/sandbox/packages/api-service-node): A Node.js HTTP server.
*   [dns-resolver-bun](file:///Users/tomaskorenko/Projects/Github/webergency/aether/sandbox/packages/dns-resolver-bun): A Bun-based script querying external endpoints.
*   [hello-world](file:///Users/tomaskorenko/Projects/Github/webergency/aether/sandbox/packages/hello-world): A basic container package demonstrating building, packing, and routing config.

---

## Core Security Mechanism: How Sandboxing Works

When the daemon starts a pod (such as via [system.rs](file:///Users/tomaskorenko/Projects/Github/webergency/aether/aether-daemon/src/system.rs)):
1.  **Isolation**: Linux network namespaces are configured (along with UTS, IPC, PID, User, and Network namespaces via Podman) to isolate the running application container.
2.  **Veth Interfaces & Routing**:
    *   A host-side interface `veth_host_ID` and sandbox-side interface `veth_sandbox_ID` are configured.
    *   IP address `10.200.ID.1` is assigned to the host side, and `10.200.ID.2` to the sandbox side.
    *   Traffic out of the sandbox is routed through the host gateway interface.
3.  **DNS Interception**:
    *   The sandbox's `/etc/resolv.conf` is configured to query a local DNS service run by the Aether sandbox process on the gateway IP.
    *   DNS requests query the proxy, which checks the target hostname against `allowedDomains` in the pod's `pod.json` (supports wildcards like `*.github.com`).
    *   Connections to unauthorized addresses or IPs not specified under `allowedIPs` are dropped, blocking malware beaconing, tracking, or unexpected data exfiltration.
