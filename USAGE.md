# Aether — Usage Guide

This guide walks you through building, configuring, and running the components of the Aether container sandboxing and orchestration environment.

---

## Prerequisites

Before starting, ensure you have the following installed on your host system:
1. **Rust Toolchain**: `cargo`, `rustc` (for compiling the Daemon, Sandbox, CLI, and Bundler).
2. **Node.js & npm** (for running the Frontend Dashboard).
3. **Podman** (preferred) or **Docker** (for compiling container images).
4. **Curl, Git, Tar, and Unzip** (on the host system, used by the Bundler to download remote sources).

---

## 1. Compiling the Codebase

Build the Rust binaries from the root of the workspace or inside their respective directories:

### Build Daemon & CLI
```bash
# Build the main daemon and TUI CLI
cd aether-daemon && cargo build --release
cd ../aether-cli && cargo build --release
```

### Build Bundler
```bash
# Build the Rust bundler utility
cd aether-bundler && cargo build --release
```

### Build Dashboard
```bash
# Install dependencies and build frontend dashboard
cd aether-dashboard
npm install
npm run build
```

---

## 2. Launching the System

Follow these steps to run the complete environment:

### Step 1: Start the Daemon
The daemon controls routing tables, namespaces, and exposes the HTTP controller API. It binds to `127.0.0.1:8585`.
```bash
cd aether-daemon
# Note: Because the daemon configures veth link interfaces and nftables, 
# it may require running with root/sudo privileges depending on your OS configuration.
sudo ./target/release/aether-daemon
```

### Step 2: Bundle a Pod Application
Use the `aether-bundler` executable to build a pod. The source can be local or remote:

```bash
cd aether-bundler

# Option A: Bundle a local directory
./target/release/aether-bundler ../sandbox/packages/hello-world --overwrite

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

## 3. Configuration File (`.aether`)

You can place an extensionless `.aether` file containing YAML or JSON in your project root, parent workspace directory, or home directory (`~/.aether`).

The config supports registry scope credentials and remote storage targets:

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
    accessKeyId: "access_key"
    secretAccessKey: "secret_key"

  # SFTP directory upload
  my-sftp:
    type: "sftp"
    host: "sftp.example.com"
    port: 22
    username: "sftp_user"
    password: "sftp_password"
    path: "/var/www/pods"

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

Once the daemon is running and pods are built, you can monitor and manage them using either the CLI or Web Dashboard:

### Option A: TUI Terminal Client
Start the crossterm terminal interface to inspect active processes, log tails, and socket connections:
```bash
cd aether-cli
./target/release/aether-cli
```

### Option B: Frontend Dashboard
Run the dashboard in developer mode and navigate to the web page:
```bash
cd aether-dashboard
npm run dev
```
*   **Vite Dev Server URL**: Typically defaults to `http://localhost:5173` (inspect Vite stdout console for confirmation).
*   The dashboard dynamically queries `/api/state` on `127.0.0.1:8585` and permits starting, stopping, restarting, and viewing telemetry of your sandboxed pods.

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

