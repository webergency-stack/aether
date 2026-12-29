#![allow(unused_parens)]

use aether_common::system;
use std::collections::HashMap;
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use webergency_stack_core::codec::ConfigValue;

mod dns;
mod env;
mod nft;
mod oci;

use dns::{
    DnsProxyContext, DomainRules, get_system_dns, parse_domain_allow_rules, process_dns_query,
};
use env::StagedEnvFile;
use nft::BoundedIpCache;
use oci::{get_podman_args, parse_yaml, run_cmd_args, spawn_log_forwarders, write_log_marker};

struct SandboxResourceGuard {
    effective_instance_id: String,
    sandbox_id: u32,
    is_dry_run: bool,
    container_tool: String,
    network_created: bool,
    nft_created: bool,
    spawned_containers: Vec<String>,
    children: Vec<std::process::Child>,
    armed: bool,
}

impl SandboxResourceGuard {
    fn new(
        effective_instance_id: String,
        sandbox_id: u32,
        is_dry_run: bool,
        container_tool: String,
    ) -> Self {
        Self {
            effective_instance_id,
            sandbox_id,
            is_dry_run,
            container_tool,
            network_created: false,
            nft_created: false,
            spawned_containers: Vec::new(),
            children: Vec::new(),
            armed: true,
        }
    }

    fn take_children(&mut self) -> Vec<std::process::Child> {
        std::mem::take(&mut self.children)
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SandboxResourceGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        if !self.is_dry_run {
            for container in &self.spawned_containers {
                run_cmd_args(&self.container_tool, &["stop", "-t", "1", container], false);
                run_cmd_args(&self.container_tool, &["rm", "-f", container], false);
            }
            if self.nft_created {
                let _ = system::teardown_nftables_pod(&self.effective_instance_id);
            }
            if self.network_created {
                let _ = system::teardown_sandbox_network(
                    &self.effective_instance_id,
                    self.sandbox_id,
                );
            }
        }
    }
}

fn extract_string_array(val: Option<&ConfigValue>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|v| v.as_str().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn extract_flat_allowlists(config: &ConfigValue) -> (Vec<String>, Vec<String>) {
    let domains = extract_string_array(
        config
            .get("allowedDomains")
            .or_else(|| config.get("allowed_domains"))
            .or_else(|| config.get("domains")),
    );
    let ips = extract_string_array(
        config
            .get("allowedIPs")
            .or_else(|| config.get("allowed_ips"))
            .or_else(|| config.get("ips")),
    );
    (domains, ips)
}

fn parse_upstream_dns_addr(system_dns: &str) -> std::net::SocketAddr {
    let trimmed = system_dns.trim();
    let stripped = trimmed.trim_start_matches('[').trim_end_matches(']');
    let without_zone = stripped
        .split_once('%')
        .map(|(ip, _)| ip)
        .unwrap_or(stripped);
    without_zone
        .parse::<std::net::IpAddr>()
        .map(|ip| std::net::SocketAddr::new(ip, 53))
        .or_else(|_| format!("{}:53", without_zone).parse::<std::net::SocketAddr>())
        .unwrap_or_else(|_| "8.8.8.8:53".parse().unwrap())
}

fn main() {
    let rt = webergency_stack_core::rt::Runtime::new().expect("Failed to initialize runtime");
    if let Err(err) = rt.block_on(async_main()) {
        eprintln!("Error: {}", err);
        std::process::exit(1);
    }
}

/// Builds a pure POSIX `/bin/sh` multi-worker supervisor command for `mode: "process"`.
/// Spawns `replica_count` workers inside a single container, assigning stepped `PORT` values
/// and `WORKER_ID`/`REPLICA_INDEX` env vars. Individual crashed workers self-restart after 1s
/// without disturbing healthy siblings; rapid crash-loops (3 exits <=2s) stop restarting and
/// fail the container fast once all workers fail (so Blue-Green aborts cleanly).
/// User `command_parts` are passed strictly as positional `"$@"` arguments (zero interpolation).
pub(crate) fn build_process_mode_supervisor_command(
    replica_count: u32,
    base_port: u16,
    port_step: u16,
    command_parts: &[String],
) -> Vec<String> {
    let eff_step = if port_step == 0 { 1 } else { port_step };
    let script = format!(
        r#"set -u
COUNT={count}
BASE_PORT={base_port}
STEP={step}
DIR="/tmp/.aether_workers_$$"
mkdir -p "$DIR"
: > "$DIR/failed"

cleanup() {{
    : > "$DIR/stop"
    for f in "$DIR"/*.pid; do
        [ -f "$f" ] || continue
        p="$(cat "$f" 2>/dev/null || true)"
        [ -n "$p" ] && kill -TERM "$p" 2>/dev/null || true
    done
    for f in "$DIR"/*.sup; do
        [ -f "$f" ] || continue
        p="$(cat "$f" 2>/dev/null || true)"
        [ -n "$p" ] && kill -TERM "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -rf "$DIR"
    exit 0
}}

trap 'cleanup' TERM INT

w=0
while [ "$w" -lt "$COUNT" ]; do
    wport=$((BASE_PORT + w * STEP))
    (
        trap 'if [ -f "$DIR/$w.pid" ]; then p="$(cat "$DIR/$w.pid" 2>/dev/null || true)"; [ -n "$p" ] && kill -TERM "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi; rm -f "$DIR/$w.fifo"; exit 0' TERM INT
        rapid=0
        while [ ! -f "$DIR/stop" ]; do
            fifo="$DIR/$w.fifo"
            rm -f "$fifo"
            mkfifo "$fifo" 2>/dev/null || true
            lpid=""
            if [ -p "$fifo" ]; then
                (
                    while IFS= read -r line || [ -n "$line" ]; do
                        printf '[Worker %s] %s\n' "$w" "$line"
                    done < "$fifo"
                ) &
                lpid=$!
            fi
            start="$(date +%s)"
            if [ -p "$fifo" ]; then
                (
                    export PORT="$wport"
                    export WORKER_ID="$w"
                    export REPLICA_INDEX="$w"
                    export AETHER_REPLICA_COUNT="$COUNT"
                    export AETHER_REPLICA_MODE="process"
                    export AETHER_PORT_STEP="$STEP"
                    exec "$@" > "$fifo" 2>&1
                ) &
            else
                (
                    export PORT="$wport"
                    export WORKER_ID="$w"
                    export REPLICA_INDEX="$w"
                    export AETHER_REPLICA_COUNT="$COUNT"
                    export AETHER_REPLICA_MODE="process"
                    export AETHER_PORT_STEP="$STEP"
                    exec "$@"
                ) &
            fi
            cpid=$!
            echo "$cpid" > "$DIR/$w.pid"
            wait "$cpid"
            rc=$?
            [ -n "$lpid" ] && wait "$lpid" 2>/dev/null || true
            rm -f "$fifo"
            [ -f "$DIR/stop" ] && exit 0
            now="$(date +%s)"
            elapsed=$((now - start))
            if [ "$elapsed" -le 2 ]; then
                rapid=$((rapid + 1))
                if [ "$rapid" -ge 3 ]; then
                    echo "[Worker $w] [aether-supervisor] worker $w crash-looped ($rapid rapid exits, last code $rc), stopping worker" >&2
                    echo "$w" >> "$DIR/failed"
                    exit 1
                fi
            else
                rapid=0
            fi
            echo "[Worker $w] [aether-supervisor] worker $w exited (code $rc), restarting in 1s..." >&2
            sleep 1 &
            spid=$!
            wait "$spid" 2>/dev/null || true
        done
    ) &
    echo "$!" > "$DIR/$w.sup"
    w=$((w + 1))
done

while [ ! -f "$DIR/stop" ]; do
    failed_count="$(wc -l < "$DIR/failed" 2>/dev/null | tr -d ' ')"
    if [ "${{failed_count:-0}}" -ge "$COUNT" ]; then
        echo "[aether-supervisor] all $COUNT workers failed rapidly, exiting" >&2
        rm -rf "$DIR"
        exit 1
    fi
    sleep 1 &
    spid=$!
    wait "$spid" 2>/dev/null || true
done
cleanup
"#,
        count = replica_count,
        base_port = base_port,
        step = eff_step,
    );

    let mut args = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        script,
        "aether-supervisor".to_string(),
    ];
    args.extend(command_parts.iter().cloned());
    args
}

async fn async_main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();

    if args
        .iter()
        .any(|a| a == "-v" || a == "--version" || a == "version")
    {
        println!("aether-sandbox {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let mut config_path_str = String::new();
    let mut instance_id_arg = String::new();
    let mut image_str = String::new();
    let mut dns_port_str = String::new();
    let mut domains_str = String::new();
    let mut ips_str = String::new();
    let mut sandbox_id_override: Option<u32> = None;
    let mut suffix_arg = String::new();
    let mut replica_index_arg: Option<usize> = None;
    let mut dry_run_flag = false;
    let mut net_only_flag = false;
    let mut allow_private_dns_flag = false;
    let mut ready_file_opt: Option<String> = None;
    let mut command_parts = Vec::new();

    let mut i = 1;

    while (i < args.len()) {
        match (args[i].as_str()) {
            "--config" => {
                if (i + 1 < args.len()) {
                    config_path_str = args[i + 1].clone();
                    i += 2;
                }
            }
            "--id" => {
                if (i + 1 < args.len()) {
                    instance_id_arg = args[i + 1].clone();
                    i += 2;
                }
            }
            "--image" => {
                if (i + 1 < args.len()) {
                    image_str = args[i + 1].clone();
                    i += 2;
                }
            }
            "--dns-port" => {
                if (i + 1 < args.len()) {
                    dns_port_str = args[i + 1].clone();
                    i += 2;
                }
            }
            "--domains" => {
                if (i + 1 < args.len()) {
                    domains_str = args[i + 1].clone();
                    i += 2;
                }
            }
            "--ips" => {
                if (i + 1 < args.len()) {
                    ips_str = args[i + 1].clone();
                    i += 2;
                }
            }
            "--sandbox-id" => {
                if (i + 1 < args.len()) {
                    if let Ok(sid) = args[i + 1].parse::<u32>() {
                        sandbox_id_override = Some(sid);
                    }
                    i += 2;
                }
            }
            "--suffix" => {
                if (i + 1 < args.len()) {
                    suffix_arg = args[i + 1].clone();
                    i += 2;
                }
            }
            "--replica-index" => {
                if (i + 1 < args.len()) {
                    if let Ok(idx) = args[i + 1].parse::<usize>() {
                        replica_index_arg = Some(idx);
                    }
                    i += 2;
                }
            }
            "--no-nginx" => {
                // Legacy no-op flag retained for caller compatibility.
                i += 1;
            }
            "--dry-run" => {
                dry_run_flag = true;
                i += 1;
            }
            "--net-only" => {
                net_only_flag = true;
                i += 1;
            }
            "--allow-private-dns" => {
                allow_private_dns_flag = true;
                i += 1;
            }
            "--ready-file" => {
                if (i + 1 < args.len()) {
                    ready_file_opt = Some(args[i + 1].clone());
                    i += 2;
                }
            }
            "--" => {
                command_parts = args[i + 1..].to_vec();
                break;
            }
            _ => {
                i += 1;
            }
        }
    }

    if (config_path_str.is_empty()) {
        return Err("config path not specified.".to_string());
    }

    let config_path = Path::new(&config_path_str);
    let mut instance_id = String::new();
    let mut runtime = "node".to_string();
    let mut config_domains = Vec::new();
    let mut config_ips = Vec::new();
    let mut config_ports: HashMap<String, String> = HashMap::new();
    let mut config_health_check_port: Option<u16> = None;
    let mut config_mounts: Vec<String> = Vec::new();
    let mut config_workdir: Option<String> = None;
    let mut config_vpn: Option<system::VpnSandboxConfig> = None;
    let mut config_runtime_image = "ubuntu".to_string();
    let mut config_sandbox_id: Option<u32> = None;
    let mut config_package = String::new();
    let mut config_version = String::new();
    let mut config_limits: Option<system::PodLimits> = None;
    let mut config_replicas: Option<system::ReplicasConfig> = None;
    let mut config_isolation: Option<String> = None;
    let mut config_egress_log_override: Option<PathBuf> = None;
    let mut config_egress_bandwidth_kbps: Option<u32> = None;
    let mut config_ingress_bandwidth_kbps: Option<u32> = None;

    let parent = config_path
        .parent()
        .unwrap_or_else(|| Path::new("/var/lib/aether"));
    let pod_dir = if !instance_id_arg.is_empty() {
        parent.join("instances").join(&instance_id_arg)
    } else {
        std::env::current_dir().unwrap_or_default()
    };

    let env_vars = system::crypto::load_instance_env(&instance_id_arg).unwrap_or_default();

    if (config_path.exists()) {
        let content = fs::read_to_string(config_path).unwrap_or_default();
        let extension = config_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        let config: ConfigValue = if (extension == "yaml" || extension == "yml") {
            parse_yaml(&content).unwrap_or(ConfigValue::Null)
        } else {
            webergency_stack_core::codec::json::from_str(&content).unwrap_or(ConfigValue::Null)
        };

        if !instance_id_arg.is_empty() && !net_only_flag {
            let entry = config.get(&instance_id_arg).unwrap_or(&ConfigValue::Null);
            if entry.is_null() {
                return Err(format!(
                    "instance ID '{}' not found in registry file '{}'.",
                    instance_id_arg, config_path_str
                ));
            }

            instance_id = instance_id_arg.clone();

            let version = entry
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("1.0.0")
                .to_string();
            let package = entry
                .get("package")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            config_version = version.clone();
            config_package = package.clone();
            config_runtime_image = format!(
                "aether-{}:{}",
                package.replace("@", "").replace("/", "__"),
                version
            );

            if let Some(sb) = entry.get("sandbox") {
                if let Some(sid) = sb.get("id").and_then(|v| v.as_u64()) {
                    config_sandbox_id = Some(sid as u32);
                }

                if let Some(limits_val) = sb.get("limits") {
                    config_limits = webergency_stack_core::codec::json::from_value(limits_val).ok();
                }

                if let Some(cmd_arr) = sb.get("command").and_then(|v| v.as_array()) {
                    command_parts = cmd_arr
                        .iter()
                        .map(|v| v.as_str().unwrap_or("").to_string())
                        .collect();
                }

                if let Some(doms) = sb.get("allowedDomains").and_then(|v| v.as_array()) {
                    config_domains = doms
                        .iter()
                        .map(|v| v.as_str().unwrap_or("").to_string())
                        .collect();
                }

                if let Some(ips) = sb.get("allowedIPs").and_then(|v| v.as_array()) {
                    config_ips = ips
                        .iter()
                        .map(|v| v.as_str().unwrap_or("").to_string())
                        .collect();
                }

                if let Some(ports) = sb.get("ports").and_then(|v| v.as_object()) {
                    for (k, v) in ports {
                        if let Some(val) = v.as_str() {
                            config_ports.insert(k.clone(), val.to_string());
                        }
                    }
                }

                if let Some(p) = system::extract_health_check(sb)
                    .and_then(|hc| hc.port)
                    .filter(|&p| p > 0)
                {
                    config_health_check_port = Some(p);
                }

                if let Some(img) = sb.get("image").and_then(|v| v.as_str())
                    && !img.trim().is_empty()
                {
                    config_runtime_image = img.trim().to_string();
                }

                if let Some(mounts) = sb
                    .get("mounts")
                    .or_else(|| sb.get("volumes"))
                    .and_then(|v| v.as_array())
                {
                    config_mounts = mounts
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect();
                }

                if let Some(wd) = sb.get("workdir").and_then(|v| v.as_str())
                    && !wd.trim().is_empty()
                {
                    config_workdir = Some(wd.trim().to_string());
                }

                if let Some(vpn) = sb.get("vpn") {
                    config_vpn = webergency_stack_core::codec::json::from_value(vpn).ok();
                }

                if let Some(rep_val) = sb.get("replicas") {
                    config_replicas = webergency_stack_core::codec::json::from_value(rep_val).ok();
                }

                if let Some(iso) = sb
                    .get("isolation")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    config_isolation = Some(iso);
                }
            }
        } else {
            if let Some(sid) = config.get("sandboxId").and_then(|v| v.as_u64()) {
                config_sandbox_id = Some(sid as u32);
            }

            if let Some(n) = config.get("id").and_then(|v| v.as_str()) {
                instance_id = n.to_string();
            } else if !instance_id_arg.is_empty() {
                instance_id = instance_id_arg.clone();
            }

            if let Some(elp) = config
                .get("egressLogPath")
                .or_else(|| config.get("egress_log_path"))
                .and_then(|v| v.as_str())
                && !elp.trim().is_empty()
            {
                config_egress_log_override = Some(PathBuf::from(elp.trim()));
            }
            config_egress_bandwidth_kbps = config
                .get("egressBandwidthKbps")
                .or_else(|| config.get("egress_bandwidth_kbps"))
                .and_then(|v| v.as_u64())
                .map(|n| n as u32);
            config_ingress_bandwidth_kbps = config
                .get("ingressBandwidthKbps")
                .or_else(|| config.get("ingress_bandwidth_kbps"))
                .and_then(|v| v.as_u64())
                .map(|n| n as u32);

            if let Some(c) = config.get("container") {
                if let Some(r) = c.get("runtime").and_then(|v| v.as_str()) {
                    runtime = r.to_string();
                }

                if let Some(img) = c.get("image").and_then(|v| v.as_str()) {
                    config_runtime_image = img.to_string();
                }

                if let Some(doms) = c
                    .get("allowedDomains")
                    .or_else(|| c.get("domains"))
                    .and_then(|v| v.as_array())
                {
                    config_domains = doms
                        .iter()
                        .map(|v| v.as_str().unwrap_or("").to_string())
                        .collect();
                }

                if let Some(ips) = c
                    .get("allowedIPs")
                    .or_else(|| c.get("ips"))
                    .and_then(|v| v.as_array())
                {
                    config_ips = ips
                        .iter()
                        .map(|v| v.as_str().unwrap_or("").to_string())
                        .collect();
                }

                for (k, v) in system::extract_ports_map(c) {
                    config_ports.entry(k).or_insert(v);
                }

                if config_health_check_port.is_none()
                    && let Some(p) = system::extract_health_check(c)
                        .and_then(|hc| hc.port)
                        .filter(|&p| p > 0)
                {
                    config_health_check_port = Some(p);
                }

                if let Some(img) = c.get("image").and_then(|v| v.as_str())
                    && !img.trim().is_empty()
                {
                    config_runtime_image = img.trim().to_string();
                }

                if let Some(mounts) = c
                    .get("mounts")
                    .or_else(|| c.get("volumes"))
                    .and_then(|v| v.as_array())
                {
                    config_mounts = mounts
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect();
                }

                if let Some(wd) = c.get("workdir").and_then(|v| v.as_str())
                    && !wd.trim().is_empty()
                {
                    config_workdir = Some(wd.trim().to_string());
                }

                if let Some(vpn) = c.get("vpn") {
                    config_vpn = webergency_stack_core::codec::json::from_value(vpn).ok();
                }
            } else {
                if let Some(img) = config.get("image").and_then(|v| v.as_str()) {
                    config_runtime_image = img.to_string();
                }

                let (doms, ips) = extract_flat_allowlists(&config);
                if !doms.is_empty() {
                    config_domains = doms;
                }
                if !ips.is_empty() {
                    config_ips = ips;
                }

                for (k, v) in system::extract_ports_map(&config) {
                    config_ports.entry(k).or_insert(v);
                }

                if config_health_check_port.is_none()
                    && let Some(p) = system::extract_health_check(&config)
                        .and_then(|hc| hc.port)
                        .filter(|&p| p > 0)
                {
                    config_health_check_port = Some(p);
                }

                if let Some(img) = config.get("image").and_then(|v| v.as_str())
                    && !img.trim().is_empty()
                {
                    config_runtime_image = img.trim().to_string();
                }

                if let Some(mounts) = config
                    .get("mounts")
                    .or_else(|| config.get("volumes"))
                    .and_then(|v| v.as_array())
                {
                    config_mounts = mounts
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect();
                }

                if let Some(wd) = config.get("workdir").and_then(|v| v.as_str())
                    && !wd.trim().is_empty()
                {
                    config_workdir = Some(wd.trim().to_string());
                }

                if let Some(vpn) = config.get("vpn") {
                    config_vpn = webergency_stack_core::codec::json::from_value(vpn).ok();
                }
            }

            config_replicas = system::extract_replicas_config(&config);
        }
    }

    if (instance_id.is_empty()) {
        instance_id = pod_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "unnamed".to_string());
    }

    if (command_parts.is_empty()) {
        if (runtime == "bun") {
            command_parts = vec!["bun".to_string(), "run".to_string(), "index.js".to_string()];
        } else if (runtime == "deno") {
            command_parts = vec![
                "deno".to_string(),
                "run".to_string(),
                "--allow-net".to_string(),
                "index.js".to_string(),
            ];
        } else {
            command_parts = vec!["node".to_string(), ".".to_string()];
        }
    }

    if (image_str.is_empty()) {
        if (config_runtime_image == "ubuntu") {
            if (runtime == "bun") {
                image_str = "oven/bun:alpine".to_string();
            } else if (runtime == "deno") {
                image_str = "denoland/deno:alpine".to_string();
            } else {
                image_str = "node:alpine".to_string();
            }
        } else {
            image_str = config_runtime_image;
        }
    }

    if (!domains_str.is_empty()) {
        for d in domains_str
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            config_domains.push(d.to_string());
        }
    }

    if (!ips_str.is_empty()) {
        for ip in ips_str
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            config_ips.push(ip.to_string());
        }
    }

    let mut resolved_domains = Vec::new();
    for d in config_domains {
        let mut resolved = d.clone();
        for (k, v) in &env_vars {
            let pattern = format!("${}", k);
            resolved = resolved.replace(&pattern, v);
        }
        resolved_domains.push(resolved);
    }
    let whitelist_patterns = resolved_domains;
    let sandbox_id = sandbox_id_override
        .or(config_sandbox_id)
        .ok_or_else(|| "sandboxId not specified".to_string())?;
    let is_linux = std::env::consts::OS == "linux";
    let is_dry_run = dry_run_flag || !is_linux;

    let effective_instance_id = if suffix_arg.is_empty() {
        instance_id.clone()
    } else {
        format!("{}_{}", instance_id, suffix_arg)
    };

    let daemon_config = system::load_daemon_config();
    let container_tool = if daemon_config.runtime == "docker" {
        "docker".to_string()
    } else {
        "podman".to_string()
    };

    // Validate (and if configured, prepare) isolation runtime BEFORE creating netns/veth/nftables
    // or staging decrypted secrets in /dev/shm.
    let instance_isolation =
        system::parse_task_isolation(config_isolation.as_deref().unwrap_or("oci"))?;
    if !is_dry_run && !net_only_flag {
        system::ensure_isolation_ready(
            instance_isolation,
            daemon_config.task_policy.auto_install_isolation,
        )?;
    }

    let mut dns_port = 53;

    if (!dns_port_str.is_empty()) {
        dns_port = dns_port_str.parse::<u16>().unwrap_or(53);
    } else if (is_dry_run) {
        dns_port = 5300 + sandbox_id as u16;
    }

    let (gw_ip, client_ip) = system::get_sandbox_ips(sandbox_id);
    println!("Initializing sandbox wrapper...");
    println!("Sandbox ID allocated: {}", sandbox_id);
    println!("Effective Instance ID: {}", effective_instance_id);
    println!("Gateway IP: {}", gw_ip);
    println!("Client IP: {}", client_ip);
    println!("Container Image: {}", image_str);
    println!("Allowed domains: {}", whitelist_patterns.join(", "));
    println!("Allowed IP addresses: {}\n", config_ips.join(", "));

    println!("Setting up network namespaces and firewall rules...");

    let mut resource_guard = SandboxResourceGuard::new(
        effective_instance_id.clone(),
        sandbox_id,
        is_dry_run,
        container_tool.clone(),
    );

    if !is_dry_run {
        // Targeted check: remove colliding netns/tables if lingering (R12)
        if system::check_netns_exists(&effective_instance_id) {
            let my_pid = std::process::id();
            let procs = system::metrics::find_instance_processes_fast();
            let other_alive = procs.iter().any(|p| {
                p.pid != my_pid
                    && system::container::matches_instance_process(
                        &p.command,
                        &effective_instance_id,
                        None,
                    )
            });
            if other_alive {
                // Wait briefly for previous sandbox wrapper to fully exit
                for _ in 0..20 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let current = system::metrics::find_instance_processes_fast();
                    if !current.iter().any(|p| {
                        p.pid != my_pid
                            && system::container::matches_instance_process(
                                &p.command,
                                &effective_instance_id,
                                None,
                            )
                    }) {
                        break;
                    }
                }
            }
            let _ = system::teardown_sandbox_network(&effective_instance_id, sandbox_id);
        }
        if system::check_nft_table_exists(&effective_instance_id) {
            let _ = system::teardown_nftables_pod(&effective_instance_id);
        }

        // Fast zero-fork Netlink network setup (< 25ms)
        resource_guard.network_created = true;
        system::setup_sandbox_network(&effective_instance_id, sandbox_id)
            .map_err(|e| format!("Failed during sandbox network setup: {}", e))?;

        if (config_egress_bandwidth_kbps.is_some() || config_ingress_bandwidth_kbps.is_some())
            && let Err(e) = system::apply_sandbox_bandwidth_limits(
                &effective_instance_id,
                sandbox_id,
                config_egress_bandwidth_kbps,
                config_ingress_bandwidth_kbps,
            )
        {
            eprintln!(
                "Warning: Failed to apply tc bandwidth limits for '{}': {}",
                effective_instance_id, e
            );
        }

        // Atomic nftables ruleset commit (< 2ms)
        let nft_rules = system::generate_nftables_rules(
            &effective_instance_id,
            sandbox_id,
            dns_port,
            &config_ips,
            config_vpn.as_ref(),
            &whitelist_patterns,
        )
        .map_err(|e| format!("Failed to generate nftables ruleset: {}", e))?;

        resource_guard.nft_created = true;
        system::apply_nftables_rules(&nft_rules)
            .map_err(|e| format!("Failed to apply nftables ruleset: {}", e))?;
    } else {
        println!(
            "[DRY RUN] Simulating sandbox network and nftables rules for {}",
            effective_instance_id
        );
    }

    let listen_host = if is_dry_run {
        "127.0.0.1".to_string()
    } else {
        gw_ip.clone()
    };
    let listen_addr_str = format!("{}:{}", listen_host, dns_port);
    let std_udp_socket = UdpSocket::bind(&listen_addr_str)
        .map_err(|e| format!("Failed to bind UDP DNS socket {}: {}", listen_addr_str, e))?;
    std_udp_socket
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set UDP DNS socket non-blocking: {}", e))?;
    let udp_socket = Arc::new(
        webergency_stack_core::net::UdpSocket::from_std(std_udp_socket)
            .map_err(|e| format!("Failed to wrap UDP socket: {}", e))?,
    );
    let tcp_listener = webergency_stack_core::net::TcpListener::bind(&listen_addr_str)
        .map_err(|e| format!("Failed to bind TCP DNS listener {}: {}", listen_addr_str, e))?;
    println!("DNS UDP+TCP Proxy listening on {}", listen_addr_str);

    let system_dns = get_system_dns();
    println!("Using upstream DNS server for relay: {}", system_dns);
    let upstream_addr = parse_upstream_dns_addr(&system_dns);

    let allowed_ips_set = Arc::new(Mutex::new(BoundedIpCache::new(5000, &config_ips)));
    let egress_log_path = config_egress_log_override
        .clone()
        .unwrap_or_else(|| pod_dir.join("egress.log"));

    let p1 = std::path::PathBuf::from(&config_path_str);
    let p2 = if let Some(parent) = p1.parent() {
        parent
            .join("instances")
            .join(&instance_id)
            .join("config.json")
    } else {
        std::path::PathBuf::from("/var/lib/aether/instances")
            .join(&instance_id)
            .join("config.json")
    };
    let initial_mtime = {
        let mut highest = fs::metadata(&p1)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        if let Ok(m) = fs::metadata(&p2).and_then(|m| m.modified())
            && m > highest
        {
            highest = m;
        }
        highest
    };

    let dns_ctx = Arc::new(DnsProxyContext {
        allowed_ips: allowed_ips_set.clone(),
        domain_rules: Mutex::new(DomainRules {
            raw_patterns: whitelist_patterns.clone(),
            parsed_rules: parse_domain_allow_rules(&whitelist_patterns),
            last_mtime: initial_mtime,
            last_mtime_check: None,
        }),
        dns_cache: Mutex::new(HashMap::new()),
        nft_apply_lock: webergency_stack_core::rt::sync::AsyncMutex::new(()),
        egress_log_handle: Mutex::new(None),
        upstream_addr,
        instance_id: instance_id.clone(),
        effective_instance_id: effective_instance_id.clone(),
        config_path_str: config_path_str.clone(),
        p1,
        p2,
        env_vars: env_vars.clone(),
        egress_log_path: egress_log_path.clone(),
        is_dry_run,
        block_private_dns_answers: !allow_private_dns_flag,
        explicit_allowed_ips: config_ips.clone(),
        semaphore: webergency_stack_core::rt::sync::Semaphore::new(64),
    });

    // Spawn concurrent UDP DNS listener
    {
        let udp_sock = udp_socket.clone();
        let ctx = dns_ctx.clone();
        webergency_stack_core::rt::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                if let Ok((amt, src)) = udp_sock.recv_from(&mut buf).await {
                    let packet = buf[..amt].to_vec();
                    let sock_clone = udp_sock.clone();
                    let ctx_clone = ctx.clone();
                    webergency_stack_core::rt::spawn(async move {
                        let _permit = ctx_clone.semaphore.acquire().await;
                        if let Some(resp) =
                            process_dns_query(ctx_clone.clone(), packet, src, false).await
                        {
                            let _ = sock_clone.send_to(&resp, src).await;
                        }
                    });
                }
            }
        });
    }

    // Spawn concurrent TCP DNS listener (RFC 1035 / RFC 7766 2-byte length prefix with connection reuse)
    {
        let ctx = dns_ctx.clone();
        webergency_stack_core::rt::spawn(async move {
            loop {
                if let Ok((mut stream, src)) = tcp_listener.accept().await {
                    let _ = stream.set_nodelay(true);
                    let ctx_clone = ctx.clone();
                    webergency_stack_core::rt::spawn(async move {
                        let _permit = ctx_clone.semaphore.acquire().await;
                        loop {
                            let mut len_buf = [0u8; 2];
                            if !matches!(
                                webergency_stack_core::rt::time::timeout(
                                    Duration::from_secs(3),
                                    stream.read_exact(&mut len_buf)
                                )
                                .await,
                                Ok(Ok(_))
                            ) {
                                break;
                            }
                            let msg_len = u16::from_be_bytes(len_buf) as usize;
                            if !(12..=65535).contains(&msg_len) {
                                break;
                            }
                            let mut msg_buf = vec![0u8; msg_len];
                            if !matches!(
                                webergency_stack_core::rt::time::timeout(
                                    Duration::from_secs(3),
                                    stream.read_exact(&mut msg_buf)
                                )
                                .await,
                                Ok(Ok(_))
                            ) {
                                break;
                            }
                            if let Some(resp) =
                                process_dns_query(ctx_clone.clone(), msg_buf, src, true).await
                            {
                                let mut frame = Vec::with_capacity(2 + resp.len());
                                frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                                frame.extend_from_slice(&resp);
                                if stream.write_all(&frame).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                            } else {
                                break;
                            }
                        }
                    });
                }
            }
        });
    }

    if let Some(ref ready_path_str) = ready_file_opt {
        let ready_path = Path::new(ready_path_str);
        if let Some(parent_dir) = ready_path.parent() {
            let _ = fs::create_dir_all(parent_dir);
        }
        let tmp_ready = PathBuf::from(format!("{}.tmp", ready_path_str));
        if fs::write(&tmp_ready, b"ready\n").is_ok() {
            let _ = fs::rename(&tmp_ready, ready_path);
        }
    }

    if net_only_flag {
        println!(
            "Network-only allowlist sandbox ready for '{}' (sandbox_id={}). Waiting for shutdown signal...",
            effective_instance_id, sandbox_id
        );
        let shutdown = webergency_stack_core::sys::daemon::ShutdownCoordinator::new();
        shutdown.install_signal_handlers();
        let shutdown_token = shutdown.subscribe();
        shutdown_token.wait_async().await;
        println!(
            "\nReceived shutdown signal. Tearing down network-only sandbox '{}'...",
            effective_instance_id
        );
        // `resource_guard` Drop tears down nftables and netns cleanly.
        return Ok(());
    }

    let mut volume_flags = Vec::new();
    let mut custom_mounts_storage = false;

    for raw_mount in &config_mounts {
        match system::validate_bind_mount(raw_mount) {
            Ok(valid) => {
                if valid.split(':').nth(1) == Some("/app/storage") {
                    custom_mounts_storage = true;
                }
                volume_flags.push(valid);
            }
            Err(err) => {
                eprintln!("[SANDBOX] Skipping invalid bind mount '{}': {}", raw_mount, err);
            }
        }
    }

    // Automatically create and mount /app/storage unless overridden by a custom mount
    if !custom_mounts_storage {
        let auto_storage_path = pod_dir.join("storage");
        let _ = fs::create_dir_all(&auto_storage_path);
        volume_flags.push(format!(
            "{}:/app/storage:Z",
            auto_storage_path.to_string_lossy()
        ));
    }

    let validated_workdir = config_workdir
        .as_deref()
        .and_then(|w| system::validate_workdir(w).ok());

    // Stage decrypted environment variables into a 0600 tmpfs file
    let staged_env = StagedEnvFile::create(&effective_instance_id, &env_vars);
    let tmpfs_env_path = staged_env.as_ref().map(|s| s.path.clone());

    // Signal aether-ingress to reload routes/upstreams when ports are published.
    if !is_dry_run && !config_ports.is_empty() {
        system::notify_ingress_reload_with_reason("sandbox_started");
    }

    let replica_count = config_replicas
        .as_ref()
        .map(|r| std::cmp::max(r.count, 1))
        .unwrap_or(1);
    let replica_mode = config_replicas
        .as_ref()
        .map(|r| r.mode.as_str())
        .unwrap_or("pod");
    let port_step = config_replicas.as_ref().map(|r| r.port_step).unwrap_or(1);
    let is_process_mode = replica_mode == "process" && replica_count > 1;

    let base_port: u16 = system::select_primary_port(&config_ports, config_health_check_port);

    let log_path = pod_dir.join("instance.log");
    write_log_marker(&log_path, "Instance started");

    if is_process_mode {
        if is_dry_run {
            let eff_step = if port_step == 0 { 1 } else { port_step };
            for w in 0..replica_count {
                let worker_port = base_port.saturating_add(w as u16 * eff_step);
                let worker_extra_envs = [
                    ("PORT", worker_port.to_string()),
                    ("WORKER_ID", w.to_string()),
                    ("REPLICA_INDEX", w.to_string()),
                    ("AETHER_REPLICA_COUNT", replica_count.to_string()),
                    ("AETHER_REPLICA_MODE", "process".to_string()),
                    ("AETHER_PORT_STEP", eff_step.to_string()),
                ];

                let mut sim_dir = pod_dir.clone();
                if let Some(path_str) = pod_dir.to_str()
                    && path_str.contains("sandbox/instances")
                {
                    let pkg_dir_str = path_str.replace("sandbox/instances", "sandbox/packages");
                    let pkg_dir = Path::new(&pkg_dir_str);
                    if pkg_dir.exists() {
                        sim_dir = pkg_dir.to_path_buf();
                    }
                }

                println!(
                    "Launching dry-run worker [{}] simulation: port {} in {}",
                    w,
                    worker_port,
                    sim_dir.to_string_lossy()
                );

                let mut cmd = Command::new(&command_parts[0]);
                cmd.args(&command_parts[1..])
                    .current_dir(&sim_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                if !config_package.is_empty() {
                    cmd.env("npm_package_name", &config_package);
                }
                if !config_version.is_empty() {
                    cmd.env("npm_package_version", &config_version);
                }
                for (k, v) in &env_vars {
                    cmd.env(k, v);
                }
                for (k, v) in &worker_extra_envs {
                    cmd.env(k, v);
                }

                let mut child_proc = cmd
                    .spawn()
                    .map_err(|e| format!("Failed to spawn local simulation worker process: {}", e))?;
                let stdout = child_proc.stdout.take();
                let stderr = child_proc.stderr.take();
                spawn_log_forwarders(
                    stdout,
                    stderr,
                    log_path.clone(),
                    Some(format!("Worker {}", w)),
                );
                resource_guard.children.push(child_proc);
            }
        } else {
            // Single container running `replica_count` supervised worker processes.
            let container_name = format!("aether-{}", effective_instance_id);
            let eff_step = if port_step == 0 { 1 } else { port_step };
            let supervisor_cmd = build_process_mode_supervisor_command(
                replica_count,
                base_port,
                eff_step,
                &command_parts,
            );
            let supervisor_envs = [
                ("AETHER_REPLICA_MODE", "process".to_string()),
                ("AETHER_REPLICA_COUNT", replica_count.to_string()),
                ("AETHER_PORT_STEP", eff_step.to_string()),
            ];

            run_cmd_args(&container_tool, &["rm", "-f", &container_name], is_dry_run);

            let podman_args = get_podman_args(
                sandbox_id,
                &image_str,
                &supervisor_cmd,
                &volume_flags,
                &effective_instance_id,
                &config_package,
                &config_version,
                config_limits.as_ref(),
                tmpfs_env_path.as_deref(),
                Some(&supervisor_envs),
                Some(&container_name),
                validated_workdir.as_deref(),
                instance_isolation,
            );

            println!(
                "Launching {} supervised multi-process ({}x) container sandbox: {}",
                container_tool, replica_count, container_name
            );

            let mut child_proc = Command::new(&container_tool)
                .args(&podman_args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("Failed to spawn multi-process container sandbox: {}", e))?;

            resource_guard.spawned_containers.push(container_name);
            let stdout = child_proc.stdout.take();
            let stderr = child_proc.stderr.take();
            spawn_log_forwarders(stdout, stderr, log_path.clone(), None);
            resource_guard.children.push(child_proc);
        }
    } else {
        let (_worker_port, log_prefix, extra_envs) = if let Some(idx) = replica_index_arg {
            // Pod mode: each replica has its own isolated netns/IP and binds `base_port`.
            (
                base_port,
                Some(format!("Replica {}", idx)),
                vec![
                    ("PORT", base_port.to_string()),
                    ("WORKER_ID", idx.to_string()),
                    ("REPLICA_INDEX", idx.to_string()),
                    ("AETHER_REPLICA_COUNT", replica_count.to_string()),
                    ("AETHER_REPLICA_MODE", "pod".to_string()),
                ],
            )
        } else {
            (base_port, None, vec![("PORT", base_port.to_string())])
        };

        if is_dry_run {
            let mut sim_dir = pod_dir.clone();
            if let Some(path_str) = pod_dir.to_str()
                && path_str.contains("sandbox/instances")
            {
                let pkg_dir_str = path_str.replace("sandbox/instances", "sandbox/packages");
                let pkg_dir = Path::new(&pkg_dir_str);
                if pkg_dir.exists() {
                    sim_dir = pkg_dir.to_path_buf();
                }
            }

            println!("========================================");
            println!("             DRY RUN MODE               ");
            println!("========================================");
            println!("Dry-run sandbox mode active. DNS proxy is running.");
            println!(
                "Launching local simulation of pod command: {} in {}",
                command_parts.join(" "),
                sim_dir.to_string_lossy()
            );

            let mut cmd = Command::new(&command_parts[0]);
            cmd.args(&command_parts[1..])
                .current_dir(&sim_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if !config_package.is_empty() {
                cmd.env("npm_package_name", &config_package);
            }
            if !config_version.is_empty() {
                cmd.env("npm_package_version", &config_version);
            }
            for (k, v) in &env_vars {
                cmd.env(k, v);
            }
            for (k, v) in &extra_envs {
                cmd.env(k, v);
            }

            let mut child_proc = cmd
                .spawn()
                .map_err(|e| format!("Failed to spawn local simulation process: {}", e))?;
            let stdout = child_proc.stdout.take();
            let stderr = child_proc.stderr.take();
            spawn_log_forwarders(stdout, stderr, log_path.clone(), log_prefix);
            resource_guard.children.push(child_proc);
        } else {
            let container_name = format!("aether-{}", effective_instance_id);

            run_cmd_args(&container_tool, &["rm", "-f", &container_name], is_dry_run);

            let podman_args = get_podman_args(
                sandbox_id,
                &image_str,
                &command_parts,
                &volume_flags,
                &effective_instance_id,
                &config_package,
                &config_version,
                config_limits.as_ref(),
                tmpfs_env_path.as_deref(),
                Some(&extra_envs),
                None,
                validated_workdir.as_deref(),
                instance_isolation,
            );

            println!(
                "Launching {} sandbox: {} {}",
                container_tool,
                container_tool,
                podman_args.join(" ")
            );

            let mut child_proc = Command::new(&container_tool)
                .args(&podman_args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("Failed to spawn container sandbox: {}", e))?;

            resource_guard.spawned_containers.push(container_name);
            let stdout = child_proc.stdout.take();
            let stderr = child_proc.stderr.take();
            spawn_log_forwarders(stdout, stderr, log_path.clone(), log_prefix);
            resource_guard.children.push(child_proc);
        }
    }

    // Unlink decrypted tmpfs file from RAM once container tool has initialized
    if !is_dry_run && staged_env.is_some() {
        let check_container = format!("aether-{}", effective_instance_id);
        for _ in 0..15 {
            let status = Command::new(&container_tool)
                .args([
                    "inspect",
                    "--format",
                    "{{.State.Running}}",
                    &check_container,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if status.is_ok_and(|s| s.success()) {
                break;
            }
            if resource_guard
                .children
                .iter_mut()
                .any(|c| matches!(c.try_wait(), Ok(Some(_))))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    drop(staged_env);

    let mut children = resource_guard.take_children();
    let instance_id_for_cleanup = effective_instance_id.clone();
    let log_path_for_cleanup = log_path.clone();
    let cleanup = move |guard: &mut SandboxResourceGuard| {
        println!("\n--- Cleaning up sandbox resources ---");

        let config = system::load_daemon_config();
        let tool = if config.runtime == "docker" {
            "docker"
        } else {
            "podman"
        };

        let container_name = format!("aether-{}", instance_id_for_cleanup);
        run_cmd_args(tool, &["stop", "-t", "1", &container_name], is_dry_run);
        run_cmd_args(tool, &["rm", "-f", &container_name], is_dry_run);

        if !is_dry_run {
            let _ = system::teardown_nftables_pod(&instance_id_for_cleanup);
            let _ = system::teardown_sandbox_network(&instance_id_for_cleanup, sandbox_id);
            system::notify_ingress_reload_with_reason("sandbox_stopped");
        }
        guard.disarm();
        write_log_marker(&log_path_for_cleanup, "Instance stopped");
        println!("Cleanup completed. Exiting.");
    };

    let (wait_tx, wait_rx) = webergency_stack_core::rt::sync::oneshot::channel();
    std::thread::spawn(move || {
        loop {
            let mut exited_idx = None;
            let mut exited_status = None;
            for (idx, child) in children.iter_mut().enumerate() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        exited_idx = Some(idx);
                        exited_status = Some(status);
                        break;
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
            if let Some(status) = exited_status {
                if let Some(idx) = exited_idx {
                    println!("Worker process [{}] exited with status: {}", idx, status);
                }
                let _ = wait_tx.send(Some(status));
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });

    let shutdown = webergency_stack_core::sys::daemon::ShutdownCoordinator::new();
    shutdown.install_signal_handlers();
    let shutdown_token = shutdown.subscribe();

    let received_signal = webergency_stack_core::rt::select! {
        _ = shutdown_token.wait_async() => {
            println!( "\nReceived shutdown signal." );
            true
        },
        result = wait_rx => {
            if let Ok( Some( s ) ) = result
            {
                println!( "Sandbox process exited with status: {}", s );
            }
            false
        },
    };

    if received_signal {
        let config = system::load_daemon_config();
        let container_tool = if config.runtime == "docker" {
            "docker"
        } else {
            "podman"
        };

        let container_name = format!("aether-{}", effective_instance_id);
        run_cmd_args(
            container_tool,
            &["kill", "--signal", "TERM", &container_name],
            is_dry_run,
        );

        println!("Waiting for containers to stop...");
        std::thread::sleep(Duration::from_millis(500));

        run_cmd_args(
            container_tool,
            &["stop", "-t", "1", &container_name],
            is_dry_run,
        );
    }

    cleanup(&mut resource_guard);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{
        make_dns_refused, matches_domain_pattern, parse_dns_answers_v4,
        verify_upstream_dns_response,
    };
    use crate::nft::build_nft_set_batch;

    #[test]
    fn test_default_resource_limits_emit_runtime_flags() {
        let daemon = system::AetherConfig::default();
        let cpu = None.or(daemon.cpu_limit);
        let memory = None::<String>.or(daemon.memory_limit);
        let args = system::runtime_limit_args(cpu, memory.as_deref());
        assert!(args.iter().any(|flag| flag == "--cpus=1"));
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "-m" && pair[1] == "512m")
        );
    }

    #[test]
    fn test_matches_domain_exact() {
        assert!(matches_domain_pattern("google.com", "google.com"));
        assert!(matches_domain_pattern("Google.COM", "google.com"));
        assert!(!matches_domain_pattern("www.google.com", "google.com"));
        assert!(!matches_domain_pattern("api.sub.google.com", "google.com"));
        assert!(!matches_domain_pattern("evilgoogle.com", "google.com"));
        assert!(!matches_domain_pattern("google.com.evil", "google.com"));
    }

    #[test]
    fn test_matches_domain_wildcard() {
        assert!(matches_domain_pattern("foo.example.com", "*.example.com"));
        assert!(matches_domain_pattern(
            "bar.baz.example.com",
            "*.example.com"
        ));
        assert!(matches_domain_pattern("example.com", "*.example.com"));
        assert!(!matches_domain_pattern("evilexample.com", "*.example.com"));
        assert!(!matches_domain_pattern("example.com.evil", "*.example.com"));
        assert!(!matches_domain_pattern("other.com", "*.example.com"));
    }

    #[test]
    fn test_parse_dns_answers_v4() {
        // Minimal DNS response: header + question "a.com" + one A answer 1.2.3.4
        // Header: id=0x0001, flags=0x8180, qd=1, an=1, ns=0, ar=0
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x01]); // id
        buf.extend_from_slice(&[0x81, 0x80]); // flags
        buf.extend_from_slice(&[0x00, 0x01]); // qdcount
        buf.extend_from_slice(&[0x00, 0x01]); // ancount
        buf.extend_from_slice(&[0x00, 0x00]); // nscount
        buf.extend_from_slice(&[0x00, 0x00]); // arcount
        // Question: a.com
        buf.push(1);
        buf.extend_from_slice(b"a");
        buf.push(3);
        buf.extend_from_slice(b"com");
        buf.push(0);
        buf.extend_from_slice(&[0x00, 0x01]); // type A
        buf.extend_from_slice(&[0x00, 0x01]); // class IN
        // Answer: pointer to name, type A, class IN, ttl, rdlength 4, 1.2.3.4
        buf.extend_from_slice(&[0xC0, 0x0C]); // name pointer to offset 12
        buf.extend_from_slice(&[0x00, 0x01]); // type A
        buf.extend_from_slice(&[0x00, 0x01]); // class IN
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // ttl
        buf.extend_from_slice(&[0x00, 0x04]); // rdlength
        buf.extend_from_slice(&[1, 2, 3, 4]);

        let ips = parse_dns_answers_v4(&buf);
        assert_eq!(ips, vec!["1.2.3.4".to_string()]);
    }

    #[test]
    fn test_make_dns_refused() {
        let mut query = Vec::new();
        query.extend_from_slice(&[0x12, 0x34]); // id
        query.extend_from_slice(&[0x01, 0x00]); // flags RD
        query.extend_from_slice(&[0x00, 0x01]); // qdcount
        query.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        query.push(3);
        query.extend_from_slice(b"foo");
        query.push(3);
        query.extend_from_slice(b"com");
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let resp = make_dns_refused(&query);
        assert!(resp.len() >= 12);
        assert_eq!(resp[0], 0x12);
        assert_eq!(resp[1], 0x34);
        assert_eq!(resp[2] & 0x80, 0x80); // QR
        assert_eq!(resp[3] & 0x0F, 0x03); // RCODE NXDOMAIN
        assert_eq!(resp[3] & 0x80, 0x80); // RA=1 (Recursion Available)
        assert_eq!(resp[6], 0); // ancount
        assert_eq!(resp[7], 0);
    }

    #[test]
    fn test_ingress_config_and_server_name_validation() {
        let ingress = system::IngressConfig {
            websocket: Some(true),
            rate_limit: Some("100r/s".to_string()),
            burst: Some(20),
            client_max_body_size: Some("50m".to_string()),
            proxy_timeout_seconds: Some(120),
            drain_timeout_seconds: Some(10),
            security: None,
        };

        assert_eq!(ingress.websocket, Some(true));
        assert_eq!(ingress.rate_limit.as_deref(), Some("100r/s"));
        assert_eq!(ingress.burst, Some(20));
        assert_eq!(ingress.client_max_body_size.as_deref(), Some("50m"));
        assert_eq!(ingress.proxy_timeout_seconds, Some(120));
        assert_eq!(ingress.drain_timeout_seconds, Some(10));
        assert!(system::validate_ingress_server_name("api.example.com").is_ok());
        assert!(system::validate_ingress_server_name("bad host;rm -rf /").is_err());
    }

    #[test]
    fn test_bounded_ip_cache() {
        let mut cache = BoundedIpCache::new(3, &[]);
        cache.insert("1.1.1.1".to_string());
        cache.insert("2.2.2.2".to_string());
        assert_eq!(cache.len(), 2);
        assert!(cache.contains("1.1.1.1"));

        // Add 3rd item (hits capacity)
        let (inserted, evicted) = cache.insert_with_eviction("3.3.3.3".to_string());
        assert!(inserted);
        assert_eq!(evicted, None);
        assert_eq!(cache.len(), 3);

        // Add duplicate (should return false and not evict)
        assert!(!cache.insert("3.3.3.3".to_string()));
        assert_eq!(cache.len(), 3);

        // Add 4th item (should evict 1.1.1.1)
        let (inserted4, evicted4) = cache.insert_with_eviction("4.4.4.4".to_string());
        assert!(inserted4);
        assert_eq!(evicted4.as_deref(), Some("1.1.1.1"));
        assert_eq!(cache.len(), 3);
        assert!(
            !cache.contains("1.1.1.1"),
            "Oldest item 1.1.1.1 should have been evicted"
        );
        assert!(cache.contains("2.2.2.2"));
        assert!(cache.contains("3.3.3.3"));
        assert!(cache.contains("4.4.4.4"));

        let batch = build_nft_set_batch(
            "pod1",
            &["4.4.4.4".to_string()],
            &[("5.5.5.5".to_string(), vec![system::PortRange::Single(443)])],
            &["1.1.1.1".to_string(), "2.2.2.2:80".to_string()],
        );
        assert!(batch.contains("delete element inet aether_pod_pod1 allowed_ips { 1.1.1.1 }"));
        assert!(
            batch.contains("delete element inet aether_pod_pod1 allowed_ports { 2.2.2.2 . 80 }")
        );
        assert!(batch.contains("add element inet aether_pod_pod1 allowed_ips { 4.4.4.4 }"));
        assert!(batch.contains("add element inet aether_pod_pod1 allowed_ports { 5.5.5.5 . 443 }"));
    }

    #[test]
    fn test_bounded_ip_cache_pinned_initial_never_evicted() {
        let mut cache = BoundedIpCache::new(2, &["10.0.0.1".to_string()]);
        assert!(cache.contains("10.0.0.1"));
        assert_eq!(
            cache.insert_with_eviction("10.0.0.1".to_string()),
            (false, None)
        );

        let (ins1, ev1) = cache.insert_with_eviction("1.1.1.1".to_string());
        assert!(ins1);
        assert_eq!(ev1, None);

        let (ins2, ev2) = cache.insert_with_eviction("2.2.2.2".to_string());
        assert!(ins2);
        assert_eq!(ev2, None);

        let (ins3, ev3) = cache.insert_with_eviction("3.3.3.3".to_string());
        assert!(ins3);
        assert_eq!(ev3.as_deref(), Some("1.1.1.1"));
        assert!(
            cache.contains("10.0.0.1"),
            "Pinned initial IP must never be evicted"
        );
        assert!(!cache.contains("1.1.1.1"));
        assert!(cache.contains("2.2.2.2"));
        assert!(cache.contains("3.3.3.3"));

        let (ins4, ev4) = cache.insert_with_eviction("4.4.4.4".to_string());
        assert!(ins4);
        assert_eq!(ev4.as_deref(), Some("2.2.2.2"));
        assert!(
            cache.contains("10.0.0.1"),
            "Pinned initial IP must never be evicted"
        );

        cache.retain_entries(|_| false);
        assert!(
            cache.contains("10.0.0.1"),
            "Pinned initial IP must survive retain_entries"
        );
    }

    #[test]
    fn test_bounded_ip_cache_and_nft_batch_reject_invalid_entries() {
        let cache = BoundedIpCache::new(
            5,
            &[
                "10.0.0.1".to_string(),
                "not_an_ip".to_string(),
                "1.2.3.4:80 }; flush ruleset; #".to_string(),
            ],
        );
        assert_eq!(cache.len(), 1);
        assert!(cache.contains("10.0.0.1"));

        let batch = build_nft_set_batch(
            "pod1",
            &[],
            &[],
            &["1.2.3.4:80 }; flush ruleset; #".to_string()],
        );
        assert!(batch.is_empty());
    }

    #[test]
    fn test_staged_env_file_permissions_and_drop_unlink() {
        let dir =
            std::env::temp_dir().join(format!("aether_staged_env_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut vars = HashMap::new();
        vars.insert("SECRET_KEY".to_string(), "top-secret-value".to_string());

        assert!(StagedEnvFile::create_in_dir("../evil", &vars, &dir).is_none());

        let staged_path;
        {
            let staged = StagedEnvFile::create_in_dir("inst1", &vars, &dir)
                .expect("should create staged env");
            staged_path = staged.path.clone();
            assert!(staged_path.exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&staged_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode, 0o600,
                    "Staged env file must be created with 0600 permissions"
                );
            }
        }
        assert!(
            !staged_path.exists(),
            "Staged env file must be unlinked on Drop"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_verify_upstream_dns_response_rejects_spoofed_txid_and_src() {
        let expected_src: std::net::SocketAddr = "8.8.8.8:53".parse().unwrap();
        let spoofed_src: std::net::SocketAddr = "1.2.3.4:53".parse().unwrap();
        let query = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let valid_resp = [0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        let wrong_txid_resp = [0x99, 0x99, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];

        assert!(verify_upstream_dns_response(
            &query,
            &valid_resp,
            expected_src,
            expected_src
        ));
        assert!(!verify_upstream_dns_response(
            &query,
            &valid_resp,
            spoofed_src,
            expected_src
        ));
        assert!(!verify_upstream_dns_response(
            &query,
            &wrong_txid_resp,
            expected_src,
            expected_src
        ));
    }

    #[test]
    fn test_matches_domain_pattern_wildcard() {
        assert!(matches_domain_pattern("google.com", "*"));
        assert!(matches_domain_pattern("api.ramp.global", "*"));
        assert!(matches_domain_pattern("localhost", "*"));
        assert!(matches_domain_pattern("api.ramp.global", "*.ramp.global"));
        assert!(matches_domain_pattern("ramp.global", "*.ramp.global"));
        assert!(!matches_domain_pattern("evilramp.global", "*.ramp.global"));
        assert!(!matches_domain_pattern("other.com", "*.ramp.global"));
    }

    #[test]
    fn test_nftables_rules_wildcard_and_restricted() {
        let rules_wildcard =
            system::generate_nftables_rules("test_inst", 1, 5301, &[], None, &["*".to_string()])
                .unwrap();
        assert!(rules_wildcard.contains("iifname \"veth_h1_test_in\" accept"));
        assert!(!rules_wildcard.contains("reject with icmpx"));

        let rules_restricted = system::generate_nftables_rules(
            "test_inst",
            1,
            5301,
            &[],
            None,
            &["api.example.com".to_string()],
        )
        .unwrap();
        assert!(
            rules_restricted
                .contains("iifname \"veth_h1_test_in\" reject with icmpx type admin-prohibited")
        );
    }

    #[test]
    fn test_veth_interface_names_in_host_and_netns_batch() {
        let host_batch = system::generate_host_batch("sbkfkv_next", 2);
        // Should contain veth_h2_sbkfkv and veth_s2_sbkfkv
        assert!(host_batch.contains("link add veth_h2_sbkfkv type veth peer name veth_s2_sbkfkv"));
        assert!(host_batch.contains("link set veth_s2_sbkfkv netns aether_ns_sbkfkv_next"));
        assert!(host_batch.contains("link set veth_h2_sbkfkv up"));

        let (veth_host, _) = system::get_veth_names("sbkfkv_next", 2);
        assert_eq!(veth_host, "veth_h2_sbkfkv");
    }

    #[test]
    fn test_get_podman_args_security_hardening() {
        let cmd = vec!["node".to_string(), "index.js".to_string()];
        let volumes = vec!["/host/path:/app/storage:Z".to_string()];
        let args = get_podman_args(
            1,
            "node:18",
            &cmd,
            &volumes,
            "inst123",
            "@corp/api",
            "1.0.0",
            None,
            None,
            None,
            None,
            Some("/workspace"),
            system::TaskIsolation::Oci,
        );

        assert!(args.windows(2).any(|w| w[0] == "-w" && w[1] == "/workspace"));
        assert!(!args.iter().any(|a| a.starts_with("--runtime=")));

        let krun_args = get_podman_args(
            1,
            "node:18",
            &cmd,
            &volumes,
            "inst_krun",
            "@corp/api",
            "1.0.0",
            None,
            None,
            None,
            None,
            Some("/workspace"),
            system::TaskIsolation::Krun,
        );
        assert!(krun_args.contains(&"--runtime=krun".to_string()));

        assert!(args.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--cap-add=NET_BIND_SERVICE".to_string()));
        assert!(args.contains(&"--cap-add=CHOWN".to_string()));
        assert!(args.contains(&"--cap-add=SETUID".to_string()));
        assert!(args.contains(&"--cap-add=SETGID".to_string()));
        assert!(!args.contains(&"--cap-add=DAC_OVERRIDE".to_string()));
        assert!(args.contains(&"--cap-add=KILL".to_string()));
        assert!(args.contains(&"--pids-limit=1024".to_string()));
    }

    #[test]
    fn test_parse_domain_allow_rules() {
        let patterns = vec![
            "google.com".to_string(),
            "domain:80,443,8000-8080".to_string(),
            "*.ramp.global:443".to_string(),
        ];

        let rules = parse_domain_allow_rules(&patterns);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].pattern, "google.com");
        assert!(rules[0].ports.is_empty());

        assert_eq!(rules[1].pattern, "domain");
        assert_eq!(
            rules[1].ports,
            vec![
                system::PortRange::Single(80),
                system::PortRange::Single(443),
                system::PortRange::Range(8000, 8080),
            ]
        );

        assert_eq!(rules[2].pattern, "*.ramp.global");
        assert_eq!(rules[2].ports, vec![system::PortRange::Single(443)]);
    }

    #[test]
    fn test_bounded_ip_cache_with_ports() {
        let initial = vec!["1.1.1.1".to_string(), "2.2.2.2:80,443".to_string()];
        let cache = BoundedIpCache::new(5, &initial);
        assert!(cache.contains("1.1.1.1"));
        assert!(cache.contains("2.2.2.2:80"));
        assert!(cache.contains("2.2.2.2:443"));
        assert!(!cache.contains("2.2.2.2"));
    }

    #[test]
    fn test_parse_dns_answers_v4_and_v6_aaaa() {
        // DNS response with 2 answers: one A (1.2.3.4) and one AAAA (2001:db8::1)
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x01]); // id
        buf.extend_from_slice(&[0x81, 0x80]); // flags
        buf.extend_from_slice(&[0x00, 0x01]); // qdcount = 1
        buf.extend_from_slice(&[0x00, 0x02]); // ancount = 2
        buf.extend_from_slice(&[0x00, 0x00]); // nscount
        buf.extend_from_slice(&[0x00, 0x00]); // arcount
        // Question: a.com AAAA IN
        buf.push(1);
        buf.extend_from_slice(b"a");
        buf.push(3);
        buf.extend_from_slice(b"com");
        buf.push(0);
        buf.extend_from_slice(&[0x00, 0x1C]); // type AAAA (28)
        buf.extend_from_slice(&[0x00, 0x01]); // class IN
        // Answer 1: A record 1.2.3.4
        buf.extend_from_slice(&[0xC0, 0x0C]);
        buf.extend_from_slice(&[0x00, 0x01]); // type A (1)
        buf.extend_from_slice(&[0x00, 0x01]); // class IN
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // ttl
        buf.extend_from_slice(&[0x00, 0x04]); // rdlength 4
        buf.extend_from_slice(&[1, 2, 3, 4]);
        // Answer 2: AAAA record 2001:db8::1
        buf.extend_from_slice(&[0xC0, 0x0C]);
        buf.extend_from_slice(&[0x00, 0x1C]); // type AAAA (28)
        buf.extend_from_slice(&[0x00, 0x01]); // class IN
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // ttl
        buf.extend_from_slice(&[0x00, 0x10]); // rdlength 16
        let ipv6_octets = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        buf.extend_from_slice(&ipv6_octets);

        let ips = crate::dns::parse_dns_answers(&buf);
        assert_eq!(ips, vec!["1.2.3.4".to_string(), "2001:db8::1".to_string()]);
    }

    #[test]
    fn test_bounded_ip_cache_and_nft_batch_dual_stack_ipv6() {
        let initial = vec![
            "2606:4700:4700::1111".to_string(),
            "[2001:4860:4860::8888]:443,8443".to_string(),
        ];
        let mut cache = BoundedIpCache::new(2, &initial);
        assert!(cache.contains("2606:4700:4700::1111"));
        assert!(cache.contains("[2001:4860:4860::8888]:443"));
        assert!(cache.contains("[2001:4860:4860::8888]:8443"));

        let (ins1, ev1) = cache.insert_with_eviction("2001:db8::1".to_string());
        assert!(ins1);
        assert_eq!(ev1, None);

        let (ins2, ev2) = cache.insert_with_eviction("[2001:db8::2]:443".to_string());
        assert!(ins2);
        assert_eq!(ev2, None);

        let (ins3, ev3) = cache.insert_with_eviction("2001:db8::3".to_string());
        assert!(ins3);
        assert_eq!(ev3.as_deref(), Some("2001:db8::1"));

        let batch = build_nft_set_batch(
            "podv6",
            &["1.1.1.1".to_string(), "2001:db8::3".to_string()],
            &[
                ("2.2.2.2".to_string(), vec![system::PortRange::Single(80)]),
                (
                    "2001:db8::4".to_string(),
                    vec![system::PortRange::Single(443)],
                ),
            ],
            &["2001:db8::1".to_string(), "[2001:db8::2]:443".to_string()],
        );

        assert!(
            batch.contains("delete element inet aether_pod_podv6 allowed_ips_v6 { 2001:db8::1 }")
        );
        assert!(batch.contains(
            "delete element inet aether_pod_podv6 allowed_ports_v6 { 2001:db8::2 . 443 }"
        ));
        assert!(batch.contains("add element inet aether_pod_podv6 allowed_ips { 1.1.1.1 }"));
        assert!(batch.contains("add element inet aether_pod_podv6 allowed_ips_v6 { 2001:db8::3 }"));
        assert!(batch.contains("add element inet aether_pod_podv6 allowed_ports { 2.2.2.2 . 80 }"));
        assert!(
            batch.contains(
                "add element inet aether_pod_podv6 allowed_ports_v6 { 2001:db8::4 . 443 }"
            )
        );
    }

    #[test]
    fn test_parse_upstream_dns_addr_strips_ipv6_zone() {
        assert_eq!(
            parse_upstream_dns_addr("fe80::1%eth0"),
            "[fe80::1]:53".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_upstream_dns_addr("[fe80::1%en0]"),
            "[fe80::1]:53".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_upstream_dns_addr("2001:4860:4860::8888"),
            "[2001:4860:4860::8888]:53"
                .parse::<std::net::SocketAddr>()
                .unwrap()
        );
        assert_eq!(
            parse_upstream_dns_addr("127.0.0.53"),
            "127.0.0.53:53".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_upstream_dns_addr("not-an-ip"),
            "8.8.8.8:53".parse::<std::net::SocketAddr>().unwrap()
        );
    }

    #[test]
    fn test_extract_flat_allowlists_supports_camel_snake_and_legacy_keys() {
        let camel: ConfigValue = webergency_stack_core::codec::json::from_str(
            r#"{"allowedDomains":["api.example.com","*.cdn.net"],"allowedIPs":["1.1.1.1"]}"#,
        )
        .unwrap();
        assert_eq!(
            extract_flat_allowlists(&camel),
            (
                vec!["api.example.com".to_string(), "*.cdn.net".to_string()],
                vec!["1.1.1.1".to_string()]
            )
        );

        let snake: ConfigValue = webergency_stack_core::codec::json::from_str(
            r#"{"allowed_domains":["a.io"],"allowed_ips":["8.8.8.8"]}"#,
        )
        .unwrap();
        assert_eq!(
            extract_flat_allowlists(&snake),
            (vec!["a.io".to_string()], vec!["8.8.8.8".to_string()])
        );

        let legacy: ConfigValue = webergency_stack_core::codec::json::from_str(
            r#"{"domains":["b.io"],"ips":["9.9.9.9"]}"#,
        )
        .unwrap();
        assert_eq!(
            extract_flat_allowlists(&legacy),
            (vec!["b.io".to_string()], vec!["9.9.9.9".to_string()])
        );
    }

    #[test]
    fn test_process_mode_supervisor_command_syntax_and_safety() {
        let user_cmd = vec![
            "node".to_string(),
            "dist/index.js".to_string(),
            "$(echo injected)".to_string(),
        ];
        let cmd = build_process_mode_supervisor_command(3, 3003, 2, &user_cmd);
        assert_eq!(cmd[0], "/bin/sh");
        assert_eq!(cmd[1], "-c");
        assert!(cmd[2].contains("COUNT=3"));
        assert!(cmd[2].contains("BASE_PORT=3003"));
        assert!(cmd[2].contains("STEP=2"));
        assert!(cmd[2].contains("exec \"$@\""));
        assert!(!cmd[2].contains("echo injected"));
        assert_eq!(cmd[3], "aether-supervisor");
        assert_eq!(&cmd[4..], user_cmd.as_slice());

        #[cfg(unix)]
        {
            let status = std::process::Command::new("/bin/sh")
                .arg("-n")
                .arg("-c")
                .arg(&cmd[2])
                .status()
                .expect("run sh -n");
            assert!(status.success(), "supervisor script must pass /bin/sh -n");

            // Smoke-test 2 workers emitting output tagged with [Worker 0] and [Worker 1] and exiting on TERM.
            let smoke_cmd = build_process_mode_supervisor_command(
                2,
                3003,
                1,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "echo hi-$WORKER_ID-$PORT; exec sleep 10".to_string(),
                ],
            );
            let child = std::process::Command::new(&smoke_cmd[0])
                .args(&smoke_cmd[1..])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn supervisor");
            std::thread::sleep(std::time::Duration::from_millis(600));
            let _ = webergency_stack_core::sys::process::send_signal(
                child.id(),
                webergency_stack_core::sys::process::ProcessSignal::Term,
            );
            let out = child.wait_with_output().expect("wait supervisor");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("[Worker 0] hi-0-3003"),
                "missing [Worker 0] tag in stdout: {}",
                stdout
            );
            assert!(
                stdout.contains("[Worker 1] hi-1-3004"),
                "missing [Worker 1] tag in stdout: {}",
                stdout
            );
        }
    }
}
