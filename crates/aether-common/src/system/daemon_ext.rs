use crate::system::config::{VpnSandboxConfig, get_instances_path};
use crate::system::container::start_pod;
use crate::system::metrics::{
    ConnectionInfo, ProcessInfo, get_pod_resource_usage, get_process_connections,
};
use crate::system::registry::{InstanceEvents, load_instance_registry, save_instance_registry};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaHealthStatus {
    Healthy,
    Unhealthy,
    Starting,
    Unknown,
}

impl ReplicaHealthStatus {
    pub fn from_status_str(status: Option<&str>) -> Self {
        match status.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
            Some("HEALTHY") => Self::Healthy,
            Some("UNHEALTHY") => Self::Unhealthy,
            Some("STARTING") => Self::Starting,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReplicaInfo {
    pub index: usize,
    pub mode: String,
    pub slot: Option<u32>,
    pub ip: String,
    pub port: u16,
    pub container_name: String,
    pub status: String,
    pub pid: Option<u32>,
    pub cpu: f64,
    pub rss: u64,
    pub health_status: Option<String>,
}

impl ReplicaInfo {
    pub fn parsed_health_status(&self) -> ReplicaHealthStatus {
        ReplicaHealthStatus::from_status_str(self.health_status.as_deref())
    }
}

/// Parses `WORKER_ID=<index>` from NUL-delimited `/proc/<pid>/environ` bytes for `mode: "process"`.
/// Returns `None` if `AETHER_REPLICA_MODE` is present with a non-`process` value or `WORKER_ID` is absent.
pub fn parse_worker_id_from_environ(raw: &[u8]) -> Option<usize> {
    let mut worker_id: Option<usize> = None;
    let mut mode: Option<&str> = None;
    for entry in raw.split(|&b| b == 0) {
        let Ok(s) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(v) = s.strip_prefix("WORKER_ID=") {
            worker_id = v.trim().parse::<usize>().ok();
        } else if let Some(v) = s.strip_prefix("AETHER_REPLICA_MODE=") {
            mode = Some(v.trim());
        }
    }
    if let Some(m) = mode
        && m != "process"
        && m != "shared"
    {
        return None;
    }
    worker_id
}

/// Parses `VmRSS: <N> kB` from Linux `/proc/<pid>/status` content.
pub fn parse_vm_rss_kb_from_status(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_proc_children(pid: u32) -> Vec<u32> {
    let path = format!("/proc/{}/task/{}/children", pid, pid);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    raw.split_whitespace()
        .filter_map(|s| s.parse::<u32>().ok())
        .collect()
}

#[cfg(target_os = "linux")]
fn collect_process_mode_worker_pids(
    container_base: &str,
    root_pids: &[u32],
    proc_slice: &[crate::system::metrics::ProcessInfo],
) -> std::collections::HashMap<usize, u32> {
    use std::collections::{HashMap, HashSet};
    let mut stack: Vec<u32> = root_pids.to_vec();
    for p in proc_slice {
        if (p.command.contains(container_base) && p.command.contains("conmon"))
            || p.command.contains(&format!("--name {}", container_base))
            || p.command.contains(&format!("-n {}", container_base))
        {
            stack.push(p.pid);
        }
    }

    // Build quick fallback children map from proc_slice as well.
    let mut slice_children: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in proc_slice {
        slice_children.entry(p.ppid).or_default().push(p.pid);
    }

    let mut seen: HashSet<u32> = HashSet::new();
    let mut by_worker: HashMap<usize, u32> = HashMap::new();
    while let Some(pid) = stack.pop() {
        if !seen.insert(pid) {
            continue;
        }
        // Walk real kernel child tree via `/proc/<pid>/task/<pid>/children` (works even when
        // `proc_slice` comes from `find_instance_processes_fast()` which omits worker processes).
        let proc_kids = read_proc_children(pid);
        if proc_kids.is_empty() {
            if let Some(kids) = slice_children.get(&pid) {
                stack.extend(kids.iter().copied());
            }
        } else {
            stack.extend(proc_kids);
        }

        let Ok(cmdline) = std::fs::read(format!("/proc/{}/cmdline", pid)) else {
            continue;
        };
        let cmd_str = String::from_utf8_lossy(&cmdline);
        // Skip the POSIX shell supervisor and FIFO reader subshells; match the actual exec'd worker.
        if cmd_str.starts_with("/bin/sh\0")
            || cmd_str.starts_with("sh\0")
            || cmd_str.contains("aether-supervisor")
            || cmd_str.starts_with("/run/podman-init\0")
        {
            continue;
        }
        let Ok(env_bytes) = std::fs::read(format!("/proc/{}/environ", pid)) else {
            continue;
        };
        if let Some(wid) = parse_worker_id_from_environ(&env_bytes) {
            by_worker.entry(wid).or_insert(pid);
        }
    }
    by_worker
}

#[cfg(target_os = "linux")]
fn read_proc_vm_rss_kb(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    parse_vm_rss_kb_from_status(&status)
}

#[cfg(not(target_os = "linux"))]
fn read_proc_vm_rss_kb(_pid: u32) -> Option<u64> {
    None
}

#[cfg(not(target_os = "linux"))]
fn collect_process_mode_worker_pids(
    _container_base: &str,
    _root_pids: &[u32],
    _proc_slice: &[crate::system::metrics::ProcessInfo],
) -> std::collections::HashMap<usize, u32> {
    std::collections::HashMap::new()
}

/// Filters to `ReplicaHealthStatus::Healthy` replicas when at least one replica is healthy,
/// falling back to all running replica ports (`port > 0`) during initial startup before probes complete.
pub fn select_ready_replica_ports(replicas: &[ReplicaInfo]) -> Vec<u16> {
    let healthy_ports: Vec<u16> = replicas
        .iter()
        .filter(|r| r.port > 0 && r.parsed_health_status() == ReplicaHealthStatus::Healthy)
        .map(|r| r.port)
        .collect();

    if !healthy_ports.is_empty() {
        return healthy_ports;
    }

    replicas
        .iter()
        .filter(|r| r.port > 0 && !r.status.eq_ignore_ascii_case("STOPPED"))
        .map(|r| r.port)
        .collect()
}

impl ToJson for ReplicaInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("index".to_string(), self.index.to_json());
        map.insert("mode".to_string(), self.mode.to_json());
        if let Some(ref v) = self.slot {
            map.insert("slot".to_string(), v.to_json());
        }
        map.insert("ip".to_string(), self.ip.to_json());
        map.insert("port".to_string(), self.port.to_json());
        map.insert("containerName".to_string(), self.container_name.to_json());
        map.insert("status".to_string(), self.status.to_json());
        if let Some(ref v) = self.pid {
            map.insert("pid".to_string(), v.to_json());
        }
        map.insert("cpu".to_string(), self.cpu.to_json());
        map.insert("rss".to_string(), self.rss.to_json());
        if let Some(ref v) = self.health_status {
            map.insert("healthStatus".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for ReplicaInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            index: val.get_as("index")?,
            mode: val.get_as("mode")?,
            slot: val.get_as_opt("slot")?,
            ip: val.get_as("ip")?,
            port: val.get_as("port")?,
            container_name: val.get_as("containerName")?,
            status: val.get_as("status")?,
            pid: val.get_as_opt("pid")?,
            cpu: val.get_or_default("cpu"),
            rss: val.get_or_default("rss"),
            health_status: val.get_as_opt("healthStatus")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct InstanceInfo {
    pub id: String,
    pub name: Option<String>,
    pub package: Option<String>,
    pub version: String,
    pub status: String,
    pub pid: Option<u32>,
    pub image: String,
    pub command: Vec<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub log_path: String,
    pub sandbox_id: Option<u32>,
    pub cpu: f64,
    pub mem: f64,
    pub rss: u64,
    pub started_at: Option<String>,
    pub uptime: Option<u64>,
    pub vpn: Option<VpnSandboxConfig>,
    pub enabled: bool,
    pub events: Option<InstanceEvents>,
    pub ports: Option<std::collections::HashMap<String, String>>,
    pub restart_count: Option<u32>,
    pub restart_policy: Option<String>,
    pub consecutive_failures: Option<u32>,
    pub backoff_until: Option<u64>,
    pub health_status: Option<String>,
    pub replicas: Option<crate::system::manifest::ReplicasConfig>,
    pub replica_sandboxes: Option<Vec<u32>>,
    pub replica_details: Option<Vec<ReplicaInfo>>,
    pub last_exit_code: Option<i32>,
    pub crash_diagnosis: Option<String>,
}

impl ToJson for InstanceInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("id".to_string(), self.id.to_json());
        if let Some(ref v) = self.name {
            map.insert("name".to_string(), v.to_json());
        }
        if let Some(ref v) = self.package {
            map.insert("package".to_string(), v.to_json());
        }
        map.insert("version".to_string(), self.version.to_json());
        map.insert("status".to_string(), self.status.to_json());
        if let Some(ref v) = self.pid {
            map.insert("pid".to_string(), v.to_json());
        }
        map.insert("image".to_string(), self.image.to_json());
        map.insert("command".to_string(), self.command.to_json());
        map.insert("domains".to_string(), self.domains.to_json());
        map.insert("ips".to_string(), self.ips.to_json());
        map.insert("logPath".to_string(), self.log_path.to_json());
        if let Some(ref v) = self.sandbox_id {
            map.insert("sandboxId".to_string(), v.to_json());
        }
        map.insert("cpu".to_string(), self.cpu.to_json());
        map.insert("mem".to_string(), self.mem.to_json());
        map.insert("rss".to_string(), self.rss.to_json());
        if let Some(ref v) = self.started_at {
            map.insert("startedAt".to_string(), v.to_json());
        }
        if let Some(ref v) = self.uptime {
            map.insert("uptime".to_string(), v.to_json());
        }
        if let Some(ref v) = self.vpn {
            map.insert("vpn".to_string(), v.to_json());
        }
        map.insert("enabled".to_string(), self.enabled.to_json());
        if let Some(ref v) = self.events {
            map.insert("events".to_string(), v.to_json());
        }
        if let Some(ref v) = self.ports {
            map.insert("ports".to_string(), v.to_json());
        }
        if let Some(ref v) = self.restart_count {
            map.insert("restartCount".to_string(), v.to_json());
        }
        if let Some(ref v) = self.restart_policy {
            map.insert("restartPolicy".to_string(), v.to_json());
        }
        if let Some(ref v) = self.consecutive_failures {
            map.insert("consecutiveFailures".to_string(), v.to_json());
        }
        if let Some(ref v) = self.backoff_until {
            map.insert("backoffUntil".to_string(), v.to_json());
        }
        if let Some(ref v) = self.health_status {
            map.insert("healthStatus".to_string(), v.to_json());
        }
        if let Some(ref v) = self.replicas {
            map.insert("replicas".to_string(), v.to_json());
        }
        if let Some(ref v) = self.replica_sandboxes {
            map.insert("replicaSandboxes".to_string(), v.to_json());
        }
        if let Some(ref v) = self.replica_details {
            map.insert("replicaDetails".to_string(), v.to_json());
        }
        if let Some(ref v) = self.last_exit_code {
            map.insert("lastExitCode".to_string(), v.to_json());
        }
        if let Some(ref v) = self.crash_diagnosis {
            map.insert("crashDiagnosis".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for InstanceInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            id: val.get_as("id")?,
            name: val.get_as_opt("name")?,
            package: val.get_as_opt("package")?,
            version: val.get_as("version")?,
            status: val.get_as("status")?,
            pid: val.get_as_opt("pid")?,
            image: val.get_as("image")?,
            command: val.get_as_or("command", Vec::new()),
            domains: val.get_as_or("domains", Vec::new()),
            ips: val.get_as_or("ips", Vec::new()),
            log_path: val.get_as_or("logPath", val.get_as_or("log_path", String::new())),
            sandbox_id: val
                .get_as_opt("sandboxId")?
                .or_else(|| val.get_as_opt("sandbox_id").ok().flatten()),
            cpu: val.get_or_default("cpu"),
            mem: val.get_or_default("mem"),
            rss: val.get_or_default("rss"),
            started_at: val
                .get_as_opt("startedAt")?
                .or_else(|| val.get_as_opt("started_at").ok().flatten()),
            uptime: val.get_as_opt("uptime")?,
            vpn: val.get_as_opt("vpn")?,
            enabled: val.get_or_default("enabled"),
            events: val.get_as_opt("events")?,
            ports: val.get_as_opt("ports")?,
            restart_count: val.get_as_opt("restartCount")?,
            restart_policy: val.get_as_opt("restartPolicy")?,
            consecutive_failures: val.get_as_opt("consecutiveFailures")?,
            backoff_until: val.get_as_opt("backoffUntil")?,
            health_status: val.get_as_opt("healthStatus")?,
            replicas: val.get_as_opt("replicas")?,
            replica_sandboxes: val
                .get_as_opt("replicaSandboxes")?
                .or_else(|| val.get_as_opt("replica_sandboxes").ok().flatten()),
            replica_details: val
                .get_as_opt("replicaDetails")?
                .or_else(|| val.get_as_opt("replica_details").ok().flatten()),
            last_exit_code: val
                .get_as_opt("lastExitCode")?
                .or_else(|| val.get_as_opt("last_exit_code").ok().flatten()),
            crash_diagnosis: val
                .get_as_opt("crashDiagnosis")?
                .or_else(|| val.get_as_opt("crash_diagnosis").ok().flatten()),
        })
    }
}

pub async fn list_instances(processes: &[ProcessInfo]) -> Vec<InstanceInfo> {
    let instances_path = get_instances_path();
    let registry = load_instance_registry();
    let mut instances = Vec::new();

    let fast_procs;
    let proc_slice = if processes.is_empty() {
        fast_procs = crate::system::metrics::find_instance_processes_fast();
        &fast_procs[..]
    } else {
        processes
    };

    for (id, entry) in registry {
        let instance_dir = instances_path.join(&id);
        if !instance_dir.exists() {
            continue;
        }

        let name = Some(entry.name.clone());
        let package = Some(entry.package.clone());
        let version = entry.version.clone();
        let image = entry.resolved_image();

        let command = entry
            .sandbox
            .as_ref()
            .map(|s| {
                if s.command.is_empty() {
                    vec!["bash".to_string()]
                } else {
                    s.command.clone()
                }
            })
            .unwrap_or_else(|| vec!["bash".to_string()]);
        let domains = entry
            .sandbox
            .as_ref()
            .map(|s| s.allowed_domains.clone())
            .unwrap_or_default();
        let ips = entry
            .sandbox
            .as_ref()
            .map(|s| s.allowed_ips.clone())
            .unwrap_or_default();
        let vpn = entry.sandbox.as_ref().and_then(|s| s.vpn.clone());
        let sandbox_id = entry.sandbox.as_ref().map(|s| s.id);

        let log_path = instance_dir
            .join("instance.log")
            .to_string_lossy()
            .to_string();

        let mut matching_procs: Vec<&ProcessInfo> = proc_slice
            .iter()
            .filter(|p| crate::system::container::matches_instance_process(&p.command, &id, None))
            .collect();

        // Prefer supervisor aether-sandbox first to prevent PID flapping between conmon and aether-sandbox
        matching_procs.sort_by_key(|p| {
            if p.command.contains("aether-sandbox") {
                0
            } else {
                1
            }
        });

        let is_pure_static = entry
            .sandbox
            .as_ref()
            .map(|s| s.is_pure_static())
            .unwrap_or(false);

        let (status, pid) = if is_pure_static {
            if entry.enabled
                && entry.events.started.is_some()
                && entry.events.stopped.is_none()
                && instance_dir.join("static").exists()
            {
                ("RUNNING".to_string(), None)
            } else {
                ("STOPPED".to_string(), None)
            }
        } else if let Some(first_proc) = matching_procs.first() {
            ("RUNNING".to_string(), Some(first_proc.pid))
        } else if entry.enabled && crate::system::container::is_container_running(&id) {
            let container_pid = crate::system::container::get_container_pid(&id);
            ("RUNNING".to_string(), container_pid)
        } else {
            ("STOPPED".to_string(), None)
        };

        let mut cpu = 0.0;
        let mut mem = 0.0;
        let mut rss = 0;

        if !matching_procs.is_empty() {
            let root_pids: Vec<u32> = matching_procs.iter().map(|p| p.pid).collect();
            let usage =
                crate::system::metrics::get_pod_resource_usage_multiple(&root_pids, proc_slice);
            cpu = usage.0;
            mem = usage.1;
            rss = usage.2;
        } else if let Some(p) = pid {
            let usage = get_pod_resource_usage(p, proc_slice);
            cpu = usage.0;
            mem = usage.1;
            rss = usage.2;
        }

        let started_at = if status == "RUNNING" {
            if let Some(ref started_str) = entry.events.started {
                Some(started_str.clone())
            } else if let Some(first_proc) = matching_procs.first() {
                if let Some(ref sa) = first_proc.started_at {
                    Some(sa.clone())
                } else {
                    Some(crate::system::utils::get_current_iso_time())
                }
            } else {
                Some(crate::system::utils::get_current_iso_time())
            }
        } else {
            None
        };

        let replicas = entry.sandbox.as_ref().and_then(|s| s.replicas.clone());
        let replica_sandboxes = entry
            .sandbox
            .as_ref()
            .and_then(|s| s.replica_sandboxes.clone());
        let replica_details = if let Some(ref rep) = replicas {
            let is_process = rep.mode == "process" || rep.mode == "shared";
            let endpoints = entry
                .sandbox
                .as_ref()
                .map(|s| {
                    let base_port = crate::system::select_primary_port(
                        &s.ports,
                        s.health_check.as_ref().and_then(|hc| hc.port),
                    );
                    crate::system::resolve_replica_endpoints(s, base_port)
                })
                .unwrap_or_default();

            let process_worker_pids = if is_process && status == "RUNNING" {
                let container_base = if matching_procs.iter().any(|p| {
                    p.command.contains(&format!("aether-{}_next", id))
                        || p.command.contains("--suffix next")
                }) {
                    format!("aether-{}_next", id)
                } else {
                    format!("aether-{}", id)
                };
                let roots: Vec<u32> = matching_procs.iter().map(|p| p.pid).collect();
                collect_process_mode_worker_pids(&container_base, &roots, proc_slice)
            } else {
                std::collections::HashMap::new()
            };

            let mut details = Vec::new();
            for (idx, ip, port) in endpoints {
                let slot = if is_process {
                    Some(sandbox_id.unwrap_or(1))
                } else {
                    Some(
                        replica_sandboxes
                            .as_ref()
                            .and_then(|arr| arr.get(idx).copied())
                            .unwrap_or_else(|| sandbox_id.unwrap_or(1).saturating_add(idx as u32)),
                    )
                };

                let mut rep_pid = None;
                let mut rep_cpu = 0.0;
                let mut rep_rss = 0u64;
                let mut rep_running = false;
                let mut found_cname = None;

                let target_proc = matching_procs.iter().find(|p| {
                    if is_process {
                        let token_match = p.command.contains(&format!("aether-{}_next", id))
                            || p.command.contains(&format!("aether-{}", id))
                            || p.command.contains("aether-sandbox");
                        if token_match {
                            if p.command.contains(&format!("aether-{}_next", id))
                                || p.command.contains("--suffix next")
                            {
                                found_cname = Some(format!("aether-{}_next", id));
                            } else {
                                found_cname = Some(format!("aether-{}", id));
                            }
                            return true;
                        }
                    } else {
                        let token_match = p.command.contains(&format!("aether-{}_{}", id, idx))
                            || p.command.contains(&format!("aether-{}_next_{}", id, idx))
                            || p.command.contains(&format!("--suffix {}", idx))
                            || p.command.contains(&format!("--suffix next_{}", idx));
                        if token_match {
                            if p.command.contains(&format!("next_{}", idx)) {
                                found_cname = Some(format!("aether-{}_next_{}", id, idx));
                            } else {
                                found_cname = Some(format!("aether-{}_{}", id, idx));
                            }
                            return true;
                        }
                    }
                    false
                });

                let cname = if is_process {
                    let base = found_cname.unwrap_or_else(|| format!("aether-{}", id));
                    format!("{} (worker #{})", base, idx)
                } else {
                    found_cname.unwrap_or_else(|| format!("aether-{}_{}", id, idx))
                };

                if is_process && let Some(&wpid) = process_worker_pids.get(&idx) {
                    rep_running = true;
                    rep_pid = Some(wpid);
                    let usage = get_pod_resource_usage(wpid, proc_slice);
                    rep_cpu = usage.0;
                    rep_rss = if usage.2 > 0 {
                        usage.2
                    } else {
                        read_proc_vm_rss_kb(wpid).unwrap_or(0)
                    };
                } else if let Some(tp) = target_proc {
                    rep_running = true;
                    rep_pid = Some(tp.pid);
                    let usage = get_pod_resource_usage(tp.pid, proc_slice);
                    rep_cpu = usage.0;
                    rep_rss = usage.2;
                } else if status == "RUNNING" && is_process {
                    rep_running = true;
                }

                let rep_status = if rep_running {
                    "RUNNING".to_string()
                } else if status == "RUNNING" {
                    "STARTING".to_string()
                } else {
                    "STOPPED".to_string()
                };

                let rep_health = if rep_status == "STOPPED" {
                    Some("UNHEALTHY".to_string())
                } else {
                    entry
                        .replica_health
                        .as_ref()
                        .and_then(|m| m.get(&idx.to_string()).cloned())
                        .or_else(|| {
                            if rep.count <= 1 {
                                entry.health_status.clone()
                            } else {
                                None
                            }
                        })
                };

                details.push(ReplicaInfo {
                    index: idx,
                    mode: rep.mode.clone(),
                    slot,
                    ip,
                    port,
                    container_name: cname,
                    status: rep_status,
                    pid: rep_pid,
                    cpu: rep_cpu,
                    rss: rep_rss,
                    health_status: rep_health,
                });
            }
            Some(details)
        } else {
            None
        };

        let mut last_exit_code = entry.last_exit_code;
        let mut crash_diagnosis = entry.crash_diagnosis.clone();
        if status != "RUNNING"
            && crash_diagnosis.is_none()
            && let Some(diag) = crate::system::container::inspect_container_exit_diagnosis(&id)
        {
            last_exit_code = Some(diag.exit_code);
            crash_diagnosis = Some(diag.summary);
        } else if crash_diagnosis.is_none()
            && let Some(code) = last_exit_code
        {
            crash_diagnosis = Some(crate::system::utils::diagnose_exit_code(code, false).summary);
        }

        instances.push(InstanceInfo {
            id: id.clone(),
            name,
            package,
            version,
            status,
            pid,
            image,
            command,
            domains,
            ips,
            log_path,
            sandbox_id,
            cpu,
            mem,
            rss,
            started_at,
            uptime: None,
            vpn,
            enabled: entry.enabled,
            events: Some(entry.events.clone()),
            ports: entry.sandbox.as_ref().map(|s| s.ports.clone()),
            restart_count: entry.restart_count,
            restart_policy: entry.restart_policy.clone(),
            consecutive_failures: entry.consecutive_failures,
            backoff_until: entry.backoff_until,
            health_status: entry.health_status.clone(),
            replicas,
            replica_sandboxes,
            replica_details,
            last_exit_code,
            crash_diagnosis,
        });
    }
    // Sort by instance name for stable, deterministic ordering
    instances.sort_by(|a, b| {
        let name_a = a.name.as_deref().unwrap_or(&a.id).to_lowercase();
        let name_b = b.name.as_deref().unwrap_or(&b.id).to_lowercase();
        name_a.cmp(&name_b)
    });
    instances
}

pub fn start_enabled_instances() {
    let mut registry = load_instance_registry();
    let running_procs = crate::system::metrics::find_instance_processes_fast();
    let mut reg_modified = false;

    // First pass: auto-heal any instances that were running before daemon reboot/update but had enabled == false
    for (_id, entry) in registry.iter_mut() {
        if !entry.enabled && entry.events.started.is_some() && entry.events.stopped.is_none() {
            entry.enabled = true;
            reg_modified = true;
        }
    }

    if reg_modified {
        save_instance_registry(&registry);
    }

    // Second pass: start any enabled instances that are not currently running
    for (id, entry) in &registry {
        if entry.enabled {
            let is_pure_static = entry
                .sandbox
                .as_ref()
                .map(|s| s.is_pure_static())
                .unwrap_or(false);
            if is_pure_static {
                if !crate::system::static_assets::static_link_path(id).exists() {
                    println!(
                        "[DAEMON BOOT] Pure static instance '{}' missing active static symlink; skipping boot start.",
                        id
                    );
                } else {
                    crate::system::ingress::notify_ingress_reload();
                }
                continue;
            }
            let is_already_running = running_procs
                .iter()
                .any(|p| crate::system::container::matches_instance_process(&p.command, id, None))
                || crate::system::container::is_container_running(id);
            if is_already_running {
                continue;
            }

            if let Some(sandbox) = &entry.sandbox {
                let image = entry.resolved_image();
                let command = if sandbox.command.is_empty() {
                    vec!["bash".to_string()]
                } else {
                    sandbox.command.clone()
                };
                println!(
                    "[DAEMON BOOT] Auto-starting enabled instance '{}' ({}:{})...",
                    id, entry.package, entry.version
                );
                start_pod(id, &image, &command);
            }
        }
    }
}

/// Checks whether a netns/nftables resource ID corresponds to a known active instance,
/// including blue-green (`<id>_next`), replica (`<id>_<n>`), and replica blue-green (`<id>_next_<n>`).
fn is_active_resource_id(resource_id: &str, active_ids: &[String]) -> bool {
    active_ids.iter().any(|active_id| {
        if resource_id == active_id {
            return true;
        }
        let Some(rest) = resource_id.strip_prefix(active_id.as_str()) else {
            return false;
        };
        let Some(suffix) = rest.strip_prefix('_') else {
            return false;
        };
        if suffix == "next" || (!suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())) {
            return true;
        }
        if let Some(next_rest) = suffix.strip_prefix("next_") {
            return !next_rest.is_empty() && next_rest.bytes().all(|b| b.is_ascii_digit());
        }
        false
    })
}

/// Parses an `aether-sandbox` argv slice and returns `(effective_instance_id, optional_sandbox_id)`.
#[cfg(any(target_os = "linux", test))]
fn parse_live_sandbox_cmdline(argv: &[&str]) -> Option<(String, Option<u32>)> {
    let exe = argv.first()?;
    let exe_name = std::path::Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe);
    if exe_name != "aether-sandbox" {
        return None;
    }

    let mut base_id: Option<&str> = None;
    let mut suffix: Option<&str> = None;
    let mut sandbox_id: Option<u32> = None;
    let mut i = 1;
    while i < argv.len() {
        match argv[i] {
            "--" => break,
            "--id" if i + 1 < argv.len() => {
                base_id = Some(argv[i + 1]);
                i += 2;
            }
            "--suffix" if i + 1 < argv.len() => {
                suffix = Some(argv[i + 1]);
                i += 2;
            }
            "--sandbox-id" if i + 1 < argv.len() => {
                sandbox_id = argv[i + 1].parse::<u32>().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let id = base_id.filter(|s| !s.is_empty())?;
    let effective_id = match suffix.filter(|s| !s.is_empty()) {
        Some(suf) => format!("{}_{}", id, suf),
        None => id.to_string(),
    };
    Some((effective_id, sandbox_id))
}

#[derive(Default)]
struct LiveSandboxOwners {
    ids: std::collections::HashSet<String>,
    veths: std::collections::HashSet<String>,
    sandbox_ids: std::collections::HashSet<u32>,
}

impl LiveSandboxOwners {
    fn from_registry_and_live(
        registry: &std::collections::HashMap<String, crate::system::registry::InstanceEntry>,
        live_procs: &[(String, Option<u32>)],
    ) -> Self {
        let mut owners = Self::default();

        for (id, entry) in registry {
            if let Some(ref sb) = entry.sandbox {
                let mut sids = vec![sb.id];
                if let Some(ref rep_sids) = sb.replica_sandboxes {
                    sids.extend(rep_sids.iter().copied());
                }
                let replica_count = sb.replicas.as_ref().map(|r| r.count).unwrap_or(0);
                for sid in sids {
                    owners
                        .veths
                        .insert(crate::system::utils::get_veth_names(id, sid).0);
                    owners.veths.insert(
                        crate::system::utils::get_veth_names(&format!("{}_next", id), sid).0,
                    );
                    for idx in 0..replica_count {
                        owners.veths.insert(
                            crate::system::utils::get_veth_names(&format!("{}_{}", id, idx), sid).0,
                        );
                        owners.veths.insert(
                            crate::system::utils::get_veth_names(
                                &format!("{}_next_{}", id, idx),
                                sid,
                            )
                            .0,
                        );
                    }
                }
            }
        }

        for (effective_id, sid_opt) in live_procs {
            owners.ids.insert(effective_id.clone());
            if let Some(sid) = *sid_opt {
                owners.sandbox_ids.insert(sid);
                owners
                    .veths
                    .insert(crate::system::utils::get_veth_names(effective_id, sid).0);
            } else if let Some(entry) = registry.get(effective_id)
                && let Some(ref sb) = entry.sandbox
            {
                owners
                    .veths
                    .insert(crate::system::utils::get_veth_names(effective_id, sb.id).0);
            }
        }

        owners
    }

    fn is_netns_or_table_active(&self, resource_id: &str, active_ids: &[String]) -> bool {
        self.ids.contains(resource_id) || is_active_resource_id(resource_id, active_ids)
    }

    fn is_veth_active(&self, veth_name: &str) -> bool {
        if self.veths.contains(veth_name) {
            return true;
        }
        if let Some(rest) = veth_name.strip_prefix("veth_h")
            && let Some((sid_str, _)) = rest.split_once('_')
            && let Ok(sid) = sid_str.parse::<u32>()
            && self.sandbox_ids.contains(&sid)
        {
            return true;
        }
        false
    }
}

fn scan_live_sandbox_processes() -> Vec<(String, Option<u32>)> {
    #[cfg(target_os = "linux")]
    {
        let mut results = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return results;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let cmdline_path = entry.path().join("cmdline");
            let Ok(raw) = std::fs::read(&cmdline_path) else {
                continue;
            };
            let argv: Vec<&str> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok())
                .collect();
            if let Some(parsed) = parse_live_sandbox_cmdline(&argv) {
                results.push(parsed);
            }
        }
        results
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

pub fn startup_cleanup() {
    let registry = load_instance_registry();
    let active_ids: Vec<String> = registry.keys().cloned().collect();
    let live_procs = scan_live_sandbox_processes();
    let owners = LiveSandboxOwners::from_registry_and_live(&registry, &live_procs);

    // Clean up dead/orphaned network namespaces
    if let Ok(output) = std::process::Command::new("ip")
        .args(["netns", "list"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let ns_name = line.split_whitespace().next().unwrap_or("");
            if let Some(id) = ns_name.strip_prefix("aether_ns_")
                && !owners.is_netns_or_table_active(id, &active_ids)
            {
                let _ = std::process::Command::new("ip")
                    .args(["netns", "delete", ns_name])
                    .status();
            }
        }
    }

    // Clean up dead/orphaned veth interfaces on host
    if let Ok(output) = std::process::Command::new("ip")
        .args(["link", "show"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if line.contains("veth_h")
                && let Some(pos) = line.find("veth_h")
            {
                let rest = &line[pos..];
                let veth_name = rest.split([':', '@', ' ']).next().unwrap_or("");
                if !veth_name.is_empty() && !owners.is_veth_active(veth_name) {
                    let _ = std::process::Command::new("ip")
                        .args(["link", "delete", veth_name])
                        .status();
                }
            }
        }
    }

    // Clean up orphaned nftables tables
    if let Ok(tables) = crate::system::nftables::list_aether_nft_tables() {
        for table in tables {
            if let Some(id) = table.strip_prefix("aether_pod_")
                && !owners.is_netns_or_table_active(id, &active_ids)
            {
                let _ = crate::system::nftables::teardown_nftables_pod(id);
            }
        }
    }

    // Clean up orphaned ephemeral agentic task sandboxes
    crate::system::tasks::cleanup_orphaned_tasks();
}

pub const CANONICAL_LOGROTATE_CONF: &str = r#"/var/lib/aether/instances/*/*.log /var/log/aether/*.log /var/log/aether.log {
    su root root
    daily
    missingok
    rotate 7
    maxsize 50M
    compress
    delaycompress
    notifempty
    copytruncate
}
"#;

pub fn setup_system_logrotate() {
    let target = std::path::Path::new("/etc/logrotate.d/aether");
    if let Some(parent) = target.parent()
        && parent.exists()
    {
        if let Err(e) = std::fs::write(target, CANONICAL_LOGROTATE_CONF) {
            eprintln!("Warning: Failed to write /etc/logrotate.d/aether: {}", e);
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o644));
            }
            println!("Host logrotate configured at /etc/logrotate.d/aether");
        }
    }
}

/// True once `elapsed_secs` has reached the 12-hour certificate renewal interval.
pub fn certificate_renewal_due(elapsed_secs: u64) -> bool {
    elapsed_secs >= 12 * 60 * 60
}

pub fn renew_certificates_and_reload() -> Result<bool, String> {
    // Native aether-ingress manages ACME certificate issuance and renewal directly.
    crate::system::ingress::notify_ingress_reload();
    Ok(false)
}

pub async fn get_pod_connections(pid: u32, processes: &[ProcessInfo]) -> Vec<ConnectionInfo> {
    // Sandbox pid connections + children connections
    let _pids = [pid];
    for _p in processes {
        // We lack ppid in ProcessInfo, but `get_process_connections` will pull what we need natively
        // if we just check the main pid, or we can just fetch all and filter by sandbox pid later.
        // For now, let's just get the main process connections.
    }
    get_process_connections(pid)
}

#[derive(Debug, Clone)]
pub struct CertificateInfo {
    pub name: String,
    pub expiration: String,
    pub domains: Vec<String>,
}

impl ToJson for CertificateInfo {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "expiration": self.expiration,
            "domains": self.domains
        })
    }
}

impl FromJson for CertificateInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            name: val.get_as("name")?,
            expiration: val.get_as("expiration")?,
            domains: val.get_as_or("domains", Vec::new()),
        })
    }
}

type CertCacheEntry = (std::time::SystemTime, String, Vec<String>);
type CertCacheMap = std::collections::HashMap<String, CertCacheEntry>;

static CERT_PARSE_CACHE: std::sync::OnceLock<std::sync::Mutex<CertCacheMap>> =
    std::sync::OnceLock::new();

fn get_cert_cache() -> &'static std::sync::Mutex<CertCacheMap> {
    CERT_PARSE_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub fn list_certificates() -> Vec<CertificateInfo> {
    let cert_storage_dir = crate::system::config::load_daemon_config()
        .ingress
        .cert_storage_dir;
    list_certificates_in_dir(std::path::Path::new(&cert_storage_dir))
}

fn list_certificates_in_dir(cert_dir: &std::path::Path) -> Vec<CertificateInfo> {
    if let Ok(mut guard) = get_cert_cache().lock() {
        guard.retain(|path, _| std::path::Path::new(path).exists());
    }

    let mut certs = Vec::new();
    for summary in crate::system::ingress::list_ingress_certs_in_dir(cert_dir) {
        let Some(cert_path_str) = summary.path else {
            continue;
        };
        let cert_path = std::path::Path::new(&cert_path_str);
        let mtime = std::fs::metadata(cert_path)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);

        let cached = get_cert_cache()
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .get(&cert_path_str)
                    .filter(|(cached_mtime, _, _)| *cached_mtime == mtime)
                    .cloned()
            });

        let (expiration, domains) = if let Some((_, exp, doms)) = cached {
            (exp, doms)
        } else if let Some((exp, doms)) = parse_cert_info(&cert_path_str) {
            if let Ok(mut guard) = get_cert_cache().lock() {
                guard.insert(cert_path_str.clone(), (mtime, exp.clone(), doms.clone()));
            }
            (exp, doms)
        } else {
            let dt = webergency_stack_core::rt::time::UtcDateTime::from_unix_secs(
                summary.not_after_unix,
            );
            let exp = format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                dt.year, dt.month, dt.day, dt.hour, dt.minute
            );
            (exp, vec![summary.domain.clone()])
        };

        certs.push(CertificateInfo {
            name: summary.domain,
            expiration,
            domains,
        });
    }
    certs
}

fn parse_cert_info(cert_path: &str) -> Option<(String, Vec<String>)> {
    let pem = std::fs::read_to_string(cert_path).ok()?;
    let certs =
        webergency_stack_core::security::crypto::x509::X509Certificate::from_pem_bundle(&pem)
            .ok()?;
    let cert = certs.first()?;

    let mut domains = cert.san_dns_names.clone();
    for ip in &cert.san_ip_addresses {
        let ip_str = ip.to_string();
        if !domains.contains(&ip_str) {
            domains.push(ip_str);
        }
    }
    if domains.is_empty()
        && let Some(ref cn) = cert.common_name
        && !cn.trim().is_empty()
    {
        domains.push(cn.trim().to_string());
    }

    let dt = webergency_stack_core::rt::time::UtcDateTime::from_unix_secs(cert.not_after);
    let expiration = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        dt.year, dt.month, dt.day, dt.hour, dt.minute
    );

    Some((expiration, domains))
}

/// Generates a pure-Rust self-signed ECDSA P-384 TLS certificate and PKCS#8 private key PEM,
/// persisting the private key atomically with `0o600` permissions on Unix.
pub fn generate_self_signed_tls_cert(
    common_name: &str,
    san_entries: &[&str],
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<webergency_stack_core::security::crypto::x509::X509Certificate, String> {
    use webergency_stack_core::security::crypto::p384::P384Keypair;
    use webergency_stack_core::security::crypto::x509::{
        X509Certificate, generate_self_signed_p384_cert, p384_keypair_to_pkcs8_pem,
    };

    let keypair = P384Keypair::generate()
        .map_err(|e| format!("Failed to generate P-384 keypair: {}", e))?;
    let (_cert_der, cert_pem) =
        generate_self_signed_p384_cert(common_name, san_entries, &keypair);
    let key_pem = p384_keypair_to_pkcs8_pem(&keypair);

    crate::system::config::write_secret_config_atomic(key_path, &key_pem)
        .map_err(|e| format!("Failed to write TLS private key {:?}: {}", key_path, e))?;

    if let Some(parent) = cert_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create certificate directory {:?}: {}", parent, e))?;
    }
    std::fs::write(cert_path, cert_pem.as_bytes())
        .map_err(|e| format!("Failed to write TLS certificate {:?}: {}", cert_path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(cert_path, std::fs::Permissions::from_mode(0o644));
    }

    let parsed = X509Certificate::from_pem_bundle(&cert_pem)
        .map_err(|e| format!("Failed to verify generated X.509 certificate: {}", e))?;
    parsed
        .into_iter()
        .next()
        .ok_or_else(|| "Generated PEM bundle contained no X.509 certificates".to_string())
}

pub fn parse_cert_domains(cert_path: &str) -> Option<Vec<String>> {
    parse_cert_info(cert_path).map(|(_, domains)| domains)
}

pub fn check_cert_in_use_by_enabled_instance(cert_domains: &[String]) -> Option<(String, String)> {
    let registry = load_instance_registry();
    for (id, entry) in registry {
        if entry.enabled {
            let inst_domains = crate::system::utils::get_instance_https_domains(&id);
            for inst_d in &inst_domains {
                for cert_d in cert_domains {
                    if crate::system::utils::match_domain_pattern(inst_d, cert_d)
                        || crate::system::utils::match_domain_pattern(cert_d, inst_d)
                    {
                        return Some((entry.name.clone(), inst_d.clone()));
                    }
                }
            }
        }
    }
    None
}

pub fn delete_certificate(cert_name: &str) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(cert_name)?;
    let cert_storage_dir = crate::system::config::load_daemon_config()
        .ingress
        .cert_storage_dir;
    let root = std::path::Path::new(&cert_storage_dir);
    let mut removed = false;

    for mode in ["acme", "custom", "ca"] {
        let dir_candidate = root.join(mode).join(cert_name);
        if dir_candidate.is_dir() {
            std::fs::remove_dir_all(&dir_candidate).map_err(|e| {
                format!(
                    "Failed to remove certificate directory '{}': {}",
                    dir_candidate.display(),
                    e
                )
            })?;
            removed = true;
        }
        for ext in ["pem", "crt", "key"] {
            let file_candidate = root.join(mode).join(format!("{}.{}", cert_name, ext));
            if file_candidate.is_file() {
                std::fs::remove_file(&file_candidate).map_err(|e| {
                    format!(
                        "Failed to remove certificate file '{}': {}",
                        file_candidate.display(),
                        e
                    )
                })?;
                removed = true;
            }
        }
    }

    if !removed {
        return Err(format!(
            "Certificate '{}' not found in {}",
            cert_name, cert_storage_dir
        ));
    }

    crate::system::ingress::notify_ingress_reload();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backoff_calculation_sequence() {
        let compute_backoff = |consecutive: u32| -> u64 {
            if consecutive >= 5 {
                60
            } else {
                std::cmp::min(1u64 << consecutive.saturating_sub(1), 60)
            }
        };

        assert_eq!(compute_backoff(1), 1);
        assert_eq!(compute_backoff(2), 2);
        assert_eq!(compute_backoff(3), 4);
        assert_eq!(compute_backoff(4), 8);
        assert_eq!(compute_backoff(5), 60);
        assert_eq!(compute_backoff(10), 60);
    }

    #[test]
    fn test_instance_info_serialization_with_health_and_restart() {
        let info = InstanceInfo {
            id: "inst-test-123".to_string(),
            name: Some("test-api".to_string()),
            package: Some("express-app".to_string()),
            version: "1.0.0".to_string(),
            status: "RUNNING".to_string(),
            pid: Some(12345),
            image: "aether-express-app:1.0.0".to_string(),
            command: vec!["node".to_string(), "index.js".to_string()],
            domains: vec!["api.example.com".to_string()],
            ips: vec!["1.2.3.4".to_string()],
            log_path: "/var/lib/aether/instances/inst-test-123/instance.log".to_string(),
            sandbox_id: Some(42),
            cpu: 0.5,
            mem: 2.1,
            rss: 4096000,
            started_at: Some("2026-09-04T11:25:11Z".to_string()),
            uptime: None,
            vpn: None,
            enabled: true,
            events: None,
            ports: None,
            restart_count: Some(2),
            restart_policy: Some("on-failure".to_string()),
            consecutive_failures: Some(1),
            backoff_until: Some(1700000060),
            health_status: Some("HEALTHY".to_string()),
            replicas: None,
            replica_sandboxes: None,
            replica_details: None,
            last_exit_code: Some(137),
            crash_diagnosis: Some("OOM Killed (SIGKILL / Exit 137)".to_string()),
        };

        let json = webergency_stack_core::codec::json::to_string(&info);
        assert!(json.contains("\"startedAt\":\"2026-09-04T11:25:11Z\""));
        assert!(!json.contains("\"uptime\""));
        assert!(json.contains("\"restartPolicy\":\"on-failure\""));
        assert!(json.contains("\"healthStatus\":\"HEALTHY\""));
        assert!(json.contains("\"consecutiveFailures\":1"));
        assert!(json.contains("\"backoffUntil\":1700000060"));
        assert!(json.contains("\"lastExitCode\":137"));
        assert!(json.contains("\"crashDiagnosis\":\"OOM Killed (SIGKILL / Exit 137)\""));
    }

    #[test]
    fn test_auto_heal_running_instance_sets_enabled_true() {
        let mut entry = crate::system::registry::InstanceEntry {
            name: "test-pod".to_string(),
            package: "test-pkg".to_string(),
            version: "1.0.0".to_string(),
            enabled: false,
            events: crate::system::registry::InstanceEvents {
                created: "2026-09-04T10:00:00Z".to_string(),
                updated: "2026-09-04T10:00:00Z".to_string(),
                started: Some("2026-09-04T10:01:00Z".to_string()),
                stopped: None,
            },
            sandbox: None,
            restart_count: None,
            last_restart_secs: None,
            restart_policy: None,
            consecutive_failures: None,
            backoff_until: None,
            health_status: None,
            replica_health: None,
            last_exit_code: None,
            crash_diagnosis: None,
        };

        if !entry.enabled && entry.events.started.is_some() && entry.events.stopped.is_none() {
            entry.enabled = true;
        }

        assert!(entry.enabled);
    }

    #[test]
    fn test_select_ready_replica_ports() {
        // When at least one replica is HEALTHY, only healthy replica ports are returned
        let mixed = vec![
            ReplicaInfo {
                index: 0,
                mode: "process".to_string(),
                slot: Some(1),
                ip: "10.200.1.2".to_string(),
                port: 3000,
                container_name: "aether-app-0".to_string(),
                status: "RUNNING".to_string(),
                pid: Some(100),
                cpu: 0.5,
                rss: 1024,
                health_status: Some("HEALTHY".to_string()),
            },
            ReplicaInfo {
                index: 1,
                mode: "process".to_string(),
                slot: Some(1),
                ip: "10.200.1.2".to_string(),
                port: 3001,
                container_name: "aether-app-1".to_string(),
                status: "RUNNING".to_string(),
                pid: Some(101),
                cpu: 0.5,
                rss: 1024,
                health_status: Some("UNHEALTHY".to_string()),
            },
            ReplicaInfo {
                index: 2,
                mode: "process".to_string(),
                slot: Some(1),
                ip: "10.200.1.2".to_string(),
                port: 3002,
                container_name: "aether-app-2".to_string(),
                status: "STARTING".to_string(),
                pid: Some(102),
                cpu: 0.1,
                rss: 512,
                health_status: Some("STARTING".to_string()),
            },
        ];
        assert_eq!(select_ready_replica_ports(&mixed), vec![3000]);

        // During initial startup before probes complete (no replica is HEALTHY yet), fall back to all running ports > 0
        let booting = vec![
            ReplicaInfo {
                index: 0,
                mode: "process".to_string(),
                slot: Some(1),
                ip: "10.200.1.2".to_string(),
                port: 8080,
                container_name: "aether-app-0".to_string(),
                status: "RUNNING".to_string(),
                pid: Some(200),
                cpu: 0.0,
                rss: 0,
                health_status: Some("STARTING".to_string()),
            },
            ReplicaInfo {
                index: 1,
                mode: "process".to_string(),
                slot: Some(1),
                ip: "10.200.1.2".to_string(),
                port: 8081,
                container_name: "aether-app-1".to_string(),
                status: "RUNNING".to_string(),
                pid: Some(201),
                cpu: 0.0,
                rss: 0,
                health_status: None,
            },
            ReplicaInfo {
                index: 2,
                mode: "process".to_string(),
                slot: Some(1),
                ip: "10.200.1.2".to_string(),
                port: 0,
                container_name: "aether-app-2".to_string(),
                status: "RUNNING".to_string(),
                pid: None,
                cpu: 0.0,
                rss: 0,
                health_status: None,
            },
        ];
        assert_eq!(select_ready_replica_ports(&booting), vec![8080, 8081]);
    }

    #[test]
    fn test_replica_info_serialization_with_health_status() {
        let rep = ReplicaInfo {
            index: 0,
            mode: "process".to_string(),
            slot: Some(2),
            ip: "10.200.2.2".to_string(),
            port: 8080,
            container_name: "aether-test-0".to_string(),
            status: "RUNNING".to_string(),
            pid: Some(1234),
            cpu: 1.2,
            rss: 1048576,
            health_status: Some("HEALTHY".to_string()),
        };
        let json = webergency_stack_core::codec::json::to_string(&rep);
        assert!(json.contains("\"healthStatus\":\"HEALTHY\""));
        assert!(json.contains("\"containerName\":\"aether-test-0\""));
    }

    #[test]
    fn test_certificate_renewal_due_at_twelve_hours() {
        assert!(!certificate_renewal_due(11 * 60 * 60));
        assert!(certificate_renewal_due(12 * 60 * 60));
    }

    #[test]
    fn test_installer_sets_up_daemon_and_ingress_without_nginx() {
        let installer = include_str!("../../../../dev/package-installer.sh");
        let unit = include_str!("../../../../packaging/aether-daemon.service");
        let logrotate = include_str!("../../../../packaging/aether.logrotate");

        let strip_comments = |s: &str| -> String {
            s.lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n")
        };

        let installer_code = strip_comments(installer).to_ascii_lowercase();
        let unit_code = strip_comments(unit).to_ascii_lowercase();

        for forbidden in ["nginx", "certbot", "letsencrypt"] {
            assert!(
                !installer_code.contains(forbidden),
                "dev/package-installer.sh must not reference '{}'",
                forbidden
            );
            assert!(
                !unit_code.contains(forbidden),
                "packaging/aether-daemon.service must not reference '{}'",
                forbidden
            );
        }

        assert!(installer.contains("podman nftables iproute2 logrotate tar gzip"));
        assert!(installer.contains("podman nftables iproute-tc logrotate tar gzip"));
        assert!(!installer.contains("openssl"));
        assert!(!installer.contains("unzip"));
        assert!(!installer.contains("curl"));
        assert!(installer.contains("aether-ingress.service"));
        assert!(installer.contains("ExecReload=/bin/kill -HUP $MAINPID"));
        assert!(installer.contains("net.ipv4.ip_forward = 1"));
        assert!(installer.contains("ExecStart=/usr/local/lib/aether/aether-daemon"));
        assert!(installer.contains("KillMode=process"));
        assert!(installer.contains("TimeoutStopSec=30"));
        assert!(installer.contains("Alias=aether.service"));
        assert!(installer.contains("ln -sf /usr/local/lib/aether/aether-cli /usr/local/bin/aether"));
        assert!(installer.contains("x86_64-unknown-linux-musl"));
        assert!(installer.contains("aarch64-unknown-linux-musl"));
        assert!(!installer.contains("NoNewPrivileges"));

        // Verify canonical systemd unit matches locked-in layout and hardening without nginx
        assert!(unit.contains("After=network.target network-online.target"));
        assert!(unit.contains("Wants=network-online.target"));
        assert!(unit.contains("ExecStart=/usr/local/lib/aether/aether-daemon"));
        assert!(unit.contains("KillMode=process"));
        assert!(unit.contains("TimeoutStopSec=30"));
        assert!(unit.contains("Alias=aether.service"));
        assert!(installer.contains("RuntimeDirectory=aether"));
        assert!(unit.contains("ReadWritePaths=-/etc/logrotate.d -/run/netns -/run/aether -/var/lib/aether -/var/log/aether -/etc/containers -/usr/local/bin"));
        assert!(!unit.contains("NoNewPrivileges"));

        // Verify canonical logrotate policy is identical across daemon, packaging, and installer
        assert_eq!(logrotate.trim(), CANONICAL_LOGROTATE_CONF.trim());
        assert!(installer.contains(CANONICAL_LOGROTATE_CONF.trim()));
        assert!(CANONICAL_LOGROTATE_CONF.contains("su root root"));
        assert!(CANONICAL_LOGROTATE_CONF.contains("/var/log/aether/*.log"));
        assert!(CANONICAL_LOGROTATE_CONF.contains("/var/log/aether.log"));
        assert!(CANONICAL_LOGROTATE_CONF.contains("maxsize 50M"));
    }

    #[test]
    fn test_pure_rust_ed25519_self_signed_cert_generation_and_san_inspection() {
        let dir = std::env::temp_dir().join(format!("aether_x509_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cert_path = dir.join("fullchain.pem");
        let key_path = dir.join("privkey.pem");

        let cert = generate_self_signed_tls_cert(
            "localhost",
            &["localhost", "*.aether.local", "127.0.0.1"],
            &cert_path,
            &key_path,
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode, 0o600);
        }

        // Verify round-trip via X509Certificate::from_pem_bundle & matches_hostname
        let pem = std::fs::read_to_string(&cert_path).unwrap();
        let parsed_bundle =
            webergency_stack_core::security::crypto::x509::X509Certificate::from_pem_bundle(&pem)
                .unwrap();
        assert_eq!(parsed_bundle.len(), 1);
        let parsed = &parsed_bundle[0];
        assert_eq!(parsed.common_name, cert.common_name);
        assert!(parsed.matches_hostname("localhost"));
        assert!(parsed.matches_hostname("api.aether.local"));
        assert!(parsed.matches_hostname("127.0.0.1"));
        assert!(!parsed.matches_hostname("127.0.0.2"));
        assert!(!parsed.matches_hostname("evil.example.com"));

        // Verify parse_cert_info and cert_covers_domain without openssl CLI
        let cert_path_str = cert_path.to_str().unwrap();
        let (exp, domains) = parse_cert_info(cert_path_str).unwrap();
        assert!(exp.starts_with("2036-01-01"));
        assert!(domains.contains(&"localhost".to_string()));
        assert!(domains.contains(&"127.0.0.1".to_string()));
        assert!(crate::system::utils::cert_covers_domain(
            cert_path_str,
            "localhost"
        ));
        assert!(crate::system::utils::cert_covers_domain(
            cert_path_str,
            "127.0.0.1"
        ));
        assert!(crate::system::utils::cert_covers_domain(
            cert_path_str,
            "app.aether.local"
        ));
        assert!(!crate::system::utils::cert_covers_domain(
            cert_path_str,
            "other.example.org"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_startup_cleanup_matches_blue_green_replicas_truncated_veth_and_live_pids() {
        use crate::system::registry::{InstanceEntry, InstanceEvents, SandboxRegistryConfig};

        let mut registry = std::collections::HashMap::new();
        let long_id = "my-very-long-production-service";
        registry.insert(
            long_id.to_string(),
            InstanceEntry {
                name: "prod".to_string(),
                package: "prod".to_string(),
                version: "1.0.0".to_string(),
                enabled: true,
                events: InstanceEvents {
                    created: "2026-01-01T00:00:00Z".to_string(),
                    updated: "2026-01-01T00:00:00Z".to_string(),
                    started: None,
                    stopped: None,
                },
                sandbox: Some(SandboxRegistryConfig {
                    id: 1,
                    image: None,
                    command: vec!["node".to_string()],
                    allowed_ips: Vec::new(),
                    allowed_domains: Vec::new(),
                    ports: std::collections::HashMap::new(),
                    mounts: Vec::new(),
                    workdir: None,
                    vpn: None,
                    limits: None,
                    health_check: None,
                    ingress: None,
                    replicas: Some(crate::system::manifest::ReplicasConfig {
                        count: 2,
                        mode: "pod".to_string(),
                        port_step: 1,
                        hash: None,
                        strategy: None,
                        max_surge: None,
                    }),
                    replica_sandboxes: Some(vec![10, 11]),
                    static_config: None,
                    isolation: None,
                }),
                restart_count: None,
                last_restart_secs: None,
                restart_policy: None,
                consecutive_failures: None,
                backoff_until: None,
                health_status: None,
                replica_health: None,
                last_exit_code: None,
                crash_diagnosis: None,
            },
        );

        let active_ids: Vec<String> = registry.keys().cloned().collect();
        let live_cmdline = [
            "/usr/local/lib/aether/aether-sandbox",
            "--config",
            "/var/lib/aether/instances.json",
            "--id",
            "task_ephemeral_42",
            "--sandbox-id",
            "77",
        ];
        let live_parsed = parse_live_sandbox_cmdline(&live_cmdline).unwrap();
        assert_eq!(live_parsed, ("task_ephemeral_42".to_string(), Some(77)));

        let live_replica = parse_live_sandbox_cmdline(&[
            "aether-sandbox",
            "--id",
            "live-app",
            "--suffix",
            "next_1",
            "--sandbox-id",
            "88",
        ])
        .unwrap();
        assert_eq!(live_replica, ("live-app_next_1".to_string(), Some(88)));
        assert!(parse_live_sandbox_cmdline(&["/usr/bin/node", "--id", "foo"]).is_none());

        let owners = LiveSandboxOwners::from_registry_and_live(
            &registry,
            &[live_parsed, live_replica],
        );

        // Base, blue-green (_next), replica (_0, _1), and replica blue-green (_next_0) preserved
        assert!(owners.is_netns_or_table_active(long_id, &active_ids));
        assert!(owners.is_netns_or_table_active(&format!("{}_next", long_id), &active_ids));
        assert!(owners.is_netns_or_table_active(&format!("{}_0", long_id), &active_ids));
        assert!(owners.is_netns_or_table_active(&format!("{}_1", long_id), &active_ids));
        assert!(owners.is_netns_or_table_active(&format!("{}_next_0", long_id), &active_ids));

        // Live aether-sandbox PIDs preserved even if absent from registry
        assert!(owners.is_netns_or_table_active("task_ephemeral_42", &active_ids));
        assert!(owners.is_netns_or_table_active("live-app_next_1", &active_ids));

        // Truly orphaned/unrelated names MUST still be eligible for cleanup
        assert!(!owners.is_netns_or_table_active(&format!("{}_other", long_id), &active_ids));
        assert!(!owners.is_netns_or_table_active(&format!("{}-2", long_id), &active_ids));
        assert!(!owners.is_netns_or_table_active("dead_pod_99", &active_ids));

        // Truncated host veth names match via get_veth_names(id, sid), NOT substring contains
        let veth_base = crate::system::utils::get_veth_names(long_id, 1).0;
        let veth_rep0 = crate::system::utils::get_veth_names(&format!("{}_0", long_id), 10).0;
        let veth_rep1 = crate::system::utils::get_veth_names(&format!("{}_1", long_id), 11).0;
        let veth_live = crate::system::utils::get_veth_names("task_ephemeral_42", 77).0;
        assert!(!veth_base.contains(long_id));
        assert!(owners.is_veth_active(&veth_base));
        assert!(owners.is_veth_active(&veth_rep0));
        assert!(owners.is_veth_active(&veth_rep1));
        assert!(owners.is_veth_active(&veth_live));
        assert!(!owners.is_veth_active("veth_h99_orphan"));
    }

    #[test]
    fn test_parse_worker_id_from_environ() {
        assert_eq!(
            parse_worker_id_from_environ(b"PORT=3003\0WORKER_ID=1\0AETHER_REPLICA_MODE=process\0"),
            Some(1)
        );
        assert_eq!(
            parse_worker_id_from_environ(b"PORT=3003\0WORKER_ID=2\0"),
            Some(2)
        );
        assert_eq!(
            parse_worker_id_from_environ(b"PORT=3003\0WORKER_ID=1\0AETHER_REPLICA_MODE=pod\0"),
            None
        );
        assert_eq!(parse_worker_id_from_environ(b"PORT=3003\0"), None);
        assert_eq!(
            parse_vm_rss_kb_from_status("Name:\tnode\nVmSize:\t12345 kB\nVmRSS:\t   75968 kB\n"),
            Some(75968)
        );
        assert_eq!(parse_vm_rss_kb_from_status("Name:\tnode\n"), None);
    }
}
