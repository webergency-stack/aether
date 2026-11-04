use std::collections::HashSet;
use std::fs;
use std::path::Path;
use aether_common::system;

const ALLOWED_STATIC_SERVICES: &[&str] = &[
    "nginx",
    "podman",
    "docker",
    "nftables",
    "certbot",
];

pub fn validate_allowed_service(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("Service name is empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Invalid service name: flag-prefixed names are forbidden".to_string());
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(format!("Invalid service name '{}'", trimmed));
    }

    let base = trimmed.strip_suffix(".service").unwrap_or(trimmed);
    if ALLOWED_STATIC_SERVICES.contains(&base) {
        return Ok(trimmed.to_string());
    }

    if let Some(suffix) = base.strip_prefix("aether-") {
        if !suffix.is_empty()
            && suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        {
            return Ok(trimmed.to_string());
        }
    }

    Err(format!(
        "Service '{}' is not in the Aether managed service allowlist",
        trimmed
    ))
}

pub fn collect_managed_pids() -> HashSet<u32> {
    let mut pids: HashSet<u32> = system::get_tracked_sandbox_pids().into_iter().collect();
    let registry = system::load_instance_registry();
    let fast_procs = system::metrics::find_instance_processes_fast();

    for (inst_id, entry) in &registry {
        let mut target_ids = vec![inst_id.clone()];
        if let Some(ref sb) = entry.sandbox {
            if let Some(ref reps) = sb.replica_sandboxes {
                for &rid in reps {
                    if rid != sb.id {
                        target_ids.push(format!("{}_{}", inst_id, rid));
                    }
                }
            }
        }

        for proc_info in &fast_procs {
            if target_ids.iter().any(|tid| {
                system::container::matches_instance_process(&proc_info.command, tid, None)
            }) {
                pids.insert(proc_info.pid);
            }
        }
    }

    for proc_info in &fast_procs {
        if proc_info.command.contains("aether-sandbox") && proc_info.command.contains("--id") {
            pids.insert(proc_info.pid);
        }
    }

    pids
}

fn parse_ppid_from_proc_stat(stat_content: &str) -> Option<u32> {
    let close_paren = stat_content.rfind(')')?;
    let after = stat_content.get(close_paren + 1..)?.trim_start();
    let mut parts = after.split_whitespace();
    let _state = parts.next()?;
    let ppid_str = parts.next()?;
    ppid_str.parse::<u32>().ok()
}

fn cgroup_indicates_managed_sandbox(cgroup_raw: &str) -> bool {
    cgroup_raw
        .lines()
        .any(|line| line.contains("aether-") && !line.contains(".service"))
}

pub fn is_aether_managed_pid_with_proc_root(
    pid: u32,
    registry_pids: &HashSet<u32>,
    proc_root: &Path,
) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }

    let tracked: HashSet<u32> = system::get_tracked_sandbox_pids().into_iter().collect();
    if registry_pids.contains(&pid) || tracked.contains(&pid) {
        return true;
    }

    let pid_dir = proc_root.join(pid.to_string());
    if !pid_dir.exists() {
        return false;
    }

    // Check cgroup membership for Aether container scopes (`aether-`), excluding host `.service` units
    if let Ok(cgroup_raw) = fs::read_to_string(pid_dir.join("cgroup")) {
        if cgroup_indicates_managed_sandbox(&cgroup_raw) {
            return true;
        }
    }

    // Check cmdline for aether-sandbox supervisor process
    if let Ok(cmdline_bytes) = fs::read(pid_dir.join("cmdline")) {
        let cmdline = String::from_utf8_lossy(&cmdline_bytes).replace('\0', " ");
        if cmdline.contains("aether-sandbox") && cmdline.contains("--id") {
            return true;
        }
    }

    // Walk parent process chain up to 16 hops
    let mut current_pid = pid;
    for _ in 0..16 {
        let stat_path = proc_root.join(current_pid.to_string()).join("stat");
        let stat_raw = match fs::read_to_string(&stat_path) {
            Ok(s) => s,
            Err(_) => break,
        };
        let ppid = match parse_ppid_from_proc_stat(&stat_raw) {
            Some(p) if p > 1 && p != current_pid => p,
            _ => break,
        };
        if registry_pids.contains(&ppid) || tracked.contains(&ppid) {
            return true;
        }
        let ppid_dir = proc_root.join(ppid.to_string());
        if let Ok(cgroup_raw) = fs::read_to_string(ppid_dir.join("cgroup")) {
            if cgroup_indicates_managed_sandbox(&cgroup_raw) {
                return true;
            }
        }
        if let Ok(cmdline_bytes) = fs::read(ppid_dir.join("cmdline")) {
            let cmdline = String::from_utf8_lossy(&cmdline_bytes).replace('\0', " ");
            if cmdline.contains("aether-sandbox") && cmdline.contains("--id") {
                return true;
            }
        }
        current_pid = ppid;
    }

    false
}

pub fn is_aether_managed_pid(pid: u32, registry_pids: &HashSet<u32>) -> bool {
    is_aether_managed_pid_with_proc_root(pid, registry_pids, Path::new("/proc"))
}
