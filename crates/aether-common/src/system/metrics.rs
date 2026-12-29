use std::collections::HashSet;
use std::process::Command;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
pub use webergency_stack_core::obs::host::{
    Cpu, Disks, LoadAverage, Pid, Process, ProcessStatus, System,
};

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub name: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
    pub started_at: Option<String>,
    pub uptime: Option<u64>,
}

impl ToJson for ServiceInfo {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "load": self.load,
            "active": self.active,
            "sub": self.sub,
            "description": self.description,
            "startedAt": self.started_at,
            "uptime": self.uptime
        })
    }
}

impl FromJson for ServiceInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            name: val.get_as("name")?,
            load: val.get_as("load")?,
            active: val.get_as("active")?,
            sub: val.get_as("sub")?,
            description: val.get_as_or("description", String::new()),
            started_at: val.get_as_opt("startedAt")?,
            uptime: val.get_as_opt("uptime")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct MemoryStats {
    pub total: u64,
    pub free: u64,
    pub used: u64,
    pub active: u64,
    pub reclaimable: u64,
    pub percentage: f64,
}

impl ToJson for MemoryStats {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "total": self.total,
            "free": self.free,
            "used": self.used,
            "active": self.active,
            "reclaimable": self.reclaimable,
            "percentage": self.percentage
        })
    }
}

impl FromJson for MemoryStats {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            total: val.get_or_default("total"),
            free: val.get_or_default("free"),
            used: val.get_or_default("used"),
            active: val.get_or_default("active"),
            reclaimable: val.get_or_default("reclaimable"),
            percentage: val.get_or_default("percentage"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub cpu: f64,
    pub mem: f64,
    pub rss: u64,
    pub state: String,
    pub command: String,
    pub name: String,
    pub started_at: Option<String>,
    pub uptime: Option<u64>,
}

impl ToJson for ProcessInfo {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "pid": self.pid,
            "ppid": self.ppid,
            "cpu": self.cpu,
            "mem": self.mem,
            "rss": self.rss,
            "state": self.state,
            "command": self.command,
            "name": self.name,
            "startedAt": self.started_at,
            "uptime": self.uptime
        })
    }
}

impl FromJson for ProcessInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            pid: val.get_or_default("pid"),
            ppid: val.get_or_default("ppid"),
            cpu: val.get_or_default("cpu"),
            mem: val.get_or_default("mem"),
            rss: val.get_or_default("rss"),
            state: val.get_as_or("state", String::new()),
            command: val.get_as_or("command", String::new()),
            name: val.get_as_or("name", String::new()),
            started_at: val.get_as_opt("startedAt")?,
            uptime: val.get_as_opt("uptime")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub r#type: String,
    pub local: String,
    pub remote: String,
    pub state: String,
}

impl ToJson for ConnectionInfo {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "protocol": self.protocol,
            "type": self.r#type,
            "local": self.local,
            "remote": self.remote,
            "state": self.state
        })
    }
}

impl FromJson for ConnectionInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            protocol: val.get_as_or("protocol", String::new()),
            r#type: val.get_as_or("type", String::new()),
            local: val.get_as_or("local", String::new()),
            remote: val.get_as_or("remote", String::new()),
            state: val.get_as_or("state", String::new()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub total: u64,
    pub available: u64,
    pub used: u64,
    pub percentage: f64,
}

impl ToJson for DiskInfo {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "mountPoint": self.mount_point,
            "total": self.total,
            "available": self.available,
            "used": self.used,
            "percentage": self.percentage
        })
    }
}

impl FromJson for DiskInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            name: val.get_as_or("name", String::new()),
            mount_point: val.get_as_or("mountPoint", String::new()),
            total: val.get_or_default("total"),
            available: val.get_or_default("available"),
            used: val.get_or_default("used"),
            percentage: val.get_or_default("percentage"),
        })
    }
}

pub struct CpuTracker {}

impl Default for CpuTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuTracker {
    pub fn new() -> Self {
        CpuTracker {}
    }
}

pub fn get_disk_list() -> Vec<DiskInfo> {
    let disks = Disks::new_with_refreshed_list();
    let mut list = Vec::new();
    for disk in &disks {
        let total = disk.total_space();
        let available = disk.available_space();
        let used = total.saturating_sub(available);
        let percentage = if total > 0 {
            (used as f64 / total as f64) * 100.0
        } else {
            0.0
        };

        if total > 0 {
            list.push(DiskInfo {
                name: disk.name().to_string_lossy().to_string(),
                mount_point: disk.mount_point().to_string_lossy().to_string(),
                total,
                available,
                used,
                percentage,
            });
        }
    }
    list
}

pub fn get_memory_stats(sys: &System) -> MemoryStats {
    let total = sys.total_memory();
    let free = sys.free_memory();
    let available = sys.available_memory();

    // Active process memory (memory that cannot be discarded)
    let active = total.saturating_sub(available);

    // Reclaimable cache/buffers
    let reclaimable = available.saturating_sub(free);

    let percentage = if total > 0 {
        (active as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    MemoryStats {
        total,
        free,
        used: active, // map used to active to keep compatibility
        active,
        reclaimable,
        percentage,
    }
}

pub fn get_process_list(sys: &mut System) -> Vec<ProcessInfo> {
    // Note: caller is responsible for calling sys.refresh_processes() beforehand.
    // The monitoring loop uses refresh_processes(ProcessesToUpdate::All, true)
    // which also removes dead processes from the internal map.
    let processes = sys.processes();
    let mut list = Vec::with_capacity(processes.len());

    let cores = sys.cpus().len() as f64;
    let cpu_divisor = if cores > 0.0 { cores } else { 1.0 };

    for (&pid, proc) in processes {
        let command = proc.cmd().join(" ");
        let name = proc.name().to_string();

        let state = match proc.status() {
            ProcessStatus::Run => "RUN",
            ProcessStatus::Sleep => "SLEEP",
            ProcessStatus::Idle => "IDLE",
            _ => "OTHER",
        }
        .to_string();

        let normalized_cpu = proc.cpu_usage() as f64 / cpu_divisor;
        let rss_kb = proc.memory() / 1024;
        let total_mem = sys.total_memory();

        let mem_percent = if total_mem > 0 {
            (proc.memory() as f64 / total_mem as f64) * 100.0
        } else {
            0.0
        };

        let started_at = Some(
            webergency_stack_core::rt::time::UtcDateTime::from_unix_secs(proc.start_time())
                .to_rfc3339(),
        );

        list.push(ProcessInfo {
            pid: pid.as_u32(),
            ppid: proc.parent().map(|p| p.as_u32()).unwrap_or(0),
            cpu: normalized_cpu,
            mem: mem_percent,
            rss: rss_kb,
            state,
            command,
            name,
            started_at,
            uptime: None,
        });
    }

    list
}

pub fn find_instance_processes_fast() -> Vec<ProcessInfo> {
    let mut list = Vec::new();
    let proc_dir = std::path::Path::new("/proc");
    let entries = match std::fs::read_dir(proc_dir) {
        Ok(e) => e,
        Err(_) => return list,
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let pid_str = match file_name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid: u32 = match pid_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        let cmdline_path = entry.path().join("cmdline");
        let cmdline_bytes = match std::fs::read(&cmdline_path) {
            Ok(b) => b,
            Err(_) => continue,
        };

        if cmdline_bytes.is_empty() {
            continue;
        }

        let cmdline = String::from_utf8_lossy(&cmdline_bytes).replace('\0', " ");
        let is_instance_proc = cmdline.contains("aether-sandbox")
            || cmdline.contains("sandbox.js")
            || cmdline.contains("sandbox.ts")
            || cmdline.contains("podman run")
            || cmdline.contains("docker run")
            || cmdline.contains("--name aether-")
            || cmdline.contains("--name=aether-")
            || cmdline.contains("-n aether-")
            || cmdline.contains("-n=aether-")
            || (cmdline.contains("conmon") && cmdline.contains("aether-"));
        if !is_instance_proc {
            continue;
        }

        let mut ppid = 0u32;
        let mut state = "RUN".to_string();

        let stat_path = entry.path().join("stat");
        if let Ok(stat_str) = std::fs::read_to_string(&stat_path)
            && let Some(rparen) = stat_str.rfind(')')
        {
            let rest = &stat_str[rparen + 2..];
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() >= 2 {
                state = match fields[0] {
                    "R" => "RUN",
                    "S" => "SLEEP",
                    "D" => "DISK",
                    "Z" => "ZOMBIE",
                    "T" => "STOP",
                    _ => "OTHER",
                }
                .to_string();
                ppid = fields[1].parse().unwrap_or(0);
            }
        }

        let mut rss_kb = 0u64;
        let statm_path = entry.path().join("statm");
        if let Ok(statm_str) = std::fs::read_to_string(&statm_path) {
            let fields: Vec<&str> = statm_str.split_whitespace().collect();
            if fields.len() >= 2 {
                let rss_pages: u64 = fields[1].parse().unwrap_or(0);
                rss_kb = rss_pages * 4;
            }
        }

        let started_at = std::fs::metadata(format!("/proc/{}", pid))
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|systime| {
                webergency_stack_core::rt::time::UtcDateTime::from_system_time(systime).to_rfc3339()
            });

        list.push(ProcessInfo {
            pid,
            ppid,
            cpu: 0.0,
            mem: 0.0,
            rss: rss_kb,
            state,
            command: cmdline,
            name: "aether-sandbox".to_string(),
            started_at,
            uptime: None,
        });
    }

    list
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_linux_proc_stat_is_dead(stat_content: &str) -> bool {
    let Some(close_paren) = stat_content.rfind(')') else {
        return false;
    };
    let Some(state) = stat_content[close_paren + 1..]
        .bytes()
        .find(|b| !b.is_ascii_whitespace())
    else {
        return false;
    };
    matches!(state, b'Z' | b'X' | b'x')
}

pub fn is_process_alive(pid: u32) -> bool {
    if !webergency_stack_core::sys::process::process_exists(pid).unwrap_or(false) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{}/stat", pid))
            && parse_linux_proc_stat_is_dead(&stat)
        {
            return false;
        }
    }
    true
}

pub fn kill_process(pid: u32) -> bool {
    use webergency_stack_core::sys::process::{ProcessSignal, send_signal};

    // Try graceful termination first (SIGTERM)
    let _ = send_signal(pid, ProcessSignal::Term);

    // Wait up to 6 seconds for the process to exit gracefully
    for _ in 0..60 {
        if !is_process_alive(pid) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // If still alive, force kill it (SIGKILL)
    let _ = send_signal(pid, ProcessSignal::Kill);

    // Wait up to 2 seconds for force kill to complete
    for _ in 0..20 {
        if !is_process_alive(pid) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    !is_process_alive(pid)
}

fn get_process_socket_inodes(pid: u32) -> HashSet<u64> {
    let mut inodes = HashSet::new();
    let fd_dir = format!("/proc/{}/fd", pid);

    if let Ok(entries) = std::fs::read_dir(fd_dir) {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                let target_str = target.to_string_lossy();

                if target_str.starts_with("socket:[")
                    && target_str.ends_with(']')
                    && let Ok(inode) = target_str[8..target_str.len() - 1].parse::<u64>()
                {
                    inodes.insert(inode);
                }
            }
        }
    }

    inodes
}

fn parse_hex_ip_port(hex_str: &str, is_ipv6: bool) -> Option<String> {
    let parts: Vec<&str> = hex_str.split(':').collect();

    if parts.len() != 2 {
        return None;
    }

    let ip_hex = parts[0];
    let port = u16::from_str_radix(parts[1], 16).ok()?;

    if is_ipv6 {
        if ip_hex.len() != 32 {
            return None;
        }

        let mut ip_parts = Vec::new();

        for chunk in ip_hex.as_bytes().chunks(8) {
            let chunk_str = std::str::from_utf8(chunk).ok()?;
            let val = u32::from_str_radix(chunk_str, 16).ok()?;
            ip_parts.push(val);
        }

        let ip = std::net::Ipv6Addr::new(
            (ip_parts[0] & 0xFFFF) as u16,
            ((ip_parts[0] >> 16) & 0xFFFF) as u16,
            (ip_parts[1] & 0xFFFF) as u16,
            ((ip_parts[1] >> 16) & 0xFFFF) as u16,
            (ip_parts[2] & 0xFFFF) as u16,
            ((ip_parts[2] >> 16) & 0xFFFF) as u16,
            (ip_parts[3] & 0xFFFF) as u16,
            ((ip_parts[3] >> 16) & 0xFFFF) as u16,
        );

        Some(format!("{}:{}", ip, port))
    } else {
        if ip_hex.len() != 8 {
            return None;
        }

        let val = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = std::net::Ipv4Addr::from(val.swap_bytes());

        Some(format!("{}:{}", ip, port))
    }
}

fn parse_tcp_state(state_hex: &str) -> String {
    match state_hex {
        "01" => "ESTABLISHED".to_string(),
        "02" => "SYN_SENT".to_string(),
        "03" => "SYN_RECV".to_string(),
        "04" => "FIN_WAIT1".to_string(),
        "05" => "FIN_WAIT2".to_string(),
        "06" => "TIME_WAIT".to_string(),
        "07" => "CLOSE".to_string(),
        "08" => "CLOSE_WAIT".to_string(),
        "09" => "LAST_ACK".to_string(),
        "0A" => "LISTEN".to_string(),
        "0B" => "CLOSING".to_string(),
        _ => "UNKNOWN".to_string(),
    }
}

fn parse_net_file(
    pid: u32,
    filename: &str,
    protocol: &str,
    is_ipv6: bool,
    process_inodes: &HashSet<u64>,
) -> Vec<ConnectionInfo> {
    let mut conns = Vec::new();
    let filepath = format!("/proc/{}/net/{}", pid, filename);

    let content = match std::fs::read_to_string(&filepath) {
        Ok(s) => s,
        Err(_) => return conns,
    };

    for line in content.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();

        if parts.len() >= 10 {
            let inode = match parts[9].parse::<u64>() {
                Ok(i) => i,
                Err(_) => continue,
            };

            if process_inodes.contains(&inode) {
                let local = parse_hex_ip_port(parts[1], is_ipv6).unwrap_or_default();
                let remote_raw = parse_hex_ip_port(parts[2], is_ipv6).unwrap_or_default();

                let remote = if remote_raw.starts_with("0.0.0.0")
                    || remote_raw.starts_with("[::]")
                    || remote_raw.starts_with(":")
                {
                    "N/A".to_string()
                } else {
                    remote_raw
                };

                let state = if protocol == "udp" {
                    "UDP".to_string()
                } else {
                    parse_tcp_state(parts[3])
                };

                conns.push(ConnectionInfo {
                    protocol: protocol.to_string(),
                    r#type: if is_ipv6 {
                        "IPv6".to_string()
                    } else {
                        "IPv4".to_string()
                    },
                    local,
                    remote,
                    state,
                });
            }
        }
    }

    conns
}

pub fn get_process_connections(pid: u32) -> Vec<ConnectionInfo> {
    let inodes = get_process_socket_inodes(pid);
    let mut conns = Vec::new();
    conns.extend(parse_net_file(pid, "tcp", "tcp", false, &inodes));
    conns.extend(parse_net_file(pid, "tcp6", "tcp", true, &inodes));
    conns.extend(parse_net_file(pid, "udp", "udp", false, &inodes));
    conns.extend(parse_net_file(pid, "udp6", "udp", true, &inodes));

    conns
}

pub fn get_pod_pids_multiple(root_pids: &[u32], processes: &[ProcessInfo]) -> Vec<u32> {
    let mut children_map: std::collections::HashMap<u32, Vec<u32>> =
        std::collections::HashMap::new();
    for p in processes {
        children_map.entry(p.ppid).or_default().push(p.pid);
    }

    let mut descendant_pids = Vec::new();
    let mut stack: Vec<u32> = root_pids.to_vec();
    let mut visited: std::collections::HashSet<u32> = std::collections::HashSet::new();

    while let Some(pid) = stack.pop() {
        if visited.insert(pid) {
            descendant_pids.push(pid);
            if let Some(children) = children_map.get(&pid) {
                stack.extend(children);
            }
        }
    }

    descendant_pids
}

pub fn get_pod_pids(wrapper_pid: u32, processes: &[ProcessInfo]) -> Vec<u32> {
    get_pod_pids_multiple(&[wrapper_pid], processes)
}

pub fn get_pod_resource_usage_multiple(
    root_pids: &[u32],
    processes: &[ProcessInfo],
) -> (f64, f64, u64) {
    let pids = get_pod_pids_multiple(root_pids, processes);
    let pid_set: std::collections::HashSet<u32> = pids.into_iter().collect();
    let mut total_cpu = 0.0;
    let mut total_mem = 0.0;
    let mut total_rss = 0;

    for p in processes {
        if pid_set.contains(&p.pid) {
            total_cpu += p.cpu;
            total_mem += p.mem;
            total_rss += p.rss;
        }
    }

    (total_cpu, total_mem, total_rss)
}

pub fn get_pod_resource_usage(wrapper_pid: u32, processes: &[ProcessInfo]) -> (f64, f64, u64) {
    get_pod_resource_usage_multiple(&[wrapper_pid], processes)
}

pub fn get_systemctl_services(sys: &System) -> Vec<ServiceInfo> {
    let mut services = Vec::new();

    let mut main_pids = std::collections::HashMap::new();
    let pid_output = Command::new("systemctl")
        .args(["show", "--type=service", "--property=Id,MainPID", "--all"])
        .output();
    if let Ok(out) = pid_output {
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let mut current_id = String::new();
        for line in stdout_str.lines() {
            let trimmed = line.trim();
            if let Some(stripped) = trimmed.strip_prefix("Id=") {
                current_id = stripped.to_string();
            } else if trimmed.starts_with("MainPID=")
                && !current_id.is_empty()
                && let Ok(pid) = trimmed[8..].parse::<u32>()
                && pid > 0
            {
                main_pids.insert(current_id.clone(), pid);
            }
        }
    }

    let output = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--no-pager",
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            for line in stdout_str.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }

                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() >= 4 {
                    let name = parts[0].to_string();
                    let load = parts[1].to_string();
                    let active = parts[2].to_string();
                    let sub = parts[3].to_string();
                    let description = parts[4..].join(" ");

                    let service_pid = main_pids.get(&name).copied();
                    let started_at = if let Some(spid) = service_pid {
                        sys.process(Pid::from(spid as usize)).map(|p| {
                            webergency_stack_core::rt::time::UtcDateTime::from_unix_secs(
                                p.start_time(),
                            )
                            .to_rfc3339()
                        })
                    } else {
                        None
                    };

                    services.push(ServiceInfo {
                        name,
                        load,
                        active,
                        sub,
                        description,
                        started_at,
                        uptime: None,
                    });
                }
            }
        }
        _ => {
            services = get_mock_services();
        }
    }

    services
}

pub fn get_service_status(service_name: &str) -> Vec<String> {
    let output = Command::new("systemctl")
        .args(["status", service_name])
        .output();

    match output {
        Ok(out) => {
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            let stderr_str = String::from_utf8_lossy(&out.stderr);
            let mut lines = Vec::new();
            for line in stdout_str.lines() {
                lines.push(line.to_string());
            }
            for line in stderr_str.lines() {
                lines.push(line.to_string());
            }
            lines
        }
        _ => get_mock_service_status(service_name),
    }
}

pub fn get_mock_services() -> Vec<ServiceInfo> {
    Vec::new()
}

pub fn get_mock_service_status(_service_name: &str) -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_exists_and_send_signal_helpers() {
        assert!(!is_process_alive(0));
        assert!(is_process_alive(std::process::id()));

        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let pid = child.id();
            assert!(is_process_alive(pid));

            webergency_stack_core::sys::process::send_signal(
                pid,
                webergency_stack_core::sys::process::ProcessSignal::Term,
            )
            .unwrap();
            let _ = child.wait();
            assert!(!is_process_alive(pid));
        }
    }

    #[test]
    fn test_parse_linux_proc_stat_is_dead() {
        assert!(!parse_linux_proc_stat_is_dead("1234 (node) S 1 1234 1234"));
        assert!(!parse_linux_proc_stat_is_dead("1234 (aether-sandbox) R 1 1234 1234"));
        assert!(parse_linux_proc_stat_is_dead("1234 (aether-sandbox) Z 1 1234 1234"));
        assert!(parse_linux_proc_stat_is_dead("1234 (aether-sandbox) X 1 1234 1234"));
        assert!(parse_linux_proc_stat_is_dead("1234 (aether-sandbox) x 1 1234 1234"));
        assert!(parse_linux_proc_stat_is_dead("1234 (aether (sub)) Z 1 2 3"));
        assert!(!parse_linux_proc_stat_is_dead("1234 (aether (sub)) S 1 2 3"));
        assert!(!parse_linux_proc_stat_is_dead("malformed"));
    }
}
