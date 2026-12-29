use crate::system::config::{get_instances_path, load_daemon_config};
use crate::system::identity::unix_now;
use crate::system::prune::get_dir_size;
use crate::system::runtime_install::get_isolation_runtime_statuses;
use crate::system::tasks::detect_container_runtime;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use webergency_stack_core::codec::{ConfigValue, ToJson, json as json_codec};
use webergency_stack_core::sys::process::which_executable;

const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/aether-daemon.service";
const CANONICAL_LIB_DIR: &str = "/usr/local/lib/aether";
const CANONICAL_CLI_LINK: &str = "/usr/local/bin/aether";
const CANONICAL_BINARIES: &[&str] = &[
    "aether-daemon",
    "aether-sandbox",
    "aether-cli",
    "aether-bundler",
];
const CANONICAL_INGRESS_BIN: &str = "/usr/local/lib/aether/aether-ingress";

const DISK_WARN_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const DISK_FAIL_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

const TASK_CONTAINER_PREFIX: &str = "aether-task-";
const TASK_NETNS_PREFIX: &str = "aether_ns_task_";
const TASK_NFT_PREFIX: &str = "aether_pod_task_";

static WRITE_PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub remediation: Option<String>,
}

impl ToJson for DoctorCheck {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("name".to_string(), self.name.to_json());
        map.insert("status".to_string(), self.status.to_json());
        map.insert("detail".to_string(), self.detail.to_json());
        map.insert("remediation".to_string(), self.remediation.to_json());
        ConfigValue::Object(map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub overall: String,
    pub host_os: String,
    pub arch: String,
    pub checked_at_secs: u64,
    pub checks: Vec<DoctorCheck>,
}

impl ToJson for DoctorReport {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("overall".to_string(), self.overall.to_json());
        map.insert("hostOs".to_string(), self.host_os.to_json());
        map.insert("arch".to_string(), self.arch.to_json());
        map.insert("checkedAtSecs".to_string(), self.checked_at_secs.to_json());
        map.insert("checks".to_string(), self.checks.to_json());
        ConfigValue::Object(map)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    pub dry_run: bool,
    pub removed_static_temp_dirs: Vec<String>,
    pub removed_containers: Vec<String>,
    pub removed_netns: Vec<String>,
    pub removed_nft_tables: Vec<String>,
    pub removed_job_log_files: Vec<String>,
    pub freed_bytes: u64,
    pub errors: Vec<String>,
}

impl ToJson for GcReport {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("dryRun".to_string(), self.dry_run.to_json());
        map.insert(
            "removedStaticTempDirs".to_string(),
            self.removed_static_temp_dirs.to_json(),
        );
        map.insert(
            "removedContainers".to_string(),
            self.removed_containers.to_json(),
        );
        map.insert("removedNetns".to_string(), self.removed_netns.to_json());
        map.insert(
            "removedNftTables".to_string(),
            self.removed_nft_tables.to_json(),
        );
        map.insert(
            "removedJobLogFiles".to_string(),
            self.removed_job_log_files.to_json(),
        );
        map.insert("freedBytes".to_string(), self.freed_bytes.to_json());
        map.insert("errors".to_string(), self.errors.to_json());
        ConfigValue::Object(map)
    }
}

pub fn compute_doctor_overall(checks: &[DoctorCheck]) -> String {
    let mut has_warn = false;
    for check in checks {
        match check.status.as_str() {
            "fail" => return "fail".to_string(),
            "warn" => has_warn = true,
            _ => {}
        }
    }
    if has_warn {
        "warn".to_string()
    } else {
        "ok".to_string()
    }
}

fn check_container_runtime() -> DoctorCheck {
    let cfg = load_daemon_config();
    let preferred = cfg.runtime.trim().to_ascii_lowercase();
    let podman = which_executable("podman");
    let docker = which_executable("docker");

    match (&podman, &docker) {
        (None, None) => DoctorCheck {
            name: "binary.container_runtime".to_string(),
            status: "fail".to_string(),
            detail: "Neither 'podman' nor 'docker' was found in PATH".to_string(),
            remediation: Some(
                "Install Podman on Ubuntu: sudo apt-get update && sudo apt-get install -y podman"
                    .to_string(),
            ),
        },
        _ => {
            if preferred == "docker" && docker.is_none() {
                DoctorCheck {
                    name: "binary.container_runtime".to_string(),
                    status: "warn".to_string(),
                    detail: format!(
                        "Configured runtime 'docker' not found; falling back candidate 'podman' at {}",
                        podman
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    ),
                    remediation: Some(
                        "Install Docker or set 'runtime: podman' in /etc/aether/aether.yml"
                            .to_string(),
                    ),
                }
            } else if preferred == "podman" && podman.is_none() {
                DoctorCheck {
                    name: "binary.container_runtime".to_string(),
                    status: "warn".to_string(),
                    detail: format!(
                        "Configured runtime 'podman' not found; 'docker' found at {}",
                        docker
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    ),
                    remediation: Some(
                        "Install Podman (sudo apt-get install -y podman) or set 'runtime: docker' in /etc/aether/aether.yml"
                            .to_string(),
                    ),
                }
            } else {
                let mut found = Vec::new();
                if let Some(p) = &podman {
                    found.push(format!("podman ({})", p.display()));
                }
                if let Some(d) = &docker {
                    found.push(format!("docker ({})", d.display()));
                }
                DoctorCheck {
                    name: "binary.container_runtime".to_string(),
                    status: "ok".to_string(),
                    detail: format!("Found {}", found.join(", ")),
                    remediation: None,
                }
            }
        }
    }
}

fn check_optional_binary(bin: &str, apt_remediation: &str) -> DoctorCheck {
    match which_executable(bin) {
        Some(path) => DoctorCheck {
            name: format!("binary.{}", bin),
            status: "ok".to_string(),
            detail: format!("Found '{}' at {}", bin, path.display()),
            remediation: None,
        },
        None => DoctorCheck {
            name: format!("binary.{}", bin),
            status: "warn".to_string(),
            detail: format!("Optional binary '{}' not found in PATH", bin),
            remediation: Some(apt_remediation.to_string()),
        },
    }
}

fn check_isolation_runtimes() -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    for st in get_isolation_runtime_statuses() {
        let name = format!("runtime.{}", st.isolation);
        let kvm_str = if st.kvm_available {
            "/dev/kvm present"
        } else {
            "/dev/kvm unavailable"
        };
        let detail = match st.binary_path.as_deref() {
            Some(bin) => format!(
                "installed=true, binary={}, registeredInConf={}, {}",
                bin, st.registered_in_conf, kvm_str
            ),
            None => format!(
                "installed=false, registeredInConf={}, {}",
                st.registered_in_conf, kvm_str
            ),
        };

        let (status, remediation) = match st.isolation.as_str() {
            "oci" => {
                if st.installed {
                    ("ok".to_string(), None)
                } else {
                    (
                        "fail".to_string(),
                        Some("Install an OCI runtime: sudo apt-get install -y crun".to_string()),
                    )
                }
            }
            "gvisor" => {
                if st.installed && st.registered_in_conf {
                    ("ok".to_string(), None)
                } else {
                    (
                        "warn".to_string(),
                        st.notes.clone().or_else(|| {
                            Some("Run 'aether runtime install gvisor'".to_string())
                        }),
                    )
                }
            }
            "krun" => {
                if st.installed && st.registered_in_conf && st.kvm_available {
                    ("ok".to_string(), None)
                } else {
                    let guidance = if st.notes.is_some() {
                        st.notes.clone()
                    } else if !st.kvm_available {
                        Some(
                            "Hardware virtualization (/dev/kvm) is unavailable; stock Ubuntu 26.04 does not enable nested KVM on most cloud VMs and krun requires libkrun/crun-krun + /dev/kvm."
                                .to_string(),
                        )
                    } else {
                        Some(
                            "krun is not packaged in stock Ubuntu 26.04 apt repos; install crun-krun/libkrun manually or use gVisor ('aether runtime install gvisor')."
                                .to_string(),
                        )
                    };
                    ("warn".to_string(), guidance)
                }
            }
            _ => {
                if st.installed {
                    ("ok".to_string(), None)
                } else {
                    ("warn".to_string(), st.notes.clone())
                }
            }
        };

        let final_detail = if let Some(ref notes) = st.notes {
            format!("{} ({})", detail, notes)
        } else {
            detail
        };

        checks.push(DoctorCheck {
            name,
            status,
            detail: final_detail,
            remediation,
        });
    }
    checks
}

pub fn check_systemd_unit_content(content: &str) -> DoctorCheck {
    let mut has_kill_mode_process = false;
    let mut read_write_paths = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let k = key.trim();
            let v = val.trim();
            if k == "KillMode" && v == "process" {
                has_kill_mode_process = true;
            } else if k == "ReadWritePaths" {
                read_write_paths.extend(v.split_whitespace().map(|s| s.to_string()));
            }
        }
    }

    let has_usr_local_bin = read_write_paths
        .iter()
        .any(|p| p == "-/usr/local/bin" || p == "/usr/local/bin");
    let has_etc_containers = read_write_paths
        .iter()
        .any(|p| p == "-/etc/containers" || p == "/etc/containers");

    let mut issues = Vec::new();
    if !has_kill_mode_process {
        issues.push("missing 'KillMode=process'");
    }
    if !has_usr_local_bin {
        issues.push("ReadWritePaths missing '-/usr/local/bin'");
    }
    if !has_etc_containers {
        issues.push("ReadWritePaths missing '-/etc/containers'");
    }

    if issues.is_empty() {
        DoctorCheck {
            name: "systemd.unit".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "{} has KillMode=process and required ReadWritePaths (-/usr/local/bin, -/etc/containers)",
                SYSTEMD_UNIT_PATH
            ),
            remediation: None,
        }
    } else {
        DoctorCheck {
            name: "systemd.unit".to_string(),
            status: "warn".to_string(),
            detail: format!("{} issues: {}", SYSTEMD_UNIT_PATH, issues.join("; ")),
            remediation: Some(
                "Update /etc/systemd/system/aether-daemon.service to set KillMode=process and include '-/usr/local/bin' and '-/etc/containers' in ReadWritePaths, then run 'sudo systemctl daemon-reload'"
                    .to_string(),
            ),
        }
    }
}

pub fn check_canonical_layout_at(lib_dir: &Path, bin_link: &Path) -> DoctorCheck {
    let mut missing = Vec::new();
    for bin in CANONICAL_BINARIES {
        let p = lib_dir.join(bin);
        if !p.is_file() {
            missing.push(p.display().to_string());
        }
    }

    let mut link_issue = None;
    match fs::symlink_metadata(bin_link) {
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                link_issue = Some(format!(
                    "{} exists but is not a symlink",
                    bin_link.display()
                ));
            }
        }
        Err(_) => {
            link_issue = Some(format!("{} symlink is missing", bin_link.display()));
        }
    }

    if missing.is_empty() && link_issue.is_none() {
        DoctorCheck {
            name: "layout.canonical".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "All canonical binaries present under {} and {} is a symlink",
                lib_dir.display(),
                bin_link.display()
            ),
            remediation: None,
        }
    } else {
        let mut parts = Vec::new();
        if !missing.is_empty() {
            parts.push(format!("missing binaries: {}", missing.join(", ")));
        }
        if let Some(issue) = link_issue {
            parts.push(issue);
        }
        DoctorCheck {
            name: "layout.canonical".to_string(),
            status: "warn".to_string(),
            detail: parts.join("; "),
            remediation: Some(
                "Re-run the Aether installer to restore /usr/local/lib/aether/* and the /usr/local/bin/aether symlink"
                    .to_string(),
            ),
        }
    }
}

fn check_systemd_and_layout() -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let unit_path = Path::new(SYSTEMD_UNIT_PATH);
    if cfg!(target_os = "linux") && unit_path.exists() {
        match fs::read_to_string(unit_path) {
            Ok(content) => checks.push(check_systemd_unit_content(&content)),
            Err(e) => checks.push(DoctorCheck {
                name: "systemd.unit".to_string(),
                status: "warn".to_string(),
                detail: format!("Could not read {}: {}", SYSTEMD_UNIT_PATH, e),
                remediation: Some(format!(
                    "Check permissions on {} or run 'aether doctor' as root",
                    SYSTEMD_UNIT_PATH
                )),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "systemd.unit".to_string(),
            status: "ok".to_string(),
            detail: if cfg!(target_os = "linux") {
                format!("{} not present (non-systemd or dev install)", SYSTEMD_UNIT_PATH)
            } else {
                format!("Skipped systemd check on {}", std::env::consts::OS)
            },
            remediation: None,
        });
    }

    checks.push(check_canonical_layout_at(
        Path::new(CANONICAL_LIB_DIR),
        Path::new(CANONICAL_CLI_LINK),
    ));
    checks
}

#[cfg(unix)]
pub fn check_path_mode(path: &Path, expected_mode: u32, remediation: &str) -> Option<DoctorCheck> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            return Some(DoctorCheck {
                name: format!("security.mode.{}", path.display()),
                status: "warn".to_string(),
                detail: format!("Could not stat {}: {}", path.display(), e),
                remediation: Some("Run 'aether doctor' as root to inspect permissions".to_string()),
            });
        }
    };
    let actual_mode = meta.permissions().mode() & 0o777;
    if actual_mode == expected_mode {
        Some(DoctorCheck {
            name: format!("security.mode.{}", path.display()),
            status: "ok".to_string(),
            detail: format!("{} has mode {:04o}", path.display(), actual_mode),
            remediation: None,
        })
    } else {
        Some(DoctorCheck {
            name: format!("security.mode.{}", path.display()),
            status: "warn".to_string(),
            detail: format!(
                "{} has mode {:04o}, expected {:04o}",
                path.display(),
                actual_mode,
                expected_mode
            ),
            remediation: Some(remediation.to_string()),
        })
    }
}

#[cfg(not(unix))]
pub fn check_path_mode(_path: &Path, _expected_mode: u32, _remediation: &str) -> Option<DoctorCheck> {
    None
}

fn check_security_permissions() -> Vec<DoctorCheck> {
    let targets = [
        (
            Path::new("/etc/aether"),
            0o700,
            "sudo chmod 0700 /etc/aether",
        ),
        (
            Path::new("/etc/aether/master.key"),
            0o600,
            "sudo chmod 0600 /etc/aether/master.key",
        ),
        (
            Path::new("/etc/aether/auth.token"),
            0o600,
            "sudo chmod 0600 /etc/aether/auth.token",
        ),
    ];
    let mut checks = Vec::new();
    for (path, mode, rem) in targets {
        if let Some(c) = check_path_mode(path, mode, rem) {
            checks.push(c);
        }
    }
    checks
}

pub fn parse_df_pk_available_bytes(output: &str) -> Option<u64> {
    // `df -Pk <path>` outputs header + one (or wrapped two) data line(s):
    // Filesystem 1024-blocks Used Available Capacity Mounted on
    let mut lines = output.lines().skip(1);
    let first = lines.next()?.trim();
    if first.is_empty() {
        return None;
    }
    let mut fields: Vec<&str> = first.split_whitespace().collect();
    if fields.len() < 4
        && let Some(second) = lines.next()
    {
        fields.extend(second.split_whitespace());
    }
    let avail_kib = fields.get(3)?.parse::<u64>().ok()?;
    avail_kib.checked_mul(1024)
}

fn format_size_human(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= (1024 * 1024 * 1024) {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}

fn check_storage_and_disk() -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let inst_path = get_instances_path();
    let data_dir = inst_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(&inst_path)
        .to_path_buf();

    let probe_target = if data_dir.exists() {
        data_dir.clone()
    } else {
        let mut cur = data_dir.as_path();
        while !cur.exists() {
            match cur.parent() {
                Some(p) if !p.as_os_str().is_empty() => cur = p,
                _ => {
                    cur = Path::new("/");
                    break;
                }
            }
        }
        cur.to_path_buf()
    };

    if data_dir.exists() {
        let seq = WRITE_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let probe_file = data_dir.join(format!(".doctor-write-{}-{}", std::process::id(), seq));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_file)
        {
            Ok(_) => {
                let _ = fs::remove_file(&probe_file);
                checks.push(DoctorCheck {
                    name: "storage.writable".to_string(),
                    status: "ok".to_string(),
                    detail: format!("{} is writable", data_dir.display()),
                    remediation: None,
                });
            }
            Err(e) => checks.push(DoctorCheck {
                name: "storage.writable".to_string(),
                status: "warn".to_string(),
                detail: format!("{} is not writable: {}", data_dir.display(), e),
                remediation: Some(format!(
                    "Ensure the daemon user owns or can write to {}",
                    data_dir.display()
                )),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "storage.writable".to_string(),
            status: "warn".to_string(),
            detail: format!("{} does not exist yet", data_dir.display()),
            remediation: Some(format!(
                "Create {} or start aether-daemon to initialize it",
                data_dir.display()
            )),
        });
    }

    match Command::new("df")
        .args(["-Pk", &probe_target.to_string_lossy()])
        .output()
    {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            match parse_df_pk_available_bytes(&stdout) {
                Some(avail) => {
                    let (status, remediation) = if avail < DISK_FAIL_BYTES {
                        (
                            "fail".to_string(),
                            Some(
                                "Free disk space immediately (run 'aether gc' and 'podman system prune')"
                                    .to_string(),
                            ),
                        )
                    } else if avail < DISK_WARN_BYTES {
                        (
                            "warn".to_string(),
                            Some("Low disk space; consider running 'aether gc'".to_string()),
                        )
                    } else {
                        ("ok".to_string(), None)
                    };
                    checks.push(DoctorCheck {
                        name: "storage.disk_free".to_string(),
                        status,
                        detail: format!(
                            "{} available on {}",
                            format_size_human(avail),
                            probe_target.display()
                        ),
                        remediation,
                    });
                }
                None => checks.push(DoctorCheck {
                    name: "storage.disk_free".to_string(),
                    status: "warn".to_string(),
                    detail: format!("Could not parse 'df -Pk' output for {}", probe_target.display()),
                    remediation: None,
                }),
            }
        }
        Ok(out) => checks.push(DoctorCheck {
            name: "storage.disk_free".to_string(),
            status: "warn".to_string(),
            detail: format!(
                "'df -Pk {}' failed with status {}",
                probe_target.display(),
                out.status
            ),
            remediation: None,
        }),
        Err(e) => checks.push(DoctorCheck {
            name: "storage.disk_free".to_string(),
            status: "warn".to_string(),
            detail: format!("Failed to invoke 'df -Pk': {}", e),
            remediation: None,
        }),
    }

    checks
}

pub fn count_static_temp_dirs(instances_dir: &Path) -> usize {
    collect_static_temp_dirs(instances_dir, 0).len()
}

fn is_static_temp_dir_name(name: &str) -> bool {
    name.starts_with(".staging-") || name.starts_with(".prev-")
}

fn dir_age_secs(path: &Path, now_secs: u64) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let mtime_secs = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(now_secs.saturating_sub(mtime_secs))
}

fn collect_static_temp_dirs(instances_dir: &Path, max_temp_age_secs: u64) -> Vec<PathBuf> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut found = Vec::new();
    let Ok(inst_entries) = fs::read_dir(instances_dir) else {
        return found;
    };
    for inst_entry in inst_entries.flatten() {
        let releases_dir = inst_entry.path().join("static-releases");
        let Ok(rel_entries) = fs::read_dir(&releases_dir) else {
            continue;
        };
        for rel_entry in rel_entries.flatten() {
            let path = rel_entry.path();
            if !rel_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = rel_entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !is_static_temp_dir_name(name_str) {
                continue;
            }
            if max_temp_age_secs == 0 {
                found.push(path);
            } else if let Some(age) = dir_age_secs(&path, now_secs)
                && age >= max_temp_age_secs
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

fn is_exited_or_dead_container_status(status: &str) -> bool {
    let lower = status.trim().to_ascii_lowercase();
    lower.starts_with("exited") || lower.starts_with("dead")
}

fn list_exited_task_containers() -> Result<Vec<String>, String> {
    let tool = detect_container_runtime();
    if which_executable(&tool).is_none() {
        return Ok(Vec::new());
    }
    let output = Command::new(&tool)
        .args([
            "ps",
            "-a",
            "--filter",
            "name=^aether-task-",
            "--format",
            "{{.Names}}\t{{.Status}}",
        ])
        .output()
        .map_err(|e| format!("Failed to list containers via '{}': {}", tool, e))?;
    if !output.status.success() {
        return Err(format!(
            "'{} ps -a' exited with status {}",
            tool, output.status
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut containers = Vec::new();
    for line in text.lines() {
        let Some((name, status)) = line.split_once('\t') else {
            continue;
        };
        let name = name.trim();
        if name.starts_with(TASK_CONTAINER_PREFIX) && is_exited_or_dead_container_status(status) {
            containers.push(name.to_string());
        }
    }
    containers.sort();
    Ok(containers)
}

fn check_stale_inventory() -> DoctorCheck {
    let inst_path = get_instances_path();
    let static_temp_count = count_static_temp_dirs(&inst_path);
    let (exited_task_count, container_note) = match list_exited_task_containers() {
        Ok(list) => (list.len(), None),
        Err(e) => (0, Some(e)),
    };

    let detail = match container_note {
        Some(ref err) => format!(
            "stale static temp dirs: {}, exited/dead task containers: unknown ({})",
            static_temp_count, err
        ),
        None => format!(
            "stale static temp dirs: {}, exited/dead task containers: {}",
            static_temp_count, exited_task_count
        ),
    };

    if static_temp_count > 0 || exited_task_count > 0 {
        DoctorCheck {
            name: "inventory.stale".to_string(),
            status: "warn".to_string(),
            detail,
            remediation: Some("Run 'aether gc' to remove stale temp dirs and containers".to_string()),
        }
    } else {
        DoctorCheck {
            name: "inventory.stale".to_string(),
            status: "ok".to_string(),
            detail,
            remediation: None,
        }
    }
}

pub fn check_ip_forward_value(raw: &str) -> DoctorCheck {
    let trimmed = raw.trim();
    match trimmed {
        "1" => DoctorCheck {
            name: "kernel.ip_forward".to_string(),
            status: "ok".to_string(),
            detail: "net.ipv4.ip_forward is enabled (1)".to_string(),
            remediation: None,
        },
        "0" => DoctorCheck {
            name: "kernel.ip_forward".to_string(),
            status: "fail".to_string(),
            detail: "net.ipv4.ip_forward is disabled (0); allowlisted sandbox egress requires IPv4 forwarding".to_string(),
            remediation: Some(
                "Run 'sysctl -w net.ipv4.ip_forward=1' and persist in /etc/sysctl.d/99-aether.conf"
                    .to_string(),
            ),
        },
        other => DoctorCheck {
            name: "kernel.ip_forward".to_string(),
            status: "warn".to_string(),
            detail: format!("Unexpected /proc/sys/net/ipv4/ip_forward value: '{}'", other),
            remediation: Some(
                "Run 'sysctl -w net.ipv4.ip_forward=1' and persist in /etc/sysctl.d/99-aether.conf"
                    .to_string(),
            ),
        },
    }
}

fn check_kernel_ip_forward() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string("/proc/sys/net/ipv4/ip_forward") {
            Ok(raw) => check_ip_forward_value(&raw),
            Err(e) => DoctorCheck {
                name: "kernel.ip_forward".to_string(),
                status: "warn".to_string(),
                detail: format!("Could not read /proc/sys/net/ipv4/ip_forward: {}", e),
                remediation: Some(
                    "Verify net.ipv4.ip_forward=1 via 'sysctl net.ipv4.ip_forward'".to_string(),
                ),
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        DoctorCheck {
            name: "kernel.ip_forward".to_string(),
            status: "ok".to_string(),
            detail: "Skipped on non-Linux host".to_string(),
            remediation: None,
        }
    }
}

pub fn check_aether_ingress_binary_at(
    canonical_path: &Path,
    path_lookup: Option<PathBuf>,
) -> DoctorCheck {
    if canonical_path.is_file() {
        DoctorCheck {
            name: "binary.aether_ingress".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "Found 'aether-ingress' at {}",
                canonical_path.display()
            ),
            remediation: None,
        }
    } else if let Some(path) = path_lookup {
        DoctorCheck {
            name: "binary.aether_ingress".to_string(),
            status: "ok".to_string(),
            detail: format!("Found 'aether-ingress' in PATH at {}", path.display()),
            remediation: None,
        }
    } else {
        DoctorCheck {
            name: "binary.aether_ingress".to_string(),
            status: "warn".to_string(),
            detail: format!(
                "Optional binary 'aether-ingress' not found at {} or in PATH",
                canonical_path.display()
            ),
            remediation: Some(
                "Install aether-ingress to /usr/local/lib/aether/aether-ingress to enable native :80/:443 TLS ingress"
                    .to_string(),
            ),
        }
    }
}

fn check_aether_ingress_binary() -> DoctorCheck {
    check_aether_ingress_binary_at(
        Path::new(CANONICAL_INGRESS_BIN),
        which_executable("aether-ingress"),
    )
}

pub fn check_ingress_service_conflicts(
    is_linux: bool,
    aether_ingress_active: bool,
    legacy_nginx_active: bool,
) -> Vec<DoctorCheck> {
    if !is_linux {
        return vec![DoctorCheck {
            name: "service.aether_ingress".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "aether-ingress is always enabled; skipped systemd unit check on {}",
                std::env::consts::OS
            ),
            remediation: None,
        }];
    }

    let mut checks = Vec::new();
    if aether_ingress_active {
        checks.push(DoctorCheck {
            name: "service.aether_ingress".to_string(),
            status: "ok".to_string(),
            detail: "aether-ingress.service is active".to_string(),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "service.aether_ingress".to_string(),
            status: "warn".to_string(),
            detail: "aether-ingress.service is not active".to_string(),
            remediation: Some(
                "Enable and start the service: sudo systemctl enable --now aether-ingress.service"
                    .to_string(),
            ),
        });
    }

    if legacy_nginx_active {
        checks.push(DoctorCheck {
            name: "legacy.nginx".to_string(),
            status: "warn".to_string(),
            detail: "Legacy nginx service or process is still active on the host — Aether now uses native aether-ingress on :80/:443".to_string(),
            remediation: Some(
                "Stop, disable, and purge legacy nginx: sudo systemctl disable --now nginx && sudo apt-get purge -y nginx nginx-common"
                    .to_string(),
            ),
        });
    }

    checks
}

fn is_systemd_unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn is_legacy_nginx_process_running() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = fs::read_dir("/proc") else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(comm) = fs::read_to_string(entry.path().join("comm"))
                && comm.trim() == "nginx"
            {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn check_ingress_services() -> Vec<DoctorCheck> {
    if cfg!(target_os = "linux") {
        let ingress_active = is_systemd_unit_active("aether-ingress.service");
        let nginx_active =
            is_systemd_unit_active("nginx.service") || is_legacy_nginx_process_running();
        check_ingress_service_conflicts(true, ingress_active, nginx_active)
    } else {
        check_ingress_service_conflicts(false, false, false)
    }
}

pub fn parse_ufw_podman_forward_check(
    ufw_status_output: &str,
    uplink_iface: Option<&str>,
) -> DoctorCheck {
    let lower = ufw_status_output.to_ascii_lowercase();
    if lower.contains("status: inactive") || !lower.contains("status: active") {
        return DoctorCheck {
            name: "firewall.ufw_podman".to_string(),
            status: "ok".to_string(),
            detail: "UFW is inactive".to_string(),
            remediation: None,
        };
    }

    let blocks_routed = lower.contains("deny (routed)") || lower.contains("reject (routed)");
    if !blocks_routed {
        return DoctorCheck {
            name: "firewall.ufw_podman".to_string(),
            status: "ok".to_string(),
            detail: "UFW allows routed container traffic".to_string(),
            remediation: None,
        };
    }

    let has_podman_fwd = lower
        .lines()
        .any(|line| line.contains("podman0") && line.contains("allow fwd"));
    if has_podman_fwd {
        return DoctorCheck {
            name: "firewall.ufw_podman".to_string(),
            status: "ok".to_string(),
            detail: "UFW allows routed outbound traffic from podman0".to_string(),
            remediation: None,
        };
    }

    let uplink = uplink_iface
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("eth0");
    DoctorCheck {
        name: "firewall.ufw_podman".to_string(),
        status: "warn".to_string(),
        detail: "UFW has routed policy deny/reject without a podman0 ALLOW FWD rule (causes EAI_AGAIN DNS timeouts during podman build)"
            .to_string(),
        remediation: Some(format!(
            "sudo ufw route allow in on podman0 out on {}",
            uplink
        )),
    }
}

fn check_ufw_podman_forwarding() -> Option<DoctorCheck> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ufw")
            .args(["status", "verbose"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let status_text = String::from_utf8_lossy(&output.stdout);
        let uplink = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                let text = String::from_utf8_lossy(&o.stdout);
                let mut tokens = text.split_whitespace();
                while let Some(tok) = tokens.next() {
                    if tok == "dev" {
                        return tokens.next().map(|s| s.to_string());
                    }
                }
                None
            });
        Some(parse_ufw_podman_forward_check(
            &status_text,
            uplink.as_deref(),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn run_doctor() -> DoctorReport {
    let mut checks = Vec::new();

    checks.push(check_container_runtime());
    checks.push(check_aether_ingress_binary());
    for (bin, apt_rem) in [
        ("nft", "sudo apt-get install -y nftables"),
        ("ip", "sudo apt-get install -y iproute2"),
        ("tc", "sudo apt-get install -y iproute2"),
        ("logrotate", "sudo apt-get install -y logrotate"),
    ] {
        checks.push(check_optional_binary(bin, apt_rem));
    }

    checks.push(check_kernel_ip_forward());
    if let Some(chk) = check_ufw_podman_forwarding() {
        checks.push(chk);
    }
    checks.extend(check_isolation_runtimes());
    checks.extend(check_systemd_and_layout());
    checks.extend(check_ingress_services());
    checks.extend(check_security_permissions());
    checks.extend(check_storage_and_disk());
    checks.push(check_stale_inventory());

    let overall = compute_doctor_overall(&checks);
    DoctorReport {
        overall,
        host_os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        checked_at_secs: unix_now(),
        checks,
    }
}

fn scan_live_sandbox_effective_ids() -> HashSet<String> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut live_ids = HashSet::new();
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = fs::read_dir("/proc") else {
            return live_ids;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let argv: Vec<&str> = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .filter_map(|s| std::str::from_utf8(s).ok())
                .collect();
            let Some(exe) = argv.first() else {
                continue;
            };
            let exe_name = Path::new(exe)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(exe);
            if exe_name != "aether-sandbox" {
                continue;
            }
            let mut base_id: Option<&str> = None;
            let mut suffix: Option<&str> = None;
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
                    _ => i += 1,
                }
            }
            if let Some(id) = base_id.filter(|s| !s.is_empty()) {
                let effective = match suffix.filter(|s| !s.is_empty()) {
                    Some(suf) => format!("{}_{}", id, suf),
                    None => id.to_string(),
                };
                live_ids.insert(effective);
            }
        }
    }
    live_ids
}

fn load_active_job_ids_strict(jobs_json_path: &Path) -> Result<Option<HashSet<String>>, String> {
    if !jobs_json_path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(jobs_json_path).map_err(|e| {
        format!(
            "Skipping job log GC: failed to read {:?}: {}",
            jobs_json_path, e
        )
    })?;
    let parsed = json_codec::from_str::<ConfigValue>(&content).map_err(|e| {
        format!(
            "Skipping job log GC: corrupt {:?} ({})",
            jobs_json_path, e
        )
    })?;
    let ConfigValue::Array(items) = parsed else {
        return Err(format!(
            "Skipping job log GC: {:?} is not a JSON array",
            jobs_json_path
        ));
    };
    let mut ids = HashSet::with_capacity(items.len());
    for item in &items {
        let Some(id) = item.as_object().and_then(|o| o.get("id")).and_then(|v| v.as_str()) else {
            return Err(format!(
                "Skipping job log GC: {:?} contains entry without string 'id'",
                jobs_json_path
            ));
        };
        ids.insert(id.to_string());
    }
    Ok(Some(ids))
}

pub fn run_system_gc_in_dirs(
    dry_run: bool,
    max_temp_age_secs: u64,
    _active_task_ids: &[String],
    instances_dir: &Path,
    jobs_dir: &Path,
) -> GcReport {
    let mut report = GcReport {
        dry_run,
        ..GcReport::default()
    };

    // 1. Stale static-releases temp dirs (.staging-* / .prev-*)
    for dir_path in collect_static_temp_dirs(instances_dir, max_temp_age_secs) {
        let size = get_dir_size(&dir_path);
        let display = dir_path.display().to_string();
        if dry_run {
            report.removed_static_temp_dirs.push(display);
            report.freed_bytes = report.freed_bytes.saturating_add(size);
        } else {
            match fs::remove_dir_all(&dir_path) {
                Ok(()) => {
                    report.removed_static_temp_dirs.push(display);
                    report.freed_bytes = report.freed_bytes.saturating_add(size);
                }
                Err(e) => {
                    report
                        .errors
                        .push(format!("Failed to remove '{}': {}", display, e));
                }
            }
        }
    }

    // 2. Orphaned job log files under <jobs_dir>/logs/*.json (only when jobs.json parses cleanly)
    let logs_dir = jobs_dir.join("logs");
    if logs_dir.is_dir() {
        let jobs_json_path = jobs_dir.join("jobs.json");
        match load_active_job_ids_strict(&jobs_json_path) {
            Ok(Some(active_job_ids)) => {
                if let Ok(entries) = fs::read_dir(&logs_dir) {
                    let mut log_paths: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .collect();
                    log_paths.sort();
                    for path in log_paths {
                        let Ok(meta) = fs::symlink_metadata(&path) else {
                            continue;
                        };
                        if !meta.file_type().is_file() {
                            continue;
                        }
                        if path.extension().and_then(|e| e.to_str()) != Some("json") {
                            continue;
                        }
                        let Some(job_id) = path.file_stem().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        if active_job_ids.contains(job_id) {
                            continue;
                        }
                        let size = meta.len();
                        let display = path.display().to_string();
                        if dry_run {
                            report.removed_job_log_files.push(display);
                            report.freed_bytes = report.freed_bytes.saturating_add(size);
                        } else {
                            match fs::remove_file(&path) {
                                Ok(()) => {
                                    report.removed_job_log_files.push(display);
                                    report.freed_bytes = report.freed_bytes.saturating_add(size);
                                }
                                Err(e) => {
                                    report
                                        .errors
                                        .push(format!("Failed to remove '{}': {}", display, e));
                                }
                            }
                        }
                    }
                }
            }
            Ok(None) => {
                // jobs.json does not exist; never delete log files blindly
            }
            Err(err) => {
                report.errors.push(err);
            }
        }
    }

    report
}

pub fn run_system_gc(dry_run: bool, max_temp_age_secs: u64, active_task_ids: &[String]) -> GcReport {
    let instances_dir = get_instances_path();
    let jobs_dir = instances_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(&instances_dir)
        .to_path_buf();

    let mut report =
        run_system_gc_in_dirs(dry_run, max_temp_age_secs, active_task_ids, &instances_dir, &jobs_dir);

    let active_set: HashSet<&str> = active_task_ids.iter().map(|s| s.as_str()).collect();
    let live_sandbox_ids = scan_live_sandbox_effective_ids();

    // 3. Exited/dead aether-task-* containers not in active_task_ids
    let tool = detect_container_runtime();
    match list_exited_task_containers() {
        Ok(containers) => {
            for name in containers {
                let Some(task_id) = name.strip_prefix(TASK_CONTAINER_PREFIX) else {
                    continue;
                };
                if active_set.contains(task_id)
                    || live_sandbox_ids.contains(&format!("task_{}", task_id))
                {
                    continue;
                }
                if dry_run {
                    report.removed_containers.push(name);
                } else {
                    match Command::new(&tool).args(["rm", "-f", &name]).output() {
                        Ok(out) if out.status.success() => {
                            report.removed_containers.push(name);
                        }
                        Ok(out) => {
                            let stderr = String::from_utf8_lossy(&out.stderr);
                            report.errors.push(format!(
                                "Failed to remove container '{}': {}",
                                name,
                                stderr.trim()
                            ));
                        }
                        Err(e) => {
                            report.errors.push(format!(
                                "Failed to invoke '{}' to remove '{}': {}",
                                tool, name, e
                            ));
                        }
                    }
                }
            }
        }
        Err(e) => report.errors.push(e),
    }

    // 4. Orphaned aether_ns_task_* network namespaces
    if which_executable("ip").is_some()
        && let Ok(out) = Command::new("ip").args(["netns", "list"]).output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let ns_name = line.split_whitespace().next().unwrap_or("");
            let Some(task_id) = ns_name.strip_prefix(TASK_NETNS_PREFIX) else {
                continue;
            };
            let resource_id = format!("task_{}", task_id);
            if active_set.contains(task_id) || live_sandbox_ids.contains(&resource_id) {
                continue;
            }
            if dry_run {
                report.removed_netns.push(ns_name.to_string());
            } else {
                match Command::new("ip")
                    .args(["netns", "delete", ns_name])
                    .output()
                {
                    Ok(del) if del.status.success() => {
                        report.removed_netns.push(ns_name.to_string());
                    }
                    Ok(del) => {
                        let stderr = String::from_utf8_lossy(&del.stderr);
                        report.errors.push(format!(
                            "Failed to delete netns '{}': {}",
                            ns_name,
                            stderr.trim()
                        ));
                    }
                    Err(e) => {
                        report.errors.push(format!(
                            "Failed to invoke 'ip netns delete {}': {}",
                            ns_name, e
                        ));
                    }
                }
            }
        }
    }

    // 5. Orphaned aether_pod_task_* nftables tables
    if let Ok(tables) = crate::system::nftables::list_aether_nft_tables() {
        for table in tables {
            let Some(task_id) = table.strip_prefix(TASK_NFT_PREFIX) else {
                continue;
            };
            let resource_id = format!("task_{}", task_id);
            if active_set.contains(task_id) || live_sandbox_ids.contains(&resource_id) {
                continue;
            }
            if dry_run {
                report.removed_nft_tables.push(table);
            } else {
                match crate::system::nftables::teardown_nftables_pod(&resource_id) {
                    Ok(()) => report.removed_nft_tables.push(table),
                    Err(e) => report.errors.push(format!(
                        "Failed to teardown nftables table '{}': {}",
                        table, e
                    )),
                }
            }
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn make_temp_dir(label: &str) -> PathBuf {
        let seq = WRITE_PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aether-doctor-test-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn doctor_report_json_uses_camel_case_keys() {
        let report = DoctorReport {
            overall: "warn".to_string(),
            host_os: "linux".to_string(),
            arch: "x86_64".to_string(),
            checked_at_secs: 1700000000,
            checks: vec![DoctorCheck {
                name: "runtime.gvisor".to_string(),
                status: "warn".to_string(),
                detail: "not installed".to_string(),
                remediation: Some("aether runtime install gvisor".to_string()),
            }],
        };

        let val = report.to_json();
        let obj = val.as_object().expect("report json object");
        assert_eq!(obj.get("overall").and_then(|v| v.as_str()), Some("warn"));
        assert_eq!(obj.get("hostOs").and_then(|v| v.as_str()), Some("linux"));
        assert_eq!(obj.get("arch").and_then(|v| v.as_str()), Some("x86_64"));
        assert_eq!(
            obj.get("checkedAtSecs").and_then(|v| v.as_u64()),
            Some(1700000000)
        );
        assert!(obj.get("host_os").is_none());
        assert!(obj.get("checked_at_secs").is_none());

        let checks = obj
            .get("checks")
            .and_then(|v| v.as_array())
            .expect("checks array");
        assert_eq!(checks.len(), 1);
        let c0 = checks[0].as_object().expect("check object");
        assert_eq!(
            c0.get("name").and_then(|v| v.as_str()),
            Some("runtime.gvisor")
        );
        assert_eq!(c0.get("status").and_then(|v| v.as_str()), Some("warn"));
        assert_eq!(
            c0.get("detail").and_then(|v| v.as_str()),
            Some("not installed")
        );
        assert_eq!(
            c0.get("remediation").and_then(|v| v.as_str()),
            Some("aether runtime install gvisor")
        );
    }

    #[test]
    fn gc_report_json_uses_camel_case_keys() {
        let report = GcReport {
            dry_run: true,
            removed_static_temp_dirs: vec!["/tmp/.staging-1".to_string()],
            removed_containers: vec!["aether-task-1".to_string()],
            removed_netns: vec!["aether_ns_task_1".to_string()],
            removed_nft_tables: vec!["aether_pod_task_1".to_string()],
            removed_job_log_files: vec!["/tmp/logs/job_1.json".to_string()],
            freed_bytes: 4096,
            errors: vec!["sample".to_string()],
        };

        let val = report.to_json();
        let obj = val.as_object().expect("gc report json object");
        assert_eq!(obj.get("dryRun").and_then(|v| v.as_bool()), Some(true));
        assert!(obj.get("removedStaticTempDirs").is_some());
        assert!(obj.get("removedContainers").is_some());
        assert!(obj.get("removedNetns").is_some());
        assert!(obj.get("removedNftTables").is_some());
        assert!(obj.get("removedJobLogFiles").is_some());
        assert_eq!(obj.get("freedBytes").and_then(|v| v.as_u64()), Some(4096));
        assert!(obj.get("errors").is_some());
        assert!(obj.get("dry_run").is_none());
        assert!(obj.get("removed_static_temp_dirs").is_none());
        assert!(obj.get("freed_bytes").is_none());
    }

    #[test]
    fn parse_df_pk_handles_standard_and_wrapped_output() {
        let standard = "\
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1         50000000 10000000  40000000      20% /
";
        assert_eq!(
            parse_df_pk_available_bytes(standard),
            Some(40_000_000 * 1024)
        );

        let wrapped = "\
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/mapper/very-long-volume-name
                  50000000 10000000   1048576      98% /var/lib/aether
";
        assert_eq!(
            parse_df_pk_available_bytes(wrapped),
            Some(1_048_576 * 1024)
        );
    }

    #[test]
    fn systemd_unit_check_validates_kill_mode_and_read_write_paths() {
        let good = "\
[Service]
ExecStart=/usr/local/lib/aether/aether-daemon
KillMode=process
ReadWritePaths=-/etc/logrotate.d -/run/netns -/var/lib/aether -/var/log/aether -/etc/containers -/usr/local/bin
";
        assert_eq!(check_systemd_unit_content(good).status, "ok");

        let bad = "\
[Service]
ExecStart=/usr/local/lib/aether/aether-daemon
KillMode=control-group
ReadWritePaths=-/var/lib/aether
";
        let res = check_systemd_unit_content(bad);
        assert_eq!(res.status, "warn");
        assert!(res.detail.contains("KillMode=process"));
        assert!(res.detail.contains("-/usr/local/bin"));
        assert!(res.detail.contains("-/etc/containers"));
    }

    #[test]
    fn ip_forward_check_handles_enabled_disabled_and_unexpected() {
        let ok = check_ip_forward_value("1\n");
        assert_eq!(ok.name, "kernel.ip_forward");
        assert_eq!(ok.status, "ok");
        assert!(ok.remediation.is_none());

        let fail = check_ip_forward_value("0\n");
        assert_eq!(fail.name, "kernel.ip_forward");
        assert_eq!(fail.status, "fail");
        assert_eq!(
            fail.remediation.as_deref(),
            Some("Run 'sysctl -w net.ipv4.ip_forward=1' and persist in /etc/sysctl.d/99-aether.conf")
        );

        let warn = check_ip_forward_value("weird\n");
        assert_eq!(warn.name, "kernel.ip_forward");
        assert_eq!(warn.status, "warn");
    }

    #[test]
    fn gc_in_dirs_dry_run_vs_real_for_static_temps_and_job_logs() {
        let root = make_temp_dir("gc");
        let instances_dir = root.join("instances");
        let jobs_dir = root.join("jobs");
        let releases_dir = instances_dir.join("inst-a").join("static-releases");
        let logs_dir = jobs_dir.join("logs");
        fs::create_dir_all(&releases_dir).unwrap();
        fs::create_dir_all(&logs_dir).unwrap();

        let stale_staging = releases_dir.join(".staging-old-1");
        let stale_prev = releases_dir.join(".prev-old-2");
        let fresh_staging = releases_dir.join(".staging-fresh-3");
        let live_release = releases_dir.join("1.0.0-100-1");

        for d in [&stale_staging, &stale_prev, &fresh_staging, &live_release] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("index.html"), b"hello world").unwrap();
        }

        // Backdate stale directories by 2 hours
        let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
        let times = fs::FileTimes::new().set_modified(two_hours_ago);
        fs::File::open(&stale_staging)
            .unwrap()
            .set_times(times)
            .unwrap();
        fs::File::open(&stale_prev)
            .unwrap()
            .set_times(times)
            .unwrap();

        // Active vs orphaned job logs
        fs::write(
            jobs_dir.join("jobs.json"),
            r#"[{"id":"job_active_1","status":"completed"}]"#,
        )
        .unwrap();
        let active_log = logs_dir.join("job_active_1.json");
        let orphan_log = logs_dir.join("job_orphan_2.json");
        fs::write(&active_log, b"{\"stdout\":\"keep\"}").unwrap();
        fs::write(&orphan_log, b"{\"stdout\":\"drop\"}").unwrap();

        // Dry run should report stale temp dirs and orphan log without deleting anything
        let dry = run_system_gc_in_dirs(true, 3600, &[], &instances_dir, &jobs_dir);
        assert!(dry.dry_run);
        assert_eq!(dry.removed_static_temp_dirs.len(), 2);
        assert_eq!(dry.removed_job_log_files.len(), 1);
        assert!(dry.freed_bytes > 0);
        assert!(stale_staging.exists());
        assert!(stale_prev.exists());
        assert!(orphan_log.exists());
        assert!(dry.errors.is_empty());

        // Real run should remove stale temps & orphan log while preserving fresh, live, and active log
        let real = run_system_gc_in_dirs(false, 3600, &[], &instances_dir, &jobs_dir);
        assert!(!real.dry_run);
        assert_eq!(real.removed_static_temp_dirs.len(), 2);
        assert_eq!(real.removed_job_log_files.len(), 1);
        assert!(!stale_staging.exists());
        assert!(!stale_prev.exists());
        assert!(fresh_staging.exists());
        assert!(live_release.exists());
        assert!(active_log.exists());
        assert!(!orphan_log.exists());
        assert!(real.errors.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gc_in_dirs_never_deletes_job_logs_when_jobs_json_is_corrupt() {
        let root = make_temp_dir("gc-corrupt");
        let instances_dir = root.join("instances");
        let jobs_dir = root.join("jobs");
        let logs_dir = jobs_dir.join("logs");
        fs::create_dir_all(&instances_dir).unwrap();
        fs::create_dir_all(&logs_dir).unwrap();

        let log_file = logs_dir.join("job_precious.json");
        fs::write(&log_file, b"{\"stdout\":\"must stay\"}").unwrap();
        fs::write(jobs_dir.join("jobs.json"), "{corrupt json").unwrap();

        let report = run_system_gc_in_dirs(false, 3600, &[], &instances_dir, &jobs_dir);
        assert!(report.removed_job_log_files.is_empty());
        assert!(!report.errors.is_empty());
        assert!(log_file.exists());

        // Also guard against non-array valid JSON
        fs::write(jobs_dir.join("jobs.json"), r#"{"not":"an array"}"#).unwrap();
        let report2 = run_system_gc_in_dirs(false, 3600, &[], &instances_dir, &jobs_dir);
        assert!(report2.removed_job_log_files.is_empty());
        assert!(!report2.errors.is_empty());
        assert!(log_file.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ingress_binary_and_nginx_conflict_checks() {
        let root = make_temp_dir("ingress-bin");
        let missing = root.join("aether-ingress");
        let warn_missing = check_aether_ingress_binary_at(&missing, None);
        assert_eq!(warn_missing.name, "binary.aether_ingress");
        assert_eq!(warn_missing.status, "warn");

        let ok_path = check_aether_ingress_binary_at(&missing, Some(PathBuf::from("/usr/bin/aether-ingress")));
        assert_eq!(ok_path.status, "ok");

        fs::write(&missing, b"#!/bin/sh\n").unwrap();
        let ok_canonical = check_aether_ingress_binary_at(&missing, None);
        assert_eq!(ok_canonical.status, "ok");

        // On Linux with inactive ingress and active legacy nginx warns on both
        let conflict = check_ingress_service_conflicts(true, false, true);
        assert_eq!(conflict.len(), 2);
        assert_eq!(conflict[0].name, "service.aether_ingress");
        assert_eq!(conflict[0].status, "warn");
        assert_eq!(conflict[1].name, "legacy.nginx");
        assert_eq!(conflict[1].status, "warn");
        assert!(conflict[1].remediation.as_deref().unwrap_or("").contains("purge"));

        // On Linux with active ingress and no legacy nginx emits only service.aether_ingress=ok
        let clean = check_ingress_service_conflicts(true, true, false);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean[0].name, "service.aether_ingress");
        assert_eq!(clean[0].status, "ok");

        // Non-Linux skips systemd unit checks cleanly
        let non_linux = check_ingress_service_conflicts(false, false, true);
        assert_eq!(non_linux.len(), 1);
        assert_eq!(non_linux[0].status, "ok");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ufw_podman_forward_check_handles_all_states() {
        let inactive = parse_ufw_podman_forward_check("Status: inactive\n", Some("eth0"));
        assert_eq!(inactive.name, "firewall.ufw_podman");
        assert_eq!(inactive.status, "ok");

        let blocked = parse_ufw_podman_forward_check(
            "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n",
            Some("ens3"),
        );
        assert_eq!(blocked.status, "warn");
        assert_eq!(
            blocked.remediation.as_deref(),
            Some("sudo ufw route allow in on podman0 out on ens3")
        );

        let allowed_rule = parse_ufw_podman_forward_check(
            "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n\nAnywhere on eth0 ALLOW FWD Anywhere on podman0\n",
            Some("eth0"),
        );
        assert_eq!(allowed_rule.status, "ok");

        let open_routed = parse_ufw_podman_forward_check(
            "Status: active\nDefault: deny (incoming), allow (outgoing), allow (routed)\n",
            Some("eth0"),
        );
        assert_eq!(open_routed.status, "ok");
    }
}
