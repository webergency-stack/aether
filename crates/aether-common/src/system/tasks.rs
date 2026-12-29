use crate::system::config::{get_instances_path, load_daemon_config, runtime_limit_args};
use crate::system::identity::unix_now;
use crate::system::metrics::is_process_alive;
use crate::system::registry::{
    PodLimits, load_instance_registry, validate_bind_mount, validate_image_ref, validate_workdir,
};
use crate::system::utils::validate_safe_identifier;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::storage::GzipEncoder;
use webergency_stack_core::storage::archive::{
    ArchiveExtractOptions, ArchiveLimits, TarStreamWriter, safe_extract_tar_gz_file_with_options,
};

const TASK_ARCHIVE_LIMITS: ArchiveLimits = ArchiveLimits {
    max_entries: 5_000,
    max_single_file_bytes: 64 * 1024 * 1024,
    max_total_uncompressed_bytes: 256 * 1024 * 1024,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TaskIsolation {
    #[default]
    Oci,
    Gvisor,
    Krun,
}

impl TaskIsolation {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskIsolation::Oci => "oci",
            TaskIsolation::Gvisor => "gvisor",
            TaskIsolation::Krun => "krun",
        }
    }

    pub fn oci_runtime_flag(&self) -> Option<&'static str> {
        match self {
            TaskIsolation::Oci => None,
            TaskIsolation::Gvisor => Some("runsc"),
            TaskIsolation::Krun => Some("krun"),
        }
    }

    pub fn ensure_available(&self) -> Result<(), String> {
        use webergency_stack_core::sys::process::which_executable;
        match self {
            TaskIsolation::Oci => Ok(()),
            TaskIsolation::Gvisor => {
                if which_executable("runsc").is_some()
                    || Path::new("/usr/local/bin/runsc").is_file()
                {
                    Ok(())
                } else {
                    Err("Requested isolation 'gvisor' requires 'runsc' to be installed in PATH"
                        .to_string())
                }
            }
            TaskIsolation::Krun => {
                if which_executable("crun-krun").is_some()
                    || which_executable("krun").is_some()
                    || Path::new("/usr/bin/crun-krun").is_file()
                    || Path::new("/usr/local/bin/crun-krun").is_file()
                {
                    Ok(())
                } else {
                    Err("Requested isolation 'krun' requires 'crun-krun' or 'krun' to be installed in PATH".to_string())
                }
            }
        }
    }
}

pub fn parse_task_isolation(raw: &str) -> Result<TaskIsolation, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "oci" | "default" => Ok(TaskIsolation::Oci),
        "gvisor" | "runsc" => Ok(TaskIsolation::Gvisor),
        "krun" | "libkrun" => Ok(TaskIsolation::Krun),
        other => Err(format!(
            "Unsupported task isolation '{}': expected oci, gvisor, or krun",
            other
        )),
    }
}

const DEFAULT_TASK_WORKDIR: &str = "/workspace";
const DEFAULT_TASK_CPU: f64 = 1.0;
const DEFAULT_TASK_MEMORY: &str = "512m";
const DEFAULT_PIDS_LIMIT: u32 = 256;
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const DEFAULT_TTL_SECS: u64 = 900;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_WORKSPACE_LIST_ENTRIES: usize = 2000;
const TASK_CONTAINER_PREFIX: &str = "aether-task-";

static ARCHIVE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static EXEC_ENV_SEQ: AtomicU64 = AtomicU64::new(1);
static SANDBOX_ID_ALLOCATOR: std::sync::OnceLock<Arc<SandboxIdAllocator>> =
    std::sync::OnceLock::new();

/// Process-wide allocator preventing concurrent tasks/sessions/jobs from racing
/// on the same `sandbox_id` (and therefore colliding on netns/veth/IP/proxy).
pub struct SandboxIdAllocator {
    in_use: Mutex<HashSet<u32>>,
}

impl Default for SandboxIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxIdAllocator {
    pub fn new() -> Self {
        Self {
            in_use: Mutex::new(HashSet::new()),
        }
    }

    pub fn global() -> Arc<Self> {
        SANDBOX_ID_ALLOCATOR
            .get_or_init(|| Arc::new(Self::new()))
            .clone()
    }

    pub fn acquire(
        self: &Arc<Self>,
        reserved_sandbox_ids: &HashSet<u32>,
    ) -> Result<SandboxIdLease, String> {
        let mut extra_used = reserved_sandbox_ids.clone();
        let registry = load_instance_registry();
        for entry in registry.values() {
            if let Some(ref sb) = entry.sandbox {
                extra_used.insert(sb.id);
                if let Some(ref reps) = sb.replica_sandboxes {
                    for &rid in reps {
                        extra_used.insert(rid);
                    }
                }
            }
        }
        self.acquire_excluding(&extra_used)
    }

    fn acquire_excluding(
        self: &Arc<Self>,
        extra_used: &HashSet<u32>,
    ) -> Result<SandboxIdLease, String> {
        let mut in_use = self.in_use.lock().unwrap_or_else(|e| e.into_inner());
        for id in 5000..=9999 {
            if !in_use.contains(&id) && !extra_used.contains(&id) {
                in_use.insert(id);
                return Ok(SandboxIdLease {
                    allocator: Arc::clone(self),
                    id,
                });
            }
        }
        for id in 1..5000 {
            if !in_use.contains(&id) && !extra_used.contains(&id) {
                in_use.insert(id);
                return Ok(SandboxIdLease {
                    allocator: Arc::clone(self),
                    id,
                });
            }
        }
        Err("Exhausted all available sandbox IDs for allowlist task".to_string())
    }
}

/// RAII lease releasing an allocated `sandbox_id` back to `SandboxIdAllocator` on drop.
pub struct SandboxIdLease {
    allocator: Arc<SandboxIdAllocator>,
    id: u32,
}

impl SandboxIdLease {
    pub fn id(&self) -> u32 {
        self.id
    }
}

impl Drop for SandboxIdLease {
    fn drop(&mut self) {
        let mut in_use = self.allocator.in_use.lock().unwrap_or_else(|e| e.into_inner());
        in_use.remove(&self.id);
    }
}

#[derive(Debug, Clone)]
pub enum TaskStreamChunk {
    Stdout(String),
    Stderr(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TaskTemplate {
    pub name: String,
    pub description: Option<String>,
    pub image: String,
    pub capabilities: Vec<String>,
    pub workdir: Option<String>,
    pub env: HashMap<String, String>,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub cpu: Option<f64>,
    pub memory: Option<String>,
    pub pids_limit: Option<u32>,
    pub read_only_rootfs: Option<bool>,
    pub isolation: Option<String>,
    pub ttl_seconds: Option<u64>,
    pub idle_timeout_seconds: Option<u64>,
    pub priority: u32,
}

impl Default for TaskTemplate {
    fn default() -> Self {
        Self {
            name: String::new(),
            description: None,
            image: String::new(),
            capabilities: Vec::new(),
            workdir: None,
            env: HashMap::new(),
            allowed_domains: Vec::new(),
            allowed_ips: Vec::new(),
            cpu: None,
            memory: None,
            pids_limit: None,
            read_only_rootfs: None,
            isolation: None,
            ttl_seconds: None,
            idle_timeout_seconds: None,
            priority: 100,
        }
    }
}

impl TaskTemplate {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("name".to_string(), self.name.to_json());
        if let Some(ref v) = self.description {
            map.insert("description".to_string(), v.to_json());
        }
        map.insert("image".to_string(), self.image.to_json());
        if !self.capabilities.is_empty() {
            map.insert("capabilities".to_string(), self.capabilities.to_json());
        }
        if let Some(ref v) = self.workdir {
            map.insert("workdir".to_string(), v.to_json());
        }
        if !self.env.is_empty() {
            map.insert("env".to_string(), self.env.to_json());
        }
        if !self.allowed_domains.is_empty() {
            map.insert("allowed_domains".to_string(), self.allowed_domains.to_json());
        }
        if !self.allowed_ips.is_empty() {
            map.insert("allowed_ips".to_string(), self.allowed_ips.to_json());
        }
        if let Some(v) = self.cpu {
            map.insert("cpu".to_string(), v.to_json());
        }
        if let Some(ref v) = self.memory {
            map.insert("memory".to_string(), v.to_json());
        }
        if let Some(v) = self.pids_limit {
            map.insert("pids_limit".to_string(), v.to_json());
        }
        if let Some(v) = self.read_only_rootfs {
            map.insert("read_only_rootfs".to_string(), v.to_json());
        }
        if let Some(ref v) = self.isolation {
            map.insert("isolation".to_string(), v.to_json());
        }
        if let Some(v) = self.ttl_seconds {
            map.insert("ttl_seconds".to_string(), v.to_json());
        }
        if let Some(v) = self.idle_timeout_seconds {
            map.insert("idle_timeout_seconds".to_string(), v.to_json());
        }
        map.insert("priority".to_string(), self.priority.to_json());
        ConfigValue::Object(map)
    }
}

impl ToJson for TaskTemplate {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "description": self.description,
            "image": self.image,
            "capabilities": self.capabilities,
            "workdir": self.workdir,
            "env": self.env,
            "allowedDomains": self.allowed_domains,
            "allowedIPs": self.allowed_ips,
            "cpu": self.cpu,
            "memory": self.memory,
            "pidsLimit": self.pids_limit,
            "readOnlyRootfs": self.read_only_rootfs,
            "isolation": self.isolation,
            "ttlSeconds": self.ttl_seconds,
            "idleTimeoutSeconds": self.idle_timeout_seconds,
            "priority": self.priority
        })
    }
}

impl FromJson for TaskTemplate {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            name: val.get_as_or("name", String::new()),
            description: val.get_as_opt("description")?,
            image: val.get_as("image")?,
            capabilities: val.get_as_or("capabilities", Vec::new()),
            workdir: val.get_as_opt("workdir")?,
            env: val.get_as_or("env", HashMap::new()),
            allowed_domains: val
                .get_as_opt("allowedDomains")?
                .or_else(|| val.get_as_opt("allowed_domains").ok().flatten())
                .unwrap_or_default(),
            allowed_ips: val
                .get_as_opt("allowedIPs")?
                .or_else(|| val.get_as_opt("allowed_ips").ok().flatten())
                .unwrap_or_default(),
            cpu: val.get_as_opt("cpu")?,
            memory: val.get_as_opt("memory")?,
            pids_limit: val
                .get_as_opt("pidsLimit")?
                .or_else(|| val.get_as_opt("pids_limit").ok().flatten()),
            read_only_rootfs: val
                .get_as_opt("readOnlyRootfs")?
                .or_else(|| val.get_as_opt("read_only_rootfs").ok().flatten()),
            isolation: val.get_as_opt("isolation")?,
            ttl_seconds: val
                .get_as_opt("ttlSeconds")?
                .or_else(|| val.get_as_opt("ttl_seconds").ok().flatten()),
            idle_timeout_seconds: val
                .get_as_opt("idleTimeoutSeconds")?
                .or_else(|| val.get_as_opt("idle_timeout_seconds").ok().flatten()),
            priority: val.get_as_or("priority", 100),
        })
    }
}

pub fn builtin_task_templates() -> Vec<TaskTemplate> {
    vec![
        TaskTemplate {
            name: "minimal".to_string(),
            description: Some("Lightweight Alpine shell & workspace file operations".to_string()),
            image: "alpine:3.21".to_string(),
            capabilities: vec!["file_search".to_string(), "shell".to_string()],
            cpu: Some(0.5),
            memory: Some("256m".to_string()),
            read_only_rootfs: Some(true),
            priority: 10,
            ..Default::default()
        },
        TaskTemplate {
            name: "python".to_string(),
            description: Some("Python 3.12 code execution and data analysis".to_string()),
            image: "python:3.12-slim".to_string(),
            capabilities: vec![
                "code_execution".to_string(),
                "file_search".to_string(),
                "shell".to_string(),
            ],
            cpu: Some(1.0),
            memory: Some("512m".to_string()),
            priority: 20,
            ..Default::default()
        },
        TaskTemplate {
            name: "node".to_string(),
            description: Some("Node.js 22 for JS/TS execution and stdio MCP servers".to_string()),
            image: "node:22-alpine".to_string(),
            capabilities: vec![
                "code_execution".to_string(),
                "file_search".to_string(),
                "mcp_server".to_string(),
                "shell".to_string(),
            ],
            cpu: Some(1.0),
            memory: Some("512m".to_string()),
            priority: 30,
            ..Default::default()
        },
        TaskTemplate {
            name: "browser".to_string(),
            description: Some("Playwright Chromium for browser automation & URL rendering".to_string()),
            image: "mcr.microsoft.com/playwright:v1.50.0-noble".to_string(),
            capabilities: vec![
                "browser".to_string(),
                "url_context".to_string(),
                "code_execution".to_string(),
                "file_search".to_string(),
                "shell".to_string(),
            ],
            cpu: Some(2.0),
            memory: Some("1536m".to_string()),
            priority: 40,
            ..Default::default()
        },
    ]
}

pub fn merge_task_templates(custom: &HashMap<String, TaskTemplate>) -> Vec<TaskTemplate> {
    let mut by_name: HashMap<String, TaskTemplate> = HashMap::new();
    for tmpl in builtin_task_templates() {
        by_name.insert(tmpl.name.to_ascii_lowercase(), tmpl);
    }
    for (key, tmpl) in custom {
        let mut entry = tmpl.clone();
        if entry.name.trim().is_empty() {
            entry.name = key.clone();
        }
        by_name.insert(entry.name.to_ascii_lowercase(), entry);
    }
    let mut out: Vec<TaskTemplate> = by_name.into_values().collect();
    out.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)));
    out
}

pub fn effective_task_templates() -> Vec<TaskTemplate> {
    merge_task_templates(&load_daemon_config().task_templates)
}

fn normalize_caps(caps: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for c in caps {
        let norm = c.trim().to_ascii_lowercase();
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

fn merge_unique_strings(base: &[String], extra: &[String]) -> Vec<String> {
    let mut out = base.to_vec();
    for item in extra {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

pub fn resolve_task_template(
    templates: &[TaskTemplate],
    template_name: Option<&str>,
    capabilities: &[String],
    explicit_image: &str,
) -> Result<Option<TaskTemplate>, String> {
    if let Some(name) = template_name.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = templates
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(name))
        {
            return Ok(Some(found.clone()));
        }
        let avail: Vec<&str> = templates.iter().map(|t| t.name.as_str()).collect();
        return Err(format!(
            "Unknown task template '{}'. Available templates: {}",
            name,
            avail.join(", ")
        ));
    }

    if !explicit_image.trim().is_empty() {
        return Ok(None);
    }

    let req_caps = normalize_caps(capabilities);
    if !req_caps.is_empty() {
        let mut candidates: Vec<&TaskTemplate> = templates
            .iter()
            .filter(|t| {
                let provided = normalize_caps(&t.capabilities);
                req_caps.iter().all(|rc| provided.contains(rc))
            })
            .collect();
        candidates.sort_by(|a, b| {
            let cpu_a = (a.cpu.unwrap_or(1.0) * 1000.0) as u64;
            let cpu_b = (b.cpu.unwrap_or(1.0) * 1000.0) as u64;
            a.priority
                .cmp(&b.priority)
                .then_with(|| cpu_a.cmp(&cpu_b))
                .then_with(|| a.name.cmp(&b.name))
        });
        if let Some(best) = candidates.first() {
            return Ok(Some((*best).clone()));
        }
        let summary: Vec<String> = templates
            .iter()
            .map(|t| format!("{} [{}]", t.name, t.capabilities.join(", ")))
            .collect();
        return Err(format!(
            "No task template satisfies capabilities [{}]. Available: {}",
            req_caps.join(", "),
            summary.join("; ")
        ));
    }

    Err("Must specify 'image', 'template', or 'capabilities'".to_string())
}

pub fn apply_template_to_run_request(
    req: &TaskRunRequest,
    templates: &[TaskTemplate],
) -> Result<TaskRunRequest, String> {
    let tmpl_opt = resolve_task_template(
        templates,
        req.template.as_deref(),
        &req.capabilities,
        &req.image,
    )?;
    let mut out = req.clone();
    if let Some(t) = tmpl_opt {
        if out.image.trim().is_empty() {
            out.image = t.image;
        }
        if out.template.is_none() {
            out.template = Some(t.name);
        }
        if out.capabilities.is_empty() {
            out.capabilities = t.capabilities;
        }
        if out.workdir.as_deref().map(str::trim).unwrap_or("").is_empty() {
            out.workdir = t.workdir;
        }
        let mut merged_env = t.env;
        for (k, v) in out.env {
            merged_env.insert(k, v);
        }
        out.env = merged_env;
        out.allowed_domains = merge_unique_strings(&t.allowed_domains, &out.allowed_domains);
        out.allowed_ips = merge_unique_strings(&t.allowed_ips, &out.allowed_ips);
        if out.pids_limit.is_none() {
            out.pids_limit = t.pids_limit;
        }
        if out.read_only_rootfs.is_none() {
            out.read_only_rootfs = t.read_only_rootfs;
        }
        if out.isolation.as_deref().map(str::trim).unwrap_or("").is_empty() {
            out.isolation = t.isolation;
        }
        let merged_cpu = out.limits.as_ref().and_then(|l| l.cpu).or(t.cpu);
        let merged_mem = out
            .limits
            .as_ref()
            .and_then(|l| l.memory.clone())
            .or(t.memory);
        if merged_cpu.is_some() || merged_mem.is_some() {
            out.limits = Some(PodLimits {
                cpu: merged_cpu,
                memory: merged_mem,
            });
        }
    }
    Ok(out)
}

pub fn apply_template_to_create_request(
    req: &TaskCreateRequest,
    templates: &[TaskTemplate],
) -> Result<(TaskCreateRequest, Option<String>), String> {
    let tmpl_opt = resolve_task_template(
        templates,
        req.template.as_deref(),
        &req.capabilities,
        &req.image,
    )?;
    let mut out = req.clone();
    let mut resolved_name = out.template.clone();
    if let Some(t) = tmpl_opt {
        resolved_name = Some(t.name.clone());
        if out.image.trim().is_empty() {
            out.image = t.image;
        }
        if out.template.is_none() {
            out.template = Some(t.name);
        }
        if out.capabilities.is_empty() {
            out.capabilities = t.capabilities;
        }
        if out.workdir.as_deref().map(str::trim).unwrap_or("").is_empty() {
            out.workdir = t.workdir;
        }
        let mut merged_env = t.env;
        for (k, v) in out.env {
            merged_env.insert(k, v);
        }
        out.env = merged_env;
        out.allowed_domains = merge_unique_strings(&t.allowed_domains, &out.allowed_domains);
        out.allowed_ips = merge_unique_strings(&t.allowed_ips, &out.allowed_ips);
        if out.pids_limit.is_none() {
            out.pids_limit = t.pids_limit;
        }
        if out.read_only_rootfs.is_none() {
            out.read_only_rootfs = t.read_only_rootfs;
        }
        if out.isolation.as_deref().map(str::trim).unwrap_or("").is_empty() {
            out.isolation = t.isolation;
        }
        if out.ttl_seconds.is_none() {
            out.ttl_seconds = t.ttl_seconds;
        }
        if out.idle_timeout_seconds.is_none() {
            out.idle_timeout_seconds = t.idle_timeout_seconds;
        }
        let merged_cpu = out.limits.as_ref().and_then(|l| l.cpu).or(t.cpu);
        let merged_mem = out
            .limits
            .as_ref()
            .and_then(|l| l.memory.clone())
            .or(t.memory);
        if merged_cpu.is_some() || merged_mem.is_some() {
            out.limits = Some(PodLimits {
                cpu: merged_cpu,
                memory: merged_mem,
            });
        }
    }
    Ok((out, resolved_name))
}

#[derive(Debug, Clone, Default)]
pub struct TaskRunRequest {
    pub id: Option<String>,
    pub image: String,
    pub template: Option<String>,
    pub capabilities: Vec<String>,
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: HashMap<String, String>,
    pub mounts: Vec<String>,
    pub files: HashMap<String, String>,
    pub collect_files: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub limits: Option<PodLimits>,
    pub pids_limit: Option<u32>,
    pub timeout_seconds: Option<u64>,
    pub max_output_bytes: Option<usize>,
    pub read_only_rootfs: Option<bool>,
    pub isolation: Option<String>,
    pub stdin: Option<String>,
    pub tenant_id: Option<String>,
    pub user: Option<String>,
    pub expose_ports: Vec<u16>,
    pub secret_injections: Vec<crate::system::secret_proxy::SecretInjectionSpec>,
}

impl ToJson for TaskRunRequest {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "id": self.id,
            "image": self.image,
            "template": self.template,
            "capabilities": self.capabilities,
            "command": self.command,
            "workdir": self.workdir,
            "env": self.env,
            "mounts": self.mounts,
            "files": self.files,
            "collectFiles": self.collect_files,
            "allowedDomains": self.allowed_domains,
            "allowedIPs": self.allowed_ips,
            "limits": self.limits,
            "pidsLimit": self.pids_limit,
            "timeoutSeconds": self.timeout_seconds,
            "maxOutputBytes": self.max_output_bytes,
            "readOnlyRootfs": self.read_only_rootfs,
            "isolation": self.isolation,
            "stdin": self.stdin,
            "tenantId": self.tenant_id,
            "user": self.user,
            "exposePorts": self.expose_ports,
            "secretInjections": self.secret_injections
        })
    }
}

impl FromJson for TaskRunRequest {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            id: val.get_as_opt("id")?,
            image: val.get_as_or("image", String::new()),
            template: val.get_as_opt("template")?,
            capabilities: val.get_as_or("capabilities", Vec::new()),
            command: val.get_as_or("command", Vec::new()),
            workdir: val.get_as_opt("workdir")?,
            env: val.get_as_or("env", HashMap::new()),
            mounts: val.get_as_or("mounts", Vec::new()),
            files: val.get_as_or("files", HashMap::new()),
            collect_files: val
                .get_as_opt("collectFiles")?
                .or_else(|| val.get_as_opt("collect_files").ok().flatten())
                .unwrap_or_default(),
            allowed_domains: val
                .get_as_opt("allowedDomains")?
                .or_else(|| val.get_as_opt("allowed_domains").ok().flatten())
                .unwrap_or_default(),
            allowed_ips: val
                .get_as_opt("allowedIPs")?
                .or_else(|| val.get_as_opt("allowed_ips").ok().flatten())
                .unwrap_or_default(),
            limits: val.get_as_opt("limits")?,
            pids_limit: val
                .get_as_opt("pidsLimit")?
                .or_else(|| val.get_as_opt("pids_limit").ok().flatten()),
            timeout_seconds: val
                .get_as_opt("timeoutSeconds")?
                .or_else(|| val.get_as_opt("timeout_seconds").ok().flatten()),
            max_output_bytes: val
                .get_as_opt("maxOutputBytes")?
                .or_else(|| val.get_as_opt("max_output_bytes").ok().flatten()),
            read_only_rootfs: val
                .get_as_opt("readOnlyRootfs")?
                .or_else(|| val.get_as_opt("read_only_rootfs").ok().flatten()),
            isolation: val.get_as_opt("isolation")?,
            stdin: val.get_as_opt("stdin")?,
            tenant_id: val
                .get_as_opt("tenantId")?
                .or_else(|| val.get_as_opt("tenant_id").ok().flatten()),
            user: val.get_as_opt("user")?,
            expose_ports: val
                .get_as_opt("exposePorts")?
                .or_else(|| val.get_as_opt("expose_ports").ok().flatten())
                .unwrap_or_default(),
            secret_injections: val
                .get_as_opt("secretInjections")?
                .or_else(|| val.get_as_opt("secret_injections").ok().flatten())
                .unwrap_or_default(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct TaskCreateRequest {
    pub id: Option<String>,
    pub image: String,
    pub template: Option<String>,
    pub capabilities: Vec<String>,
    pub workdir: Option<String>,
    pub env: HashMap<String, String>,
    pub mounts: Vec<String>,
    pub files: HashMap<String, String>,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub limits: Option<PodLimits>,
    pub pids_limit: Option<u32>,
    pub read_only_rootfs: Option<bool>,
    pub isolation: Option<String>,
    pub ttl_seconds: Option<u64>,
    pub idle_timeout_seconds: Option<u64>,
    pub tenant_id: Option<String>,
    pub user: Option<String>,
    pub expose_ports: Vec<u16>,
    pub secret_injections: Vec<crate::system::secret_proxy::SecretInjectionSpec>,
}

impl ToJson for TaskCreateRequest {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "id": self.id,
            "image": self.image,
            "template": self.template,
            "capabilities": self.capabilities,
            "workdir": self.workdir,
            "env": self.env,
            "mounts": self.mounts,
            "files": self.files,
            "allowedDomains": self.allowed_domains,
            "allowedIPs": self.allowed_ips,
            "limits": self.limits,
            "pidsLimit": self.pids_limit,
            "readOnlyRootfs": self.read_only_rootfs,
            "isolation": self.isolation,
            "ttlSeconds": self.ttl_seconds,
            "idleTimeoutSeconds": self.idle_timeout_seconds,
            "tenantId": self.tenant_id,
            "user": self.user,
            "exposePorts": self.expose_ports,
            "secretInjections": self.secret_injections
        })
    }
}

impl FromJson for TaskCreateRequest {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            id: val.get_as_opt("id")?,
            image: val.get_as_or("image", String::new()),
            template: val.get_as_opt("template")?,
            capabilities: val.get_as_or("capabilities", Vec::new()),
            workdir: val.get_as_opt("workdir")?,
            env: val.get_as_or("env", HashMap::new()),
            mounts: val.get_as_or("mounts", Vec::new()),
            files: val.get_as_or("files", HashMap::new()),
            allowed_domains: val
                .get_as_opt("allowedDomains")?
                .or_else(|| val.get_as_opt("allowed_domains").ok().flatten())
                .unwrap_or_default(),
            allowed_ips: val
                .get_as_opt("allowedIPs")?
                .or_else(|| val.get_as_opt("allowed_ips").ok().flatten())
                .unwrap_or_default(),
            limits: val.get_as_opt("limits")?,
            pids_limit: val
                .get_as_opt("pidsLimit")?
                .or_else(|| val.get_as_opt("pids_limit").ok().flatten()),
            read_only_rootfs: val
                .get_as_opt("readOnlyRootfs")?
                .or_else(|| val.get_as_opt("read_only_rootfs").ok().flatten()),
            isolation: val.get_as_opt("isolation")?,
            ttl_seconds: val
                .get_as_opt("ttlSeconds")?
                .or_else(|| val.get_as_opt("ttl_seconds").ok().flatten()),
            idle_timeout_seconds: val
                .get_as_opt("idleTimeoutSeconds")?
                .or_else(|| val.get_as_opt("idle_timeout_seconds").ok().flatten()),
            tenant_id: val
                .get_as_opt("tenantId")?
                .or_else(|| val.get_as_opt("tenant_id").ok().flatten()),
            user: val.get_as_opt("user")?,
            expose_ports: val
                .get_as_opt("exposePorts")?
                .or_else(|| val.get_as_opt("expose_ports").ok().flatten())
                .unwrap_or_default(),
            secret_injections: val
                .get_as_opt("secretInjections")?
                .or_else(|| val.get_as_opt("secret_injections").ok().flatten())
                .unwrap_or_default(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct TaskExecRequest {
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: HashMap<String, String>,
    pub files: HashMap<String, String>,
    pub collect_files: Vec<String>,
    pub stdin: Option<String>,
    pub timeout_seconds: Option<u64>,
    pub max_output_bytes: Option<usize>,
}

impl ToJson for TaskExecRequest {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "command": self.command,
            "workdir": self.workdir,
            "env": self.env,
            "files": self.files,
            "collectFiles": self.collect_files,
            "stdin": self.stdin,
            "timeoutSeconds": self.timeout_seconds,
            "maxOutputBytes": self.max_output_bytes
        })
    }
}

impl FromJson for TaskExecRequest {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            command: val.get_as_or("command", Vec::new()),
            workdir: val.get_as_opt("workdir")?,
            env: val.get_as_or("env", HashMap::new()),
            files: val.get_as_or("files", HashMap::new()),
            collect_files: val
                .get_as_opt("collectFiles")?
                .or_else(|| val.get_as_opt("collect_files").ok().flatten())
                .unwrap_or_default(),
            stdin: val.get_as_opt("stdin")?,
            timeout_seconds: val
                .get_as_opt("timeoutSeconds")?
                .or_else(|| val.get_as_opt("timeout_seconds").ok().flatten()),
            max_output_bytes: val
                .get_as_opt("maxOutputBytes")?
                .or_else(|| val.get_as_opt("max_output_bytes").ok().flatten()),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TaskExecResult {
    pub success: bool,
    pub task_id: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub artifacts: HashMap<String, String>,
    pub error: Option<String>,
    pub exit_status: String,
    pub exit_reason: Option<String>,
}

impl ToJson for TaskExecResult {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "success": self.success,
            "taskId": self.task_id,
            "exitCode": self.exit_code,
            "timedOut": self.timed_out,
            "durationMs": self.duration_ms,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "truncated": self.truncated,
            "artifacts": self.artifacts,
            "error": self.error,
            "exitStatus": self.exit_status,
            "exitReason": self.exit_reason
        })
    }
}

impl FromJson for TaskExecResult {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            success: val.get_as_or("success", false),
            task_id: val
                .get_as_opt("taskId")?
                .or_else(|| val.get_as_opt("task_id").ok().flatten())
                .unwrap_or_default(),
            exit_code: val
                .get_as_opt("exitCode")?
                .or_else(|| val.get_as_opt("exit_code").ok().flatten())
                .unwrap_or(-1),
            timed_out: val
                .get_as_opt("timedOut")?
                .or_else(|| val.get_as_opt("timed_out").ok().flatten())
                .unwrap_or(false),
            duration_ms: val
                .get_as_opt("durationMs")?
                .or_else(|| val.get_as_opt("duration_ms").ok().flatten())
                .unwrap_or(0),
            stdout: val.get_as_or("stdout", String::new()),
            stderr: val.get_as_or("stderr", String::new()),
            truncated: val.get_as_or("truncated", false),
            artifacts: val.get_as_or("artifacts", HashMap::new()),
            error: val.get_as_opt("error")?,
            exit_status: val
                .get_as_opt("exitStatus")?
                .or_else(|| val.get_as_opt("exit_status").ok().flatten())
                .unwrap_or_else(|| "unknown".to_string()),
            exit_reason: val
                .get_as_opt("exitReason")?
                .or_else(|| val.get_as_opt("exit_reason").ok().flatten()),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TaskSessionInfo {
    pub id: String,
    pub tenant_id: String,
    pub image: String,
    pub container_name: String,
    pub template: Option<String>,
    pub capabilities: Vec<String>,
    pub isolation: String,
    pub network_mode: String,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub workdir: String,
    pub created_at_secs: u64,
    pub last_activity_secs: u64,
    pub ttl_seconds: u64,
    pub idle_timeout_seconds: u64,
    pub exec_count: u64,
    pub status: String,
}

impl ToJson for TaskSessionInfo {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "id": self.id,
            "tenantId": self.tenant_id,
            "image": self.image,
            "containerName": self.container_name,
            "template": self.template,
            "capabilities": self.capabilities,
            "isolation": self.isolation,
            "networkMode": self.network_mode,
            "allowedDomains": self.allowed_domains,
            "allowedIPs": self.allowed_ips,
            "workdir": self.workdir,
            "createdAtSecs": self.created_at_secs,
            "lastActivitySecs": self.last_activity_secs,
            "ttlSeconds": self.ttl_seconds,
            "idleTimeoutSeconds": self.idle_timeout_seconds,
            "execCount": self.exec_count,
            "status": self.status
        })
    }
}

impl FromJson for TaskSessionInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            id: val.get_as("id")?,
            tenant_id: val
                .get_as_opt("tenantId")?
                .or_else(|| val.get_as_opt("tenant_id").ok().flatten())
                .unwrap_or_else(|| "default".to_string()),
            image: val.get_as("image")?,
            container_name: val
                .get_as_opt("containerName")?
                .or_else(|| val.get_as_opt("container_name").ok().flatten())
                .unwrap_or_default(),
            template: val.get_as_opt("template")?,
            capabilities: val.get_as_or("capabilities", Vec::new()),
            isolation: val.get_as_or("isolation", "oci".to_string()),
            network_mode: val
                .get_as_opt("networkMode")?
                .or_else(|| val.get_as_opt("network_mode").ok().flatten())
                .unwrap_or_else(|| "none".to_string()),
            allowed_domains: val
                .get_as_opt("allowedDomains")?
                .or_else(|| val.get_as_opt("allowed_domains").ok().flatten())
                .unwrap_or_default(),
            allowed_ips: val
                .get_as_opt("allowedIPs")?
                .or_else(|| val.get_as_opt("allowed_ips").ok().flatten())
                .unwrap_or_default(),
            workdir: val.get_as_or("workdir", DEFAULT_TASK_WORKDIR.to_string()),
            created_at_secs: val
                .get_as_opt("createdAtSecs")?
                .or_else(|| val.get_as_opt("created_at_secs").ok().flatten())
                .unwrap_or(0),
            last_activity_secs: val
                .get_as_opt("lastActivitySecs")?
                .or_else(|| val.get_as_opt("last_activity_secs").ok().flatten())
                .unwrap_or(0),
            ttl_seconds: val
                .get_as_opt("ttlSeconds")?
                .or_else(|| val.get_as_opt("ttl_seconds").ok().flatten())
                .unwrap_or(DEFAULT_TTL_SECS),
            idle_timeout_seconds: val
                .get_as_opt("idleTimeoutSeconds")?
                .or_else(|| val.get_as_opt("idle_timeout_seconds").ok().flatten())
                .unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS),
            exec_count: val
                .get_as_opt("execCount")?
                .or_else(|| val.get_as_opt("exec_count").ok().flatten())
                .unwrap_or(0),
            status: val.get_as_or("status", "RUNNING".to_string()),
        })
    }
}

pub fn get_tasks_path() -> PathBuf {
    get_instances_path()
        .parent()
        .unwrap_or_else(|| Path::new("/var/lib/aether"))
        .join("tasks")
}

pub fn generate_task_id() -> String {
    let bytes = webergency_stack_core::security::crypto::random_bytes(4)
        .unwrap_or_else(|_| vec![0xab, 0xcd, 0xef, 0x01]);
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!("task_{}", hex)
}

fn resolve_task_id(requested: Option<&str>) -> Result<String, String> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => {
            validate_safe_identifier(id)?;
            Ok(id.to_string())
        }
        None => Ok(generate_task_id()),
    }
}

pub fn detect_container_runtime() -> String {
    let cfg = load_daemon_config();
    if cfg.runtime.trim().eq_ignore_ascii_case("docker") {
        "docker".to_string()
    } else {
        "podman".to_string()
    }
}

pub fn clamp_pids_limit(pids: Option<u32>) -> u32 {
    pids.unwrap_or(DEFAULT_PIDS_LIMIT).clamp(16, 2048)
}

pub fn clamp_timeout_secs(timeout: Option<u64>) -> u64 {
    timeout.unwrap_or(DEFAULT_TIMEOUT_SECS).clamp(1, 3600)
}

pub fn clamp_max_output_bytes(max_bytes: Option<usize>) -> usize {
    max_bytes
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
        .clamp(1024, 16 * 1024 * 1024)
}

pub fn clamp_ttl_secs(ttl: Option<u64>) -> u64 {
    ttl.unwrap_or(DEFAULT_TTL_SECS).clamp(10, 86400)
}

pub fn clamp_idle_timeout_secs(idle: Option<u64>) -> u64 {
    idle.unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS).clamp(10, 86400)
}

pub fn validate_task_rel_path(rel: &str) -> Result<PathBuf, String> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(format!("Invalid task workspace file path '{}'", rel));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(format!(
            "Task workspace file path '{}' must be relative",
            rel
        ));
    }
    let path = Path::new(trimmed);
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Task workspace file path '{}' must not contain traversal segments",
                    rel
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("Invalid empty task workspace file path '{}'", rel));
    }
    Ok(clean)
}

fn ensure_no_escaping_symlink_in_ancestors(
    canonical_root: &Path,
    rel: &Path,
) -> Result<PathBuf, String> {
    let mut cur = canonical_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            let resolved = fs::canonicalize(&cur).map_err(|e| {
                format!(
                    "Refusing symlink '{}' inside task workspace: {}",
                    cur.display(),
                    e
                )
            })?;
            if !resolved.starts_with(canonical_root) {
                return Err(format!(
                    "Refusing symlink '{}' escaping task workspace",
                    rel.display()
                ));
            }
        }
    }
    Ok(cur)
}

pub fn write_workspace_files(
    workspace_dir: &Path,
    files: &HashMap<String, String>,
) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    let incoming: u64 = files.values().map(|v| v.len() as u64).sum();
    crate::system::policy::check_workspace_quota(
        workspace_dir,
        incoming,
        load_daemon_config().task_policy.max_workspace_bytes,
    )?;
    fs::create_dir_all(workspace_dir)
        .map_err(|e| format!("Failed to create task workspace: {}", e))?;
    let canonical_root = fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to canonicalize task workspace: {}", e))?;

    for (rel_str, content) in files {
        let rel = validate_task_rel_path(rel_str)?;
        let target = ensure_no_escaping_symlink_in_ancestors(&canonical_root, &rel)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create parent directory '{}' in task workspace: {}",
                    parent.display(),
                    e
                )
            })?;
            let canonical_parent = fs::canonicalize(parent).map_err(|e| {
                format!(
                    "Failed to canonicalize parent directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
            if !canonical_parent.starts_with(&canonical_root) {
                return Err(format!(
                    "Refusing write outside task workspace for '{}'",
                    rel_str
                ));
            }
        }
        // Double-check target itself is not a symlink escaping root
        if let Ok(meta) = fs::symlink_metadata(&target)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "Refusing to overwrite symlink '{}' in task workspace",
                rel_str
            ));
        }
        fs::write(&target, content.as_bytes()).map_err(|e| {
            format!(
                "Failed to write task workspace file '{}': {}",
                rel_str, e
            )
        })?;
    }
    Ok(())
}

pub fn read_workspace_file(
    workspace_dir: &Path,
    rel_str: &str,
    max_bytes: usize,
) -> Result<String, String> {
    let rel = validate_task_rel_path(rel_str)?;
    let canonical_root = fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to canonicalize task workspace: {}", e))?;
    let candidate = canonical_root.join(&rel);
    let canonical_target = fs::canonicalize(&candidate)
        .map_err(|e| format!("Artifact '{}' not found or unreadable: {}", rel_str, e))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(format!(
            "Refusing to read '{}' escaping task workspace",
            rel_str
        ));
    }
    let meta = fs::metadata(&canonical_target)
        .map_err(|e| format!("Failed to stat '{}': {}", rel_str, e))?;
    if !meta.is_file() {
        return Err(format!("Path '{}' is not a regular file", rel_str));
    }
    let file = fs::File::open(&canonical_target)
        .map_err(|e| format!("Failed to open '{}': {}", rel_str, e))?;
    let cap = max_bytes.clamp(1024, 16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(std::cmp::min(meta.len() as usize, cap));
    file.take(cap as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read '{}': {}", rel_str, e))?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

pub fn collect_workspace_artifacts(
    workspace_dir: &Path,
    paths: &[String],
    max_bytes: usize,
) -> Result<HashMap<String, String>, String> {
    let mut artifacts = HashMap::new();
    for rel in paths {
        let trimmed = rel.trim();
        if trimmed.is_empty() {
            continue;
        }
        let content = read_workspace_file(workspace_dir, trimmed, max_bytes)?;
        artifacts.insert(trimmed.to_string(), content);
    }
    Ok(artifacts)
}

fn list_workspace_files_inner(
    canonical_root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if out.len() >= MAX_WORKSPACE_LIST_ENTRIES {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_WORKSPACE_LIST_ENTRIES {
            break;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            list_workspace_files_inner(canonical_root, &path, out)?;
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(canonical_root)
        {
            out.push(rel.to_string_lossy().to_string());
        }
    }
    Ok(())
}

pub fn write_workspace_file_bytes(
    workspace_dir: &Path,
    rel_str: &str,
    data: &[u8],
) -> Result<(), String> {
    crate::system::policy::check_workspace_quota(
        workspace_dir,
        data.len() as u64,
        load_daemon_config().task_policy.max_workspace_bytes,
    )?;
    fs::create_dir_all(workspace_dir)
        .map_err(|e| format!("Failed to create task workspace: {}", e))?;
    let canonical_root = fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to canonicalize task workspace: {}", e))?;
    let rel = validate_task_rel_path(rel_str)?;
    let target = ensure_no_escaping_symlink_in_ancestors(&canonical_root, &rel)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create parent directory '{}' in task workspace: {}",
                parent.display(),
                e
            )
        })?;
        let canonical_parent = fs::canonicalize(parent).map_err(|e| {
            format!(
                "Failed to canonicalize parent directory '{}': {}",
                parent.display(),
                e
            )
        })?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(format!(
                "Refusing write outside task workspace for '{}'",
                rel_str
            ));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "Refusing to overwrite symlink '{}' in task workspace",
            rel_str
        ));
    }
    fs::write(&target, data).map_err(|e| {
        format!(
            "Failed to write task workspace file '{}': {}",
            rel_str, e
        )
    })
}

pub fn read_workspace_file_bytes(
    workspace_dir: &Path,
    rel_str: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let rel = validate_task_rel_path(rel_str)?;
    let canonical_root = fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to canonicalize task workspace: {}", e))?;
    let candidate = canonical_root.join(&rel);
    let canonical_target = fs::canonicalize(&candidate)
        .map_err(|e| format!("File '{}' not found or unreadable: {}", rel_str, e))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(format!(
            "Refusing to read '{}' escaping task workspace",
            rel_str
        ));
    }
    let meta = fs::metadata(&canonical_target)
        .map_err(|e| format!("Failed to stat '{}': {}", rel_str, e))?;
    if !meta.is_file() {
        return Err(format!("Path '{}' is not a regular file", rel_str));
    }
    let cap = max_bytes.clamp(1024, 64 * 1024 * 1024);
    let file = fs::File::open(&canonical_target)
        .map_err(|e| format!("Failed to open '{}': {}", rel_str, e))?;
    let mut buf = Vec::with_capacity(std::cmp::min(meta.len() as usize, cap));
    file.take(cap as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read '{}': {}", rel_str, e))?;
    Ok(buf)
}

fn append_dir_to_tar<W: Write>(
    tar: &mut TarStreamWriter<W>,
    canonical_root: &Path,
    current_dir: &Path,
    total_bytes: &mut usize,
    max_bytes: usize,
) -> Result<(), String> {
    let entries = match fs::read_dir(current_dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = match path.strip_prefix(canonical_root) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if meta.is_dir() {
            tar.append_dir(&rel_str, 0o755)
                .map_err(|e| format!("Failed to archive dir '{}': {}", rel_str, e))?;
            append_dir_to_tar(tar, canonical_root, &path, total_bytes, max_bytes)?;
        } else if meta.is_file() {
            let file_len = meta.len() as usize;
            if total_bytes.saturating_add(file_len) > max_bytes {
                return Err(format!(
                    "Archive exceeds maximum allowed size of {} bytes",
                    max_bytes
                ));
            }
            let data = fs::read(&path)
                .map_err(|e| format!("Failed to read '{}' for archiving: {}", rel_str, e))?;
            *total_bytes += data.len();
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            };
            #[cfg(not(unix))]
            let mode = 0o644;
            tar.append_file(&rel_str, &data, mode)
                .map_err(|e| format!("Failed to append '{}' to archive: {}", rel_str, e))?;
        }
    }
    Ok(())
}

pub fn pack_workspace_tar_gz(
    workspace_dir: &Path,
    sub_path: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let canonical_ws = fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to canonicalize task workspace: {}", e))?;
    let target_root = match sub_path.map(str::trim).filter(|s| !s.is_empty() && *s != ".") {
        Some(sub) => {
            let rel = validate_task_rel_path(sub)?;
            let cand = canonical_ws.join(&rel);
            let canon = fs::canonicalize(&cand)
                .map_err(|e| format!("Archive path '{}' not found: {}", sub, e))?;
            if !canon.starts_with(&canonical_ws) {
                return Err(format!("Archive path '{}' escapes task workspace", sub));
            }
            canon
        }
        None => canonical_ws,
    };

    let cap = max_bytes.clamp(1024, 256 * 1024 * 1024);
    let mut out = Vec::new();
    {
        let gz = GzipEncoder::new(&mut out)
            .map_err(|e| format!("Failed to initialize gzip encoder: {}", e))?;
        let mut tar = TarStreamWriter::new(gz);
        let mut total = 0usize;
        if target_root.is_file() {
            let data = fs::read(&target_root)
                .map_err(|e| format!("Failed to read file for archive: {}", e))?;
            if data.len() > cap {
                return Err(format!("Archive exceeds maximum size of {} bytes", cap));
            }
            let name = target_root
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".to_string());
            tar.append_file(&name, &data, 0o644)
                .map_err(|e| format!("Failed to append file to archive: {}", e))?;
        } else {
            append_dir_to_tar(&mut tar, &target_root, &target_root, &mut total, cap)?;
        }
        let gz = tar
            .finish()
            .map_err(|e| format!("Failed to finish tar stream: {}", e))?;
        gz.finish()
            .map_err(|e| format!("Failed to finish gzip stream: {}", e))?;
    }
    Ok(out)
}

pub fn extract_workspace_tar_gz_with_limit(
    workspace_dir: &Path,
    archive_bytes: &[u8],
    sub_path: Option<&str>,
    max_workspace_bytes: u64,
) -> Result<usize, String> {
    let current_size = crate::system::policy::dir_size_bytes(workspace_dir);
    if max_workspace_bytes > 0 && current_size >= max_workspace_bytes {
        return Err(format!(
            "Task workspace quota exceeded ({} >= {} bytes)",
            current_size, max_workspace_bytes
        ));
    }
    let mut limits = TASK_ARCHIVE_LIMITS;
    if max_workspace_bytes > 0 {
        let remaining = max_workspace_bytes.saturating_sub(current_size);
        limits.max_total_uncompressed_bytes = limits.max_total_uncompressed_bytes.min(remaining);
        limits.max_single_file_bytes = limits.max_single_file_bytes.min(remaining);
    }

    fs::create_dir_all(workspace_dir)
        .map_err(|e| format!("Failed to create task workspace: {}", e))?;
    let canonical_ws = fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to canonicalize task workspace: {}", e))?;
    let dest_dir = match sub_path.map(str::trim).filter(|s| !s.is_empty() && *s != ".") {
        Some(sub) => {
            let rel = validate_task_rel_path(sub)?;
            let d = ensure_no_escaping_symlink_in_ancestors(&canonical_ws, &rel)?;
            fs::create_dir_all(&d)
                .map_err(|e| format!("Failed to create archive target dir '{}': {}", sub, e))?;
            let canon = fs::canonicalize(&d)
                .map_err(|e| format!("Failed to canonicalize archive target dir: {}", e))?;
            if !canon.starts_with(&canonical_ws) {
                return Err(format!("Archive destination '{}' escapes task workspace", sub));
            }
            canon
        }
        None => canonical_ws.clone(),
    };

    // Stage temp archive under the workspace parent directory (same filesystem, not /tmp tmpfs).
    let stage_dir = workspace_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(&canonical_ws);
    fs::create_dir_all(stage_dir)
        .map_err(|e| format!("Failed to create archive staging directory: {}", e))?;
    let seq = ARCHIVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = stage_dir.join(format!(
        ".aether-task-archive-{}-{}.tar.gz",
        std::process::id(),
        seq
    ));
    let _guard = TempFileGuard(tmp_path.clone());
    fs::write(&tmp_path, archive_bytes)
        .map_err(|e| format!("Failed to stage archive temp file: {}", e))?;

    let opts = ArchiveExtractOptions::default().with_limits(limits);
    let extracted = safe_extract_tar_gz_file_with_options(&tmp_path, &dest_dir, opts)
        .map_err(|e| format!("Failed to extract task archive (quota/limit check): {}", e))?;
    Ok(extracted.len())
}

pub fn extract_workspace_tar_gz(
    workspace_dir: &Path,
    archive_bytes: &[u8],
    sub_path: Option<&str>,
) -> Result<usize, String> {
    extract_workspace_tar_gz_with_limit(
        workspace_dir,
        archive_bytes,
        sub_path,
        load_daemon_config().task_policy.max_workspace_bytes,
    )
}

pub fn list_workspace_files(workspace_dir: &Path) -> Result<Vec<String>, String> {
    if !workspace_dir.exists() {
        return Ok(Vec::new());
    }
    let canonical_root = fs::canonicalize(workspace_dir)
        .map_err(|e| format!("Failed to canonicalize task workspace: {}", e))?;
    let mut out = Vec::new();
    list_workspace_files_inner(&canonical_root, &canonical_root, &mut out)?;
    out.sort();
    Ok(out)
}

fn write_secure_env_file(path: &Path, env: &HashMap<String, String>) -> Result<(), String> {
    let mut content = String::new();
    let mut keys: Vec<&String> = env.keys().collect();
    keys.sort();
    for k in keys {
        if k.is_empty() || k.contains('=') || k.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return Err(format!("Invalid environment variable key '{}'", k));
        }
        let v = &env[k];
        if v.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
            return Err(format!(
                "Environment variable '{}' contains forbidden newline/NUL character",
                k
            ));
        }
        content.push_str(k);
        content.push('=');
        content.push_str(v);
        content.push('\n');
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Failed to create task env file: {}", e))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("Failed to write task env file: {}", e))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content.as_bytes())
            .map_err(|e| format!("Failed to write task env file: {}", e))?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct TaskContainerRunSpec {
    pub task_id: String,
    pub container_name: String,
    pub image: String,
    pub command: Vec<String>,
    pub workdir: String,
    pub workspace_dir: PathBuf,
    pub mounts: Vec<String>,
    pub env_file: Option<PathBuf>,
    pub limits: Option<PodLimits>,
    pub pids_limit: u32,
    pub read_only_rootfs: bool,
    pub sandbox_id: Option<u32>,
    pub isolation: TaskIsolation,
    pub user: Option<String>,
    pub expose_ports: Vec<u16>,
    pub hardening: crate::system::policy::TaskHardeningSpec,
    pub detached: bool,
}

pub fn build_task_run_args(spec: &TaskContainerRunSpec) -> Vec<String> {
    let mut args = vec!["run".to_string()];
    if let Some(rt) = spec.isolation.oci_runtime_flag() {
        args.push(format!("--runtime={}", rt));
    }
    if spec.detached {
        args.push("-d".to_string());
    }
    args.push("--rm".to_string());
    args.push("--init".to_string());
    args.push("--name".to_string());
    args.push(spec.container_name.clone());
    args.push(format!("--pids-limit={}", spec.pids_limit));
    args.push(format!("--shm-size={}m", spec.hardening.shm_size_mb));
    args.push(format!(
        "--ulimit=nofile={}:{}",
        spec.hardening.ulimit_nofile, spec.hardening.ulimit_nofile
    ));
    if let Some(fsize_mb) = spec.hardening.ulimit_fsize_mb {
        let fsize_bytes = fsize_mb.saturating_mul(1024 * 1024);
        args.push(format!("--ulimit=fsize={}:{}", fsize_bytes, fsize_bytes));
    }
    if let Some(storage_mb) = spec.hardening.container_storage_mb {
        args.push("--storage-opt".to_string());
        args.push(format!("size={}M", storage_mb));
    }
    if let Some(weight) = spec.hardening.io_weight {
        args.push(format!("--blkio-weight={}", weight));
    }
    if let Some(ref read_bps) = spec.hardening.device_read_bps {
        args.push("--device-read-bps".to_string());
        args.push(read_bps.clone());
    }
    if let Some(ref write_bps) = spec.hardening.device_write_bps {
        args.push("--device-write-bps".to_string());
        args.push(write_bps.clone());
    }
    if let Some(ref userns) = spec.hardening.userns_mode {
        args.push(format!("--userns={}", userns));
    }
    args.push("--security-opt=no-new-privileges".to_string());
    if let Some(ref seccomp_path) = spec.hardening.seccomp_profile_path {
        args.push(format!("--security-opt=seccomp={}", seccomp_path));
    }
    if let Some(ref apparmor) = spec.hardening.apparmor_profile {
        args.push(format!("--security-opt=apparmor={}", apparmor));
    }
    args.push("--cap-drop=ALL".to_string());

    if let Some(ref u) = spec.user
        && !u.trim().is_empty()
    {
        args.push("--user".to_string());
        args.push(u.trim().to_string());
    }

    if spec.read_only_rootfs {
        args.push("--read-only".to_string());
        args.push("--tmpfs".to_string());
        args.push(format!(
            "/tmp:rw,noexec,nosuid,size={}m",
            spec.hardening.tmpfs_size_mb
        ));
    }

    if let Some(sid) = spec.sandbox_id {
        let (gw_ip, _) = crate::system::utils::get_sandbox_ips(sid);
        args.push(format!("--network=ns:/var/run/netns/aether_ns_task_{}", spec.task_id));
        args.push(format!("--dns={}", gw_ip));
        // Port publishing (-p) is rejected/ignored alongside --network=ns:... and is intentionally omitted.
    } else {
        args.push("--network=none".to_string());
        // Port publishing (-p) is invalid alongside --network=none and is intentionally omitted.
    }

    let cpu = spec.limits.as_ref().and_then(|l| l.cpu).or(Some(DEFAULT_TASK_CPU));
    let mem = spec
        .limits
        .as_ref()
        .and_then(|l| l.memory.as_deref())
        .or(Some(DEFAULT_TASK_MEMORY));
    args.extend(runtime_limit_args(cpu, mem));

    args.push("-v".to_string());
    args.push(format!("{}:/workspace:rw", spec.workspace_dir.to_string_lossy()));

    for m in &spec.mounts {
        args.push("-v".to_string());
        args.push(m.clone());
    }

    if let Some(ref env_file) = spec.env_file {
        args.push(format!("--env-file={}", env_file.to_string_lossy()));
    }

    args.push("-w".to_string());
    args.push(spec.workdir.clone());

    if spec.detached {
        args.push("--entrypoint".to_string());
        args.push(String::new());
        args.push(spec.image.clone());
        args.push("sleep".to_string());
        args.push("infinity".to_string());
    } else {
        args.push(spec.image.clone());
        args.extend(spec.command.iter().cloned());
    }
    args
}

pub fn build_task_exec_args(
    container_name: &str,
    workdir: Option<&str>,
    env_file: Option<&Path>,
    command: &[String],
) -> Vec<String> {
    let mut args = vec!["exec".to_string()];
    if let Some(ef) = env_file {
        args.push(format!("--env-file={}", ef.to_string_lossy()));
    }
    if let Some(wd) = workdir
        && !wd.trim().is_empty()
    {
        args.push("-w".to_string());
        args.push(wd.trim().to_string());
    }
    args.push(container_name.to_string());
    args.extend(command.iter().cloned());
    args
}

pub struct TaskSandboxResources {
    pub task_id: String,
    pub container_name: String,
    pub container_tool: String,
    pub task_dir: PathBuf,
    pub env_file_path: Option<PathBuf>,
    pub sandbox_id: Option<u32>,
    pub sandbox_id_lease: Option<SandboxIdLease>,
    pub net_helper_pid: Option<u32>,
    pub secret_proxy: Option<crate::system::secret_proxy::SecretProxyHandle>,
    pub quota_lease: Option<crate::system::policy::QuotaLease>,
    cleaned: AtomicBool,
}

impl TaskSandboxResources {
    pub fn new(
        task_id: String,
        container_name: String,
        container_tool: String,
        task_dir: PathBuf,
        env_file_path: Option<PathBuf>,
        sandbox_id: Option<u32>,
        net_helper_pid: Option<u32>,
    ) -> Self {
        Self {
            task_id,
            container_name,
            container_tool,
            task_dir,
            env_file_path,
            sandbox_id,
            sandbox_id_lease: None,
            net_helper_pid,
            secret_proxy: None,
            quota_lease: None,
            cleaned: AtomicBool::new(false),
        }
    }

    pub fn teardown(&mut self) {
        if self.cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(mut proxy) = self.secret_proxy.take() {
            proxy.shutdown();
        }
        if !self.container_name.is_empty() && !self.container_tool.is_empty() {
            let _ = Command::new(&self.container_tool)
                .args(["rm", "-f", &self.container_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(pid) = self.net_helper_pid {
            if is_process_alive(pid) {
                let _ = webergency_stack_core::sys::process::send_signal(
                    pid,
                    webergency_stack_core::sys::process::ProcessSignal::Term,
                );
                for _ in 0..10 {
                    if !is_process_alive(pid) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if is_process_alive(pid) {
                    let _ = webergency_stack_core::sys::process::send_signal(
                        pid,
                        webergency_stack_core::sys::process::ProcessSignal::Kill,
                    );
                }
            }
        }
        if let Some(sid) = self.sandbox_id {
            let net_id = format!("task_{}", self.task_id);
            let _ = crate::system::nftables::teardown_nftables_pod(&net_id);
            let _ = crate::system::netlink::teardown_sandbox_network(&net_id, sid);
        }
        if let Some(ref ef) = self.env_file_path {
            let _ = fs::remove_file(ef);
        }
        if self.task_dir.exists() {
            let _ = fs::remove_dir_all(&self.task_dir);
        }
        // Release sandbox ID only after netns/veth/nftables teardown finishes.
        let _ = self.sandbox_id_lease.take();
        // Release quota slot after teardown finishes
        let _ = self.quota_lease.take();
    }
}

impl Drop for TaskSandboxResources {
    fn drop(&mut self) {
        self.teardown();
    }
}

pub struct TaskSessionHandle {
    pub id: String,
    pub tenant_id: String,
    pub image: String,
    pub template: Option<String>,
    pub capabilities: Vec<String>,
    pub container_name: String,
    pub isolation: String,
    pub network_mode: String,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub workdir: String,
    pub workspace_dir: PathBuf,
    pub created_at_secs: u64,
    pub last_activity_secs: AtomicU64,
    pub ttl_seconds: u64,
    pub idle_timeout_seconds: u64,
    pub exec_count: AtomicU64,
    pub cpu_limit: f64,
    pub memory_mb_limit: u64,
    pub user: Option<String>,
    pub expose_ports: Vec<u16>,
    pub sensitive_values: Vec<String>,
    pub resources: Mutex<Option<TaskSandboxResources>>,
}

impl TaskSessionHandle {
    pub fn touch(&self) {
        self.last_activity_secs.store(unix_now(), Ordering::Relaxed);
    }

    pub fn sandbox_id(&self) -> Option<u32> {
        let guard = self.resources.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().and_then(|r| r.sandbox_id)
    }

    pub fn container_tool(&self) -> String {
        let guard = self.resources.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .map(|r| r.container_tool.clone())
            .unwrap_or_else(detect_container_runtime)
    }

    pub fn is_expired(&self, now_secs: u64) -> bool {
        let last = self.last_activity_secs.load(Ordering::Relaxed);
        now_secs.saturating_sub(self.created_at_secs) >= self.ttl_seconds
            || now_secs.saturating_sub(last) >= self.idle_timeout_seconds
    }

    pub fn info(&self) -> TaskSessionInfo {
        let alive = {
            let guard = self.resources.lock().unwrap_or_else(|e| e.into_inner());
            guard.is_some()
        };
        TaskSessionInfo {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            image: self.image.clone(),
            template: self.template.clone(),
            capabilities: self.capabilities.clone(),
            container_name: self.container_name.clone(),
            isolation: self.isolation.clone(),
            network_mode: self.network_mode.clone(),
            allowed_domains: self.allowed_domains.clone(),
            allowed_ips: self.allowed_ips.clone(),
            workdir: self.workdir.clone(),
            created_at_secs: self.created_at_secs,
            last_activity_secs: self.last_activity_secs.load(Ordering::Relaxed),
            ttl_seconds: self.ttl_seconds,
            idle_timeout_seconds: self.idle_timeout_seconds,
            exec_count: self.exec_count.load(Ordering::Relaxed),
            status: if alive {
                "RUNNING".to_string()
            } else {
                "STOPPED".to_string()
            },
        }
    }

    pub fn teardown(&self) {
        let res = {
            let mut guard = self.resources.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(mut r) = res {
            r.teardown();
        }
    }

    pub fn attach_quota_lease(&self, lease: crate::system::policy::QuotaLease) {
        let mut guard = self.resources.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut r) = *guard {
            r.quota_lease = Some(lease);
        }
    }
}

fn is_cancelled(flag: Option<&Arc<AtomicBool>>) -> bool {
    flag.is_some_and(|f| f.load(Ordering::SeqCst))
}

fn start_task_net_helper(
    task_id: &str,
    task_dir: &Path,
    allowed_domains: &[String],
    allowed_ips: &[String],
    reserved_sandbox_ids: &HashSet<u32>,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> Result<(SandboxIdLease, u32), String> {
    let lease = SandboxIdAllocator::global().acquire(reserved_sandbox_ids)?;
    let sandbox_id = lease.id();
    let net_id = format!("task_{}", task_id);
    let net_cfg_path = task_dir.join("net.json");
    let ready_path = task_dir.join("net.ready");
    let egress_log_path = task_dir.join("egress.log");

    let policy = load_daemon_config().task_policy;
    let cfg = webergency_stack_core::json!({
        "id": net_id,
        "sandboxId": sandbox_id,
        "allowedDomains": allowed_domains,
        "allowedIPs": allowed_ips,
        "egressLogPath": egress_log_path.to_string_lossy().to_string(),
        "egressBandwidthKbps": policy.egress_bandwidth_kbps,
        "ingressBandwidthKbps": policy.ingress_bandwidth_kbps,
    });
    fs::write(
        &net_cfg_path,
        webergency_stack_core::codec::json::to_string_pretty(&cfg),
    )
    .map_err(|e| format!("Failed to write task network config: {}", e))?;

    let mut exe_dir = std::env::current_exe().unwrap_or_default();
    exe_dir.pop();
    let sandbox_bin = exe_dir.join("aether-sandbox");
    let sandbox_bin_path = if sandbox_bin.exists() {
        sandbox_bin
    } else {
        PathBuf::from("aether-sandbox")
    };

    let mut net_cmd = Command::new(&sandbox_bin_path);
    net_cmd.args([
        "--net-only",
        "--id",
        &net_id,
        "--config",
        &net_cfg_path.to_string_lossy(),
        "--ready-file",
        &ready_path.to_string_lossy(),
    ]);
    if !load_daemon_config().task_policy.block_private_egress {
        net_cmd.arg("--allow-private-dns");
    }
    let mut child = net_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to spawn aether-sandbox --net-only: {}", e))?;

    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if ready_path.exists() {
            return Ok((lease, pid));
        }
        if is_cancelled(cancel_flag) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = crate::system::nftables::teardown_nftables_pod(&net_id);
            let _ = crate::system::netlink::teardown_sandbox_network(&net_id, sandbox_id);
            return Err("Task execution cancelled while starting network sandbox".to_string());
        }
        if let Ok(Some(status)) = child.try_wait() {
            let _ = crate::system::nftables::teardown_nftables_pod(&net_id);
            let _ = crate::system::netlink::teardown_sandbox_network(&net_id, sandbox_id);
            return Err(format!(
                "aether-sandbox --net-only exited prematurely with status {}",
                status
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = crate::system::nftables::teardown_nftables_pod(&net_id);
    let _ = crate::system::netlink::teardown_sandbox_network(&net_id, sandbox_id);
    Err("Timed out waiting for allowlist network sandbox to become ready".to_string())
}

/// Sliding-window stream redactor that handles UTF-8 codepoint boundaries and
/// redacts secrets even when split across arbitrary chunk boundaries.
struct StreamingSecretRedactor {
    secrets: Vec<String>,
    hold_back_bytes: usize,
    byte_tail: Vec<u8>,
    pending: String,
}

impl StreamingSecretRedactor {
    fn new(secrets: Vec<String>) -> Self {
        let mut filtered: Vec<String> = secrets
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        filtered.sort_by_key(|s| std::cmp::Reverse(s.len()));
        filtered.dedup();
        let hold_back_bytes = filtered
            .iter()
            .map(|s| s.len().saturating_sub(1))
            .max()
            .unwrap_or(0);
        Self {
            secrets: filtered,
            hold_back_bytes,
            byte_tail: Vec::new(),
            pending: String::new(),
        }
    }

    fn drain_valid_utf8(&mut self) {
        loop {
            if self.byte_tail.is_empty() {
                break;
            }
            match std::str::from_utf8(&self.byte_tail) {
                Ok(s) => {
                    self.pending.push_str(s);
                    self.byte_tail.clear();
                    break;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    if valid > 0 {
                        // Safety: valid_up_to is guaranteed to be valid UTF-8 boundary.
                        self.pending
                            .push_str(std::str::from_utf8(&self.byte_tail[..valid]).unwrap());
                    }
                    if let Some(err_len) = e.error_len() {
                        self.pending.push('\u{FFFD}');
                        self.byte_tail.drain(..valid + err_len);
                    } else {
                        self.byte_tail.drain(..valid);
                        break;
                    }
                }
            }
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Option<String> {
        if bytes.is_empty() {
            return None;
        }
        self.byte_tail.extend_from_slice(bytes);
        self.drain_valid_utf8();
        if self.pending.is_empty() {
            return None;
        }
        if !self.secrets.is_empty() {
            self.pending = crate::system::policy::redact_output(&self.pending, &self.secrets);
        }
        let target = self.pending.len().saturating_sub(self.hold_back_bytes);
        let mut emit_len = target;
        while emit_len > 0 && !self.pending.is_char_boundary(emit_len) {
            emit_len -= 1;
        }
        if emit_len == 0 {
            return None;
        }
        let out = self.pending[..emit_len].to_string();
        self.pending.drain(..emit_len);
        Some(out)
    }

    fn finish(mut self) -> Option<String> {
        if !self.byte_tail.is_empty() {
            self.pending
                .push_str(&String::from_utf8_lossy(&self.byte_tail));
            self.byte_tail.clear();
        }
        if self.pending.is_empty() {
            return None;
        }
        if !self.secrets.is_empty() {
            self.pending = crate::system::policy::redact_output(&self.pending, &self.secrets);
        }
        Some(self.pending)
    }
}

fn read_stream_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
    is_stderr: bool,
    on_chunk: Option<Arc<dyn Fn(TaskStreamChunk) + Send + Sync>>,
    secrets: Vec<String>,
) -> (String, bool) {
    let mut collected = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 4096];
    let mut redactor = on_chunk.as_ref().map(|_| StreamingSecretRedactor::new(secrets));
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(collected.len());
                if remaining > 0 {
                    let take = std::cmp::min(n, remaining);
                    collected.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                    if let (Some(cb), Some(red)) = (on_chunk.as_ref(), redactor.as_mut())
                        && let Some(text) = red.push_bytes(&buf[..take])
                    {
                        if is_stderr {
                            cb(TaskStreamChunk::Stderr(text));
                        } else {
                            cb(TaskStreamChunk::Stdout(text));
                        }
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    if let (Some(cb), Some(red)) = (on_chunk.as_ref(), redactor)
        && let Some(tail) = red.finish()
    {
        if is_stderr {
            cb(TaskStreamChunk::Stderr(tail));
        } else {
            cb(TaskStreamChunk::Stdout(tail));
        }
    }
    (String::from_utf8_lossy(&collected).to_string(), truncated)
}

#[allow(clippy::type_complexity)]
pub fn run_command_with_timeout_and_capture(
    cmd: Command,
    timeout: Duration,
    max_output_bytes: usize,
    stdin_data: Option<&[u8]>,
    on_chunk: Option<Arc<dyn Fn(TaskStreamChunk) + Send + Sync>>,
    on_timeout_kill: impl FnOnce(),
) -> Result<(i32, bool, u64, String, String, bool), String> {
    let (code, timed_out, _cancelled, dur, stdout, stderr, trunc) =
        run_command_with_timeout_and_capture_redacted(
            cmd,
            timeout,
            max_output_bytes,
            stdin_data,
            on_chunk,
            &[],
            None,
            on_timeout_kill,
        )?;
    Ok((code, timed_out, dur, stdout, stderr, trunc))
}

#[allow(clippy::type_complexity, clippy::too_many_arguments)]
fn run_command_with_timeout_and_capture_redacted(
    mut cmd: Command,
    timeout: Duration,
    max_output_bytes: usize,
    stdin_data: Option<&[u8]>,
    on_chunk: Option<Arc<dyn Fn(TaskStreamChunk) + Send + Sync>>,
    secrets: &[String],
    cancel_flag: Option<&Arc<AtomicBool>>,
    on_timeout_kill: impl FnOnce(),
) -> Result<(i32, bool, bool, u64, String, String, bool), String> {
    let start = Instant::now();
    let has_stdin = stdin_data.is_some();
    let mut child = cmd
        .stdin(if has_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn command: {}", e))?;

    if let Some(bytes) = stdin_data
        && let Some(mut stdin_pipe) = child.stdin.take()
    {
        let owned = bytes.to_vec();
        std::thread::spawn(move || {
            let _ = stdin_pipe.write_all(&owned);
            let _ = stdin_pipe.flush();
        });
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let cb_out = on_chunk.clone();
    let cb_err = on_chunk;
    let sec_out = secrets.to_vec();
    let sec_err = secrets.to_vec();

    let stdout_thread = std::thread::spawn(move || {
        if let Some(pipe) = stdout_pipe {
            read_stream_bounded(pipe, max_output_bytes, false, cb_out, sec_out)
        } else {
            (String::new(), false)
        }
    });
    let stderr_thread = std::thread::spawn(move || {
        if let Some(pipe) = stderr_pipe {
            read_stream_bounded(pipe, max_output_bytes, true, cb_err, sec_err)
        } else {
            (String::new(), false)
        }
    });

    let mut timed_out = false;
    let mut cancelled = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if is_cancelled(cancel_flag) {
                    cancelled = true;
                    on_timeout_kill();
                    let _ = child.kill();
                    let _ = child.wait();
                    break 130;
                }
                if start.elapsed() >= timeout {
                    timed_out = true;
                    on_timeout_kill();
                    let _ = child.kill();
                    let _ = child.wait();
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("Failed waiting for child process: {}", e)),
        }
    };

    let (stdout, out_trunc) = stdout_thread.join().unwrap_or((String::new(), false));
    let (stderr, err_trunc) = stderr_thread.join().unwrap_or((String::new(), false));
    let duration_ms = start.elapsed().as_millis() as u64;
    Ok((
        exit_code,
        timed_out,
        cancelled,
        duration_ms,
        stdout,
        stderr,
        out_trunc || err_trunc,
    ))
}

fn validate_mounts_list(mounts: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(mounts.len());
    for m in mounts {
        out.push(validate_bind_mount(m)?);
    }
    Ok(out)
}

fn cancelled_exec_result(task_id: String, duration_ms: u64) -> TaskExecResult {
    let diag = crate::system::policy::diagnose_task_exit(130, false, true, false, "");
    TaskExecResult {
        success: false,
        task_id,
        exit_code: 130,
        timed_out: false,
        duration_ms,
        stdout: String::new(),
        stderr: String::new(),
        truncated: false,
        artifacts: HashMap::new(),
        error: Some("Task execution cancelled".to_string()),
        exit_status: diag.status,
        exit_reason: Some(diag.reason),
    }
}

pub fn run_ephemeral_task(
    req: &TaskRunRequest,
    reserved_sandbox_ids: &HashSet<u32>,
    on_chunk: Option<Arc<dyn Fn(TaskStreamChunk) + Send + Sync>>,
) -> Result<TaskExecResult, String> {
    run_ephemeral_task_cancellable(req, reserved_sandbox_ids, on_chunk, None)
}

pub fn run_ephemeral_task_cancellable(
    req: &TaskRunRequest,
    reserved_sandbox_ids: &HashSet<u32>,
    on_chunk: Option<Arc<dyn Fn(TaskStreamChunk) + Send + Sync>>,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<TaskExecResult, String> {
    let resolved_storage;
    let req = if !req.image.trim().is_empty() && req.template.is_none() {
        req
    } else {
        resolved_storage = apply_template_to_run_request(req, &effective_task_templates())?;
        &resolved_storage
    };
    let task_id = resolve_task_id(req.id.as_deref())?;
    if is_cancelled(cancel_flag.as_ref()) {
        return Ok(cancelled_exec_result(task_id, 0));
    }
    let image = validate_image_ref(&req.image)?;
    if req.command.is_empty() {
        return Err("Task command cannot be empty".to_string());
    }
    let workdir = match req.workdir.as_deref() {
        Some(w) if !w.trim().is_empty() => validate_workdir(w)?,
        _ => DEFAULT_TASK_WORKDIR.to_string(),
    };
    let mounts = validate_mounts_list(&req.mounts)?;
    let pids_limit = clamp_pids_limit(req.pids_limit);
    let timeout = Duration::from_secs(clamp_timeout_secs(req.timeout_seconds));
    let max_output = clamp_max_output_bytes(req.max_output_bytes);
    let daemon_cfg = load_daemon_config();
    let isolation_raw = req
        .isolation
        .clone()
        .or(daemon_cfg.task_isolation)
        .unwrap_or_default();
    let isolation = parse_task_isolation(&isolation_raw)?;

    // Check cancel before runtime setup / image pull.
    if is_cancelled(cancel_flag.as_ref()) {
        return Ok(cancelled_exec_result(task_id, 0));
    }
    crate::system::runtime_install::ensure_isolation_ready(
        isolation,
        daemon_cfg.task_policy.auto_install_isolation,
    )?;
    let container_tool = detect_container_runtime();
    let container_name = format!("{}{}", TASK_CONTAINER_PREFIX, task_id);

    let task_dir = get_tasks_path().join(&task_id);
    let workspace_dir = task_dir.join("workspace");
    fs::create_dir_all(&workspace_dir)
        .map_err(|e| format!("Failed to create task directory: {}", e))?;

    let mut resources = TaskSandboxResources::new(
        task_id.clone(),
        container_name.clone(),
        container_tool.clone(),
        task_dir.clone(),
        None,
        None,
        None,
    );

    write_workspace_files(&workspace_dir, &req.files)?;

    let policy = daemon_cfg.task_policy;
    let mut merged_domains = req.allowed_domains.clone();
    for spec in &req.secret_injections {
        for h in &spec.allowed_hosts {
            let trimmed = h.trim();
            if !trimmed.is_empty() && !merged_domains.iter().any(|d| d == trimmed) {
                merged_domains.push(trimmed.to_string());
            }
        }
    }

    // Check cancel before starting network helper.
    if is_cancelled(cancel_flag.as_ref()) {
        resources.teardown();
        return Ok(cancelled_exec_result(task_id, 0));
    }
    let needs_allowlist =
        !merged_domains.is_empty() || !req.allowed_ips.is_empty() || !req.secret_injections.is_empty();
    let sandbox_id = if needs_allowlist {
        let (lease, pid) = match start_task_net_helper(
            &task_id,
            &task_dir,
            &merged_domains,
            &req.allowed_ips,
            reserved_sandbox_ids,
            cancel_flag.as_ref(),
        ) {
            Ok(pair) => pair,
            Err(e) => {
                if is_cancelled(cancel_flag.as_ref()) {
                    resources.teardown();
                    return Ok(cancelled_exec_result(task_id, 0));
                }
                return Err(e);
            }
        };
        let sid = lease.id();
        resources.sandbox_id = Some(sid);
        resources.sandbox_id_lease = Some(lease);
        resources.net_helper_pid = Some(pid);
        Some(sid)
    } else {
        None
    };

    let mut effective_env = req.env.clone();
    let mut extra_secrets = Vec::new();
    if !req.secret_injections.is_empty() {
        let bind_ip: std::net::IpAddr = if let Some(sid) = sandbox_id {
            let (gw_ip, _) = crate::system::utils::get_sandbox_ips(sid);
            gw_ip.parse().map_err(|e| {
                format!(
                    "Invalid sandbox gateway IP '{}' for sandbox {}: {}",
                    gw_ip, sid, e
                )
            })?
        } else {
            "127.0.0.1".parse().unwrap()
        };
        let proxy = crate::system::secret_proxy::SecretProxyHandle::start(
            bind_ip,
            &req.secret_injections,
            policy.block_private_egress,
        )?;
        for (k, v) in &proxy.container_env_overrides {
            effective_env.insert(k.clone(), v.clone());
        }
        extra_secrets.extend(proxy.raw_secrets.clone());
        resources.secret_proxy = Some(proxy);
    }

    let env_file = if !effective_env.is_empty() {
        let p = task_dir.join(".env");
        write_secure_env_file(&p, &effective_env)?;
        resources.env_file_path = Some(p.clone());
        Some(p)
    } else {
        None
    };

    let sensitive_values = if policy.redact_sensitive_env_in_output {
        crate::system::policy::collect_sensitive_values(&req.env, &extra_secrets)
    } else {
        extra_secrets
    };

    // Check cancel before spawning container.
    if is_cancelled(cancel_flag.as_ref()) {
        resources.teardown();
        return Ok(cancelled_exec_result(task_id, 0));
    }

    let hardening = crate::system::policy::TaskHardeningSpec::from_policy(&policy)?;
    let run_args = build_task_run_args(&TaskContainerRunSpec {
        task_id: task_id.clone(),
        container_name: container_name.clone(),
        image,
        command: req.command.clone(),
        workdir,
        workspace_dir: workspace_dir.clone(),
        mounts,
        env_file,
        limits: req.limits.clone(),
        pids_limit,
        read_only_rootfs: req.read_only_rootfs.unwrap_or(false),
        sandbox_id,
        isolation,
        user: req.user.clone(),
        expose_ports: req.expose_ports.clone(),
        hardening,
        detached: false,
    });

    let mut cmd = Command::new(&container_tool);
    cmd.args(&run_args);

    let tool_kill = container_tool.clone();
    let cname_kill = container_name.clone();
    let (exit_code, timed_out, cancelled, duration_ms, raw_stdout, raw_stderr, truncated) =
        run_command_with_timeout_and_capture_redacted(
            cmd,
            timeout,
            max_output,
            req.stdin.as_deref().map(str::as_bytes),
            on_chunk,
            &sensitive_values,
            cancel_flag.as_ref(),
            move || {
                let _ = Command::new(&tool_kill)
                    .args(["rm", "-f", &cname_kill])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            },
        )?;

    let stdout = crate::system::policy::redact_output(&raw_stdout, &sensitive_values);
    let stderr = crate::system::policy::redact_output(&raw_stderr, &sensitive_values);
    let diag =
        crate::system::policy::diagnose_task_exit(exit_code, timed_out, cancelled, false, &stderr);

    let (artifacts, artifact_err) = if req.collect_files.is_empty() || cancelled {
        (HashMap::new(), None)
    } else {
        match collect_workspace_artifacts(&workspace_dir, &req.collect_files, max_output) {
            Ok(map) => (map, None),
            Err(e) => (HashMap::new(), Some(e)),
        }
    };

    resources.teardown();

    Ok(TaskExecResult {
        success: !timed_out && !cancelled && exit_code == 0 && artifact_err.is_none(),
        task_id,
        exit_code,
        timed_out,
        duration_ms,
        stdout,
        stderr,
        truncated,
        artifacts,
        error: if cancelled {
            Some("Task execution cancelled".to_string())
        } else if timed_out {
            Some("Task execution timed out".to_string())
        } else {
            artifact_err
        },
        exit_status: diag.status,
        exit_reason: Some(diag.reason),
    })
}

pub fn create_task_session(
    req: &TaskCreateRequest,
    tenant_id: &str,
    reserved_sandbox_ids: &HashSet<u32>,
) -> Result<TaskSessionHandle, String> {
    create_task_session_inner(req, tenant_id, reserved_sandbox_ids, false)
}

fn create_task_session_inner(
    req: &TaskCreateRequest,
    tenant_id: &str,
    reserved_sandbox_ids: &HashSet<u32>,
    skip_template_resolution: bool,
) -> Result<TaskSessionHandle, String> {
    let resolved_storage;
    let (req, resolved_template) =
        if skip_template_resolution || (!req.image.trim().is_empty() && req.template.is_none()) {
            (req, req.template.clone())
        } else {
            let (r, tmpl) = apply_template_to_create_request(req, &effective_task_templates())?;
            resolved_storage = r;
            (&resolved_storage, tmpl)
        };
    let task_id = resolve_task_id(req.id.as_deref())?;
    let image = validate_image_ref(&req.image)?;
    let workdir = match req.workdir.as_deref() {
        Some(w) if !w.trim().is_empty() => validate_workdir(w)?,
        _ => DEFAULT_TASK_WORKDIR.to_string(),
    };
    let mounts = validate_mounts_list(&req.mounts)?;
    let pids_limit = clamp_pids_limit(req.pids_limit);
    let ttl_seconds = clamp_ttl_secs(req.ttl_seconds);
    let idle_timeout_seconds = clamp_idle_timeout_secs(req.idle_timeout_seconds);
    let daemon_cfg = load_daemon_config();
    let isolation_raw = req
        .isolation
        .clone()
        .or(daemon_cfg.task_isolation)
        .unwrap_or_default();
    let isolation = parse_task_isolation(&isolation_raw)?;
    crate::system::runtime_install::ensure_isolation_ready(
        isolation,
        daemon_cfg.task_policy.auto_install_isolation,
    )?;
    let container_tool = detect_container_runtime();
    let container_name = format!("{}{}", TASK_CONTAINER_PREFIX, task_id);

    let task_dir = get_tasks_path().join(&task_id);
    let workspace_dir = task_dir.join("workspace");
    fs::create_dir_all(&workspace_dir)
        .map_err(|e| format!("Failed to create task directory: {}", e))?;

    let mut resources = TaskSandboxResources::new(
        task_id.clone(),
        container_name.clone(),
        container_tool.clone(),
        task_dir.clone(),
        None,
        None,
        None,
    );

    write_workspace_files(&workspace_dir, &req.files)?;

    let policy = daemon_cfg.task_policy;
    let mut merged_domains = req.allowed_domains.clone();
    for spec in &req.secret_injections {
        for h in &spec.allowed_hosts {
            let trimmed = h.trim();
            if !trimmed.is_empty() && !merged_domains.iter().any(|d| d == trimmed) {
                merged_domains.push(trimmed.to_string());
            }
        }
    }

    let needs_allowlist =
        !merged_domains.is_empty() || !req.allowed_ips.is_empty() || !req.secret_injections.is_empty();
    let sandbox_id = if needs_allowlist {
        let (lease, pid) = start_task_net_helper(
            &task_id,
            &task_dir,
            &merged_domains,
            &req.allowed_ips,
            reserved_sandbox_ids,
            None,
        )?;
        let sid = lease.id();
        resources.sandbox_id = Some(sid);
        resources.sandbox_id_lease = Some(lease);
        resources.net_helper_pid = Some(pid);
        Some(sid)
    } else {
        None
    };

    let mut effective_env = req.env.clone();
    let mut extra_secrets = Vec::new();
    if !req.secret_injections.is_empty() {
        let bind_ip: std::net::IpAddr = if let Some(sid) = sandbox_id {
            let (gw_ip, _) = crate::system::utils::get_sandbox_ips(sid);
            gw_ip.parse().map_err(|e| {
                format!(
                    "Invalid sandbox gateway IP '{}' for sandbox {}: {}",
                    gw_ip, sid, e
                )
            })?
        } else {
            "127.0.0.1".parse().unwrap()
        };
        let proxy = crate::system::secret_proxy::SecretProxyHandle::start(
            bind_ip,
            &req.secret_injections,
            policy.block_private_egress,
        )?;
        for (k, v) in &proxy.container_env_overrides {
            effective_env.insert(k.clone(), v.clone());
        }
        extra_secrets.extend(proxy.raw_secrets.clone());
        resources.secret_proxy = Some(proxy);
    }

    let env_file = if !effective_env.is_empty() {
        let p = task_dir.join(".env");
        write_secure_env_file(&p, &effective_env)?;
        resources.env_file_path = Some(p.clone());
        Some(p)
    } else {
        None
    };

    let sensitive_values = if policy.redact_sensitive_env_in_output {
        crate::system::policy::collect_sensitive_values(&req.env, &extra_secrets)
    } else {
        extra_secrets
    };

    let cpu_limit = req
        .limits
        .as_ref()
        .and_then(|l| l.cpu)
        .unwrap_or(DEFAULT_TASK_CPU);
    let memory_mb_limit = req
        .limits
        .as_ref()
        .and_then(|l| l.memory.as_deref())
        .and_then(|m| crate::system::policy::parse_memory_mb(m).ok())
        .unwrap_or(512);

    let hardening = crate::system::policy::TaskHardeningSpec::from_policy(&policy)?;
    let run_args = build_task_run_args(&TaskContainerRunSpec {
        task_id: task_id.clone(),
        container_name: container_name.clone(),
        image: image.clone(),
        command: Vec::new(),
        workdir: workdir.clone(),
        workspace_dir: workspace_dir.clone(),
        mounts,
        env_file,
        limits: req.limits.clone(),
        pids_limit,
        read_only_rootfs: req.read_only_rootfs.unwrap_or(false),
        sandbox_id,
        isolation,
        user: req.user.clone(),
        expose_ports: req.expose_ports.clone(),
        hardening,
        detached: true,
    });

    let output = Command::new(&container_tool)
        .args(&run_args)
        .output()
        .map_err(|e| format!("Failed to start task container via {}: {}", container_tool, e))?;

    if !output.status.success() {
        return Err(format!(
            "Failed to start task container '{}': {}",
            container_name,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let now = unix_now();
    Ok(TaskSessionHandle {
        id: task_id,
        tenant_id: tenant_id.to_string(),
        image,
        template: resolved_template,
        capabilities: req.capabilities.clone(),
        container_name,
        isolation: isolation.as_str().to_string(),
        network_mode: if needs_allowlist {
            "allowlist".to_string()
        } else {
            "none".to_string()
        },
        allowed_domains: merged_domains,
        allowed_ips: req.allowed_ips.clone(),
        workdir,
        workspace_dir,
        created_at_secs: now,
        last_activity_secs: AtomicU64::new(now),
        ttl_seconds,
        idle_timeout_seconds,
        exec_count: AtomicU64::new(0),
        cpu_limit,
        memory_mb_limit,
        user: req.user.clone(),
        expose_ports: req.expose_ports.clone(),
        sensitive_values,
        resources: Mutex::new(Some(resources)),
    })
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn kill_tagged_exec_in_container(container_tool: &str, container_name: &str, exec_tag: &str) {
    let script = format!(
        "for p in /proc/[0-9]*; do tr '\\0' '\\n' < \"$p/environ\" 2>/dev/null | grep -qx 'AETHER_EXEC_TAG={}' && kill -9 \"${{p##*/}}\" 2>/dev/null; done; true",
        exec_tag
    );
    let Ok(mut child) = Command::new(container_tool)
        .args(["exec", container_name, "/bin/sh", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub fn exec_in_task_session(
    handle: &TaskSessionHandle,
    req: &TaskExecRequest,
    on_chunk: Option<Arc<dyn Fn(TaskStreamChunk) + Send + Sync>>,
) -> Result<TaskExecResult, String> {
    if req.command.is_empty() {
        return Err("Task exec command cannot be empty".to_string());
    }
    let workdir = match req.workdir.as_deref() {
        Some(w) if !w.trim().is_empty() => Some(validate_workdir(w)?),
        _ => None,
    };
    let timeout = Duration::from_secs(clamp_timeout_secs(req.timeout_seconds));
    let max_output = clamp_max_output_bytes(req.max_output_bytes);

    handle.touch();
    write_workspace_files(&handle.workspace_dir, &req.files)?;

    let seq = EXEC_ENV_SEQ.fetch_add(1, Ordering::Relaxed);
    let exec_tag = format!("{}_{}", std::process::id(), seq);
    let mut exec_env = req.env.clone();
    exec_env.insert("AETHER_EXEC_TAG".to_string(), exec_tag.clone());

    let parent = handle
        .workspace_dir
        .parent()
        .unwrap_or(&handle.workspace_dir);
    let env_path = parent.join(format!(".exec-env-{}-{}", std::process::id(), seq));
    write_secure_env_file(&env_path, &exec_env)?;
    let env_guard = TempFileGuard(env_path);

    let mut sensitive = handle.sensitive_values.clone();
    if load_daemon_config().task_policy.redact_sensitive_env_in_output {
        sensitive.extend(crate::system::policy::collect_sensitive_values(&req.env, &[]));
        sensitive.sort_by_key(|s| std::cmp::Reverse(s.len()));
        sensitive.dedup();
    }

    let container_tool = handle.container_tool();
    let exec_args = build_task_exec_args(
        &handle.container_name,
        workdir.as_deref(),
        Some(env_guard.0.as_path()),
        &req.command,
    );

    let mut cmd = Command::new(&container_tool);
    cmd.args(&exec_args);

    let tool_kill = container_tool.clone();
    let cname_kill = handle.container_name.clone();
    let tag_kill = exec_tag.clone();
    let (exit_code, timed_out, _cancelled, duration_ms, raw_stdout, raw_stderr, truncated) =
        run_command_with_timeout_and_capture_redacted(
            cmd,
            timeout,
            max_output,
            req.stdin.as_deref().map(str::as_bytes),
            on_chunk,
            &sensitive,
            None,
            move || kill_tagged_exec_in_container(&tool_kill, &cname_kill, &tag_kill),
        )?;

    let stdout = crate::system::policy::redact_output(&raw_stdout, &sensitive);
    let stderr = crate::system::policy::redact_output(&raw_stderr, &sensitive);
    let diag = crate::system::policy::diagnose_task_exit(exit_code, timed_out, false, false, &stderr);

    handle.exec_count.fetch_add(1, Ordering::Relaxed);
    handle.touch();

    let (artifacts, artifact_err) = if req.collect_files.is_empty() {
        (HashMap::new(), None)
    } else {
        match collect_workspace_artifacts(&handle.workspace_dir, &req.collect_files, max_output) {
            Ok(map) => (map, None),
            Err(e) => (HashMap::new(), Some(e)),
        }
    };

    Ok(TaskExecResult {
        success: !timed_out && exit_code == 0 && artifact_err.is_none(),
        task_id: handle.id.clone(),
        exit_code,
        timed_out,
        duration_ms,
        stdout,
        stderr,
        truncated,
        artifacts,
        error: if timed_out {
            Some("Task exec timed out".to_string())
        } else {
            artifact_err
        },
        exit_status: diag.status,
        exit_reason: Some(diag.reason),
    })
}

#[derive(Debug, Clone, Default)]
pub struct TaskForkRequest {
    pub id: Option<String>,
    pub ttl_seconds: Option<u64>,
    pub idle_timeout_seconds: Option<u64>,
    pub env: HashMap<String, String>,
    pub allowed_domains: Option<Vec<String>>,
    pub allowed_ips: Option<Vec<String>>,
    pub isolation: Option<String>,
    pub limits: Option<PodLimits>,
}

impl FromJson for TaskForkRequest {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            id: val.get_as_opt("id")?,
            ttl_seconds: val
                .get_as_opt("ttlSeconds")?
                .or_else(|| val.get_as_opt("ttl_seconds").ok().flatten()),
            idle_timeout_seconds: val
                .get_as_opt("idleTimeoutSeconds")?
                .or_else(|| val.get_as_opt("idle_timeout_seconds").ok().flatten()),
            env: val.get_as_or("env", HashMap::new()),
            allowed_domains: val
                .get_as_opt("allowedDomains")?
                .or_else(|| val.get_as_opt("allowed_domains").ok().flatten()),
            allowed_ips: val
                .get_as_opt("allowedIPs")?
                .or_else(|| val.get_as_opt("allowed_ips").ok().flatten()),
            isolation: val.get_as_opt("isolation")?,
            limits: val.get_as_opt("limits")?,
        })
    }
}

fn copy_workspace_dir_inner(
    src: &Path,
    dst: &Path,
    copied: &mut u64,
    max_bytes: u64,
) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("Failed to create fork dir: {}", e))?;
    let entries = fs::read_dir(src).map_err(|e| format!("Failed to read source workspace: {}", e))?;
    for entry in entries.flatten() {
        let from = entry.path();
        let meta = match fs::symlink_metadata(&from) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let to = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_workspace_dir_inner(&from, &to, copied, max_bytes)?;
        } else if meta.is_file() {
            let len = meta.len();
            if max_bytes > 0 && copied.saturating_add(len) > max_bytes {
                return Err(format!(
                    "Workspace fork exceeds max_workspace_bytes ({} bytes)",
                    max_bytes
                ));
            }
            fs::copy(&from, &to)
                .map_err(|e| format!("Failed to copy workspace file '{}': {}", from.display(), e))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&to, meta.permissions());
            }
            *copied = copied.saturating_add(len);
        }
    }
    Ok(())
}

pub fn copy_workspace_dir_safe(src: &Path, dst: &Path, max_bytes: u64) -> Result<u64, String> {
    if !src.exists() {
        fs::create_dir_all(dst).map_err(|e| format!("Failed to create fork workspace: {}", e))?;
        return Ok(0);
    }
    let mut copied = 0u64;
    copy_workspace_dir_inner(src, dst, &mut copied, max_bytes)?;
    Ok(copied)
}

fn reserve_fork_task_dir(tasks_root: &Path, new_id: &str) -> Result<PathBuf, String> {
    let new_task_dir = tasks_root.join(new_id);
    if new_task_dir.exists() {
        return Err(format!("Task session '{}' already exists", new_id));
    }
    fs::create_dir_all(tasks_root)
        .map_err(|e| format!("Failed to create tasks directory: {}", e))?;
    fs::create_dir(&new_task_dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("Task session '{}' already exists", new_id)
        } else {
            format!("Failed to create fork task directory: {}", e)
        }
    })?;
    Ok(new_task_dir)
}

pub fn fork_task_session(
    source: &TaskSessionHandle,
    req: &TaskForkRequest,
    reserved_sandbox_ids: &HashSet<u32>,
    max_workspace_bytes: u64,
) -> Result<TaskSessionHandle, String> {
    let new_id = resolve_task_id(req.id.as_deref())?;
    let tasks_root = get_tasks_path();
    let new_task_dir = reserve_fork_task_dir(&tasks_root, &new_id)?;

    let new_ws = new_task_dir.join("workspace");
    if let Err(e) = copy_workspace_dir_safe(&source.workspace_dir, &new_ws, max_workspace_bytes) {
        let _ = fs::remove_dir_all(&new_task_dir);
        return Err(e);
    }

    let create_req = TaskCreateRequest {
        id: Some(new_id.clone()),
        image: source.image.clone(),
        template: source.template.clone(),
        capabilities: source.capabilities.clone(),
        workdir: Some(source.workdir.clone()),
        env: req.env.clone(),
        mounts: Vec::new(),
        files: HashMap::new(),
        allowed_domains: req
            .allowed_domains
            .clone()
            .unwrap_or_else(|| source.allowed_domains.clone()),
        allowed_ips: req
            .allowed_ips
            .clone()
            .unwrap_or_else(|| source.allowed_ips.clone()),
        limits: req.limits.clone().or_else(|| {
            Some(PodLimits {
                cpu: Some(source.cpu_limit),
                memory: Some(format!("{}m", source.memory_mb_limit)),
            })
        }),
        pids_limit: None,
        read_only_rootfs: None,
        isolation: req
            .isolation
            .clone()
            .or_else(|| Some(source.isolation.clone())),
        ttl_seconds: req.ttl_seconds.or(Some(source.ttl_seconds)),
        idle_timeout_seconds: req
            .idle_timeout_seconds
            .or(Some(source.idle_timeout_seconds)),
        tenant_id: Some(source.tenant_id.clone()),
        user: source.user.clone(),
        expose_ports: source.expose_ports.clone(),
        secret_injections: Vec::new(),
    };

    // Source session already had its template resolved; avoid double resolution.
    match create_task_session_inner(&create_req, &source.tenant_id, reserved_sandbox_ids, true) {
        Ok(h) => Ok(h),
        Err(e) => {
            let _ = fs::remove_dir_all(&new_task_dir);
            Err(e)
        }
    }
}

fn find_orphaned_net_only_pids() -> Vec<u32> {
    let self_pid = std::process::id();
    let mut pids = Vec::new();
    #[cfg(target_os = "linux")]
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let cmdline_path = entry.path().join("cmdline");
            if let Ok(bytes) = fs::read(&cmdline_path) {
                let args: Vec<&[u8]> = bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .collect();
                let is_sandbox = args.iter().any(|a| {
                    a.ends_with(b"/aether-sandbox") || *a == b"aether-sandbox"
                });
                let is_net_only = args.iter().any(|a| *a == b"--net-only");
                if is_sandbox && is_net_only {
                    pids.push(pid);
                }
            }
        }
        return pids;
    }

    if let Ok(output) = Command::new("ps").args(["-eo", "pid,args"]).output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines().skip(1) {
            let trimmed = line.trim();
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            let Some(pid_str) = parts.next() else {
                continue;
            };
            let Some(args) = parts.next() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            if args.contains("aether-sandbox") && args.contains("--net-only") {
                pids.push(pid);
            }
        }
    }
    pids
}

fn kill_orphaned_net_only_helpers() {
    let pids = find_orphaned_net_only_pids();
    for pid in pids {
        let _ = webergency_stack_core::sys::process::send_signal(
            pid,
            webergency_stack_core::sys::process::ProcessSignal::Term,
        );
        for _ in 0..10 {
            if !is_process_alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if is_process_alive(pid) {
            let _ = webergency_stack_core::sys::process::send_signal(
                pid,
                webergency_stack_core::sys::process::ProcessSignal::Kill,
            );
        }
    }
}

pub fn cleanup_orphaned_tasks() {
    kill_orphaned_net_only_helpers();

    let tool = detect_container_runtime();
    if let Ok(output) = Command::new(&tool)
        .args([
            "ps",
            "-a",
            "--filter",
            "name=^aether-task-",
            "--format",
            "{{.Names}}",
        ])
        .output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let name = line.trim();
            if name.starts_with(TASK_CONTAINER_PREFIX) {
                let _ = Command::new(&tool)
                    .args(["rm", "-f", name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    if let Ok(output) = Command::new("ip").args(["netns", "list"]).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let ns_name = line.split_whitespace().next().unwrap_or("");
            if ns_name.starts_with("aether_ns_task_") {
                let _ = Command::new("ip")
                    .args(["netns", "delete", ns_name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    if let Ok(tables) = crate::system::nftables::list_aether_nft_tables() {
        for table in tables {
            if let Some(id) = table.strip_prefix("aether_pod_")
                && id.starts_with("task_")
            {
                let _ = crate::system::nftables::teardown_nftables_pod(id);
            }
        }
    }

    let tasks_dir = get_tasks_path();
    if let Ok(entries) = fs::read_dir(&tasks_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aether-task-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_build_task_run_args_offline_allowlist_readonly_and_detached() {
        let offline = build_task_run_args(&TaskContainerRunSpec {
            task_id: "task_abc".to_string(),
            container_name: "aether-task-task_abc".to_string(),
            image: "python:3.12-slim".to_string(),
            command: vec!["python3".to_string(), "-c".to_string(), "print(1)".to_string()],
            workdir: "/workspace".to_string(),
            workspace_dir: PathBuf::from("/var/lib/aether/tasks/task_abc/workspace"),
            mounts: vec!["/srv/data:/data:ro".to_string()],
            env_file: Some(PathBuf::from("/var/lib/aether/tasks/task_abc/.env")),
            limits: Some(PodLimits {
                cpu: Some(0.5),
                memory: Some("256m".to_string()),
            }),
            pids_limit: 128,
            read_only_rootfs: true,
            sandbox_id: None,
            isolation: TaskIsolation::Gvisor,
            user: Some("1000:1000".to_string()),
            expose_ports: vec![3000],
            hardening: crate::system::policy::TaskHardeningSpec {
                container_storage_mb: Some(1024),
                tmpfs_size_mb: 64,
                shm_size_mb: 32,
                ulimit_nofile: 512,
                ulimit_fsize_mb: Some(100),
                io_weight: Some(250),
                device_read_bps: Some("/dev/sda:20mb".to_string()),
                device_write_bps: Some("/dev/sda:10mb".to_string()),
                userns_mode: Some("auto".to_string()),
                seccomp_profile_path: Some("/etc/aether/seccomp-task-strict.json".to_string()),
                apparmor_profile: Some("aether-sandbox".to_string()),
            },
            detached: false,
        });
        assert!(offline.contains(&"--runtime=runsc".to_string()));
        assert!(offline.contains(&"--shm-size=32m".to_string()));
        assert!(offline.contains(&"--ulimit=nofile=512:512".to_string()));
        assert!(offline.contains(&format!("--ulimit=fsize={}:{}", 100 * 1024 * 1024, 100 * 1024 * 1024)));
        assert!(offline.contains(&"size=1024M".to_string()));
        assert!(offline.contains(&"--blkio-weight=250".to_string()));
        assert!(offline.contains(&"--device-read-bps".to_string()));
        assert!(offline.contains(&"/dev/sda:20mb".to_string()));
        assert!(offline.contains(&"--device-write-bps".to_string()));
        assert!(offline.contains(&"/dev/sda:10mb".to_string()));
        assert!(offline.contains(&"--userns=auto".to_string()));
        assert!(offline.contains(&"--security-opt=seccomp=/etc/aether/seccomp-task-strict.json".to_string()));
        assert!(offline.contains(&"--security-opt=apparmor=aether-sandbox".to_string()));
        assert!(offline.contains(&"/tmp:rw,noexec,nosuid,size=64m".to_string()));
        assert!(offline.contains(&"--user".to_string()));
        assert!(offline.contains(&"1000:1000".to_string()));
        assert!(!offline.contains(&"-p".to_string()));
        assert!(!offline.contains(&"127.0.0.1::3000".to_string()));
        assert!(offline.contains(&"--rm".to_string()));
        assert!(offline.contains(&"--init".to_string()));
        assert!(offline.contains(&"--cap-drop=ALL".to_string()));
        assert!(offline.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(offline.contains(&"--pids-limit=128".to_string()));
        assert!(offline.contains(&"--network=none".to_string()));
        assert!(offline.contains(&"--read-only".to_string()));
        assert!(offline.contains(&"/srv/data:/data:ro".to_string()));

        let allowlist = build_task_run_args(&TaskContainerRunSpec {
            task_id: "task_net".to_string(),
            container_name: "aether-task-task_net".to_string(),
            image: "node:22-alpine".to_string(),
            command: Vec::new(),
            workdir: "/workspace".to_string(),
            workspace_dir: PathBuf::from("/tmp/ws"),
            mounts: Vec::new(),
            env_file: None,
            limits: None,
            pids_limit: 256,
            read_only_rootfs: false,
            sandbox_id: Some(5001),
            isolation: TaskIsolation::Krun,
            user: None,
            expose_ports: vec![3000, 8080],
            hardening: crate::system::policy::TaskHardeningSpec::default(),
            detached: true,
        });
        assert!(allowlist.contains(&"--runtime=krun".to_string()));
        assert!(allowlist.contains(&"-d".to_string()));
        assert!(allowlist.contains(&"--network=ns:/var/run/netns/aether_ns_task_task_net".to_string()));
        assert!(!allowlist.contains(&"-p".to_string()));
        assert!(!allowlist.contains(&"127.0.0.1::3000".to_string()));
        assert!(!allowlist.contains(&"127.0.0.1::8080".to_string()));
        let (expected_gw, _) = crate::system::utils::get_sandbox_ips(5001);
        assert_eq!(expected_gw, "10.219.175.1");
        assert!(allowlist.contains(&format!("--dns={}", expected_gw)));
        assert!(allowlist.ends_with(&["sleep".to_string(), "infinity".to_string()]));
    }

    #[test]
    fn test_build_task_exec_args() {
        let args = build_task_exec_args(
            "aether-task-t1",
            Some("/workspace/sub"),
            Some(Path::new("/tmp/exec.env")),
            &["ls".to_string(), "-la".to_string()],
        );
        assert_eq!(
            args,
            vec![
                "exec",
                "--env-file=/tmp/exec.env",
                "-w",
                "/workspace/sub",
                "aether-task-t1",
                "ls",
                "-la"
            ]
        );
    }

    #[test]
    fn test_workspace_files_and_symlink_escape_defense() {
        let root = temp_dir("files");
        let outside = root.join("secret.txt");
        let ws = root.join("workspace");
        fs::write(&outside, "secret-data").unwrap();
        fs::create_dir_all(&ws).unwrap();

        let mut files = HashMap::new();
        files.insert("src/main.py".to_string(), "print('hi')".to_string());
        write_workspace_files(&ws, &files).unwrap();
        assert_eq!(read_workspace_file(&ws, "src/main.py", 1024).unwrap(), "print('hi')");
        assert_eq!(list_workspace_files(&ws).unwrap(), vec!["src/main.py"]);

        // Traversal rejected
        let mut bad = HashMap::new();
        bad.insert("../escape.txt".to_string(), "bad".to_string());
        assert!(write_workspace_files(&ws, &bad).is_err());
        assert!(read_workspace_file(&ws, "/etc/passwd", 1024).is_err());

        // Symlink escape rejected
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ws.join("loot.txt")).unwrap();
            assert!(read_workspace_file(&ws, "loot.txt", 1024).is_err());
            let mut overwrite = HashMap::new();
            overwrite.insert("loot.txt".to_string(), "evil".to_string());
            assert!(write_workspace_files(&ws, &overwrite).is_err());
            assert!(!list_workspace_files(&ws).unwrap().contains(&"loot.txt".to_string()));
        }

        let collected =
            collect_workspace_artifacts(&ws, &["src/main.py".to_string()], 1024).unwrap();
        assert_eq!(collected.get("src/main.py").map(String::as_str), Some("print('hi')"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_run_command_capture_stream_truncate_and_timeout() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo out-msg; echo err-msg >&2; exit 3"]);
        let chunks = Arc::new(Mutex::new(Vec::new()));
        let chunks_cb = chunks.clone();
        let cb: Arc<dyn Fn(TaskStreamChunk) + Send + Sync> = Arc::new(move |c| {
            chunks_cb.lock().unwrap().push(c);
        });
        let (code, timed_out, _dur, stdout, stderr, trunc) =
            run_command_with_timeout_and_capture(cmd, Duration::from_secs(5), 4096, None, Some(cb), || {})
                .unwrap();
        assert_eq!(code, 3);
        assert!(!timed_out);
        assert!(!trunc);
        assert!(stdout.contains("out-msg"));
        assert!(stderr.contains("err-msg"));
        assert!(!chunks.lock().unwrap().is_empty());

        // Truncation
        let mut cmd_big = Command::new("/bin/sh");
        cmd_big.args(["-c", "yes abcdefgh | head -c 5000"]);
        let (code2, _, _, out2, _, trunc2) =
            run_command_with_timeout_and_capture(cmd_big, Duration::from_secs(5), 1024, None, None, || {})
                .unwrap();
        assert_eq!(code2, 0);
        assert!(trunc2);
        assert_eq!(out2.len(), 1024);

        // Stdin piping
        let mut cmd_cat = Command::new("/bin/sh");
        cmd_cat.args(["-c", "cat"]);
        let (code_in, _, _, out_in, _, _) = run_command_with_timeout_and_capture(
            cmd_cat,
            Duration::from_secs(5),
            4096,
            Some(b"hello stdin\n"),
            None,
            || {},
        )
        .unwrap();
        assert_eq!(code_in, 0);
        assert_eq!(out_in, "hello stdin\n");

        // Timeout + kill callback
        let killed = Arc::new(AtomicBool::new(false));
        let killed_cb = killed.clone();
        let mut cmd_slow = Command::new("/bin/sh");
        cmd_slow.args(["-c", "sleep 5"]);
        let (code3, timed_out3, _, _, _, _) = run_command_with_timeout_and_capture(
            cmd_slow,
            Duration::from_millis(200),
            1024,
            None,
            None,
            move || killed_cb.store(true, Ordering::SeqCst),
        )
        .unwrap();
        assert!(timed_out3);
        assert_eq!(code3, 124);
        assert!(killed.load(Ordering::SeqCst));
    }

    #[test]
    fn test_task_resources_drop_cleans_dir_and_env() {
        let root = temp_dir("drop");
        let task_dir = root.join("task_drop");
        fs::create_dir_all(task_dir.join("workspace")).unwrap();
        let env_file = task_dir.join(".env");
        fs::write(&env_file, "FOO=bar\n").unwrap();

        {
            let _res = TaskSandboxResources::new(
                "task_drop".to_string(),
                String::new(),
                String::new(),
                task_dir.clone(),
                Some(env_file.clone()),
                None,
                None,
            );
        }

        assert!(!env_file.exists());
        assert!(!task_dir.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_task_dtos_json_roundtrip() {
        let req = TaskRunRequest {
            id: Some("t1".to_string()),
            image: "alpine:latest".to_string(),
            command: vec!["echo".to_string(), "ok".to_string()],
            workdir: Some("/workspace".to_string()),
            env: HashMap::from([("A".to_string(), "1".to_string())]),
            mounts: vec![],
            files: HashMap::from([("a.txt".to_string(), "hi".to_string())]),
            collect_files: vec!["out.txt".to_string()],
            allowed_domains: vec!["api.example.com".to_string()],
            allowed_ips: vec![],
            limits: None,
            pids_limit: Some(128),
            timeout_seconds: Some(30),
            max_output_bytes: Some(8192),
            read_only_rootfs: Some(true),
            isolation: Some("gvisor".to_string()),
            stdin: Some("hello".to_string()),
            tenant_id: Some("team-a".to_string()),
            template: None,
            capabilities: Vec::new(),
            user: Some("1000:1000".to_string()),
            expose_ports: vec![3000],
            secret_injections: Vec::new(),
        };
        let decoded = TaskRunRequest::from_json(&req.to_json()).unwrap();
        assert_eq!(decoded.image, "alpine:latest");
        assert_eq!(decoded.collect_files, vec!["out.txt"]);
        assert_eq!(decoded.read_only_rootfs, Some(true));
        assert_eq!(decoded.isolation.as_deref(), Some("gvisor"));
        assert_eq!(decoded.stdin.as_deref(), Some("hello"));
        assert_eq!(decoded.tenant_id.as_deref(), Some("team-a"));

        let res = TaskExecResult {
            success: true,
            task_id: "t1".to_string(),
            exit_code: 0,
            timed_out: false,
            duration_ms: 42,
            stdout: "ok\n".to_string(),
            stderr: String::new(),
            truncated: false,
            artifacts: HashMap::from([("out.txt".to_string(), "done".to_string())]),
            error: None,
            exit_status: "succeeded".to_string(),
            exit_reason: Some("Completed with exit code 0".to_string()),
        };
        assert_eq!(TaskExecResult::from_json(&res.to_json()).unwrap(), res);
    }

    #[test]
    fn test_binary_file_and_tar_gz_archive_roundtrip() {
        let root = temp_dir("archive");
        let ws = root.join("workspace");
        let ws2 = root.join("workspace2");
        fs::create_dir_all(&ws).unwrap();

        let bin_data: Vec<u8> = vec![0x00, 0x01, 0x7f, 0x80, 0xff, 0xfe, 0x10];
        write_workspace_file_bytes(&ws, "bin/blob.dat", &bin_data).unwrap();
        assert_eq!(
            read_workspace_file_bytes(&ws, "bin/blob.dat", 4096).unwrap(),
            bin_data
        );
        assert!(write_workspace_file_bytes(&ws, "../bad.bin", &bin_data).is_err());

        let archive = pack_workspace_tar_gz(&ws, None, 1024 * 1024).unwrap();
        let count = extract_workspace_tar_gz(&ws2, &archive, None).unwrap();
        assert!(count >= 1);
        assert_eq!(
            read_workspace_file_bytes(&ws2, "bin/blob.dat", 4096).unwrap(),
            bin_data
        );

        assert_eq!(parse_task_isolation("oci").unwrap().oci_runtime_flag(), None);
        assert_eq!(
            parse_task_isolation("gvisor").unwrap().oci_runtime_flag(),
            Some("runsc")
        );
        let kata_err = parse_task_isolation("kata").unwrap_err();
        assert_eq!(
            kata_err,
            "Unsupported task isolation 'kata': expected oci, gvisor, or krun"
        );
        assert_eq!(
            parse_task_isolation("krun").unwrap().oci_runtime_flag(),
            Some("krun")
        );
        assert!(parse_task_isolation("bogus").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_task_templates_resolution_override_and_apply() {
        let builtins = builtin_task_templates();
        // Explicit image bypasses capability lookup
        assert!(resolve_task_template(&builtins, None, &[], "alpine:latest").unwrap().is_none());

        // Named template (case-insensitive)
        let py = resolve_task_template(&builtins, Some("PYTHON"), &[], "")
            .unwrap()
            .unwrap();
        assert_eq!(py.name, "python");
        assert!(resolve_task_template(&builtins, Some("nope"), &[], "").is_err());

        // Capability matching picks lightest superset
        assert_eq!(
            resolve_task_template(&builtins, None, &["file_search".to_string()], "")
                .unwrap()
                .unwrap()
                .name,
            "minimal"
        );
        assert_eq!(
            resolve_task_template(
                &builtins,
                None,
                &["code_execution".to_string(), "file_search".to_string()],
                ""
            )
            .unwrap()
            .unwrap()
            .name,
            "python"
        );
        assert_eq!(
            resolve_task_template(&builtins, None, &["mcp_server".to_string()], "")
                .unwrap()
                .unwrap()
                .name,
            "node"
        );
        assert_eq!(
            resolve_task_template(&builtins, None, &["url_context".to_string()], "")
                .unwrap()
                .unwrap()
                .name,
            "browser"
        );
        assert!(
            resolve_task_template(&builtins, None, &["quantum_teleport".to_string()], "").is_err()
        );

        // Custom override merges cleanly
        let mut custom = HashMap::new();
        custom.insert(
            "python".to_string(),
            TaskTemplate {
                name: String::new(),
                image: "my-org/python-ml:3.12".to_string(),
                capabilities: vec!["code_execution".to_string(), "ml".to_string()],
                cpu: Some(2.0),
                memory: Some("2g".to_string()),
                allowed_domains: vec!["pypi.org".to_string()],
                env: HashMap::from([("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string())]),
                priority: 15,
                ..Default::default()
            },
        );
        let merged = merge_task_templates(&custom);
        let req = TaskRunRequest {
            capabilities: vec!["ml".to_string()],
            command: vec!["python3".to_string(), "-V".to_string()],
            allowed_domains: vec!["api.example.com".to_string()],
            env: HashMap::from([("EXTRA".to_string(), "yes".to_string())]),
            ..Default::default()
        };
        let applied = apply_template_to_run_request(&req, &merged).unwrap();
        assert_eq!(applied.image, "my-org/python-ml:3.12");
        assert_eq!(applied.template.as_deref(), Some("python"));
        assert_eq!(applied.limits.unwrap().memory.as_deref(), Some("2g"));
        assert!(applied.allowed_domains.contains(&"pypi.org".to_string()));
        assert!(applied.allowed_domains.contains(&"api.example.com".to_string()));
        assert_eq!(applied.env.get("PYTHONDONTWRITEBYTECODE").map(String::as_str), Some("1"));
        assert_eq!(applied.env.get("EXTRA").map(String::as_str), Some("yes"));

        // JSON with only capabilities (no image) deserializes cleanly
        let parsed = TaskRunRequest::from_json(&webergency_stack_core::json!({
            "capabilities": ["code_execution"],
            "command": ["python3", "-c", "print(1)"]
        }))
        .unwrap();
        assert!(parsed.image.is_empty());
        assert_eq!(parsed.capabilities, vec!["code_execution"]);
    }

    #[test]
    fn test_sandbox_id_allocator_uniqueness_and_raii_drop() {
        let alloc = Arc::new(SandboxIdAllocator::new());
        let mut reserved = HashSet::new();
        reserved.insert(5000);

        let handles: Vec<_> = (0..16)
            .map(|_| {
                let a = Arc::clone(&alloc);
                let r = reserved.clone();
                std::thread::spawn(move || a.acquire_excluding(&r).unwrap())
            })
            .collect();
        let leases: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ids: HashSet<u32> = leases.iter().map(|l| l.id()).collect();
        assert_eq!(ids.len(), 16, "concurrent leases must have unique IDs");
        assert!(!ids.contains(&5000), "reserved ID must be skipped");

        let freed_id = leases[0].id();
        drop(leases);

        let reused = alloc.acquire_excluding(&reserved).unwrap();
        assert_eq!(
            reused.id(),
            5001,
            "freed lowest ID must be reusable after RAII drop"
        );
        assert!(ids.contains(&freed_id));
    }

    #[test]
    fn test_streaming_secret_redaction_across_chunk_boundary() {
        let secret = "sk_live_SUPER_SECRET_TOKEN_123456";
        let mut red = StreamingSecretRedactor::new(vec![secret.to_string()]);
        let mut emitted = String::new();

        let part1 = b"prefix sk_live_SUPER_";
        let part2 = b"SECRET_TOKEN_123456 suffix ";
        let part3 = "caf\u{00e9}".as_bytes();
        // Split UTF-8 'é' (0xC3 0xA9) across chunks
        if let Some(s) = red.push_bytes(part1) {
            emitted.push_str(&s);
        }
        assert!(
            !emitted.contains("sk_live_"),
            "partial secret must not leak before boundary completes"
        );
        if let Some(s) = red.push_bytes(part2) {
            emitted.push_str(&s);
        }
        if let Some(s) = red.push_bytes(&part3[..4]) {
            emitted.push_str(&s);
        }
        if let Some(s) = red.push_bytes(&part3[4..]) {
            emitted.push_str(&s);
        }
        if let Some(s) = red.finish() {
            emitted.push_str(&s);
        }

        assert!(!emitted.contains(secret));
        assert!(emitted.contains("[REDACTED]"));
        assert_eq!(emitted, "prefix [REDACTED] suffix café");

        // Also test via read_stream_bounded with tiny pipe output split across reads
        struct SplitReader {
            chunks: Vec<Vec<u8>>,
            idx: usize,
        }
        impl Read for SplitReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.idx >= self.chunks.len() {
                    return Ok(0);
                }
                let c = &self.chunks[self.idx];
                self.idx += 1;
                let n = c.len().min(buf.len());
                buf[..n].copy_from_slice(&c[..n]);
                Ok(n)
            }
        }
        let reader = SplitReader {
            chunks: vec![
                b"token=my_sec".to_vec(),
                b"ret_value_99!".to_vec(),
            ],
            idx: 0,
        };
        let streamed = Arc::new(Mutex::new(String::new()));
        let streamed_cb = streamed.clone();
        let cb: Arc<dyn Fn(TaskStreamChunk) + Send + Sync> = Arc::new(move |c| {
            if let TaskStreamChunk::Stdout(s) = c {
                streamed_cb.lock().unwrap().push_str(&s);
            }
        });
        let (_raw, trunc) = read_stream_bounded(
            reader,
            4096,
            false,
            Some(cb),
            vec!["my_secret_value_99".to_string()],
        );
        assert!(!trunc);
        let got = streamed.lock().unwrap().clone();
        assert_eq!(got, "token=[REDACTED]!");
        assert!(!got.contains("my_secret_value_99"));
    }

    #[test]
    fn test_extract_workspace_tar_gz_rejects_zip_bomb_uncompressed_quota() {
        let root = temp_dir("zipbomb");
        let src_ws = root.join("src");
        let dst_ws = root.join("dst");
        fs::create_dir_all(&src_ws).unwrap();

        // Highly compressible 200 KiB payload (compresses to < 1 KiB gzip)
        let big = vec![b'A'; 200 * 1024];
        write_workspace_file_bytes(&src_ws, "bomb.txt", &big).unwrap();
        let archive = pack_workspace_tar_gz(&src_ws, None, 1024 * 1024).unwrap();
        assert!(
            archive.len() < 4096,
            "compressed archive should be tiny ({} bytes)",
            archive.len()
        );

        // Quota (16 KiB) is larger than compressed archive, smaller than uncompressed payload
        let err = extract_workspace_tar_gz_with_limit(&dst_ws, &archive, None, 16 * 1024);
        assert!(
            err.is_err(),
            "zip bomb exceeding uncompressed workspace quota must be rejected"
        );
        assert!(err.unwrap_err().contains("quota"));

        // Temp archive staging file must be cleaned up from workspace parent dir
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".aether-task-archive-"))
            .collect();
        assert!(leftovers.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_run_ephemeral_task_cancellable_stops_before_spawn() {
        let cancel = Arc::new(AtomicBool::new(true));
        let req = TaskRunRequest {
            id: Some("task_precancel_test".to_string()),
            image: "alpine:3.21".to_string(),
            command: vec!["echo".to_string(), "should-not-run".to_string()],
            ..Default::default()
        };
        let res = run_ephemeral_task_cancellable(&req, &HashSet::new(), None, Some(cancel))
            .expect("pre-cancelled task should return cancelled TaskExecResult");
        assert!(!res.success);
        assert_eq!(res.exit_status, "cancelled");
        assert_eq!(res.exit_code, 130);
    }

    #[test]
    fn test_reserve_fork_task_dir_rejects_existing_before_copy() {
        let root = temp_dir("fork_reserve");
        let existing = root.join("task_exists");
        fs::create_dir_all(&existing).unwrap();
        let err = reserve_fork_task_dir(&root, "task_exists");
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("already exists"));

        let created = reserve_fork_task_dir(&root, "task_new").unwrap();
        assert!(created.is_dir());
        assert!(reserve_fork_task_dir(&root, "task_new").is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
