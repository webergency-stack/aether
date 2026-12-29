use crate::system::identity::unix_now;
use crate::system::nftables::parse_destination_target;
use crate::system::ssrf;
use crate::system::tasks::{TaskCreateRequest, TaskIsolation, TaskRunRequest, parse_task_isolation};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

const DEFAULT_TASK_CPU_VALUE: f64 = 1.0;
const DEFAULT_TASK_MEM_MB: u64 = 512;

#[derive(Debug, Clone, PartialEq)]
pub enum PolicyError {
    Forbidden(String),
    BadRequest(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::Forbidden(s) | PolicyError::BadRequest(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TenantTaskQuota {
    pub max_concurrent_tasks: Option<usize>,
    pub max_sessions: Option<usize>,
    pub max_cpu: Option<f64>,
    pub max_memory_mb: Option<u64>,
    pub max_total_cpu: Option<f64>,
    pub max_total_memory_mb: Option<u64>,
    pub max_pids: Option<u32>,
    pub max_timeout_seconds: Option<u64>,
    pub max_ttl_seconds: Option<u64>,
    pub max_workspace_bytes: Option<u64>,
    pub runs_per_minute: Option<u32>,
    pub require_template_only: Option<bool>,
    pub allowed_image_prefixes: Option<Vec<String>>,
    pub min_isolation: Option<String>,
}

impl TenantTaskQuota {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        if let Some(v) = self.max_concurrent_tasks {
            map.insert("max_concurrent_tasks".to_string(), v.to_json());
        }
        if let Some(v) = self.max_sessions {
            map.insert("max_sessions".to_string(), v.to_json());
        }
        if let Some(v) = self.max_cpu {
            map.insert("max_cpu".to_string(), v.to_json());
        }
        if let Some(v) = self.max_memory_mb {
            map.insert("max_memory_mb".to_string(), v.to_json());
        }
        if let Some(v) = self.max_total_cpu {
            map.insert("max_total_cpu".to_string(), v.to_json());
        }
        if let Some(v) = self.max_total_memory_mb {
            map.insert("max_total_memory_mb".to_string(), v.to_json());
        }
        if let Some(v) = self.max_pids {
            map.insert("max_pids".to_string(), v.to_json());
        }
        if let Some(v) = self.max_timeout_seconds {
            map.insert("max_timeout_seconds".to_string(), v.to_json());
        }
        if let Some(v) = self.max_ttl_seconds {
            map.insert("max_ttl_seconds".to_string(), v.to_json());
        }
        if let Some(v) = self.max_workspace_bytes {
            map.insert("max_workspace_bytes".to_string(), v.to_json());
        }
        if let Some(v) = self.runs_per_minute {
            map.insert("runs_per_minute".to_string(), v.to_json());
        }
        if let Some(v) = self.require_template_only {
            map.insert("require_template_only".to_string(), v.to_json());
        }
        if let Some(ref v) = self.allowed_image_prefixes {
            map.insert("allowed_image_prefixes".to_string(), v.to_json());
        }
        if let Some(ref v) = self.min_isolation {
            map.insert("min_isolation".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl ToJson for TenantTaskQuota {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "maxConcurrentTasks": self.max_concurrent_tasks,
            "maxSessions": self.max_sessions,
            "maxCpu": self.max_cpu,
            "maxMemoryMb": self.max_memory_mb,
            "maxTotalCpu": self.max_total_cpu,
            "maxTotalMemoryMb": self.max_total_memory_mb,
            "maxPids": self.max_pids,
            "maxTimeoutSeconds": self.max_timeout_seconds,
            "maxTtlSeconds": self.max_ttl_seconds,
            "maxWorkspaceBytes": self.max_workspace_bytes,
            "runsPerMinute": self.runs_per_minute,
            "requireTemplateOnly": self.require_template_only,
            "allowedImagePrefixes": self.allowed_image_prefixes,
            "minIsolation": self.min_isolation
        })
    }
}

impl FromJson for TenantTaskQuota {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            max_concurrent_tasks: val
                .get_as_opt("maxConcurrentTasks")?
                .or_else(|| val.get_as_opt("max_concurrent_tasks").ok().flatten()),
            max_sessions: val
                .get_as_opt("maxSessions")?
                .or_else(|| val.get_as_opt("max_sessions").ok().flatten()),
            max_cpu: val
                .get_as_opt("maxCpu")?
                .or_else(|| val.get_as_opt("max_cpu").ok().flatten()),
            max_memory_mb: val
                .get_as_opt("maxMemoryMb")?
                .or_else(|| val.get_as_opt("max_memory_mb").ok().flatten()),
            max_total_cpu: val
                .get_as_opt("maxTotalCpu")?
                .or_else(|| val.get_as_opt("max_total_cpu").ok().flatten()),
            max_total_memory_mb: val
                .get_as_opt("maxTotalMemoryMb")?
                .or_else(|| val.get_as_opt("max_total_memory_mb").ok().flatten()),
            max_pids: val
                .get_as_opt("maxPids")?
                .or_else(|| val.get_as_opt("max_pids").ok().flatten()),
            max_timeout_seconds: val
                .get_as_opt("maxTimeoutSeconds")?
                .or_else(|| val.get_as_opt("max_timeout_seconds").ok().flatten()),
            max_ttl_seconds: val
                .get_as_opt("maxTtlSeconds")?
                .or_else(|| val.get_as_opt("max_ttl_seconds").ok().flatten()),
            max_workspace_bytes: val
                .get_as_opt("maxWorkspaceBytes")?
                .or_else(|| val.get_as_opt("max_workspace_bytes").ok().flatten()),
            runs_per_minute: val
                .get_as_opt("runsPerMinute")?
                .or_else(|| val.get_as_opt("runs_per_minute").ok().flatten()),
            require_template_only: val
                .get_as_opt("requireTemplateOnly")?
                .or_else(|| val.get_as_opt("require_template_only").ok().flatten()),
            allowed_image_prefixes: val
                .get_as_opt("allowedImagePrefixes")?
                .or_else(|| val.get_as_opt("allowed_image_prefixes").ok().flatten()),
            min_isolation: val
                .get_as_opt("minIsolation")?
                .or_else(|| val.get_as_opt("min_isolation").ok().flatten()),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TaskPolicy {
    pub allow_host_mounts_for_tenants: bool,
    pub allowed_mount_prefixes: Vec<String>,
    pub require_template_only: bool,
    pub allowed_image_prefixes: Vec<String>,
    pub min_isolation: Option<String>,
    pub default_user: Option<String>,
    pub enforce_read_only_rootfs: bool,
    pub block_private_egress: bool,
    pub max_cpu: f64,
    pub max_memory_mb: u64,
    pub max_pids: u32,
    pub max_timeout_seconds: u64,
    pub max_ttl_seconds: u64,
    pub max_idle_timeout_seconds: u64,
    pub max_workspace_bytes: u64,
    pub max_global_concurrent_tasks: usize,
    pub max_tenant_concurrent_tasks: usize,
    pub max_tenant_sessions: usize,
    pub max_tenant_cpu: f64,
    pub max_tenant_memory_mb: u64,
    pub tenant_runs_per_minute: u32,
    pub redact_sensitive_env_in_output: bool,
    pub container_storage_mb: Option<u64>,
    pub tmpfs_size_mb: u64,
    pub shm_size_mb: u64,
    pub ulimit_nofile: u32,
    pub ulimit_fsize_mb: Option<u64>,
    pub io_weight: Option<u16>,
    pub device_read_bps: Option<String>,
    pub device_write_bps: Option<String>,
    pub userns_mode: Option<String>,
    pub seccomp_profile: Option<String>,
    pub apparmor_profile: Option<String>,
    pub egress_bandwidth_kbps: Option<u32>,
    pub ingress_bandwidth_kbps: Option<u32>,
    pub auto_install_isolation: bool,
    pub job_worker_concurrency: usize,
    pub tenant_overrides: HashMap<String, TenantTaskQuota>,
}

impl Default for TaskPolicy {
    fn default() -> Self {
        Self {
            allow_host_mounts_for_tenants: false,
            allowed_mount_prefixes: Vec::new(),
            require_template_only: false,
            allowed_image_prefixes: Vec::new(),
            min_isolation: None,
            default_user: None,
            enforce_read_only_rootfs: false,
            block_private_egress: true,
            max_cpu: 8.0,
            max_memory_mb: 8192,
            max_pids: 1024,
            max_timeout_seconds: 3600,
            max_ttl_seconds: 86400,
            max_idle_timeout_seconds: 7200,
            max_workspace_bytes: 1024 * 1024 * 1024, // 1 GiB
            max_global_concurrent_tasks: 32,
            max_tenant_concurrent_tasks: 8,
            max_tenant_sessions: 8,
            max_tenant_cpu: 16.0,
            max_tenant_memory_mb: 16384,
            tenant_runs_per_minute: 120,
            redact_sensitive_env_in_output: true,
            container_storage_mb: None,
            tmpfs_size_mb: 128,
            shm_size_mb: 64,
            ulimit_nofile: 1024,
            ulimit_fsize_mb: None,
            io_weight: None,
            device_read_bps: None,
            device_write_bps: None,
            userns_mode: None,
            seccomp_profile: None,
            apparmor_profile: None,
            egress_bandwidth_kbps: None,
            ingress_bandwidth_kbps: None,
            auto_install_isolation: true,
            job_worker_concurrency: 4,
            tenant_overrides: HashMap::new(),
        }
    }
}

impl ToJson for TaskPolicy {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "allowHostMountsForTenants": self.allow_host_mounts_for_tenants,
            "allowedMountPrefixes": self.allowed_mount_prefixes,
            "requireTemplateOnly": self.require_template_only,
            "allowedImagePrefixes": self.allowed_image_prefixes,
            "minIsolation": self.min_isolation,
            "defaultUser": self.default_user,
            "enforceReadOnlyRootfs": self.enforce_read_only_rootfs,
            "blockPrivateEgress": self.block_private_egress,
            "maxCpu": self.max_cpu,
            "maxMemoryMb": self.max_memory_mb,
            "maxPids": self.max_pids,
            "maxTimeoutSeconds": self.max_timeout_seconds,
            "maxTtlSeconds": self.max_ttl_seconds,
            "maxIdleTimeoutSeconds": self.max_idle_timeout_seconds,
            "maxWorkspaceBytes": self.max_workspace_bytes,
            "maxGlobalConcurrentTasks": self.max_global_concurrent_tasks,
            "maxTenantConcurrentTasks": self.max_tenant_concurrent_tasks,
            "maxTenantSessions": self.max_tenant_sessions,
            "maxTenantCpu": self.max_tenant_cpu,
            "maxTenantMemoryMb": self.max_tenant_memory_mb,
            "tenantRunsPerMinute": self.tenant_runs_per_minute,
            "redactSensitiveEnvInOutput": self.redact_sensitive_env_in_output,
            "containerStorageMb": self.container_storage_mb,
            "tmpfsSizeMb": self.tmpfs_size_mb,
            "shmSizeMb": self.shm_size_mb,
            "ulimitNofile": self.ulimit_nofile,
            "ulimitFsizeMb": self.ulimit_fsize_mb,
            "ioWeight": self.io_weight,
            "deviceReadBps": self.device_read_bps,
            "deviceWriteBps": self.device_write_bps,
            "usernsMode": self.userns_mode,
            "seccompProfile": self.seccomp_profile,
            "apparmorProfile": self.apparmor_profile,
            "egressBandwidthKbps": self.egress_bandwidth_kbps,
            "ingressBandwidthKbps": self.ingress_bandwidth_kbps,
            "autoInstallIsolation": self.auto_install_isolation,
            "jobWorkerConcurrency": self.job_worker_concurrency,
            "tenantOverrides": self.tenant_overrides
        })
    }
}

impl FromJson for TaskPolicy {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let def = Self::default();
        Ok(Self {
            allow_host_mounts_for_tenants: val
                .get_as_opt("allowHostMountsForTenants")?
                .or_else(|| val.get_as_opt("allow_host_mounts_for_tenants").ok().flatten())
                .unwrap_or(def.allow_host_mounts_for_tenants),
            allowed_mount_prefixes: val
                .get_as_opt("allowedMountPrefixes")?
                .or_else(|| val.get_as_opt("allowed_mount_prefixes").ok().flatten())
                .unwrap_or(def.allowed_mount_prefixes),
            require_template_only: val
                .get_as_opt("requireTemplateOnly")?
                .or_else(|| val.get_as_opt("require_template_only").ok().flatten())
                .unwrap_or(def.require_template_only),
            allowed_image_prefixes: val
                .get_as_opt("allowedImagePrefixes")?
                .or_else(|| val.get_as_opt("allowed_image_prefixes").ok().flatten())
                .unwrap_or(def.allowed_image_prefixes),
            min_isolation: val
                .get_as_opt("minIsolation")?
                .or_else(|| val.get_as_opt("min_isolation").ok().flatten()),
            default_user: val
                .get_as_opt("defaultUser")?
                .or_else(|| val.get_as_opt("default_user").ok().flatten()),
            enforce_read_only_rootfs: val
                .get_as_opt("enforceReadOnlyRootfs")?
                .or_else(|| val.get_as_opt("enforce_read_only_rootfs").ok().flatten())
                .unwrap_or(def.enforce_read_only_rootfs),
            block_private_egress: val
                .get_as_opt("blockPrivateEgress")?
                .or_else(|| val.get_as_opt("block_private_egress").ok().flatten())
                .unwrap_or(def.block_private_egress),
            max_cpu: val
                .get_as_opt("maxCpu")?
                .or_else(|| val.get_as_opt("max_cpu").ok().flatten())
                .unwrap_or(def.max_cpu),
            max_memory_mb: val
                .get_as_opt("maxMemoryMb")?
                .or_else(|| val.get_as_opt("max_memory_mb").ok().flatten())
                .unwrap_or(def.max_memory_mb),
            max_pids: val
                .get_as_opt("maxPids")?
                .or_else(|| val.get_as_opt("max_pids").ok().flatten())
                .unwrap_or(def.max_pids),
            max_timeout_seconds: val
                .get_as_opt("maxTimeoutSeconds")?
                .or_else(|| val.get_as_opt("max_timeout_seconds").ok().flatten())
                .unwrap_or(def.max_timeout_seconds),
            max_ttl_seconds: val
                .get_as_opt("maxTtlSeconds")?
                .or_else(|| val.get_as_opt("max_ttl_seconds").ok().flatten())
                .unwrap_or(def.max_ttl_seconds),
            max_idle_timeout_seconds: val
                .get_as_opt("maxIdleTimeoutSeconds")?
                .or_else(|| val.get_as_opt("max_idle_timeout_seconds").ok().flatten())
                .unwrap_or(def.max_idle_timeout_seconds),
            max_workspace_bytes: val
                .get_as_opt("maxWorkspaceBytes")?
                .or_else(|| val.get_as_opt("max_workspace_bytes").ok().flatten())
                .unwrap_or(def.max_workspace_bytes),
            max_global_concurrent_tasks: val
                .get_as_opt("maxGlobalConcurrentTasks")?
                .or_else(|| val.get_as_opt("max_global_concurrent_tasks").ok().flatten())
                .unwrap_or(def.max_global_concurrent_tasks),
            max_tenant_concurrent_tasks: val
                .get_as_opt("maxTenantConcurrentTasks")?
                .or_else(|| val.get_as_opt("max_tenant_concurrent_tasks").ok().flatten())
                .unwrap_or(def.max_tenant_concurrent_tasks),
            max_tenant_sessions: val
                .get_as_opt("maxTenantSessions")?
                .or_else(|| val.get_as_opt("max_tenant_sessions").ok().flatten())
                .unwrap_or(def.max_tenant_sessions),
            max_tenant_cpu: val
                .get_as_opt("maxTenantCpu")?
                .or_else(|| val.get_as_opt("max_tenant_cpu").ok().flatten())
                .unwrap_or(def.max_tenant_cpu),
            max_tenant_memory_mb: val
                .get_as_opt("maxTenantMemoryMb")?
                .or_else(|| val.get_as_opt("max_tenant_memory_mb").ok().flatten())
                .unwrap_or(def.max_tenant_memory_mb),
            tenant_runs_per_minute: val
                .get_as_opt("tenantRunsPerMinute")?
                .or_else(|| val.get_as_opt("tenant_runs_per_minute").ok().flatten())
                .unwrap_or(def.tenant_runs_per_minute),
            redact_sensitive_env_in_output: val
                .get_as_opt("redactSensitiveEnvInOutput")?
                .or_else(|| val.get_as_opt("redact_sensitive_env_in_output").ok().flatten())
                .unwrap_or(def.redact_sensitive_env_in_output),
            container_storage_mb: val
                .get_as_opt("containerStorageMb")?
                .or_else(|| val.get_as_opt("container_storage_mb").ok().flatten()),
            tmpfs_size_mb: val
                .get_as_opt("tmpfsSizeMb")?
                .or_else(|| val.get_as_opt("tmpfs_size_mb").ok().flatten())
                .unwrap_or(def.tmpfs_size_mb),
            shm_size_mb: val
                .get_as_opt("shmSizeMb")?
                .or_else(|| val.get_as_opt("shm_size_mb").ok().flatten())
                .unwrap_or(def.shm_size_mb),
            ulimit_nofile: val
                .get_as_opt("ulimitNofile")?
                .or_else(|| val.get_as_opt("ulimit_nofile").ok().flatten())
                .unwrap_or(def.ulimit_nofile),
            ulimit_fsize_mb: val
                .get_as_opt("ulimitFsizeMb")?
                .or_else(|| val.get_as_opt("ulimit_fsize_mb").ok().flatten()),
            io_weight: val
                .get_as_opt("ioWeight")?
                .or_else(|| val.get_as_opt("io_weight").ok().flatten()),
            device_read_bps: val
                .get_as_opt("deviceReadBps")?
                .or_else(|| val.get_as_opt("device_read_bps").ok().flatten()),
            device_write_bps: val
                .get_as_opt("deviceWriteBps")?
                .or_else(|| val.get_as_opt("device_write_bps").ok().flatten()),
            userns_mode: val
                .get_as_opt("usernsMode")?
                .or_else(|| val.get_as_opt("userns_mode").ok().flatten()),
            seccomp_profile: val
                .get_as_opt("seccompProfile")?
                .or_else(|| val.get_as_opt("seccomp_profile").ok().flatten()),
            apparmor_profile: val
                .get_as_opt("apparmorProfile")?
                .or_else(|| val.get_as_opt("apparmor_profile").ok().flatten()),
            egress_bandwidth_kbps: val
                .get_as_opt("egressBandwidthKbps")?
                .or_else(|| val.get_as_opt("egress_bandwidth_kbps").ok().flatten()),
            ingress_bandwidth_kbps: val
                .get_as_opt("ingressBandwidthKbps")?
                .or_else(|| val.get_as_opt("ingress_bandwidth_kbps").ok().flatten()),
            auto_install_isolation: val
                .get_as_opt("autoInstallIsolation")?
                .or_else(|| val.get_as_opt("auto_install_isolation").ok().flatten())
                .unwrap_or(def.auto_install_isolation),
            job_worker_concurrency: val
                .get_as_opt::<usize>("jobWorkerConcurrency")?
                .or_else(|| val.get_as_opt::<usize>("job_worker_concurrency").ok().flatten())
                .unwrap_or(def.job_worker_concurrency)
                .clamp(1, 64),
            tenant_overrides: val
                .get_as_opt("tenantOverrides")?
                .or_else(|| val.get_as_opt("tenant_overrides").ok().flatten())
                .unwrap_or_default(),
        })
    }
}

impl TaskPolicy {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert(
            "allow_host_mounts_for_tenants".to_string(),
            self.allow_host_mounts_for_tenants.to_json(),
        );
        if !self.allowed_mount_prefixes.is_empty() {
            map.insert(
                "allowed_mount_prefixes".to_string(),
                self.allowed_mount_prefixes.to_json(),
            );
        }
        map.insert(
            "require_template_only".to_string(),
            self.require_template_only.to_json(),
        );
        if !self.allowed_image_prefixes.is_empty() {
            map.insert(
                "allowed_image_prefixes".to_string(),
                self.allowed_image_prefixes.to_json(),
            );
        }
        if let Some(ref v) = self.min_isolation {
            map.insert("min_isolation".to_string(), v.to_json());
        }
        if let Some(ref v) = self.default_user {
            map.insert("default_user".to_string(), v.to_json());
        }
        map.insert(
            "enforce_read_only_rootfs".to_string(),
            self.enforce_read_only_rootfs.to_json(),
        );
        map.insert(
            "block_private_egress".to_string(),
            self.block_private_egress.to_json(),
        );
        map.insert("max_cpu".to_string(), self.max_cpu.to_json());
        map.insert("max_memory_mb".to_string(), self.max_memory_mb.to_json());
        map.insert("max_pids".to_string(), self.max_pids.to_json());
        map.insert(
            "max_timeout_seconds".to_string(),
            self.max_timeout_seconds.to_json(),
        );
        map.insert("max_ttl_seconds".to_string(), self.max_ttl_seconds.to_json());
        map.insert(
            "max_idle_timeout_seconds".to_string(),
            self.max_idle_timeout_seconds.to_json(),
        );
        map.insert(
            "max_workspace_bytes".to_string(),
            self.max_workspace_bytes.to_json(),
        );
        map.insert(
            "max_global_concurrent_tasks".to_string(),
            self.max_global_concurrent_tasks.to_json(),
        );
        map.insert(
            "max_tenant_concurrent_tasks".to_string(),
            self.max_tenant_concurrent_tasks.to_json(),
        );
        map.insert(
            "max_tenant_sessions".to_string(),
            self.max_tenant_sessions.to_json(),
        );
        map.insert("max_tenant_cpu".to_string(), self.max_tenant_cpu.to_json());
        map.insert(
            "max_tenant_memory_mb".to_string(),
            self.max_tenant_memory_mb.to_json(),
        );
        map.insert(
            "tenant_runs_per_minute".to_string(),
            self.tenant_runs_per_minute.to_json(),
        );
        map.insert(
            "redact_sensitive_env_in_output".to_string(),
            self.redact_sensitive_env_in_output.to_json(),
        );
        if let Some(v) = self.container_storage_mb {
            map.insert("container_storage_mb".to_string(), v.to_json());
        }
        map.insert("tmpfs_size_mb".to_string(), self.tmpfs_size_mb.to_json());
        map.insert("shm_size_mb".to_string(), self.shm_size_mb.to_json());
        map.insert("ulimit_nofile".to_string(), self.ulimit_nofile.to_json());
        if let Some(v) = self.ulimit_fsize_mb {
            map.insert("ulimit_fsize_mb".to_string(), v.to_json());
        }
        if let Some(v) = self.io_weight {
            map.insert("io_weight".to_string(), v.to_json());
        }
        if let Some(ref v) = self.device_read_bps {
            map.insert("device_read_bps".to_string(), v.to_json());
        }
        if let Some(ref v) = self.device_write_bps {
            map.insert("device_write_bps".to_string(), v.to_json());
        }
        if let Some(ref v) = self.userns_mode {
            map.insert("userns_mode".to_string(), v.to_json());
        }
        if let Some(ref v) = self.seccomp_profile {
            map.insert("seccomp_profile".to_string(), v.to_json());
        }
        if let Some(ref v) = self.apparmor_profile {
            map.insert("apparmor_profile".to_string(), v.to_json());
        }
        if let Some(v) = self.egress_bandwidth_kbps {
            map.insert("egress_bandwidth_kbps".to_string(), v.to_json());
        }
        if let Some(v) = self.ingress_bandwidth_kbps {
            map.insert("ingress_bandwidth_kbps".to_string(), v.to_json());
        }
        map.insert(
            "auto_install_isolation".to_string(),
            self.auto_install_isolation.to_json(),
        );
        map.insert(
            "job_worker_concurrency".to_string(),
            self.job_worker_concurrency.to_json(),
        );
        if !self.tenant_overrides.is_empty() {
            let mut overrides = BTreeMap::new();
            for (k, v) in &self.tenant_overrides {
                overrides.insert(k.clone(), v.to_yaml_value());
            }
            map.insert("tenant_overrides".to_string(), ConfigValue::Object(overrides));
        }
        ConfigValue::Object(map)
    }
}

#[derive(Debug, Clone)]
pub struct EffectiveTenantPolicy {
    pub max_global_concurrent_tasks: usize,
    pub max_concurrent_tasks: usize,
    pub max_sessions: usize,
    pub max_cpu: f64,
    pub max_memory_mb: u64,
    pub max_total_cpu: f64,
    pub max_total_memory_mb: u64,
    pub max_pids: u32,
    pub max_timeout_seconds: u64,
    pub max_ttl_seconds: u64,
    pub max_idle_timeout_seconds: u64,
    pub max_workspace_bytes: u64,
    pub runs_per_minute: u32,
    pub require_template_only: bool,
    pub allowed_image_prefixes: Vec<String>,
    pub min_isolation: Option<String>,
    pub allow_host_mounts_for_tenants: bool,
    pub allowed_mount_prefixes: Vec<String>,
    pub default_user: Option<String>,
    pub enforce_read_only_rootfs: bool,
    pub block_private_egress: bool,
}

impl TaskPolicy {
    pub fn effective_for_tenant(&self, tenant_id: &str) -> EffectiveTenantPolicy {
        let ov = self.tenant_overrides.get(tenant_id);
        EffectiveTenantPolicy {
            max_global_concurrent_tasks: self.max_global_concurrent_tasks,
            max_concurrent_tasks: ov
                .and_then(|o| o.max_concurrent_tasks)
                .unwrap_or(self.max_tenant_concurrent_tasks),
            max_sessions: ov
                .and_then(|o| o.max_sessions)
                .unwrap_or(self.max_tenant_sessions),
            max_cpu: ov.and_then(|o| o.max_cpu).unwrap_or(self.max_cpu),
            max_memory_mb: ov
                .and_then(|o| o.max_memory_mb)
                .unwrap_or(self.max_memory_mb),
            max_total_cpu: ov
                .and_then(|o| o.max_total_cpu)
                .unwrap_or(self.max_tenant_cpu),
            max_total_memory_mb: ov
                .and_then(|o| o.max_total_memory_mb)
                .unwrap_or(self.max_tenant_memory_mb),
            max_pids: ov.and_then(|o| o.max_pids).unwrap_or(self.max_pids),
            max_timeout_seconds: ov
                .and_then(|o| o.max_timeout_seconds)
                .unwrap_or(self.max_timeout_seconds),
            max_ttl_seconds: ov
                .and_then(|o| o.max_ttl_seconds)
                .unwrap_or(self.max_ttl_seconds),
            max_idle_timeout_seconds: self.max_idle_timeout_seconds,
            max_workspace_bytes: ov
                .and_then(|o| o.max_workspace_bytes)
                .unwrap_or(self.max_workspace_bytes),
            runs_per_minute: ov
                .and_then(|o| o.runs_per_minute)
                .unwrap_or(self.tenant_runs_per_minute),
            require_template_only: ov
                .and_then(|o| o.require_template_only)
                .unwrap_or(self.require_template_only),
            allowed_image_prefixes: ov
                .and_then(|o| o.allowed_image_prefixes.clone())
                .unwrap_or_else(|| self.allowed_image_prefixes.clone()),
            min_isolation: ov
                .and_then(|o| o.min_isolation.clone())
                .or_else(|| self.min_isolation.clone()),
            allow_host_mounts_for_tenants: self.allow_host_mounts_for_tenants,
            allowed_mount_prefixes: self.allowed_mount_prefixes.clone(),
            default_user: self.default_user.clone(),
            enforce_read_only_rootfs: self.enforce_read_only_rootfs,
            block_private_egress: self.block_private_egress,
        }
    }
}

pub fn isolation_rank(iso: TaskIsolation) -> u8 {
    match iso {
        TaskIsolation::Oci => 0,
        TaskIsolation::Gvisor => 1,
        TaskIsolation::Krun => 2,
    }
}

pub fn parse_memory_mb(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("Memory limit cannot be empty".to_string());
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit) = s.split_at(split);
    if num_str.is_empty() {
        return Err(format!("Invalid memory limit '{}'", raw));
    }
    let val: f64 = num_str
        .parse()
        .map_err(|_| format!("Invalid memory number in '{}'", raw))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(format!("Memory limit must be positive: '{}'", raw));
    }
    let mb = match unit.trim() {
        "" | "b" => (val / (1024.0 * 1024.0)).ceil(),
        "k" | "kb" | "ki" | "kib" => (val / 1024.0).ceil(),
        "m" | "mb" | "mi" | "mib" => val.ceil(),
        "g" | "gb" | "gi" | "gib" => (val * 1024.0).ceil(),
        other => {
            return Err(format!(
                "Unknown memory unit '{}' in '{}' (expected k, m, g, or bytes)",
                other, raw
            ));
        }
    };
    let mb_u64 = mb as u64;
    if mb_u64 == 0 {
        return Err(format!("Memory limit '{}' is too small", raw));
    }
    Ok(mb_u64)
}

pub fn validate_container_user(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Container user cannot be empty".to_string());
    }
    if trimmed.len() > 64 {
        return Err("Container user string too long".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
    {
        return Err(format!(
            "Invalid container user '{}': only alphanumeric, '_', '.', ':', '-' are allowed",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

fn canonicalize_with_existing_ancestor(
    path: &Path,
    reject_dangling_symlink: bool,
) -> Result<std::path::PathBuf, PolicyError> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }
    let mut missing_suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut current = path;
    loop {
        if reject_dangling_symlink
            && let Ok(meta) = fs::symlink_metadata(current)
            && meta.file_type().is_symlink()
        {
            return Err(PolicyError::Forbidden(format!(
                "Mount source '{}' contains a dangling symlink at '{}'",
                path.display(),
                current.display()
            )));
        }
        if let Ok(mut canon_existing) = fs::canonicalize(current) {
            for part in missing_suffix.into_iter().rev() {
                canon_existing.push(part);
            }
            return Ok(canon_existing);
        }
        let Some(name) = current.file_name() else {
            break;
        };
        let Some(parent) = current.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        missing_suffix.push(name.to_os_string());
        current = parent;
    }
    Ok(path.to_path_buf())
}

fn validate_mounts_policy(
    mounts: &[String],
    eff: &EffectiveTenantPolicy,
    is_root_caller: bool,
) -> Result<(), PolicyError> {
    if mounts.is_empty() || is_root_caller {
        return Ok(());
    }
    if !eff.allow_host_mounts_for_tenants || eff.allowed_mount_prefixes.is_empty() {
        return Err(PolicyError::Forbidden(
            "Host bind mounts are forbidden for non-root callers by task policy".to_string(),
        ));
    }
    for m in mounts {
        let host_part = m.split(':').next().unwrap_or("").trim();
        if host_part.is_empty() || !host_part.starts_with('/') {
            return Err(PolicyError::Forbidden(format!(
                "Mount source '{}' must be an absolute path under an allowed prefix",
                host_part
            )));
        }
        let host_path = Path::new(host_part);
        if host_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(PolicyError::Forbidden(format!(
                "Mount source '{}' must not contain '..' traversal",
                host_part
            )));
        }
        let check_path = canonicalize_with_existing_ancestor(host_path, true)?;
        let allowed = eff.allowed_mount_prefixes.iter().any(|pref| {
            let pref_path = Path::new(pref.trim());
            if !pref_path.is_absolute() {
                return false;
            }
            let Ok(canon_pref) = canonicalize_with_existing_ancestor(pref_path, false) else {
                return false;
            };
            check_path.starts_with(&canon_pref)
        });
        if !allowed {
            return Err(PolicyError::Forbidden(format!(
                "Mount source '{}' is outside allowed_mount_prefixes",
                host_part
            )));
        }
    }
    Ok(())
}

fn validate_image_policy(
    image: &str,
    eff: &EffectiveTenantPolicy,
    is_root_caller: bool,
    resolved_from_template: bool,
) -> Result<(), PolicyError> {
    if is_root_caller {
        return Ok(());
    }
    if eff.require_template_only && !resolved_from_template {
        return Err(PolicyError::Forbidden(
            "Task policy requires using a named template or capability selector (arbitrary images are disabled)"
                .to_string(),
        ));
    }
    if !resolved_from_template && !eff.allowed_image_prefixes.is_empty() {
        let ok = eff
            .allowed_image_prefixes
            .iter()
            .any(|prefix| !prefix.trim().is_empty() && image.starts_with(prefix.trim()));
        if !ok {
            return Err(PolicyError::Forbidden(format!(
                "Image '{}' is not permitted by allowed_image_prefixes policy",
                image
            )));
        }
    }
    Ok(())
}

fn enforce_isolation_floor(
    isolation: &mut Option<String>,
    eff: &EffectiveTenantPolicy,
    is_root_caller: bool,
) -> Result<(), PolicyError> {
    if let Some(ref min_raw) = eff.min_isolation
        && !min_raw.trim().is_empty()
    {
        let min_iso = parse_task_isolation(min_raw).map_err(PolicyError::BadRequest)?;
        match isolation.as_deref() {
            None | Some("") => {
                *isolation = Some(min_iso.as_str().to_string());
            }
            Some(req_raw) => {
                let req_iso = parse_task_isolation(req_raw).map_err(PolicyError::BadRequest)?;
                if !is_root_caller && isolation_rank(req_iso) < isolation_rank(min_iso) {
                    return Err(PolicyError::Forbidden(format!(
                        "Requested isolation '{}' is weaker than required minimum '{}'",
                        req_iso.as_str(),
                        min_iso.as_str()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_limits_and_user(
    cpu_opt: Option<f64>,
    mem_opt: Option<&str>,
    pids_opt: Option<u32>,
    read_only_rootfs: &mut Option<bool>,
    user: &mut Option<String>,
    eff: &EffectiveTenantPolicy,
    is_root_caller: bool,
) -> Result<(f64, u64), PolicyError> {
    let cpu = cpu_opt.unwrap_or(DEFAULT_TASK_CPU_VALUE);
    if !cpu.is_finite() || cpu <= 0.0 {
        return Err(PolicyError::BadRequest("CPU limit must be positive".to_string()));
    }
    if cpu > eff.max_cpu {
        return Err(PolicyError::BadRequest(format!(
            "Requested CPU {} exceeds policy ceiling {}",
            cpu, eff.max_cpu
        )));
    }

    let mem_mb = match mem_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => parse_memory_mb(raw).map_err(PolicyError::BadRequest)?,
        None => DEFAULT_TASK_MEM_MB,
    };
    if mem_mb > eff.max_memory_mb {
        return Err(PolicyError::BadRequest(format!(
            "Requested memory {}m exceeds policy ceiling {}m",
            mem_mb, eff.max_memory_mb
        )));
    }

    if let Some(pids) = pids_opt {
        if pids == 0 || pids > eff.max_pids {
            return Err(PolicyError::BadRequest(format!(
                "Requested pidsLimit {} exceeds policy ceiling {}",
                pids, eff.max_pids
            )));
        }
    }

    if eff.enforce_read_only_rootfs {
        if *read_only_rootfs == Some(false) && !is_root_caller {
            return Err(PolicyError::Forbidden(
                "Task policy requires readOnlyRootfs=true".to_string(),
            ));
        }
        *read_only_rootfs = Some(true);
    }

    if user.is_none() {
        *user = eff.default_user.clone();
    }
    if let Some(ref u) = *user {
        let validated = validate_container_user(u).map_err(PolicyError::BadRequest)?;
        *user = Some(validated);
    }

    Ok((cpu, mem_mb))
}

fn ipv4_cidr_bounds(ip: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let val = u32::from(ip);
    if prefix == 0 {
        (0, u32::MAX)
    } else if prefix >= 32 {
        (val, val)
    } else {
        let mask = u32::MAX << (32 - prefix);
        let start = val & mask;
        (start, start | !mask)
    }
}

fn ipv6_cidr_bounds(ip: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let val = u128::from(ip);
    if prefix == 0 {
        (0, u128::MAX)
    } else if prefix >= 128 {
        (val, val)
    } else {
        let mask = u128::MAX << (128 - prefix);
        let start = val & mask;
        (start, start | !mask)
    }
}

fn ranges_overlap<T: Ord>(a: (T, T), b: (T, T)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn ipv4_range_overlaps_metadata(range: (u32, u32)) -> bool {
    let meta_ranges = [
        // 169.254.0.0/16 (AWS/GCP/Azure/Hetzner/DO link-local metadata)
        ipv4_cidr_bounds(Ipv4Addr::new(169, 254, 0, 0), 16),
        // 100.100.100.200/32 (Alibaba Cloud metadata)
        ipv4_cidr_bounds(Ipv4Addr::new(100, 100, 100, 200), 32),
    ];
    meta_ranges.iter().any(|&m| ranges_overlap(range, m))
}

fn ipv6_range_overlaps_metadata(range: (u128, u128)) -> bool {
    let meta_ranges = [
        // fd00:ec2::254/128 (AWS IPv6 IMDS)
        ipv6_cidr_bounds(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 128),
        // ::ffff:169.254.0.0/112 (IPv4-mapped metadata)
        ipv6_cidr_bounds(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0), 112),
        // ::ffff:100.100.100.200/128 (IPv4-mapped Alibaba metadata)
        ipv6_cidr_bounds(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, (100 << 8) | 100, (100 << 8) | 200),
            128,
        ),
    ];
    meta_ranges.iter().any(|&m| ranges_overlap(range, m))
}

fn ipv4_range_overlaps_forbidden_ssrf(range: (u32, u32)) -> bool {
    if ssrf::is_forbidden_ssrf_ipv4(Ipv4Addr::from(range.0))
        || ssrf::is_forbidden_ssrf_ipv4(Ipv4Addr::from(range.1))
    {
        return true;
    }
    let forbidden_ranges = [
        ipv4_cidr_bounds(Ipv4Addr::new(0, 0, 0, 0), 8),
        ipv4_cidr_bounds(Ipv4Addr::new(10, 0, 0, 0), 8),
        ipv4_cidr_bounds(Ipv4Addr::new(100, 64, 0, 0), 10),
        ipv4_cidr_bounds(Ipv4Addr::new(127, 0, 0, 0), 8),
        ipv4_cidr_bounds(Ipv4Addr::new(169, 254, 0, 0), 16),
        ipv4_cidr_bounds(Ipv4Addr::new(172, 16, 0, 0), 12),
        ipv4_cidr_bounds(Ipv4Addr::new(192, 0, 0, 0), 24),
        ipv4_cidr_bounds(Ipv4Addr::new(192, 0, 2, 0), 24),
        ipv4_cidr_bounds(Ipv4Addr::new(192, 168, 0, 0), 16),
        ipv4_cidr_bounds(Ipv4Addr::new(198, 18, 0, 0), 15),
        ipv4_cidr_bounds(Ipv4Addr::new(198, 51, 100, 0), 24),
        ipv4_cidr_bounds(Ipv4Addr::new(203, 0, 113, 0), 24),
        ipv4_cidr_bounds(Ipv4Addr::new(224, 0, 0, 0), 3),
    ];
    forbidden_ranges.iter().any(|&f| ranges_overlap(range, f))
}

fn ipv6_range_overlaps_forbidden_ssrf(range: (u128, u128)) -> bool {
    if ssrf::is_forbidden_ssrf_ipv6(Ipv6Addr::from(range.0))
        || ssrf::is_forbidden_ssrf_ipv6(Ipv6Addr::from(range.1))
    {
        return true;
    }
    let forbidden_ranges = [
        ipv6_cidr_bounds(Ipv6Addr::UNSPECIFIED, 96), // ::/96 (incl. ::, ::1, IPv4-compatible)
        ipv6_cidr_bounds(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96), // ::ffff:0:0/96
        ipv6_cidr_bounds(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96), // NAT64
        ipv6_cidr_bounds(Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48), // NAT64 local
        ipv6_cidr_bounds(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32), // Teredo
        ipv6_cidr_bounds(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32), // docs
        ipv6_cidr_bounds(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4
        ipv6_cidr_bounds(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7), // ULA
        ipv6_cidr_bounds(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // link-local
        ipv6_cidr_bounds(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8), // multicast
    ];
    forbidden_ranges.iter().any(|&f| ranges_overlap(range, f))
}

/// Validates task `allowed_ips` against cloud metadata endpoints (blocked for ALL callers)
/// and private/loopback/CGNAT/link-local SSRF ranges (blocked for non-root callers when
/// `eff.block_private_egress` is enabled).
pub fn validate_allowed_ips_policy(
    allowed_ips: &[String],
    eff: &EffectiveTenantPolicy,
    is_root_caller: bool,
) -> Result<(), PolicyError> {
    for raw in allowed_ips {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let host = parse_destination_target(trimmed)
            .map(|(h, _)| h)
            .map_err(|_| {
                PolicyError::BadRequest(format!("Invalid IP or CIDR '{}' in allowed_ips", raw))
            })?;

        let (ip_str, prefix_opt) = match host.split_once('/') {
            Some((ip_part, pref_part)) => {
                let p = pref_part.trim().parse::<u8>().map_err(|_| {
                    PolicyError::BadRequest(format!("Invalid CIDR prefix '{}' in allowed_ips", raw))
                })?;
                (ip_part.trim(), Some(p))
            }
            None => (host.as_str(), None),
        };

        let ip: IpAddr = ip_str.parse().map_err(|_| {
            PolicyError::BadRequest(format!("Invalid IP address '{}' in allowed_ips", raw))
        })?;

        match ip {
            IpAddr::V4(v4) => {
                let prefix = prefix_opt.unwrap_or(32);
                if prefix > 32 {
                    return Err(PolicyError::BadRequest(format!(
                        "Invalid IPv4 CIDR prefix '{}' in allowed_ips",
                        raw
                    )));
                }
                let range = ipv4_cidr_bounds(v4, prefix);
                if ipv4_range_overlaps_metadata(range) {
                    return Err(PolicyError::Forbidden(format!(
                        "allowed_ips entry '{}' overlaps a forbidden cloud metadata endpoint",
                        raw
                    )));
                }
                if eff.block_private_egress
                    && !is_root_caller
                    && ipv4_range_overlaps_forbidden_ssrf(range)
                {
                    return Err(PolicyError::Forbidden(format!(
                        "allowed_ips entry '{}' is forbidden by block_private_egress policy",
                        raw
                    )));
                }
            }
            IpAddr::V6(v6) => {
                let prefix = prefix_opt.unwrap_or(128);
                if prefix > 128 {
                    return Err(PolicyError::BadRequest(format!(
                        "Invalid IPv6 CIDR prefix '{}' in allowed_ips",
                        raw
                    )));
                }
                let range = ipv6_cidr_bounds(v6, prefix);
                if ipv6_range_overlaps_metadata(range) {
                    return Err(PolicyError::Forbidden(format!(
                        "allowed_ips entry '{}' overlaps a forbidden cloud metadata endpoint",
                        raw
                    )));
                }
                if eff.block_private_egress && !is_root_caller {
                    let forbidden = if prefix >= 96
                        && let Some(mapped) = v6.to_ipv4_mapped()
                    {
                        ipv4_range_overlaps_forbidden_ssrf(ipv4_cidr_bounds(mapped, prefix - 96))
                    } else {
                        ipv6_range_overlaps_forbidden_ssrf(range)
                    };
                    if forbidden {
                        return Err(PolicyError::Forbidden(format!(
                            "allowed_ips entry '{}' is forbidden by block_private_egress policy",
                            raw
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn validate_task_run_policy(
    req: &mut TaskRunRequest,
    policy: &TaskPolicy,
    tenant_id: &str,
    is_root_caller: bool,
    resolved_from_template: bool,
) -> Result<(f64, u64), PolicyError> {
    let eff = policy.effective_for_tenant(tenant_id);
    validate_mounts_policy(&req.mounts, &eff, is_root_caller)?;
    validate_allowed_ips_policy(&req.allowed_ips, &eff, is_root_caller)?;
    validate_image_policy(&req.image, &eff, is_root_caller, resolved_from_template)?;
    enforce_isolation_floor(&mut req.isolation, &eff, is_root_caller)?;
    if let Some(t) = req.timeout_seconds
        && (t == 0 || t > eff.max_timeout_seconds)
    {
        return Err(PolicyError::BadRequest(format!(
            "Requested timeoutSeconds {} exceeds policy ceiling {}",
            t, eff.max_timeout_seconds
        )));
    }
    validate_limits_and_user(
        req.limits.as_ref().and_then(|l| l.cpu),
        req.limits.as_ref().and_then(|l| l.memory.as_deref()),
        req.pids_limit,
        &mut req.read_only_rootfs,
        &mut req.user,
        &eff,
        is_root_caller,
    )
}

pub fn validate_task_create_policy(
    req: &mut TaskCreateRequest,
    policy: &TaskPolicy,
    tenant_id: &str,
    is_root_caller: bool,
    resolved_from_template: bool,
) -> Result<(f64, u64), PolicyError> {
    let eff = policy.effective_for_tenant(tenant_id);
    validate_mounts_policy(&req.mounts, &eff, is_root_caller)?;
    validate_allowed_ips_policy(&req.allowed_ips, &eff, is_root_caller)?;
    validate_image_policy(&req.image, &eff, is_root_caller, resolved_from_template)?;
    enforce_isolation_floor(&mut req.isolation, &eff, is_root_caller)?;
    if let Some(ttl) = req.ttl_seconds
        && (ttl == 0 || ttl > eff.max_ttl_seconds)
    {
        return Err(PolicyError::BadRequest(format!(
            "Requested ttlSeconds {} exceeds policy ceiling {}",
            ttl, eff.max_ttl_seconds
        )));
    }
    if let Some(idle) = req.idle_timeout_seconds
        && (idle == 0 || idle > eff.max_idle_timeout_seconds)
    {
        return Err(PolicyError::BadRequest(format!(
            "Requested idleTimeoutSeconds {} exceeds policy ceiling {}",
            idle, eff.max_idle_timeout_seconds
        )));
    }
    validate_limits_and_user(
        req.limits.as_ref().and_then(|l| l.cpu),
        req.limits.as_ref().and_then(|l| l.memory.as_deref()),
        req.pids_limit,
        &mut req.read_only_rootfs,
        &mut req.user,
        &eff,
        is_root_caller,
    )
}

#[derive(Default)]
struct TenantUsageCounters {
    active_runs: usize,
    active_sessions: usize,
    reserved_cpu: f64,
    reserved_memory_mb: u64,
    recent_run_timestamps: Vec<u64>,
}

#[derive(Default)]
struct QuotaState {
    global_active_runs: usize,
    tenants: HashMap<String, TenantUsageCounters>,
}

pub struct TaskQuotaTracker {
    state: Arc<Mutex<QuotaState>>,
}

impl Default for TaskQuotaTracker {
    fn default() -> Self {
        Self::new()
    }
}

pub struct QuotaLease {
    tracker: Arc<Mutex<QuotaState>>,
    tenant_id: String,
    is_session: bool,
    cpu: f64,
    memory_mb: u64,
    released: bool,
}

impl Drop for QuotaLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_session {
            if let Some(t) = guard.tenants.get_mut(&self.tenant_id) {
                t.active_sessions = t.active_sessions.saturating_sub(1);
                t.reserved_cpu = (t.reserved_cpu - self.cpu).max(0.0);
                t.reserved_memory_mb = t.reserved_memory_mb.saturating_sub(self.memory_mb);
            }
        } else {
            guard.global_active_runs = guard.global_active_runs.saturating_sub(1);
            if let Some(t) = guard.tenants.get_mut(&self.tenant_id) {
                t.active_runs = t.active_runs.saturating_sub(1);
                t.reserved_cpu = (t.reserved_cpu - self.cpu).max(0.0);
                t.reserved_memory_mb = t.reserved_memory_mb.saturating_sub(self.memory_mb);
            }
        }
    }
}

impl TaskQuotaTracker {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(QuotaState::default())),
        }
    }

    pub fn try_acquire_run(
        &self,
        tenant_id: &str,
        cpu: f64,
        memory_mb: u64,
        policy: &TaskPolicy,
    ) -> Result<QuotaLease, String> {
        let eff = policy.effective_for_tenant(tenant_id);
        let now = unix_now();
        let cutoff = now.saturating_sub(60);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());

        if guard.global_active_runs >= eff.max_global_concurrent_tasks {
            return Err(format!(
                "Global concurrent task limit reached ({}/{})",
                guard.global_active_runs, eff.max_global_concurrent_tasks
            ));
        }

        {
            let t = guard.tenants.entry(tenant_id.to_string()).or_default();
            t.recent_run_timestamps.retain(|&ts| ts > cutoff);
            if t.recent_run_timestamps.len() >= eff.runs_per_minute as usize {
                return Err(format!(
                    "Tenant '{}' exceeded rate limit of {} task runs/minute",
                    tenant_id, eff.runs_per_minute
                ));
            }
            if t.active_runs >= eff.max_concurrent_tasks {
                return Err(format!(
                    "Tenant '{}' reached max concurrent tasks ({}/{})",
                    tenant_id, t.active_runs, eff.max_concurrent_tasks
                ));
            }
            if t.reserved_cpu + cpu > eff.max_total_cpu + 0.0001 {
                return Err(format!(
                    "Tenant '{}' CPU quota exceeded (reserved {:.2} + requested {:.2} > max {:.2})",
                    tenant_id, t.reserved_cpu, cpu, eff.max_total_cpu
                ));
            }
            if t.reserved_memory_mb.saturating_add(memory_mb) > eff.max_total_memory_mb {
                return Err(format!(
                    "Tenant '{}' memory quota exceeded (reserved {}m + requested {}m > max {}m)",
                    tenant_id, t.reserved_memory_mb, memory_mb, eff.max_total_memory_mb
                ));
            }
            t.active_runs += 1;
            t.reserved_cpu += cpu;
            t.reserved_memory_mb = t.reserved_memory_mb.saturating_add(memory_mb);
            t.recent_run_timestamps.push(now);
        }

        guard.global_active_runs += 1;

        Ok(QuotaLease {
            tracker: self.state.clone(),
            tenant_id: tenant_id.to_string(),
            is_session: false,
            cpu,
            memory_mb,
            released: false,
        })
    }

    pub fn try_acquire_session(
        &self,
        tenant_id: &str,
        cpu: f64,
        memory_mb: u64,
        policy: &TaskPolicy,
    ) -> Result<QuotaLease, String> {
        let eff = policy.effective_for_tenant(tenant_id);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let t = guard.tenants.entry(tenant_id.to_string()).or_default();

        if t.active_sessions >= eff.max_sessions {
            return Err(format!(
                "Tenant '{}' reached max active task sessions ({}/{})",
                tenant_id, t.active_sessions, eff.max_sessions
            ));
        }
        if t.reserved_cpu + cpu > eff.max_total_cpu + 0.0001 {
            return Err(format!(
                "Tenant '{}' CPU quota exceeded (reserved {:.2} + requested {:.2} > max {:.2})",
                tenant_id, t.reserved_cpu, cpu, eff.max_total_cpu
            ));
        }
        if t.reserved_memory_mb.saturating_add(memory_mb) > eff.max_total_memory_mb {
            return Err(format!(
                "Tenant '{}' memory quota exceeded (reserved {}m + requested {}m > max {}m)",
                tenant_id, t.reserved_memory_mb, memory_mb, eff.max_total_memory_mb
            ));
        }

        t.active_sessions += 1;
        t.reserved_cpu += cpu;
        t.reserved_memory_mb = t.reserved_memory_mb.saturating_add(memory_mb);

        Ok(QuotaLease {
            tracker: self.state.clone(),
            tenant_id: tenant_id.to_string(),
            is_session: true,
            cpu,
            memory_mb,
            released: false,
        })
    }

    pub fn snapshot(&self, tenant_id: &str, policy: &TaskPolicy) -> ConfigValue {
        let eff = policy.effective_for_tenant(tenant_id);
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = unix_now();
        let cutoff = now.saturating_sub(60);
        let (active_runs, active_sessions, reserved_cpu, reserved_mem, rpm_used) = guard
            .tenants
            .get(tenant_id)
            .map(|t| {
                let rpm = t.recent_run_timestamps.iter().filter(|&&ts| ts > cutoff).count();
                (t.active_runs, t.active_sessions, t.reserved_cpu, t.reserved_memory_mb, rpm)
            })
            .unwrap_or((0, 0, 0.0, 0, 0));

        webergency_stack_core::json!({
            "tenantId": tenant_id,
            "activeRuns": active_runs,
            "maxConcurrentRuns": eff.max_concurrent_tasks,
            "activeSessions": active_sessions,
            "maxSessions": eff.max_sessions,
            "reservedCpu": reserved_cpu,
            "maxTotalCpu": eff.max_total_cpu,
            "reservedMemoryMb": reserved_mem,
            "maxTotalMemoryMb": eff.max_total_memory_mb,
            "runsLastMinute": rpm_used,
            "runsPerMinuteLimit": eff.runs_per_minute,
            "globalActiveRuns": guard.global_active_runs,
            "maxGlobalConcurrentRuns": eff.max_global_concurrent_tasks
        })
    }

    pub fn all_tenant_active_sessions(&self) -> Vec<(String, usize)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .tenants
            .iter()
            .filter(|(_, t)| t.active_sessions > 0)
            .map(|(k, t)| (k.clone(), t.active_sessions))
            .collect()
    }
}

pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "AUTH",
        "CREDENTIAL",
        "DATABASE_URL",
        "CONNECTION_STRING",
        "REDIS_URL",
        "DSN",
        "COOKIE",
        "BEARER",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

pub fn collect_sensitive_values(
    env: &HashMap<String, String>,
    extra_secrets: &[String],
) -> Vec<String> {
    let mut vals: Vec<String> = Vec::new();
    for (k, v) in env {
        if is_sensitive_env_key(k) && v.len() >= 6 && !vals.contains(v) {
            vals.push(v.clone());
        }
    }
    for s in extra_secrets {
        if s.len() >= 6 && !vals.contains(s) {
            vals.push(s.clone());
        }
    }
    // Longest first to avoid partial overlapping leaks
    vals.sort_by_key(|s| std::cmp::Reverse(s.len()));
    vals
}

pub fn redact_output(text: &str, secrets: &[String]) -> String {
    if secrets.is_empty() || text.is_empty() {
        return text.to_string();
    }
    let mut out = text.to_string();
    for sec in secrets {
        if !sec.is_empty() && out.contains(sec.as_str()) {
            out = out.replace(sec.as_str(), "[REDACTED]");
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskExitDiagnosis {
    pub status: String,
    pub reason: String,
}

pub fn diagnose_task_exit(
    exit_code: i32,
    timed_out: bool,
    cancelled: bool,
    oom_killed: bool,
    stderr: &str,
) -> TaskExitDiagnosis {
    if cancelled {
        return TaskExitDiagnosis {
            status: "cancelled".to_string(),
            reason: "Cancelled by caller or schedule overlap policy".to_string(),
        };
    }
    if timed_out {
        return TaskExitDiagnosis {
            status: "timed_out".to_string(),
            reason: "Execution exceeded configured timeout".to_string(),
        };
    }
    if oom_killed || stderr.to_ascii_lowercase().contains("out of memory") {
        return TaskExitDiagnosis {
            status: "oom_killed".to_string(),
            reason: "Process was terminated due to memory limit (OOM)".to_string(),
        };
    }
    if exit_code == 0 {
        return TaskExitDiagnosis {
            status: "succeeded".to_string(),
            reason: "Completed with exit code 0".to_string(),
        };
    }
    match exit_code {
        137 => TaskExitDiagnosis {
            status: "killed_sigkill".to_string(),
            reason: "Process terminated by SIGKILL (exit 137; often OOM or forced kill)".to_string(),
        },
        143 => TaskExitDiagnosis {
            status: "terminated_sigterm".to_string(),
            reason: "Process terminated by SIGTERM (exit 143)".to_string(),
        },
        127 => TaskExitDiagnosis {
            status: "command_not_found".to_string(),
            reason: "Executable or command not found in container image (exit 127)".to_string(),
        },
        126 => TaskExitDiagnosis {
            status: "permission_denied".to_string(),
            reason: "Command found but not executable / permission denied (exit 126)".to_string(),
        },
        code => TaskExitDiagnosis {
            status: "non_zero_exit".to_string(),
            reason: format!("Exited with non-zero status code {}", code),
        },
    }
}

pub fn dir_size_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

pub fn check_workspace_quota(
    workspace_dir: &Path,
    incoming_bytes: u64,
    max_bytes: u64,
) -> Result<(), String> {
    if max_bytes == 0 {
        return Ok(());
    }
    let current = dir_size_bytes(workspace_dir);
    if current.saturating_add(incoming_bytes) > max_bytes {
        return Err(format!(
            "Task workspace quota exceeded ({} + {} > {} bytes)",
            current, incoming_bytes, max_bytes
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::PodLimits;

    #[test]
    fn parse_memory_units() {
        assert_eq!(parse_memory_mb("512m").unwrap(), 512);
        assert_eq!(parse_memory_mb("512Mi").unwrap(), 512);
        assert_eq!(parse_memory_mb("2g").unwrap(), 2048);
        assert_eq!(parse_memory_mb("1.5Gi").unwrap(), 1536);
        assert_eq!(parse_memory_mb("2048k").unwrap(), 2);
        assert!(parse_memory_mb("0m").is_err());
        assert!(parse_memory_mb("abc").is_err());
    }

    #[test]
    fn tenant_mount_policy_blocks_non_root_and_checks_prefixes() {
        let mut policy = TaskPolicy::default();
        let mut req = TaskRunRequest {
            image: "alpine:3.21".to_string(),
            command: vec!["ls".to_string()],
            mounts: vec!["/etc:/host-etc:ro".to_string()],
            ..Default::default()
        };
        assert!(matches!(
            validate_task_run_policy(&mut req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));
        // Root allowed
        assert!(validate_task_run_policy(&mut req, &policy, "acme", true, false).is_ok());

        // With explicit allow prefix
        policy.allow_host_mounts_for_tenants = true;
        policy.allowed_mount_prefixes = vec!["/srv/shared".to_string()];
        assert!(matches!(
            validate_task_run_policy(&mut req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));
        req.mounts = vec!["/srv/shared/data:/data:ro".to_string()];
        assert!(validate_task_run_policy(&mut req, &policy, "acme", false, false).is_ok());
        req.mounts = vec!["/srv/shared/../etc:/data:ro".to_string()];
        assert!(matches!(
            validate_task_run_policy(&mut req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));
    }

    #[test]
    fn image_isolation_and_ceilings_policy() {
        let mut policy = TaskPolicy::default();
        policy.require_template_only = true;
        policy.min_isolation = Some("gvisor".to_string());
        policy.max_cpu = 2.0;
        policy.max_memory_mb = 1024;
        policy.enforce_read_only_rootfs = true;
        policy.default_user = Some("1000:1000".to_string());

        let mut req = TaskRunRequest {
            image: "evil/untrusted:latest".to_string(),
            command: vec!["id".to_string()],
            ..Default::default()
        };
        // Non-template rejected when require_template_only=true
        assert!(matches!(
            validate_task_run_policy(&mut req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));
        // Template upgrades isolation to gvisor, enforces readonly rootfs & default user
        assert!(validate_task_run_policy(&mut req, &policy, "acme", false, true).is_ok());
        assert_eq!(req.isolation.as_deref(), Some("gvisor"));
        assert_eq!(req.read_only_rootfs, Some(true));
        assert_eq!(req.user.as_deref(), Some("1000:1000"));

        // Explicit weaker isolation rejected
        req.isolation = Some("oci".to_string());
        assert!(matches!(
            validate_task_run_policy(&mut req, &policy, "acme", false, true),
            Err(PolicyError::Forbidden(_))
        ));

        // Ceiling breach rejected
        req.isolation = Some("krun".to_string());
        req.limits = Some(PodLimits {
            cpu: Some(4.0),
            memory: Some("512m".to_string()),
        });
        assert!(matches!(
            validate_task_run_policy(&mut req, &policy, "acme", false, true),
            Err(PolicyError::BadRequest(_))
        ));
    }

    #[test]
    fn quota_tracker_enforces_limits_and_releases_on_drop() {
        let mut policy = TaskPolicy::default();
        policy.max_tenant_concurrent_tasks = 2;
        policy.max_tenant_cpu = 2.0;
        policy.max_tenant_memory_mb = 1024;

        let tracker = TaskQuotaTracker::new();
        let l1 = tracker.try_acquire_run("acme", 1.0, 512, &policy).unwrap();
        let l2 = tracker.try_acquire_run("acme", 1.0, 512, &policy).unwrap();
        assert!(tracker.try_acquire_run("acme", 0.5, 256, &policy).is_err());
        // Different tenant unaffected
        let _other = tracker.try_acquire_run("globex", 1.0, 512, &policy).unwrap();
        drop(l1);
        let _l3 = tracker.try_acquire_run("acme", 1.0, 512, &policy).unwrap();
        drop(l2);
    }

    #[test]
    fn redaction_and_exit_diagnosis() {
        let mut env = HashMap::new();
        env.insert("OPENAI_API_KEY".to_string(), "sk-super-secret-123456".to_string());
        env.insert("PUBLIC_NAME".to_string(), "hello-world".to_string());
        let secrets = collect_sensitive_values(&env, &[]);
        let redacted = redact_output(
            "leak=sk-super-secret-123456 name=hello-world",
            &secrets,
        );
        assert_eq!(redacted, "leak=[REDACTED] name=hello-world");

        assert_eq!(diagnose_task_exit(0, false, false, false, "").status, "succeeded");
        assert_eq!(diagnose_task_exit(137, false, false, false, "").status, "killed_sigkill");
        assert_eq!(diagnose_task_exit(137, false, false, true, "").status, "oom_killed");
        assert_eq!(diagnose_task_exit(127, false, false, false, "").status, "command_not_found");
        assert_eq!(diagnose_task_exit(1, true, false, false, "").status, "timed_out");
        assert_eq!(diagnose_task_exit(1, false, true, false, "").status, "cancelled");
    }

    #[test]
    fn hardening_validators_and_seccomp_profile() {
        assert_eq!(validate_userns_mode("auto").unwrap(), "auto");
        assert_eq!(validate_userns_mode("keep-id").unwrap(), "keep-id");
        assert!(validate_userns_mode("host").is_err());
        assert!(validate_userns_mode("auto;rm").is_err());

        assert_eq!(
            validate_device_bps_spec("/dev/sda:50mb").unwrap(),
            "/dev/sda:50mb"
        );
        assert!(validate_device_bps_spec("sda:50mb").is_err());
        assert!(validate_device_bps_spec("/dev/../sda:50mb").is_err());
        assert!(validate_device_bps_spec("/dev/sda").is_err());

        assert_eq!(
            validate_apparmor_profile("aether-sandbox").unwrap(),
            "aether-sandbox"
        );
        assert!(validate_apparmor_profile("bad/profile").is_err());

        let seccomp_json = generate_strict_seccomp_profile_json();
        let val: ConfigValue =
            webergency_stack_core::codec::json::from_str(&seccomp_json).unwrap();
        assert_eq!(val["defaultAction"].as_str(), Some("SCMP_ACT_ALLOW"));
        let syscalls = val["syscalls"][0]["names"].as_array().unwrap();
        assert!(syscalls.iter().any(|v| v.as_str() == Some("ptrace")));
        assert!(syscalls.iter().any(|v| v.as_str() == Some("io_uring_setup")));
        assert!(syscalls.iter().any(|v| v.as_str() == Some("bpf")));

        let mut p = TaskPolicy::default();
        p.container_storage_mb = Some(2048);
        p.ulimit_fsize_mb = Some(256);
        p.io_weight = Some(300);
        p.userns_mode = Some("auto".to_string());
        p.seccomp_profile = Some("builtin-strict".to_string());
        p.apparmor_profile = Some("aether-sandbox".to_string());
        p.egress_bandwidth_kbps = Some(10_000);
        p.ingress_bandwidth_kbps = Some(20_000);
        let roundtrip = TaskPolicy::from_json(&p.to_json()).unwrap();
        assert_eq!(roundtrip, p);
    }

    #[cfg(unix)]
    #[test]
    fn mount_policy_rejects_nonexistent_path_under_symlink_ancestor() {
        let base = std::env::temp_dir().join(format!(
            "aether_policy_symlink_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let allowed = base.join("allowed");
        let outside = base.join("outside");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let escape_link = allowed.join("escape");
        std::os::unix::fs::symlink(&outside, &escape_link).unwrap();

        let dangling_link = allowed.join("dangling");
        std::os::unix::fs::symlink(outside.join("does-not-exist"), &dangling_link).unwrap();

        let mut policy = TaskPolicy::default();
        policy.allow_host_mounts_for_tenants = true;
        policy.allowed_mount_prefixes = vec![allowed.to_string_lossy().to_string()];

        // Non-existent nested path under symlink pointing outside must be rejected
        let mut escape_req = TaskRunRequest {
            image: "alpine:3.21".to_string(),
            command: vec!["ls".to_string()],
            mounts: vec![format!(
                "{}/new_sub/secret.txt:/data:ro",
                escape_link.display()
            )],
            ..Default::default()
        };
        assert!(matches!(
            validate_task_run_policy(&mut escape_req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));

        // Dangling symlink must also be rejected
        let mut dangling_req = TaskRunRequest {
            image: "alpine:3.21".to_string(),
            command: vec!["ls".to_string()],
            mounts: vec![format!("{}:/data:ro", dangling_link.display())],
            ..Default::default()
        };
        assert!(matches!(
            validate_task_run_policy(&mut dangling_req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));

        // Genuine non-existent child directly inside allowed dir stays permitted
        let mut ok_req = TaskRunRequest {
            image: "alpine:3.21".to_string(),
            command: vec!["ls".to_string()],
            mounts: vec![format!("{}/future_dir/data:/data:ro", allowed.display())],
            ..Default::default()
        };
        assert!(validate_task_run_policy(&mut ok_req, &policy, "acme", false, false).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn builtin_seccomp_profile_is_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "aether_seccomp_mode_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let inst_dir = base.join("instances");
        fs::create_dir_all(&inst_dir).unwrap();
        let cfg_path = base.join("aether.yml");
        crate::system::config::set_test_config_path(Some(cfg_path.clone()));
        crate::system::config::save_daemon_config_raw_to_path(
            &format!("instances_path: {:?}\n", inst_dir),
            &cfg_path,
        )
        .unwrap();

        let seccomp_path = resolve_seccomp_profile_path("builtin-strict").unwrap();
        let mode = fs::metadata(&seccomp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        crate::system::config::set_test_config_path(None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn allowed_ips_policy_blocks_metadata_for_all_and_private_for_tenants() {
        let mut policy = TaskPolicy::default();
        policy.block_private_egress = true;
        let eff = policy.effective_for_tenant("acme");

        // Cloud metadata endpoints must be rejected for BOTH tenant and root callers
        for meta in [
            "169.254.169.254",
            "169.254.169.254:80",
            "169.254.0.0/16",
            "169.254.169.0/24",
            "169.0.0.0/8",
            "0.0.0.0/0",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:169.254.0.0/112",
            "::ffff:100.100.100.200",
        ] {
            assert!(
                matches!(
                    validate_allowed_ips_policy(&[meta.to_string()], &eff, false),
                    Err(PolicyError::Forbidden(_))
                ),
                "expected tenant rejection for metadata entry '{}'",
                meta
            );
            assert!(
                matches!(
                    validate_allowed_ips_policy(&[meta.to_string()], &eff, true),
                    Err(PolicyError::Forbidden(_))
                ),
                "expected root rejection for metadata entry '{}'",
                meta
            );
        }

        // Private / loopback / CGNAT ranges rejected for tenant when block_private_egress=true
        for priv_entry in ["10.0.0.1", "10.0.0.0/8", "127.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "::1", "fc00::1"] {
            assert!(
                matches!(
                    validate_allowed_ips_policy(&[priv_entry.to_string()], &eff, false),
                    Err(PolicyError::Forbidden(_))
                ),
                "expected tenant rejection for private entry '{}'",
                priv_entry
            );
            // Root caller allowed for non-metadata private ranges
            assert!(
                validate_allowed_ips_policy(&[priv_entry.to_string()], &eff, true).is_ok(),
                "expected root allow for non-metadata private entry '{}'",
                priv_entry
            );
        }

        // Public IPs and host:port entries are allowed
        assert!(validate_allowed_ips_policy(&["1.1.1.1".to_string()], &eff, false).is_ok());
        assert!(validate_allowed_ips_policy(&["1.1.1.1:443".to_string()], &eff, false).is_ok());
        assert!(validate_allowed_ips_policy(&["8.8.8.8/32".to_string()], &eff, false).is_ok());

        // Malformed entries return BadRequest
        assert!(matches!(
            validate_allowed_ips_policy(&["not-an-ip".to_string()], &eff, false),
            Err(PolicyError::BadRequest(_))
        ));

        // Wired into validate_task_run_policy and validate_task_create_policy
        let mut run_req = TaskRunRequest {
            image: "alpine:3.21".to_string(),
            command: vec!["true".to_string()],
            allowed_ips: vec!["169.254.169.254".to_string()],
            ..Default::default()
        };
        assert!(matches!(
            validate_task_run_policy(&mut run_req, &policy, "acme", true, false),
            Err(PolicyError::Forbidden(_))
        ));

        let mut create_req = TaskCreateRequest {
            image: "alpine:3.21".to_string(),
            allowed_ips: vec!["10.0.0.1".to_string()],
            ..Default::default()
        };
        assert!(matches!(
            validate_task_create_policy(&mut create_req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));
        create_req.allowed_ips = vec!["1.1.1.1".to_string()];
        assert!(validate_task_create_policy(&mut create_req, &policy, "acme", false, false).is_ok());

        // With block_private_egress=false, tenant can reach non-metadata private IP, still blocked from metadata
        policy.block_private_egress = false;
        let open_eff = policy.effective_for_tenant("acme");
        assert!(validate_allowed_ips_policy(&["10.0.0.1".to_string()], &open_eff, false).is_ok());
        assert!(matches!(
            validate_allowed_ips_policy(&["169.254.169.254".to_string()], &open_eff, false),
            Err(PolicyError::Forbidden(_))
        ));
    }
}

pub fn validate_userns_mode(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "auto" | "keep-id" | "nomap" | "private" => Ok(trimmed),
        "host" => Err("userns_mode 'host' is forbidden by security policy".to_string()),
        other => Err(format!(
            "Unsupported userns_mode '{}': expected auto, keep-id, nomap, or private",
            other
        )),
    }
}

pub fn validate_device_bps_spec(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some((dev, rate)) = trimmed.split_once(':') else {
        return Err(format!(
            "Invalid device bps spec '{}': expected <abs_device_path>:<rate> (e.g. /dev/sda:50mb)",
            trimmed
        ));
    };
    if !dev.starts_with('/')
        || dev.contains("..")
        || dev.contains(' ')
        || !dev
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
    {
        return Err(format!("Invalid device path '{}' in bps spec", dev));
    }
    if rate.trim().is_empty()
        || !rate
            .trim()
            .chars()
            .all(|c| c.is_ascii_alphanumeric())
    {
        return Err(format!("Invalid rate '{}' in device bps spec", rate));
    }
    Ok(trimmed.to_string())
}

pub fn validate_apparmor_profile(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(format!(
            "Invalid apparmor_profile '{}': only alphanumeric, '_', '-', '.' are allowed",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

pub fn generate_strict_seccomp_profile_json() -> String {
    let blocked = [
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "bpf",
        "kexec_load",
        "kexec_file_load",
        "reboot",
        "swapon",
        "swapoff",
        "init_module",
        "finit_module",
        "delete_module",
        "perf_event_open",
        "unshare",
        "setns",
        "keyctl",
        "add_key",
        "request_key",
        "userfaultfd",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "open_by_handle_at",
        "acct",
        "settimeofday",
        "clock_settime",
        "adjtimex",
        "clock_adjtime",
        "lookup_dcookie",
        "nfsservctl",
        "quotactl",
        "uselib",
        "vm86",
        "vm86old",
        "ioperm",
        "iopl",
    ];
    let profile = webergency_stack_core::json!({
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": [
            "SCMP_ARCH_X86_64",
            "SCMP_ARCH_X86",
            "SCMP_ARCH_AARCH64"
        ],
        "syscalls": [
            {
                "names": blocked.as_slice(),
                "action": "SCMP_ACT_ERRNO",
                "errnoRet": 1
            }
        ]
    });
    webergency_stack_core::codec::json::to_string_pretty(&profile)
}

pub fn resolve_seccomp_profile_path(setting: &str) -> Result<String, String> {
    let trimmed = setting.trim();
    if trimmed.eq_ignore_ascii_case("builtin-strict") {
        let json = generate_strict_seccomp_profile_json();
        let inst = crate::system::config::get_instances_path();
        let primary = inst
            .parent()
            .unwrap_or(&inst)
            .join("seccomp-task-strict.json");
        if crate::system::config::write_file_atomic_with_mode(&primary, &json, 0o644).is_ok() {
            return Ok(primary.to_string_lossy().to_string());
        }
        let fallback = std::env::temp_dir().join("aether-seccomp-task-strict.json");
        crate::system::config::write_file_atomic_with_mode(&fallback, &json, 0o644)
            .map_err(|e| format!("Failed to write builtin strict seccomp profile: {}", e))?;
        return Ok(fallback.to_string_lossy().to_string());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "Invalid seccomp_profile '{}': expected 'builtin-strict' or absolute path without '..'",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskHardeningSpec {
    pub container_storage_mb: Option<u64>,
    pub tmpfs_size_mb: u64,
    pub shm_size_mb: u64,
    pub ulimit_nofile: u32,
    pub ulimit_fsize_mb: Option<u64>,
    pub io_weight: Option<u16>,
    pub device_read_bps: Option<String>,
    pub device_write_bps: Option<String>,
    pub userns_mode: Option<String>,
    pub seccomp_profile_path: Option<String>,
    pub apparmor_profile: Option<String>,
}

impl Default for TaskHardeningSpec {
    fn default() -> Self {
        Self {
            container_storage_mb: None,
            tmpfs_size_mb: 128,
            shm_size_mb: 64,
            ulimit_nofile: 1024,
            ulimit_fsize_mb: None,
            io_weight: None,
            device_read_bps: None,
            device_write_bps: None,
            userns_mode: None,
            seccomp_profile_path: None,
            apparmor_profile: None,
        }
    }
}

impl TaskHardeningSpec {
    pub fn from_policy(policy: &TaskPolicy) -> Result<Self, String> {
        let userns_mode = match policy.userns_mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(m) => Some(validate_userns_mode(m)?),
            None => None,
        };
        let device_read_bps = match policy.device_read_bps.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(validate_device_bps_spec(s)?),
            None => None,
        };
        let device_write_bps = match policy.device_write_bps.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(validate_device_bps_spec(s)?),
            None => None,
        };
        let seccomp_profile_path = match policy.seccomp_profile.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(resolve_seccomp_profile_path(s)?),
            None => None,
        };
        let apparmor_profile = match policy.apparmor_profile.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(validate_apparmor_profile(s)?),
            None => None,
        };
        if let Some(w) = policy.io_weight
            && !(10..=1000).contains(&w)
        {
            return Err(format!("io_weight {} must be between 10 and 1000", w));
        }
        Ok(Self {
            container_storage_mb: policy.container_storage_mb.filter(|&n| n > 0),
            tmpfs_size_mb: policy.tmpfs_size_mb.max(16),
            shm_size_mb: policy.shm_size_mb.max(16),
            ulimit_nofile: policy.ulimit_nofile.max(64),
            ulimit_fsize_mb: policy.ulimit_fsize_mb.filter(|&n| n > 0),
            io_weight: policy.io_weight,
            device_read_bps,
            device_write_bps,
            userns_mode,
            seccomp_profile_path,
            apparmor_profile,
        })
    }
}
