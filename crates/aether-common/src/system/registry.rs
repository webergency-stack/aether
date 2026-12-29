use crate::system::VpnSandboxConfig;
use crate::system::config::get_instances_path;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

#[derive(Debug, Clone, PartialEq)]
pub struct InstanceEvents {
    pub created: String,
    pub updated: String,
    pub started: Option<String>,
    pub stopped: Option<String>,
}

impl ToJson for InstanceEvents {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "created": self.created,
            "updated": self.updated,
            "started": self.started,
            "stopped": self.stopped
        })
    }
}

impl FromJson for InstanceEvents {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            created: val.get_as("created")?,
            updated: val.get_as("updated")?,
            started: val.get_as_opt("started")?,
            stopped: val.get_as_opt("stopped")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PodLimits {
    pub cpu: Option<f64>,
    pub memory: Option<String>,
}

impl ToJson for PodLimits {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "cpu": self.cpu,
            "memory": self.memory
        })
    }
}

impl FromJson for PodLimits {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            cpu: val.get_as_opt("cpu")?,
            memory: val.get_as_opt("memory")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SandboxRegistryConfig {
    pub id: u32,
    pub image: Option<String>,
    pub command: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub ports: std::collections::HashMap<String, String>,
    pub mounts: Vec<String>,
    pub workdir: Option<String>,
    pub vpn: Option<VpnSandboxConfig>,
    pub limits: Option<PodLimits>,
    pub health_check: Option<crate::system::manifest::HealthCheckConfig>,
    pub ingress: Option<crate::system::manifest::IngressConfig>,
    pub replicas: Option<crate::system::manifest::ReplicasConfig>,
    pub replica_sandboxes: Option<Vec<u32>>,
    pub static_config: Option<crate::system::manifest::StaticConfig>,
    pub isolation: Option<String>,
}

impl SandboxRegistryConfig {
    pub fn is_pure_static(&self) -> bool {
        self.static_config
            .as_ref()
            .map(|s| s.mode == "static")
            .unwrap_or(false)
    }

    pub fn has_static_assets(&self) -> bool {
        self.static_config
            .as_ref()
            .map(|s| !s.routes.is_empty())
            .unwrap_or(false)
    }
}

impl ToJson for SandboxRegistryConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "id": self.id,
            "image": self.image,
            "command": self.command,
            "allowedIPs": self.allowed_ips,
            "allowedDomains": self.allowed_domains,
            "ports": self.ports,
            "mounts": self.mounts,
            "workdir": self.workdir,
            "vpn": self.vpn,
            "limits": self.limits,
            "healthCheck": self.health_check,
            "ingress": self.ingress,
            "replicas": self.replicas,
            "replicaSandboxes": self.replica_sandboxes,
            "staticConfig": self.static_config,
            "isolation": self.isolation
        })
    }
}

impl FromJson for SandboxRegistryConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            id: val.get_as("id")?,
            image: val.get_as_opt("image")?,
            command: val.get_as_or("command", Vec::new()),
            allowed_ips: val.get_as_or("allowedIPs", val.get_as_or("allowed_ips", Vec::new())),
            allowed_domains: val.get_as_or(
                "allowedDomains",
                val.get_as_or("allowed_domains", Vec::new()),
            ),
            ports: val.get_as_or("ports", std::collections::HashMap::new()),
            mounts: val.get_as_or("mounts", val.get_as_or("volumes", Vec::new())),
            workdir: val.get_as_opt("workdir")?,
            vpn: val.get_as_opt("vpn")?,
            limits: val.get_as_opt("limits")?,
            health_check: val.get_as_opt("healthCheck")?,
            ingress: val.get_as_opt("ingress")?,
            replicas: val.get_as_opt("replicas")?,
            replica_sandboxes: val.get_as_opt("replicaSandboxes")?,
            static_config: val
                .get_as_opt("staticConfig")?
                .or_else(|| val.get_as_opt("static_config").ok().flatten()),
            isolation: val.get_as_opt("isolation")?,
        })
    }
}

/// Validates a Podman/OCI bind mount specification (`<abs_host>:<abs_container>[:<opts>]`).
pub fn validate_bind_mount(spec: &str) -> Result<String, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("Bind mount specification cannot be empty or contain control characters".into());
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!(
            "Invalid bind mount '{}': expected '/host/path:/container/path[:ro|rw|Z|z]'",
            trimmed
        ));
    }
    let host_path = parts[0];
    let container_path = parts[1];
    for (label, path) in [("host path", host_path), ("container path", container_path)] {
        if !path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
            return Err(format!(
                "Invalid bind mount {}: '{}' must be an absolute path without '..'",
                label, path
            ));
        }
    }
    if container_path == "/" {
        return Err("Bind mount container path cannot be '/'".into());
    }
    if parts.len() == 3 {
        for opt in parts[2].split(',') {
            match opt {
                "ro" | "rw" | "z" | "Z" | "rslave" | "rprivate" | "nocopy" => {}
                other => {
                    return Err(format!(
                        "Unsupported bind mount option '{}' in '{}'",
                        other, trimmed
                    ));
                }
            }
        }
    }
    Ok(trimmed.to_string())
}

/// Validates an absolute container working directory (`-w`).
pub fn validate_workdir(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if !trimmed.starts_with('/')
        || trimmed.split('/').any(|seg| seg == "..")
        || trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        return Err(format!(
            "Invalid workdir '{}': must be an absolute path without '..'",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates an OCI/Podman image reference (e.g. `node:22-bookworm`, `ghcr.io/org/dev:latest`).
pub fn validate_image_ref(image: &str) -> Result<String, String> {
    let trimmed = image.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b':' | b'.' | b'_' | b'-' | b'@')
        })
    {
        return Err(format!("Invalid container image reference '{}'", trimmed));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq)]
pub struct InstanceEntry {
    pub name: String,
    pub package: String,
    pub version: String,
    pub enabled: bool,
    pub events: InstanceEvents,
    pub sandbox: Option<SandboxRegistryConfig>,
    pub restart_count: Option<u32>,
    pub last_restart_secs: Option<u64>,
    pub restart_policy: Option<String>,
    pub consecutive_failures: Option<u32>,
    pub backoff_until: Option<u64>,
    pub health_status: Option<String>,
    pub replica_health: Option<std::collections::HashMap<String, String>>,
    pub last_exit_code: Option<i32>,
    pub crash_diagnosis: Option<String>,
}

pub type RegistryEntry = InstanceEntry;

impl InstanceEntry {
    /// Returns the explicit OCI image from `sandbox.image` when configured, or falls back
    /// to the bundled npm image name `aether-<package>:<version>`.
    pub fn resolved_image(&self) -> String {
        if let Some(img) = self.sandbox.as_ref().and_then(|s| s.image.as_deref()) {
            let trimmed = img.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        format!(
            "aether-{}:{}",
            crate::system::container::sanitize_image_name(&self.package),
            self.version
        )
    }
}

impl ToJson for InstanceEntry {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "package": self.package,
            "version": self.version,
            "enabled": self.enabled,
            "events": self.events,
            "sandbox": self.sandbox,
            "restartCount": self.restart_count,
            "lastRestartSecs": self.last_restart_secs,
            "restartPolicy": self.restart_policy,
            "consecutiveFailures": self.consecutive_failures,
            "backoffUntil": self.backoff_until,
            "healthStatus": self.health_status,
            "replicaHealth": self.replica_health,
            "lastExitCode": self.last_exit_code,
            "crashDiagnosis": self.crash_diagnosis
        })
    }
}

impl FromJson for InstanceEntry {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            name: val.get_as("name")?,
            package: val.get_as("package")?,
            version: val.get_as("version")?,
            enabled: val.get_or_default("enabled"),
            events: val.get_as("events")?,
            sandbox: val.get_as_opt("sandbox")?,
            restart_count: val.get_as_opt("restartCount")?,
            last_restart_secs: val.get_as_opt("lastRestartSecs")?,
            restart_policy: val.get_as_opt("restartPolicy")?,
            consecutive_failures: val.get_as_opt("consecutiveFailures")?,
            backoff_until: val.get_as_opt("backoffUntil")?,
            health_status: val.get_as_opt("healthStatus")?,
            replica_health: val.get_as_opt("replicaHealth")?,
            last_exit_code: val
                .get_as_opt("lastExitCode")?
                .or_else(|| val.get_as_opt("last_exit_code").ok().flatten()),
            crash_diagnosis: val
                .get_as_opt("crashDiagnosis")?
                .or_else(|| val.get_as_opt("crash_diagnosis").ok().flatten()),
        })
    }
}

type RegistryCacheEntry = (
    Option<SystemTime>,
    Arc<std::collections::HashMap<String, InstanceEntry>>,
);

// In-process cache storing (disk mtime, cached registry)
static REGISTRY_CACHE: Mutex<Option<RegistryCacheEntry>> = Mutex::new(None);

pub fn get_registry_file_path() -> PathBuf {
    let instances_path = get_instances_path();
    let parent_path = instances_path.parent().map(|p| p.join("instances.json"));

    if let Some(ref p) = parent_path
        && p.exists()
    {
        return p.clone();
    }

    // Check if parent directory can be written to
    if let Some(ref p) = parent_path
        && let Some(parent) = p.parent()
        && fs::create_dir_all(parent).is_ok()
    {
        return p.clone();
    }

    // Fallback to temp directory
    let temp_reg = std::env::temp_dir().join("aether").join("instances.json");
    if let Some(parent) = temp_reg.parent() {
        let _ = fs::create_dir_all(parent);
    }
    temp_reg
}

pub fn load_instance_registry_from_path(
    path: &Path,
) -> std::collections::HashMap<String, InstanceEntry> {
    if let Ok(content) = fs::read_to_string(path) {
        webergency_stack_core::codec::json::from_str::<
            std::collections::HashMap<String, InstanceEntry>,
        >(&content)
        .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    }
}

pub fn save_instance_registry_to_path(
    reg: &std::collections::HashMap<String, InstanceEntry>,
    path: &Path,
) -> bool {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let nonce_bytes = webergency_stack_core::security::crypto::random_bytes(8)
        .unwrap_or_else(|_| vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let nonce: u64 = u64::from_ne_bytes(nonce_bytes.try_into().unwrap());
    let tmp_path = match path.parent() {
        Some(parent) => parent.join(format!(
            ".instances.json.tmp.{}.{}",
            std::process::id(),
            nonce
        )),
        None => PathBuf::from(format!(
            ".instances.json.tmp.{}.{}",
            std::process::id(),
            nonce
        )),
    };

    let serialized = webergency_stack_core::codec::json::to_string_pretty(reg);

    // 1. Write to temporary staging file
    let write_ok = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(serialized.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_ok {
        eprintln!("Error writing staging registry file: {}", e);
        let _ = fs::remove_file(&tmp_path);
        return false;
    }

    // 2. Atomically promote temporary file to final path
    if let Err(e) = fs::rename(&tmp_path, path) {
        eprintln!("Error atomically renaming registry file: {}", e);
        let _ = fs::remove_file(&tmp_path);
        return false;
    }

    true
}

/// Loads the instance registry as a shared `Arc` map, reusing the cached snapshot
/// without deep-cloning when `instances.json`'s modification time is unchanged.
pub fn load_instance_registry_arc() -> Arc<std::collections::HashMap<String, InstanceEntry>> {
    let registry_path = get_registry_file_path();
    let current_mtime = fs::metadata(&registry_path)
        .ok()
        .and_then(|m| m.modified().ok());

    let mut cache = REGISTRY_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((cached_mtime, ref cached_data)) = *cache
        && cached_mtime.is_some()
        && cached_mtime == current_mtime
    {
        return Arc::clone(cached_data);
    }

    let registry = Arc::new(load_instance_registry_from_path(&registry_path));
    *cache = Some((current_mtime, Arc::clone(&registry)));
    registry
}

pub fn load_instance_registry() -> std::collections::HashMap<String, InstanceEntry> {
    (*load_instance_registry_arc()).clone()
}

pub fn save_instance_registry(reg: &std::collections::HashMap<String, InstanceEntry>) -> bool {
    let registry_path = get_registry_file_path();
    let saved = save_instance_registry_to_path(reg, &registry_path);
    if saved {
        let new_mtime = fs::metadata(&registry_path)
            .ok()
            .and_then(|m| m.modified().ok());
        let mut cache = REGISTRY_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        *cache = Some((new_mtime, Arc::new(reg.clone())));
    }
    saved
}

/// Resolves an instance identifier from a given registry map.
pub fn resolve_instance_id_from_registry(
    reg: &std::collections::HashMap<String, InstanceEntry>,
    name_or_id: &str,
) -> Result<String, String> {
    crate::system::utils::validate_safe_identifier(name_or_id)?;
    if reg.contains_key(name_or_id) {
        return Ok(name_or_id.to_string());
    }
    if let Some((id, _)) = reg.iter().find(|(_, entry)| entry.name == name_or_id) {
        crate::system::utils::validate_safe_identifier(id)?;
        return Ok(id.clone());
    }
    Err(format!("Instance '{}' not found in registry", name_or_id))
}

/// Resolves an instance identifier (which may be a 6-char ID or a user-assigned name)
/// to the underlying instance ID in the registry.
pub fn resolve_instance_id(name_or_id: &str) -> Result<String, String> {
    let registry = load_instance_registry();
    resolve_instance_id_from_registry(&registry, name_or_id)
}

#[derive(Debug, Clone, Default)]
pub struct PackageRegistry {
    pub packages: std::collections::HashMap<String, ConfigValue>,
}

impl ToJson for PackageRegistry {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "packages": self.packages
        })
    }
}

impl FromJson for PackageRegistry {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            packages: val.get_as_or("packages", std::collections::HashMap::new()),
        })
    }
}
pub fn load_package_registry() -> PackageRegistry {
    PackageRegistry::default()
}
pub fn save_package_registry(_reg: &PackageRegistry) -> bool {
    true
}

pub fn get_tenants_file_path() -> PathBuf {
    let reg_path = get_registry_file_path();
    reg_path
        .parent()
        .map(|p| p.join("instance_tenants.json"))
        .unwrap_or_else(|| PathBuf::from("instance_tenants.json"))
}

pub fn load_instance_tenants() -> std::collections::HashMap<String, String> {
    let path = get_tenants_file_path();
    if let Ok(content) = fs::read_to_string(&path) {
        webergency_stack_core::codec::json::from_str::<std::collections::HashMap<String, String>>(
            &content,
        )
        .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    }
}

pub fn save_instance_tenants(map: &std::collections::HashMap<String, String>) -> bool {
    let path = get_tenants_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let serialized = webergency_stack_core::codec::json::to_string_pretty(map);
    fs::write(&path, serialized).is_ok()
}

pub fn get_instance_tenant(instance_id: &str) -> String {
    let map = load_instance_tenants();
    map.get(instance_id)
        .cloned()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| "default".to_string())
}

pub fn set_instance_tenant(instance_id: &str, tenant_id: &str) -> bool {
    let mut map = load_instance_tenants();
    let clean = if tenant_id.trim().is_empty() {
        "default".to_string()
    } else {
        tenant_id.trim().to_string()
    };
    map.insert(instance_id.to_string(), clean);
    save_instance_tenants(&map)
}

pub fn remove_instance_tenant(instance_id: &str) -> bool {
    let mut map = load_instance_tenants();
    if map.remove(instance_id).is_some() {
        save_instance_tenants(&map)
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atomic_registry_save_and_load() {
        let mut reg = std::collections::HashMap::new();
        let entry = InstanceEntry {
            name: "test-app".to_string(),
            package: "@test/pkg".to_string(),
            version: "1.0.0".to_string(),
            enabled: true,
            events: InstanceEvents {
                created: "2026-09-02T10:00:00Z".to_string(),
                updated: "2026-09-02T10:00:00Z".to_string(),
                started: None,
                stopped: None,
            },
            sandbox: None,
            restart_count: Some(0),
            last_restart_secs: None,
            restart_policy: Some("always".to_string()),
            consecutive_failures: Some(0),
            backoff_until: None,
            health_status: Some("HEALTHY".to_string()),
            replica_health: None,
            last_exit_code: Some(137),
            crash_diagnosis: Some("OOM Killed (SIGKILL / Exit 137)".to_string()),
        };
        reg.insert("test_id_123".to_string(), entry);

        let test_path =
            std::env::temp_dir().join(format!("test_aether_reg_{}.json", std::process::id()));
        let saved = save_instance_registry_to_path(&reg, &test_path);
        assert!(saved, "Atomic save to custom path should succeed");

        let loaded = load_instance_registry_from_path(&test_path);
        assert!(loaded.contains_key("test_id_123"));
        assert_eq!(loaded.get("test_id_123").unwrap().name, "test-app");
        assert_eq!(loaded.get("test_id_123").unwrap().last_exit_code, Some(137));
        assert_eq!(
            loaded
                .get("test_id_123")
                .unwrap()
                .crash_diagnosis
                .as_deref(),
            Some("OOM Killed (SIGKILL / Exit 137)")
        );

        let _ = fs::remove_file(&test_path);
    }

    #[test]
    fn test_resolve_instance_id() {
        let mut reg = std::collections::HashMap::new();
        let entry = InstanceEntry {
            name: "web-portal".to_string(),
            package: "@test/web".to_string(),
            version: "1.0.0".to_string(),
            enabled: true,
            events: InstanceEvents {
                created: "2026-09-02T10:00:00Z".to_string(),
                updated: "2026-09-02T10:00:00Z".to_string(),
                started: None,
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
        reg.insert("x7k9p2".to_string(), entry);

        // ID direct match
        assert_eq!(
            resolve_instance_id_from_registry(&reg, "x7k9p2").unwrap(),
            "x7k9p2"
        );
        // Name lookup match
        assert_eq!(
            resolve_instance_id_from_registry(&reg, "web-portal").unwrap(),
            "x7k9p2"
        );
        // Non-existent
        assert!(resolve_instance_id_from_registry(&reg, "unknown").is_err());
    }

    #[test]
    fn test_custom_dev_container_validation_and_roundtrip() {
        assert_eq!(
            validate_bind_mount("/srv/my-repo:/workspace:rw").unwrap(),
            "/srv/my-repo:/workspace:rw"
        );
        assert_eq!(
            validate_bind_mount("/srv/my-repo:/app/storage:ro,Z").unwrap(),
            "/srv/my-repo:/app/storage:ro,Z"
        );
        assert!(validate_bind_mount("relative/path:/workspace").is_err());
        assert!(validate_bind_mount("/srv/../etc:/workspace").is_err());
        assert!(validate_bind_mount("/srv/repo:/").is_err());
        assert!(validate_bind_mount("/srv/repo:/workspace:privileged").is_err());

        assert_eq!(validate_workdir("/workspace").unwrap(), "/workspace");
        assert!(validate_workdir("workspace").is_err());
        assert!(validate_workdir("/workspace/../etc").is_err());

        assert_eq!(
            validate_image_ref("node:22-bookworm").unwrap(),
            "node:22-bookworm"
        );
        assert!(validate_image_ref("-bad-flag").is_err());
        assert!(validate_image_ref("node:22; rm -rf /").is_err());

        let sb = SandboxRegistryConfig {
            id: 7,
            image: Some("node:22-bookworm".to_string()),
            command: vec!["sleep".to_string(), "infinity".to_string()],
            allowed_ips: vec!["1.1.1.1:443".to_string()],
            allowed_domains: vec!["registry.npmjs.org".to_string()],
            ports: std::collections::HashMap::from([(
                "3000".to_string(),
                "dev.local".to_string(),
            )]),
            mounts: vec!["/srv/my-repo:/workspace:rw".to_string()],
            workdir: Some("/workspace".to_string()),
            vpn: None,
            limits: None,
            health_check: None,
            ingress: None,
            replicas: None,
            replica_sandboxes: None,
            static_config: None,
            isolation: Some("krun".to_string()),
        };
        let encoded = sb.to_json();
        let decoded = SandboxRegistryConfig::from_json(&encoded).unwrap();
        assert_eq!(decoded, sb);

        let entry = InstanceEntry {
            name: "my-dev".to_string(),
            package: "image:node:22-bookworm".to_string(),
            version: "custom".to_string(),
            enabled: true,
            events: InstanceEvents {
                created: "2026-12-05T18:00:00Z".to_string(),
                updated: "2026-12-05T18:00:00Z".to_string(),
                started: None,
                stopped: None,
            },
            sandbox: Some(sb),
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
        assert_eq!(entry.resolved_image(), "node:22-bookworm");
    }
}
