use serde::{Serialize, Deserialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;
use crate::system::config::get_instances_path;
use crate::system::VpnSandboxConfig;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InstanceEvents {
    pub created: String,
    pub updated: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PodLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SandboxRegistryConfig {
    pub id: u32,
    pub command: Vec<String>,
    #[serde(rename = "allowedIPs")]
    pub allowed_ips: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub ports: std::collections::HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<VpnSandboxConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<PodLimits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_check: Option<crate::system::manifest::HealthCheckConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingress: Option<crate::system::manifest::IngressConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replicas: Option<crate::system::manifest::ReplicasConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replica_sandboxes: Option<Vec<u32>>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InstanceEntry {
    pub name: String,
    pub package: String,
    pub version: String,
    pub enabled: bool,
    pub events: InstanceEvents,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxRegistryConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_restart_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restart_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consecutive_failures: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backoff_until: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replica_health: Option<std::collections::HashMap<String, String>>,
}

// In-process cache storing (disk mtime, cached registry)
static REGISTRY_CACHE: Mutex<Option<(Option<SystemTime>, std::collections::HashMap<String, InstanceEntry>)>> = Mutex::new(None);

pub fn get_registry_file_path() -> PathBuf {
    let instances_path = get_instances_path();
    let parent_path = instances_path.parent().map(|p| p.join("instances.json"));
    
    if let Some(ref p) = parent_path {
        if p.exists() {
            return p.clone();
        }
    }
    
    // Check if parent directory can be written to
    if let Some(ref p) = parent_path {
        if let Some(parent) = p.parent() {
            if fs::create_dir_all(parent).is_ok() {
                return p.clone();
            }
        }
    }

    // Fallback to temp directory
    let temp_reg = std::env::temp_dir().join("aether").join("instances.json");
    if let Some(parent) = temp_reg.parent() {
        let _ = fs::create_dir_all(parent);
    }
    temp_reg
}

pub fn load_instance_registry_from_path(path: &Path) -> std::collections::HashMap<String, InstanceEntry> {
    if let Ok(content) = fs::read_to_string(path) {
        serde_json::from_str::<std::collections::HashMap<String, InstanceEntry>>(&content)
            .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    }
}

pub fn save_instance_registry_to_path(reg: &std::collections::HashMap<String, InstanceEntry>, path: &Path) -> bool {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let nonce_bytes = webergency_stack_core::crypto::random_bytes(8).unwrap_or_else(|_| vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let nonce: u64 = u64::from_ne_bytes(nonce_bytes.try_into().unwrap());
    let tmp_path = match path.parent() {
        Some(parent) => parent.join(format!(".instances.json.tmp.{}.{}", std::process::id(), nonce)),
        None => PathBuf::from(format!(".instances.json.tmp.{}.{}", std::process::id(), nonce)),
    };

    let serialized = match serde_json::to_string_pretty(reg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error serializing instance registry: {}", e);
            return false;
        }
    };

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

pub fn load_instance_registry() -> std::collections::HashMap<String, InstanceEntry> {
    let registry_path = get_registry_file_path();
    let current_mtime = fs::metadata(&registry_path).ok().and_then(|m| m.modified().ok());

    let mut cache = REGISTRY_CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((cached_mtime, ref cached_data)) = *cache {
        if cached_mtime.is_some() && cached_mtime == current_mtime {
            return cached_data.clone();
        }
    }

    let registry = load_instance_registry_from_path(&registry_path);
    *cache = Some((current_mtime, registry.clone()));
    registry
}

pub fn save_instance_registry(reg: &std::collections::HashMap<String, InstanceEntry>) -> bool {
    let registry_path = get_registry_file_path();
    let saved = save_instance_registry_to_path(reg, &registry_path);
    if saved {
        let new_mtime = fs::metadata(&registry_path).ok().and_then(|m| m.modified().ok());
        let mut cache = REGISTRY_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        *cache = Some((new_mtime, reg.clone()));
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

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct PackageRegistry {
    pub packages: std::collections::HashMap<String, serde_json::Value>,
}
pub fn load_package_registry() -> PackageRegistry { PackageRegistry::default() }
pub fn save_package_registry(_reg: &PackageRegistry) -> bool { true }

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
        };
        reg.insert("test_id_123".to_string(), entry);

        let test_path = std::env::temp_dir().join(format!("test_aether_reg_{}.json", std::process::id()));
        let saved = save_instance_registry_to_path(&reg, &test_path);
        assert!(saved, "Atomic save to custom path should succeed");

        let loaded = load_instance_registry_from_path(&test_path);
        assert!(loaded.contains_key("test_id_123"));
        assert_eq!(loaded.get("test_id_123").unwrap().name, "test-app");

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
        };
        reg.insert("x7k9p2".to_string(), entry);

        // ID direct match
        assert_eq!(resolve_instance_id_from_registry(&reg, "x7k9p2").unwrap(), "x7k9p2");
        // Name lookup match
        assert_eq!(resolve_instance_id_from_registry(&reg, "web-portal").unwrap(), "x7k9p2");
        // Non-existent
        assert!(resolve_instance_id_from_registry(&reg, "unknown").is_err());
    }
}
