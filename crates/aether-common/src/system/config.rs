use serde::{Serialize, Deserialize};
use std::path::PathBuf;
#[cfg(not(test))]
use std::sync::Mutex;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VpnSandboxConfig {
    pub interface: String,
    #[serde(rename = "allowedIPs")]
    pub allowed_ips: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NpmRegistryConfig
{
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct NpmConfig
{
    #[serde(default)]
    pub registries: std::collections::HashMap<String, NpmRegistryConfig>,

    #[serde(default)]
    pub organizations: std::collections::HashMap<String, String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AetherConfig
{
    #[serde(default = "default_runtime")]
    pub runtime: String,
    
    #[serde(default = "default_api_bind")]
    pub api_bind: String,
    
    #[serde(default = "default_instances_path")]
    pub instances_path: String,
    
    #[serde(default = "default_cpu_limit")]
    pub cpu_limit: Option<f64>,
    
    #[serde(default = "default_memory_limit")]
    pub memory_limit: Option<String>,

    #[serde(default)]
    pub npm: NpmConfig,

    #[serde(default = "default_vpn_interface")]
    pub vpn_interface: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

fn default_runtime() -> String { "podman".to_string() }
fn default_api_bind() -> String { "127.0.0.1:8585".to_string() }
fn default_instances_path() -> String { "/var/lib/aether/instances".to_string() }
fn default_cpu_limit() -> Option<f64> { Some(1.0) }
fn default_memory_limit() -> Option<String> { Some("512m".to_string()) }

/// Runtime flags for a resolved CPU and memory cap.
/// `None` means that dimension is unlimited and emits no flag.
pub fn runtime_limit_args(cpu: Option<f64>, memory: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(cpu) = cpu {
        args.push(format!("--cpus={}", cpu));
    }
    if let Some(mem) = memory {
        if !mem.is_empty() {
            args.push("-m".to_string());
            args.push(mem.to_string());
        }
    }
    args
}
fn default_vpn_interface() -> String { "wg0".to_string() }

impl Default for AetherConfig
{
    fn default() -> Self
    {
        AetherConfig {
            runtime: default_runtime(),
            api_bind: default_api_bind(),
            instances_path: default_instances_path(),
            cpu_limit: default_cpu_limit(),
            memory_limit: default_memory_limit(),
            npm: NpmConfig::default(),
            vpn_interface: default_vpn_interface(),
            api_token: None,
            domain: None,
        }
    }
}

pub fn get_config_path() -> std::path::PathBuf
{
    std::path::Path::new( "/etc/aether/aether.yml" ).to_path_buf()
}

// In-process cache for daemon config — avoids YAML parse + disk read
// on every call to load_daemon_config() and get_instances_path().
#[cfg(test)]
thread_local! {
    static CONFIG_CACHE: std::cell::RefCell<Option<AetherConfig>> = const { std::cell::RefCell::new( None ) };
}

#[cfg(not(test))]
static CONFIG_CACHE: Mutex<Option<AetherConfig>> = Mutex::new( None );

pub fn load_daemon_config() -> AetherConfig
{
    #[cfg(test)]
    {
        if let Some( cached ) = CONFIG_CACHE.with( |c| c.borrow().clone() )
        {
            return cached;
        }

        let path = get_config_path();
        let config = if let Ok( content ) = std::fs::read_to_string( path )
        {
            crate::system::yaml::from_yaml_str::<AetherConfig>( &content ).unwrap_or_default()
        }
        else
        {
            AetherConfig::default()
        };

        CONFIG_CACHE.with( |c| *c.borrow_mut() = Some( config.clone() ) );
        config
    }
    #[cfg(not(test))]
    {
        let cache = CONFIG_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some( ref cached ) = *cache
        {
            return cached.clone();
        }
        drop( cache );

        let path = get_config_path();
        let config = if let Ok( content ) = std::fs::read_to_string( path )
        {
            crate::system::yaml::from_yaml_str::<AetherConfig>( &content ).unwrap_or_default()
        }
        else
        {
            AetherConfig::default()
        };

        let mut cache = CONFIG_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        *cache = Some( config.clone() );
        config
    }
}

pub fn save_daemon_config( config: &AetherConfig ) -> bool
{
    let path = get_config_path();
    if let Some( parent ) = path.parent()
    {
        let _ = std::fs::create_dir_all( parent );
    }
    let result = if let Ok( serialized ) = crate::system::yaml::to_yaml_string( config )
    {
        std::fs::write( path, serialized ).is_ok()
    }
    else
    {
        false
    };

    // Update the in-process cache
    #[cfg(test)]
    {
        CONFIG_CACHE.with( |c| *c.borrow_mut() = Some( config.clone() ) );
    }
    #[cfg(not(test))]
    {
        let mut cache = CONFIG_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        *cache = Some( config.clone() );
    }
    result
}

pub fn save_daemon_config_raw_to_path( content: &str, path: &std::path::Path ) -> Result<(), String>
{
    let parsed = crate::system::yaml::from_yaml_str::<AetherConfig>( content )
        .map_err( |e| format!( "Invalid daemon YAML configuration: {}", e ) )?;

    if let Some( parent ) = path.parent()
    {
        let _ = std::fs::create_dir_all( parent );
    }

    std::fs::write( path, content )
        .map_err( |e| format!( "Failed to write daemon config to {:?}: {}", path, e ) )?;

    #[cfg(test)]
    {
        CONFIG_CACHE.with( |c| *c.borrow_mut() = Some( parsed ) );
    }
    #[cfg(not(test))]
    {
        let mut cache = CONFIG_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        *cache = Some( parsed );
    }
    Ok(())
}

pub fn save_daemon_config_raw( content: &str ) -> Result<(), String>
{
    let path = get_config_path();
    save_daemon_config_raw_to_path( content, &path )
}

pub fn get_instances_path() -> PathBuf
{
    let config = load_daemon_config();
    let instances_path = PathBuf::from( config.instances_path );
    if instances_path.exists()
    {
        return instances_path;
    }
    
    // Fallback logic
    let fallback = std::env::current_dir().unwrap_or_default().join( "sandbox" ).join( "instances" );
    if fallback.exists()
    {
        return fallback;
    }
    
    // Try parent directory
    if let Some( parent ) = std::env::current_dir().unwrap_or_default().parent()
    {
        let p_fallback = parent.join( "sandbox" ).join( "instances" );
        if p_fallback.exists()
        {
            return p_fallback;
        }
    }
    
    instances_path
}

pub fn get_api_token() -> Option<String> {
    // 1. Check environment variable
    if let Ok(token) = std::env::var("AETHER_API_TOKEN") {
        let trimmed = token.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    // 2. Check loaded daemon config (from /etc/aether/aether.yml)
    let config = load_daemon_config();
    if let Some(token) = config.api_token {
        let trimmed = token.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    // 3. Check /etc/aether/auth.token
    let token_path = std::path::Path::new("/etc/aether/auth.token");
    if let Ok(content) = std::fs::read_to_string(token_path) {
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_caps_cpu_and_memory() {
        let config = AetherConfig::default();
        assert_eq!(config.cpu_limit, Some(1.0));
        assert_eq!(config.memory_limit.as_deref(), Some("512m"));
    }

    #[test]
    fn omitted_limit_keys_use_safe_defaults() {
        let config: AetherConfig = crate::system::yaml::from_yaml_str("runtime: podman\n").unwrap();
        assert_eq!(config.cpu_limit, Some(1.0));
        assert_eq!(config.memory_limit.as_deref(), Some("512m"));
    }

    #[test]
    fn explicit_null_limits_stay_unlimited() {
        let yaml = "cpu_limit: null\nmemory_limit: null\n";
        let config: AetherConfig = crate::system::yaml::from_yaml_str(yaml).unwrap();
        assert_eq!(config.cpu_limit, None);
        assert_eq!(config.memory_limit, None);
        assert!(runtime_limit_args(config.cpu_limit, config.memory_limit.as_deref()).is_empty());
    }

    #[test]
    fn default_limits_emit_runtime_flags() {
        let config = AetherConfig::default();
        let cpu = None.or(config.cpu_limit);
        let memory = None::<String>.or(config.memory_limit);
        let args = runtime_limit_args(cpu, memory.as_deref());
        assert!(args.iter().any(|a| a == "--cpus=1"));
        assert!(args.windows(2).any(|w| w[0] == "-m" && w[1] == "512m"));
    }

    #[test]
    fn save_daemon_config_raw_validates_yaml_and_updates_cache() {
        let tmp_path = std::env::temp_dir().join(format!("aether_cfg_test_{}.yml", std::process::id()));
        // Malformed YAML is rejected before writing to disk
        assert!(save_daemon_config_raw_to_path("runtime: [unclosed\n", &tmp_path).is_err());
        assert!(!tmp_path.exists());

        // Valid YAML writes to disk and refreshes CONFIG_CACHE immediately
        let valid_yaml = "runtime: docker\ndomain: platform.example.org\n";
        save_daemon_config_raw_to_path(valid_yaml, &tmp_path).unwrap();
        let loaded = load_daemon_config();
        assert_eq!(loaded.runtime, "docker");
        assert_eq!(loaded.domain.as_deref(), Some("platform.example.org"));

        // Restore default config in cache
        let _ = std::fs::remove_file(&tmp_path);
        CONFIG_CACHE.with(|c| *c.borrow_mut() = Some(AetherConfig::default()));
    }
}

