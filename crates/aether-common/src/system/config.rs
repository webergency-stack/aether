use webergency_stack_core::codec::{ConfigValue, ToJson, FromJson};
use std::path::PathBuf;
#[cfg(not(test))]
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq)]
pub struct VpnSandboxConfig {
    pub interface: String,
    pub allowed_ips: Vec<String>,
}

impl ToJson for VpnSandboxConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "interface": self.interface,
            "allowedIPs": self.allowed_ips
        })
    }
}

impl FromJson for VpnSandboxConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            interface: val.get_as("interface")?,
            allowed_ips: val.get_as_or("allowedIPs", val.get_as_or("allowed_ips", Vec::new())),
        })
    }
}

#[derive(Debug, Clone)]
pub struct NpmRegistryConfig
{
    pub url: String,
    pub token: Option<String>,
}

impl ToJson for NpmRegistryConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "url": self.url,
            "token": self.token
        })
    }
}

impl FromJson for NpmRegistryConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            url: val.get_as("url")?,
            token: val.get_as_opt("token")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct NpmConfig
{
    pub registries: std::collections::HashMap<String, NpmRegistryConfig>,
    pub organizations: std::collections::HashMap<String, String>,
}

impl ToJson for NpmConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "registries": self.registries,
            "organizations": self.organizations
        })
    }
}

impl FromJson for NpmConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            registries: val.get_as_or("registries", std::collections::HashMap::new()),
            organizations: val.get_as_or("organizations", std::collections::HashMap::new()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct AetherConfig
{
    pub runtime: String,
    pub api_bind: String,
    pub instances_path: String,
    pub cpu_limit: Option<f64>,
    pub memory_limit: Option<String>,
    pub npm: NpmConfig,
    pub vpn_interface: String,
    pub api_token: Option<String>,
    pub domain: Option<String>,
}

impl ToJson for AetherConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "runtime": self.runtime,
            "api_bind": self.api_bind,
            "instances_path": self.instances_path,
            "cpu_limit": self.cpu_limit,
            "memory_limit": self.memory_limit,
            "npm": self.npm,
            "vpn_interface": self.vpn_interface,
            "api_token": self.api_token,
            "domain": self.domain
        })
    }
}

impl FromJson for AetherConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let def = Self::default();
        Ok(Self {
            runtime: val.get_as_or("runtime", def.runtime),
            api_bind: val.get_as_or("apiBind", val.get_as_or("api_bind", def.api_bind)),
            instances_path: val.get_as_or("instancesPath", val.get_as_or("instances_path", def.instances_path)),
            cpu_limit: if val.get_flexible("cpu_limit").map(|v| v.is_null()).unwrap_or(false) {
                None
            } else {
                val.get_as_opt("cpu_limit")?.or(def.cpu_limit)
            },
            memory_limit: if val.get_flexible("memory_limit").map(|v| v.is_null()).unwrap_or(false) {
                None
            } else {
                val.get_as_opt("memory_limit")?.or(def.memory_limit)
            },
            npm: val.get_as_or("npm", def.npm),
            vpn_interface: val.get_as_or("vpnInterface", val.get_as_or("vpn_interface", def.vpn_interface)),
            api_token: val.get_as_opt("apiToken")?.or_else(|| val.get_as_opt("api_token").ok().flatten()),
            domain: val.get_as_opt("domain")?,
        })
    }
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
    if let Some(mem) = memory
        && !mem.is_empty() {
            args.push("-m".to_string());
            args.push(mem.to_string());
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
    if let Ok( custom ) = std::env::var( "AETHER_CONFIG" )
        && !custom.trim().is_empty()
    {
        return std::path::PathBuf::from( custom );
    }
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

