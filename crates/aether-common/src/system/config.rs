use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

static CONFIG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static CONFIG_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Serializes process-level daemon config read-modify-validate-write operations.
pub fn with_config_write_lock<T, F: FnOnce() -> T>(f: F) -> T {
    let _guard = CONFIG_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    f()
}

/// Validates daemon configuration fields before persisting.
pub fn validate_daemon_config(cfg: &AetherConfig) -> Result<(), String> {
    let runtime = cfg.runtime.trim().to_ascii_lowercase();
    if runtime != "podman" && runtime != "docker" {
        return Err(format!(
            "Invalid runtime '{}': expected 'podman' or 'docker'",
            cfg.runtime
        ));
    }

    let api_bind = cfg.api_bind.trim();
    if api_bind.is_empty() || api_bind.parse::<std::net::SocketAddr>().is_err() {
        return Err(format!(
            "Invalid api_bind '{}': expected socket address like '127.0.0.1:8585'",
            cfg.api_bind
        ));
    }

    let instances_path = cfg.instances_path.trim();
    let inst_p = Path::new(instances_path);
    if instances_path.is_empty()
        || !inst_p.is_absolute()
        || inst_p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "Invalid instances_path '{}': must be a non-empty absolute path without '..'",
            cfg.instances_path
        ));
    }

    if let Some(cpu) = cfg.cpu_limit
        && (!cpu.is_finite() || cpu <= 0.0)
    {
        return Err(format!(
            "Invalid cpu_limit '{}': must be a finite positive number",
            cpu
        ));
    }

    if let Some(ref mem) = cfg.memory_limit {
        crate::system::policy::parse_memory_mb(mem)?;
    }

    crate::system::ingress::validate_ingress_config(&cfg.ingress)?;

    Ok(())
}

fn redact_opt(secret: &Option<String>) -> Option<&'static str> {
    secret.as_ref().map(|_| "[REDACTED]")
}

fn redact_str(secret: &str) -> &'static str {
    if secret.is_empty() { "" } else { "[REDACTED]" }
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("cookie")
        || lower.contains("key")
}

#[derive(Debug, Clone, PartialEq)]
pub struct VpnSandboxConfig {
    pub interface: String,
    pub allowed_ips: Vec<String>,
}

impl VpnSandboxConfig {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("interface".to_string(), self.interface.to_json());
        map.insert("allowed_ips".to_string(), self.allowed_ips.to_json());
        ConfigValue::Object(map)
    }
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

#[derive(Clone, PartialEq, Eq)]
pub struct NpmRegistryConfig {
    pub url: String,
    pub token: Option<String>,
}

impl fmt::Debug for NpmRegistryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NpmRegistryConfig")
            .field("url", &self.url)
            .field("token", &redact_opt(&self.token))
            .finish()
    }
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

#[derive(Clone, Default, PartialEq, Eq)]
pub struct NpmConfig {
    pub registries: HashMap<String, NpmRegistryConfig>,
    pub organizations: HashMap<String, String>,
    pub registry: Option<String>,
    pub token: Option<String>,
    pub scoped_registries: HashMap<String, String>,
    pub scoped_tokens: HashMap<String, String>,
}

impl fmt::Debug for NpmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_scoped_tokens: BTreeMap<&str, &'static str> = self
            .scoped_tokens
            .iter()
            .map(|(k, v)| (k.as_str(), redact_str(v)))
            .collect();
        f.debug_struct("NpmConfig")
            .field("registries", &self.registries)
            .field("organizations", &self.organizations)
            .field("registry", &self.registry)
            .field("token", &redact_opt(&self.token))
            .field("scoped_registries", &self.scoped_registries)
            .field("scoped_tokens", &redacted_scoped_tokens)
            .finish()
    }
}

impl ToJson for NpmConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("registries".to_string(), self.registries.to_json());
        map.insert("organizations".to_string(), self.organizations.to_json());
        if let Some(ref reg) = self.registry {
            map.insert("registry".to_string(), reg.to_json());
        }
        if let Some(ref tok) = self.token {
            map.insert("token".to_string(), tok.to_json());
        }
        if !self.scoped_registries.is_empty() {
            map.insert(
                "scoped_registries".to_string(),
                self.scoped_registries.to_json(),
            );
        }
        if !self.scoped_tokens.is_empty() {
            map.insert("scoped_tokens".to_string(), self.scoped_tokens.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for NpmConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let scoped_registries = val.get_as_or(
            "scoped_registries",
            val.get_as_or("scopedRegistries", HashMap::new()),
        );
        let scoped_tokens = val.get_as_or(
            "scoped_tokens",
            val.get_as_or("scopedTokens", HashMap::new()),
        );
        Ok(Self {
            registries: val.get_as_or("registries", HashMap::new()),
            organizations: val.get_as_or("organizations", HashMap::new()),
            registry: val.get_as_opt("registry")?,
            token: val.get_as_opt("token")?,
            scoped_registries,
            scoped_tokens,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct S3StorageConfig {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub path_style: bool,
}

impl fmt::Debug for S3StorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StorageConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &redact_str(&self.access_key_id))
            .field("secret_access_key", &redact_str(&self.secret_access_key))
            .field("path_style", &self.path_style)
            .finish()
    }
}

impl ToJson for S3StorageConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "type": "s3",
            "endpoint": self.endpoint,
            "bucket": self.bucket,
            "region": self.region,
            "access_key_id": self.access_key_id,
            "secret_access_key": self.secret_access_key,
            "path_style": self.path_style
        })
    }
}

impl FromJson for S3StorageConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let access_key_id = val
            .get_as_opt::<String>("access_key_id")?
            .or_else(|| val.get_as_opt::<String>("accessKeyId").ok().flatten())
            .or_else(|| val.get_as_opt::<String>("access_key").ok().flatten())
            .or_else(|| val.get_as_opt::<String>("accessKey").ok().flatten())
            .unwrap_or_default();
        let secret_access_key = val
            .get_as_opt::<String>("secret_access_key")?
            .or_else(|| val.get_as_opt::<String>("secretAccessKey").ok().flatten())
            .or_else(|| val.get_as_opt::<String>("secret_key").ok().flatten())
            .or_else(|| val.get_as_opt::<String>("secretKey").ok().flatten())
            .unwrap_or_default();
        let path_style = val
            .get_as_opt::<bool>("path_style")?
            .or_else(|| val.get_as_opt::<bool>("pathStyle").ok().flatten())
            .unwrap_or(true);
        Ok(Self {
            endpoint: val.get_as("endpoint")?,
            bucket: val.get_as("bucket")?,
            region: val.get_as_or("region", "us-east-1".to_string()),
            access_key_id,
            secret_access_key,
            path_style,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HttpStorageConfig {
    pub url: String,
    pub method: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub token: Option<String>,
}

impl fmt::Debug for HttpStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Option<BTreeMap<&str, &str>> = self.headers.as_ref().map(|hdrs| {
            hdrs.iter()
                .map(|(k, v)| {
                    if is_sensitive_header_name(k) {
                        (k.as_str(), "[REDACTED]")
                    } else {
                        (k.as_str(), v.as_str())
                    }
                })
                .collect()
        });
        f.debug_struct("HttpStorageConfig")
            .field("url", &self.url)
            .field("method", &self.method)
            .field("headers", &redacted_headers)
            .field("token", &redact_opt(&self.token))
            .finish()
    }
}

impl ToJson for HttpStorageConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("type".to_string(), "http".to_json());
        map.insert("url".to_string(), self.url.to_json());
        if let Some(ref method) = self.method {
            map.insert("method".to_string(), method.to_json());
        }
        if let Some(ref headers) = self.headers {
            map.insert("headers".to_string(), headers.to_json());
        }
        if let Some(ref token) = self.token {
            map.insert("token".to_string(), token.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for HttpStorageConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            url: val.get_as("url")?,
            method: val.get_as_opt("method")?,
            headers: val.get_as_opt("headers")?,
            token: val.get_as_opt("token")?,
        })
    }
}

/// Retired legacy SFTP target parsed only so callers can emit an explicit,
/// actionable retirement error instead of silently falling back to defaults.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SftpStorageConfig {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub path: Option<String>,
    pub url: Option<String>,
}

impl fmt::Debug for SftpStorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpStorageConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &redact_opt(&self.password))
            .field("path", &self.path)
            .field("url", &self.url)
            .finish()
    }
}

impl ToJson for SftpStorageConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("type".to_string(), "sftp".to_json());
        if let Some(ref host) = self.host {
            map.insert("host".to_string(), host.to_json());
        }
        if let Some(port) = self.port {
            map.insert("port".to_string(), port.to_json());
        }
        if let Some(ref username) = self.username {
            map.insert("username".to_string(), username.to_json());
        }
        if let Some(ref password) = self.password {
            map.insert("password".to_string(), password.to_json());
        }
        if let Some(ref path) = self.path {
            map.insert("path".to_string(), path.to_json());
        }
        if let Some(ref url) = self.url {
            map.insert("url".to_string(), url.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for SftpStorageConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            host: val.get_as_opt("host")?,
            port: val.get_as_opt("port")?,
            username: val.get_as_opt("username")?,
            password: val.get_as_opt("password")?,
            path: val.get_as_opt("path")?,
            url: val.get_as_opt("url")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageTarget {
    S3(S3StorageConfig),
    Http(HttpStorageConfig),
    Sftp(SftpStorageConfig),
}

impl ToJson for StorageTarget {
    fn to_json(&self) -> ConfigValue {
        match self {
            StorageTarget::S3(s3) => s3.to_json(),
            StorageTarget::Http(http) => http.to_json(),
            StorageTarget::Sftp(sftp) => sftp.to_json(),
        }
    }
}

impl FromJson for StorageTarget {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let target_type = val.get_as_or("type", String::new()).to_ascii_lowercase();
        match target_type.as_str() {
            "s3" => S3StorageConfig::from_json(val).map(StorageTarget::S3),
            "http" | "https" => HttpStorageConfig::from_json(val).map(StorageTarget::Http),
            "sftp" => SftpStorageConfig::from_json(val).map(StorageTarget::Sftp),
            "" => {
                if let Some(url) = val.get_as_opt::<String>("url")?
                    && url.trim().to_ascii_lowercase().starts_with("sftp://")
                {
                    return SftpStorageConfig::from_json(val).map(StorageTarget::Sftp);
                }
                Err("Missing storage target 'type' (supported: \"s3\", \"http\")".into())
            }
            other => Err(format!(
                "Unknown storage target type '{}' (supported: \"s3\", \"http\")",
                other
            )
            .into()),
        }
    }
}

pub fn sftp_retirement_error(target_name: &str) -> String {
    format!(
        "Storage upload target '{}' uses 'sftp', which has been retired. Supported upload target types are \"s3\" (S3-compatible object storage) and \"http\" (HTTPS PUT/POST).",
        target_name
    )
}

pub fn reject_sftp_upload_arg(upload_arg: &str) -> Result<(), String> {
    let trimmed = upload_arg.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "sftp" || lower.starts_with("sftp://") {
        return Err(sftp_retirement_error(trimmed));
    }
    Ok(())
}

pub fn validate_storage_target_supported(
    target_name: &str,
    target: &StorageTarget,
) -> Result<(), String> {
    reject_sftp_upload_arg(target_name)?;
    match target {
        StorageTarget::Sftp(_) => Err(sftp_retirement_error(target_name)),
        StorageTarget::Http(http) => {
            if http.url.trim().to_ascii_lowercase().starts_with("sftp://") {
                return Err(sftp_retirement_error(target_name));
            }
            Ok(())
        }
        StorageTarget::S3(s3) => {
            if s3
                .endpoint
                .trim()
                .to_ascii_lowercase()
                .starts_with("sftp://")
            {
                return Err(sftp_retirement_error(target_name));
            }
            Ok(())
        }
    }
}

#[derive(Clone)]
pub struct AetherConfig {
    pub runtime: String,
    pub api_bind: String,
    pub instances_path: String,
    pub cpu_limit: Option<f64>,
    pub memory_limit: Option<String>,
    pub npm: NpmConfig,
    pub storage: HashMap<String, StorageTarget>,
    pub vpn_interface: String,
    pub api_token: Option<String>,
    pub domain: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub task_isolation: Option<String>,
    pub task_templates: HashMap<String, crate::system::tasks::TaskTemplate>,
    pub task_policy: crate::system::policy::TaskPolicy,
    pub ingress: crate::system::ingress::IngressConfig,
}

impl fmt::Debug for AetherConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AetherConfig")
            .field("runtime", &self.runtime)
            .field("api_bind", &self.api_bind)
            .field("instances_path", &self.instances_path)
            .field("cpu_limit", &self.cpu_limit)
            .field("memory_limit", &self.memory_limit)
            .field("npm", &self.npm)
            .field("storage", &self.storage)
            .field("vpn_interface", &self.vpn_interface)
            .field("api_token", &redact_opt(&self.api_token))
            .field("domain", &self.domain)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("task_isolation", &self.task_isolation)
            .field("task_templates_count", &self.task_templates.len())
            .field("task_policy", &self.task_policy)
            .field("ingress", &self.ingress)
            .finish()
    }
}

impl AetherConfig {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("runtime".to_string(), self.runtime.to_json());
        map.insert("api_bind".to_string(), self.api_bind.to_json());
        map.insert("instances_path".to_string(), self.instances_path.to_json());
        map.insert("cpu_limit".to_string(), self.cpu_limit.to_json());
        map.insert("memory_limit".to_string(), self.memory_limit.to_json());
        map.insert("npm".to_string(), self.npm.to_json());
        if !self.storage.is_empty() {
            map.insert("storage".to_string(), self.storage.to_json());
        }
        map.insert("vpn_interface".to_string(), self.vpn_interface.to_json());
        map.insert("api_token".to_string(), self.api_token.to_json());
        map.insert("domain".to_string(), self.domain.to_json());
        if let Some(ref cert) = self.tls_cert {
            map.insert("tls_cert".to_string(), cert.to_json());
        }
        if let Some(ref key) = self.tls_key {
            map.insert("tls_key".to_string(), key.to_json());
        }
        if let Some(ref iso) = self.task_isolation {
            map.insert("task_isolation".to_string(), iso.to_json());
        }
        if !self.task_templates.is_empty() {
            let mut templates = BTreeMap::new();
            for (k, v) in &self.task_templates {
                templates.insert(k.clone(), v.to_yaml_value());
            }
            map.insert("task_templates".to_string(), ConfigValue::Object(templates));
        }
        map.insert("task_policy".to_string(), self.task_policy.to_yaml_value());
        if self.ingress != crate::system::ingress::IngressConfig::default() {
            map.insert("ingress".to_string(), self.ingress.to_yaml_value());
        }
        ConfigValue::Object(map)
    }
}

impl ToJson for AetherConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("runtime".to_string(), self.runtime.to_json());
        map.insert("api_bind".to_string(), self.api_bind.to_json());
        map.insert("instances_path".to_string(), self.instances_path.to_json());
        map.insert("cpu_limit".to_string(), self.cpu_limit.to_json());
        map.insert("memory_limit".to_string(), self.memory_limit.to_json());
        map.insert("npm".to_string(), self.npm.to_json());
        if !self.storage.is_empty() {
            map.insert("storage".to_string(), self.storage.to_json());
        }
        map.insert("vpn_interface".to_string(), self.vpn_interface.to_json());
        map.insert("api_token".to_string(), self.api_token.to_json());
        map.insert("domain".to_string(), self.domain.to_json());
        if let Some(ref cert) = self.tls_cert {
            map.insert("tls_cert".to_string(), cert.to_json());
        }
        if let Some(ref key) = self.tls_key {
            map.insert("tls_key".to_string(), key.to_json());
        }
        if let Some(ref iso) = self.task_isolation {
            map.insert("task_isolation".to_string(), iso.to_json());
        }
        if !self.task_templates.is_empty() {
            map.insert("task_templates".to_string(), self.task_templates.to_json());
        }
        map.insert("task_policy".to_string(), self.task_policy.to_json());
        map.insert("ingress".to_string(), self.ingress.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for AetherConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let def = Self::default();
        Ok(Self {
            runtime: val.get_as_or("runtime", def.runtime),
            api_bind: val.get_as_or("apiBind", val.get_as_or("api_bind", def.api_bind)),
            instances_path: val.get_as_or(
                "instancesPath",
                val.get_as_or("instances_path", def.instances_path),
            ),
            cpu_limit: if val
                .get_flexible("cpu_limit")
                .map(|v| v.is_null())
                .unwrap_or(false)
            {
                None
            } else {
                val.get_as_opt("cpu_limit")?.or(def.cpu_limit)
            },
            memory_limit: if val
                .get_flexible("memory_limit")
                .map(|v| v.is_null())
                .unwrap_or(false)
            {
                None
            } else {
                val.get_as_opt("memory_limit")?.or(def.memory_limit)
            },
            npm: val.get_as_or("npm", def.npm),
            storage: val.get_as_or("storage", def.storage),
            vpn_interface: val.get_as_or(
                "vpnInterface",
                val.get_as_or("vpn_interface", def.vpn_interface),
            ),
            api_token: val
                .get_as_opt("apiToken")?
                .or_else(|| val.get_as_opt("api_token").ok().flatten()),
            domain: val.get_as_opt("domain")?,
            tls_cert: val
                .get_as_opt("tlsCert")?
                .or_else(|| val.get_as_opt("tls_cert").ok().flatten()),
            tls_key: val
                .get_as_opt("tlsKey")?
                .or_else(|| val.get_as_opt("tls_key").ok().flatten()),
            task_isolation: val
                .get_as_opt("taskIsolation")?
                .or_else(|| val.get_as_opt("task_isolation").ok().flatten()),
            task_templates: {
                let mut map: HashMap<String, crate::system::tasks::TaskTemplate> = val
                    .get_as_opt("taskTemplates")?
                    .or_else(|| val.get_as_opt("task_templates").ok().flatten())
                    .unwrap_or_default();
                for (k, v) in map.iter_mut() {
                    if v.name.trim().is_empty() {
                        v.name = k.clone();
                    }
                }
                map
            },
            task_policy: val
                .get_as_opt("taskPolicy")?
                .or_else(|| val.get_as_opt("task_policy").ok().flatten())
                .unwrap_or_default(),
            ingress: val.get_as_opt("ingress")?.unwrap_or(def.ingress),
        })
    }
}

fn default_runtime() -> String {
    "podman".to_string()
}
fn default_api_bind() -> String {
    "127.0.0.1:8585".to_string()
}
fn default_instances_path() -> String {
    "/var/lib/aether/instances".to_string()
}
fn default_cpu_limit() -> Option<f64> {
    Some(1.0)
}
fn default_memory_limit() -> Option<String> {
    Some("512m".to_string())
}

/// Runtime flags for a resolved CPU and memory cap.
/// `None` means that dimension is unlimited and emits no flag.
pub fn runtime_limit_args(cpu: Option<f64>, memory: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(cpu) = cpu {
        args.push(format!("--cpus={}", cpu));
    }
    if let Some(mem) = memory
        && !mem.is_empty()
    {
        args.push("-m".to_string());
        args.push(mem.to_string());
    }
    args
}
fn default_vpn_interface() -> String {
    "wg0".to_string()
}

impl Default for AetherConfig {
    fn default() -> Self {
        AetherConfig {
            runtime: default_runtime(),
            api_bind: default_api_bind(),
            instances_path: default_instances_path(),
            cpu_limit: default_cpu_limit(),
            memory_limit: default_memory_limit(),
            npm: NpmConfig::default(),
            storage: HashMap::new(),
            vpn_interface: default_vpn_interface(),
            api_token: None,
            domain: None,
            tls_cert: None,
            tls_key: None,
            task_isolation: None,
            task_templates: HashMap::new(),
            task_policy: crate::system::policy::TaskPolicy::default(),
            ingress: crate::system::ingress::IngressConfig::default(),
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_CONFIG_PATH: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn set_test_config_path(path: Option<PathBuf>) {
    TEST_CONFIG_PATH.with(|p| *p.borrow_mut() = path);
    CONFIG_CACHE.with(|c| *c.borrow_mut() = None);
}

pub fn get_config_path() -> PathBuf {
    #[cfg(test)]
    if let Some(custom) = TEST_CONFIG_PATH.with(|p| p.borrow().clone()) {
        return custom;
    }
    if let Ok(custom) = std::env::var("AETHER_CONFIG")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    Path::new("/etc/aether/aether.yml").to_path_buf()
}

/// Atomically writes `content` to `path` via a sibling temporary file with `mode`
/// permissions on Unix (applied explicitly so process `umask` cannot alter `mode`).
pub fn write_file_atomic_with_mode(
    path: &Path,
    content: &str,
    mode: u32,
) -> Result<(), std::io::Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("aether.yml");
    let seq = CONFIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", file_name, std::process::id(), seq));

    let write_res = (|| -> Result<(), std::io::Error> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp_path)?;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode))?;
            f
        };
        #[cfg(not(unix))]
        let mut file = {
            let _ = mode;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?
        };

        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);

        std::fs::rename(&tmp_path, path)?;

        #[cfg(unix)]
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Atomically writes `content` to `path` via a sibling temporary file with `0o600`
/// permissions on Unix so secret tokens/keys in `aether.yml` are never world-readable.
pub fn write_secret_config_atomic(path: &Path, content: &str) -> Result<(), std::io::Error> {
    write_file_atomic_with_mode(path, content, 0o600)
}

// In-process cache for daemon config — avoids YAML parse + disk read
// on every call to load_daemon_config() and get_instances_path().
// Tracks file mtime so external edits reload automatically.
#[derive(Clone)]
struct CachedConfig {
    mtime: Option<std::time::SystemTime>,
    config: Arc<AetherConfig>,
}

#[cfg(test)]
thread_local! {
    static CONFIG_CACHE: std::cell::RefCell<Option<CachedConfig>> = const { std::cell::RefCell::new(None) };
}

#[cfg(not(test))]
static CONFIG_CACHE: Mutex<Option<CachedConfig>> = Mutex::new(None);

fn get_cached_config() -> Option<CachedConfig> {
    #[cfg(test)]
    {
        CONFIG_CACHE.with(|c| c.borrow().clone())
    }
    #[cfg(not(test))]
    {
        CONFIG_CACHE.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

fn set_cached_config(entry: CachedConfig) {
    #[cfg(test)]
    {
        CONFIG_CACHE.with(|c| *c.borrow_mut() = Some(entry));
    }
    #[cfg(not(test))]
    {
        let mut cache = CONFIG_CACHE.lock().unwrap_or_else(|p| p.into_inner());
        *cache = Some(entry);
    }
}

fn config_file_mtime(path: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

/// Loads the daemon configuration as a shared `Arc<AetherConfig>`, returning a cached
/// pointer without deep-cloning when `aether.yml`'s modification time has not changed.
pub fn load_daemon_config_arc() -> Arc<AetherConfig> {
    let path = get_config_path();
    let current_mtime = config_file_mtime(&path);

    let existing = get_cached_config();
    if let Some(ref cached) = existing
        && cached.mtime == current_mtime
    {
        return Arc::clone(&cached.config);
    }

    let config = match std::fs::read_to_string(&path) {
        Ok(content) => match crate::system::yaml::from_yaml_str::<AetherConfig>(&content) {
            Ok(parsed) => Arc::new(parsed),
            Err(e) => {
                eprintln!(
                    "[aether] ERROR: failed to parse daemon config {:?}: {}",
                    path, e
                );
                if let Some(prev) = existing {
                    set_cached_config(CachedConfig {
                        mtime: current_mtime,
                        config: Arc::clone(&prev.config),
                    });
                    return prev.config;
                }
                Arc::new(AetherConfig::default())
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Arc::new(AetherConfig::default()),
        Err(e) => {
            eprintln!(
                "[aether] ERROR: failed to read daemon config {:?}: {}",
                path, e
            );
            if let Some(prev) = existing {
                set_cached_config(CachedConfig {
                    mtime: current_mtime,
                    config: Arc::clone(&prev.config),
                });
                return prev.config;
            }
            Arc::new(AetherConfig::default())
        }
    };

    set_cached_config(CachedConfig {
        mtime: current_mtime,
        config: Arc::clone(&config),
    });
    config
}

pub fn load_daemon_config() -> AetherConfig {
    (*load_daemon_config_arc()).clone()
}

pub fn save_daemon_config_to_path(config: &AetherConfig, path: &Path) -> Result<(), String> {
    let serialized = webergency_stack_core::codec::yaml::to_yaml_string(&config.to_yaml_value());
    write_secret_config_atomic(path, &serialized)
        .map_err(|e| format!("Failed to write daemon config to {:?}: {}", path, e))
}

pub fn save_daemon_config(config: &AetherConfig) -> bool {
    let path = get_config_path();
    let result = save_daemon_config_to_path(config, &path).is_ok();
    if result {
        set_cached_config(CachedConfig {
            mtime: config_file_mtime(&path),
            config: Arc::new(config.clone()),
        });
    }
    result
}

pub fn save_daemon_config_raw_to_path(content: &str, path: &Path) -> Result<(), String> {
    let parsed = crate::system::yaml::from_yaml_str::<AetherConfig>(content)
        .map_err(|e| format!("Invalid daemon YAML configuration: {}", e))?;

    write_secret_config_atomic(path, content)
        .map_err(|e| format!("Failed to write daemon config to {:?}: {}", path, e))?;

    if path == get_config_path() {
        let mtime = config_file_mtime(path);
        set_cached_config(CachedConfig {
            mtime,
            config: Arc::new(parsed),
        });
    }
    Ok(())
}

pub fn save_daemon_config_raw(content: &str) -> Result<(), String> {
    let path = get_config_path();
    save_daemon_config_raw_to_path(content, &path)
}

pub fn get_instances_path() -> PathBuf {
    let config = load_daemon_config_arc();
    let instances_path = PathBuf::from(&config.instances_path);
    if instances_path.exists() {
        return instances_path;
    }

    // Fallback logic
    let fallback = std::env::current_dir()
        .unwrap_or_default()
        .join("sandbox")
        .join("instances");
    if fallback.exists() {
        return fallback;
    }

    // Try parent directory
    if let Some(parent) = std::env::current_dir().unwrap_or_default().parent() {
        let p_fallback = parent.join("sandbox").join("instances");
        if p_fallback.exists() {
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

    // 3. Check auth.token derived from config path parent (fallback to /etc/aether/auth.token)
    let config_path = get_config_path();
    let token_path = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("auth.token"))
        .unwrap_or_else(|| PathBuf::from("/etc/aether/auth.token"));
    if let Ok(content) = std::fs::read_to_string(&token_path) {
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
        let tmp_path =
            std::env::temp_dir().join(format!("aether_cfg_test_{}.yml", std::process::id()));
        let alt_path =
            std::env::temp_dir().join(format!("aether_cfg_alt_test_{}.yml", std::process::id()));
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_file(&alt_path);

        set_test_config_path(Some(tmp_path.clone()));

        // Malformed YAML is rejected before writing to disk
        assert!(save_daemon_config_raw_to_path("runtime: [unclosed\n", &tmp_path).is_err());
        assert!(!tmp_path.exists());

        // Valid YAML writes to active config path and refreshes CONFIG_CACHE with its mtime
        let valid_yaml = "runtime: docker\ndomain: platform.example.org\n";
        save_daemon_config_raw_to_path(valid_yaml, &tmp_path).unwrap();
        let loaded = load_daemon_config();
        assert_eq!(loaded.runtime, "docker");
        assert_eq!(loaded.domain.as_deref(), Some("platform.example.org"));
        assert_eq!(
            get_cached_config().and_then(|c| c.mtime),
            config_file_mtime(&tmp_path)
        );

        // Saving to an alternate path must NOT overwrite global CONFIG_CACHE
        let alt_yaml = "runtime: podman\ndomain: alt.example.org\n";
        save_daemon_config_raw_to_path(alt_yaml, &alt_path).unwrap();
        let still_loaded = load_daemon_config();
        assert_eq!(still_loaded.runtime, "docker");
        assert_eq!(
            still_loaded.domain.as_deref(),
            Some("platform.example.org")
        );
        assert_eq!(
            get_cached_config().and_then(|c| c.mtime),
            config_file_mtime(&tmp_path)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&tmp_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Restore default config path and clear cache
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::remove_file(&alt_path);
        set_test_config_path(None);
    }

    #[test]
    fn validate_daemon_config_checks_all_fields() {
        let mut cfg = AetherConfig::default();
        assert!(validate_daemon_config(&cfg).is_ok());

        cfg.runtime = "docker".to_string();
        assert!(validate_daemon_config(&cfg).is_ok());
        cfg.runtime = "lxc".to_string();
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.runtime = "podman".to_string();

        cfg.api_bind = "[::1]:8585".to_string();
        assert!(validate_daemon_config(&cfg).is_ok());
        cfg.api_bind = "not-a-socket".to_string();
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.api_bind = "127.0.0.1:8585".to_string();

        cfg.instances_path = "".to_string();
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.instances_path = "relative/path".to_string();
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.instances_path = "/var/lib/../etc".to_string();
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.instances_path = "/var/lib/aether/instances".to_string();

        cfg.cpu_limit = Some(0.0);
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.cpu_limit = Some(-1.0);
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.cpu_limit = Some(f64::NAN);
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.cpu_limit = Some(f64::INFINITY);
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.cpu_limit = None;
        assert!(validate_daemon_config(&cfg).is_ok());
        cfg.cpu_limit = Some(2.5);

        cfg.memory_limit = Some("0m".to_string());
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.memory_limit = Some("bogus".to_string());
        assert!(validate_daemon_config(&cfg).is_err());
        cfg.memory_limit = None;
        assert!(validate_daemon_config(&cfg).is_ok());
        cfg.memory_limit = Some("1g".to_string());
        assert!(validate_daemon_config(&cfg).is_ok());

        let locked_val = with_config_write_lock(|| 42);
        assert_eq!(locked_val, 42);
    }

    #[test]
    fn save_daemon_config_preserves_storage_targets_and_sets_0600() {
        let tmp_path =
            std::env::temp_dir().join(format!("aether_cfg_roundtrip_{}.yml", std::process::id()));
        let yaml = "\
runtime: podman
api_token: super-secret-api-token
npm:
  registry: https://npm.internal.example
  token: npm-root-secret
  scoped_registries:
    \"@acme\": https://pkg.acme.example
  scoped_tokens:
    \"@acme\": acme-secret-token
storage:
  artifacts-s3:
    type: s3
    endpoint: https://s3.example.com
    bucket: bundles
    region: eu-central-1
    access_key_id: AKIAIOSFODNN7EXAMPLE
    secret_access_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
    path_style: false
  artifacts-http:
    type: http
    url: https://uploads.example.com/bundles
    method: PUT
    token: http-upload-token
    headers:
      Authorization: Bearer hdr-secret
      X-Release-Channel: rc
";
        let parsed: AetherConfig = crate::system::yaml::from_yaml_str(yaml).unwrap();
        assert_eq!(parsed.storage.len(), 2);

        // Debug output must redact every secret
        let dbg = format!("{:?}", parsed);
        assert!(!dbg.contains("super-secret-api-token"));
        assert!(!dbg.contains("npm-root-secret"));
        assert!(!dbg.contains("acme-secret-token"));
        assert!(!dbg.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!dbg.contains("wJalrXUtnFEMI"));
        assert!(!dbg.contains("http-upload-token"));
        assert!(!dbg.contains("hdr-secret"));
        assert!(dbg.contains("[REDACTED]"));

        save_daemon_config_to_path(&parsed, &tmp_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&tmp_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let disk_text = std::fs::read_to_string(&tmp_path).unwrap();
        let reloaded: AetherConfig = crate::system::yaml::from_yaml_str(&disk_text).unwrap();
        assert_eq!(reloaded.storage, parsed.storage);
        assert_eq!(reloaded.npm, parsed.npm);

        match reloaded.storage.get("artifacts-s3").unwrap() {
            StorageTarget::S3(s3) => {
                assert_eq!(s3.bucket, "bundles");
                assert!(!s3.path_style);
            }
            other => panic!("expected s3 target, got {:?}", other),
        }

        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn sftp_targets_and_urls_are_retired_with_actionable_message() {
        let yaml = "\
storage:
  legacy-box:
    type: sftp
    host: files.example.com
    username: deploy
    password: secret-sftp-password
";
        let cfg: AetherConfig = crate::system::yaml::from_yaml_str(yaml).unwrap();
        let dbg = format!("{:?}", cfg);
        assert!(!dbg.contains("secret-sftp-password"));

        let target = cfg.storage.get("legacy-box").unwrap();
        let err = validate_storage_target_supported("legacy-box", target).unwrap_err();
        assert!(err.contains("sftp"));
        assert!(err.contains("retired"));
        assert!(err.contains("\"s3\""));
        assert!(err.contains("\"http\""));

        let url_err =
            reject_sftp_upload_arg("sftp://deploy@files.example.com/bundles").unwrap_err();
        assert!(url_err.contains("retired"));
        assert!(url_err.contains("\"s3\""));
        assert!(url_err.contains("\"http\""));
    }

    #[test]
    fn yaml_save_emits_snake_case_and_json_stays_camel_case() {
        let tmp_path = std::env::temp_dir().join(format!(
            "aether_cfg_snake_yaml_{}.yml",
            std::process::id()
        ));

        let mut cfg = AetherConfig::default();
        cfg.task_isolation = Some("gvisor".to_string());
        cfg.task_policy.auto_install_isolation = false;
        cfg.task_policy.job_worker_concurrency = 12;
        cfg.task_policy.tenant_overrides.insert(
            "acme".to_string(),
            crate::system::policy::TenantTaskQuota {
                max_concurrent_tasks: Some(3),
                allowed_image_prefixes: Some(vec!["ghcr.io/acme/".to_string()]),
                min_isolation: Some("gvisor".to_string()),
                ..Default::default()
            },
        );
        cfg.task_templates.insert(
            "custom-py".to_string(),
            crate::system::tasks::TaskTemplate {
                name: "custom-py".to_string(),
                image: "python:3.12-slim".to_string(),
                allowed_domains: vec!["pypi.org".to_string()],
                allowed_ips: vec!["1.1.1.1".to_string()],
                pids_limit: Some(128),
                read_only_rootfs: Some(true),
                ttl_seconds: Some(600),
                idle_timeout_seconds: Some(120),
                ..Default::default()
            },
        );

        save_daemon_config_to_path(&cfg, &tmp_path).unwrap();
        let yaml_text = std::fs::read_to_string(&tmp_path).unwrap();

        // Pure snake_case keys in YAML (no stray camelCase keys)
        for expected in [
            "auto_install_isolation: false",
            "job_worker_concurrency: 12",
            "allow_host_mounts_for_tenants:",
            "max_concurrent_tasks: 3",
            "allowed_image_prefixes:",
            "min_isolation: gvisor",
            "allowed_domains:",
            "allowed_ips:",
            "pids_limit: 128",
            "read_only_rootfs: true",
            "ttl_seconds: 600",
            "idle_timeout_seconds: 120",
        ] {
            assert!(
                yaml_text.contains(expected),
                "expected '{}' in YAML:\n{}",
                expected,
                yaml_text
            );
        }
        for forbidden in [
            "autoInstallIsolation",
            "jobWorkerConcurrency",
            "allowHostMountsForTenants",
            "maxConcurrentTasks",
            "allowedImagePrefixes",
            "minIsolation",
            "allowedDomains",
            "allowedIPs",
            "pidsLimit",
            "readOnlyRootfs",
            "ttlSeconds",
            "idleTimeoutSeconds",
        ] {
            assert!(
                !yaml_text.contains(forbidden),
                "unexpected camelCase key '{}' in YAML:\n{}",
                forbidden,
                yaml_text
            );
        }

        // VPN config YAML emits allowed_ips (not allowedIPs)
        let vpn = VpnSandboxConfig {
            interface: "wg0".to_string(),
            allowed_ips: vec!["10.0.0.0/24".to_string()],
        };
        let vpn_yaml = webergency_stack_core::codec::yaml::to_yaml_string(&vpn.to_yaml_value());
        assert!(vpn_yaml.contains("allowed_ips:"));
        assert!(!vpn_yaml.contains("allowedIPs"));

        // Reload round-trip preserves new fields & clamping
        let reloaded: AetherConfig = crate::system::yaml::from_yaml_str(&yaml_text).unwrap();
        assert!(!reloaded.task_policy.auto_install_isolation);
        assert_eq!(reloaded.task_policy.job_worker_concurrency, 12);
        assert_eq!(reloaded.task_policy.tenant_overrides, cfg.task_policy.tenant_overrides);
        assert_eq!(
            reloaded.task_templates.get("custom-py"),
            cfg.task_templates.get("custom-py")
        );

        // JSON output stays camelCase for TaskPolicy
        let json = cfg.to_json();
        let tp_json = json.get("task_policy").unwrap();
        assert_eq!(
            tp_json.get("autoInstallIsolation").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(
            tp_json.get("jobWorkerConcurrency").and_then(|v| v.as_u64()),
            Some(12)
        );
        assert!(tp_json.get("auto_install_isolation").is_none());
        assert!(tp_json.get("job_worker_concurrency").is_none());

        // Clamping check (0 -> 1, 999 -> 64) and defaults (true, 4)
        let def_cfg: AetherConfig = crate::system::yaml::from_yaml_str("runtime: podman\n").unwrap();
        assert!(def_cfg.task_policy.auto_install_isolation);
        assert_eq!(def_cfg.task_policy.job_worker_concurrency, 4);

        let low_cfg: AetherConfig = crate::system::yaml::from_yaml_str(
            "task_policy:\n  job_worker_concurrency: 0\n",
        )
        .unwrap();
        assert_eq!(low_cfg.task_policy.job_worker_concurrency, 1);

        let high_cfg: AetherConfig = crate::system::yaml::from_yaml_str(
            "task_policy:\n  job_worker_concurrency: 999\n",
        )
        .unwrap();
        assert_eq!(high_cfg.task_policy.job_worker_concurrency, 64);

        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn aether_config_wires_ingress_roundtrip_and_validation() {
        let def = AetherConfig::default();
        assert!(validate_daemon_config(&def).is_ok());

        // Default ingress is omitted from YAML output
        let def_yaml = webergency_stack_core::codec::yaml::to_yaml_string(&def.to_yaml_value());
        assert!(!def_yaml.contains("\ningress:"));

        // Non-default ingress round-trips via YAML (snake_case) and JSON (camelCase)
        let yaml = "\
runtime: podman
ingress:
  enabled: true
  http_bind: 0.0.0.0:80
  https_bind: 0.0.0.0:443
  cert_mode: acme
  acme_email: ops@example.com
  acme_challenge: dns-01
  acme_dns_provider: hetzner
  acme_dns_api_token: hetzner-secret-token
  preview_domain: preview.example.com
  routes:
    - host: atlas.example.com
      upstream: http://127.0.0.1:7443
      websocket: true
";
        let cfg: AetherConfig = crate::system::yaml::from_yaml_str(yaml).unwrap();
        // Legacy `enabled: true` key in YAML is accepted/ignored since ingress is always on.
        assert_eq!(
            cfg.ingress.cert_mode,
            crate::system::ingress::IngressCertMode::Acme
        );
        assert_eq!(cfg.ingress.routes.len(), 1);
        assert!(validate_daemon_config(&cfg).is_ok());

        let dbg = format!("{:?}", cfg);
        assert!(!dbg.contains("hetzner-secret-token"));
        assert!(dbg.contains("[REDACTED]"));

        let saved_yaml = webergency_stack_core::codec::yaml::to_yaml_string(&cfg.to_yaml_value());
        assert!(saved_yaml.contains("ingress:"));
        assert!(saved_yaml.contains("acme_dns_provider: hetzner"));
        assert!(!saved_yaml.contains("acmeDnsProvider"));

        let reloaded: AetherConfig = crate::system::yaml::from_yaml_str(&saved_yaml).unwrap();
        assert_eq!(reloaded.ingress, cfg.ingress);

        let json_val = cfg.to_json();
        let ing_json = json_val.get("ingress").unwrap();
        assert_eq!(
            ing_json.get("acmeDnsProvider").and_then(|v| v.as_str()),
            Some("hetzner")
        );
        assert_eq!(AetherConfig::from_json(&json_val).unwrap().ingress, cfg.ingress);

        // validate_daemon_config propagates ingress validation errors
        let mut bad = cfg.clone();
        bad.ingress.http_bind = "not-a-socket".to_string();
        assert!(validate_daemon_config(&bad).is_err());

        // invalid ingress field fails deserialization instead of silently defaulting
        let bad_yaml = "ingress:\n  cert_mode: unknown_mode\n";
        assert!(crate::system::yaml::from_yaml_str::<AetherConfig>(bad_yaml).is_err());
    }
}
