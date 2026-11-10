use std::collections::HashMap;
use std::fs;
use std::path::Path;
use webergency_stack_core::codec::{ConfigValue, ToJson, FromJson};

fn default_health_interval() -> u32 {
    5
}
fn default_health_timeout() -> u32 {
    2
}
fn default_health_status() -> u16 {
    200
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckConfig {
    pub path: String,
    pub port: Option<u16>,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
    pub expected_status: u16,
}

impl ToJson for HealthCheckConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "path": self.path,
            "port": self.port,
            "intervalSeconds": self.interval_seconds,
            "timeoutSeconds": self.timeout_seconds,
            "expectedStatus": self.expected_status
        })
    }
}

impl FromJson for HealthCheckConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            path: val.get_as_or("path", "/healthz".to_string()),
            port: val.get_as_opt("port")?,
            interval_seconds: val.get_as_or("intervalSeconds", default_health_interval()),
            timeout_seconds: val.get_as_or("timeoutSeconds", default_health_timeout()),
            expected_status: val.get_as_or("expectedStatus", default_health_status()),
        })
    }
}

/// Coerce a JSON/YAML value to a string (strings or numbers).
pub fn json_value_as_string(v: &ConfigValue) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    if let Some(n) = v.as_i64() {
        return Some(n.to_string());
    }
    if let Some(n) = v.as_u64() {
        return Some(n.to_string());
    }
    if let Some(n) = v.as_f64() {
        if n.fract() == 0.0 {
            return Some((n as i64).to_string());
        }
        return Some(n.to_string());
    }
    None
}

/// Extract ports map from a container-like object, accepting string or numeric values.
pub fn extract_ports_map(container: &ConfigValue) -> HashMap<String, String> {
    let mut ports = HashMap::new();
    if let Some(ports_obj) = container.get("ports").and_then(|p| p.as_object()) {
        for (k, v) in ports_obj {
            if let Some(val_str) = json_value_as_string(v) {
                ports.insert(k.clone(), val_str);
            }
        }
    }
    ports
}

/// Extract allowed domains from a container-like object.
pub fn extract_domains_list(container: &ConfigValue) -> Vec<String> {
    let mut domains = Vec::new();
    if let Some(domains_arr) = container
        .get("allowedDomains")
        .or_else(|| container.get("domains"))
        .and_then(|d| d.as_array())
    {
        for d in domains_arr {
            if let Some(d_str) = d.as_str() {
                domains.push(d_str.to_string());
            }
        }
    }
    domains
}

/// Resolve the container config object from a root manifest value.
/// Prefers nested `container` when present; otherwise uses top-level fields.
pub fn container_section(root: &ConfigValue) -> ConfigValue {
    root.get("container").cloned().unwrap_or_else(|| root.clone())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IngressConfig {
    pub websocket: Option<bool>,
    pub rate_limit: Option<String>,
    pub burst: Option<u32>,
    pub client_max_body_size: Option<String>,
    pub proxy_timeout_seconds: Option<u32>,
    pub drain_timeout_seconds: Option<u32>,
}

impl ToJson for IngressConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "websocket": self.websocket,
            "rateLimit": self.rate_limit,
            "burst": self.burst,
            "clientMaxBodySize": self.client_max_body_size,
            "proxyTimeoutSeconds": self.proxy_timeout_seconds,
            "drainTimeoutSeconds": self.drain_timeout_seconds
        })
    }
}

impl FromJson for IngressConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            websocket: val.get_as_opt("websocket")?,
            rate_limit: val.get_as_opt("rateLimit")?,
            burst: val.get_as_opt("burst")?,
            client_max_body_size: val.get_as_opt("clientMaxBodySize")?,
            proxy_timeout_seconds: val.get_as_opt("proxyTimeoutSeconds")?,
            drain_timeout_seconds: val.get_as_opt("drainTimeoutSeconds")?,
        })
    }
}

pub fn extract_ingress_config(container: &ConfigValue) -> Option<IngressConfig> {
    let ing_obj = container
        .get("ingress")
        .or_else(|| container.get("routing"))?;

    if let Some(obj) = ing_obj.as_object() {
        let websocket = obj
            .get("websocket")
            .or_else(|| obj.get("ws"))
            .and_then(|v| v.as_bool());

        let rate_limit = obj
            .get("rateLimit")
            .or_else(|| obj.get("rate_limit"))
            .or_else(|| obj.get("rate"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let burst = obj
            .get("burst")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        let client_max_body_size = obj
            .get("clientMaxBodySize")
            .or_else(|| obj.get("client_max_body_size"))
            .or_else(|| obj.get("maxBodySize"))
            .or_else(|| obj.get("max_body_size"))
            .and_then(json_value_as_string);

        let proxy_timeout_seconds = obj
            .get("proxyTimeoutSeconds")
            .or_else(|| obj.get("proxy_timeout_seconds"))
            .or_else(|| obj.get("timeoutSeconds"))
            .or_else(|| obj.get("timeout"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        let drain_timeout_seconds = obj
            .get("drainTimeoutSeconds")
            .or_else(|| obj.get("drain_timeout_seconds"))
            .or_else(|| obj.get("drainTimeout"))
            .or_else(|| obj.get("drain_timeout"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        if websocket.is_some()
            || rate_limit.is_some()
            || burst.is_some()
            || client_max_body_size.is_some()
            || proxy_timeout_seconds.is_some()
            || drain_timeout_seconds.is_some()
        {
            return Some(IngressConfig {
                websocket,
                rate_limit,
                burst,
                client_max_body_size,
                proxy_timeout_seconds,
                drain_timeout_seconds,
            });
        }
    }
    None
}

fn default_replica_mode() -> String
{
    "pod".to_string()
}

fn default_port_step() -> u16
{
    1
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicasConfig
{
    pub count: u32,
    pub mode: String,
    pub port_step: u16,
    pub hash: Option<String>,
}

impl ToJson for ReplicasConfig
{
    fn to_json(&self) -> ConfigValue
    {
        webergency_stack_core::json!({
            "count": self.count,
            "mode": self.mode,
            "portStep": self.port_step,
            "hash": self.hash
        })
    }
}

impl FromJson for ReplicasConfig
{
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        Ok(Self {
            count: val.get_or_default("count"),
            mode: val.get_as_or("mode", default_replica_mode()),
            port_step: val.get_as_or("portStep", default_port_step()),
            hash: val.get_as_opt("hash")?,
        })
    }
}

pub fn extract_replicas_config( container: &ConfigValue ) -> Option<ReplicasConfig>
{
    let rep_val = container.get( "replicas" ).or_else( || container.get( "replica" ) )?;

    if let Some( n ) = rep_val.as_u64()
    {
        return Some( ReplicasConfig
        {
            count: n as u32,
            mode: default_replica_mode(),
            port_step: default_port_step(),
            hash: None,
        });
    }

    if let Some( obj ) = rep_val.as_object()
    {
        let count = obj.get( "count" )
            .or_else( || obj.get( "num" ) )
            .or_else( || obj.get( "replicas" ) )
            .and_then( |v| v.as_u64() )
            .map( |v| v as u32 )
            .unwrap_or( 1 );

        let mode = obj.get( "mode" )
            .and_then( |v| v.as_str() )
            .map( |s| s.to_lowercase() )
            .unwrap_or_else( default_replica_mode );

        let port_step = obj.get( "portStep" )
            .or_else( || obj.get( "port_step" ) )
            .or_else( || obj.get( "portIncrement" ) )
            .or_else( || obj.get( "port_increment" ) )
            .or_else( || obj.get( "step" ) )
            .and_then( |v| v.as_u64() )
            .map( |v| v as u16 )
            .unwrap_or_else( default_port_step );

        let hash = obj.get( "hash" )
            .or_else( || obj.get( "routing" ) )
            .or_else( || obj.get( "loadBalancing" ) )
            .or_else( || obj.get( "load_balancing" ) )
            .and_then( |v| v.as_str() )
            .map( |s| s.to_string() );

        return Some( ReplicasConfig
        {
            count,
            mode,
            port_step,
            hash,
        });
    }

    None
}

#[derive(Debug, Clone, Default)]
pub struct PodManifestFields {
    pub ports: HashMap<String, String>,
    pub domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub runtime: Option<String>,
    pub image: Option<String>,
    pub limits_cpu: Option<f64>,
    pub limits_memory: Option<String>,
    pub health_check: Option<HealthCheckConfig>,
    pub restart_policy: Option<String>,
    pub ingress: Option<IngressConfig>,
    pub replicas: Option<ReplicasConfig>,
}

fn extract_ips_list(container: &ConfigValue) -> Vec<String> {
    let mut ips = Vec::new();
    if let Some(arr) = container
        .get("allowedIPs")
        .or_else(|| container.get("ips"))
        .and_then(|d| d.as_array())
    {
        for ip in arr {
            if let Some(s) = ip.as_str() {
                ips.push(s.to_string());
            }
        }
    }
    ips
}

fn extract_limits(container: &ConfigValue) -> (Option<f64>, Option<String>) {
    if let Some(limits_obj) = container.get("limits").or_else(|| container.get("resources")) {
        let cpu = limits_obj.get("cpu").and_then(|v| v.as_f64());
        let memory = limits_obj
            .get("memory")
            .and_then(json_value_as_string);
        (cpu, memory)
    } else {
        (None, None)
    }
}

pub fn extract_health_check(container: &ConfigValue) -> Option<HealthCheckConfig> {
    let hc_obj = container
        .get("healthCheck")
        .or_else(|| container.get("health_check"))
        .or_else(|| container.get("healthcheck"))?;

    if let Some(path_str) = hc_obj.as_str() {
        return Some(HealthCheckConfig {
            path: path_str.to_string(),
            port: None,
            interval_seconds: default_health_interval(),
            timeout_seconds: default_health_timeout(),
            expected_status: default_health_status(),
        });
    }

    if let Some(obj) = hc_obj.as_object() {
        let path = obj
            .get("path")
            .and_then(|p| p.as_str())
            .unwrap_or("/healthz")
            .to_string();

        let port = obj
            .get("port")
            .and_then(|p| p.as_u64())
            .map(|p| p as u16);

        let interval_seconds = obj
            .get("intervalSeconds")
            .or_else(|| obj.get("interval_seconds"))
            .or_else(|| obj.get("interval"))
            .and_then(|i| i.as_u64())
            .map(|i| i as u32)
            .unwrap_or_else(default_health_interval);

        let timeout_seconds = obj
            .get("timeoutSeconds")
            .or_else(|| obj.get("timeout_seconds"))
            .or_else(|| obj.get("timeout"))
            .and_then(|t| t.as_u64())
            .map(|t| t as u32)
            .unwrap_or_else(default_health_timeout);

        let expected_status = obj
            .get("expectedStatus")
            .or_else(|| obj.get("expected_status"))
            .or_else(|| obj.get("status"))
            .and_then(|s| s.as_u64())
            .map(|s| s as u16)
            .unwrap_or_else(default_health_status);

        return Some(HealthCheckConfig {
            path,
            port,
            interval_seconds,
            timeout_seconds,
            expected_status,
        });
    }

    None
}

pub fn extract_restart_policy(container: &ConfigValue) -> Option<String> {
    container
        .get("restartPolicy")
        .or_else(|| container.get("restart_policy"))
        .or_else(|| container.get("restart"))
        .and_then(|r| r.as_str())
        .map(|s| s.to_lowercase())
}

fn fields_from_container(container: &ConfigValue) -> PodManifestFields {
    let (limits_cpu, limits_memory) = extract_limits(container);
    PodManifestFields {
        ports: extract_ports_map(container),
        domains: extract_domains_list(container),
        allowed_ips: extract_ips_list(container),
        runtime: container
            .get("runtime")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        image: container
            .get("image")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        limits_cpu,
        limits_memory,
        health_check: extract_health_check(container),
        restart_policy: extract_restart_policy(container),
        ingress: extract_ingress_config(container),
        replicas: extract_replicas_config(container),
    }
}

/// Load pod manifest fields from aether.yaml / aether.yml / package.json in `dir`.
pub fn load_pod_manifest(dir: &Path) -> Result<Option<PodManifestFields>, String> {
    let yaml_yaml = dir.join("aether.yaml");
    let yaml_yml = dir.join("aether.yml");
    let pkg_path = dir.join("package.json");

    if yaml_yaml.exists() || yaml_yml.exists() {
        let ypath = if yaml_yaml.exists() { yaml_yaml } else { yaml_yml };
        let content = fs::read_to_string(&ypath)
            .map_err(|e| format!("Error reading {}: {}", ypath.display(), e))?;
        let yaml_val: ConfigValue = crate::system::yaml::from_yaml_str(&content)
            .map_err(|e| format!("Error parsing {}: {}", ypath.display(), e))?;
        let container = container_section(&yaml_val);
        return Ok(Some(fields_from_container(&container)));
    }

    if pkg_path.exists() {
        let content = fs::read_to_string(&pkg_path)
            .map_err(|e| format!("Error reading {}: {}", pkg_path.display(), e))?;
        let pkg_json: ConfigValue = webergency_stack_core::codec::json::from_str(&content)
            .map_err(|e| format!("Error parsing {}: {}", pkg_path.display(), e))?;
        if let Some(container) = pkg_json.get("container") {
            return Ok(Some(fields_from_container(container)));
        }
        return Ok(None);
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_json_value_as_string() {
        assert_eq!(
            json_value_as_string(&webergency_stack_core::json!("8080")),
            Some("8080".to_string())
        );
        assert_eq!(
            json_value_as_string(&webergency_stack_core::json!(8080)),
            Some("8080".to_string())
        );
        assert_eq!(
            json_value_as_string(&webergency_stack_core::json!(true)),
            None
        );
    }

    #[test]
    fn test_extract_ports_numeric() {
        let container = webergency_stack_core::json!({
            "ports": { "8080": "api.example.com", "443": 8443 }
        });
        let ports = extract_ports_map(&container);
        assert_eq!(ports.get("8080").map(|s| s.as_str()), Some("api.example.com"));
        assert_eq!(ports.get("443").map(|s| s.as_str()), Some("8443"));
    }

    #[test]
    fn test_load_pod_manifest_yaml() {
        let dir = std::env::temp_dir().join(format!(
            "aether-manifest-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("aether.yaml");
        let mut f = fs::File::create(&yaml_path).unwrap();
        writeln!(
            f,
            "id: demo\nruntime: node\nallowedDomains:\n  - google.com\nports:\n  \"8080\": api.example.com\n"
        )
        .unwrap();

        let fields = load_pod_manifest(&dir).unwrap().unwrap();
        assert_eq!(fields.runtime.as_deref(), Some("node"));
        assert_eq!(fields.domains, vec!["google.com".to_string()]);
        assert_eq!(
            fields.ports.get("8080").map(|s| s.as_str()),
            Some("api.example.com")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_extract_health_check_and_restart_policy() {
        let container = webergency_stack_core::json!({
            "restart": "on-failure",
            "healthCheck": {
                "path": "/api/health",
                "port": 3000,
                "intervalSeconds": 10,
                "timeoutSeconds": 3,
                "expectedStatus": 200
            }
        });

        let restart = extract_restart_policy(&container);
        assert_eq!(restart.as_deref(), Some("on-failure"));

        let hc = extract_health_check(&container).expect("healthCheck should be parsed");
        assert_eq!(hc.path, "/api/health");
        assert_eq!(hc.port, Some(3000));
        assert_eq!(hc.interval_seconds, 10);
        assert_eq!(hc.timeout_seconds, 3);
        assert_eq!(hc.expected_status, 200);
    }

    #[test]
    fn test_extract_health_check_string_shorthand() {
        let container = webergency_stack_core::json!({
            "healthCheck": "/healthz"
        });

        let hc = extract_health_check(&container).expect("healthCheck shorthand should be parsed");
        assert_eq!(hc.path, "/healthz");
        assert_eq!(hc.port, None);
        assert_eq!(hc.interval_seconds, 5);
        assert_eq!(hc.timeout_seconds, 2);
        assert_eq!(hc.expected_status, 200);
    }

    #[test]
    fn test_extract_ingress_config() {
        let container = webergency_stack_core::json!({
            "ingress": {
                "websocket": true,
                "rateLimit": "50r/s",
                "burst": 25,
                "clientMaxBodySize": "100m",
                "proxyTimeoutSeconds": 60,
                "drainTimeoutSeconds": 15
            }
        });

        let ing = extract_ingress_config(&container).expect("ingress should be parsed");
        assert_eq!(ing.websocket, Some(true));
        assert_eq!(ing.rate_limit.as_deref(), Some("50r/s"));
        assert_eq!(ing.burst, Some(25));
        assert_eq!(ing.client_max_body_size.as_deref(), Some("100m"));
        assert_eq!(ing.proxy_timeout_seconds, Some(60));
        assert_eq!(ing.drain_timeout_seconds, Some(15));
    }

    #[test]
    fn test_extract_replicas_config_shorthand()
    {
        let container = webergency_stack_core::json!({
            "replicas": 3
        });

        let rep = extract_replicas_config( &container ).expect( "replicas should be parsed" );
        assert_eq!( rep.count, 3 );
        assert_eq!( rep.mode, "pod" );
        assert_eq!( rep.port_step, 1 );
        assert_eq!( rep.hash, None );
    }

    #[test]
    fn test_extract_replicas_config_full()
    {
        let container = webergency_stack_core::json!({
            "replicas": {
                "count": 4,
                "mode": "process",
                "portStep": 2,
                "hash": "header:X-User-Id"
            }
        });

        let rep = extract_replicas_config( &container ).expect( "replicas should be parsed" );
        assert_eq!( rep.count, 4 );
        assert_eq!( rep.mode, "process" );
        assert_eq!( rep.port_step, 2 );
        assert_eq!( rep.hash.as_deref(), Some( "header:X-User-Id" ) );
    }
}

