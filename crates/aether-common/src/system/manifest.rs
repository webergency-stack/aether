use std::collections::HashMap;
use std::fs;
use std::path::Path;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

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

/// Deterministically select the primary port for a sandbox/instance.
/// Prefers an explicit `health_check_port` (> 0), otherwise picks the lowest valid
/// numeric port (> 0) from `ports`, falling back to `80`.
pub fn select_primary_port(
    ports: &HashMap<String, String>,
    health_check_port: Option<u16>,
) -> u16 {
    if let Some(p) = health_check_port.filter(|&p| p > 0) {
        return p;
    }
    ports
        .keys()
        .filter_map(|k| k.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .min()
        .unwrap_or(80)
}

/// Extract ports map from a container-like object.
///
/// Accepts both:
/// - Object syntax: `ports: { "3001": "app.example.com", "3002": "" }` (null values coerce to `""`)
/// - Array syntax: `ports: [3001, 3002]` or `ports: ["3001", "3002"]` (exposed unbound -> `""`)
pub fn extract_ports_map(container: &ConfigValue) -> HashMap<String, String> {
    let mut ports = HashMap::new();
    match container.get("ports") {
        Some(ConfigValue::Object(ports_obj)) => {
            for (k, v) in ports_obj {
                let val_str = if v.is_null() {
                    String::new()
                } else if let Some(s) = json_value_as_string(v) {
                    s
                } else {
                    continue;
                };
                ports.insert(k.clone(), val_str);
            }
        }
        Some(ConfigValue::Array(ports_arr)) => {
            for item in ports_arr {
                if let Some(port_str) = json_value_as_string(item) {
                    let trimmed = port_str.trim();
                    if !trimmed.is_empty() {
                        ports.insert(trimmed.to_string(), String::new());
                    }
                }
            }
        }
        _ => {}
    }
    ports
}

/// Parse `# @renamed-from <OLD_PORT>` comment directives inside a YAML manifest's `ports:` section.
/// Returns a map of `new_port -> old_port`. Works for both list (`- 3022`) and map (`"3022": ...`) styles.
pub fn extract_port_renames_from_yaml(yaml_content: &str) -> HashMap<String, String> {
    let mut renames = HashMap::new();
    let mut in_ports = false;
    let mut ports_indent = 0usize;
    let mut pending_old: Option<String> = None;

    for line in yaml_content.lines() {
        let indent = line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_ports {
            if let Some(rest) = trimmed.strip_prefix("ports:")
                && (rest.trim().is_empty() || rest.trim().starts_with('#'))
            {
                in_ports = true;
                ports_indent = indent;
                pending_old = None;
            }
            continue;
        }

        if let Some(comment) = trimmed.strip_prefix('#') {
            let ctrim = comment.trim();
            let lower = ctrim.to_ascii_lowercase();
            if let Some(pos) = lower.find("@renamed-from") {
                let rest = ctrim[pos + "@renamed-from".len()..]
                    .trim()
                    .trim_start_matches([':', '='])
                    .trim();
                if let Some(tok) = rest.split_whitespace().next() {
                    let clean = tok.trim_matches(|c| c == '"' || c == '\'');
                    if !clean.is_empty() {
                        pending_old = Some(clean.to_string());
                    }
                }
            }
            continue;
        }

        // Exited the `ports:` block
        if indent <= ports_indent && !trimmed.starts_with('-') {
            in_ports = false;
            pending_old = None;
            continue;
        }

        let new_port_opt = if let Some(item) = trimmed.strip_prefix('-') {
            let val = item.trim().split('#').next().unwrap_or("").trim();
            let clean = val.trim_matches(|c| c == '"' || c == '\'');
            if !clean.is_empty() {
                Some(clean.to_string())
            } else {
                None
            }
        } else if let Some((k, _)) = trimmed.split_once(':') {
            let clean = k.trim().trim_matches(|c| c == '"' || c == '\'');
            if !clean.is_empty() {
                Some(clean.to_string())
            } else {
                None
            }
        } else {
            None
        };

        if let (Some(old_p), Some(new_p)) = (pending_old.take(), new_port_opt)
            && old_p != new_p
        {
            renames.insert(new_p, old_p);
        }
    }

    renames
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
    root.get("container")
        .cloned()
        .unwrap_or_else(|| root.clone())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IngressConfig {
    pub websocket: Option<bool>,
    pub rate_limit: Option<String>,
    pub burst: Option<u32>,
    pub client_max_body_size: Option<String>,
    pub proxy_timeout_seconds: Option<u32>,
    pub drain_timeout_seconds: Option<u32>,
    pub security: Option<crate::system::ingress::IngressSecurityHeaders>,
}

impl ToJson for IngressConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("websocket".to_string(), self.websocket.to_json());
        map.insert("rateLimit".to_string(), self.rate_limit.to_json());
        map.insert("burst".to_string(), self.burst.to_json());
        map.insert(
            "clientMaxBodySize".to_string(),
            self.client_max_body_size.to_json(),
        );
        map.insert(
            "proxyTimeoutSeconds".to_string(),
            self.proxy_timeout_seconds.to_json(),
        );
        map.insert(
            "drainTimeoutSeconds".to_string(),
            self.drain_timeout_seconds.to_json(),
        );
        if let Some(ref security) = self.security {
            map.insert("security".to_string(), security.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let security_val = val
            .get("security")
            .or_else(|| val.get("securityHeaders"))
            .or_else(|| val.get("security_headers"));
        let security = match security_val {
            Some(ConfigValue::Null) | None => None,
            Some(sv) => Some(crate::system::ingress::IngressSecurityHeaders::from_json(sv)?),
        };
        Ok(Self {
            websocket: val.get_as_opt("websocket")?,
            rate_limit: val.get_as_opt("rateLimit")?,
            burst: val.get_as_opt("burst")?,
            client_max_body_size: val.get_as_opt("clientMaxBodySize")?,
            proxy_timeout_seconds: val.get_as_opt("proxyTimeoutSeconds")?,
            drain_timeout_seconds: val.get_as_opt("drainTimeoutSeconds")?,
            security,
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

        let burst = obj.get("burst").and_then(|v| v.as_u64()).map(|v| v as u32);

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

        let security = obj
            .get("security")
            .or_else(|| obj.get("securityHeaders"))
            .or_else(|| obj.get("security_headers"))
            .filter(|v| !matches!(v, ConfigValue::Null))
            .and_then(|v| crate::system::ingress::IngressSecurityHeaders::from_json(v).ok());

        if websocket.is_some()
            || rate_limit.is_some()
            || burst.is_some()
            || client_max_body_size.is_some()
            || proxy_timeout_seconds.is_some()
            || drain_timeout_seconds.is_some()
            || security.is_some()
        {
            return Some(IngressConfig {
                websocket,
                rate_limit,
                burst,
                client_max_body_size,
                proxy_timeout_seconds,
                drain_timeout_seconds,
                security,
            });
        }
    }
    None
}

fn default_replica_mode() -> String {
    "pod".to_string()
}

fn default_port_step() -> u16 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicaHashSpec {
    ClientIp,
    Header(String),
    Cookie(String),
}

fn is_valid_http_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Parses a sticky routing spec into `ReplicaHashSpec`.
/// - `""`, `"none"`, `"round_robin"`, `"round-robin"`, `"rr"` -> `Ok(None)`
/// - `"ip"`, `"client_ip"`, `"client-ip"`, `"ip_hash"`, `"ip-hash"` -> `Ok(Some(ClientIp))`
/// - `"header:<NAME>"` -> `Ok(Some(Header(name_lowercase)))`
/// - `"cookie:<NAME>"` -> `Ok(Some(Cookie(name)))`
pub fn parse_replica_hash_spec(raw: &str) -> Result<Option<ReplicaHashSpec>, String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "" | "none" | "round_robin" | "round-robin" | "rr" => return Ok(None),
        "ip" | "client_ip" | "client-ip" | "ip_hash" | "ip-hash" => {
            return Ok(Some(ReplicaHashSpec::ClientIp));
        }
        _ => {}
    }
    if let Some(rest) = trimmed
        .strip_prefix("header:")
        .or_else(|| trimmed.strip_prefix("HEADER:"))
        .or_else(|| {
            if lower.starts_with("header:") {
                Some(&trimmed[7..])
            } else {
                None
            }
        })
    {
        let name = rest.trim();
        if !is_valid_http_token(name) {
            return Err(format!(
                "Invalid sticky header name '{}': expected HTTP token (e.g. 'header:X-Tenant-Id')",
                name
            ));
        }
        return Ok(Some(ReplicaHashSpec::Header(name.to_ascii_lowercase())));
    }
    if let Some(rest) = if lower.starts_with("cookie:") {
        Some(&trimmed[7..])
    } else {
        None
    } {
        let name = rest.trim();
        if !is_valid_http_token(name) {
            return Err(format!(
                "Invalid sticky cookie name '{}': expected valid cookie token (e.g. 'cookie:session_id')",
                name
            ));
        }
        return Ok(Some(ReplicaHashSpec::Cookie(name.to_string())));
    }
    Err(format!(
        "Invalid sticky hash spec '{}': expected 'none', 'ip', 'header:<NAME>', or 'cookie:<NAME>'",
        trimmed
    ))
}

/// Canonicalizes a sticky routing spec string for storage in `instances.json` / `config.json`.
/// Preserves the caller's header name casing (matching in ingress is case-insensitive).
pub fn normalize_replica_hash_spec(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    match parse_replica_hash_spec(trimmed)? {
        None => Ok(None),
        Some(ReplicaHashSpec::ClientIp) => Ok(Some("ip".to_string())),
        Some(ReplicaHashSpec::Header(_)) => {
            let name = trimmed[7..].trim();
            Ok(Some(format!("header:{}", name)))
        }
        Some(ReplicaHashSpec::Cookie(c)) => Ok(Some(format!("cookie:{}", c))),
    }
}

/// Validates that stepping exposed ports for `count` workers in `mode: "process"` does not
/// overflow `u16` or collide across multiple exposed ports.
pub fn validate_process_mode_ports(
    ports: &HashMap<String, String>,
    count: u32,
    port_step: u16,
) -> Result<(), String> {
    if count <= 1 {
        return Ok(());
    }
    let eff_step = if port_step == 0 { 1u32 } else { port_step as u32 };
    let mut base_ports: Vec<u16> = ports
        .keys()
        .filter_map(|k| k.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .collect();
    base_ports.sort_unstable();
    base_ports.dedup();

    let mut used: HashMap<u16, (u16, u32)> = HashMap::new();
    for base in base_ports {
        for idx in 0..count {
            let candidate = base as u32 + idx * eff_step;
            if candidate > 65535 {
                return Err(format!(
                    "Port overflow in process mode: base port {} with count {} and portStep {} exceeds 65535. Use '--mode pod' or lower portStep.",
                    base, count, eff_step
                ));
            }
            let p = candidate as u16;
            if let Some((other_base, other_idx)) = used.insert(p, (base, idx)) {
                return Err(format!(
                    "Port collision in process mode: port {} is claimed by both base {} (worker #{}) and base {} (worker #{}). Use '--mode pod' (isolated network namespaces) or increase port spacing / portStep.",
                    p, other_base, other_idx, base, idx
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicasConfig {
    pub count: u32,
    pub mode: String,
    pub port_step: u16,
    pub hash: Option<String>,
    pub strategy: Option<String>,
    pub max_surge: Option<u32>,
}

impl ToJson for ReplicasConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "count": self.count,
            "mode": self.mode,
            "portStep": self.port_step,
            "hash": self.hash,
            "strategy": self.strategy,
            "maxSurge": self.max_surge
        })
    }
}

impl FromJson for ReplicasConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let max_surge = val
            .get_as_opt::<u32>("maxSurge")?
            .or(val.get_as_opt::<u32>("max_surge")?);
        Ok(Self {
            count: val.get_or_default("count"),
            mode: val.get_as_or("mode", default_replica_mode()),
            port_step: val.get_as_or("portStep", default_port_step()),
            hash: val.get_as_opt("hash")?,
            strategy: val.get_as_opt("strategy")?,
            max_surge,
        })
    }
}

pub fn extract_replicas_config(container: &ConfigValue) -> Option<ReplicasConfig> {
    let rep_val = container
        .get("replicas")
        .or_else(|| container.get("replica"))?;

    if let Some(n) = rep_val.as_u64() {
        return Some(ReplicasConfig {
            count: n as u32,
            mode: default_replica_mode(),
            port_step: default_port_step(),
            hash: None,
            strategy: None,
            max_surge: None,
        });
    }

    if let Some(obj) = rep_val.as_object() {
        let count = obj
            .get("count")
            .or_else(|| obj.get("num"))
            .or_else(|| obj.get("replicas"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .unwrap_or(1);

        let mode = obj
            .get("mode")
            .and_then(|v| v.as_str())
            .map(|s| s.to_lowercase())
            .unwrap_or_else(default_replica_mode);

        let port_step = obj
            .get("portStep")
            .or_else(|| obj.get("port_step"))
            .or_else(|| obj.get("portIncrement"))
            .or_else(|| obj.get("port_increment"))
            .or_else(|| obj.get("step"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u16)
            .unwrap_or_else(default_port_step);

        let sticky_header = obj
            .get("stickyHeader")
            .or_else(|| obj.get("sticky_header"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let sticky_cookie = obj
            .get("stickyCookie")
            .or_else(|| obj.get("sticky_cookie"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let hash = if let Some(h) = sticky_header {
            normalize_replica_hash_spec(&format!("header:{}", h)).ok().flatten()
        } else if let Some(c) = sticky_cookie {
            normalize_replica_hash_spec(&format!("cookie:{}", c)).ok().flatten()
        } else {
            obj.get("hash")
                .or_else(|| obj.get("routing"))
                .or_else(|| obj.get("loadBalancing"))
                .or_else(|| obj.get("load_balancing"))
                .and_then(|v| v.as_str())
                .and_then(|s| normalize_replica_hash_spec(s).ok().flatten())
        };

        let strategy = obj
            .get("strategy")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s == "blue-green" || s == "rolling");

        let max_surge = obj
            .get("maxSurge")
            .or_else(|| obj.get("max_surge"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .filter(|&v| (1..=32).contains(&v));

        return Some(ReplicasConfig {
            count,
            mode,
            port_step,
            hash,
            strategy,
            max_surge,
        });
    }

    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticRouteConfig {
    pub path: String,
    pub dir: String,
    pub immutable: bool,
    pub spa: bool,
}

impl ToJson for StaticRouteConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "path": self.path,
            "dir": self.dir,
            "immutable": self.immutable,
            "spa": self.spa
        })
    }
}

impl FromJson for StaticRouteConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            path: val.get_as_or("path", "/".to_string()),
            dir: val.get_as("dir")?,
            immutable: val.get_as_or("immutable", false),
            spa: val.get_as_or("spa", false),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticConfig {
    pub mode: String,
    pub domain: Option<String>,
    pub spa: bool,
    pub routes: Vec<StaticRouteConfig>,
}

impl ToJson for StaticConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "mode": self.mode,
            "domain": self.domain,
            "spa": self.spa,
            "routes": self.routes
        })
    }
}

impl FromJson for StaticConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            mode: val.get_as_or("mode", "hybrid".to_string()),
            domain: val.get_as_opt("domain")?,
            spa: val.get_as_or("spa", false),
            routes: val.get_as_or("routes", Vec::new()),
        })
    }
}

/// Validates and normalizes a URL mount path for host-served static routes.
/// Must start with `/`, contain no `..`, whitespace, control chars, or Nginx metacharacters.
pub fn validate_static_url_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(format!(
            "Invalid static route path '{}': must start with '/'",
            path
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, ';' | '{' | '}' | '"' | '\'' | '\\' | '?' | '#')
    }) {
        return Err(format!(
            "Invalid static route path '{}': contains disallowed characters",
            path
        ));
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "Invalid static route path '{}': must not contain '..'",
            path
        ));
    }
    if trimmed.contains("//") {
        return Err(format!(
            "Invalid static route path '{}': must not contain '//'",
            path
        ));
    }
    if trimmed == "/" {
        return Ok("/".to_string());
    }
    let normalized = trimmed.trim_end_matches('/');
    if normalized.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(normalized.to_string())
    }
}

/// Validates and normalizes a relative static asset directory path inside a project or image.
/// Strips leading `./`. Rejects absolute paths, `..`, and disallowed characters.
pub fn validate_static_dir(dir: &str) -> Result<String, String> {
    let mut trimmed = dir.trim();
    while let Some(stripped) = trimmed.strip_prefix("./") {
        trimmed = stripped;
    }
    let trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(format!(
            "Invalid static directory '{}': must not be empty",
            dir
        ));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('-') {
        return Err(format!(
            "Invalid static directory '{}': must be a relative path",
            dir
        ));
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "Invalid static directory '{}': must not contain '..'",
            dir
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-'))
    {
        return Err(format!(
            "Invalid static directory '{}': contains disallowed characters",
            dir
        ));
    }
    Ok(trimmed.to_string())
}

pub fn extract_static_config(container: &ConfigValue) -> Option<StaticConfig> {
    let runtime_lower = container
        .get("runtime")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    let is_static_runtime = matches!(runtime_lower.as_deref(), Some("static") | Some("web"));

    let top_spa = container
        .get("spa")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut domain = container
        .get("domain")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let web_build_dir = container
        .get("webBuildDir")
        .or_else(|| container.get("web_build_dir"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let static_val = container
        .get("static")
        .or_else(|| container.get("staticRoutes"))
        .or_else(|| container.get("static_routes"))
        .or_else(|| container.get("staticAssets"))
        .or_else(|| container.get("static_assets"));

    let mut routes = Vec::new();
    let mut spa = top_spa;

    if let Some(sv) = static_val {
        if let Some(dir_str) = sv.as_str() {
            let dir = validate_static_dir(dir_str).ok()?;
            routes.push(StaticRouteConfig {
                path: "/".to_string(),
                dir,
                immutable: false,
                spa,
            });
        } else if let Some(arr) = sv.as_array() {
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let raw_path = obj
                    .get("path")
                    .or_else(|| obj.get("url"))
                    .or_else(|| obj.get("prefix"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("/");
                let Some(raw_dir) = obj
                    .get("dir")
                    .or_else(|| obj.get("folder"))
                    .or_else(|| obj.get("root"))
                    .and_then(|v| v.as_str())
                else {
                    continue;
                };
                let path = validate_static_url_path(raw_path).ok()?;
                let dir = validate_static_dir(raw_dir).ok()?;
                let immutable = obj
                    .get("immutable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let route_spa = obj
                    .get("spa")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(if path == "/" { top_spa } else { false });
                if route_spa {
                    spa = true;
                }
                routes.push(StaticRouteConfig {
                    path,
                    dir,
                    immutable,
                    spa: route_spa,
                });
            }
        } else if let Some(obj) = sv.as_object() {
            let has_path_keys = obj.keys().any(|k| k.starts_with('/'));
            if has_path_keys {
                for (raw_path, val) in obj {
                    if !raw_path.starts_with('/') {
                        continue;
                    }
                    let path = validate_static_url_path(raw_path).ok()?;
                    let Some(raw_dir) = val.as_str() else {
                        continue;
                    };
                    let dir = validate_static_dir(raw_dir).ok()?;
                    routes.push(StaticRouteConfig {
                        path: path.clone(),
                        dir,
                        immutable: false,
                        spa: if path == "/" { top_spa } else { false },
                    });
                }
            } else {
                if let Some(d) = obj
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    domain = Some(d);
                }
                let obj_spa = obj
                    .get("spa")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(top_spa);
                spa = obj_spa;
                let immutable = obj
                    .get("immutable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if let Some(raw_dir) = obj
                    .get("dir")
                    .or_else(|| obj.get("folder"))
                    .or_else(|| obj.get("root"))
                    .and_then(|v| v.as_str())
                {
                    let dir = validate_static_dir(raw_dir).ok()?;
                    let raw_path = obj
                        .get("path")
                        .and_then(|v| v.as_str())
                        .unwrap_or("/");
                    let path = validate_static_url_path(raw_path).ok()?;
                    routes.push(StaticRouteConfig {
                        path,
                        dir,
                        immutable,
                        spa: obj_spa,
                    });
                }
            }
        }
    }

    if is_static_runtime && routes.is_empty() {
        let dir = validate_static_dir(web_build_dir.as_deref().unwrap_or("dist")).ok()?;
        routes.push(StaticRouteConfig {
            path: "/".to_string(),
            dir,
            immutable: false,
            spa,
        });
    }

    if routes.is_empty() {
        return None;
    }

    let ports = extract_ports_map(container);
    let has_explicit_container_runtime = runtime_lower
        .as_deref()
        .map(|r| !matches!(r, "static" | "web" | ""))
        .unwrap_or(false);
    let has_image = container
        .get("image")
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_command = container
        .get("command")
        .or_else(|| container.get("entrypoint"))
        .map(|v| match v {
            ConfigValue::String(s) => !s.trim().is_empty(),
            ConfigValue::Array(a) => !a.is_empty(),
            _ => false,
        })
        .unwrap_or(false);
    let has_backend_ports = ports
        .keys()
        .any(|k| k != "80" && !k.eq_ignore_ascii_case("static"));

    let mode = if is_static_runtime
        || (!has_explicit_container_runtime && !has_image && !has_command && !has_backend_ports)
    {
        "static".to_string()
    } else {
        "hybrid".to_string()
    };

    if domain.is_none() && mode == "static" && ports.len() == 1 {
        if let Some(d) = ports.values().next() {
            let trimmed = d.trim();
            if !trimmed.is_empty() {
                domain = Some(trimmed.to_string());
            }
        }
    }

    Some(StaticConfig {
        mode,
        domain,
        spa,
        routes,
    })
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
    pub static_config: Option<StaticConfig>,
    pub isolation: Option<String>,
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
    if let Some(limits_obj) = container
        .get("limits")
        .or_else(|| container.get("resources"))
    {
        let cpu = limits_obj.get("cpu").and_then(|v| v.as_f64());
        let memory = limits_obj.get("memory").and_then(json_value_as_string);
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

        let port = obj.get("port").and_then(|p| p.as_u64()).map(|p| p as u16);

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
        static_config: extract_static_config(container),
        isolation: container
            .get("isolation")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty()),
    }
}

/// Load pod manifest fields from aether.yaml / aether.yml / package.json in `dir`.
pub fn load_pod_manifest(dir: &Path) -> Result<Option<PodManifestFields>, String> {
    let yaml_yaml = dir.join("aether.yaml");
    let yaml_yml = dir.join("aether.yml");
    let pkg_path = dir.join("package.json");

    if yaml_yaml.exists() || yaml_yml.exists() {
        let ypath = if yaml_yaml.exists() {
            yaml_yaml
        } else {
            yaml_yml
        };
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
        assert_eq!(
            ports.get("8080").map(|s| s.as_str()),
            Some("api.example.com")
        );
        assert_eq!(ports.get("443").map(|s| s.as_str()), Some("8443"));
    }

    #[test]
    fn test_load_pod_manifest_yaml() {
        let dir = std::env::temp_dir().join(format!("aether-manifest-test-{}", std::process::id()));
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
        assert!(ing.security.is_none());

        let with_sec = webergency_stack_core::json!({
            "ingress": {
                "security_headers": {
                    "x_frame_options": "SAMEORIGIN",
                    "csrf_protection": true,
                    "auto_csp": true
                }
            }
        });
        let ing_sec = extract_ingress_config(&with_sec).expect("ingress security should parse");
        let sec = ing_sec.security.expect("security headers should be present");
        assert_eq!(sec.x_frame_options.as_deref(), Some("SAMEORIGIN"));
        assert!(sec.csrf_protection);
        assert!(sec.auto_csp);

        // FromJson accepts security, securityHeaders, and security_headers
        for key in ["security", "securityHeaders", "security_headers"] {
            let val = webergency_stack_core::json!({
                key: { "xFrameOptions": "DENY" }
            });
            let parsed = IngressConfig::from_json(&val).unwrap();
            assert_eq!(
                parsed.security.as_ref().and_then(|s| s.x_frame_options.as_deref()),
                Some("DENY")
            );
        }
    }

    #[test]
    fn test_extract_replicas_config_shorthand() {
        let container = webergency_stack_core::json!({
            "replicas": 3
        });

        let rep = extract_replicas_config(&container).expect("replicas should be parsed");
        assert_eq!(rep.count, 3);
        assert_eq!(rep.mode, "pod");
        assert_eq!(rep.port_step, 1);
        assert_eq!(rep.hash, None);
    }

    #[test]
    fn test_extract_replicas_config_full() {
        let container = webergency_stack_core::json!({
            "replicas": {
                "count": 4,
                "mode": "process",
                "portStep": 2,
                "hash": "header:X-User-Id"
            }
        });

        let rep = extract_replicas_config(&container).expect("replicas should be parsed");
        assert_eq!(rep.count, 4);
        assert_eq!(rep.mode, "process");
        assert_eq!(rep.port_step, 2);
        assert_eq!(rep.hash.as_deref(), Some("header:X-User-Id"));
    }

    #[test]
    fn test_extract_static_config_pure_static_shorthand() {
        let container = webergency_stack_core::json!({
            "name": "landing",
            "domain": "https://site.example.com",
            "static": "./dist",
            "spa": true
        });
        let sc = extract_static_config(&container).expect("static config should parse");
        assert_eq!(sc.mode, "static");
        assert_eq!(sc.domain.as_deref(), Some("https://site.example.com"));
        assert!(sc.spa);
        assert_eq!(sc.routes.len(), 1);
        assert_eq!(sc.routes[0].path, "/");
        assert_eq!(sc.routes[0].dir, "dist");
        assert!(sc.routes[0].spa);
    }

    #[test]
    fn test_extract_static_config_runtime_static_web_build_dir() {
        let container = webergency_stack_core::json!({
            "runtime": "static",
            "webBuildDir": "build/client",
            "ports": { "80": "https://docs.example.com" }
        });
        let sc = extract_static_config(&container).expect("static config should parse");
        assert_eq!(sc.mode, "static");
        assert_eq!(sc.domain.as_deref(), Some("https://docs.example.com"));
        assert_eq!(sc.routes[0].dir, "build/client");
    }

    #[test]
    fn test_extract_static_config_hybrid_array_and_map() {
        let hybrid_arr = webergency_stack_core::json!({
            "runtime": "node",
            "ports": { "3000": "https://app.example.com" },
            "static": [
                { "path": "/_nuxt/", "dir": "./.output/public/_nuxt", "immutable": true },
                { "path": "/", "dir": ".output/public" }
            ]
        });
        let sc = extract_static_config(&hybrid_arr).expect("hybrid config should parse");
        assert_eq!(sc.mode, "hybrid");
        assert_eq!(sc.routes.len(), 2);
        assert_eq!(sc.routes[0].path, "/_nuxt");
        assert_eq!(sc.routes[0].dir, ".output/public/_nuxt");
        assert!(sc.routes[0].immutable);
        assert_eq!(sc.routes[1].path, "/");

        let hybrid_map = webergency_stack_core::json!({
            "runtime": "bun",
            "ports": { "3000": "app.example.com" },
            "static": {
                "/_nuxt": ".output/public/_nuxt",
                "/": ".output/public"
            }
        });
        let sc2 = extract_static_config(&hybrid_map).expect("hybrid map config should parse");
        assert_eq!(sc2.mode, "hybrid");
        assert_eq!(sc2.routes.len(), 2);
    }

    #[test]
    fn test_validate_static_paths_reject_traversal_and_metachars() {
        assert!(validate_static_url_path("/_nuxt").is_ok());
        assert_eq!(validate_static_url_path("/assets/").unwrap(), "/assets");
        assert!(validate_static_url_path("assets").is_err());
        assert!(validate_static_url_path("/a/../b").is_err());
        assert!(validate_static_url_path("/bad;path").is_err());

        assert_eq!(validate_static_dir("./.output/public/").unwrap(), ".output/public");
        assert!(validate_static_dir("/etc/passwd").is_err());
        assert!(validate_static_dir("../dist").is_err());
        assert!(validate_static_dir("dist;rm").is_err());
    }

    #[test]
    fn test_extract_pod_manifest_isolation() {
        let val = webergency_stack_core::json!({
            "image": "node:22-alpine",
            "isolation": "KRUN",
            "ports": { "3000": "app.example.com" }
        });
        let fields = fields_from_container(&val);
        assert_eq!(fields.isolation.as_deref(), Some("krun"));
    }

    #[test]
    fn test_extract_ports_array_mixed_object_and_renames() {
        let arr_val = webergency_stack_core::json!({
            "ports": [3002, "3012"]
        });
        let arr_ports = extract_ports_map(&arr_val);
        assert_eq!(arr_ports.get("3002").map(String::as_str), Some(""));
        assert_eq!(arr_ports.get("3012").map(String::as_str), Some(""));

        let mixed_val = webergency_stack_core::json!({
            "ports": {
                "3002": "app2.staging.ramp.global",
                "3012": null,
                "3022": ""
            }
        });
        let mixed_ports = extract_ports_map(&mixed_val);
        assert_eq!(
            mixed_ports.get("3002").map(String::as_str),
            Some("app2.staging.ramp.global")
        );
        assert_eq!(mixed_ports.get("3012").map(String::as_str), Some(""));
        assert_eq!(mixed_ports.get("3022").map(String::as_str), Some(""));

        let yaml_list = r#"
name: app2
container:
  runtime: node
  ports:
    - 3002
    # @renamed-from 3012
    - 3022
    - 3032
"#;
        let list_renames = extract_port_renames_from_yaml(yaml_list);
        assert_eq!(list_renames.get("3022").map(String::as_str), Some("3012"));
        assert_eq!(list_renames.len(), 1);

        let yaml_map = r#"
container:
  ports:
    "3002": app2.staging.ramp.global
    # @renamed-from 3012
    "3022": ""
  healthCheck:
    path: /
"#;
        let map_renames = extract_port_renames_from_yaml(yaml_map);
        assert_eq!(map_renames.get("3022").map(String::as_str), Some("3012"));
        assert_eq!(map_renames.len(), 1);
    }

    #[test]
    fn test_select_primary_port_deterministic() {
        let mut ports = HashMap::new();
        ports.insert("3032".to_string(), String::new());
        ports.insert("3002".to_string(), "app".to_string());
        ports.insert("3022".to_string(), "admin".to_string());

        assert_eq!(select_primary_port(&ports, Some(3022)), 3022);
        assert_eq!(select_primary_port(&ports, None), 3002);
        assert_eq!(select_primary_port(&ports, Some(0)), 3002);

        let mut invalid = HashMap::new();
        invalid.insert("abc".to_string(), "x".to_string());
        invalid.insert("0".to_string(), "y".to_string());
        assert_eq!(select_primary_port(&invalid, None), 80);
        assert_eq!(select_primary_port(&HashMap::new(), None), 80);
    }

    #[test]
    fn test_replica_hash_spec_and_process_port_validation() {
        assert_eq!(parse_replica_hash_spec("none").unwrap(), None);
        assert_eq!(parse_replica_hash_spec("round-robin").unwrap(), None);
        assert_eq!(
            parse_replica_hash_spec("ip_hash").unwrap(),
            Some(ReplicaHashSpec::ClientIp)
        );
        assert_eq!(
            parse_replica_hash_spec("header:X-Tenant-Id").unwrap(),
            Some(ReplicaHashSpec::Header("x-tenant-id".to_string()))
        );
        assert_eq!(
            parse_replica_hash_spec("cookie:aether_sticky").unwrap(),
            Some(ReplicaHashSpec::Cookie("aether_sticky".to_string()))
        );
        assert!(parse_replica_hash_spec("header:bad header").is_err());
        assert!(parse_replica_hash_spec("cookie:bad;val").is_err());
        assert!(parse_replica_hash_spec("unknown:foo").is_err());

        let rep_hdr = webergency_stack_core::json!({
            "replicas": {
                "count": 3,
                "mode": "pod",
                "stickyHeader": "X-Tenant-Id",
                "strategy": "rolling",
                "maxSurge": 2
            }
        });
        let cfg = extract_replicas_config(&rep_hdr).unwrap();
        assert_eq!(cfg.hash.as_deref(), Some("header:X-Tenant-Id"));
        assert_eq!(cfg.strategy.as_deref(), Some("rolling"));
        assert_eq!(cfg.max_surge, Some(2));

        let rep_ck = webergency_stack_core::json!({
            "replicas": {
                "count": 2,
                "sticky_cookie": "sid"
            }
        });
        assert_eq!(
            extract_replicas_config(&rep_ck).unwrap().hash.as_deref(),
            Some("cookie:sid")
        );

        let overlap = HashMap::from([
            ("3002".to_string(), "a.local".to_string()),
            ("3003".to_string(), "b.local".to_string()),
        ]);
        assert!(validate_process_mode_ports(&overlap, 3, 1).is_err());
        assert!(validate_process_mode_ports(&overlap, 1, 1).is_ok());

        let ok_spaced = HashMap::from([
            ("3002".to_string(), "a.local".to_string()),
            ("3012".to_string(), "b.local".to_string()),
        ]);
        assert!(validate_process_mode_ports(&ok_spaced, 3, 1).is_ok());

        let overflow = HashMap::from([("65534".to_string(), "a.local".to_string())]);
        assert!(validate_process_mode_ports(&overflow, 3, 1).is_err());
    }
}
