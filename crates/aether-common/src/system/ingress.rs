use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Component, Path};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::error::CodecError;

pub const DEFAULT_INGRESS_HTTP_BIND: &str = "0.0.0.0:80";
pub const DEFAULT_INGRESS_HTTPS_BIND: &str = "0.0.0.0:443";
#[cfg(target_os = "linux")]
pub const DEFAULT_INGRESS_CONTROL_SOCKET: &str = "/run/aether/ingress.sock";
#[cfg(not(target_os = "linux"))]
pub const DEFAULT_INGRESS_CONTROL_SOCKET: &str = "/tmp/aether-ingress.sock";
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS: u64 = 3_000;
pub const DEFAULT_UPSTREAM_RETRY_ATTEMPTS: u32 = 3;
pub const DEFAULT_UPSTREAM_RETRY_BACKOFF_MS: u64 = 50;
pub const DEFAULT_UPSTREAM_HOLD_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_UPSTREAM_MAX_HELD_REQUESTS: usize = 512;
pub const DEFAULT_ACME_DIRECTORY_URL: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const DEFAULT_ACME_CHALLENGE: &str = "http-01";
pub const DEFAULT_CERT_STORAGE_DIR: &str = "/var/lib/aether/certs";
pub const DEFAULT_OWN_CA_COMMON_NAME: &str = "Aether Internal Root CA";
pub const DEFAULT_HSTS_MAX_AGE: u64 = 31_536_000;

fn redact_debug_opt(secret: &Option<String>) -> Option<&'static str> {
    secret.as_ref().map(|_| "[REDACTED]")
}

fn dual_get_opt<T: FromJson>(
    val: &ConfigValue,
    camel: &str,
    snake: &str,
) -> Result<Option<T>, CodecError> {
    if let Some(v) = val.get_as_opt::<T>(camel)? {
        return Ok(Some(v));
    }
    if camel != snake {
        return val.get_as_opt::<T>(snake);
    }
    Ok(None)
}

fn dual_get_or<T: FromJson>(
    val: &ConfigValue,
    camel: &str,
    snake: &str,
    default: T,
) -> Result<T, CodecError> {
    Ok(dual_get_opt(val, camel, snake)?.unwrap_or(default))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IngressCertMode {
    #[default]
    Auto,
    Acme,
    Custom,
    SelfCa,
}

impl IngressCertMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            IngressCertMode::Auto => "auto",
            IngressCertMode::Acme => "acme",
            IngressCertMode::Custom => "custom",
            IngressCertMode::SelfCa => "self_ca",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(IngressCertMode::Auto),
            "acme" => Ok(IngressCertMode::Acme),
            "custom" => Ok(IngressCertMode::Custom),
            "self_ca" | "self-ca" | "selfca" => Ok(IngressCertMode::SelfCa),
            other => Err(format!(
                "Invalid ingress cert_mode '{}': expected 'auto', 'acme', 'custom', or 'self_ca'",
                other
            )),
        }
    }
}

impl ToJson for IngressCertMode {
    fn to_json(&self) -> ConfigValue {
        ConfigValue::String(self.as_str().to_string())
    }
}

impl FromJson for IngressCertMode {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let s = String::from_json(val)?;
        Self::parse(&s).map_err(CodecError::from)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomCertEntry {
    pub domain: String,
    pub cert_path: String,
    pub key_path: String,
}

impl CustomCertEntry {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("domain".to_string(), self.domain.to_json());
        map.insert("cert_path".to_string(), self.cert_path.to_json());
        map.insert("key_path".to_string(), self.key_path.to_json());
        ConfigValue::Object(map)
    }
}

impl ToJson for CustomCertEntry {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("domain".to_string(), self.domain.to_json());
        map.insert("certPath".to_string(), self.cert_path.to_json());
        map.insert("keyPath".to_string(), self.key_path.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for CustomCertEntry {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let domain = val.get_as::<String>("domain")?;
        let cert_path = dual_get_opt::<String>(val, "certPath", "cert_path")?
            .ok_or_else(|| CodecError::from("Missing custom cert field 'cert_path'"))?;
        let key_path = dual_get_opt::<String>(val, "keyPath", "key_path")?
            .ok_or_else(|| CodecError::from("Missing custom cert field 'key_path'"))?;
        Ok(Self {
            domain,
            cert_path,
            key_path,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressRoute {
    pub host: String,
    pub upstream: Option<String>,
    pub tls_passthrough: bool,
    pub tls_insecure_skip_verify: bool,
    pub static_root: Option<String>,
    pub static_prefix: Option<String>,
    pub cert_mode: Option<IngressCertMode>,
    pub websocket: bool,
    pub max_body_bytes: Option<usize>,
    pub rate_limit_rps: Option<u32>,
    pub preserve_host: bool,
    pub security: Option<IngressSecurityHeaders>,
}

impl Default for IngressRoute {
    fn default() -> Self {
        Self {
            host: String::new(),
            upstream: None,
            tls_passthrough: false,
            tls_insecure_skip_verify: false,
            static_root: None,
            static_prefix: None,
            cert_mode: None,
            websocket: true,
            max_body_bytes: None,
            rate_limit_rps: None,
            preserve_host: true,
            security: None,
        }
    }
}

impl IngressRoute {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("host".to_string(), self.host.to_json());
        if let Some(ref upstream) = self.upstream {
            map.insert("upstream".to_string(), upstream.to_json());
        }
        map.insert("tls_passthrough".to_string(), self.tls_passthrough.to_json());
        map.insert(
            "tls_insecure_skip_verify".to_string(),
            self.tls_insecure_skip_verify.to_json(),
        );
        if let Some(ref static_root) = self.static_root {
            map.insert("static_root".to_string(), static_root.to_json());
        }
        if let Some(ref static_prefix) = self.static_prefix {
            map.insert("static_prefix".to_string(), static_prefix.to_json());
        }
        if let Some(cert_mode) = self.cert_mode {
            map.insert("cert_mode".to_string(), cert_mode.to_json());
        }
        map.insert("websocket".to_string(), self.websocket.to_json());
        if let Some(max_body_bytes) = self.max_body_bytes {
            map.insert("max_body_bytes".to_string(), max_body_bytes.to_json());
        }
        if let Some(rate_limit_rps) = self.rate_limit_rps {
            map.insert("rate_limit_rps".to_string(), rate_limit_rps.to_json());
        }
        map.insert("preserve_host".to_string(), self.preserve_host.to_json());
        if let Some(ref security) = self.security {
            map.insert("security".to_string(), security.to_yaml_value());
        }
        ConfigValue::Object(map)
    }
}

impl ToJson for IngressRoute {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("host".to_string(), self.host.to_json());
        if let Some(ref upstream) = self.upstream {
            map.insert("upstream".to_string(), upstream.to_json());
        }
        map.insert("tlsPassthrough".to_string(), self.tls_passthrough.to_json());
        map.insert(
            "tlsInsecureSkipVerify".to_string(),
            self.tls_insecure_skip_verify.to_json(),
        );
        if let Some(ref static_root) = self.static_root {
            map.insert("staticRoot".to_string(), static_root.to_json());
        }
        if let Some(ref static_prefix) = self.static_prefix {
            map.insert("staticPrefix".to_string(), static_prefix.to_json());
        }
        if let Some(cert_mode) = self.cert_mode {
            map.insert("certMode".to_string(), cert_mode.to_json());
        }
        map.insert("websocket".to_string(), self.websocket.to_json());
        if let Some(max_body_bytes) = self.max_body_bytes {
            map.insert("maxBodyBytes".to_string(), max_body_bytes.to_json());
        }
        if let Some(rate_limit_rps) = self.rate_limit_rps {
            map.insert("rateLimitRps".to_string(), rate_limit_rps.to_json());
        }
        map.insert("preserveHost".to_string(), self.preserve_host.to_json());
        if let Some(ref security) = self.security {
            map.insert("security".to_string(), security.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressRoute {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let def = Self::default();
        Ok(Self {
            host: val.get_as::<String>("host")?,
            upstream: val.get_as_opt("upstream")?,
            tls_passthrough: dual_get_or(
                val,
                "tlsPassthrough",
                "tls_passthrough",
                def.tls_passthrough,
            )?,
            tls_insecure_skip_verify: dual_get_or(
                val,
                "tlsInsecureSkipVerify",
                "tls_insecure_skip_verify",
                def.tls_insecure_skip_verify,
            )?,
            static_root: dual_get_opt(val, "staticRoot", "static_root")?,
            static_prefix: dual_get_opt(val, "staticPrefix", "static_prefix")?,
            cert_mode: dual_get_opt(val, "certMode", "cert_mode")?,
            websocket: dual_get_or(val, "websocket", "websocket", def.websocket)?,
            max_body_bytes: dual_get_opt(val, "maxBodyBytes", "max_body_bytes")?,
            rate_limit_rps: dual_get_opt(val, "rateLimitRps", "rate_limit_rps")?,
            preserve_host: dual_get_or(val, "preserveHost", "preserve_host", def.preserve_host)?,
            security: val.get_as_opt("security")?,
        })
    }
}

pub const DEFAULT_X_CONTENT_TYPE_OPTIONS: &str = "nosniff";
pub const DEFAULT_REFERRER_POLICY: &str = "strict-origin-when-cross-origin";
pub const DEFAULT_PERMISSIONS_POLICY: &str = "geolocation=(), microphone=(), camera=(), payment=()";
pub const DEFAULT_CACHE_CONTROL_IMMUTABLE: &str = "public, max-age=31536000, immutable";
pub const DEFAULT_CACHE_CONTROL_HTML: &str = "no-cache, must-revalidate";
pub const DEFAULT_CACHE_CONTROL_DEFAULT: &str = "public, max-age=3600";
pub const DEFAULT_COMPRESSION_MIN_BYTES: usize = 1024;
pub const DEFAULT_COMPRESSION_MAX_BYTES: usize = 10 * 1024 * 1024;
pub const DEFAULT_STATIC_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_STATIC_CACHE_MAX_FILE_BYTES: usize = 256 * 1024;
pub const DEFAULT_STATIC_CACHE_MIN_HITS: u32 = 2;
pub const DEFAULT_TLS_SESSION_CACHE_TTL_SECS: u64 = 600;
pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 4096;

fn dual_get_nullable_default(
    val: &ConfigValue,
    camel: &str,
    snake: &str,
    default: Option<String>,
) -> Result<Option<String>, CodecError> {
    let raw = val
        .get(camel)
        .or_else(|| if camel != snake { val.get(snake) } else { None });
    match raw {
        None => Ok(default),
        Some(ConfigValue::Null) => Ok(None),
        Some(other) => String::from_json(other).map(Some),
    }
}

fn has_dual_key(val: &ConfigValue, camel: &str, snake: &str) -> bool {
    val.get(camel).is_some() || (camel != snake && val.get(snake).is_some())
}

/// Optional per-directive overrides for auto-generated Content-Security-Policy headers.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CspDirectives {
    pub default_src: Option<Vec<String>>,
    pub connect_src: Option<Vec<String>>,
    pub font_src: Option<Vec<String>>,
    pub img_src: Option<Vec<String>>,
    pub media_src: Option<Vec<String>>,
    pub worker_src: Option<Vec<String>>,
    pub frame_src: Option<Vec<String>>,
    pub script_src: Option<Vec<String>>,
    pub style_src: Option<Vec<String>>,
    pub object_src: Option<Vec<String>>,
    pub base_uri: Option<Vec<String>>,
    pub form_action: Option<Vec<String>>,
    pub frame_ancestors: Option<Vec<String>>,
}

impl CspDirectives {
    pub fn is_empty(&self) -> bool {
        self.default_src.is_none()
            && self.connect_src.is_none()
            && self.font_src.is_none()
            && self.img_src.is_none()
            && self.media_src.is_none()
            && self.worker_src.is_none()
            && self.frame_src.is_none()
            && self.script_src.is_none()
            && self.style_src.is_none()
            && self.object_src.is_none()
            && self.base_uri.is_none()
            && self.form_action.is_none()
            && self.frame_ancestors.is_none()
    }

    pub fn merge_override(&self, ov: &CspDirectives) -> CspDirectives {
        CspDirectives {
            default_src: ov.default_src.clone().or_else(|| self.default_src.clone()),
            connect_src: ov.connect_src.clone().or_else(|| self.connect_src.clone()),
            font_src: ov.font_src.clone().or_else(|| self.font_src.clone()),
            img_src: ov.img_src.clone().or_else(|| self.img_src.clone()),
            media_src: ov.media_src.clone().or_else(|| self.media_src.clone()),
            worker_src: ov.worker_src.clone().or_else(|| self.worker_src.clone()),
            frame_src: ov.frame_src.clone().or_else(|| self.frame_src.clone()),
            script_src: ov.script_src.clone().or_else(|| self.script_src.clone()),
            style_src: ov.style_src.clone().or_else(|| self.style_src.clone()),
            object_src: ov.object_src.clone().or_else(|| self.object_src.clone()),
            base_uri: ov.base_uri.clone().or_else(|| self.base_uri.clone()),
            form_action: ov.form_action.clone().or_else(|| self.form_action.clone()),
            frame_ancestors: ov
                .frame_ancestors
                .clone()
                .or_else(|| self.frame_ancestors.clone()),
        }
    }

    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        for (key, val) in [
            ("default_src", &self.default_src),
            ("connect_src", &self.connect_src),
            ("font_src", &self.font_src),
            ("img_src", &self.img_src),
            ("media_src", &self.media_src),
            ("worker_src", &self.worker_src),
            ("frame_src", &self.frame_src),
            ("script_src", &self.script_src),
            ("style_src", &self.style_src),
            ("object_src", &self.object_src),
            ("base_uri", &self.base_uri),
            ("form_action", &self.form_action),
            ("frame_ancestors", &self.frame_ancestors),
        ] {
            if let Some(items) = val {
                map.insert(key.to_string(), items.to_json());
            }
        }
        ConfigValue::Object(map)
    }
}

impl ToJson for CspDirectives {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        for (key, val) in [
            ("defaultSrc", &self.default_src),
            ("connectSrc", &self.connect_src),
            ("fontSrc", &self.font_src),
            ("imgSrc", &self.img_src),
            ("mediaSrc", &self.media_src),
            ("workerSrc", &self.worker_src),
            ("frameSrc", &self.frame_src),
            ("scriptSrc", &self.script_src),
            ("styleSrc", &self.style_src),
            ("objectSrc", &self.object_src),
            ("baseUri", &self.base_uri),
            ("formAction", &self.form_action),
            ("frameAncestors", &self.frame_ancestors),
        ] {
            if let Some(items) = val {
                map.insert(key.to_string(), items.to_json());
            }
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for CspDirectives {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        Ok(Self {
            default_src: dual_get_opt(val, "defaultSrc", "default_src")?,
            connect_src: dual_get_opt(val, "connectSrc", "connect_src")?,
            font_src: dual_get_opt(val, "fontSrc", "font_src")?,
            img_src: dual_get_opt(val, "imgSrc", "img_src")?,
            media_src: dual_get_opt(val, "mediaSrc", "media_src")?,
            worker_src: dual_get_opt(val, "workerSrc", "worker_src")?,
            frame_src: dual_get_opt(val, "frameSrc", "frame_src")?,
            script_src: dual_get_opt(val, "scriptSrc", "script_src")?,
            style_src: dual_get_opt(val, "styleSrc", "style_src")?,
            object_src: dual_get_opt(val, "objectSrc", "object_src")?,
            base_uri: dual_get_opt(val, "baseUri", "base_uri")?,
            form_action: dual_get_opt(val, "formAction", "form_action")?,
            frame_ancestors: dual_get_opt(val, "frameAncestors", "frame_ancestors")?,
        })
    }
}

/// Hardened HTTP security headers, CSP, CSRF, cache-control tiers, TLS policy,
/// dynamic compression, and hot-file static cache policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngressSecurityHeaders {
    pub hsts_max_age: u64,
    pub hsts_include_subdomains: bool,
    pub hsts_preload: bool,
    pub x_content_type_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub x_frame_options: Option<String>,
    pub cross_origin_opener_policy: Option<String>,
    pub cross_origin_resource_policy: Option<String>,
    pub strip_server_headers: bool,
    pub csp: Option<String>,
    pub auto_csp: bool,
    pub csp_directives: CspDirectives,
    pub csrf_protection: bool,
    pub auto_csrf: bool,
    pub csrf_trusted_origins: Vec<String>,
    pub csrf_exempt_paths: Vec<String>,
    pub extra_headers: BTreeMap<String, String>,
    pub cache_control_immutable: Option<String>,
    pub cache_control_html: Option<String>,
    pub cache_control_default: Option<String>,
    pub tls_session_tickets: bool,
    pub tls_session_resumption: bool,
    pub tls_session_cache_ttl_secs: u64,
    pub tls_session_cache_capacity: usize,
    pub tls_allow_v12: bool,
    pub tls_prefer_server_ciphers: bool,
    pub compression_enabled: bool,
    pub compression_min_bytes: usize,
    pub compression_max_bytes: usize,
    pub static_cache_enabled: bool,
    pub static_cache_max_bytes: usize,
    pub static_cache_max_file_bytes: usize,
    pub static_cache_min_hits: u32,
}

impl Default for IngressSecurityHeaders {
    fn default() -> Self {
        Self {
            hsts_max_age: DEFAULT_HSTS_MAX_AGE,
            hsts_include_subdomains: true,
            hsts_preload: true,
            x_content_type_options: Some(DEFAULT_X_CONTENT_TYPE_OPTIONS.to_string()),
            referrer_policy: Some(DEFAULT_REFERRER_POLICY.to_string()),
            permissions_policy: Some(DEFAULT_PERMISSIONS_POLICY.to_string()),
            x_frame_options: None,
            cross_origin_opener_policy: None,
            cross_origin_resource_policy: None,
            strip_server_headers: true,
            csp: None,
            auto_csp: true,
            csp_directives: CspDirectives::default(),
            csrf_protection: false,
            auto_csrf: true,
            csrf_trusted_origins: Vec::new(),
            csrf_exempt_paths: Vec::new(),
            extra_headers: BTreeMap::new(),
            cache_control_immutable: Some(DEFAULT_CACHE_CONTROL_IMMUTABLE.to_string()),
            cache_control_html: Some(DEFAULT_CACHE_CONTROL_HTML.to_string()),
            cache_control_default: Some(DEFAULT_CACHE_CONTROL_DEFAULT.to_string()),
            tls_session_tickets: false,
            tls_session_resumption: true,
            tls_session_cache_ttl_secs: DEFAULT_TLS_SESSION_CACHE_TTL_SECS,
            tls_session_cache_capacity: DEFAULT_TLS_SESSION_CACHE_CAPACITY,
            tls_allow_v12: true,
            tls_prefer_server_ciphers: false,
            compression_enabled: true,
            compression_min_bytes: DEFAULT_COMPRESSION_MIN_BYTES,
            compression_max_bytes: DEFAULT_COMPRESSION_MAX_BYTES,
            static_cache_enabled: true,
            static_cache_max_bytes: DEFAULT_STATIC_CACHE_MAX_BYTES,
            static_cache_max_file_bytes: DEFAULT_STATIC_CACHE_MAX_FILE_BYTES,
            static_cache_min_hits: DEFAULT_STATIC_CACHE_MIN_HITS,
        }
    }
}

impl IngressSecurityHeaders {
    /// Resolves a route- or instance-level security override on top of `self`.
    ///
    /// Scalar, boolean, and nullable header fields are taken from `ov` verbatim so
    /// overrides can tighten or explicitly disable headers (e.g. `hsts_max_age: 0` or
    /// `x_content_type_options: None`). `csp_directives` merges per directive (override
    /// wins when `Some`), `extra_headers` layers `ov` keys over `self`, and
    /// `csrf_trusted_origins` / `csrf_exempt_paths` fall back to `self` when empty in `ov`.
    pub fn merge_override(&self, ov: &IngressSecurityHeaders) -> IngressSecurityHeaders {
        let mut extra_headers = self.extra_headers.clone();
        for (k, v) in &ov.extra_headers {
            extra_headers.insert(k.clone(), v.clone());
        }
        IngressSecurityHeaders {
            hsts_max_age: ov.hsts_max_age,
            hsts_include_subdomains: ov.hsts_include_subdomains,
            hsts_preload: ov.hsts_preload,
            x_content_type_options: ov.x_content_type_options.clone(),
            referrer_policy: ov.referrer_policy.clone(),
            permissions_policy: ov.permissions_policy.clone(),
            x_frame_options: ov.x_frame_options.clone(),
            cross_origin_opener_policy: ov.cross_origin_opener_policy.clone(),
            cross_origin_resource_policy: ov.cross_origin_resource_policy.clone(),
            strip_server_headers: ov.strip_server_headers,
            csp: ov.csp.clone(),
            auto_csp: ov.auto_csp,
            csp_directives: self.csp_directives.merge_override(&ov.csp_directives),
            csrf_protection: ov.csrf_protection,
            auto_csrf: ov.auto_csrf,
            csrf_trusted_origins: if ov.csrf_trusted_origins.is_empty() {
                self.csrf_trusted_origins.clone()
            } else {
                ov.csrf_trusted_origins.clone()
            },
            csrf_exempt_paths: if ov.csrf_exempt_paths.is_empty() {
                self.csrf_exempt_paths.clone()
            } else {
                ov.csrf_exempt_paths.clone()
            },
            extra_headers,
            cache_control_immutable: ov.cache_control_immutable.clone(),
            cache_control_html: ov.cache_control_html.clone(),
            cache_control_default: ov.cache_control_default.clone(),
            tls_session_tickets: ov.tls_session_tickets,
            tls_session_resumption: ov.tls_session_resumption,
            tls_session_cache_ttl_secs: ov.tls_session_cache_ttl_secs,
            tls_session_cache_capacity: ov.tls_session_cache_capacity,
            tls_allow_v12: ov.tls_allow_v12,
            tls_prefer_server_ciphers: ov.tls_prefer_server_ciphers,
            compression_enabled: ov.compression_enabled,
            compression_min_bytes: ov.compression_min_bytes,
            compression_max_bytes: ov.compression_max_bytes,
            static_cache_enabled: ov.static_cache_enabled,
            static_cache_max_bytes: ov.static_cache_max_bytes,
            static_cache_max_file_bytes: ov.static_cache_max_file_bytes,
            static_cache_min_hits: ov.static_cache_min_hits,
        }
    }

    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("hsts_max_age".to_string(), self.hsts_max_age.to_json());
        map.insert(
            "hsts_include_subdomains".to_string(),
            self.hsts_include_subdomains.to_json(),
        );
        map.insert("hsts_preload".to_string(), self.hsts_preload.to_json());
        map.insert(
            "x_content_type_options".to_string(),
            self.x_content_type_options.to_json(),
        );
        map.insert("referrer_policy".to_string(), self.referrer_policy.to_json());
        map.insert(
            "permissions_policy".to_string(),
            self.permissions_policy.to_json(),
        );
        if let Some(ref v) = self.x_frame_options {
            map.insert("x_frame_options".to_string(), v.to_json());
        }
        if let Some(ref v) = self.cross_origin_opener_policy {
            map.insert("cross_origin_opener_policy".to_string(), v.to_json());
        }
        if let Some(ref v) = self.cross_origin_resource_policy {
            map.insert("cross_origin_resource_policy".to_string(), v.to_json());
        }
        map.insert(
            "strip_server_headers".to_string(),
            self.strip_server_headers.to_json(),
        );
        if let Some(ref v) = self.csp {
            map.insert("csp".to_string(), v.to_json());
        }
        map.insert("auto_csp".to_string(), self.auto_csp.to_json());
        if !self.csp_directives.is_empty() {
            map.insert(
                "csp_directives".to_string(),
                self.csp_directives.to_yaml_value(),
            );
        }
        map.insert("csrf_protection".to_string(), self.csrf_protection.to_json());
        map.insert("auto_csrf".to_string(), self.auto_csrf.to_json());
        if !self.csrf_trusted_origins.is_empty() {
            map.insert(
                "csrf_trusted_origins".to_string(),
                self.csrf_trusted_origins.to_json(),
            );
        }
        if !self.csrf_exempt_paths.is_empty() {
            map.insert(
                "csrf_exempt_paths".to_string(),
                self.csrf_exempt_paths.to_json(),
            );
        }
        if !self.extra_headers.is_empty() {
            map.insert("extra_headers".to_string(), self.extra_headers.to_json());
        }
        map.insert(
            "cache_control_immutable".to_string(),
            self.cache_control_immutable.to_json(),
        );
        map.insert(
            "cache_control_html".to_string(),
            self.cache_control_html.to_json(),
        );
        map.insert(
            "cache_control_default".to_string(),
            self.cache_control_default.to_json(),
        );
        map.insert(
            "tls_session_tickets".to_string(),
            self.tls_session_tickets.to_json(),
        );
        map.insert(
            "tls_session_resumption".to_string(),
            self.tls_session_resumption.to_json(),
        );
        map.insert(
            "tls_session_cache_ttl_secs".to_string(),
            self.tls_session_cache_ttl_secs.to_json(),
        );
        map.insert(
            "tls_session_cache_capacity".to_string(),
            self.tls_session_cache_capacity.to_json(),
        );
        map.insert("tls_allow_v12".to_string(), self.tls_allow_v12.to_json());
        map.insert(
            "tls_prefer_server_ciphers".to_string(),
            self.tls_prefer_server_ciphers.to_json(),
        );
        map.insert(
            "compression_enabled".to_string(),
            self.compression_enabled.to_json(),
        );
        map.insert(
            "compression_min_bytes".to_string(),
            self.compression_min_bytes.to_json(),
        );
        map.insert(
            "compression_max_bytes".to_string(),
            self.compression_max_bytes.to_json(),
        );
        map.insert(
            "static_cache_enabled".to_string(),
            self.static_cache_enabled.to_json(),
        );
        map.insert(
            "static_cache_max_bytes".to_string(),
            self.static_cache_max_bytes.to_json(),
        );
        map.insert(
            "static_cache_max_file_bytes".to_string(),
            self.static_cache_max_file_bytes.to_json(),
        );
        map.insert(
            "static_cache_min_hits".to_string(),
            self.static_cache_min_hits.to_json(),
        );
        ConfigValue::Object(map)
    }
}

impl ToJson for IngressSecurityHeaders {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("hstsMaxAge".to_string(), self.hsts_max_age.to_json());
        map.insert(
            "hstsIncludeSubdomains".to_string(),
            self.hsts_include_subdomains.to_json(),
        );
        map.insert("hstsPreload".to_string(), self.hsts_preload.to_json());
        map.insert(
            "xContentTypeOptions".to_string(),
            self.x_content_type_options.to_json(),
        );
        map.insert("referrerPolicy".to_string(), self.referrer_policy.to_json());
        map.insert(
            "permissionsPolicy".to_string(),
            self.permissions_policy.to_json(),
        );
        if let Some(ref v) = self.x_frame_options {
            map.insert("xFrameOptions".to_string(), v.to_json());
        }
        if let Some(ref v) = self.cross_origin_opener_policy {
            map.insert("crossOriginOpenerPolicy".to_string(), v.to_json());
        }
        if let Some(ref v) = self.cross_origin_resource_policy {
            map.insert("crossOriginResourcePolicy".to_string(), v.to_json());
        }
        map.insert(
            "stripServerHeaders".to_string(),
            self.strip_server_headers.to_json(),
        );
        if let Some(ref v) = self.csp {
            map.insert("csp".to_string(), v.to_json());
        }
        map.insert("autoCsp".to_string(), self.auto_csp.to_json());
        if !self.csp_directives.is_empty() {
            map.insert("cspDirectives".to_string(), self.csp_directives.to_json());
        }
        map.insert("csrfProtection".to_string(), self.csrf_protection.to_json());
        map.insert("autoCsrf".to_string(), self.auto_csrf.to_json());
        if !self.csrf_trusted_origins.is_empty() {
            map.insert(
                "csrfTrustedOrigins".to_string(),
                self.csrf_trusted_origins.to_json(),
            );
        }
        if !self.csrf_exempt_paths.is_empty() {
            map.insert(
                "csrfExemptPaths".to_string(),
                self.csrf_exempt_paths.to_json(),
            );
        }
        if !self.extra_headers.is_empty() {
            map.insert("extraHeaders".to_string(), self.extra_headers.to_json());
        }
        map.insert(
            "cacheControlImmutable".to_string(),
            self.cache_control_immutable.to_json(),
        );
        map.insert(
            "cacheControlHtml".to_string(),
            self.cache_control_html.to_json(),
        );
        map.insert(
            "cacheControlDefault".to_string(),
            self.cache_control_default.to_json(),
        );
        map.insert(
            "tlsSessionTickets".to_string(),
            self.tls_session_tickets.to_json(),
        );
        map.insert(
            "tlsSessionResumption".to_string(),
            self.tls_session_resumption.to_json(),
        );
        map.insert(
            "tlsSessionCacheTtlSecs".to_string(),
            self.tls_session_cache_ttl_secs.to_json(),
        );
        map.insert(
            "tlsSessionCacheCapacity".to_string(),
            self.tls_session_cache_capacity.to_json(),
        );
        map.insert("tlsAllowV12".to_string(), self.tls_allow_v12.to_json());
        map.insert(
            "tlsPreferServerCiphers".to_string(),
            self.tls_prefer_server_ciphers.to_json(),
        );
        map.insert(
            "compressionEnabled".to_string(),
            self.compression_enabled.to_json(),
        );
        map.insert(
            "compressionMinBytes".to_string(),
            self.compression_min_bytes.to_json(),
        );
        map.insert(
            "compressionMaxBytes".to_string(),
            self.compression_max_bytes.to_json(),
        );
        map.insert(
            "staticCacheEnabled".to_string(),
            self.static_cache_enabled.to_json(),
        );
        map.insert(
            "staticCacheMaxBytes".to_string(),
            self.static_cache_max_bytes.to_json(),
        );
        map.insert(
            "staticCacheMaxFileBytes".to_string(),
            self.static_cache_max_file_bytes.to_json(),
        );
        map.insert(
            "staticCacheMinHits".to_string(),
            self.static_cache_min_hits.to_json(),
        );
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressSecurityHeaders {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let def = Self::default();
        Ok(Self {
            hsts_max_age: dual_get_or(val, "hstsMaxAge", "hsts_max_age", def.hsts_max_age)?,
            hsts_include_subdomains: dual_get_or(
                val,
                "hstsIncludeSubdomains",
                "hsts_include_subdomains",
                def.hsts_include_subdomains,
            )?,
            hsts_preload: dual_get_or(val, "hstsPreload", "hsts_preload", def.hsts_preload)?,
            x_content_type_options: dual_get_nullable_default(
                val,
                "xContentTypeOptions",
                "x_content_type_options",
                def.x_content_type_options,
            )?,
            referrer_policy: dual_get_nullable_default(
                val,
                "referrerPolicy",
                "referrer_policy",
                def.referrer_policy,
            )?,
            permissions_policy: dual_get_nullable_default(
                val,
                "permissionsPolicy",
                "permissions_policy",
                def.permissions_policy,
            )?,
            x_frame_options: dual_get_opt(val, "xFrameOptions", "x_frame_options")?,
            cross_origin_opener_policy: dual_get_opt(
                val,
                "crossOriginOpenerPolicy",
                "cross_origin_opener_policy",
            )?,
            cross_origin_resource_policy: dual_get_opt(
                val,
                "crossOriginResourcePolicy",
                "cross_origin_resource_policy",
            )?,
            strip_server_headers: dual_get_or(
                val,
                "stripServerHeaders",
                "strip_server_headers",
                def.strip_server_headers,
            )?,
            csp: val.get_as_opt("csp")?,
            auto_csp: dual_get_or(val, "autoCsp", "auto_csp", def.auto_csp)?,
            csp_directives: dual_get_or(
                val,
                "cspDirectives",
                "csp_directives",
                def.csp_directives,
            )?,
            csrf_protection: dual_get_or(
                val,
                "csrfProtection",
                "csrf_protection",
                def.csrf_protection,
            )?,
            auto_csrf: dual_get_or(val, "autoCsrf", "auto_csrf", def.auto_csrf)?,
            csrf_trusted_origins: dual_get_or(
                val,
                "csrfTrustedOrigins",
                "csrf_trusted_origins",
                def.csrf_trusted_origins,
            )?,
            csrf_exempt_paths: dual_get_or(
                val,
                "csrfExemptPaths",
                "csrf_exempt_paths",
                def.csrf_exempt_paths,
            )?,
            extra_headers: dual_get_or(val, "extraHeaders", "extra_headers", def.extra_headers)?,
            cache_control_immutable: dual_get_nullable_default(
                val,
                "cacheControlImmutable",
                "cache_control_immutable",
                def.cache_control_immutable,
            )?,
            cache_control_html: dual_get_nullable_default(
                val,
                "cacheControlHtml",
                "cache_control_html",
                def.cache_control_html,
            )?,
            cache_control_default: dual_get_nullable_default(
                val,
                "cacheControlDefault",
                "cache_control_default",
                def.cache_control_default,
            )?,
            tls_session_tickets: dual_get_or(
                val,
                "tlsSessionTickets",
                "tls_session_tickets",
                def.tls_session_tickets,
            )?,
            tls_session_resumption: dual_get_or(
                val,
                "tlsSessionResumption",
                "tls_session_resumption",
                def.tls_session_resumption,
            )?,
            tls_session_cache_ttl_secs: dual_get_or(
                val,
                "tlsSessionCacheTtlSecs",
                "tls_session_cache_ttl_secs",
                def.tls_session_cache_ttl_secs,
            )?,
            tls_session_cache_capacity: dual_get_or(
                val,
                "tlsSessionCacheCapacity",
                "tls_session_cache_capacity",
                def.tls_session_cache_capacity,
            )?,
            tls_allow_v12: dual_get_or(val, "tlsAllowV12", "tls_allow_v12", def.tls_allow_v12)?,
            tls_prefer_server_ciphers: dual_get_or(
                val,
                "tlsPreferServerCiphers",
                "tls_prefer_server_ciphers",
                def.tls_prefer_server_ciphers,
            )?,
            compression_enabled: dual_get_or(
                val,
                "compressionEnabled",
                "compression_enabled",
                def.compression_enabled,
            )?,
            compression_min_bytes: dual_get_or(
                val,
                "compressionMinBytes",
                "compression_min_bytes",
                def.compression_min_bytes,
            )?,
            compression_max_bytes: dual_get_or(
                val,
                "compressionMaxBytes",
                "compression_max_bytes",
                def.compression_max_bytes,
            )?,
            static_cache_enabled: dual_get_or(
                val,
                "staticCacheEnabled",
                "static_cache_enabled",
                def.static_cache_enabled,
            )?,
            static_cache_max_bytes: dual_get_or(
                val,
                "staticCacheMaxBytes",
                "static_cache_max_bytes",
                def.static_cache_max_bytes,
            )?,
            static_cache_max_file_bytes: dual_get_or(
                val,
                "staticCacheMaxFileBytes",
                "static_cache_max_file_bytes",
                def.static_cache_max_file_bytes,
            )?,
            static_cache_min_hits: dual_get_or(
                val,
                "staticCacheMinHits",
                "static_cache_min_hits",
                def.static_cache_min_hits,
            )?,
        })
    }
}

/// Resolves effective security headers for a route given the global ingress policy.
pub fn resolve_security_headers(
    global: &IngressSecurityHeaders,
    route_override: Option<&IngressSecurityHeaders>,
) -> IngressSecurityHeaders {
    match route_override {
        Some(ov) => global.merge_override(ov),
        None => global.clone(),
    }
}

fn normalize_csp_host_token(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let lower_prefix = s.to_ascii_lowercase();
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if lower_prefix.starts_with(scheme) {
            s = &s[scheme.len()..];
            break;
        }
    }
    if let Some(idx) = s.find(['/', '?', '#']) {
        s = &s[..idx];
    }
    let host = normalize_host(s);
    if host.is_empty() || host == "*" {
        return None;
    }
    Some(host)
}

fn push_unique_token(out: &mut Vec<String>, seen: &mut HashSet<String>, token: String) {
    if token.is_empty() || token == "*" {
        return;
    }
    if seen.insert(token.clone()) {
        out.push(token);
    }
}

fn collect_directive_tokens(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() || trimmed == "*" {
            continue;
        }
        push_unique_token(&mut out, &mut seen, trimmed.to_string());
    }
    out
}

/// Synthesizes an effective `Content-Security-Policy` header value.
///
/// Precedence and directive behavior:
/// - If `sec.csp` is `Some(s)` and non-empty after trim, returns `Some(s.trim().to_string())` verbatim.
/// - If `!sec.auto_csp`, returns `None`.
/// - Otherwise emits a semicolon-separated CSP string with deduplicated tokens per directive:
///   - `default-src`: `'self'`, normalized `instance_domains`, plus any `csp_directives.default_src` tokens.
///   - `connect-src`: `'self'`, normalized `instance_domains`, normalized `allowed_domains`, `wss:`, plus any `csp_directives.connect_src` tokens.
///   - `font-src`: `csp_directives.font_src` verbatim when provided (non-empty), else `'self' data:`.
///   - `img-src`: `csp_directives.img_src` verbatim when provided (non-empty), else `'self' data: blob:`.
///   - `media-src`, `worker-src`, `frame-src`, `script-src`, `style-src`, `frame-ancestors`: emitted when provided (non-empty) in `csp_directives`.
///   - `object-src`: `csp_directives.object_src` verbatim when provided (non-empty), else `'none'`.
///   - `base-uri`: `csp_directives.base_uri` verbatim when provided (non-empty), else `'self'`.
///   - `form-action`: `csp_directives.form_action` verbatim when provided (non-empty), else `'self'` plus normalized `instance_domains`.
pub fn build_effective_csp(
    instance_domains: &[String],
    allowed_domains: &[String],
    sec: &IngressSecurityHeaders,
) -> Option<String> {
    if let Some(ref raw) = sec.csp {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if !sec.auto_csp {
        return None;
    }

    let norm_instances: Vec<String> = instance_domains
        .iter()
        .filter_map(|d| normalize_csp_host_token(d))
        .collect();
    let norm_allowed: Vec<String> = allowed_domains
        .iter()
        .filter_map(|d| normalize_csp_host_token(d))
        .collect();

    let mut directives: Vec<String> = Vec::new();
    let d = &sec.csp_directives;

    // default-src
    {
        let mut tokens = Vec::new();
        let mut seen = HashSet::new();
        push_unique_token(&mut tokens, &mut seen, "'self'".to_string());
        for dom in &norm_instances {
            push_unique_token(&mut tokens, &mut seen, dom.clone());
        }
        if let Some(ref extra) = d.default_src {
            for t in collect_directive_tokens(extra) {
                push_unique_token(&mut tokens, &mut seen, t);
            }
        }
        directives.push(format!("default-src {}", tokens.join(" ")));
    }

    // connect-src
    {
        let mut tokens = Vec::new();
        let mut seen = HashSet::new();
        push_unique_token(&mut tokens, &mut seen, "'self'".to_string());
        for dom in &norm_instances {
            push_unique_token(&mut tokens, &mut seen, dom.clone());
        }
        for dom in &norm_allowed {
            push_unique_token(&mut tokens, &mut seen, dom.clone());
        }
        push_unique_token(&mut tokens, &mut seen, "wss:".to_string());
        if let Some(ref extra) = d.connect_src {
            for t in collect_directive_tokens(extra) {
                push_unique_token(&mut tokens, &mut seen, t);
            }
        }
        directives.push(format!("connect-src {}", tokens.join(" ")));
    }

    // font-src
    if let Some(ref list) = d.font_src {
        let tokens = collect_directive_tokens(list);
        if !tokens.is_empty() {
            directives.push(format!("font-src {}", tokens.join(" ")));
        } else {
            directives.push("font-src 'self' data:".to_string());
        }
    } else {
        directives.push("font-src 'self' data:".to_string());
    }

    // img-src
    if let Some(ref list) = d.img_src {
        let tokens = collect_directive_tokens(list);
        if !tokens.is_empty() {
            directives.push(format!("img-src {}", tokens.join(" ")));
        } else {
            directives.push("img-src 'self' data: blob:".to_string());
        }
    } else {
        directives.push("img-src 'self' data: blob:".to_string());
    }

    // Optional directives emitted when explicitly specified
    for (name, opt) in [
        ("media-src", &d.media_src),
        ("worker-src", &d.worker_src),
        ("frame-src", &d.frame_src),
        ("script-src", &d.script_src),
        ("style-src", &d.style_src),
    ] {
        if let Some(list) = opt {
            let tokens = collect_directive_tokens(list);
            if !tokens.is_empty() {
                directives.push(format!("{} {}", name, tokens.join(" ")));
            }
        }
    }

    // object-src
    if let Some(ref list) = d.object_src {
        let tokens = collect_directive_tokens(list);
        if !tokens.is_empty() {
            directives.push(format!("object-src {}", tokens.join(" ")));
        } else {
            directives.push("object-src 'none'".to_string());
        }
    } else {
        directives.push("object-src 'none'".to_string());
    }

    // base-uri
    if let Some(ref list) = d.base_uri {
        let tokens = collect_directive_tokens(list);
        if !tokens.is_empty() {
            directives.push(format!("base-uri {}", tokens.join(" ")));
        } else {
            directives.push("base-uri 'self'".to_string());
        }
    } else {
        directives.push("base-uri 'self'".to_string());
    }

    // form-action
    if let Some(ref list) = d.form_action {
        let tokens = collect_directive_tokens(list);
        if !tokens.is_empty() {
            directives.push(format!("form-action {}", tokens.join(" ")));
        } else {
            let mut tokens = Vec::new();
            let mut seen = HashSet::new();
            push_unique_token(&mut tokens, &mut seen, "'self'".to_string());
            for dom in &norm_instances {
                push_unique_token(&mut tokens, &mut seen, dom.clone());
            }
            directives.push(format!("form-action {}", tokens.join(" ")));
        }
    } else {
        let mut tokens = Vec::new();
        let mut seen = HashSet::new();
        push_unique_token(&mut tokens, &mut seen, "'self'".to_string());
        for dom in &norm_instances {
            push_unique_token(&mut tokens, &mut seen, dom.clone());
        }
        directives.push(format!("form-action {}", tokens.join(" ")));
    }

    // frame-ancestors
    if let Some(ref list) = d.frame_ancestors {
        let tokens = collect_directive_tokens(list);
        if !tokens.is_empty() {
            directives.push(format!("frame-ancestors {}", tokens.join(" ")));
        }
    }

    Some(directives.join("; "))
}

/// Derives the effective trusted CSRF origin list (`https://<domain>`) plus explicit overrides.
pub fn build_effective_csrf_origins(
    instance_domains: &[String],
    sec: &IngressSecurityHeaders,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if sec.auto_csrf {
        for dom in instance_domains {
            if let Some(host) = normalize_csp_host_token(dom) {
                let origin = format!("https://{}", host);
                if seen.insert(origin.clone()) {
                    out.push(origin);
                }
            }
        }
    }

    for raw in &sec.csrf_trusted_origins {
        let normalized = raw.trim().trim_end_matches('/').to_ascii_lowercase();
        if !normalized.is_empty() && seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }

    out
}

fn reject_header_ctl(label: &str, value: &str) -> Result<(), String> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(format!(
            "Invalid {}: must not contain CR, LF, or NUL bytes",
            label
        ));
    }
    Ok(())
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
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

/// Validates security header values, CSP tokens, CSRF origins/paths, cache-control
/// tiers, and custom `extra_headers` names/values against header injection and invalid tokens.
pub fn validate_security_headers(sec: &IngressSecurityHeaders) -> Result<(), String> {
    for (label, opt) in [
        ("security.x_content_type_options", &sec.x_content_type_options),
        ("security.referrer_policy", &sec.referrer_policy),
        ("security.permissions_policy", &sec.permissions_policy),
        ("security.x_frame_options", &sec.x_frame_options),
        (
            "security.cross_origin_opener_policy",
            &sec.cross_origin_opener_policy,
        ),
        (
            "security.cross_origin_resource_policy",
            &sec.cross_origin_resource_policy,
        ),
        ("security.csp", &sec.csp),
        (
            "security.cache_control_immutable",
            &sec.cache_control_immutable,
        ),
        ("security.cache_control_html", &sec.cache_control_html),
        ("security.cache_control_default", &sec.cache_control_default),
    ] {
        if let Some(val) = opt {
            reject_header_ctl(label, val)?;
        }
    }

    let d = &sec.csp_directives;
    for (label, opt) in [
        ("security.csp_directives.default_src", &d.default_src),
        ("security.csp_directives.connect_src", &d.connect_src),
        ("security.csp_directives.font_src", &d.font_src),
        ("security.csp_directives.img_src", &d.img_src),
        ("security.csp_directives.media_src", &d.media_src),
        ("security.csp_directives.worker_src", &d.worker_src),
        ("security.csp_directives.frame_src", &d.frame_src),
        ("security.csp_directives.script_src", &d.script_src),
        ("security.csp_directives.style_src", &d.style_src),
        ("security.csp_directives.object_src", &d.object_src),
        ("security.csp_directives.base_uri", &d.base_uri),
        ("security.csp_directives.form_action", &d.form_action),
        (
            "security.csp_directives.frame_ancestors",
            &d.frame_ancestors,
        ),
    ] {
        if let Some(items) = opt {
            for (idx, token) in items.iter().enumerate() {
                reject_header_ctl(&format!("{}[{}]", label, idx), token)?;
            }
        }
    }

    for (idx, origin) in sec.csrf_trusted_origins.iter().enumerate() {
        reject_header_ctl(&format!("security.csrf_trusted_origins[{}]", idx), origin)?;
    }
    for (idx, path) in sec.csrf_exempt_paths.iter().enumerate() {
        reject_header_ctl(&format!("security.csrf_exempt_paths[{}]", idx), path)?;
    }

    for (name, val) in &sec.extra_headers {
        reject_header_ctl("security.extra_headers key", name)?;
        if !is_valid_http_header_name(name) {
            return Err(format!(
                "Invalid security.extra_headers header name '{}'",
                name
            ));
        }
        reject_header_ctl(&format!("security.extra_headers['{}']", name), val)?;
    }

    if sec.tls_session_resumption {
        if !(60..=7200).contains(&sec.tls_session_cache_ttl_secs) {
            return Err(format!(
                "Invalid security.tls_session_cache_ttl_secs ({}): must be in 60..=7200 when tls_session_resumption is true",
                sec.tls_session_cache_ttl_secs
            ));
        }
        if !(1..=65536).contains(&sec.tls_session_cache_capacity) {
            return Err(format!(
                "Invalid security.tls_session_cache_capacity ({}): must be in 1..=65536 when tls_session_resumption is true",
                sec.tls_session_cache_capacity
            ));
        }
    }

    if sec.compression_enabled {
        if sec.compression_max_bytes == 0 {
            return Err(
                "Invalid security.compression_max_bytes: must be > 0 when compression_enabled is true"
                    .to_string(),
            );
        }
        if sec.compression_min_bytes > sec.compression_max_bytes {
            return Err(format!(
                "Invalid security.compression_min_bytes ({}): must be <= security.compression_max_bytes ({})",
                sec.compression_min_bytes, sec.compression_max_bytes
            ));
        }
    }

    if sec.static_cache_enabled {
        if sec.static_cache_min_hits < 1 {
            return Err(
                "Invalid security.static_cache_min_hits: must be >= 1 when static_cache_enabled is true"
                    .to_string(),
            );
        }
        if sec.static_cache_max_bytes > 0
            && sec.static_cache_max_file_bytes > sec.static_cache_max_bytes
        {
            return Err(format!(
                "Invalid security.static_cache_max_file_bytes ({}): must be <= security.static_cache_max_bytes ({})",
                sec.static_cache_max_file_bytes, sec.static_cache_max_bytes
            ));
        }
    }

    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
pub struct IngressConfig {
    pub http_bind: String,
    pub https_bind: String,
    pub control_socket: String,
    pub upstream_connect_timeout_ms: u64,
    pub upstream_retry_attempts: u32,
    pub upstream_retry_backoff_ms: u64,
    pub upstream_hold_timeout_secs: u64,
    pub upstream_max_held_requests: usize,
    pub cert_mode: IngressCertMode,
    pub acme_email: Option<String>,
    pub acme_directory_url: String,
    pub acme_challenge: String,
    pub acme_dns_provider: Option<String>,
    pub acme_dns_api_token: Option<String>,
    pub acme_dns_webhook_url: Option<String>,
    pub cert_storage_dir: String,
    pub custom_certs: Vec<CustomCertEntry>,
    pub own_ca_common_name: String,
    pub redirect_http_to_https: bool,
    pub hsts_max_age: u64,
    pub preview_domain: Option<String>,
    pub security: IngressSecurityHeaders,
    pub routes: Vec<IngressRoute>,
}

impl Default for IngressConfig {
    fn default() -> Self {
        Self {
            http_bind: DEFAULT_INGRESS_HTTP_BIND.to_string(),
            https_bind: DEFAULT_INGRESS_HTTPS_BIND.to_string(),
            control_socket: DEFAULT_INGRESS_CONTROL_SOCKET.to_string(),
            upstream_connect_timeout_ms: DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
            upstream_retry_attempts: DEFAULT_UPSTREAM_RETRY_ATTEMPTS,
            upstream_retry_backoff_ms: DEFAULT_UPSTREAM_RETRY_BACKOFF_MS,
            upstream_hold_timeout_secs: DEFAULT_UPSTREAM_HOLD_TIMEOUT_SECS,
            upstream_max_held_requests: DEFAULT_UPSTREAM_MAX_HELD_REQUESTS,
            cert_mode: IngressCertMode::Auto,
            acme_email: None,
            acme_directory_url: DEFAULT_ACME_DIRECTORY_URL.to_string(),
            acme_challenge: DEFAULT_ACME_CHALLENGE.to_string(),
            acme_dns_provider: None,
            acme_dns_api_token: None,
            acme_dns_webhook_url: None,
            cert_storage_dir: DEFAULT_CERT_STORAGE_DIR.to_string(),
            custom_certs: Vec::new(),
            own_ca_common_name: DEFAULT_OWN_CA_COMMON_NAME.to_string(),
            redirect_http_to_https: true,
            hsts_max_age: DEFAULT_HSTS_MAX_AGE,
            preview_domain: None,
            security: IngressSecurityHeaders::default(),
            routes: Vec::new(),
        }
    }
}

impl fmt::Debug for IngressConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngressConfig")
            .field("http_bind", &self.http_bind)
            .field("https_bind", &self.https_bind)
            .field("control_socket", &self.control_socket)
            .field(
                "upstream_connect_timeout_ms",
                &self.upstream_connect_timeout_ms,
            )
            .field("upstream_retry_attempts", &self.upstream_retry_attempts)
            .field("upstream_retry_backoff_ms", &self.upstream_retry_backoff_ms)
            .field(
                "upstream_hold_timeout_secs",
                &self.upstream_hold_timeout_secs,
            )
            .field(
                "upstream_max_held_requests",
                &self.upstream_max_held_requests,
            )
            .field("cert_mode", &self.cert_mode)
            .field("acme_email", &self.acme_email)
            .field("acme_directory_url", &self.acme_directory_url)
            .field("acme_challenge", &self.acme_challenge)
            .field("acme_dns_provider", &self.acme_dns_provider)
            .field("acme_dns_api_token", &redact_debug_opt(&self.acme_dns_api_token))
            .field("acme_dns_webhook_url", &self.acme_dns_webhook_url)
            .field("cert_storage_dir", &self.cert_storage_dir)
            .field("custom_certs", &self.custom_certs)
            .field("own_ca_common_name", &self.own_ca_common_name)
            .field("redirect_http_to_https", &self.redirect_http_to_https)
            .field("hsts_max_age", &self.hsts_max_age)
            .field("preview_domain", &self.preview_domain)
            .field("security", &self.security)
            .field("routes", &self.routes)
            .finish()
    }
}

impl IngressConfig {
    pub fn to_yaml_value(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("http_bind".to_string(), self.http_bind.to_json());
        map.insert("https_bind".to_string(), self.https_bind.to_json());
        map.insert("control_socket".to_string(), self.control_socket.to_json());
        map.insert(
            "upstream_connect_timeout_ms".to_string(),
            self.upstream_connect_timeout_ms.to_json(),
        );
        map.insert(
            "upstream_retry_attempts".to_string(),
            self.upstream_retry_attempts.to_json(),
        );
        map.insert(
            "upstream_retry_backoff_ms".to_string(),
            self.upstream_retry_backoff_ms.to_json(),
        );
        map.insert(
            "upstream_hold_timeout_secs".to_string(),
            self.upstream_hold_timeout_secs.to_json(),
        );
        map.insert(
            "upstream_max_held_requests".to_string(),
            self.upstream_max_held_requests.to_json(),
        );
        map.insert("cert_mode".to_string(), self.cert_mode.to_json());
        if let Some(ref email) = self.acme_email {
            map.insert("acme_email".to_string(), email.to_json());
        }
        map.insert(
            "acme_directory_url".to_string(),
            self.acme_directory_url.to_json(),
        );
        map.insert("acme_challenge".to_string(), self.acme_challenge.to_json());
        if let Some(ref provider) = self.acme_dns_provider {
            map.insert("acme_dns_provider".to_string(), provider.to_json());
        }
        if let Some(ref token) = self.acme_dns_api_token {
            map.insert("acme_dns_api_token".to_string(), token.to_json());
        }
        if let Some(ref webhook_url) = self.acme_dns_webhook_url {
            map.insert("acme_dns_webhook_url".to_string(), webhook_url.to_json());
        }
        map.insert(
            "cert_storage_dir".to_string(),
            self.cert_storage_dir.to_json(),
        );
        if !self.custom_certs.is_empty() {
            map.insert(
                "custom_certs".to_string(),
                ConfigValue::Array(
                    self.custom_certs
                        .iter()
                        .map(CustomCertEntry::to_yaml_value)
                        .collect(),
                ),
            );
        }
        map.insert(
            "own_ca_common_name".to_string(),
            self.own_ca_common_name.to_json(),
        );
        map.insert(
            "redirect_http_to_https".to_string(),
            self.redirect_http_to_https.to_json(),
        );
        map.insert("hsts_max_age".to_string(), self.hsts_max_age.to_json());
        if let Some(ref preview_domain) = self.preview_domain {
            map.insert("preview_domain".to_string(), preview_domain.to_json());
        }
        map.insert("security".to_string(), self.security.to_yaml_value());
        if !self.routes.is_empty() {
            map.insert(
                "routes".to_string(),
                ConfigValue::Array(self.routes.iter().map(IngressRoute::to_yaml_value).collect()),
            );
        }
        ConfigValue::Object(map)
    }

    /// Serializes this config to camelCase JSON while replacing any non-empty
    /// `acme_dns_api_token` with `"***"` for safe status API exposure.
    pub fn to_redacted_json(&self) -> ConfigValue {
        let mut redacted = self.clone();
        if let Some(ref tok) = redacted.acme_dns_api_token
            && !tok.is_empty()
        {
            redacted.acme_dns_api_token = Some("***".to_string());
        }
        redacted.to_json()
    }
}

impl ToJson for IngressConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("httpBind".to_string(), self.http_bind.to_json());
        map.insert("httpsBind".to_string(), self.https_bind.to_json());
        map.insert("controlSocket".to_string(), self.control_socket.to_json());
        map.insert(
            "upstreamConnectTimeoutMs".to_string(),
            self.upstream_connect_timeout_ms.to_json(),
        );
        map.insert(
            "upstreamRetryAttempts".to_string(),
            self.upstream_retry_attempts.to_json(),
        );
        map.insert(
            "upstreamRetryBackoffMs".to_string(),
            self.upstream_retry_backoff_ms.to_json(),
        );
        map.insert(
            "upstreamHoldTimeoutSecs".to_string(),
            self.upstream_hold_timeout_secs.to_json(),
        );
        map.insert(
            "upstreamMaxHeldRequests".to_string(),
            self.upstream_max_held_requests.to_json(),
        );
        map.insert("certMode".to_string(), self.cert_mode.to_json());
        if let Some(ref email) = self.acme_email {
            map.insert("acmeEmail".to_string(), email.to_json());
        }
        map.insert(
            "acmeDirectoryUrl".to_string(),
            self.acme_directory_url.to_json(),
        );
        map.insert("acmeChallenge".to_string(), self.acme_challenge.to_json());
        if let Some(ref provider) = self.acme_dns_provider {
            map.insert("acmeDnsProvider".to_string(), provider.to_json());
        }
        if let Some(ref token) = self.acme_dns_api_token {
            map.insert("acmeDnsApiToken".to_string(), token.to_json());
        }
        if let Some(ref webhook_url) = self.acme_dns_webhook_url {
            map.insert("acmeDnsWebhookUrl".to_string(), webhook_url.to_json());
        }
        map.insert("certStorageDir".to_string(), self.cert_storage_dir.to_json());
        map.insert("customCerts".to_string(), self.custom_certs.to_json());
        map.insert(
            "ownCaCommonName".to_string(),
            self.own_ca_common_name.to_json(),
        );
        map.insert(
            "redirectHttpToHttps".to_string(),
            self.redirect_http_to_https.to_json(),
        );
        map.insert("hstsMaxAge".to_string(), self.hsts_max_age.to_json());
        if let Some(ref preview_domain) = self.preview_domain {
            map.insert("previewDomain".to_string(), preview_domain.to_json());
        }
        map.insert("security".to_string(), self.security.to_json());
        map.insert("routes".to_string(), self.routes.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let def = Self::default();
        let top_hsts = dual_get_opt::<u64>(val, "hstsMaxAge", "hsts_max_age")?;
        let sec_val = val.get("security");
        let sec_has_hsts = sec_val
            .map(|sv| has_dual_key(sv, "hstsMaxAge", "hsts_max_age"))
            .unwrap_or(false);
        let mut security = match sec_val {
            Some(sv) => IngressSecurityHeaders::from_json(sv)?,
            None => def.security,
        };
        let hsts_max_age = match (top_hsts, sec_has_hsts) {
            (Some(h), false) => {
                security.hsts_max_age = h;
                h
            }
            (None, true) => security.hsts_max_age,
            (Some(h), true) => h,
            (None, false) => def.hsts_max_age,
        };
        Ok(Self {
            http_bind: dual_get_or(val, "httpBind", "http_bind", def.http_bind)?,
            https_bind: dual_get_or(val, "httpsBind", "https_bind", def.https_bind)?,
            control_socket: dual_get_or(
                val,
                "controlSocket",
                "control_socket",
                def.control_socket,
            )?,
            upstream_connect_timeout_ms: dual_get_or(
                val,
                "upstreamConnectTimeoutMs",
                "upstream_connect_timeout_ms",
                def.upstream_connect_timeout_ms,
            )?,
            upstream_retry_attempts: dual_get_or(
                val,
                "upstreamRetryAttempts",
                "upstream_retry_attempts",
                def.upstream_retry_attempts,
            )?,
            upstream_retry_backoff_ms: dual_get_or(
                val,
                "upstreamRetryBackoffMs",
                "upstream_retry_backoff_ms",
                def.upstream_retry_backoff_ms,
            )?,
            upstream_hold_timeout_secs: dual_get_or(
                val,
                "upstreamHoldTimeoutSecs",
                "upstream_hold_timeout_secs",
                def.upstream_hold_timeout_secs,
            )?,
            upstream_max_held_requests: dual_get_or(
                val,
                "upstreamMaxHeldRequests",
                "upstream_max_held_requests",
                def.upstream_max_held_requests,
            )?,
            cert_mode: dual_get_or(val, "certMode", "cert_mode", def.cert_mode)?,
            acme_email: dual_get_opt(val, "acmeEmail", "acme_email")?,
            acme_directory_url: dual_get_or(
                val,
                "acmeDirectoryUrl",
                "acme_directory_url",
                def.acme_directory_url,
            )?,
            acme_challenge: dual_get_or(
                val,
                "acmeChallenge",
                "acme_challenge",
                def.acme_challenge,
            )?,
            acme_dns_provider: dual_get_opt(val, "acmeDnsProvider", "acme_dns_provider")?,
            acme_dns_api_token: dual_get_opt(val, "acmeDnsApiToken", "acme_dns_api_token")?,
            acme_dns_webhook_url: dual_get_opt(val, "acmeDnsWebhookUrl", "acme_dns_webhook_url")?,
            cert_storage_dir: dual_get_or(
                val,
                "certStorageDir",
                "cert_storage_dir",
                def.cert_storage_dir,
            )?,
            custom_certs: dual_get_or(val, "customCerts", "custom_certs", def.custom_certs)?,
            own_ca_common_name: dual_get_or(
                val,
                "ownCaCommonName",
                "own_ca_common_name",
                def.own_ca_common_name,
            )?,
            redirect_http_to_https: dual_get_or(
                val,
                "redirectHttpToHttps",
                "redirect_http_to_https",
                def.redirect_http_to_https,
            )?,
            hsts_max_age,
            preview_domain: dual_get_opt(val, "previewDomain", "preview_domain")?,
            security,
            routes: dual_get_or(val, "routes", "routes", def.routes)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngressCertSummary {
    pub domain: String,
    pub mode: String,
    pub not_after_unix: u64,
    pub days_remaining: i64,
    pub issuer: Option<String>,
    pub path: Option<String>,
}

impl ToJson for IngressCertSummary {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("domain".to_string(), self.domain.to_json());
        map.insert("mode".to_string(), self.mode.to_json());
        map.insert("notAfterUnix".to_string(), self.not_after_unix.to_json());
        map.insert("daysRemaining".to_string(), self.days_remaining.to_json());
        if let Some(ref issuer) = self.issuer {
            map.insert("issuer".to_string(), issuer.to_json());
        }
        if let Some(ref path) = self.path {
            map.insert("path".to_string(), path.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressCertSummary {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let domain = val.get_as::<String>("domain")?;
        let mode = val.get_as::<String>("mode")?;
        let not_after_unix = dual_get_opt::<u64>(val, "notAfterUnix", "not_after_unix")?
            .ok_or_else(|| CodecError::from("Missing cert summary field 'notAfterUnix'"))?;
        let days_remaining = dual_get_opt::<i64>(val, "daysRemaining", "days_remaining")?
            .ok_or_else(|| CodecError::from("Missing cert summary field 'daysRemaining'"))?;
        let issuer = val.get_as_opt("issuer")?;
        let path = val.get_as_opt("path")?;
        Ok(Self {
            domain,
            mode,
            not_after_unix,
            days_remaining,
            issuer,
            path,
        })
    }
}

/// Public wrapper around hostname normalization (strips scheme/path/port/trailing dot, lowercases).
pub fn normalize_ingress_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host_part = without_scheme.split('/').next().unwrap_or(without_scheme);
    normalize_host(host_part)
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            &trimmed[..=end + 1]
        } else {
            trimmed
        }
    } else if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        host
    } else {
        trimmed
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

/// Matches a route host pattern against a request Host/SNI value.
///
/// Comparison is case-insensitive and strips an optional `:port` and trailing `.`.
/// Wildcard patterns use single-label semantics: `*.example.com` matches
/// `foo.example.com`, but NOT `example.com`, `evilexample.com`, or `a.b.example.com`.
pub fn ingress_host_matches(pattern: &str, host: &str) -> bool {
    let pat = normalize_host(pattern);
    let h = normalize_host(host);
    if pat.is_empty() || h.is_empty() {
        return false;
    }

    if let Some(base) = pat.strip_prefix("*.") {
        if base.is_empty() || base.contains('*') {
            return false;
        }
        if let Some(prefix) = h.strip_suffix(base)
            && let Some(label) = prefix.strip_suffix('.')
        {
            return !label.is_empty() && !label.contains('.');
        }
        return false;
    }

    pat == h
}

fn validate_absolute_safe_path(label: &str, raw: &str) -> Result<(), String> {
    if raw.contains('\0') {
        return Err(format!("Invalid {}: must not contain NUL bytes", label));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("Invalid {}: must not be empty", label));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(format!(
            "Invalid {} '{}': must be an absolute path",
            label, raw
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "Invalid {} '{}': must not contain '..' path traversal",
            label, raw
        ));
    }
    Ok(())
}

fn validate_exact_hostname(label: &str, raw: &str) -> Result<(), String> {
    if raw.contains('\0') {
        return Err(format!("Invalid {}: must not contain NUL bytes", label));
    }
    let trimmed = raw.trim();
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 253 {
        return Err(format!(
            "Invalid {} '{}': must be a valid hostname (1..=253 bytes)",
            label, raw
        ));
    }
    if stripped.contains('*') {
        return Err(format!(
            "Invalid {} '{}': wildcard '*' is not allowed here",
            label, raw
        ));
    }
    for part in stripped.split('.') {
        if part.is_empty() || part.len() > 63 {
            return Err(format!(
                "Invalid {} '{}': hostname labels must be 1..=63 characters",
                label, raw
            ));
        }
        let bytes = part.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(format!(
                "Invalid {} '{}': hostname labels must start and end with an alphanumeric character",
                label, raw
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(format!(
                "Invalid {} '{}': hostname contains invalid character",
                label, raw
            ));
        }
    }
    Ok(())
}

fn validate_host_pattern(label: &str, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if let Some(base) = trimmed.strip_prefix("*.") {
        return validate_exact_hostname(label, base);
    }
    validate_exact_hostname(label, trimmed)
}

fn is_valid_acme_directory_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    for prefix in ["http://127.0.0.1", "http://localhost"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return rest.is_empty() || rest.starts_with(':') || rest.starts_with('/');
        }
    }
    false
}

fn is_valid_upstream_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    for scheme in ["http://", "https://", "tcp://"] {
        if let Some(rest) = lower.strip_prefix(scheme) {
            return !rest.is_empty() && !rest.starts_with('/');
        }
    }
    false
}

/// Validates a domain / server name pattern for native ingress routing.
pub fn validate_ingress_server_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 253 {
        return Err(format!("Invalid ingress server name '{}'", name));
    }
    if name.starts_with('-')
        || name.starts_with('.')
        || name.ends_with('-')
        || name.ends_with('.')
        || name.contains("..")
    {
        return Err(format!("Invalid ingress server name '{}'", name));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*')
    {
        return Err(format!(
            "Ingress server name '{}' contains disallowed characters",
            name
        ));
    }
    Ok(())
}

/// Notifies `aether-ingress` to reload routes and certificates via the Unix domain
/// control socket, falling back to Linux `SIGHUP` if the socket is unavailable.
pub fn notify_ingress_reload() {
    crate::system::ingress_ipc::notify_ingress_reload();
}

/// Sends a best-effort, non-blocking `SIGHUP` to any running `aether-ingress` process
/// on Linux. Used as a fallback when the control socket is unreachable.
pub(crate) fn send_sighup_to_ingress() {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid_str) = name.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if pid == 0 {
                continue;
            }
            let Ok(raw) = std::fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let Some(first_arg) = raw
                .split(|&b| b == 0)
                .next()
                .filter(|s| !s.is_empty())
                .and_then(|s| std::str::from_utf8(s).ok())
            else {
                continue;
            };
            let exe_name = Path::new(first_arg)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(first_arg);
            if exe_name == "aether-ingress" {
                let _ = webergency_stack_core::sys::process::send_signal(
                    pid,
                    webergency_stack_core::sys::process::ProcessSignal::Hup,
                );
            }
        }
    }
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let len_byte = data[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + n] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + n)
    };
    let end = hdr_len.checked_add(len)?;
    if data.len() < end {
        return None;
    }
    Some((tag, &data[hdr_len..end], &data[end..]))
}

fn extract_issuer_cn(
    cert: &webergency_stack_core::security::crypto::x509::X509Certificate,
) -> Option<String> {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    let (tag, mut name_body, _) = read_der_tlv(&cert.issuer_der)?;
    if tag != 0x30 {
        return None;
    }
    while let Some((rdn_tag, mut rdn_body, rem)) = read_der_tlv(name_body) {
        name_body = rem;
        if rdn_tag != 0x31 {
            continue;
        }
        while let Some((atv_tag, atv_body, atv_rem)) = read_der_tlv(rdn_body) {
            rdn_body = atv_rem;
            if atv_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_val, after_oid) = read_der_tlv(atv_body)?;
            if oid_tag == 0x06
                && oid_val == OID_CN
                && let Some((str_tag, str_val, _)) = read_der_tlv(after_oid)
                && matches!(str_tag, 0x0c | 0x13 | 0x16 | 0x1e)
                && let Ok(cn) = std::str::from_utf8(str_val)
            {
                return Some(cn.to_string());
            }
        }
    }
    None
}

fn is_cert_file_candidate(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if !(lower.ends_with(".crt") || lower.ends_with(".pem")) {
        return false;
    }
    // Skip private key files so we only parse certificates.
    if lower == "privkey.pem" || lower.ends_with("-key.pem") || lower.ends_with("_key.pem") || lower.ends_with(".key.pem") {
        return false;
    }
    true
}

fn parse_cert_summary_from_file(path: &Path, mode: &str, now_unix: u64) -> Option<IngressCertSummary> {
    use webergency_stack_core::security::crypto::x509::X509Certificate;
    const SECS_PER_DAY: u64 = 86_400;

    let bytes = std::fs::read(path).ok()?;
    let cert = if let Ok(text) = std::str::from_utf8(&bytes)
        && let Ok(bundle) = X509Certificate::from_pem_bundle(text)
        && let Some(leaf) = bundle.into_iter().next()
    {
        leaf
    } else {
        X509Certificate::from_der(&bytes).ok()?
    };

    let days_remaining = if cert.not_after >= now_unix {
        ((cert.not_after - now_unix) / SECS_PER_DAY) as i64
    } else {
        -(((now_unix - cert.not_after) / SECS_PER_DAY) as i64)
    };

    let sibling_domain = path
        .parent()
        .and_then(|p| std::fs::read_to_string(p.join("domain.txt")).ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let domain = sibling_domain
        .or_else(|| cert.san_dns_names.first().map(|s| s.to_ascii_lowercase()))
        .or_else(|| cert.common_name.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()))
        .or_else(|| path.file_stem().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()))
        .unwrap_or_default();

    Some(IngressCertSummary {
        domain,
        mode: mode.to_string(),
        not_after_unix: cert.not_after,
        days_remaining,
        issuer: extract_issuer_cn(&cert),
        path: Some(path.to_string_lossy().to_string()),
    })
}

/// Scans `<cert_dir>/{ca,acme,custom}` for `.crt`/`.pem` certificates (flat or one
/// subdirectory deep) and returns parsed summaries. Never panics if directories are missing.
pub fn list_ingress_certs_in_dir(cert_dir: &Path) -> Vec<IngressCertSummary> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut out = Vec::new();

    for mode in ["ca", "acme", "custom"] {
        let sub = cert_dir.join(mode);
        let Ok(entries) = std::fs::read_dir(&sub) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_file() {
                if is_cert_file_candidate(&path)
                    && let Some(summary) = parse_cert_summary_from_file(&path, mode, now_unix)
                {
                    out.push(summary);
                }
            } else if ft.is_dir()
                && let Ok(inner_entries) = std::fs::read_dir(&path)
            {
                let fullchain = path.join("fullchain.pem");
                if fullchain.is_file() {
                    if let Some(summary) = parse_cert_summary_from_file(&fullchain, mode, now_unix)
                    {
                        out.push(summary);
                    }
                    continue;
                }
                for inner in inner_entries.flatten() {
                    let ipath = inner.path();
                    if inner.file_type().map(|t| t.is_file()).unwrap_or(false)
                        && is_cert_file_candidate(&ipath)
                        && let Some(summary) = parse_cert_summary_from_file(&ipath, mode, now_unix)
                    {
                        out.push(summary);
                    }
                }
            }
        }
    }

    out.sort_by(|a, b| {
        a.mode
            .cmp(&b.mode)
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

/// Validates an [`IngressConfig`] before persisting or applying it.
pub fn validate_ingress_config(cfg: &IngressConfig) -> Result<(), String> {
    let http_bind = cfg.http_bind.trim();
    if http_bind.is_empty() || http_bind.parse::<SocketAddr>().is_err() {
        return Err(format!(
            "Invalid ingress.http_bind '{}': expected socket address like '0.0.0.0:80'",
            cfg.http_bind
        ));
    }

    let https_bind = cfg.https_bind.trim();
    if https_bind.is_empty() || https_bind.parse::<SocketAddr>().is_err() {
        return Err(format!(
            "Invalid ingress.https_bind '{}': expected socket address like '0.0.0.0:443'",
            cfg.https_bind
        ));
    }

    validate_absolute_safe_path("ingress.cert_storage_dir", &cfg.cert_storage_dir)?;
    validate_absolute_safe_path("ingress.control_socket", &cfg.control_socket)?;

    if !(100..=60_000).contains(&cfg.upstream_connect_timeout_ms) {
        return Err(format!(
            "Invalid ingress.upstream_connect_timeout_ms ({}): expected 100..=60000",
            cfg.upstream_connect_timeout_ms
        ));
    }
    if cfg.upstream_retry_attempts > 16 {
        return Err(format!(
            "Invalid ingress.upstream_retry_attempts ({}): expected 0..=16",
            cfg.upstream_retry_attempts
        ));
    }
    if !(10..=5_000).contains(&cfg.upstream_retry_backoff_ms) {
        return Err(format!(
            "Invalid ingress.upstream_retry_backoff_ms ({}): expected 10..=5000",
            cfg.upstream_retry_backoff_ms
        ));
    }
    if cfg.upstream_hold_timeout_secs > 120 {
        return Err(format!(
            "Invalid ingress.upstream_hold_timeout_secs ({}): expected 0..=120",
            cfg.upstream_hold_timeout_secs
        ));
    }
    if cfg.upstream_max_held_requests > 100_000 {
        return Err(format!(
            "Invalid ingress.upstream_max_held_requests ({}): expected 0..=100000",
            cfg.upstream_max_held_requests
        ));
    }

    let challenge = cfg.acme_challenge.trim().to_ascii_lowercase();
    if challenge != "http-01" && challenge != "dns-01" {
        return Err(format!(
            "Invalid ingress.acme_challenge '{}': expected 'http-01' or 'dns-01'",
            cfg.acme_challenge
        ));
    }

    if let Some(ref provider) = cfg.acme_dns_provider {
        let p = provider.trim().to_ascii_lowercase();
        if p != "cloudflare" && p != "hetzner" && p != "webhook" {
            return Err(format!(
                "Invalid ingress.acme_dns_provider '{}': expected 'cloudflare', 'hetzner', or 'webhook'",
                provider
            ));
        }
    }

    if !is_valid_acme_directory_url(&cfg.acme_directory_url) {
        return Err(format!(
            "Invalid ingress.acme_directory_url '{}': must start with 'https://' (or 'http://127.0.0.1' / 'http://localhost')",
            cfg.acme_directory_url
        ));
    }

    for (idx, cert) in cfg.custom_certs.iter().enumerate() {
        validate_host_pattern(&format!("ingress.custom_certs[{}].domain", idx), &cert.domain)?;
        validate_absolute_safe_path(
            &format!("ingress.custom_certs[{}].cert_path", idx),
            &cert.cert_path,
        )?;
        validate_absolute_safe_path(
            &format!("ingress.custom_certs[{}].key_path", idx),
            &cert.key_path,
        )?;
    }

    if let Some(ref preview_domain) = cfg.preview_domain {
        validate_exact_hostname("ingress.preview_domain", preview_domain)?;
    }

    validate_security_headers(&cfg.security)?;

    let mut seen_hosts = HashSet::new();
    for (idx, route) in cfg.routes.iter().enumerate() {
        validate_host_pattern(&format!("ingress.routes[{}].host", idx), &route.host)?;
        let normalized = normalize_host(&route.host);
        if !seen_hosts.insert(normalized.clone()) {
            return Err(format!(
                "Duplicate ingress route host '{}' at ingress.routes[{}]",
                route.host, idx
            ));
        }

        let upstream = route
            .upstream
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let static_root = route
            .static_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if route.tls_passthrough && upstream.is_none() {
            return Err(format!(
                "Invalid ingress.routes[{}] ('{}'): tls_passthrough requires a non-empty upstream",
                idx, route.host
            ));
        }

        if upstream.is_none() && static_root.is_none() {
            return Err(format!(
                "Invalid ingress.routes[{}] ('{}'): must specify 'upstream' or 'static_root'",
                idx, route.host
            ));
        }

        if let Some(u) = upstream
            && !is_valid_upstream_url(u)
        {
            return Err(format!(
                "Invalid ingress.routes[{}].upstream '{}': must start with 'http://', 'https://', or 'tcp://'",
                idx, u
            ));
        }

        if let Some(ref root) = route.static_root {
            validate_absolute_safe_path(&format!("ingress.routes[{}].static_root", idx), root)?;
        }

        if let Some(ref sec) = route.security {
            validate_security_headers(sec)
                .map_err(|e| format!("Invalid ingress.routes[{}].{}", idx, e))?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> IngressConfig {
        IngressConfig {
            http_bind: "0.0.0.0:8080".to_string(),
            https_bind: "0.0.0.0:8443".to_string(),
            cert_mode: IngressCertMode::SelfCa,
            acme_email: Some("ops@example.com".to_string()),
            acme_directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory".to_string(),
            acme_challenge: "dns-01".to_string(),
            acme_dns_provider: Some("cloudflare".to_string()),
            acme_dns_api_token: Some("cf-super-secret-token".to_string()),
            acme_dns_webhook_url: Some("https://dns-hook.example.com/challenge".to_string()),
            cert_storage_dir: "/var/lib/aether/certs".to_string(),
            custom_certs: vec![CustomCertEntry {
                domain: "*.custom.example.com".to_string(),
                cert_path: "/etc/ssl/custom.crt".to_string(),
                key_path: "/etc/ssl/custom.key".to_string(),
            }],
            own_ca_common_name: "Test Internal CA".to_string(),
            redirect_http_to_https: false,
            hsts_max_age: 604_800,
            preview_domain: Some("preview.example.com".to_string()),
            security: IngressSecurityHeaders {
                hsts_max_age: 604_800,
                x_frame_options: Some("SAMEORIGIN".to_string()),
                cross_origin_opener_policy: Some("same-origin".to_string()),
                cross_origin_resource_policy: Some("same-site".to_string()),
                csp_directives: CspDirectives {
                    font_src: Some(vec!["'self'".to_string(), "https://fonts.gstatic.com".to_string()]),
                    ..Default::default()
                },
                csrf_protection: true,
                csrf_trusted_origins: vec!["https://admin.example.com".to_string()],
                csrf_exempt_paths: vec!["/webhooks/".to_string()],
                extra_headers: {
                    let mut m = BTreeMap::new();
                    m.insert("X-Custom-Policy".to_string(), "strict".to_string());
                    m
                },
                tls_session_resumption: false,
                tls_session_cache_ttl_secs: 1800,
                tls_session_cache_capacity: 8192,
                tls_allow_v12: false,
                tls_prefer_server_ciphers: true,
                compression_enabled: false,
                compression_min_bytes: 512,
                compression_max_bytes: 4 * 1024 * 1024,
                static_cache_enabled: false,
                static_cache_max_bytes: 16 * 1024 * 1024,
                static_cache_max_file_bytes: 128 * 1024,
                static_cache_min_hits: 3,
                ..Default::default()
            },
            routes: vec![
                IngressRoute {
                    host: "atlas.example.com".to_string(),
                    upstream: Some("http://127.0.0.1:7443".to_string()),
                    tls_passthrough: false,
                    tls_insecure_skip_verify: true,
                    static_root: Some("/var/www/atlas".to_string()),
                    static_prefix: Some("/assets/".to_string()),
                    cert_mode: Some(IngressCertMode::Acme),
                    websocket: true,
                    max_body_bytes: Some(16 * 1024 * 1024),
                    rate_limit_rps: Some(100),
                    preserve_host: false,
                    security: Some(IngressSecurityHeaders {
                        x_frame_options: Some("DENY".to_string()),
                        x_content_type_options: None,
                        ..Default::default()
                    }),
                },
                IngressRoute {
                    host: "tcp.example.com".to_string(),
                    upstream: Some("tcp://127.0.0.1:7443".to_string()),
                    tls_passthrough: true,
                    ..Default::default()
                },
            ],
            ..IngressConfig::default()
        }
    }

    #[test]
    fn cert_mode_parse_and_as_str() {
        assert_eq!(IngressCertMode::default(), IngressCertMode::Auto);
        assert_eq!(IngressCertMode::Auto.as_str(), "auto");
        assert_eq!(IngressCertMode::Acme.as_str(), "acme");
        assert_eq!(IngressCertMode::Custom.as_str(), "custom");
        assert_eq!(IngressCertMode::SelfCa.as_str(), "self_ca");

        assert_eq!(IngressCertMode::parse("auto").unwrap(), IngressCertMode::Auto);
        assert_eq!(IngressCertMode::parse("ACME").unwrap(), IngressCertMode::Acme);
        assert_eq!(
            IngressCertMode::parse("custom").unwrap(),
            IngressCertMode::Custom
        );
        assert_eq!(
            IngressCertMode::parse("self_ca").unwrap(),
            IngressCertMode::SelfCa
        );
        assert_eq!(
            IngressCertMode::parse("self-ca").unwrap(),
            IngressCertMode::SelfCa
        );
        assert!(IngressCertMode::parse("letsencrypt").is_err());
    }

    #[test]
    fn yaml_snake_case_roundtrip_and_dual_case_json() {
        let cfg = sample_config();
        let yaml_text = webergency_stack_core::codec::yaml::to_yaml_string(&cfg.to_yaml_value());

        for expected in [
            "http_bind:",
            "https_bind:",
            "cert_mode: self_ca",
            "acme_email:",
            "acme_directory_url:",
            "acme_challenge: dns-01",
            "acme_dns_provider: cloudflare",
            "acme_dns_api_token:",
            "acme_dns_webhook_url:",
            "cert_storage_dir:",
            "custom_certs:",
            "cert_path:",
            "key_path:",
            "own_ca_common_name:",
            "redirect_http_to_https: false",
            "hsts_max_age: 604800",
            "preview_domain: preview.example.com",
            "tls_passthrough:",
            "tls_insecure_skip_verify: true",
            "static_root:",
            "static_prefix:",
            "max_body_bytes:",
            "rate_limit_rps: 100",
            "preserve_host: false",
            "security:",
            "hsts_include_subdomains: true",
            "hsts_preload: true",
            "x_content_type_options: nosniff",
            "referrer_policy: strict-origin-when-cross-origin",
            "permissions_policy:",
            "x_frame_options: SAMEORIGIN",
            "cross_origin_opener_policy: same-origin",
            "cross_origin_resource_policy: same-site",
            "strip_server_headers: true",
            "auto_csp: true",
            "csp_directives:",
            "font_src:",
            "csrf_protection: true",
            "auto_csrf: true",
            "csrf_trusted_origins:",
            "csrf_exempt_paths:",
            "extra_headers:",
            "cache_control_immutable:",
            "cache_control_html:",
            "cache_control_default:",
            "tls_session_tickets: false",
            "tls_session_resumption: false",
            "tls_session_cache_ttl_secs: 1800",
            "tls_session_cache_capacity: 8192",
            "tls_allow_v12: false",
            "tls_prefer_server_ciphers: true",
            "compression_enabled: false",
            "compression_min_bytes: 512",
            "compression_max_bytes: 4194304",
            "static_cache_enabled: false",
            "static_cache_max_bytes: 16777216",
            "static_cache_max_file_bytes: 131072",
            "static_cache_min_hits: 3",
        ] {
            assert!(
                yaml_text.contains(expected),
                "expected '{}' in YAML:\n{}",
                expected,
                yaml_text
            );
        }

        for forbidden in [
            "httpBind",
            "httpsBind",
            "certMode",
            "acmeEmail",
            "acmeDirectoryUrl",
            "acmeChallenge",
            "acmeDnsProvider",
            "acmeDnsApiToken",
            "acmeDnsWebhookUrl",
            "certStorageDir",
            "customCerts",
            "certPath",
            "keyPath",
            "ownCaCommonName",
            "redirectHttpToHttps",
            "hstsMaxAge",
            "previewDomain",
            "tlsPassthrough",
            "tlsInsecureSkipVerify",
            "staticRoot",
            "staticPrefix",
            "maxBodyBytes",
            "rateLimitRps",
            "preserveHost",
            "hstsIncludeSubdomains",
            "hstsPreload",
            "xContentTypeOptions",
            "referrerPolicy",
            "permissionsPolicy",
            "xFrameOptions",
            "crossOriginOpenerPolicy",
            "crossOriginResourcePolicy",
            "stripServerHeaders",
            "autoCsp",
            "cspDirectives",
            "fontSrc",
            "csrfProtection",
            "autoCsrf",
            "csrfTrustedOrigins",
            "csrfExemptPaths",
            "extraHeaders",
            "cacheControlImmutable",
            "cacheControlHtml",
            "cacheControlDefault",
            "tlsSessionTickets",
            "tlsSessionResumption",
            "tlsSessionCacheTtlSecs",
            "tlsSessionCacheCapacity",
            "tlsAllowV12",
            "tlsPreferServerCiphers",
            "compressionEnabled",
            "compressionMinBytes",
            "compressionMaxBytes",
            "staticCacheEnabled",
            "staticCacheMaxBytes",
            "staticCacheMaxFileBytes",
            "staticCacheMinHits",
        ] {
            assert!(
                !yaml_text.contains(forbidden),
                "unexpected camelCase key '{}' in YAML:\n{}",
                forbidden,
                yaml_text
            );
        }

        let from_yaml: IngressConfig = crate::system::yaml::from_yaml_str(&yaml_text).unwrap();
        assert_eq!(from_yaml, cfg);

        // camelCase ToJson
        let json_val = cfg.to_json();
        assert_eq!(json_val.get("httpBind").and_then(|v| v.as_str()), Some("0.0.0.0:8080"));
        assert_eq!(json_val.get("certMode").and_then(|v| v.as_str()), Some("self_ca"));
        assert_eq!(json_val.get("acmeDnsApiToken").and_then(|v| v.as_str()), Some("cf-super-secret-token"));
        assert_eq!(json_val.get("redirectHttpToHttps").and_then(|v| v.as_bool()), Some(false));
        assert!(json_val.get("http_bind").is_none());
        assert!(json_val.get("acme_dns_api_token").is_none());

        let sec_json = json_val.get("security").unwrap();
        assert_eq!(sec_json.get("tlsSessionResumption").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(sec_json.get("tlsSessionCacheTtlSecs").and_then(|v| v.as_u64()), Some(1800));
        assert_eq!(sec_json.get("tlsSessionCacheCapacity").and_then(|v| v.as_u64()), Some(8192));
        assert_eq!(sec_json.get("tlsAllowV12").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(sec_json.get("tlsPreferServerCiphers").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(sec_json.get("compressionEnabled").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(sec_json.get("compressionMinBytes").and_then(|v| v.as_u64()), Some(512));
        assert_eq!(sec_json.get("compressionMaxBytes").and_then(|v| v.as_u64()), Some(4 * 1024 * 1024));
        assert_eq!(sec_json.get("staticCacheEnabled").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(sec_json.get("staticCacheMaxBytes").and_then(|v| v.as_u64()), Some(16 * 1024 * 1024));
        assert_eq!(sec_json.get("staticCacheMaxFileBytes").and_then(|v| v.as_u64()), Some(128 * 1024));
        assert_eq!(sec_json.get("staticCacheMinHits").and_then(|v| v.as_u64()), Some(3));
        for forbidden_snake in [
            "tls_session_resumption",
            "tls_session_cache_ttl_secs",
            "tls_session_cache_capacity",
            "tls_allow_v12",
            "tls_prefer_server_ciphers",
            "compression_enabled",
            "compression_min_bytes",
            "compression_max_bytes",
            "static_cache_enabled",
            "static_cache_max_bytes",
            "static_cache_max_file_bytes",
            "static_cache_min_hits",
        ] {
            assert!(sec_json.get(forbidden_snake).is_none());
        }

        // Mixed dual-case FromJson parsing
        let mixed = webergency_stack_core::json!({
            "tlsSessionResumption": false,
            "tls_session_cache_ttl_secs": 300u64,
            "tlsSessionCacheCapacity": 2048u64,
            "tls_allow_v12": false,
            "tlsPreferServerCiphers": true,
            "compression_enabled": true,
            "compressionMinBytes": 2048u64,
            "compression_max_bytes": 8192u64,
            "staticCacheEnabled": true,
            "static_cache_max_bytes": 65536u64,
            "staticCacheMaxFileBytes": 16384u64,
            "static_cache_min_hits": 5u64
        });
        let parsed_mixed = IngressSecurityHeaders::from_json(&mixed).unwrap();
        assert!(!parsed_mixed.tls_session_resumption);
        assert_eq!(parsed_mixed.tls_session_cache_ttl_secs, 300);
        assert_eq!(parsed_mixed.tls_session_cache_capacity, 2048);
        assert!(!parsed_mixed.tls_allow_v12);
        assert!(parsed_mixed.tls_prefer_server_ciphers);
        assert!(parsed_mixed.compression_enabled);
        assert_eq!(parsed_mixed.compression_min_bytes, 2048);
        assert_eq!(parsed_mixed.compression_max_bytes, 8192);
        assert!(parsed_mixed.static_cache_enabled);
        assert_eq!(parsed_mixed.static_cache_max_bytes, 65536);
        assert_eq!(parsed_mixed.static_cache_max_file_bytes, 16384);
        assert_eq!(parsed_mixed.static_cache_min_hits, 5);

        let from_camel = IngressConfig::from_json(&json_val).unwrap();
        assert_eq!(from_camel, cfg);

        // snake_case FromJson
        let from_snake = IngressConfig::from_json(&cfg.to_yaml_value()).unwrap();
        assert_eq!(from_snake, cfg);

        // IngressCertSummary dual-case roundtrip
        let summary = IngressCertSummary {
            domain: "atlas.example.com".to_string(),
            mode: "acme".to_string(),
            not_after_unix: 1_800_000_000,
            days_remaining: 45,
            issuer: Some("Let's Encrypt".to_string()),
            path: Some("/var/lib/aether/certs/atlas.example.com.pem".to_string()),
        };
        let summary_json = summary.to_json();
        assert_eq!(summary_json.get("notAfterUnix").and_then(|v| v.as_u64()), Some(1_800_000_000));
        assert_eq!(summary_json.get("daysRemaining").and_then(|v| v.as_i64()), Some(45));
        assert_eq!(IngressCertSummary::from_json(&summary_json).unwrap(), summary);

        let snake_summary = webergency_stack_core::json!({
            "domain": "atlas.example.com",
            "mode": "acme",
            "not_after_unix": 1_800_000_000u64,
            "days_remaining": 45i64,
            "issuer": "Let's Encrypt",
            "path": "/var/lib/aether/certs/atlas.example.com.pem"
        });
        assert_eq!(IngressCertSummary::from_json(&snake_summary).unwrap(), summary);
    }

    #[test]
    fn redacted_json_and_debug_hide_dns_token() {
        let cfg = sample_config();
        let redacted = cfg.to_redacted_json();
        assert_eq!(
            redacted.get("acmeDnsApiToken").and_then(|v| v.as_str()),
            Some("***")
        );
        // Original config remains intact
        assert_eq!(
            cfg.acme_dns_api_token.as_deref(),
            Some("cf-super-secret-token")
        );

        let dbg = format!("{:?}", cfg);
        assert!(!dbg.contains("cf-super-secret-token"));
        assert!(dbg.contains("[REDACTED]"));

        // Empty token stays empty
        let mut empty_tok = IngressConfig::default();
        empty_tok.acme_dns_api_token = Some(String::new());
        assert_eq!(
            empty_tok
                .to_redacted_json()
                .get("acmeDnsApiToken")
                .and_then(|v| v.as_str()),
            Some("")
        );

        // None token omitted
        let none_tok = IngressConfig::default();
        assert!(none_tok.to_redacted_json().get("acmeDnsApiToken").is_none());
    }

    #[test]
    fn host_matching_rules() {
        // Exact, case-insensitive, port-stripping, trailing-dot
        assert!(ingress_host_matches("app.example.com", "app.example.com"));
        assert!(ingress_host_matches("App.Example.COM.", "app.example.com:443"));
        assert!(ingress_host_matches("app.example.com:8443", "APP.EXAMPLE.COM."));
        assert!(!ingress_host_matches("app.example.com", "api.example.com"));
        assert!(!ingress_host_matches("", "app.example.com"));
        assert!(!ingress_host_matches("app.example.com", ""));

        // Single-label wildcard matching
        assert!(ingress_host_matches("*.example.com", "foo.example.com"));
        assert!(ingress_host_matches("*.EXAMPLE.COM", "Foo.Example.Com:443"));
        assert!(ingress_host_matches("*.preview.example.com", "pr-42.preview.example.com."));
        assert!(!ingress_host_matches("*.example.com", "example.com"));
        assert!(!ingress_host_matches("*.example.com", "evilexample.com"));
        assert!(!ingress_host_matches("*.example.com", ".example.com"));
        assert!(!ingress_host_matches("*.example.com", "a.b.example.com"));
        assert!(!ingress_host_matches("*.*.example.com", "a.b.example.com"));
    }

    #[test]
    fn validate_ingress_config_accepts_valid_and_rejects_invalid() {
        let mut cfg = IngressConfig::default();
        assert!(validate_ingress_config(&cfg).is_ok());

        // Legacy `enabled` key in YAML/JSON is silently ignored since ingress is always on.
        let legacy_val = webergency_stack_core::codec::json::parse_json(
            r#"{"enabled":false,"httpBind":"0.0.0.0:8080","upstreamRetryAttempts":5,"upstreamHoldTimeoutSecs":20}"#,
        )
        .unwrap();
        let parsed_legacy = IngressConfig::from_json(&legacy_val).unwrap();
        assert_eq!(parsed_legacy.http_bind, "0.0.0.0:8080");
        assert_eq!(parsed_legacy.upstream_retry_attempts, 5);
        assert_eq!(parsed_legacy.upstream_hold_timeout_secs, 20);
        assert!(parsed_legacy.to_json().get("enabled").is_none());
        assert!(parsed_legacy.to_yaml_value().get("enabled").is_none());

        // Bounds validation for IPC socket and retry/hold settings.
        let mut bad_sock = IngressConfig::default();
        bad_sock.control_socket = "relative/ingress.sock".to_string();
        assert!(validate_ingress_config(&bad_sock).is_err());

        let mut bad_retry = IngressConfig::default();
        bad_retry.upstream_retry_attempts = 99;
        assert!(validate_ingress_config(&bad_retry).is_err());

        let mut bad_hold = IngressConfig::default();
        bad_hold.upstream_hold_timeout_secs = 999;
        assert!(validate_ingress_config(&bad_hold).is_err());

        let mut bad_backoff = IngressConfig::default();
        bad_backoff.upstream_retry_backoff_ms = 5;
        assert!(validate_ingress_config(&bad_backoff).is_err());

        // Accept Atlas http:// and tcp:// passthrough
        cfg.routes = vec![
            IngressRoute {
                host: "atlas.example.com".to_string(),
                upstream: Some("http://127.0.0.1:7443".to_string()),
                ..Default::default()
            },
            IngressRoute {
                host: "atlas-tls.example.com".to_string(),
                upstream: Some("tcp://127.0.0.1:7443".to_string()),
                tls_passthrough: true,
                ..Default::default()
            },
            IngressRoute {
                host: "*.preview.example.com".to_string(),
                static_root: Some("/var/www/previews".to_string()),
                ..Default::default()
            },
        ];
        assert!(validate_ingress_config(&cfg).is_ok());

        // Local mock ACME directory URLs allowed
        cfg.acme_directory_url = "http://127.0.0.1:14000/dir".to_string();
        assert!(validate_ingress_config(&cfg).is_ok());
        cfg.acme_directory_url = "http://localhost:14000/dir".to_string();
        assert!(validate_ingress_config(&cfg).is_ok());
        cfg.acme_directory_url = "http://127.0.0.1.evil.com/dir".to_string();
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.acme_directory_url = "http://acme.example.com/dir".to_string();
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.acme_directory_url = DEFAULT_ACME_DIRECTORY_URL.to_string();

        // Bad binds
        cfg.http_bind = "not-an-addr".to_string();
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.http_bind = DEFAULT_INGRESS_HTTP_BIND.to_string();
        cfg.https_bind = "999.0.0.1:443".to_string();
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.https_bind = DEFAULT_INGRESS_HTTPS_BIND.to_string();

        // Path traversal / relative / NUL on cert_storage_dir
        for bad_dir in ["relative/certs", "/var/lib/../etc", "/var/lib/certs\0bad"] {
            cfg.cert_storage_dir = bad_dir.to_string();
            assert!(validate_ingress_config(&cfg).is_err(), "expected err for {:?}", bad_dir);
        }
        cfg.cert_storage_dir = DEFAULT_CERT_STORAGE_DIR.to_string();

        // Invalid acme_challenge / acme_dns_provider
        cfg.acme_challenge = "tls-alpn-01".to_string();
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.acme_challenge = "dns-01".to_string();
        for p in ["cloudflare", "hetzner", "webhook"] {
            cfg.acme_dns_provider = Some(p.to_string());
            assert!(validate_ingress_config(&cfg).is_ok());
        }
        cfg.acme_dns_provider = Some("route53".to_string());
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.acme_dns_provider = None;

        // Invalid custom_certs
        cfg.custom_certs = vec![CustomCertEntry {
            domain: "ok.example.com".to_string(),
            cert_path: "/etc/../secret.pem".to_string(),
            key_path: "/etc/ssl/ok.key".to_string(),
        }];
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.custom_certs.clear();

        // Preview domain rejects wildcard
        cfg.preview_domain = Some("*.preview.example.com".to_string());
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.preview_domain = Some("preview.example.com".to_string());
        assert!(validate_ingress_config(&cfg).is_ok());

        // Route missing both upstream and static_root
        cfg.routes.push(IngressRoute {
            host: "empty.example.com".to_string(),
            ..Default::default()
        });
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.routes.pop();

        // Passthrough requires upstream
        cfg.routes.push(IngressRoute {
            host: "bad-pt.example.com".to_string(),
            tls_passthrough: true,
            static_root: Some("/var/www/static".to_string()),
            ..Default::default()
        });
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.routes.pop();

        // Bad upstream scheme
        cfg.routes.push(IngressRoute {
            host: "bad-scheme.example.com".to_string(),
            upstream: Some("ftp://127.0.0.1:21".to_string()),
            ..Default::default()
        });
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.routes.pop();

        // Static root traversal
        cfg.routes.push(IngressRoute {
            host: "bad-root.example.com".to_string(),
            static_root: Some("/var/www/../etc".to_string()),
            ..Default::default()
        });
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.routes.pop();

        // Duplicate host (case-insensitive + trailing dot)
        cfg.routes.push(IngressRoute {
            host: "ATLAS.example.com.".to_string(),
            upstream: Some("http://127.0.0.1:8081".to_string()),
            ..Default::default()
        });
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.routes.pop();

        // Invalid security header in global config and route override
        cfg.security.referrer_policy = Some("strict-origin\r\nX-Injected: 1".to_string());
        assert!(validate_ingress_config(&cfg).is_err());
        cfg.security.referrer_policy = Some(DEFAULT_REFERRER_POLICY.to_string());

        cfg.routes.push(IngressRoute {
            host: "sec-bad.example.com".to_string(),
            upstream: Some("http://127.0.0.1:8082".to_string()),
            security: Some(IngressSecurityHeaders {
                x_frame_options: Some("DENY\0".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(validate_ingress_config(&cfg).is_err());
    }

    #[test]
    fn security_headers_defaults_and_hsts_sync() {
        let sec = IngressSecurityHeaders::default();
        assert_eq!(sec.hsts_max_age, 31_536_000);
        assert!(sec.hsts_include_subdomains);
        assert!(sec.hsts_preload);
        assert_eq!(sec.x_content_type_options.as_deref(), Some("nosniff"));
        assert_eq!(
            sec.referrer_policy.as_deref(),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(
            sec.permissions_policy.as_deref(),
            Some("geolocation=(), microphone=(), camera=(), payment=()")
        );
        assert!(sec.x_frame_options.is_none());
        assert!(sec.cross_origin_opener_policy.is_none());
        assert!(sec.cross_origin_resource_policy.is_none());
        assert!(sec.strip_server_headers);
        assert!(sec.csp.is_none());
        assert!(sec.auto_csp);
        assert!(sec.csp_directives.is_empty());
        assert!(!sec.csrf_protection);
        assert!(sec.auto_csrf);
        assert!(sec.csrf_trusted_origins.is_empty());
        assert!(sec.csrf_exempt_paths.is_empty());
        assert!(sec.extra_headers.is_empty());
        assert_eq!(
            sec.cache_control_immutable.as_deref(),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(
            sec.cache_control_html.as_deref(),
            Some("no-cache, must-revalidate")
        );
        assert_eq!(
            sec.cache_control_default.as_deref(),
            Some("public, max-age=3600")
        );
        assert!(!sec.tls_session_tickets);
        assert!(sec.tls_session_resumption);
        assert_eq!(sec.tls_session_cache_ttl_secs, DEFAULT_TLS_SESSION_CACHE_TTL_SECS);
        assert_eq!(sec.tls_session_cache_ttl_secs, 600);
        assert_eq!(sec.tls_session_cache_capacity, DEFAULT_TLS_SESSION_CACHE_CAPACITY);
        assert_eq!(sec.tls_session_cache_capacity, 4096);
        assert!(sec.tls_allow_v12);
        assert!(!sec.tls_prefer_server_ciphers);
        assert!(sec.compression_enabled);
        assert_eq!(sec.compression_min_bytes, 1024);
        assert_eq!(sec.compression_max_bytes, 10 * 1024 * 1024);
        assert!(sec.static_cache_enabled);
        assert_eq!(sec.static_cache_max_bytes, 32 * 1024 * 1024);
        assert_eq!(sec.static_cache_max_file_bytes, 256 * 1024);
        assert_eq!(sec.static_cache_min_hits, 2);

        // Top-level hsts_max_age syncs into security when security doesn't specify it
        let legacy = webergency_stack_core::json!({
            "hsts_max_age": 86400u64
        });
        let parsed = IngressConfig::from_json(&legacy).unwrap();
        assert_eq!(parsed.hsts_max_age, 86400);
        assert_eq!(parsed.security.hsts_max_age, 86400);

        // security.hsts_max_age syncs up when top-level doesn't specify it
        let nested = webergency_stack_core::json!({
            "security": { "hstsMaxAge": 1209600u64 }
        });
        let parsed_nested = IngressConfig::from_json(&nested).unwrap();
        assert_eq!(parsed_nested.hsts_max_age, 1209600);
        assert_eq!(parsed_nested.security.hsts_max_age, 1209600);

        // Null explicitly disables defaulted header fields
        let disabled = webergency_stack_core::json!({
            "xContentTypeOptions": null,
            "cache_control_default": null
        });
        let parsed_disabled = IngressSecurityHeaders::from_json(&disabled).unwrap();
        assert_eq!(parsed_disabled.x_content_type_options, None);
        assert_eq!(parsed_disabled.cache_control_default, None);
        assert_eq!(
            parsed_disabled.referrer_policy.as_deref(),
            Some("strict-origin-when-cross-origin")
        );
    }

    #[test]
    fn build_effective_csp_override_disabled_and_auto() {
        let domains = vec![
            "https://App.Example.com:443/".to_string(),
            "app.example.com.".to_string(),
            "*".to_string(),
            "*.staging.example.com".to_string(),
            "[::1]:8080".to_string(),
        ];
        let allowed = vec![
            "https://api.example.com:8443".to_string(),
            "*.sentry.io".to_string(),
            "*".to_string(),
        ];

        // Explicit raw CSP wins verbatim
        let explicit = IngressSecurityHeaders {
            csp: Some("  default-src 'none'; img-src 'self'  ".to_string()),
            auto_csp: false,
            ..Default::default()
        };
        assert_eq!(
            build_effective_csp(&domains, &allowed, &explicit).as_deref(),
            Some("default-src 'none'; img-src 'self'")
        );

        // auto_csp: false without raw CSP emits None
        let off = IngressSecurityHeaders {
            auto_csp: false,
            ..Default::default()
        };
        assert_eq!(build_effective_csp(&domains, &allowed, &off), None);

        // Auto-CSP normalizes hosts, strips ports, keeps bracketed IPv6 & *.domain, skips bare *
        let auto = IngressSecurityHeaders::default();
        let csp = build_effective_csp(&domains, &allowed, &auto).unwrap();
        assert_eq!(
            csp,
            "default-src 'self' app.example.com *.staging.example.com [::1]; \
             connect-src 'self' app.example.com *.staging.example.com [::1] api.example.com *.sentry.io wss:; \
             font-src 'self' data:; \
             img-src 'self' data: blob:; \
             object-src 'none'; \
             base-uri 'self'; \
             form-action 'self' app.example.com *.staging.example.com [::1]"
        );

        // Ramp Global directive override profile
        let ramp = IngressSecurityHeaders {
            csp_directives: CspDirectives {
                connect_src: Some(vec![
                    "*.ramp.global".to_string(),
                    "*.sentry.io".to_string(),
                    "*.amazonaws.com".to_string(),
                    "*.mapbox.com".to_string(),
                ]),
                font_src: Some(vec![
                    "'self'".to_string(),
                    "data:".to_string(),
                    "https://fonts.gstatic.com".to_string(),
                ]),
                img_src: Some(vec![
                    "'self'".to_string(),
                    "data:".to_string(),
                    "blob:".to_string(),
                    "https://*.amazonaws.com".to_string(),
                    "https://*.mapbox.com".to_string(),
                ]),
                frame_src: Some(vec![
                    "'self'".to_string(),
                    "https://www.youtube-nocookie.com".to_string(),
                    "https://view.officeapps.live.com".to_string(),
                    "https://*.amazonaws.com".to_string(),
                ]),
                script_src: Some(vec![
                    "'self'".to_string(),
                    "'unsafe-inline'".to_string(),
                    "*.ramp.global".to_string(),
                    "'sha256-AbCdEf=='".to_string(),
                ]),
                style_src: Some(vec![
                    "'self'".to_string(),
                    "'unsafe-inline'".to_string(),
                    "https://fonts.googleapis.com".to_string(),
                ]),
                ..Default::default()
            },
            ..Default::default()
        };
        let ramp_csp = build_effective_csp(
            &["app.ramp.global".to_string()],
            &[],
            &ramp,
        )
        .unwrap();
        assert!(ramp_csp.contains("connect-src 'self' app.ramp.global wss: *.ramp.global *.sentry.io *.amazonaws.com *.mapbox.com"));
        assert!(ramp_csp.contains("font-src 'self' data: https://fonts.gstatic.com"));
        assert!(ramp_csp.contains("frame-src 'self' https://www.youtube-nocookie.com https://view.officeapps.live.com https://*.amazonaws.com"));
        assert!(ramp_csp.contains("script-src 'self' 'unsafe-inline' *.ramp.global 'sha256-AbCdEf=='"));
        assert!(ramp_csp.contains("style-src 'self' 'unsafe-inline' https://fonts.googleapis.com"));
    }

    #[test]
    fn build_effective_csrf_origins_dedupes_and_respects_auto_csrf() {
        let domains = vec![
            "App.Example.com:443".to_string(),
            "app.example.com.".to_string(),
            "*".to_string(),
            "api.example.com".to_string(),
        ];
        let sec = IngressSecurityHeaders {
            auto_csrf: true,
            csrf_trusted_origins: vec![
                "https://app.example.com/".to_string(),
                "HTTPS://ADMIN.EXAMPLE.COM".to_string(),
            ],
            ..Default::default()
        };
        assert_eq!(
            build_effective_csrf_origins(&domains, &sec),
            vec![
                "https://app.example.com".to_string(),
                "https://api.example.com".to_string(),
                "https://admin.example.com".to_string(),
            ]
        );

        let manual = IngressSecurityHeaders {
            auto_csrf: false,
            csrf_trusted_origins: vec!["https://only.example.com".to_string()],
            ..Default::default()
        };
        assert_eq!(
            build_effective_csrf_origins(&domains, &manual),
            vec!["https://only.example.com".to_string()]
        );
    }

    #[test]
    fn validate_security_headers_rejects_ctl_and_bad_header_names() {
        let ok = IngressSecurityHeaders::default();
        assert!(validate_security_headers(&ok).is_ok());

        let mut bad_csp = IngressSecurityHeaders::default();
        bad_csp.csp = Some("default-src 'self'\nX-Evil: 1".to_string());
        assert!(validate_security_headers(&bad_csp).is_err());

        let mut bad_dir = IngressSecurityHeaders::default();
        bad_dir.csp_directives.script_src = Some(vec!["'self'\r".to_string()]);
        assert!(validate_security_headers(&bad_dir).is_err());

        let mut bad_csrf = IngressSecurityHeaders::default();
        bad_csrf.csrf_trusted_origins = vec!["https://a.example.com\0".to_string()];
        assert!(validate_security_headers(&bad_csrf).is_err());

        let mut bad_exempt = IngressSecurityHeaders::default();
        bad_exempt.csrf_exempt_paths = vec!["/hook\r\n".to_string()];
        assert!(validate_security_headers(&bad_exempt).is_err());

        let mut bad_cache = IngressSecurityHeaders::default();
        bad_cache.cache_control_html = Some("no-cache\n".to_string());
        assert!(validate_security_headers(&bad_cache).is_err());

        let mut bad_key = IngressSecurityHeaders::default();
        bad_key.extra_headers.insert("Bad Header".to_string(), "v".to_string());
        assert!(validate_security_headers(&bad_key).is_err());

        let mut bad_colon_key = IngressSecurityHeaders::default();
        bad_colon_key.extra_headers.insert("X-Foo:Bar".to_string(), "v".to_string());
        assert!(validate_security_headers(&bad_colon_key).is_err());

        let mut empty_key = IngressSecurityHeaders::default();
        empty_key.extra_headers.insert("".to_string(), "v".to_string());
        assert!(validate_security_headers(&empty_key).is_err());

        let mut bad_val = IngressSecurityHeaders::default();
        bad_val.extra_headers.insert("X-Ok".to_string(), "bad\rval".to_string());
        assert!(validate_security_headers(&bad_val).is_err());
    }

    #[test]
    fn merge_override_layers_directives_and_extra_headers() {
        let mut base = IngressSecurityHeaders::default();
        base.extra_headers.insert("X-Base".to_string(), "1".to_string());
        base.extra_headers.insert("X-Shared".to_string(), "base".to_string());
        base.csp_directives.font_src = Some(vec!["'self'".to_string()]);
        base.csrf_trusted_origins = vec!["https://global.example.com".to_string()];

        let mut ov = IngressSecurityHeaders::default();
        ov.x_frame_options = Some("DENY".to_string());
        ov.extra_headers.insert("X-Shared".to_string(), "route".to_string());
        ov.extra_headers.insert("X-Route".to_string(), "2".to_string());
        ov.csp_directives.img_src = Some(vec!["'self'".to_string(), "data:".to_string()]);
        ov.tls_session_resumption = false;
        ov.tls_session_cache_ttl_secs = 1200;
        ov.tls_session_cache_capacity = 2048;
        ov.tls_allow_v12 = false;
        ov.tls_prefer_server_ciphers = true;
        ov.compression_enabled = false;
        ov.compression_min_bytes = 2048;
        ov.compression_max_bytes = 5 * 1024 * 1024;
        ov.static_cache_enabled = false;
        ov.static_cache_max_bytes = 8 * 1024 * 1024;
        ov.static_cache_max_file_bytes = 64 * 1024;
        ov.static_cache_min_hits = 4;

        let merged = resolve_security_headers(&base, Some(&ov));
        assert_eq!(merged.x_frame_options.as_deref(), Some("DENY"));
        assert_eq!(merged.extra_headers.get("X-Base").map(String::as_str), Some("1"));
        assert_eq!(merged.extra_headers.get("X-Shared").map(String::as_str), Some("route"));
        assert_eq!(merged.extra_headers.get("X-Route").map(String::as_str), Some("2"));
        assert_eq!(merged.csp_directives.font_src, Some(vec!["'self'".to_string()]));
        assert_eq!(
            merged.csp_directives.img_src,
            Some(vec!["'self'".to_string(), "data:".to_string()])
        );
        assert_eq!(
            merged.csrf_trusted_origins,
            vec!["https://global.example.com".to_string()]
        );
        assert!(!merged.tls_session_resumption);
        assert_eq!(merged.tls_session_cache_ttl_secs, 1200);
        assert_eq!(merged.tls_session_cache_capacity, 2048);
        assert!(!merged.tls_allow_v12);
        assert!(merged.tls_prefer_server_ciphers);
        assert!(!merged.compression_enabled);
        assert_eq!(merged.compression_min_bytes, 2048);
        assert_eq!(merged.compression_max_bytes, 5 * 1024 * 1024);
        assert!(!merged.static_cache_enabled);
        assert_eq!(merged.static_cache_max_bytes, 8 * 1024 * 1024);
        assert_eq!(merged.static_cache_max_file_bytes, 64 * 1024);
        assert_eq!(merged.static_cache_min_hits, 4);
    }

    #[test]
    fn validate_security_headers_compression_and_static_cache_bounds() {
        // Default values pass
        assert!(validate_security_headers(&IngressSecurityHeaders::default()).is_ok());

        // compression_enabled: max == 0 rejected
        let mut comp_zero = IngressSecurityHeaders::default();
        comp_zero.compression_min_bytes = 0;
        comp_zero.compression_max_bytes = 0;
        assert!(validate_security_headers(&comp_zero).is_err());

        // compression_enabled: min > max rejected
        let mut comp_inverted = IngressSecurityHeaders::default();
        comp_inverted.compression_min_bytes = 2048;
        comp_inverted.compression_max_bytes = 1024;
        assert!(validate_security_headers(&comp_inverted).is_err());

        // compression_enabled: min == max (> 0) accepted
        let mut comp_equal = IngressSecurityHeaders::default();
        comp_equal.compression_min_bytes = 1024;
        comp_equal.compression_max_bytes = 1024;
        assert!(validate_security_headers(&comp_equal).is_ok());

        // compression_enabled == false skips compression bounds
        comp_zero.compression_enabled = false;
        assert!(validate_security_headers(&comp_zero).is_ok());
        comp_inverted.compression_enabled = false;
        assert!(validate_security_headers(&comp_inverted).is_ok());

        // static_cache_enabled: min_hits == 0 rejected
        let mut cache_zero_hits = IngressSecurityHeaders::default();
        cache_zero_hits.static_cache_min_hits = 0;
        assert!(validate_security_headers(&cache_zero_hits).is_err());

        // static_cache_enabled: max_file_bytes > max_bytes (when max_bytes > 0) rejected
        let mut cache_file_gt_max = IngressSecurityHeaders::default();
        cache_file_gt_max.static_cache_max_bytes = 1024;
        cache_file_gt_max.static_cache_max_file_bytes = 2048;
        assert!(validate_security_headers(&cache_file_gt_max).is_err());

        // static_cache_enabled: max_bytes == 0 disables file-vs-total comparison
        let mut cache_unbounded = IngressSecurityHeaders::default();
        cache_unbounded.static_cache_max_bytes = 0;
        cache_unbounded.static_cache_max_file_bytes = 256 * 1024;
        assert!(validate_security_headers(&cache_unbounded).is_ok());

        // static_cache_enabled: max_file_bytes == max_bytes accepted
        let mut cache_equal = IngressSecurityHeaders::default();
        cache_equal.static_cache_max_bytes = 64 * 1024;
        cache_equal.static_cache_max_file_bytes = 64 * 1024;
        assert!(validate_security_headers(&cache_equal).is_ok());

        // static_cache_enabled == false skips static cache bounds
        cache_zero_hits.static_cache_enabled = false;
        assert!(validate_security_headers(&cache_zero_hits).is_ok());
        cache_file_gt_max.static_cache_enabled = false;
        assert!(validate_security_headers(&cache_file_gt_max).is_ok());
    }

    #[test]
    fn validate_security_headers_tls_session_resumption_bounds() {
        // Defaults pass
        assert!(validate_security_headers(&IngressSecurityHeaders::default()).is_ok());

        // TTL boundary values accepted when enabled
        for ttl in [60u64, 600, 7200] {
            let mut sec = IngressSecurityHeaders::default();
            sec.tls_session_cache_ttl_secs = ttl;
            assert!(validate_security_headers(&sec).is_ok(), "expected ok for ttl={}", ttl);
        }

        // TTL out of range rejected when enabled
        for ttl in [0u64, 59, 7201] {
            let mut sec = IngressSecurityHeaders::default();
            sec.tls_session_cache_ttl_secs = ttl;
            assert!(validate_security_headers(&sec).is_err(), "expected err for ttl={}", ttl);
        }

        // Capacity boundary values accepted when enabled
        for cap in [1usize, 4096, 65536] {
            let mut sec = IngressSecurityHeaders::default();
            sec.tls_session_cache_capacity = cap;
            assert!(validate_security_headers(&sec).is_ok(), "expected ok for cap={}", cap);
        }

        // Capacity out of range rejected when enabled
        for cap in [0usize, 65537] {
            let mut sec = IngressSecurityHeaders::default();
            sec.tls_session_cache_capacity = cap;
            assert!(validate_security_headers(&sec).is_err(), "expected err for cap={}", cap);
        }

        // Out-of-range TTL and capacity allowed when tls_session_resumption is false
        let mut disabled = IngressSecurityHeaders::default();
        disabled.tls_session_resumption = false;
        disabled.tls_session_cache_ttl_secs = 0;
        disabled.tls_session_cache_capacity = 0;
        assert!(validate_security_headers(&disabled).is_ok());

        let mut disabled_high = IngressSecurityHeaders::default();
        disabled_high.tls_session_resumption = false;
        disabled_high.tls_session_cache_ttl_secs = 99999;
        disabled_high.tls_session_cache_capacity = 99999;
        assert!(validate_security_headers(&disabled_high).is_ok());
    }

    #[test]
    fn validate_ingress_server_name_rules() {
        assert!(validate_ingress_server_name("example.com").is_ok());
        assert!(validate_ingress_server_name("*.example.com").is_ok());
        assert!(validate_ingress_server_name("app-1.sub.example.com").is_ok());

        assert!(validate_ingress_server_name("").is_err());
        assert!(validate_ingress_server_name("-bad.com").is_err());
        assert!(validate_ingress_server_name(".bad.com").is_err());
        assert!(validate_ingress_server_name("bad.com-").is_err());
        assert!(validate_ingress_server_name("bad.com.").is_err());
        assert!(validate_ingress_server_name("a..b.com").is_err());
        assert!(validate_ingress_server_name("bad;inject.com").is_err());
        assert!(validate_ingress_server_name("bad space.com").is_err());
    }

    #[test]
    fn list_ingress_certs_in_dir_handles_missing_and_parses_pem_and_der() {
        use webergency_stack_core::security::crypto::p384::P384Keypair;
        use webergency_stack_core::security::crypto::x509::generate_self_signed_p384_cert;

        let dir = std::env::temp_dir().join(format!("aether_ingress_certs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Missing directory never panics and returns empty
        assert!(list_ingress_certs_in_dir(&dir).is_empty());

        std::fs::create_dir_all(dir.join("ca")).unwrap();
        std::fs::create_dir_all(dir.join("acme/app.example.com")).unwrap();
        std::fs::create_dir_all(dir.join("custom")).unwrap();

        let kp = P384Keypair::generate().unwrap();
        let (ca_der, _ca_pem) = generate_self_signed_p384_cert("Aether Test CA", &["ca.local"], &kp);
        let (_acme_der, acme_pem) =
            generate_self_signed_p384_cert("app.example.com", &["app.example.com"], &kp);
        let (_custom_der, custom_pem) =
            generate_self_signed_p384_cert("custom.example.com", &["custom.example.com"], &kp);

        std::fs::write(dir.join("ca/root-ca.crt"), &ca_der).unwrap();
        std::fs::write(dir.join("acme/app.example.com/fullchain.pem"), &acme_pem).unwrap();
        std::fs::write(dir.join("acme/app.example.com/privkey.pem"), b"not-a-cert").unwrap();
        std::fs::write(dir.join("acme/app.example.com/domain.txt"), b"app.example.com\n").unwrap();
        std::fs::write(dir.join("custom/custom.example.com.pem"), &custom_pem).unwrap();

        let summaries = list_ingress_certs_in_dir(&dir);
        assert_eq!(summaries.len(), 3);
        assert_eq!(summaries[0].mode, "acme");
        assert_eq!(summaries[0].domain, "app.example.com");
        assert_eq!(summaries[0].issuer.as_deref(), Some("app.example.com"));
        assert_eq!(summaries[1].mode, "ca");
        assert_eq!(summaries[1].domain, "ca.local");
        assert_eq!(summaries[2].mode, "custom");
        assert_eq!(summaries[2].domain, "custom.example.com");

        // Safe best-effort no-op / scan
        notify_ingress_reload();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
