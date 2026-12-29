use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{Shutdown, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_common::system::config::AetherConfig;
use aether_common::system::ingress::{
    IngressCertMode, IngressConfig, IngressSecurityHeaders, build_effective_csp,
    build_effective_csrf_origins, ingress_host_matches, resolve_security_headers,
};
use aether_common::system::ingress_ipc::IngressServiceState;
use aether_common::system::registry::{InstanceEntry, SandboxRegistryConfig};
use aether_common::system::static_assets::STATIC_LINK_NAME;
use webergency_stack_core::codec::{ConfigValue, FromJson};
use webergency_stack_core::codec::json as core_json;
use webergency_stack_core::net::rate_limit::KeyedRateLimiter;
use webergency_stack_core::net::tls::{
    AsyncTlsReadHalf, AsyncTlsStream, AsyncTlsWriteHalf, TlsClientConfig, TlsConnector,
};
use webergency_stack_core::net::TcpStream as AsyncTcpStream;
use webergency_stack_core::rt;

use crate::acme::Http01ChallengeStore;
use crate::cache::HotFileCache;
use crate::coordinator::{IngressCoordinator, UpstreamPool};
use crate::static_files::{
    COMPRESS_OFFLOAD_THRESHOLD, STATIC_STREAM_CHUNK_SIZE, StaticBody, StaticServeOptions,
    compress_bytes, encoding_etag_suffix, is_compressible_mime, negotiate_dynamic_encoding,
    serve_static_request_with_cache_async,
};

pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;
pub(crate) const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Incoming request bodies up to this size are buffered in RAM for full failover/retry replay.
/// Larger or chunked uploads stream directly to the upstream and hold *before* accepting the
/// body (backpressuring at TCP/TLS or HTTP/2 stream window level) when no service is up.
pub const REQUEST_BODY_REPLAY_BUFFER_BYTES: usize = 256 * 1024;
pub(crate) const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_BUF_SIZE: usize = 16 * 1024;
pub(crate) const STREAM_BUF_SIZE: usize = 64 * 1024;
pub const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(60);
pub const KEEP_ALIVE_MAX_REQUESTS: usize = 1000;

/// Fingerprinting headers stripped from every proxied response when `strip_server_headers` is true.
pub const FINGERPRINT_HEADERS: &[&str] = &[
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-runtime",
    "x-generator",
    "x-drupal-cache",
    "x-envoy-upstream-service-time",
    "via",
];

pub(crate) fn is_fingerprint_header(name: &str) -> bool {
    FINGERPRINT_HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

/// Builds the full list of security response headers applied `always` across
/// static, proxied, redirect, and ingress error responses.
pub fn build_security_response_headers(
    sec: &IngressSecurityHeaders,
    is_tls: bool,
    route_domains: &[String],
    allowed_domains: &[String],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if is_tls && sec.hsts_max_age > 0 {
        let mut hsts = format!("max-age={}", sec.hsts_max_age);
        if sec.hsts_include_subdomains {
            hsts.push_str("; includeSubDomains");
        }
        if sec.hsts_preload {
            hsts.push_str("; preload");
        }
        out.push(("Strict-Transport-Security".to_string(), hsts));
    }
    if let Some(csp) = build_effective_csp(route_domains, allowed_domains, sec) {
        out.push(("Content-Security-Policy".to_string(), csp));
    }
    for (name, opt) in [
        ("X-Content-Type-Options", &sec.x_content_type_options),
        ("Referrer-Policy", &sec.referrer_policy),
        ("Permissions-Policy", &sec.permissions_policy),
        ("X-Frame-Options", &sec.x_frame_options),
        (
            "Cross-Origin-Opener-Policy",
            &sec.cross_origin_opener_policy,
        ),
        (
            "Cross-Origin-Resource-Policy",
            &sec.cross_origin_resource_policy,
        ),
    ] {
        if let Some(val) = opt {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                out.push((name.to_string(), trimmed.to_string()));
            }
        }
    }
    for (k, v) in &sec.extra_headers {
        if let Some(pos) = out.iter().position(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
            out[pos] = (k.clone(), v.clone());
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

pub(crate) fn header_list_contains(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

fn is_state_changing_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("POST")
        || method.eq_ignore_ascii_case("PUT")
        || method.eq_ignore_ascii_case("PATCH")
        || method.eq_ignore_ascii_case("DELETE")
}

fn path_matches_exempt(path: &str, patterns: &[String]) -> bool {
    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(prefix) = pat.strip_suffix('*') {
            if path.starts_with(prefix) {
                return true;
            }
        } else if path == pat {
            return true;
        }
    }
    false
}

fn extract_origin_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme_end, scheme_len) = (trimmed.find("://")?, 3usize);
    let scheme = trimmed[..scheme_end].to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let rest = &trimmed[scheme_end + scheme_len..];
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(format!("{}://{}", scheme, authority.to_ascii_lowercase()))
}

fn csrf_origin_matches(candidate: &str, pattern: &str) -> bool {
    let cand = candidate.trim().trim_end_matches('/').to_ascii_lowercase();
    let pat = pattern.trim().trim_end_matches('/').to_ascii_lowercase();
    if cand == pat {
        return true;
    }
    let Some((cand_scheme, cand_host)) = cand.split_once("://") else {
        return false;
    };
    let Some((pat_scheme, pat_host)) = pat.split_once("://") else {
        return false;
    };
    if cand_scheme != pat_scheme {
        return false;
    }
    if let Some(suffix) = pat_host.strip_prefix("*.") {
        let dot_suffix = format!(".{}", suffix);
        if cand_host.len() > dot_suffix.len()
            && cand_host.ends_with(&dot_suffix)
            && !cand_host.contains(['/', '?', '#', ' '])
        {
            return true;
        }
    }
    false
}

/// Validates state-changing requests against auto-generated and configured CSRF rules.
pub fn check_csrf_request(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    route_domains: &[String],
    sec: &IngressSecurityHeaders,
) -> Result<(), &'static str> {
    if !sec.csrf_protection || !is_state_changing_method(method) {
        return Ok(());
    }

    let path_only = path.split('?').next().unwrap_or(path);
    if path_matches_exempt(path_only, &sec.csrf_exempt_paths) {
        return Ok(());
    }

    let has_cookie = header_get(headers, "cookie")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let has_bearer = header_get(headers, "authorization")
        .map(|v| {
            let t = v.trim();
            t.len() > 7 && t[..7].eq_ignore_ascii_case("bearer ")
        })
        .unwrap_or(false);
    if has_bearer && !has_cookie {
        return Ok(());
    }

    if let Some(sfs) = header_get(headers, "sec-fetch-site")
        && sfs.trim().eq_ignore_ascii_case("cross-site")
    {
        return Err("CSRF check failed: cross-site request blocked\n");
    }

    let trusted = build_effective_csrf_origins(route_domains, sec);

    if let Some(origin_raw) = header_get(headers, "origin") {
        let origin = origin_raw.trim().trim_end_matches('/').to_ascii_lowercase();
        if origin.is_empty() || origin == "null" {
            return Err("CSRF check failed: invalid Origin\n");
        }
        if trusted.iter().any(|pat| csrf_origin_matches(&origin, pat)) {
            return Ok(());
        }
        return Err("CSRF check failed: untrusted Origin\n");
    }

    if let Some(referer_raw) = header_get(headers, "referer") {
        let Some(ref_origin) = extract_origin_from_url(referer_raw) else {
            return Err("CSRF check failed: invalid Referer\n");
        };
        if trusted
            .iter()
            .any(|pat| csrf_origin_matches(&ref_origin, pat))
        {
            return Ok(());
        }
        return Err("CSRF check failed: untrusted Referer\n");
    }

    if has_cookie {
        return Err("CSRF check failed: missing Origin or Referer\n");
    }

    Ok(())
}

/// A static asset prefix mounted on a route (used by hybrid static+dynamic instances).
#[derive(Debug, Clone)]
pub struct DiscoveredStaticRoute {
    pub prefix: String,
    pub root: PathBuf,
    pub canonical_root: Option<PathBuf>,
    pub immutable: bool,
    pub spa: bool,
    pub route_domains: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub security: IngressSecurityHeaders,
    pub sec_headers_https: Arc<Vec<(String, String)>>,
    pub sec_headers_http: Arc<Vec<(String, String)>>,
}

/// A resolved ingress route entry in the live routing table.
#[derive(Debug, Clone)]
pub struct ActiveRoute {
    pub host: String,
    pub upstreams: Vec<String>,
    pub tls_passthrough: bool,
    pub tls_insecure_skip_verify: bool,
    pub static_root: Option<PathBuf>,
    pub canonical_static_root: Option<PathBuf>,
    pub static_prefix: Option<String>,
    pub static_routes: Vec<DiscoveredStaticRoute>,
    pub spa: bool,
    pub cert_mode: Option<IngressCertMode>,
    pub websocket: bool,
    pub max_body_bytes: Option<usize>,
    pub rate_limit_rps: Option<u32>,
    pub preserve_host: bool,
    pub preview_prefix: bool,
    #[allow(dead_code)]
    pub is_daemon_control: bool,
    pub replica_hash: Option<aether_common::system::ReplicaHashSpec>,
    pub route_domains: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub security: IngressSecurityHeaders,
    pub sec_headers_https: Arc<Vec<(String, String)>>,
    pub sec_headers_http: Arc<Vec<(String, String)>>,
}

/// Live immutable routing snapshot swapped atomically on config/registry hot-reload.
pub struct RouteTable {
    routes: Vec<ActiveRoute>,
    rr_counters: Vec<AtomicUsize>,
    rate_limiters: HashMap<String, Arc<KeyedRateLimiter>>,
    default_security: IngressSecurityHeaders,
    default_sec_headers_https: Arc<Vec<(String, String)>>,
    default_sec_headers_http: Arc<Vec<(String, String)>>,
    has_tls_passthrough: bool,
}

fn extract_cookie_value<'a>(
    headers: &'a [(String, String)],
    cookie_name: &str,
) -> Option<&'a str> {
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in v.split(';') {
            let Some((name, val)) = pair.split_once('=') else {
                continue;
            };
            if name.trim() == cookie_name {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    None
}

fn extract_affinity_key<'a>(
    spec: &aether_common::system::ReplicaHashSpec,
    peer_ip: &'a str,
    headers: &'a [(String, String)],
) -> Option<&'a str> {
    match spec {
        aether_common::system::ReplicaHashSpec::ClientIp => {
            let trimmed = peer_ip.trim();
            if trimmed.is_empty() { None } else { Some(trimmed) }
        }
        aether_common::system::ReplicaHashSpec::Header(name) => {
            for (k, v) in headers {
                if k.eq_ignore_ascii_case(name) {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed);
                    }
                }
            }
            None
        }
        aether_common::system::ReplicaHashSpec::Cookie(name) => extract_cookie_value(headers, name),
    }
}

fn fnv1a_64_hrw(key: &str, upstream: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^= 0xff;
    hash = hash.wrapping_mul(0x100000001b3);
    for b in upstream.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub(crate) fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let no_path = no_scheme.split('/').next().unwrap_or(no_scheme);
    let no_port = if let Some(rest) = no_path.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            &no_path[..=end + 1]
        } else {
            no_path
        }
    } else if let Some((h, p)) = no_path.rsplit_once(':')
        && !h.contains(':')
        && p.chars().all(|c| c.is_ascii_digit())
    {
        h
    } else {
        no_path
    };
    no_port.trim_end_matches('.').to_ascii_lowercase()
}

fn push_unique_domain(out: &mut Vec<String>, seen: &mut HashSet<String>, domain: String) {
    if !domain.is_empty() && seen.insert(domain.clone()) {
        out.push(domain);
    }
}

fn read_instance_config_json(instance_dir: &Path) -> Option<ConfigValue> {
    let cfg_path = instance_dir.join("config.json");
    let content = fs::read_to_string(cfg_path).ok()?;
    core_json::from_str(&content).ok()
}

fn read_blue_green_active_port(val: &ConfigValue) -> Option<u16> {
    for key in ["activePort", "active_port"] {
        if let Some(p) = val.get(key).and_then(|v| v.as_u64())
            && p > 0
            && p <= u16::MAX as u64
        {
            return Some(p as u16);
        }
    }
    if let Some(bg) = val.get("blueGreen").or_else(|| val.get("blue_green")) {
        for key in ["activePort", "active_port"] {
            if let Some(p) = bg.get(key).and_then(|v| v.as_u64())
                && p > 0
                && p <= u16::MAX as u64
            {
                return Some(p as u16);
            }
        }
    }
    None
}

fn read_instance_allowed_domains(val: &ConfigValue) -> Vec<String> {
    let candidate = val
        .get("container")
        .and_then(|c| {
            c.get("allowedDomains")
                .or_else(|| c.get("allowed_domains"))
        })
        .or_else(|| val.get("allowedDomains"))
        .or_else(|| val.get("allowed_domains"));
    candidate
        .and_then(|v| Vec::<String>::from_json(v).ok())
        .unwrap_or_default()
}

fn read_instance_security_override(val: &ConfigValue) -> Option<IngressSecurityHeaders> {
    let candidate = val
        .get("container")
        .and_then(|c| c.get("ingress"))
        .and_then(|ing| {
            ing.get("security")
                .or_else(|| ing.get("securityHeaders"))
                .or_else(|| ing.get("security_headers"))
        })
        .or_else(|| {
            val.get("ingress").and_then(|ing| {
                ing.get("security")
                    .or_else(|| ing.get("securityHeaders"))
                    .or_else(|| ing.get("security_headers"))
            })
        })
        .or_else(|| val.get("security"));
    match candidate {
        Some(ConfigValue::Null) | None => None,
        Some(sv) => IngressSecurityHeaders::from_json(sv).ok(),
    }
}

fn load_instance_sandbox_fallback(val: &ConfigValue) -> Option<SandboxRegistryConfig> {
    if let Some(sb_val) = val.get("sandbox")
        && let Ok(sb) = FromJson::from_json(sb_val)
    {
        return Some(sb);
    }
    None
}

fn daemon_http_upstream(api_bind: &str) -> String {
    let trimmed = api_bind.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        let host = if addr.ip().is_unspecified() {
            "127.0.0.1".to_string()
        } else {
            addr.ip().to_string()
        };
        if addr.is_ipv6() {
            format!("http://[{}]:{}", host, addr.port())
        } else {
            format!("http://{}:{}", host, addr.port())
        }
    } else {
        format!("http://{}", trimmed)
    }
}

impl RouteTable {
    /// Builds a merged [`RouteTable`] from:
    /// 1. Explicit `config.ingress.routes` (external services like Atlas),
    /// 2. Auto-discovered active Aether instances from `instances.json` + per-instance `config.json`,
    /// 3. `preview_domain` (`*.<preview_domain>` -> `aether-daemon` `/preview/<token><path>`),
    /// 4. `config.domain` -> `aether-daemon`.
    pub fn build(config: &AetherConfig, instances_dir: &Path, registry_path: &Path) -> Self {
        let mut routes: Vec<ActiveRoute> = Vec::new();
        let mut claimed_hosts: HashSet<String> = HashSet::new();
        let global_sec = config.ingress.security.clone();

        // 1. Explicit ingress routes (highest precedence)
        for r in &config.ingress.routes {
            let host = normalize_host(&r.host);
            if host.is_empty() {
                continue;
            }
            let upstreams = r
                .upstream
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| vec![s.to_string()])
                .unwrap_or_default();
            let security = resolve_security_headers(&global_sec, r.security.as_ref());
            let r_domains = vec![host.clone()];
            let sec_headers_https = Arc::new(build_security_response_headers(&security, true, &r_domains, &[]));
            let sec_headers_http = Arc::new(build_security_response_headers(&security, false, &r_domains, &[]));
            let static_root = r.static_root.as_ref().map(PathBuf::from);
            let canonical_static_root = static_root.as_ref().and_then(|p| fs::canonicalize(p).ok());
            claimed_hosts.insert(host.clone());
            routes.push(ActiveRoute {
                route_domains: r_domains,
                allowed_domains: Vec::new(),
                security,
                sec_headers_https,
                sec_headers_http,
                host,
                upstreams,
                tls_passthrough: r.tls_passthrough,
                tls_insecure_skip_verify: r.tls_insecure_skip_verify,
                static_root,
                canonical_static_root,
                static_prefix: r.static_prefix.clone(),
                static_routes: Vec::new(),
                spa: r.static_root.is_some() && r.upstream.is_none(),
                cert_mode: r.cert_mode,
                websocket: r.websocket,
                max_body_bytes: r.max_body_bytes,
                rate_limit_rps: r.rate_limit_rps,
                preserve_host: r.preserve_host,
                preview_prefix: false,
                is_daemon_control: false,
                replica_hash: None,
            });
        }

        // 2. Auto-discovered active Aether instances from instances.json
        let registry: HashMap<String, InstanceEntry> = fs::read_to_string(registry_path)
            .ok()
            .and_then(|s| core_json::from_str(&s).ok())
            .unwrap_or_default();

        let mut instance_ids: Vec<&String> = registry.keys().collect();
        instance_ids.sort();

        for inst_id in instance_ids {
            let entry = &registry[inst_id];
            if !entry.enabled {
                continue;
            }
            let inst_dir = instances_dir.join(inst_id);
            let inst_cfg_json = read_instance_config_json(&inst_dir);
            let Some(sb) = entry
                .sandbox
                .clone()
                .or_else(|| inst_cfg_json.as_ref().and_then(load_instance_sandbox_fallback))
            else {
                continue;
            };

            let active_bg_port = inst_cfg_json
                .as_ref()
                .and_then(read_blue_green_active_port);
            let static_link_dir = inst_dir.join(STATIC_LINK_NAME);

            let mut allowed_domains = sb.allowed_domains.clone();
            if let Some(ref cfg_val) = inst_cfg_json {
                let mut seen: HashSet<String> = allowed_domains.iter().cloned().collect();
                for d in read_instance_allowed_domains(cfg_val) {
                    if !d.is_empty() && seen.insert(d.clone()) {
                        allowed_domains.push(d);
                    }
                }
            }

            let inst_sec_override = sb
                .ingress
                .as_ref()
                .and_then(|ing| ing.security.clone())
                .or_else(|| inst_cfg_json.as_ref().and_then(read_instance_security_override));
            let security = resolve_security_headers(&global_sec, inst_sec_override.as_ref());

            let mut route_domains: Vec<String> = Vec::new();
            let mut seen_domains: HashSet<String> = HashSet::new();
            if let Some(d) = sb.static_config.as_ref().and_then(|s| s.domain.as_ref()) {
                push_unique_domain(&mut route_domains, &mut seen_domains, normalize_host(d));
            }
            let mut sorted_port_keys: Vec<&String> = sb.ports.keys().collect();
            sorted_port_keys.sort();
            for k in sorted_port_keys {
                if let Some(domain_url) = sb.ports.get(k) {
                    push_unique_domain(
                        &mut route_domains,
                        &mut seen_domains,
                        normalize_host(domain_url),
                    );
                }
            }

            let mut discovered_static: Vec<DiscoveredStaticRoute> = Vec::new();
            let mut is_spa = false;
            if let Some(ref sc) = sb.static_config {
                is_spa = sc.spa;
                for sr in &sc.routes {
                    let norm_pref = sr.path.trim_start_matches('/');
                    let sub_root = if norm_pref.is_empty() {
                        static_link_dir.clone()
                    } else {
                        static_link_dir.join(norm_pref)
                    };
                    let canonical_root = fs::canonicalize(&sub_root).ok();
                    let sr_https = Arc::new(build_security_response_headers(&security, true, &route_domains, &allowed_domains));
                    let sr_http = Arc::new(build_security_response_headers(&security, false, &route_domains, &allowed_domains));
                    discovered_static.push(DiscoveredStaticRoute {
                        prefix: sr.path.clone(),
                        root: sub_root,
                        canonical_root,
                        immutable: sr.immutable,
                        spa: sr.spa || sc.spa,
                        route_domains: route_domains.clone(),
                        allowed_domains: allowed_domains.clone(),
                        security: security.clone(),
                        sec_headers_https: sr_https,
                        sec_headers_http: sr_http,
                    });
                }
            }
            let route_sec_https = Arc::new(build_security_response_headers(&security, true, &route_domains, &allowed_domains));
            let route_sec_http = Arc::new(build_security_response_headers(&security, false, &route_domains, &allowed_domains));
            let canonical_static_link = fs::canonicalize(&static_link_dir).ok();

            let cert_mode = None;
            let websocket = sb
                .ingress
                .as_ref()
                .and_then(|ing| ing.websocket)
                .unwrap_or(true);
            let rate_limit_rps = sb
                .ingress
                .as_ref()
                .and_then(|ing| ing.rate_limit.as_deref())
                .and_then(parse_rate_limit_rps);
            let max_body_bytes = sb
                .ingress
                .as_ref()
                .and_then(|ing| ing.client_max_body_size.as_deref())
                .and_then(parse_body_size_bytes);

            if sb.is_pure_static() {
                for host in &route_domains {
                    if host.is_empty() || !claimed_hosts.insert(host.clone()) {
                        continue;
                    }
                    routes.push(ActiveRoute {
                        host: host.clone(),
                        upstreams: Vec::new(),
                        tls_passthrough: false,
                        tls_insecure_skip_verify: false,
                        static_root: Some(static_link_dir.clone()),
                        canonical_static_root: canonical_static_link.clone(),
                        static_prefix: None,
                        static_routes: discovered_static.clone(),
                        spa: is_spa,
                        cert_mode,
                        websocket: false,
                        max_body_bytes,
                        rate_limit_rps,
                        preserve_host: true,
                        preview_prefix: false,
                        is_daemon_control: false,
                        replica_hash: None,
                        route_domains: route_domains.clone(),
                        allowed_domains: allowed_domains.clone(),
                        security: security.clone(),
                        sec_headers_https: Arc::clone(&route_sec_https),
                        sec_headers_http: Arc::clone(&route_sec_http),
                    });
                }
                continue;
            }

            let mut port_entries: Vec<(&String, &String)> = sb.ports.iter().collect();
            port_entries.sort_by_key(|(k, _)| *k);

            for (port_key, domain_url) in port_entries {
                let host = normalize_host(domain_url);
                if host.is_empty() || !claimed_hosts.insert(host.clone()) {
                    continue;
                }
                let Ok(base_port) = port_key.parse::<u16>() else {
                    continue;
                };
                let target_port = active_bg_port.unwrap_or(base_port);

                let upstreams = {
                    let mut resolved_entry = entry.clone();
                    resolved_entry.sandbox = Some(sb.clone());
                    aether_common::system::resolve_healthy_replica_upstreams(
                        &resolved_entry,
                        target_port,
                    )
                };

                let replica_hash = sb
                    .replicas
                    .as_ref()
                    .and_then(|r| r.hash.as_deref())
                    .and_then(|h| aether_common::system::parse_replica_hash_spec(h).ok().flatten());

                routes.push(ActiveRoute {
                    host,
                    upstreams,
                    tls_passthrough: false,
                    tls_insecure_skip_verify: false,
                    static_root: None,
                    canonical_static_root: None,
                    static_prefix: None,
                    static_routes: discovered_static.clone(),
                    spa: is_spa,
                    cert_mode,
                    websocket,
                    max_body_bytes,
                    rate_limit_rps,
                    preserve_host: true,
                    preview_prefix: false,
                    is_daemon_control: false,
                    replica_hash,
                    route_domains: route_domains.clone(),
                    allowed_domains: allowed_domains.clone(),
                    security: security.clone(),
                    sec_headers_https: Arc::clone(&route_sec_https),
                    sec_headers_http: Arc::clone(&route_sec_http),
                });
            }
        }

        let daemon_upstream = daemon_http_upstream(&config.api_bind);

        // 3. Preview domain wildcard (*.preview.<domain> -> /preview/<token><path>)
        if let Some(ref preview_domain) = config.ingress.preview_domain {
            let base = normalize_host(preview_domain);
            if !base.is_empty() {
                let pattern = if base.starts_with("*.") {
                    base
                } else {
                    format!("*.{}", base)
                };
                if claimed_hosts.insert(pattern.clone()) {
                    let p_domains = vec![pattern.clone()];
                    let p_https = Arc::new(build_security_response_headers(&global_sec, true, &p_domains, &[]));
                    let p_http = Arc::new(build_security_response_headers(&global_sec, false, &p_domains, &[]));
                    routes.push(ActiveRoute {
                        route_domains: p_domains,
                        allowed_domains: Vec::new(),
                        security: global_sec.clone(),
                        sec_headers_https: p_https,
                        sec_headers_http: p_http,
                        host: pattern,
                        upstreams: vec![daemon_upstream.clone()],
                        tls_passthrough: false,
                        tls_insecure_skip_verify: false,
                        static_root: None,
                        canonical_static_root: None,
                        static_prefix: None,
                        static_routes: Vec::new(),
                        spa: false,
                        cert_mode: None,
                        websocket: true,
                        max_body_bytes: None,
                        rate_limit_rps: None,
                        preserve_host: true,
                        preview_prefix: true,
                        is_daemon_control: true,
                        replica_hash: None,
                    });
                }
            }
        }

        // 4. Daemon control domain (config.domain -> aether-daemon)
        if let Some(ref domain) = config.domain {
            let host = normalize_host(domain);
            if !host.is_empty() && claimed_hosts.insert(host.clone()) {
                let d_domains = vec![host.clone()];
                let d_https = Arc::new(build_security_response_headers(&global_sec, true, &d_domains, &[]));
                let d_http = Arc::new(build_security_response_headers(&global_sec, false, &d_domains, &[]));
                routes.push(ActiveRoute {
                    route_domains: d_domains,
                    allowed_domains: Vec::new(),
                    security: global_sec.clone(),
                    sec_headers_https: d_https,
                    sec_headers_http: d_http,
                    host,
                    upstreams: vec![daemon_upstream],
                    tls_passthrough: false,
                    tls_insecure_skip_verify: false,
                    static_root: None,
                    canonical_static_root: None,
                    static_prefix: None,
                    static_routes: Vec::new(),
                    spa: false,
                    cert_mode: None,
                    websocket: true,
                    max_body_bytes: None,
                    rate_limit_rps: None,
                    preserve_host: true,
                    preview_prefix: false,
                    is_daemon_control: true,
                    replica_hash: None,
                });
            }
        }

        let has_tls_passthrough = routes.iter().any(|r| r.tls_passthrough);
        let default_sec_headers_https = Arc::new(build_security_response_headers(&global_sec, true, &[], &[]));
        let default_sec_headers_http = Arc::new(build_security_response_headers(&global_sec, false, &[], &[]));
        let rr_counters = (0..routes.len()).map(|_| AtomicUsize::new(0)).collect();
        let mut rate_limiters = HashMap::new();
        for r in &routes {
            if let Some(rps) = r.rate_limit_rps
                && rps > 0
            {
                let burst = (rps as u64).max(1);
                rate_limiters.insert(
                    r.host.clone(),
                    Arc::new(KeyedRateLimiter::new(
                        burst,
                        rps as f64,
                        Duration::from_secs(60),
                    )),
                );
            }
        }

        Self {
            routes,
            rr_counters,
            rate_limiters,
            default_security: global_sec,
            default_sec_headers_https,
            default_sec_headers_http,
            has_tls_passthrough,
        }
    }

    /// Returns `true` if any configured route uses L4 `tls_passthrough`.
    pub fn has_tls_passthrough(&self) -> bool {
        self.has_tls_passthrough
    }

    /// Returns pre-computed global security headers when HSTS matches default config.
    pub fn default_sec_headers(&self, is_https: bool) -> Arc<Vec<(String, String)>> {
        if is_https {
            Arc::clone(&self.default_sec_headers_https)
        } else {
            Arc::clone(&self.default_sec_headers_http)
        }
    }

    /// Returns the global ingress security policy (used on unmatched error responses).
    pub fn default_security(&self) -> &IngressSecurityHeaders {
        &self.default_security
    }

    /// Looks up the best matching route: exact matches first, then wildcard `*.parent` matches.
    pub fn match_route(&self, host: &str) -> Option<(usize, &ActiveRoute)> {
        let norm = normalize_host(host);
        if norm.is_empty() {
            return None;
        }
        // Pass 1: exact matches
        for (idx, r) in self.routes.iter().enumerate() {
            if !r.host.starts_with("*.") && ingress_host_matches(&r.host, &norm) {
                return Some((idx, r));
            }
        }
        // Pass 2: wildcard matches
        for (idx, r) in self.routes.iter().enumerate() {
            if r.host.starts_with("*.") && ingress_host_matches(&r.host, &norm) {
                return Some((idx, r));
            }
        }
        None
    }

    /// Selects the next upstream URL for route `idx` using round-robin balancing.
    pub fn next_upstream(&self, idx: usize) -> Option<&str> {
        let route = self.routes.get(idx)?;
        if route.upstreams.is_empty() {
            return None;
        }
        if route.upstreams.len() == 1 {
            return Some(route.upstreams[0].as_str());
        }
        let n = self.rr_counters[idx].fetch_add(1, Ordering::Relaxed);
        Some(route.upstreams[n % route.upstreams.len()].as_str())
    }

    /// Returns all upstream URLs for route `idx` rotated to start at the next round-robin slot.
    pub fn ordered_upstreams(&self, idx: usize) -> Vec<String> {
        let Some(route) = self.routes.get(idx) else {
            return Vec::new();
        };
        let len = route.upstreams.len();
        if len <= 1 {
            return route.upstreams.clone();
        }
        let start = self.rr_counters[idx].fetch_add(1, Ordering::Relaxed) % len;
        let mut out = Vec::with_capacity(len);
        for offset in 0..len {
            out.push(route.upstreams[(start + offset) % len].clone());
        }
        out
    }

    /// Returns upstream URLs ordered for a specific request.
    /// Uses Rendezvous / Highest-Random-Weight (HRW) consistent hashing when `route.replica_hash`
    /// is configured and the request carries the affinity key (header, cookie, or client IP).
    /// Falls back to atomic round-robin otherwise.
    pub fn ordered_upstreams_for_request(
        &self,
        idx: usize,
        peer_ip: &str,
        headers: &[(String, String)],
    ) -> Vec<String> {
        let Some(route) = self.routes.get(idx) else {
            return Vec::new();
        };
        if route.upstreams.len() <= 1 {
            return route.upstreams.clone();
        }
        if let Some(ref spec) = route.replica_hash
            && let Some(key) = extract_affinity_key(spec, peer_ip, headers)
        {
            let mut ranked = route.upstreams.clone();
            ranked.sort_by(|a, b| {
                let wa = fnv1a_64_hrw(key, a);
                let wb = fnv1a_64_hrw(key, b);
                wb.cmp(&wa).then_with(|| a.cmp(b))
            });
            return ranked;
        }
        self.ordered_upstreams(idx)
    }

    /// Returns the raw TCP passthrough target address if `sni` matches a `tls_passthrough` route.
    pub fn tls_passthrough_target(&self, sni: &str) -> Option<String> {
        let (idx, route) = self.match_route(sni)?;
        if route.tls_passthrough {
            self.next_upstream(idx).map(String::from)
        } else {
            None
        }
    }

    /// Enforces the per-IP token-bucket rate limit configured on `route_host`.
    pub fn check_rate_limit(&self, route_host: &str, client_ip: &str) -> bool {
        if let Some(limiter) = self.rate_limiters.get(route_host) {
            limiter.check(client_ip)
        } else {
            true
        }
    }

    /// Lists all configured route hosts (for `--check` summaries).
    pub fn route_hosts(&self) -> Vec<&str> {
        self.routes.iter().map(|r| r.host.as_str()).collect()
    }

    /// Returns non-wildcard domains eligible for automated ACME issuance/renewal.
    pub fn acme_domains(&self) -> Vec<String> {
        self.routes
            .iter()
            .filter(|r| !r.host.starts_with("*."))
            .filter(|r| !r.tls_passthrough)
            .filter(|r| {
                !matches!(
                    r.cert_mode,
                    Some(IngressCertMode::Custom | IngressCertMode::SelfCa)
                )
            })
            .map(|r| r.host.clone())
            .collect()
    }
}

fn parse_rate_limit_rps(raw: &str) -> Option<u32> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(num) = s.strip_suffix("r/s") {
        num.trim().parse::<u32>().ok().filter(|&v| v > 0)
    } else if let Some(num) = s.strip_suffix("r/m") {
        num.trim()
            .parse::<u32>()
            .ok()
            .map(|v| (v / 60).max(1))
    } else {
        None
    }
}

fn parse_body_size_bytes(raw: &str) -> Option<usize> {
    let s = raw.trim();
    if let Some(v) = s.strip_suffix(['k', 'K']) {
        v.parse::<usize>().ok().map(|n| n.saturating_mul(1024))
    } else if let Some(v) = s.strip_suffix(['m', 'M']) {
        v.parse::<usize>()
            .ok()
            .map(|n| n.saturating_mul(1024 * 1024))
    } else if let Some(v) = s.strip_suffix(['g', 'G']) {
        v.parse::<usize>()
            .ok()
            .map(|n| n.saturating_mul(1024 * 1024 * 1024))
    } else {
        s.parse::<usize>().ok()
    }
}

/// Unified client/upstream connection wrapper over plain TCP or TLS 1.3.
pub enum ConnStream {
    Tcp(AsyncTcpStream),
    Tls(AsyncTlsStream),
}

pub(crate) enum ConnRead {
    Tcp(AsyncTcpStream),
    Tls(AsyncTlsReadHalf),
}

pub(crate) enum ConnWrite {
    Tcp(AsyncTcpStream, std::net::TcpStream),
    Tls(AsyncTlsWriteHalf),
}

impl ConnStream {
    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    pub(crate) async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush().await,
            Self::Tls(s) => s.flush().await,
        }
    }

    pub(crate) fn is_poolable(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    /// Returns `true` if this idle plain-TCP socket is open with zero unread bytes and no peer FIN.
    pub(crate) fn is_idle_usable(&self) -> bool {
        match self {
            Self::Tcp(s) => s
                .try_clone_std()
                .map(|st| matches!(st.peek(&mut [0u8; 1]), Err(e) if e.kind() == io::ErrorKind::WouldBlock))
                .unwrap_or(false),
            Self::Tls(_) => false,
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        match self {
            Self::Tcp(s) => {
                if let Ok(std_s) = s.try_clone_std() {
                    let _ = std_s.shutdown(Shutdown::Write);
                }
            }
            Self::Tls(s) => {
                let _ = s.shutdown().await;
            }
        }
    }

    pub(crate) fn into_split(self) -> io::Result<(ConnRead, ConnWrite)> {
        match self {
            Self::Tcp(s) => {
                let r = s.try_clone()?;
                let w_std = s.try_clone_std()?;
                Ok((ConnRead::Tcp(r), ConnWrite::Tcp(s, w_std)))
            }
            Self::Tls(s) => {
                let (r, w) = s.try_split_io()?;
                Ok((ConnRead::Tls(r), ConnWrite::Tls(w)))
            }
        }
    }
}

impl ConnRead {
    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    pub(crate) async fn read_exact(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read(buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading connection",
                ));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

impl ConnWrite {
    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(s, _) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    pub(crate) async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s, _) => s.flush().await,
            Self::Tls(s) => s.flush().await,
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        match self {
            Self::Tcp(_, std_s) => {
                let _ = std_s.shutdown(Shutdown::Write);
            }
            Self::Tls(s) => {
                let _ = s.shutdown().await;
            }
        }
    }
}

async fn copy_conn_one_way(mut r: ConnRead, mut w: ConnWrite) -> io::Result<u64> {
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            w.shutdown().await;
            break;
        }
        w.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    Ok(total)
}

async fn relay_conn_bidirectional(a: ConnStream, b: ConnStream) -> io::Result<()> {
    let (ar, aw) = a.into_split()?;
    let (br, bw) = b.into_split()?;
    let t1 = rt::spawn(copy_conn_one_way(ar, bw));
    let t2 = rt::spawn(copy_conn_one_way(br, aw));
    let _ = t1.await;
    let _ = t2.await;
    Ok(())
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    is_http10: bool,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Protocol-agnostic incoming request shared by HTTP/1.1 and HTTP/2.
pub struct IncomingRequest {
    pub method: String,
    pub target: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Handle to return a cleanly consumed upstream HTTP/1.1 connection back into `UpstreamPool`.
pub(crate) struct PoolReturn {
    pub(crate) pool: Arc<UpstreamPool>,
    pub(crate) url: String,
}

impl PoolReturn {
    pub(crate) fn release(self, conn: ConnStream) {
        self.pool.put(&self.url, conn);
    }
}

/// Response body variants shared by HTTP/1.1 and HTTP/2 writers.
pub enum ResponseBody {
    Empty,
    Bytes(Vec<u8>),
    Cached(Arc<Vec<u8>>),
    FileStream {
        file: File,
        offset: u64,
        length: u64,
    },
    UpstreamFixed {
        upstream: ConnStream,
        leftover: Vec<u8>,
        remaining: u64,
        pool_return: Option<PoolReturn>,
    },
    UpstreamChunked {
        upstream: ConnStream,
        leftover: Vec<u8>,
        pool_return: Option<PoolReturn>,
    },
    UpstreamCloseDelimited {
        upstream: ConnStream,
        leftover: Vec<u8>,
    },
}

/// Structured HTTP response shared by HTTP/1.1 and HTTP/2.
pub struct IngressResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: ResponseBody,
}

/// Outcome of processing a single HTTP/1.1 or HTTP/2 request.
pub enum ProcessOutcome {
    Response(IngressResponse),
    WebSocketUpgrade {
        response_head: String,
        leftover: Vec<u8>,
        upstream: ConnStream,
    },
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn connection_token_present(headers: &[(String, String)], token: &str) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

fn client_wants_keep_alive(req: &ParsedHttpRequest) -> bool {
    if connection_token_present(&req.headers, "close") {
        return false;
    }
    if connection_token_present(&req.headers, "keep-alive") {
        return true;
    }
    !req.is_http10
}

fn is_hop_by_hop(name: &str, keep_upgrade: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "keep-alive" | "proxy-authenticate" | "proxy-authorization" | "te" | "trailers"
        | "transfer-encoding" => true,
        "connection" | "upgrade" => !keep_upgrade,
        _ => false,
    }
}

fn is_websocket_upgrade(headers: &[(String, String)]) -> bool {
    let has_upgrade_ws = header_get(headers, "upgrade")
        .map(|v| v.to_ascii_lowercase().contains("websocket"))
        .unwrap_or(false);
    let has_conn_upgrade = header_get(headers, "connection")
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false);
    has_upgrade_ws && has_conn_upgrade
}

#[cfg(test)]
fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(end_rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&data[pos..pos + end_rel]);
        let hex = line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        pos += end_rel + 2;
        if len == 0 {
            break;
        }
        let end = pos.saturating_add(len).min(data.len());
        out.extend_from_slice(&data[pos..end]);
        pos = end;
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    out
}

async fn write_simple_response(
    stream: &mut ConnStream,
    status: u16,
    reason: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
    sec_headers: &[(String, String)],
) {
    let mut resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        status,
        reason,
        body.len()
    );
    for (k, v) in extra_headers {
        if is_fingerprint_header(k) || header_list_contains(sec_headers, k) {
            continue;
        }
        resp.push_str(&format!("{}: {}\r\n", k, v));
    }
    for (k, v) in sec_headers {
        resp.push_str(&format!("{}: {}\r\n", k, v));
    }
    resp.push_str("\r\n");
    resp.push_str(body);
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn stream_file_to_conn(
    client: &mut ConnStream,
    file: File,
    offset: u64,
    length: u64,
) -> io::Result<()> {
    let mut file = rt::spawn_blocking(move || {
        let mut f = file;
        f.seek(SeekFrom::Start(offset)).map(|_| f)
    })
    .await
    .map_err(|e| io::Error::other(format!("file seek worker failed: {}", e)))??;
    let mut buf = vec![0u8; STATIC_STREAM_CHUNK_SIZE];
    let mut remaining = length;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let (f_back, b_back, n) = rt::spawn_blocking(move || {
            let res = file.read(&mut buf[..to_read]);
            (file, buf, res)
        })
        .await
        .map_err(|e| io::Error::other(format!("file read worker failed: {}", e)))?;
        file = f_back;
        buf = b_back;
        let n = n?;
        if n == 0 {
            break;
        }
        client.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    client.flush().await
}

/// Streams an HTTP/1.1 chunked response body from `upstream` directly to `client`
/// with bounded memory, forwarding clean chunk framing until the terminating `0\r\n\r\n`.
/// Returns `Ok(true)` only when the terminating chunk AND trailer `\r\n` were cleanly
/// consumed with zero leftover bytes (safe to return `upstream` to the keep-alive pool).
async fn stream_chunked_body(
    upstream: &mut ConnStream,
    client: &mut ConnStream,
    initial: &[u8],
) -> io::Result<bool> {
    enum State {
        SizeLine,
        ChunkData(usize),
        ChunkCrlf,
        Trailers,
        Done,
    }

    let mut pending: Vec<u8> = initial.to_vec();
    let mut state = State::SizeLine;
    let mut rbuf = vec![0u8; STREAM_BUF_SIZE];

    loop {
        loop {
            match state {
                State::SizeLine => {
                    let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    let line = String::from_utf8_lossy(&pending[..pos]).into_owned();
                    pending.drain(..pos + 2);
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
                        let _ = client.write_all(b"0\r\n\r\n").await;
                        client.flush().await?;
                        return Ok(false);
                    };
                    if chunk_len == 0 {
                        client.write_all(b"0\r\n\r\n").await?;
                        state = State::Trailers;
                    } else {
                        let hdr = format!("{:x}\r\n", chunk_len);
                        client.write_all(hdr.as_bytes()).await?;
                        state = State::ChunkData(chunk_len);
                    }
                }
                State::ChunkData(rem) => {
                    if pending.is_empty() {
                        break;
                    }
                    let take = rem.min(pending.len());
                    client.write_all(&pending[..take]).await?;
                    pending.drain(..take);
                    let left = rem - take;
                    if left == 0 {
                        client.write_all(b"\r\n").await?;
                        state = State::ChunkCrlf;
                    } else {
                        state = State::ChunkData(left);
                    }
                }
                State::ChunkCrlf => {
                    if pending.len() < 2 {
                        break;
                    }
                    if pending.starts_with(b"\r\n") {
                        pending.drain(..2);
                    }
                    state = State::SizeLine;
                }
                State::Trailers => {
                    if pending.starts_with(b"\r\n") {
                        pending.drain(..2);
                        state = State::Done;
                        break;
                    }
                    let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    pending.drain(..pos + 2);
                }
                State::Done => break,
            }
        }

        if matches!(state, State::Done) {
            client.flush().await?;
            return Ok(pending.is_empty());
        }

        match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut rbuf)).await {
            Ok(Ok(0)) => {
                if !matches!(state, State::Trailers | State::Done) {
                    let _ = client.write_all(b"0\r\n\r\n").await;
                }
                client.flush().await?;
                return Ok(false);
            }
            Ok(Ok(n)) => pending.extend_from_slice(&rbuf[..n]),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream chunk read timed out")),
        }
    }
}

/// Parses a chunked body frame boundary from `data`.
/// Returns `Some((decoded_bytes, bytes_consumed))` once the terminating `0\r\n...\r\n` is present.
fn try_decode_chunked_complete(
    data: &[u8],
    max_body_bytes: usize,
) -> Result<Option<(Vec<u8>, usize)>, (u16, &'static str)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(end_rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = String::from_utf8_lossy(&data[pos..pos + end_rel]);
        let hex = line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex, 16) else {
            return Err((400, "Bad Request"));
        };
        pos += end_rel + 2;
        if len == 0 {
            // Drain optional trailer fields up to the empty line `\r\n`.
            loop {
                if data[pos..].starts_with(b"\r\n") {
                    return Ok(Some((out, pos + 2)));
                }
                let Some(t_rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
                    return Ok(None);
                };
                pos += t_rel + 2;
            }
        }
        let chunk_end = pos.checked_add(len).ok_or((413, "Payload Too Large"))?;
        let after_crlf = chunk_end.checked_add(2).ok_or((413, "Payload Too Large"))?;
        if data.len() < after_crlf {
            return Ok(None);
        }
        if out.len().saturating_add(len) > max_body_bytes {
            return Err((413, "Payload Too Large"));
        }
        out.extend_from_slice(&data[pos..chunk_end]);
        if &data[chunk_end..after_crlf] != b"\r\n" {
            return Err((400, "Bad Request"));
        }
        pos = after_crlf;
    }
}

struct ParsedHttpHead {
    method: String,
    target: String,
    is_http10: bool,
    headers: Vec<(String, String)>,
    is_chunked: bool,
    content_length: Option<usize>,
}

async fn read_http_request_head(
    stream: &mut ConnStream,
    buf: &mut Vec<u8>,
    idle_timeout: Duration,
    shutdown_check: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Option<ParsedHttpHead>, (u16, &'static str)> {
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + idle_timeout;

    let header_end = loop {
        if let Some(pos) = find_header_end(buf) {
            break pos;
        }
        if buf.is_empty() && shutdown_check() {
            return Ok(None);
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "Request Header Fields Too Large"));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(None);
        }
        let slice = rem.min(Duration::from_millis(250));
        match rt::timeout(slice, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => return Ok(None),
            Err(_) => continue,
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Err((400, "Bad Request"));
    };
    let mut parts = req_line.split_whitespace();
    let Some(method) = parts.next().map(String::from) else {
        return Err((400, "Bad Request"));
    };
    let Some(target) = parts.next().map(String::from) else {
        return Err((400, "Bad Request"));
    };
    let version = parts.next().unwrap_or("HTTP/1.1");
    let is_http10 = version.eq_ignore_ascii_case("HTTP/1.0");

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    // Consume the header section from the persistent connection buffer.
    buf.drain(..header_end + 4);

    let is_chunked = header_get(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length = if is_chunked {
        None
    } else if let Some(cl_str) = header_get(&headers, "content-length") {
        Some(
            cl_str
                .trim()
                .parse::<usize>()
                .map_err(|_| (400, "Bad Request"))?,
        )
    } else {
        None
    };

    Ok(Some(ParsedHttpHead {
        method,
        target,
        is_http10,
        headers,
        is_chunked,
        content_length,
    }))
}

async fn read_buffered_request_body(
    stream: &mut ConnStream,
    buf: &mut Vec<u8>,
    is_chunked: bool,
    content_length: Option<usize>,
    max_body_bytes: usize,
    idle_timeout: Duration,
) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut chunk = [0u8; 4096];
    if is_chunked {
        loop {
            if let Some((decoded, consumed)) = try_decode_chunked_complete(buf, max_body_bytes)? {
                buf.drain(..consumed);
                return Ok(decoded);
            }
            if buf.len() > max_body_bytes.saturating_add(64 * 1024) {
                return Err((413, "Payload Too Large"));
            }
            match rt::timeout(idle_timeout, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Err((400, "Bad Request")),
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(_)) | Err(_) => return Err((400, "Bad Request")),
            }
        }
    } else if let Some(cl) = content_length {
        if cl > max_body_bytes {
            return Err((413, "Payload Too Large"));
        }
        while buf.len() < cl {
            match rt::timeout(idle_timeout, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Err((400, "Bad Request")),
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Ok(Err(_)) | Err(_) => return Err((400, "Bad Request")),
            }
        }
        Ok(buf.drain(..cl).collect())
    } else {
        Ok(Vec::new())
    }
}

/// Streams a fixed-length HTTP/1.1 request body from `(read_buf, client)` directly to `upstream`.
async fn stream_fixed_request_body(
    client: &mut ConnStream,
    read_buf: &mut Vec<u8>,
    upstream: &mut ConnStream,
    total_len: usize,
) -> io::Result<()> {
    let mut remaining = total_len;
    if !read_buf.is_empty() && remaining > 0 {
        let take = remaining.min(read_buf.len());
        let chunk: Vec<u8> = read_buf.drain(..take).collect();
        rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(&chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream body write timeout"))??;
        remaining -= take;
    }
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = rt::timeout(UPSTREAM_TIMEOUT, client.read(&mut buf[..to_read]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "client body read timeout"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client closed connection mid-upload",
            ));
        }
        rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(&buf[..n]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream body write timeout"))??;
        remaining -= n;
    }
    upstream.flush().await
}

/// Streams a chunked HTTP/1.1 request body from `(read_buf, client)` directly to `upstream`,
/// enforcing `max_body_bytes` without buffering the whole upload in memory.
async fn stream_chunked_request_body(
    client: &mut ConnStream,
    read_buf: &mut Vec<u8>,
    upstream: &mut ConnStream,
    max_body_bytes: usize,
) -> Result<(), (u16, &'static str)> {
    enum State {
        SizeLine,
        ChunkData(usize),
        ChunkCrlf,
        Trailers,
        Done,
    }

    let mut state = State::SizeLine;
    let mut total_decoded = 0usize;
    let mut buf = vec![0u8; STREAM_BUF_SIZE];

    loop {
        loop {
            match state {
                State::SizeLine => {
                    let Some(pos) = read_buf.windows(2).position(|w| w == b"\r\n") else {
                        if read_buf.len() > 4096 {
                            return Err((400, "Bad Request"));
                        }
                        break;
                    };
                    let line = String::from_utf8_lossy(&read_buf[..pos]).into_owned();
                    read_buf.drain(..pos + 2);
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
                        return Err((400, "Bad Request"));
                    };
                    total_decoded = total_decoded.saturating_add(chunk_len);
                    if total_decoded > max_body_bytes {
                        return Err((413, "Payload Too Large"));
                    }
                    if chunk_len == 0 {
                        state = State::Trailers;
                    } else {
                        let hdr = format!("{:x}\r\n", chunk_len);
                        if rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(hdr.as_bytes()))
                            .await
                            .is_err_and(|_| true)
                        {
                            return Err((504, "Gateway Timeout"));
                        }
                        state = State::ChunkData(chunk_len);
                    }
                }
                State::ChunkData(rem) => {
                    if read_buf.is_empty() {
                        break;
                    }
                    let take = rem.min(read_buf.len());
                    let data: Vec<u8> = read_buf.drain(..take).collect();
                    match rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(&data)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return Err((502, "Bad Gateway")),
                        Err(_) => return Err((504, "Gateway Timeout")),
                    }
                    let left = rem - take;
                    if left == 0 {
                        match rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(b"\r\n")).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => return Err((502, "Bad Gateway")),
                            Err(_) => return Err((504, "Gateway Timeout")),
                        }
                        state = State::ChunkCrlf;
                    } else {
                        state = State::ChunkData(left);
                    }
                }
                State::ChunkCrlf => {
                    if read_buf.len() < 2 {
                        break;
                    }
                    if &read_buf[..2] != b"\r\n" {
                        return Err((400, "Bad Request"));
                    }
                    read_buf.drain(..2);
                    state = State::SizeLine;
                }
                State::Trailers => {
                    if read_buf.starts_with(b"\r\n") {
                        read_buf.drain(..2);
                        match rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(b"0\r\n\r\n")).await {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => return Err((502, "Bad Gateway")),
                            Err(_) => return Err((504, "Gateway Timeout")),
                        }
                        state = State::Done;
                        break;
                    }
                    let Some(pos) = read_buf.windows(2).position(|w| w == b"\r\n") else {
                        if read_buf.len() > MAX_HEADER_BYTES {
                            return Err((431, "Request Header Fields Too Large"));
                        }
                        break;
                    };
                    read_buf.drain(..pos + 2);
                }
                State::Done => break,
            }
        }

        if matches!(state, State::Done) {
            let _ = upstream.flush().await;
            return Ok(());
        }

        match rt::timeout(UPSTREAM_TIMEOUT, client.read(&mut buf)).await {
            Ok(Ok(0)) => return Err((400, "Bad Request")),
            Ok(Ok(n)) => read_buf.extend_from_slice(&buf[..n]),
            Ok(Err(_)) | Err(_) => return Err((408, "Request Timeout")),
        }
    }
}

struct ParsedUpstream {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

fn parse_upstream_url(raw: &str) -> Result<ParsedUpstream, String> {
    let trimmed = raw.trim();
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("Unsupported HTTP upstream scheme '{}'", raw));
    };

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };

    let default_port = if https { 443u16 } else { 80u16 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| format!("Invalid IPv6 upstream '{}'", raw))?;
        let h = after_bracket[..end].to_string();
        let tail = &after_bracket[end + 1..];
        let p = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in '{}'", raw))?
        } else {
            default_port
        };
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in '{}'", raw))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };

    Ok(ParsedUpstream {
        https,
        host,
        port,
        host_header,
        base_path,
    })
}

enum UpstreamConnectError {
    Retryable(String),
    Fatal(String),
}

fn is_idempotent_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE"
    )
}

fn is_retryable_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::NotConnected
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::UnexpectedEof
    ) || matches!(err.raw_os_error(), Some(101 | 111 | 113))
}

async fn connect_upstream(
    parsed: &ParsedUpstream,
    insecure_skip_verify: bool,
    connect_timeout: Duration,
) -> Result<ConnStream, UpstreamConnectError> {
    let addr = if let Ok(ip) = parsed.host.parse::<std::net::IpAddr>() {
        SocketAddr::new(ip, parsed.port)
    } else {
        let host = parsed.host.clone();
        let port = parsed.port;
        let addrs = rt::spawn_blocking(move || (host.as_str(), port).to_socket_addrs().map(|it| it.collect::<Vec<_>>()))
            .await
            .map_err(|e| UpstreamConnectError::Fatal(format!("DNS worker failed: {}", e)))?
            .map_err(|e| {
                UpstreamConnectError::Fatal(format!(
                    "Failed resolving upstream '{}:{}': {}",
                    parsed.host, parsed.port, e
                ))
            })?;
        addrs.first().copied().ok_or_else(|| {
            UpstreamConnectError::Fatal(format!("No address found for upstream '{}'", parsed.host))
        })?
    };

    let tcp = rt::timeout(connect_timeout, AsyncTcpStream::connect(addr))
        .await
        .map_err(|_| {
            UpstreamConnectError::Retryable(format!(
                "Upstream connect timeout for '{}'",
                parsed.host_header
            ))
        })?
        .map_err(|e| {
            let msg = format!("Upstream connect failed: {}", e);
            if is_retryable_io_error(&e) {
                UpstreamConnectError::Retryable(msg)
            } else {
                UpstreamConnectError::Fatal(msg)
            }
        })?;
    let _ = tcp.set_nodelay(true);

    if parsed.https {
        let tls_cfg = if insecure_skip_verify {
            TlsClientConfig::danger_insecure_no_verify()
        } else {
            TlsClientConfig::default()
        };
        let connector = TlsConnector::new(tls_cfg).with_handshake_timeout(connect_timeout);
        let tls = connector
            .connect(tcp, &parsed.host)
            .await
            .map_err(|e| {
                UpstreamConnectError::Fatal(format!("Upstream TLS handshake failed: {}", e))
            })?;
        Ok(ConnStream::Tls(tls))
    } else {
        Ok(ConnStream::Tcp(tcp))
    }
}

fn rewrite_preview_target(host: &str, target: &str) -> String {
    let norm = normalize_host(host);
    let token = norm.split('.').next().unwrap_or("");
    if token.is_empty() {
        return target.to_string();
    }
    let path = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{}", target)
    };
    format!("/preview/{}{}", token, path)
}

fn match_static_prefix<'a>(
    route: &'a ActiveRoute,
    req_path: &'a str,
) -> Option<(&'a Path, &'a str, StaticServeOptions, &'a IngressSecurityHeaders, &'a [String], &'a [String], &'a Arc<Vec<(String, String)>>, &'a Arc<Vec<(String, String)>>)> {
    let path_only = req_path.split('?').next().unwrap_or(req_path);

    // Hybrid instance static routes (longest prefix match)
    let mut best: Option<(&DiscoveredStaticRoute, usize)> = None;
    for sr in &route.static_routes {
        let pref = sr.prefix.as_str();
        let matches_prefix = if pref == "/" {
            path_only.starts_with('/')
        } else {
            path_only == pref
                || (path_only.starts_with(pref)
                    && (pref.ends_with('/')
                        || path_only.as_bytes().get(pref.len()) == Some(&b'/')))
        };
        if matches_prefix {
            let len = pref.len();
            if best.is_none_or(|(_, b_len)| len > b_len) {
                best = Some((sr, len));
            }
        }
    }
    if let Some((sr, _)) = best {
        let stripped = path_only.strip_prefix(sr.prefix.as_str()).unwrap_or(path_only);
        let rel = if stripped.is_empty() { "/" } else { stripped };
        let eff_root = sr.canonical_root.as_deref().unwrap_or(sr.root.as_path());
        return Some((
            eff_root,
            rel,
            StaticServeOptions {
                immutable: sr.immutable,
                spa: sr.spa,
                max_age_secs: None,
                security: sr.security.clone(),
            },
            &sr.security,
            &sr.route_domains,
            &sr.allowed_domains,
            &sr.sec_headers_https,
            &sr.sec_headers_http,
        ));
    }

    // Route-level static_root
    if let Some(ref root) = route.static_root {
        let eff_root = route.canonical_static_root.as_deref().unwrap_or(root.as_path());
        if let Some(ref pref) = route.static_prefix {
            if let Some(stripped) = path_only.strip_prefix(pref.as_str()) {
                let rel = if stripped.is_empty() { "/" } else { stripped };
                return Some((
                    eff_root,
                    rel,
                    StaticServeOptions {
                        immutable: false,
                        spa: route.spa,
                        max_age_secs: None,
                        security: route.security.clone(),
                    },
                    &route.security,
                    &route.route_domains,
                    &route.allowed_domains,
                    &route.sec_headers_https,
                    &route.sec_headers_http,
                ));
            }
        } else {
            return Some((
                eff_root,
                path_only,
                StaticServeOptions {
                    immutable: false,
                    spa: route.spa,
                    max_age_secs: None,
                    security: route.security.clone(),
                },
                &route.security,
                &route.route_domains,
                &route.allowed_domains,
                &route.sec_headers_https,
                &route.sec_headers_http,
            ));
        }
    }
    None
}

/// Parameters controlling how an accepted HTTP or terminated HTTPS connection is handled.
#[derive(Clone)]
pub struct ProxyConfig {
    pub redirect_http_to_https: bool,
    pub hsts_max_age: u64,
    pub hot_cache: Arc<HotFileCache>,
    pub upstream_connect_timeout_ms: u64,
    pub upstream_retry_attempts: u32,
    pub upstream_retry_backoff_ms: u64,
    pub upstream_hold_timeout_secs: u64,
    pub upstream_max_held_requests: usize,
}

impl ProxyConfig {
    pub fn from_ingress(
        cfg: &IngressConfig,
        hot_cache: Arc<HotFileCache>,
        redirect_http_to_https: bool,
    ) -> Self {
        Self {
            redirect_http_to_https,
            hsts_max_age: cfg.security.hsts_max_age,
            hot_cache,
            upstream_connect_timeout_ms: cfg.upstream_connect_timeout_ms,
            upstream_retry_attempts: cfg.upstream_retry_attempts,
            upstream_retry_backoff_ms: cfg.upstream_retry_backoff_ms,
            upstream_hold_timeout_secs: cfg.upstream_hold_timeout_secs,
            upstream_max_held_requests: cfg.upstream_max_held_requests,
        }
    }

    #[cfg(test)]
    pub fn test_with_cache(hot_cache: Arc<HotFileCache>) -> Self {
        Self {
            redirect_http_to_https: false,
            hsts_max_age: 31_536_000,
            hot_cache,
            upstream_connect_timeout_ms: 500,
            upstream_retry_attempts: 2,
            upstream_retry_backoff_ms: 20,
            upstream_hold_timeout_secs: 0,
            upstream_max_held_requests: 64,
        }
    }
}

fn is_sse_mime(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("text/event-stream")
}

fn append_vary_accept_encoding(headers: &mut Vec<(String, String)>) {
    if let Some((_, val)) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("vary"))
    {
        let already = val
            .split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding"));
        if !already {
            if val.trim().is_empty() {
                *val = "Accept-Encoding".to_string();
            } else {
                val.push_str(", Accept-Encoding");
            }
        }
    } else {
        headers.push(("Vary".to_string(), "Accept-Encoding".to_string()));
    }
}

fn rewrite_etag_for_encoding(headers: &mut Vec<(String, String)>, encoding: &str) {
    let Some(pos) = headers
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case("etag"))
    else {
        return;
    };
    let Some(suf) = encoding_etag_suffix(encoding) else {
        return;
    };
    let current = headers[pos].1.trim();
    // Strong ETag `"abc"` -> `"abc-zst"`; weak or unquoted ETag dropped to avoid conflict.
    if current.len() >= 2 && current.starts_with('"') && current.ends_with('"') {
        let inner = &current[1..current.len() - 1];
        headers[pos].1 = format!("\"{}-{}\"", inner, suf);
    } else {
        headers.remove(pos);
    }
}

fn set_or_insert_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some((_, v)) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
        *v = value;
    } else {
        headers.push((name.to_string(), value));
    }
}

fn effective_sec_with_proxy_hsts(
    base: &IngressSecurityHeaders,
    proxy_cfg: &ProxyConfig,
) -> IngressSecurityHeaders {
    let mut s = base.clone();
    if proxy_cfg.hsts_max_age == 0 {
        s.hsts_max_age = 0;
    }
    s
}

fn build_simple_ingress_response(
    status: u16,
    reason: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
    sec_headers: &[(String, String)],
) -> IngressResponse {
    let mut headers = Vec::new();
    headers.push(("Content-Type".to_string(), "text/plain; charset=utf-8".to_string()));
    headers.push(("Content-Length".to_string(), body.len().to_string()));
    for (k, v) in extra_headers {
        if is_fingerprint_header(k) || header_list_contains(sec_headers, k) {
            continue;
        }
        headers.push(((*k).to_string(), (*v).to_string()));
    }
    for (k, v) in sec_headers {
        headers.push((k.clone(), v.clone()));
    }
    let body_variant = if body.is_empty() {
        ResponseBody::Empty
    } else {
        ResponseBody::Bytes(body.as_bytes().to_vec())
    };
    IngressResponse {
        status,
        reason: reason.to_string(),
        headers,
        body: body_variant,
    }
}

/// Shared request-processing pipeline for both HTTP/1.1 and HTTP/2.
/// Applies ACME HTTP-01, HTTP->HTTPS redirect, route lookup, body limit, rate limiting,
/// CSRF validation, static/`HotFileCache`/precompressed/dynamic compression, reverse proxy,
/// fingerprinting header stripping, and security headers `always`.
pub async fn process_request(
    req: IncomingRequest,
    peer_ip: &str,
    is_https: bool,
    coordinator: &IngressCoordinator,
    challenge_store: &Http01ChallengeStore,
    proxy_cfg: &ProxyConfig,
    allow_websocket: bool,
    cancel_check: Option<&(dyn Fn() -> bool + Send + Sync)>,
) -> ProcessOutcome {
    let initial_routes = coordinator.routes_snapshot();
    let default_sec = effective_sec_with_proxy_hsts(initial_routes.default_security(), proxy_cfg);
    let default_sec_headers = build_security_response_headers(&default_sec, is_https, &[], &[]);

    let path_only = req.target.split('?').next().unwrap_or(&req.target);

    // 1. Always serve ACME HTTP-01 challenges on plain HTTP :80 before redirect.
    if !is_https
        && let Some(token) = path_only.strip_prefix("/.well-known/acme-challenge/")
    {
        let key_auth = challenge_store
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(token)
            .cloned();
        let resp = if let Some(val) = key_auth {
            build_simple_ingress_response(200, "OK", &val, &[], &default_sec_headers)
        } else {
            build_simple_ingress_response(
                404,
                "Not Found",
                "Challenge not found\n",
                &[],
                &default_sec_headers,
            )
        };
        return ProcessOutcome::Response(resp);
    }

    let raw_host = req.host.as_str();
    let norm_host = normalize_host(raw_host);

    // 2. HTTP -> HTTPS redirect on :80 when enabled.
    if !is_https && proxy_cfg.redirect_http_to_https {
        let loc_host = if norm_host.is_empty() {
            raw_host
        } else {
            &norm_host
        };
        let location = format!("https://{}{}", loc_host, req.target);
        return ProcessOutcome::Response(build_simple_ingress_response(
            301,
            "Moved Permanently",
            "",
            &[("Location", &location)],
            &default_sec_headers,
        ));
    }

    // 3. Route lookup (allow hosts explicitly marked `Starting` by daemon IPC to hold until Ready)
    let matched_initial = initial_routes.match_route(&norm_host);
    let starting_cold = matched_initial.is_none()
        && matches!(
            coordinator.host_state(&norm_host),
            Some((IngressServiceState::Starting, _))
        );
    if matched_initial.is_none() && !starting_cold {
        let err_domains: Vec<String> = if norm_host.is_empty() {
            Vec::new()
        } else {
            vec![norm_host.clone()]
        };
        let sec_hdrs = build_security_response_headers(&default_sec, is_https, &err_domains, &[]);
        return ProcessOutcome::Response(build_simple_ingress_response(
            404,
            "Not Found",
            "No ingress route configured\n",
            &[],
            &sec_hdrs,
        ));
    }

    let mut applied_route_policy = matched_initial.is_some();
    let (mut route_sec, mut route_sec_headers, route_max_body, route_host_key, mut route_websocket, mut route_preserve_host, mut route_preview_prefix, mut route_insecure_tls) =
        if let Some((_, route)) = matched_initial {
            let r_sec = effective_sec_with_proxy_hsts(&route.security, proxy_cfg);
            let r_hdrs = build_security_response_headers(
                &r_sec,
                is_https,
                &route.route_domains,
                &route.allowed_domains,
            );
            // Enforce route-specific body size limit (defense in depth)
            if let Some(limit) = route.max_body_bytes
                && req.body.len() > limit
            {
                return ProcessOutcome::Response(build_simple_ingress_response(
                    413,
                    "Payload Too Large",
                    "Payload Too Large\n",
                    &[],
                    &r_hdrs,
                ));
            }
            // 4. Per-IP token-bucket rate limiter
            if !initial_routes.check_rate_limit(&route.host, peer_ip) {
                return ProcessOutcome::Response(build_simple_ingress_response(
                    429,
                    "Too Many Requests",
                    "Rate limit exceeded\n",
                    &[("Retry-After", "1")],
                    &r_hdrs,
                ));
            }
            // 5. Auto-generated CSRF validation on state-changing requests
            if let Err(reason_msg) = check_csrf_request(
                &req.method,
                &req.target,
                &req.headers,
                &route.route_domains,
                &r_sec,
            ) {
                return ProcessOutcome::Response(build_simple_ingress_response(
                    403,
                    "Forbidden",
                    reason_msg,
                    &[],
                    &r_hdrs,
                ));
            }
            // 6. Static asset serving (pure static or hybrid prefix match) with async offload
            let has_upstream = !route.upstreams.is_empty();
            if let Some((root, rel_path, static_opts, sr_sec, sr_domains, sr_allowed, sr_https, sr_http)) =
                match_static_prefix(route, &req.target)
            {
                let resp = serve_static_request_with_cache_async(
                    root.to_path_buf(),
                    rel_path.to_string(),
                    req.method.clone(),
                    req.headers.clone(),
                    static_opts.clone(),
                    Some(Arc::clone(&proxy_cfg.hot_cache)),
                )
                .await;
                // For hybrid routes, fall through to upstream if a prefix didn't exist on disk.
                if !(has_upstream && resp.status == 404 && !static_opts.spa) {
                    let sr_sec_headers = if proxy_cfg.hsts_max_age == sr_sec.hsts_max_age {
                        if is_https {
                            sr_https.as_ref().clone()
                        } else {
                            sr_http.as_ref().clone()
                        }
                    } else {
                        let eff_sr_sec = effective_sec_with_proxy_hsts(sr_sec, proxy_cfg);
                        build_security_response_headers(
                            &eff_sr_sec,
                            is_https,
                            sr_domains,
                            sr_allowed,
                        )
                    };
                    let mut headers = Vec::with_capacity(resp.headers.len() + sr_sec_headers.len());
                    for (k, v) in resp.headers {
                        if is_fingerprint_header(&k) || header_list_contains(&sr_sec_headers, &k) {
                            continue;
                        }
                        headers.push((k, v));
                    }
                    for (k, v) in sr_sec_headers {
                        headers.push((k, v));
                    }
                    let body = match resp.body {
                        StaticBody::Empty => ResponseBody::Empty,
                        StaticBody::Cached(bytes) => ResponseBody::Cached(bytes),
                        StaticBody::FileStream {
                            file,
                            offset,
                            length,
                        } => ResponseBody::FileStream {
                            file,
                            offset,
                            length,
                        },
                    };
                    return ProcessOutcome::Response(IngressResponse {
                        status: resp.status,
                        reason: resp.reason.to_string(),
                        headers,
                        body,
                    });
                }
            }
            (
                r_sec,
                r_hdrs,
                route.max_body_bytes,
                route.host.clone(),
                route.websocket,
                route.preserve_host,
                route.preview_prefix,
                route.tls_insecure_skip_verify,
            )
        } else {
            let err_domains: Vec<String> = if norm_host.is_empty() {
                Vec::new()
            } else {
                vec![norm_host.clone()]
            };
            let hdrs = build_security_response_headers(&default_sec, is_https, &err_domains, &[]);
            (
                default_sec.clone(),
                hdrs,
                None,
                norm_host.clone(),
                true,
                true,
                false,
                false,
            )
        };
    let _ = (route_max_body, &route_host_key);

    // 7. Reverse proxy with multi-replica failover, passive failure cooldowns,
    //    idempotent early-reset retries, and event-driven holding while services boot.
    let mut is_ws = allow_websocket && route_websocket && is_websocket_upgrade(&req.headers);
    let mut can_retry_post_write = !is_ws && is_idempotent_method(&req.method);
    let existing_xff = header_get(&req.headers, "x-forwarded-for");
    let xff_val = match existing_xff {
        Some(prev) if !prev.is_empty() => format!("{}, {}", prev, peer_ip),
        _ => peer_ip.to_string(),
    };
    let proto = if is_https { "https" } else { "http" };
    let hold_enabled = proxy_cfg.upstream_hold_timeout_secs > 0;
    let hold_deadline = if hold_enabled {
        Some(Instant::now() + Duration::from_secs(proxy_cfg.upstream_hold_timeout_secs))
    } else {
        None
    };
    let base_backoff = Duration::from_millis(proxy_cfg.upstream_retry_backoff_ms.max(10));
    let mut backoff = base_backoff;
    let mut retry_attempt: u32 = 0;
    let mut held_guard = None;
    let host_waiter = coordinator.host_waiter(&norm_host);
    let mut last_err = "No upstream configured".to_string();

    let (mut upstream, rbuf, hdr_end, chosen_url, allow_pool) = 'attempt_loop: loop {
        // Exit promptly if caller (e.g. HTTP/2 RST_STREAM) cancelled while waiting.
        if cancel_check.is_some_and(|f| f()) {
            return ProcessOutcome::Response(build_simple_ingress_response(
                499,
                "Client Closed Request",
                "",
                &[],
                &route_sec_headers,
            ));
        }

        // Capture version BEFORE inspecting state/routes to guarantee zero lost wakeups.
        let seen_ver = host_waiter.version();

        // Fail fast if daemon explicitly stopped this service while we were waiting.
        let live_state = coordinator.host_state(&norm_host);
        let is_starting = matches!(live_state, Some((IngressServiceState::Starting, _)));
        if matches!(live_state, Some((IngressServiceState::Stopped, _))) {
            return ProcessOutcome::Response(build_simple_ingress_response(
                503,
                "Service Unavailable",
                "Service is stopped\n",
                &[],
                &route_sec_headers,
            ));
        }

        let live_routes = coordinator.routes_snapshot();
        // If this request entered during cold `Starting` before the route existed,
        // apply the route's full security/limit/rate-limit/CSRF/static policy once loaded.
        if !applied_route_policy
            && let Some((_, route)) = live_routes.match_route(&norm_host)
        {
            route_sec = effective_sec_with_proxy_hsts(&route.security, proxy_cfg);
            route_sec_headers = build_security_response_headers(
                &route_sec,
                is_https,
                &route.route_domains,
                &route.allowed_domains,
            );
            route_websocket = route.websocket;
            route_preserve_host = route.preserve_host;
            route_preview_prefix = route.preview_prefix;
            route_insecure_tls = route.tls_insecure_skip_verify;
            is_ws = allow_websocket && route_websocket && is_websocket_upgrade(&req.headers);
            can_retry_post_write = !is_ws && is_idempotent_method(&req.method);
            applied_route_policy = true;

            if let Some(limit) = route.max_body_bytes
                && req.body.len() > limit
            {
                return ProcessOutcome::Response(build_simple_ingress_response(
                    413,
                    "Payload Too Large",
                    "Payload Too Large\n",
                    &[],
                    &route_sec_headers,
                ));
            }
            if !live_routes.check_rate_limit(&route.host, peer_ip) {
                return ProcessOutcome::Response(build_simple_ingress_response(
                    429,
                    "Too Many Requests",
                    "Rate limit exceeded\n",
                    &[("Retry-After", "1")],
                    &route_sec_headers,
                ));
            }
            if let Err(reason_msg) = check_csrf_request(
                &req.method,
                &req.target,
                &req.headers,
                &route.route_domains,
                &route_sec,
            ) {
                return ProcessOutcome::Response(build_simple_ingress_response(
                    403,
                    "Forbidden",
                    reason_msg,
                    &[],
                    &route_sec_headers,
                ));
            }
            let has_upstream = !route.upstreams.is_empty();
            if let Some((root, rel_path, static_opts, sr_sec, sr_domains, sr_allowed, sr_https, sr_http)) =
                match_static_prefix(route, &req.target)
            {
                let resp = serve_static_request_with_cache_async(
                    root.to_path_buf(),
                    rel_path.to_string(),
                    req.method.clone(),
                    req.headers.clone(),
                    static_opts.clone(),
                    Some(Arc::clone(&proxy_cfg.hot_cache)),
                )
                .await;
                if !(has_upstream && resp.status == 404 && !static_opts.spa) {
                    let sr_sec_headers = if proxy_cfg.hsts_max_age == sr_sec.hsts_max_age {
                        if is_https {
                            sr_https.as_ref().clone()
                        } else {
                            sr_http.as_ref().clone()
                        }
                    } else {
                        let eff_sr_sec = effective_sec_with_proxy_hsts(sr_sec, proxy_cfg);
                        build_security_response_headers(
                            &eff_sr_sec,
                            is_https,
                            sr_domains,
                            sr_allowed,
                        )
                    };
                    let mut headers = Vec::with_capacity(resp.headers.len() + sr_sec_headers.len());
                    for (k, v) in resp.headers {
                        if is_fingerprint_header(&k) || header_list_contains(&sr_sec_headers, &k) {
                            continue;
                        }
                        headers.push((k, v));
                    }
                    for (k, v) in sr_sec_headers {
                        headers.push((k, v));
                    }
                    let body = match resp.body {
                        StaticBody::Empty => ResponseBody::Empty,
                        StaticBody::Cached(bytes) => ResponseBody::Cached(bytes),
                        StaticBody::FileStream {
                            file,
                            offset,
                            length,
                        } => ResponseBody::FileStream {
                            file,
                            offset,
                            length,
                        },
                    };
                    return ProcessOutcome::Response(IngressResponse {
                        status: resp.status,
                        reason: resp.reason.to_string(),
                        headers,
                        body,
                    });
                }
            }
        }

        let mut candidates: Vec<String> = if let Some((r_idx, _)) = live_routes.match_route(&norm_host) {
            live_routes.ordered_upstreams_for_request(r_idx, peer_ip, &req.headers)
        } else {
            Vec::new()
        };
        if let Some((_, ipc_upstreams)) = live_state
            && !ipc_upstreams.is_empty()
            && candidates.is_empty()
        {
            candidates = ipc_upstreams;
        }

        // Partition healthy replicas ahead of recently degraded replicas.
        if candidates.len() > 1 {
            let (mut healthy, degraded): (Vec<String>, Vec<String>) = candidates
                .into_iter()
                .partition(|u| !coordinator.is_upstream_degraded(u));
            healthy.extend(degraded);
            candidates = healthy;
        }

        let mut saw_retryable = candidates.is_empty() && is_starting;
        if !candidates.is_empty() {
            for upstream_url in &candidates {
                let parsed = match parse_upstream_url(upstream_url) {
                    Ok(p) => p,
                    Err(e) => {
                        return ProcessOutcome::Response(build_simple_ingress_response(
                            502,
                            "Bad Gateway",
                            &e,
                            &[],
                            &route_sec_headers,
                        ));
                    }
                };

                let connect_timeout = {
                    let base = Duration::from_millis(proxy_cfg.upstream_connect_timeout_ms.max(100));
                    match hold_deadline {
                        Some(dl) => base.min(dl.saturating_duration_since(Instant::now()).max(Duration::from_millis(50))),
                        None => base,
                    }
                };

                let allow_pool = !is_ws && !parsed.https && !coordinator.is_shutting_down();
                let mut tried_fresh = false;
                let mut candidate_failed_retryable = false;

                for try_idx in 0..2 {
                    let (mut upstream, reused) = if try_idx == 0 && allow_pool {
                        if let Some(pooled) = coordinator.upstream_pool().take(upstream_url) {
                            (pooled, true)
                        } else {
                            tried_fresh = true;
                            match connect_upstream(&parsed, route_insecure_tls, connect_timeout).await {
                                Ok(u) => {
                                    coordinator.clear_upstream_degraded(upstream_url);
                                    (u, false)
                                }
                                Err(UpstreamConnectError::Retryable(msg)) => {
                                    coordinator.mark_upstream_degraded(upstream_url);
                                    last_err = msg;
                                    candidate_failed_retryable = true;
                                    break;
                                }
                                Err(UpstreamConnectError::Fatal(msg)) => {
                                    return ProcessOutcome::Response(build_simple_ingress_response(
                                        502,
                                        "Bad Gateway",
                                        &format!("{}\n", msg),
                                        &[],
                                        &route_sec_headers,
                                    ));
                                }
                            }
                        }
                    } else if !tried_fresh {
                        tried_fresh = true;
                        match connect_upstream(&parsed, route_insecure_tls, connect_timeout).await {
                            Ok(u) => {
                                coordinator.clear_upstream_degraded(upstream_url);
                                (u, false)
                            }
                            Err(UpstreamConnectError::Retryable(msg)) => {
                                coordinator.mark_upstream_degraded(upstream_url);
                                last_err = msg;
                                candidate_failed_retryable = true;
                                break;
                            }
                            Err(UpstreamConnectError::Fatal(msg)) => {
                                return ProcessOutcome::Response(build_simple_ingress_response(
                                    502,
                                    "Bad Gateway",
                                    &format!("{}\n", msg),
                                    &[],
                                    &route_sec_headers,
                                ));
                            }
                        }
                    } else {
                        break;
                    };

                    let rewritten_target = if route_preview_prefix {
                        rewrite_preview_target(raw_host, &req.target)
                    } else if !parsed.base_path.is_empty() {
                        format!("{}{}", parsed.base_path, req.target)
                    } else {
                        req.target.clone()
                    };
                    let host_to_send = if route_preserve_host && !raw_host.is_empty() {
                        raw_host
                    } else {
                        &parsed.host_header
                    };

                    let mut up_req = format!(
                        "{} {} HTTP/1.1\r\nHost: {}\r\n",
                        req.method, rewritten_target, host_to_send
                    );
                    for (k, v) in &req.headers {
                        if k.eq_ignore_ascii_case("host")
                            || k.eq_ignore_ascii_case("content-length")
                            || k.eq_ignore_ascii_case("x-forwarded-for")
                            || k.eq_ignore_ascii_case("x-forwarded-proto")
                            || k.eq_ignore_ascii_case("x-forwarded-host")
                            || k.eq_ignore_ascii_case("x-real-ip")
                            || is_hop_by_hop(k, is_ws)
                        {
                            continue;
                        }
                        up_req.push_str(&format!("{}: {}\r\n", k, v));
                    }
                    up_req.push_str(&format!("X-Forwarded-For: {}\r\n", xff_val));
                    up_req.push_str(&format!("X-Forwarded-Proto: {}\r\n", proto));
                    if !raw_host.is_empty() {
                        up_req.push_str(&format!("X-Forwarded-Host: {}\r\n", raw_host));
                    }
                    up_req.push_str(&format!("X-Real-IP: {}\r\n", peer_ip));

                    if is_ws {
                        if header_get(&req.headers, "connection").is_none() {
                            up_req.push_str("Connection: Upgrade\r\n");
                        }
                    } else if allow_pool {
                        up_req.push_str("Connection: keep-alive\r\n");
                    } else {
                        up_req.push_str("Connection: close\r\n");
                    }
                    if !req.body.is_empty() {
                        up_req.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
                    }
                    up_req.push_str("\r\n");

                    let mut up_bytes = up_req.into_bytes();
                    up_bytes.extend_from_slice(&req.body);
                    match rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(&up_bytes)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            if reused {
                                // Stale pooled socket closed before write completed; redial fresh.
                                continue;
                            }
                            coordinator.mark_upstream_degraded(upstream_url);
                            if can_retry_post_write {
                                last_err = format!("Upstream write error: {}", e);
                                candidate_failed_retryable = true;
                                break;
                            }
                            return ProcessOutcome::Response(build_simple_ingress_response(
                                502,
                                "Bad Gateway",
                                "Upstream write failed\n",
                                &[],
                                &route_sec_headers,
                            ));
                        }
                        Err(_) => {
                            return ProcessOutcome::Response(build_simple_ingress_response(
                                504,
                                "Gateway Timeout",
                                "Upstream write timed out\n",
                                &[],
                                &route_sec_headers,
                            ));
                        }
                    }

                    // Read upstream response headers (bounded by MAX_HEADER_BYTES)
                    let mut rbuf = Vec::with_capacity(4096);
                    let mut rchunk = [0u8; 4096];
                    let hdr_res: Result<usize, (u16, &'static str, bool)> = loop {
                        match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut rchunk)).await {
                            Ok(Ok(0)) => {
                                let early_empty = rbuf.is_empty();
                                break Err((502, "Upstream closed connection\n", early_empty));
                            }
                            Ok(Ok(n)) => {
                                rbuf.extend_from_slice(&rchunk[..n]);
                                if let Some(pos) = find_header_end(&rbuf) {
                                    break Ok(pos);
                                }
                                if rbuf.len() > MAX_HEADER_BYTES {
                                    break Err((502, "Upstream headers too large\n", false));
                                }
                            }
                            Ok(Err(_)) => {
                                let early_empty = rbuf.is_empty();
                                break Err((502, "Upstream read error\n", early_empty));
                            }
                            Err(_) => {
                                break Err((504, "Upstream timed out\n", false));
                            }
                        }
                    };

                    match hdr_res {
                        Ok(pos) => {
                            break 'attempt_loop (
                                upstream,
                                rbuf,
                                pos,
                                upstream_url.clone(),
                                allow_pool,
                            );
                        }
                        Err((502, _, true)) if reused && can_retry_post_write => {
                            // Stale idle socket closed in flight; transparently redial fresh.
                            continue;
                        }
                        Err((502, msg, true)) if can_retry_post_write => {
                            coordinator.mark_upstream_degraded(upstream_url);
                            last_err = msg.trim().to_string();
                            candidate_failed_retryable = true;
                            break;
                        }
                        Err((status, msg, _)) => {
                            let reason = if status == 504 {
                                "Gateway Timeout"
                            } else {
                                "Bad Gateway"
                            };
                            return ProcessOutcome::Response(build_simple_ingress_response(
                                status,
                                reason,
                                msg,
                                &[],
                                &route_sec_headers,
                            ));
                        }
                    }
                }

                if candidate_failed_retryable {
                    saw_retryable = true;
                    continue;
                }
            }
        }

        if !saw_retryable {
            return ProcessOutcome::Response(build_simple_ingress_response(
                502,
                "Bad Gateway",
                &format!("{}\n", last_err),
                &[],
                &route_sec_headers,
            ));
        }

        let in_fast_retry = retry_attempt < proxy_cfg.upstream_retry_attempts;
        let remaining_hold = hold_deadline.map(|dl| dl.saturating_duration_since(Instant::now()));
        let can_hold = matches!(remaining_hold, Some(rem) if !rem.is_zero());

        if !in_fast_retry && !can_hold {
            if held_guard.is_some() {
                coordinator.record_held_timed_out();
                return ProcessOutcome::Response(build_simple_ingress_response(
                    503,
                    "Service Unavailable",
                    "Upstream service unavailable (hold timeout)\n",
                    &[("Retry-After", "2")],
                    &route_sec_headers,
                ));
            }
            return ProcessOutcome::Response(build_simple_ingress_response(
                502,
                "Bad Gateway",
                &format!("{}\n", last_err),
                &[],
                &route_sec_headers,
            ));
        }

        if held_guard.is_none() && (is_starting || !in_fast_retry) {
            match coordinator.try_acquire_hold(proxy_cfg.upstream_max_held_requests) {
                Some(g) => held_guard = Some(g),
                None => {
                    return ProcessOutcome::Response(build_simple_ingress_response(
                        503,
                        "Service Unavailable",
                        "Too many held requests waiting for upstream\n",
                        &[("Retry-After", "1")],
                        &route_sec_headers,
                    ));
                }
            }
        }

        if coordinator.is_shutting_down() {
            return ProcessOutcome::Response(build_simple_ingress_response(
                503,
                "Service Unavailable",
                "Ingress shutting down\n",
                &[("Retry-After", "1")],
                &route_sec_headers,
            ));
        }

        retry_attempt = retry_attempt.saturating_add(1);
        coordinator.record_retry();

        let wait_dur = match remaining_hold {
            Some(rem) if !rem.is_zero() => backoff.min(rem),
            _ => backoff,
        };
        match rt::timeout(wait_dur, host_waiter.wait_since(seen_ver)).await {
            Ok(_) => {
                // Woken instantaneously by daemon IPC (Ready / Reload / Stopped)!
                if held_guard.is_some() {
                    coordinator.record_held_woken();
                }
                backoff = base_backoff;
            }
            Err(_) => {
                backoff = (backoff * 2).min(Duration::from_millis(500));
            }
        }
        if cancel_check.is_some_and(|f| f()) {
            return ProcessOutcome::Response(build_simple_ingress_response(
                499,
                "Client Closed Request",
                "",
                &[],
                &route_sec_headers,
            ));
        }
    };
    drop(held_guard);

    let resp_head = String::from_utf8_lossy(&rbuf[..hdr_end]).into_owned();
    let leftover = rbuf[hdr_end + 4..].to_vec();
    let mut lines = resp_head.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let mut sl_parts = status_line.splitn(3, ' ');
    let sl_ver = sl_parts.next().unwrap_or("HTTP/1.1");
    let up_is_http10 = sl_ver.eq_ignore_ascii_case("HTTP/1.0");
    let status_code = sl_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let status_reason = sl_parts
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| reason_phrase(status_code))
        .to_string();

    // WebSocket 101 Switching Protocols bidirectional tunnel
    if is_ws && status_code == 101 {
        return ProcessOutcome::WebSocketUpgrade {
            response_head: resp_head,
            leftover,
            upstream,
        };
    }

    // Parse upstream headers, strip fingerprinting headers, and deduplicate managed security headers.
    let mut resp_hdrs = Vec::new();
    let mut is_chunked = false;
    let mut content_len: Option<u64> = None;
    let mut upstream_wants_close = false;
    let mut upstream_has_keepalive = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("connection") {
                for tok in vt.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        upstream_wants_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        upstream_has_keepalive = true;
                    }
                }
            }
            if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<u64>().ok();
            }
            if is_hop_by_hop(kt, false) {
                continue;
            }
            if route_sec.strip_server_headers && is_fingerprint_header(kt) {
                continue;
            }
            if header_list_contains(&route_sec_headers, kt) {
                continue;
            }
            resp_hdrs.push((kt.to_string(), vt.to_string()));
        }
    }
    if up_is_http10 && !upstream_has_keepalive {
        upstream_wants_close = true;
    }
    let can_return_upstream = allow_pool
        && !upstream_wants_close
        && !coordinator.is_shutting_down()
        && upstream.is_poolable();

    let no_body = req.method.eq_ignore_ascii_case("HEAD")
        || status_code == 204
        || status_code == 304
        || (100..200).contains(&status_code);

    // Determine whether this known-length upstream response qualifies for dynamic compression.
    let dynamic_proxy_enc = if route_sec.compression_enabled
        && !no_body
        && !is_chunked
        && let Some(cl) = content_len
        && cl >= route_sec.compression_min_bytes as u64
        && cl <= route_sec.compression_max_bytes as u64
        && header_get(&resp_hdrs, "content-encoding").is_none()
        && let Some(ct) = header_get(&resp_hdrs, "content-type")
        && !is_sse_mime(ct)
        && is_compressible_mime(ct)
    {
        negotiate_dynamic_encoding(header_get(&req.headers, "accept-encoding"))
    } else {
        None
    };

    if let Some(enc) = dynamic_proxy_enc
        && let Some(cl) = content_len
    {
        let expected = cl as usize;
        let mut body = Vec::with_capacity(expected);
        let initial_take = expected.min(leftover.len());
        body.extend_from_slice(&leftover[..initial_take]);
        let mut sbuf = vec![0u8; STREAM_BUF_SIZE];
        while body.len() < expected {
            let to_read = (expected - body.len()).min(sbuf.len());
            match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut sbuf[..to_read])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => body.extend_from_slice(&sbuf[..n]),
                Ok(Err(_)) | Err(_) => break,
            }
        }

        let body_complete = body.len() == expected;
        let compressed_opt = if body_complete {
            if body.len() >= COMPRESS_OFFLOAD_THRESHOLD {
                let b_len = body.len();
                let owned_body = std::mem::take(&mut body);
                let (orig, comp) = rt::spawn_blocking(move || {
                    let c = compress_bytes(&owned_body, enc);
                    (owned_body, c)
                })
                .await
                .unwrap_or((Vec::new(), None));
                body = orig;
                if body.len() == b_len { comp } else { None }
            } else {
                compress_bytes(&body, enc)
            }
        } else {
            None
        };
        let payload = if let Some(compressed) = compressed_opt
            && compressed.len() < body.len()
        {
            set_or_insert_header(&mut resp_hdrs, "Content-Length", compressed.len().to_string());
            set_or_insert_header(&mut resp_hdrs, "Content-Encoding", enc.to_string());
            append_vary_accept_encoding(&mut resp_hdrs);
            rewrite_etag_for_encoding(&mut resp_hdrs, enc);
            compressed
        } else {
            body
        };

        if can_return_upstream && body_complete && leftover.len() <= expected {
            coordinator.upstream_pool().put(&chosen_url, upstream);
        }

        for (k, v) in route_sec_headers {
            resp_hdrs.push((k, v));
        }

        return ProcessOutcome::Response(IngressResponse {
            status: status_code,
            reason: status_reason,
            headers: resp_hdrs,
            body: if payload.is_empty() {
                ResponseBody::Empty
            } else {
                ResponseBody::Bytes(payload)
            },
        });
    }

    if is_chunked {
        resp_hdrs.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        if !no_body {
            resp_hdrs.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
        }
    }
    for (k, v) in route_sec_headers {
        resp_hdrs.push((k, v));
    }

    let pool_return = if can_return_upstream {
        Some(PoolReturn {
            pool: Arc::clone(coordinator.upstream_pool()),
            url: chosen_url,
        })
    } else {
        None
    };

    let body = if no_body {
        if let Some(pr) = pool_return
            && leftover.is_empty()
        {
            pr.release(upstream);
        }
        ResponseBody::Empty
    } else if is_chunked {
        ResponseBody::UpstreamChunked {
            upstream,
            leftover,
            pool_return,
        }
    } else if let Some(cl) = content_len {
        ResponseBody::UpstreamFixed {
            upstream,
            leftover,
            remaining: cl,
            pool_return,
        }
    } else {
        ResponseBody::UpstreamCloseDelimited { upstream, leftover }
    };

    ProcessOutcome::Response(IngressResponse {
        status: status_code,
        reason: status_reason,
        headers: resp_hdrs,
        body,
    })
}

/// Connected upstream + resolved route policy returned by [`acquire_upstream_for_streaming`]
/// before reading a large/chunked request body from the client socket or HTTP/2 stream.
pub(crate) struct AcquiredUpstream {
    pub(crate) upstream: ConnStream,
    pub(crate) url: String,
    pub(crate) allow_pool: bool,
    pub(crate) route_sec: IngressSecurityHeaders,
    pub(crate) route_sec_headers: Vec<(String, String)>,
    pub(crate) route_preserve_host: bool,
    pub(crate) route_preview_prefix: bool,
    pub(crate) host_header: String,
    pub(crate) base_path: String,
    pub(crate) max_body_bytes: Option<usize>,
}

/// Validates headers (route, body limit, rate limit, CSRF) and waits for a connected upstream
/// **without** reading any client request body bytes, allowing TCP/TLS and HTTP/2 flow control
/// to naturally hold large uploads while a service is `Starting` or temporarily down.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn acquire_upstream_for_streaming(
    method: &str,
    target: &str,
    raw_host: &str,
    headers: &[(String, String)],
    declared_body_len: Option<usize>,
    peer_ip: &str,
    is_https: bool,
    coordinator: &IngressCoordinator,
    proxy_cfg: &ProxyConfig,
    cancel_check: Option<&(dyn Fn() -> bool + Send + Sync)>,
) -> Result<AcquiredUpstream, IngressResponse> {
    let initial_routes = coordinator.routes_snapshot();
    let default_sec = effective_sec_with_proxy_hsts(initial_routes.default_security(), proxy_cfg);
    let norm_host = normalize_host(raw_host);

    let matched_initial = initial_routes.match_route(&norm_host);
    let starting_cold = matched_initial.is_none()
        && matches!(
            coordinator.host_state(&norm_host),
            Some((IngressServiceState::Starting, _))
        );
    if matched_initial.is_none() && !starting_cold {
        let err_domains: Vec<String> = if norm_host.is_empty() {
            Vec::new()
        } else {
            vec![norm_host.clone()]
        };
        let sec_hdrs = build_security_response_headers(&default_sec, is_https, &err_domains, &[]);
        return Err(build_simple_ingress_response(
            404,
            "Not Found",
            "No ingress route configured\n",
            &[],
            &sec_hdrs,
        ));
    }

    let mut applied_route_policy = matched_initial.is_some();
    let (mut route_sec, mut route_sec_headers, mut route_max_body, mut route_preserve_host, mut route_preview_prefix, mut route_insecure_tls) =
        if let Some((_, route)) = matched_initial {
            let r_sec = effective_sec_with_proxy_hsts(&route.security, proxy_cfg);
            let r_hdrs = if proxy_cfg.hsts_max_age == route.security.hsts_max_age {
                if is_https {
                    route.sec_headers_https.as_ref().clone()
                } else {
                    route.sec_headers_http.as_ref().clone()
                }
            } else {
                build_security_response_headers(
                    &r_sec,
                    is_https,
                    &route.route_domains,
                    &route.allowed_domains,
                )
            };
            if let Some(limit) = route.max_body_bytes
                && let Some(cl) = declared_body_len
                && cl > limit
            {
                return Err(build_simple_ingress_response(
                    413,
                    "Payload Too Large",
                    "Payload Too Large\n",
                    &[],
                    &r_hdrs,
                ));
            }
            if !initial_routes.check_rate_limit(&route.host, peer_ip) {
                return Err(build_simple_ingress_response(
                    429,
                    "Too Many Requests",
                    "Rate limit exceeded\n",
                    &[("Retry-After", "1")],
                    &r_hdrs,
                ));
            }
            if let Err(reason_msg) =
                check_csrf_request(method, target, headers, &route.route_domains, &r_sec)
            {
                return Err(build_simple_ingress_response(
                    403,
                    "Forbidden",
                    reason_msg,
                    &[],
                    &r_hdrs,
                ));
            }
            (
                r_sec,
                r_hdrs,
                route.max_body_bytes,
                route.preserve_host,
                route.preview_prefix,
                route.tls_insecure_skip_verify,
            )
        } else {
            let err_domains: Vec<String> = if norm_host.is_empty() {
                Vec::new()
            } else {
                vec![norm_host.clone()]
            };
            let hdrs = build_security_response_headers(&default_sec, is_https, &err_domains, &[]);
            (default_sec.clone(), hdrs, None, true, false, false)
        };

    let hold_enabled = proxy_cfg.upstream_hold_timeout_secs > 0;
    let hold_deadline = if hold_enabled {
        Some(Instant::now() + Duration::from_secs(proxy_cfg.upstream_hold_timeout_secs))
    } else {
        None
    };
    let base_backoff = Duration::from_millis(proxy_cfg.upstream_retry_backoff_ms.max(10));
    let mut backoff = base_backoff;
    let mut retry_attempt: u32 = 0;
    let mut held_guard = None;
    let host_waiter = coordinator.host_waiter(&norm_host);
    let mut last_err = "No upstream configured".to_string();

    let (upstream, url, allow_pool, host_header, base_path) = 'attempt_loop: loop {
        if cancel_check.is_some_and(|f| f()) {
            return Err(build_simple_ingress_response(
                499,
                "Client Closed Request",
                "",
                &[],
                &route_sec_headers,
            ));
        }

        let seen_ver = host_waiter.version();
        let live_state = coordinator.host_state(&norm_host);
        let is_starting = matches!(live_state, Some((IngressServiceState::Starting, _)));
        if matches!(live_state, Some((IngressServiceState::Stopped, _))) {
            return Err(build_simple_ingress_response(
                503,
                "Service Unavailable",
                "Service is stopped\n",
                &[],
                &route_sec_headers,
            ));
        }

        let live_routes = coordinator.routes_snapshot();
        if !applied_route_policy
            && let Some((_, route)) = live_routes.match_route(&norm_host)
        {
            route_sec = effective_sec_with_proxy_hsts(&route.security, proxy_cfg);
            route_sec_headers = build_security_response_headers(
                &route_sec,
                is_https,
                &route.route_domains,
                &route.allowed_domains,
            );
            route_max_body = route.max_body_bytes;
            route_preserve_host = route.preserve_host;
            route_preview_prefix = route.preview_prefix;
            route_insecure_tls = route.tls_insecure_skip_verify;
            applied_route_policy = true;

            if let Some(limit) = route.max_body_bytes
                && let Some(cl) = declared_body_len
                && cl > limit
            {
                return Err(build_simple_ingress_response(
                    413,
                    "Payload Too Large",
                    "Payload Too Large\n",
                    &[],
                    &route_sec_headers,
                ));
            }
            if !live_routes.check_rate_limit(&route.host, peer_ip) {
                return Err(build_simple_ingress_response(
                    429,
                    "Too Many Requests",
                    "Rate limit exceeded\n",
                    &[("Retry-After", "1")],
                    &route_sec_headers,
                ));
            }
            if let Err(reason_msg) =
                check_csrf_request(method, target, headers, &route.route_domains, &route_sec)
            {
                return Err(build_simple_ingress_response(
                    403,
                    "Forbidden",
                    reason_msg,
                    &[],
                    &route_sec_headers,
                ));
            }
        }

        let mut candidates: Vec<String> = if let Some((r_idx, _)) = live_routes.match_route(&norm_host) {
            live_routes.ordered_upstreams_for_request(r_idx, peer_ip, headers)
        } else {
            Vec::new()
        };
        if let Some((_, ipc_upstreams)) = live_state
            && !ipc_upstreams.is_empty()
            && candidates.is_empty()
        {
            candidates = ipc_upstreams;
        }
        if candidates.len() > 1 {
            let (mut healthy, degraded): (Vec<String>, Vec<String>) = candidates
                .into_iter()
                .partition(|u| !coordinator.is_upstream_degraded(u));
            healthy.extend(degraded);
            candidates = healthy;
        }

        let mut saw_retryable = candidates.is_empty() && is_starting;
        for upstream_url in &candidates {
            let parsed = match parse_upstream_url(upstream_url) {
                Ok(p) => p,
                Err(e) => {
                    return Err(build_simple_ingress_response(
                        502,
                        "Bad Gateway",
                        &e,
                        &[],
                        &route_sec_headers,
                    ));
                }
            };
            let connect_timeout = {
                let base = Duration::from_millis(proxy_cfg.upstream_connect_timeout_ms.max(100));
                match hold_deadline {
                    Some(dl) => base.min(dl.saturating_duration_since(Instant::now()).max(Duration::from_millis(50))),
                    None => base,
                }
            };
            let allow_pool = !parsed.https && !coordinator.is_shutting_down();
            // Always dial fresh for non-idempotent streaming uploads to avoid stale socket writes.
            match connect_upstream(&parsed, route_insecure_tls, connect_timeout).await {
                Ok(u) => {
                    coordinator.clear_upstream_degraded(upstream_url);
                    break 'attempt_loop (
                        u,
                        upstream_url.clone(),
                        allow_pool,
                        parsed.host_header,
                        parsed.base_path,
                    );
                }
                Err(UpstreamConnectError::Retryable(msg)) => {
                    coordinator.mark_upstream_degraded(upstream_url);
                    last_err = msg;
                    saw_retryable = true;
                }
                Err(UpstreamConnectError::Fatal(msg)) => {
                    return Err(build_simple_ingress_response(
                        502,
                        "Bad Gateway",
                        &format!("{}\n", msg),
                        &[],
                        &route_sec_headers,
                    ));
                }
            }
        }

        if !saw_retryable {
            return Err(build_simple_ingress_response(
                502,
                "Bad Gateway",
                &format!("{}\n", last_err),
                &[],
                &route_sec_headers,
            ));
        }

        let in_fast_retry = retry_attempt < proxy_cfg.upstream_retry_attempts;
        let remaining_hold = hold_deadline.map(|dl| dl.saturating_duration_since(Instant::now()));
        let can_hold = matches!(remaining_hold, Some(rem) if !rem.is_zero());

        if !in_fast_retry && !can_hold {
            if held_guard.is_some() {
                coordinator.record_held_timed_out();
                return Err(build_simple_ingress_response(
                    503,
                    "Service Unavailable",
                    "Upstream service unavailable (hold timeout)\n",
                    &[("Retry-After", "2")],
                    &route_sec_headers,
                ));
            }
            return Err(build_simple_ingress_response(
                502,
                "Bad Gateway",
                &format!("{}\n", last_err),
                &[],
                &route_sec_headers,
            ));
        }

        if held_guard.is_none() && (is_starting || !in_fast_retry) {
            match coordinator.try_acquire_hold(proxy_cfg.upstream_max_held_requests) {
                Some(g) => held_guard = Some(g),
                None => {
                    return Err(build_simple_ingress_response(
                        503,
                        "Service Unavailable",
                        "Too many held requests waiting for upstream\n",
                        &[("Retry-After", "1")],
                        &route_sec_headers,
                    ));
                }
            }
        }

        if coordinator.is_shutting_down() {
            return Err(build_simple_ingress_response(
                503,
                "Service Unavailable",
                "Ingress shutting down\n",
                &[("Retry-After", "1")],
                &route_sec_headers,
            ));
        }

        retry_attempt = retry_attempt.saturating_add(1);
        coordinator.record_retry();
        let wait_dur = match remaining_hold {
            Some(rem) if !rem.is_zero() => backoff.min(rem),
            _ => backoff,
        };
        match rt::timeout(wait_dur, host_waiter.wait_since(seen_ver)).await {
            Ok(_) => {
                if held_guard.is_some() {
                    coordinator.record_held_woken();
                }
                backoff = base_backoff;
            }
            Err(_) => {
                backoff = (backoff * 2).min(Duration::from_millis(500));
            }
        }
    };
    drop(held_guard);

    Ok(AcquiredUpstream {
        upstream,
        url,
        allow_pool,
        route_sec,
        route_sec_headers,
        route_preserve_host,
        route_preview_prefix,
        host_header,
        base_path,
        max_body_bytes: route_max_body,
    })
}

/// Formats sanitized HTTP/1.1 request headers for an upstream forward.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_upstream_request_head(
    method: &str,
    target: &str,
    raw_host: &str,
    headers: &[(String, String)],
    peer_ip: &str,
    is_https: bool,
    acq: &AcquiredUpstream,
    chunked_upload: bool,
    content_length: Option<usize>,
) -> Vec<u8> {
    let rewritten_target = if acq.route_preview_prefix {
        rewrite_preview_target(raw_host, target)
    } else if !acq.base_path.is_empty() {
        format!("{}{}", acq.base_path, target)
    } else {
        target.to_string()
    };
    let host_to_send = if acq.route_preserve_host && !raw_host.is_empty() {
        raw_host
    } else {
        &acq.host_header
    };
    let existing_xff = header_get(headers, "x-forwarded-for");
    let xff_val = match existing_xff {
        Some(prev) if !prev.is_empty() => format!("{}, {}", prev, peer_ip),
        _ => peer_ip.to_string(),
    };
    let proto = if is_https { "https" } else { "http" };

    let mut up_req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        method, rewritten_target, host_to_send
    );
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("expect")
            || k.eq_ignore_ascii_case("x-forwarded-for")
            || k.eq_ignore_ascii_case("x-forwarded-proto")
            || k.eq_ignore_ascii_case("x-forwarded-host")
            || k.eq_ignore_ascii_case("x-real-ip")
            || is_hop_by_hop(k, false)
        {
            continue;
        }
        up_req.push_str(&format!("{}: {}\r\n", k, v));
    }
    up_req.push_str(&format!("X-Forwarded-For: {}\r\n", xff_val));
    up_req.push_str(&format!("X-Forwarded-Proto: {}\r\n", proto));
    if !raw_host.is_empty() {
        up_req.push_str(&format!("X-Forwarded-Host: {}\r\n", raw_host));
    }
    up_req.push_str(&format!("X-Real-IP: {}\r\n", peer_ip));
    if acq.allow_pool {
        up_req.push_str("Connection: keep-alive\r\n");
    } else {
        up_req.push_str("Connection: close\r\n");
    }
    if chunked_upload {
        up_req.push_str("Transfer-Encoding: chunked\r\n");
    } else if let Some(cl) = content_length {
        up_req.push_str(&format!("Content-Length: {}\r\n", cl));
    }
    up_req.push_str("\r\n");
    up_req.into_bytes()
}

/// Reads upstream HTTP/1.1 response headers and constructs a streaming [`IngressResponse`]
/// with security header injection, fingerprint stripping, dynamic compression offload, and pool return.
pub(crate) async fn read_and_build_upstream_response(
    method: &str,
    req_headers: &[(String, String)],
    mut acq: AcquiredUpstream,
    coordinator: &IngressCoordinator,
) -> IngressResponse {
    let mut rbuf = Vec::with_capacity(4096);
    let mut rchunk = [0u8; 4096];
    let hdr_end = loop {
        match rt::timeout(UPSTREAM_TIMEOUT, acq.upstream.read(&mut rchunk)).await {
            Ok(Ok(0)) => {
                return build_simple_ingress_response(
                    502,
                    "Bad Gateway",
                    "Upstream closed connection\n",
                    &[],
                    &acq.route_sec_headers,
                );
            }
            Ok(Ok(n)) => {
                rbuf.extend_from_slice(&rchunk[..n]);
                if let Some(pos) = find_header_end(&rbuf) {
                    break pos;
                }
                if rbuf.len() > MAX_HEADER_BYTES {
                    return build_simple_ingress_response(
                        502,
                        "Bad Gateway",
                        "Upstream headers too large\n",
                        &[],
                        &acq.route_sec_headers,
                    );
                }
            }
            Ok(Err(_)) => {
                return build_simple_ingress_response(
                    502,
                    "Bad Gateway",
                    "Upstream read error\n",
                    &[],
                    &acq.route_sec_headers,
                );
            }
            Err(_) => {
                return build_simple_ingress_response(
                    504,
                    "Gateway Timeout",
                    "Upstream timed out\n",
                    &[],
                    &acq.route_sec_headers,
                );
            }
        }
    };

    let resp_head = String::from_utf8_lossy(&rbuf[..hdr_end]).into_owned();
    let leftover = rbuf[hdr_end + 4..].to_vec();
    let mut lines = resp_head.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let mut sl_parts = status_line.splitn(3, ' ');
    let sl_ver = sl_parts.next().unwrap_or("HTTP/1.1");
    let up_is_http10 = sl_ver.eq_ignore_ascii_case("HTTP/1.0");
    let status_code = sl_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let status_reason = sl_parts
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| reason_phrase(status_code))
        .to_string();

    let mut resp_hdrs = Vec::new();
    let mut is_chunked = false;
    let mut content_len: Option<u64> = None;
    let mut upstream_wants_close = false;
    let mut upstream_has_keepalive = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("connection") {
                for tok in vt.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        upstream_wants_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        upstream_has_keepalive = true;
                    }
                }
            }
            if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<u64>().ok();
            }
            if is_hop_by_hop(kt, false) {
                continue;
            }
            if acq.route_sec.strip_server_headers && is_fingerprint_header(kt) {
                continue;
            }
            if header_list_contains(&acq.route_sec_headers, kt) {
                continue;
            }
            resp_hdrs.push((kt.to_string(), vt.to_string()));
        }
    }
    if up_is_http10 && !upstream_has_keepalive {
        upstream_wants_close = true;
    }
    let can_return_upstream = acq.allow_pool
        && !upstream_wants_close
        && !coordinator.is_shutting_down()
        && acq.upstream.is_poolable();
    let no_body = method.eq_ignore_ascii_case("HEAD")
        || status_code == 204
        || status_code == 304
        || (100..200).contains(&status_code);

    let dynamic_proxy_enc = if acq.route_sec.compression_enabled
        && !no_body
        && !is_chunked
        && let Some(cl) = content_len
        && cl >= acq.route_sec.compression_min_bytes as u64
        && cl <= acq.route_sec.compression_max_bytes as u64
        && header_get(&resp_hdrs, "content-encoding").is_none()
        && let Some(ct) = header_get(&resp_hdrs, "content-type")
        && !is_sse_mime(ct)
        && is_compressible_mime(ct)
    {
        negotiate_dynamic_encoding(header_get(req_headers, "accept-encoding"))
    } else {
        None
    };

    if let Some(enc) = dynamic_proxy_enc
        && let Some(cl) = content_len
    {
        let expected = cl as usize;
        let mut body = Vec::with_capacity(expected);
        let initial_take = expected.min(leftover.len());
        body.extend_from_slice(&leftover[..initial_take]);
        let mut sbuf = vec![0u8; STREAM_BUF_SIZE];
        while body.len() < expected {
            let to_read = (expected - body.len()).min(sbuf.len());
            match rt::timeout(UPSTREAM_TIMEOUT, acq.upstream.read(&mut sbuf[..to_read])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => body.extend_from_slice(&sbuf[..n]),
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let body_complete = body.len() == expected;
        let compressed_opt = if body_complete {
            if body.len() >= COMPRESS_OFFLOAD_THRESHOLD {
                let b_len = body.len();
                let owned_body = std::mem::take(&mut body);
                let (orig, comp) = rt::spawn_blocking(move || {
                    let c = compress_bytes(&owned_body, enc);
                    (owned_body, c)
                })
                .await
                .unwrap_or((Vec::new(), None));
                body = orig;
                if body.len() == b_len { comp } else { None }
            } else {
                compress_bytes(&body, enc)
            }
        } else {
            None
        };
        let payload = if let Some(compressed) = compressed_opt
            && compressed.len() < body.len()
        {
            set_or_insert_header(&mut resp_hdrs, "Content-Length", compressed.len().to_string());
            set_or_insert_header(&mut resp_hdrs, "Content-Encoding", enc.to_string());
            append_vary_accept_encoding(&mut resp_hdrs);
            rewrite_etag_for_encoding(&mut resp_hdrs, enc);
            compressed
        } else {
            body
        };
        if can_return_upstream && body_complete && leftover.len() <= expected {
            coordinator.upstream_pool().put(&acq.url, acq.upstream);
        }
        for (k, v) in acq.route_sec_headers {
            resp_hdrs.push((k, v));
        }
        return IngressResponse {
            status: status_code,
            reason: status_reason,
            headers: resp_hdrs,
            body: if payload.is_empty() {
                ResponseBody::Empty
            } else {
                ResponseBody::Bytes(payload)
            },
        };
    }

    if is_chunked {
        resp_hdrs.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        if !no_body {
            resp_hdrs.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
        }
    }
    for (k, v) in acq.route_sec_headers {
        resp_hdrs.push((k, v));
    }
    let pool_return = if can_return_upstream {
        Some(PoolReturn {
            pool: Arc::clone(coordinator.upstream_pool()),
            url: acq.url,
        })
    } else {
        None
    };
    let body = if no_body {
        if let Some(pr) = pool_return
            && leftover.is_empty()
        {
            pr.release(acq.upstream);
        }
        ResponseBody::Empty
    } else if is_chunked {
        ResponseBody::UpstreamChunked {
            upstream: acq.upstream,
            leftover,
            pool_return,
        }
    } else if let Some(cl) = content_len {
        ResponseBody::UpstreamFixed {
            upstream: acq.upstream,
            leftover,
            remaining: cl,
            pool_return,
        }
    } else {
        ResponseBody::UpstreamCloseDelimited {
            upstream: acq.upstream,
            leftover,
        }
    };

    IngressResponse {
        status: status_code,
        reason: status_reason,
        headers: resp_hdrs,
        body,
    }
}

/// Handles an incoming HTTP/1.1 or HTTP/1.0 connection (plain `:80` or TLS-terminated `:443`)
/// with persistent Keep-Alive support (60s idle timeout, up to 1000 requests per connection).
pub async fn handle_http_connection(
    mut client: ConnStream,
    peer_ip: String,
    is_https: bool,
    coordinator: Arc<IngressCoordinator>,
    challenge_store: Http01ChallengeStore,
    proxy_cfg: ProxyConfig,
) {
    let default_sec_headers: Vec<(String, String)> = {
        let routes = coordinator.routes_snapshot();
        if proxy_cfg.hsts_max_age == routes.default_security().hsts_max_age {
            routes.default_sec_headers(is_https).as_ref().clone()
        } else {
            let default_sec = effective_sec_with_proxy_hsts(routes.default_security(), &proxy_cfg);
            build_security_response_headers(&default_sec, is_https, &[], &[])
        }
    };
    let mut read_buf = Vec::with_capacity(2048);
    let mut requests_served: usize = 0;

    while requests_served < KEEP_ALIVE_MAX_REQUESTS {
        if coordinator.is_shutting_down() && read_buf.is_empty() {
            break;
        }
        let shutdown_chk = || coordinator.is_shutting_down();
        let head = match read_http_request_head(
            &mut client,
            &mut read_buf,
            KEEP_ALIVE_TIMEOUT,
            &shutdown_chk,
        )
        .await
        {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err((status, reason)) => {
                write_simple_response(
                    &mut client,
                    status,
                    reason,
                    reason,
                    &[],
                    &default_sec_headers,
                )
                .await;
                break;
            }
        };

        let is_ws_head = is_websocket_upgrade(&head.headers);
        let should_stream_body = !is_ws_head
            && (head.is_chunked
                || head
                    .content_length
                    .is_some_and(|cl| cl > REQUEST_BODY_REPLAY_BUFFER_BYTES));

        let (wants_ka, outcome, force_close_after) = if should_stream_body {
            let raw_host = header_get(&head.headers, "host").unwrap_or("").to_string();
            let path_only = head.target.split('?').next().unwrap_or(&head.target);
            if !is_https && proxy_cfg.redirect_http_to_https && !path_only.starts_with("/.well-known/acme-challenge/") {
                let norm_host = normalize_host(&raw_host);
                let loc_host = if norm_host.is_empty() { &raw_host } else { &norm_host };
                let location = format!("https://{}{}", loc_host, head.target);
                (
                    false,
                    ProcessOutcome::Response(build_simple_ingress_response(
                        301,
                        "Moved Permanently",
                        "",
                        &[("Location", &location)],
                        &default_sec_headers,
                    )),
                    true,
                )
            } else {
                // Hold BEFORE accepting/reading request body from TLS/TCP socket!
                let acq_res = acquire_upstream_for_streaming(
                    &head.method,
                    &head.target,
                    &raw_host,
                    &head.headers,
                    head.content_length,
                    &peer_ip,
                    is_https,
                    &coordinator,
                    &proxy_cfg,
                    None,
                )
                .await;
                match acq_res {
                    Err(err_resp) => (false, ProcessOutcome::Response(err_resp), true),
                    Ok(mut acq) => {
                        let up_head = build_upstream_request_head(
                            &head.method,
                            &head.target,
                            &raw_host,
                            &head.headers,
                            &peer_ip,
                            is_https,
                            &acq,
                            head.is_chunked,
                            head.content_length,
                        );
                        let write_ok = rt::timeout(UPSTREAM_TIMEOUT, acq.upstream.write_all(&up_head))
                            .await
                            .is_ok_and(|r| r.is_ok());
                        if !write_ok {
                            let err = build_simple_ingress_response(
                                502,
                                "Bad Gateway",
                                "Upstream write failed\n",
                                &[],
                                &acq.route_sec_headers,
                            );
                            (false, ProcessOutcome::Response(err), true)
                        } else {
                            let expects_100 = header_get(&head.headers, "expect")
                                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));
                            if expects_100 {
                                let _ = client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                                let _ = client.flush().await;
                            }
                            let max_bytes = acq.max_body_bytes.unwrap_or(DEFAULT_MAX_BODY_BYTES);
                            let body_res: Result<(), (u16, &'static str)> = if head.is_chunked {
                                stream_chunked_request_body(
                                    &mut client,
                                    &mut read_buf,
                                    &mut acq.upstream,
                                    max_bytes,
                                )
                                .await
                            } else if let Some(cl) = head.content_length {
                                if cl > max_bytes {
                                    Err((413, "Payload Too Large"))
                                } else {
                                    stream_fixed_request_body(
                                        &mut client,
                                        &mut read_buf,
                                        &mut acq.upstream,
                                        cl,
                                    )
                                    .await
                                    .map_err(|e| {
                                        if e.kind() == io::ErrorKind::TimedOut {
                                            (408, "Request Timeout")
                                        } else {
                                            (502, "Bad Gateway")
                                        }
                                    })
                                }
                            } else {
                                Ok(())
                            };
                            match body_res {
                                Ok(()) => {
                                    let resp = read_and_build_upstream_response(
                                        &head.method,
                                        &head.headers,
                                        acq,
                                        &coordinator,
                                    )
                                    .await;
                                    let wants = !connection_token_present(&head.headers, "close")
                                        && (connection_token_present(&head.headers, "keep-alive")
                                            || !head.is_http10);
                                    (wants, ProcessOutcome::Response(resp), false)
                                }
                                Err((code, reason)) => {
                                    let err = build_simple_ingress_response(
                                        code,
                                        reason,
                                        &format!("{}\n", reason),
                                        &[],
                                        &acq.route_sec_headers,
                                    );
                                    (false, ProcessOutcome::Response(err), true)
                                }
                            }
                        }
                    }
                }
            }
        } else {
            let body = match read_buffered_request_body(
                &mut client,
                &mut read_buf,
                head.is_chunked,
                head.content_length,
                DEFAULT_MAX_BODY_BYTES,
                KEEP_ALIVE_TIMEOUT,
            )
            .await
            {
                Ok(b) => b,
                Err((status, reason)) => {
                    write_simple_response(
                        &mut client,
                        status,
                        reason,
                        reason,
                        &[],
                        &default_sec_headers,
                    )
                    .await;
                    break;
                }
            };
            let req = ParsedHttpRequest {
                method: head.method,
                target: head.target,
                is_http10: head.is_http10,
                headers: head.headers,
                body,
            };
            let wants = client_wants_keep_alive(&req);
            let raw_host = header_get(&req.headers, "host").unwrap_or("").to_string();
            let incoming = IncomingRequest {
                method: req.method,
                target: req.target,
                host: raw_host,
                headers: req.headers,
                body: req.body,
            };
            let out = process_request(
                incoming,
                &peer_ip,
                is_https,
                &coordinator,
                &challenge_store,
                &proxy_cfg,
                true,
                None,
            )
            .await;
            (wants, out, false)
        };
        requests_served += 1;

        match outcome {
            ProcessOutcome::WebSocketUpgrade {
                response_head,
                leftover,
                upstream,
            } => {
                let mut resp_out = format!("{}\r\n\r\n", response_head).into_bytes();
                resp_out.extend_from_slice(&leftover);
                if client.write_all(&resp_out).await.is_err() {
                    return;
                }
                let _ = client.flush().await;
                let _ = relay_conn_bidirectional(client, upstream).await;
                return;
            }
            ProcessOutcome::Response(resp) => {
                let is_close_delimited = matches!(
                    resp.body,
                    ResponseBody::UpstreamCloseDelimited { .. }
                );
                let remaining_reqs = KEEP_ALIVE_MAX_REQUESTS.saturating_sub(requests_served);
                let keep_alive = wants_ka
                    && !force_close_after
                    && !is_close_delimited
                    && remaining_reqs > 0
                    && !coordinator.is_shutting_down();

                let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
                for (k, v) in &resp.headers {
                    if k.eq_ignore_ascii_case("connection")
                        || k.eq_ignore_ascii_case("keep-alive")
                    {
                        continue;
                    }
                    out.push_str(&format!("{}: {}\r\n", k, v));
                }
                if keep_alive {
                    out.push_str(&format!(
                        "Connection: keep-alive\r\nKeep-Alive: timeout={}, max={}\r\n\r\n",
                        KEEP_ALIVE_TIMEOUT.as_secs(),
                        remaining_reqs
                    ));
                } else {
                    out.push_str("Connection: close\r\n\r\n");
                }

                if client.write_all(out.as_bytes()).await.is_err() {
                    break;
                }

                let body_ok = match resp.body {
                    ResponseBody::Empty => client.flush().await.is_ok(),
                    ResponseBody::Bytes(bytes) => {
                        if client.write_all(&bytes).await.is_ok() {
                            client.flush().await.is_ok()
                        } else {
                            false
                        }
                    }
                    ResponseBody::Cached(bytes) => {
                        if client.write_all(&bytes).await.is_ok() {
                            client.flush().await.is_ok()
                        } else {
                            false
                        }
                    }
                    ResponseBody::FileStream {
                        file,
                        offset,
                        length,
                    } => stream_file_to_conn(&mut client, file, offset, length)
                        .await
                        .is_ok(),
                    ResponseBody::UpstreamChunked {
                        mut upstream,
                        leftover,
                        pool_return,
                    } => match stream_chunked_body(&mut upstream, &mut client, &leftover).await {
                        Ok(clean_eof) => {
                            if clean_eof
                                && let Some(pr) = pool_return
                            {
                                pr.release(upstream);
                            }
                            true
                        }
                        Err(_) => false,
                    },
                    ResponseBody::UpstreamFixed {
                        mut upstream,
                        leftover,
                        mut remaining,
                        pool_return,
                    } => {
                        let excess_leftover = leftover.len() as u64 > remaining;
                        let mut ok = true;
                        if !leftover.is_empty() {
                            let take = (remaining as usize).min(leftover.len());
                            if client.write_all(&leftover[..take]).await.is_err() {
                                ok = false;
                            } else {
                                remaining -= take as u64;
                            }
                        }
                        let mut sbuf = vec![0u8; STREAM_BUF_SIZE];
                        while ok && remaining > 0 {
                            let to_read = (remaining as usize).min(sbuf.len());
                            match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut sbuf[..to_read]))
                                .await
                            {
                                Ok(Ok(0)) => {
                                    ok = false;
                                    break;
                                }
                                Ok(Ok(n)) => {
                                    if client.write_all(&sbuf[..n]).await.is_err() {
                                        ok = false;
                                        break;
                                    }
                                    remaining -= n as u64;
                                }
                                Ok(Err(_)) | Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok && remaining == 0 && !excess_leftover
                            && let Some(pr) = pool_return
                        {
                            pr.release(upstream);
                        }
                        if ok {
                            ok = client.flush().await.is_ok();
                        }
                        ok
                    }
                    ResponseBody::UpstreamCloseDelimited {
                        mut upstream,
                        leftover,
                    } => {
                        if !leftover.is_empty() && client.write_all(&leftover).await.is_err() {
                            false
                        } else {
                            let mut sbuf = vec![0u8; STREAM_BUF_SIZE];
                            loop {
                                match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut sbuf)).await {
                                    Ok(Ok(0)) => break,
                                    Ok(Ok(n)) => {
                                        if client.write_all(&sbuf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                    Ok(Err(_)) | Err(_) => break,
                                }
                            }
                            let _ = client.flush().await;
                            false
                        }
                    }
                };

                if !keep_alive || !body_ok {
                    break;
                }
            }
        }
    }

    let _ = rt::timeout(Duration::from_secs(2), client.shutdown()).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_common::system::ingress::{CspDirectives, IngressRoute};
    use webergency_stack_core::net::TcpListener as AsyncTcpListener;

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aether-ingress-proxy-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn read_all_response(client: &mut AsyncTcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = client.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        out
    }

    #[test]
    fn merges_explicit_instances_preview_and_daemon_routes_with_security_discovery() {
        let root = temp_dir("merge");
        let instances_dir = root.join("instances");
        let inst_dir = instances_dir.join("web1");
        fs::create_dir_all(&inst_dir).unwrap();
        // Blue-green active port override + container.allowedDomains + container.ingress.security
        fs::write(
            inst_dir.join("config.json"),
            r#"{
              "activePort": 4001,
              "container": {
                "allowedDomains": ["cdn.ramp.global", "api.ramp.global"],
                "ingress": {
                  "security": {
                    "csrfProtection": true,
                    "cspDirectives": {
                      "imgSrc": ["'self'", "data:", "https://cdn.ramp.global"]
                    }
                  }
                }
              }
            }"#,
        )
        .unwrap();

        let reg_path = root.join("instances.json");
        fs::write(
            &reg_path,
            r#"{
              "web1": {
                "name": "web1",
                "package": "web",
                "version": "1.0.0",
                "enabled": true,
                "events": { "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T00:00:00Z" },
                "sandbox": {
                  "id": 5,
                  "ports": { "3000": "https://web.ramp.global" },
                  "command": [],
                  "allowedIPs": [],
                  "allowedDomains": ["auth.ramp.global"],
                  "mounts": []
                }
              }
            }"#,
        )
        .unwrap();

        let mut cfg = AetherConfig::default();
        cfg.api_bind = "0.0.0.0:8585".to_string();
        cfg.domain = Some("dash.example.com".to_string());
        cfg.ingress.preview_domain = Some("preview.example.com".to_string());
        cfg.ingress.routes.push(IngressRoute {
            host: "atlas-l4.example.com".to_string(),
            upstream: Some("tcp://127.0.0.1:7443".to_string()),
            tls_passthrough: true,
            ..IngressRoute::default()
        });
        cfg.ingress.routes.push(IngressRoute {
            host: "atlas.example.com".to_string(),
            upstream: Some("https://127.0.0.1:7443".to_string()),
            tls_insecure_skip_verify: true,
            ..IngressRoute::default()
        });

        let table = RouteTable::build(&cfg, &instances_dir, &reg_path);

        assert_eq!(
            table.tls_passthrough_target("atlas-l4.example.com"),
            Some("tcp://127.0.0.1:7443".to_string())
        );
        assert!(table.tls_passthrough_target("atlas.example.com").is_none());

        let (web_idx, web_route) = table.match_route("web.ramp.global:443").unwrap();
        assert_eq!(web_route.upstreams.len(), 1);
        assert!(table.next_upstream(web_idx).unwrap().ends_with(":4001"));
        assert!(web_route.security.csrf_protection);
        assert_eq!(web_route.route_domains, vec!["web.ramp.global".to_string()]);
        assert!(web_route.allowed_domains.contains(&"auth.ramp.global".to_string()));
        assert!(web_route.allowed_domains.contains(&"cdn.ramp.global".to_string()));
        assert!(web_route.allowed_domains.contains(&"api.ramp.global".to_string()));

        let sec_hdrs = build_security_response_headers(
            &web_route.security,
            true,
            &web_route.route_domains,
            &web_route.allowed_domains,
        );
        let csp = header_get(&sec_hdrs, "Content-Security-Policy").unwrap();
        assert!(csp.contains("auth.ramp.global"));
        assert!(csp.contains("cdn.ramp.global"));
        assert!(csp.contains("api.ramp.global"));
        assert!(csp.contains("img-src 'self' data: https://cdn.ramp.global"));

        let (_, prev_route) = table.match_route("abc123.preview.example.com").unwrap();
        assert!(prev_route.preview_prefix);
        assert_eq!(prev_route.upstreams, vec!["http://127.0.0.1:8585"]);

        let (_, dash_route) = table.match_route("dash.example.com").unwrap();
        assert!(dash_route.is_daemon_control);

        // ACME domains exclude passthrough and wildcard routes
        let acme = table.acme_domains();
        assert!(acme.contains(&"atlas.example.com".to_string()));
        assert!(acme.contains(&"web.ramp.global".to_string()));
        assert!(acme.contains(&"dash.example.com".to_string()));
        assert!(!acme.contains(&"atlas-l4.example.com".to_string()));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ramp_global_auto_csp_and_security_headers_always() {
        let mut sec = IngressSecurityHeaders::default();
        sec.csp_directives = CspDirectives {
            font_src: Some(vec!["'self'".to_string(), "https://fonts.gstatic.com".to_string()]),
            style_src: Some(vec!["'self'".to_string(), "https://fonts.googleapis.com".to_string()]),
            ..CspDirectives::default()
        };
        let hdrs = build_security_response_headers(
            &sec,
            true,
            &["https://app.ramp.global".to_string()],
            &[
                "https://api.ramp.global".to_string(),
                "https://*.ramp.global".to_string(),
            ],
        );
        assert_eq!(
            header_get(&hdrs, "Strict-Transport-Security"),
            Some("max-age=31536000; includeSubDomains; preload")
        );
        assert_eq!(header_get(&hdrs, "X-Content-Type-Options"), Some("nosniff"));
        assert_eq!(
            header_get(&hdrs, "Referrer-Policy"),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(
            header_get(&hdrs, "Permissions-Policy"),
            Some("geolocation=(), microphone=(), camera=(), payment=()")
        );
        let csp = header_get(&hdrs, "Content-Security-Policy").unwrap();
        assert!(csp.contains("default-src 'self' app.ramp.global"));
        assert!(csp.contains("connect-src 'self' app.ramp.global api.ramp.global *.ramp.global wss:"));
        assert!(csp.contains("font-src 'self' https://fonts.gstatic.com"));
        assert!(csp.contains("style-src 'self' https://fonts.googleapis.com"));
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("base-uri 'self'"));

        // Plain HTTP omits HSTS
        let plain_hdrs = build_security_response_headers(&sec, false, &[], &[]);
        assert_eq!(header_get(&plain_hdrs, "Strict-Transport-Security"), None);
    }

    #[test]
    fn csrf_allow_and_reject_matrix() {
        let mut sec = IngressSecurityHeaders::default();
        sec.csrf_protection = true;
        sec.auto_csrf = true;
        sec.csrf_trusted_origins = vec!["https://*.ramp.global".to_string()];
        sec.csrf_exempt_paths = vec!["/api/webhooks/*".to_string(), "/api/health".to_string()];
        let domains = vec!["app.ramp.global".to_string()];

        // Safe GET always allowed even with cross-site Origin
        assert!(
            check_csrf_request(
                "GET",
                "/api/items",
                &[("Origin".to_string(), "https://evil.example".to_string())],
                &domains,
                &sec
            )
            .is_ok()
        );

        // Exempt path (prefix wildcard & exact)
        assert!(
            check_csrf_request(
                "POST",
                "/api/webhooks/stripe",
                &[("Origin".to_string(), "https://stripe.com".to_string())],
                &domains,
                &sec
            )
            .is_ok()
        );
        assert!(
            check_csrf_request(
                "POST",
                "/api/health",
                &[("Origin".to_string(), "https://evil.example".to_string())],
                &domains,
                &sec
            )
            .is_ok()
        );

        // Stateless Bearer without Cookie is exempt
        assert!(
            check_csrf_request(
                "DELETE",
                "/api/items/1",
                &[
                    ("Authorization".to_string(), "Bearer tok_123".to_string()),
                    ("Origin".to_string(), "https://evil.example".to_string()),
                ],
                &domains,
                &sec
            )
            .is_ok()
        );

        // Bearer WITH Cookie is NOT exempt
        assert!(
            check_csrf_request(
                "POST",
                "/api/items",
                &[
                    ("Authorization".to_string(), "Bearer tok_123".to_string()),
                    ("Cookie".to_string(), "sid=abc".to_string()),
                    ("Origin".to_string(), "https://evil.example".to_string()),
                ],
                &domains,
                &sec
            )
            .is_err()
        );

        // Sec-Fetch-Site: cross-site rejected even with matching Origin
        assert!(
            check_csrf_request(
                "POST",
                "/api/items",
                &[
                    ("Sec-Fetch-Site".to_string(), "cross-site".to_string()),
                    ("Origin".to_string(), "https://app.ramp.global".to_string()),
                ],
                &domains,
                &sec
            )
            .is_err()
        );

        // Valid exact Origin & wildcard subdomain Origin
        assert!(
            check_csrf_request(
                "POST",
                "/api/items",
                &[("Origin".to_string(), "https://app.ramp.global".to_string())],
                &domains,
                &sec
            )
            .is_ok()
        );
        assert!(
            check_csrf_request(
                "PATCH",
                "/api/items/1",
                &[("Origin".to_string(), "https://studio.ramp.global".to_string())],
                &domains,
                &sec
            )
            .is_ok()
        );

        // Mismatched / lookalike / null Origin rejected
        assert!(
            check_csrf_request(
                "POST",
                "/api/items",
                &[("Origin".to_string(), "https://evil-ramp.global".to_string())],
                &domains,
                &sec
            )
            .is_err()
        );
        assert!(
            check_csrf_request(
                "POST",
                "/api/items",
                &[("Origin".to_string(), "null".to_string())],
                &domains,
                &sec
            )
            .is_err()
        );

        // Referer fallback allow & reject
        assert!(
            check_csrf_request(
                "PUT",
                "/api/items/1",
                &[(
                    "Referer".to_string(),
                    "https://app.ramp.global/settings?tab=1".to_string()
                )],
                &domains,
                &sec
            )
            .is_ok()
        );
        assert!(
            check_csrf_request(
                "PUT",
                "/api/items/1",
                &[("Referer".to_string(), "https://attacker.example/form".to_string())],
                &domains,
                &sec
            )
            .is_err()
        );
    }

    #[test]
    fn proxies_http_strips_fingerprint_headers_and_applies_security_always() {
        rt::block_on(async {
            let upstream = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = upstream.local_addr().unwrap();

            let up_task = rt::spawn(async move {
                let (mut sock, _) = upstream.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(req.contains("X-Forwarded-For: 203.0.113.10"));
                assert!(req.contains("X-Forwarded-Proto: https"));
                assert!(req.contains("X-Real-IP: 203.0.113.10"));
                let body = "hello-from-atlas";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Server: nginx/1.27.0\r\n\
                     X-Powered-By: Express\r\n\
                     Via: 1.1 varnish\r\n\
                     X-Generator: WordPress 6.6\r\n\
                     X-AspNet-Version: 4.0\r\n\
                     X-Content-Type-Options: insecure\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.security.csrf_protection = true;
            cfg.ingress.routes.push(IngressRoute {
                host: "atlas.local".to_string(),
                upstream: Some(format!("http://{}", up_addr)),
                rate_limit_rps: Some(2),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let t1 = Arc::clone(&table);
            let c1 = Arc::clone(&chall);
            let srv = rt::spawn(async move {
                for _ in 0..4 {
                    let (sock, _) = proxy.accept().await.unwrap();
                    handle_http_connection(
                        ConnStream::Tcp(sock),
                        "203.0.113.10".to_string(),
                        true,
                        Arc::clone(&t1),
                        Arc::clone(&c1),
                        ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                    )
                    .await;
                }
            });

            // 1. Proxied 200 strips fingerprinting headers, deduplicates X-Content-Type-Options, emits HSTS preload
            let mut client1 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client1
                .write_all(b"GET /status HTTP/1.1\r\nHost: atlas.local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let resp1 = read_all_response(&mut client1).await;
            let r1 = String::from_utf8_lossy(&resp1);
            assert!(r1.starts_with("HTTP/1.1 200 OK"), "got: {}", r1);
            assert!(r1.contains("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"));
            assert!(r1.contains("X-Content-Type-Options: nosniff"));
            assert_eq!(r1.matches("X-Content-Type-Options:").count(), 1);
            assert!(!r1.to_ascii_lowercase().contains("\r\nserver:"));
            assert!(!r1.to_ascii_lowercase().contains("x-powered-by:"));
            assert!(!r1.to_ascii_lowercase().contains("via:"));
            assert!(!r1.to_ascii_lowercase().contains("x-generator:"));
            assert!(!r1.to_ascii_lowercase().contains("x-aspnet-version:"));
            assert!(r1.ends_with("hello-from-atlas"));

            // 2. CSRF failure returns 403 WITH security headers and NO Server header
            let mut client2 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client2
                .write_all(b"POST /mutate HTTP/1.1\r\nHost: atlas.local\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let resp2 = read_all_response(&mut client2).await;
            let r2 = String::from_utf8_lossy(&resp2);
            assert!(r2.starts_with("HTTP/1.1 403 Forbidden"), "got: {}", r2);
            assert!(r2.contains("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"));
            assert!(r2.contains("X-Content-Type-Options: nosniff"));
            assert!(!r2.to_ascii_lowercase().contains("\r\nserver:"));

            // 3. Unmatched route returns 404 WITH security headers and NO Server header
            let mut client3 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client3
                .write_all(b"GET / HTTP/1.1\r\nHost: unknown.local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let resp3 = read_all_response(&mut client3).await;
            let r3 = String::from_utf8_lossy(&resp3);
            assert!(r3.starts_with("HTTP/1.1 404 Not Found"), "got: {}", r3);
            assert!(r3.contains("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"));
            assert!(r3.contains("X-Content-Type-Options: nosniff"));
            assert!(!r3.to_ascii_lowercase().contains("\r\nserver:"));

            // 4. Rate limit returns 429 WITH security headers
            let mut client4 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client4
                .write_all(b"GET /status HTTP/1.1\r\nHost: atlas.local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let resp4 = read_all_response(&mut client4).await;
            let r4 = String::from_utf8_lossy(&resp4);
            assert!(r4.starts_with("HTTP/1.1 429"), "got: {}", r4);
            assert!(r4.contains("X-Content-Type-Options: nosniff"));

            up_task.await.unwrap();
            srv.await.unwrap();
        });
    }

    #[test]
    fn streams_large_upstream_response_over_128kib_without_corruption() {
        rt::block_on(async {
            let payload: Vec<u8> = (0..(192 * 1024)).map(|i| (i * 31 % 251) as u8).collect();
            let expected = payload.clone();

            let upstream = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = upstream.local_addr().unwrap();

            let up_task = rt::spawn(async move {
                let (mut sock, _) = upstream.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await.unwrap();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nServer: leaky\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                sock.write_all(hdr.as_bytes()).await.unwrap();
                for chunk in payload.chunks(16 * 1024) {
                    sock.write_all(chunk).await.unwrap();
                }
                let _ = sock.flush().await;
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "stream.local".to_string(),
                upstream: Some(format!("http://{}", up_addr)),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = proxy.accept().await.unwrap();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /big.bin HTTP/1.1\r\nHost: stream.local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw = read_all_response(&mut client).await;
            let hdr_end = find_header_end(&raw).unwrap();
            let head = String::from_utf8_lossy(&raw[..hdr_end]);
            let body = &raw[hdr_end + 4..];

            assert!(head.starts_with("HTTP/1.1 200 OK"));
            assert!(!head.to_ascii_lowercase().contains("\r\nserver:"));
            assert_eq!(body.len(), expected.len());
            assert_eq!(body, expected.as_slice());

            up_task.await.unwrap();
            srv.await.unwrap();
        });
    }

    #[test]
    fn streams_large_chunked_upstream_response_without_corruption() {
        rt::block_on(async {
            let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i * 17 % 241) as u8).collect();
            let expected = payload.clone();

            let upstream = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = upstream.local_addr().unwrap();

            let up_task = rt::spawn(async move {
                let (mut sock, _) = upstream.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await.unwrap();
                let hdr = "HTTP/1.1 200 OK\r\nServer: leaky-chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                sock.write_all(hdr.as_bytes()).await.unwrap();
                for chunk in payload.chunks(12 * 1024) {
                    let prefix = format!("{:x}\r\n", chunk.len());
                    sock.write_all(prefix.as_bytes()).await.unwrap();
                    sock.write_all(chunk).await.unwrap();
                    sock.write_all(b"\r\n").await.unwrap();
                }
                sock.write_all(b"0\r\n\r\n").await.unwrap();
                let _ = sock.flush().await;
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "chunked.local".to_string(),
                upstream: Some(format!("http://{}", up_addr)),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = proxy.accept().await.unwrap();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /stream HTTP/1.1\r\nHost: chunked.local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw = read_all_response(&mut client).await;
            let hdr_end = find_header_end(&raw).unwrap();
            let head = String::from_utf8_lossy(&raw[..hdr_end]);
            let decoded = decode_chunked(&raw[hdr_end + 4..]);

            assert!(head.starts_with("HTTP/1.1 200 OK"));
            assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"));
            assert!(!head.to_ascii_lowercase().contains("\r\nserver:"));
            assert_eq!(decoded.len(), expected.len());
            assert_eq!(decoded, expected.as_slice());

            up_task.await.unwrap();
            srv.await.unwrap();
        });
    }

    #[test]
    fn static_route_streams_416_with_security_headers_and_no_server_leak() {
        rt::block_on(async {
            let root = temp_dir("static-416");
            fs::write(root.join("file.txt"), b"hello-world").unwrap();

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "static.local".to_string(),
                static_root: Some(root.to_string_lossy().into_owned()),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = proxy.accept().await.unwrap();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /file.txt HTTP/1.1\r\nHost: static.local\r\nRange: bytes=999-\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw = read_all_response(&mut client).await;
            let text = String::from_utf8_lossy(&raw);
            assert!(text.starts_with("HTTP/1.1 416 Range Not Satisfiable"), "got: {}", text);
            assert!(text.contains("Content-Range: bytes */11"));
            assert!(text.contains("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"));
            assert!(text.contains("X-Content-Type-Options: nosniff"));
            assert!(!text.to_ascii_lowercase().contains("\r\nserver:"));

            srv.await.unwrap();
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn tunnels_websocket_upgrade_bidirectionally() {
        rt::block_on(async {
            let ws_up = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let ws_addr = ws_up.local_addr().unwrap();

            let up_task = rt::spawn(async move {
                let (mut sock, _) = ws_up.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.to_ascii_lowercase().contains("upgrade: websocket"));
                sock.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await
                .unwrap();
                let m = sock.read(&mut buf).await.unwrap();
                sock.write_all(&buf[..m]).await.unwrap();
                let _ = sock.try_clone_std().unwrap().shutdown(Shutdown::Write);
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "ws.local".to_string(),
                upstream: Some(format!("http://{}", ws_addr)),
                websocket: true,
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = proxy.accept().await.unwrap();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    false,
                    table,
                    chall,
                    ProxyConfig {
                        redirect_http_to_https: false,
                        hsts_max_age: 0,
                        hot_cache: Arc::new(HotFileCache::default()),
                        ..ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()))
                    },
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(
                    b"GET /socket HTTP/1.1\r\nHost: ws.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                )
                .await
                .unwrap();

            let mut hdr = vec![0u8; 256];
            let mut got = Vec::new();
            loop {
                let n = client.read(&mut hdr).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&hdr[..n]);
                if find_header_end(&got).is_some() {
                    break;
                }
            }
            assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 101"));

            client.write_all(b"ping-frame").await.unwrap();
            let mut echo = vec![0u8; 10];
            client.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"ping-frame");
            let _ = client.try_clone_std().unwrap().shutdown(Shutdown::Write);

            up_task.await.unwrap();
            srv.await.unwrap();
        });
    }

    #[test]
    fn proxies_https_upstream_with_insecure_skip_verify() {
        use webergency_stack_core::net::tls::{TlsAcceptor, TlsServerConfig};
        use webergency_stack_core::security::crypto::p256::P256Keypair;
        use webergency_stack_core::security::crypto::x509::generate_self_signed_p256_cert;

        rt::block_on(async {
            let kp = P256Keypair::generate().unwrap();
            let (cert_der, _) = generate_self_signed_p256_cert("127.0.0.1", &["localhost"], &kp);
            let acceptor = TlsAcceptor::new(TlsServerConfig::new(vec![cert_der], kp));

            let tls_up = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = tls_up.local_addr().unwrap();

            let up_task = rt::spawn(async move {
                let (sock, _) = tls_up.accept().await.unwrap();
                let mut tls = acceptor.accept(sock).await.unwrap();
                let mut buf = [0u8; 1024];
                let n = tls.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("GET /api/health HTTP/1.1"));
                let body = "atlas-l7-tls-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                tls.write_all(resp.as_bytes()).await.unwrap();
                let _ = tls.flush().await;
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "atlas-l7.local".to_string(),
                upstream: Some(format!("https://{}", up_addr)),
                tls_insecure_skip_verify: true,
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = proxy.accept().await.unwrap();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig {
                        redirect_http_to_https: false,
                        hsts_max_age: 0,
                        hot_cache: Arc::new(HotFileCache::default()),
                        ..ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()))
                    },
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /api/health HTTP/1.1\r\nHost: atlas-l7.local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let got = read_all_response(&mut client).await;
            let text = String::from_utf8_lossy(&got);
            assert!(text.starts_with("HTTP/1.1 200 OK"), "got: {}", text);
            assert!(text.ends_with("atlas-l7-tls-ok"), "got: {}", text);

            up_task.await.unwrap();
            srv.await.unwrap();
        });
    }

    #[test]
    fn compresses_proxied_json_and_leaves_sse_binary_and_chunked_streaming() {
        use webergency_stack_core::codec::compress::brotli::brotli_decompress;
        use webergency_stack_core::codec::compress::deflate::gzip_decompress;
        use webergency_stack_core::codec::compress::zstd::zstd_decompress;

        rt::block_on(async {
            let json_body = format!("{{\"items\":[{}]}}", "\"payload-entry\",".repeat(120));
            let sse_body = format!("data: {}\n\n", "event-payload-".repeat(120));
            let bin_body = vec![b'B'; 2048];
            let chunked_body = format!("{{\"stream\":\"{}\"}}", "chunk-".repeat(300));

            let upstream = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = upstream.local_addr().unwrap();

            let j_clone = json_body.clone();
            let s_clone = sse_body.clone();
            let b_clone = bin_body.clone();
            let c_clone = chunked_body.clone();
            let up_task = rt::spawn(async move {
                for _ in 0..6 {
                    let (mut sock, _) = upstream.accept().await.unwrap();
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /api/data ") {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nETag: \"abc123\"\r\nVary: Origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            j_clone.len(),
                            j_clone
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    } else if req.starts_with("GET /events ") {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            s_clone.len(),
                            s_clone
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    } else if req.starts_with("GET /blob.bin ") {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b_clone.len()
                        );
                        sock.write_all(hdr.as_bytes()).await.unwrap();
                        sock.write_all(&b_clone).await.unwrap();
                    } else {
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                        let chunk = format!("{:x}\r\n{}\r\n0\r\n\r\n", c_clone.len(), c_clone);
                        sock.write_all(hdr.as_bytes()).await.unwrap();
                        sock.write_all(chunk.as_bytes()).await.unwrap();
                    }
                    let _ = sock.flush().await;
                }
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "api.local".to_string(),
                upstream: Some(format!("http://{}", up_addr)),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();
            let hot_cache = Arc::new(HotFileCache::default());

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                for _ in 0..6 {
                    let (sock, _) = proxy.accept().await.unwrap();
                    handle_http_connection(
                        ConnStream::Tcp(sock),
                        "127.0.0.1".to_string(),
                        true,
                        Arc::clone(&table),
                        Arc::clone(&chall),
                        ProxyConfig::test_with_cache(Arc::clone(&hot_cache)),
                    )
                    .await;
                }
            });

            // 1. Proxied JSON compressed with zstd, Content-Length updated, Vary appended, ETag scoped
            let mut c1 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c1.write_all(b"GET /api/data HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: gzip, zstd\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw1 = read_all_response(&mut c1).await;
            let end1 = find_header_end(&raw1).unwrap();
            let head1 = String::from_utf8_lossy(&raw1[..end1]);
            let body1 = &raw1[end1 + 4..];
            assert!(head1.contains("Content-Encoding: zstd"), "got: {}", head1);
            assert!(head1.contains(&format!("Content-Length: {}", body1.len())));
            assert!(head1.contains("Vary: Origin, Accept-Encoding"), "got: {}", head1);
            assert!(head1.contains("ETag: \"abc123-zst\""), "got: {}", head1);
            assert!(body1.len() < json_body.len());
            assert_eq!(zstd_decompress(body1).unwrap(), json_body.as_bytes());

            // 2. Proxied JSON compressed with br (Brotli) when Accept-Encoding: br, gzip
            let mut c2b = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c2b.write_all(b"GET /api/data HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: br, gzip\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw2b = read_all_response(&mut c2b).await;
            let end2b = find_header_end(&raw2b).unwrap();
            let head2b = String::from_utf8_lossy(&raw2b[..end2b]);
            let body2b = &raw2b[end2b + 4..];
            assert!(head2b.contains("Content-Encoding: br"), "got: {}", head2b);
            assert!(head2b.contains(&format!("Content-Length: {}", body2b.len())));
            assert!(head2b.contains("Vary: Origin, Accept-Encoding"), "got: {}", head2b);
            assert!(head2b.contains("ETag: \"abc123-br\""), "got: {}", head2b);
            assert!(body2b.len() < json_body.len());
            assert_eq!(brotli_decompress(body2b).unwrap(), json_body.as_bytes());

            // 3. Proxied JSON compressed with gzip when zstd;q=0, br;q=0
            let mut c2 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c2.write_all(b"GET /api/data HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd;q=0, br;q=0, gzip\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw2 = read_all_response(&mut c2).await;
            let end2 = find_header_end(&raw2).unwrap();
            let head2 = String::from_utf8_lossy(&raw2[..end2]);
            let body2 = &raw2[end2 + 4..];
            assert!(head2.contains("Content-Encoding: gzip"), "got: {}", head2);
            assert!(head2.contains(&format!("Content-Length: {}", body2.len())));
            assert!(head2.contains("ETag: \"abc123-gz\""), "got: {}", head2);
            assert_eq!(gzip_decompress(body2).unwrap(), json_body.as_bytes());

            // 3. SSE text/event-stream left uncompressed
            let mut c3 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c3.write_all(b"GET /events HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd, gzip\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw3 = read_all_response(&mut c3).await;
            let end3 = find_header_end(&raw3).unwrap();
            let head3 = String::from_utf8_lossy(&raw3[..end3]);
            assert!(!head3.to_ascii_lowercase().contains("content-encoding:"));
            assert_eq!(&raw3[end3 + 4..], sse_body.as_bytes());

            // 4. Binary octet-stream left uncompressed
            let mut c4 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c4.write_all(b"GET /blob.bin HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd, gzip\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw4 = read_all_response(&mut c4).await;
            let end4 = find_header_end(&raw4).unwrap();
            let head4 = String::from_utf8_lossy(&raw4[..end4]);
            assert!(!head4.to_ascii_lowercase().contains("content-encoding:"));
            assert_eq!(&raw4[end4 + 4..], bin_body.as_slice());

            // 5. Chunked JSON left streaming untouched
            let mut c5 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c5.write_all(b"GET /chunked HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd, gzip\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let raw5 = read_all_response(&mut c5).await;
            let end5 = find_header_end(&raw5).unwrap();
            let head5 = String::from_utf8_lossy(&raw5[..end5]);
            assert!(!head5.to_ascii_lowercase().contains("content-encoding:"));
            assert!(head5.to_ascii_lowercase().contains("transfer-encoding: chunked"));
            assert_eq!(decode_chunked(&raw5[end5 + 4..]), chunked_body.as_bytes());

            up_task.await.unwrap();
            srv.await.unwrap();
        });
    }

    #[test]
    fn http11_keep_alive_serves_multiple_static_and_proxied_requests_then_closes() {
        async fn read_one_http_response(
            sock: &mut AsyncTcpStream,
            buf: &mut Vec<u8>,
        ) -> (String, Vec<u8>) {
            let mut tmp = [0u8; 4096];
            let hdr_end = loop {
                if let Some(p) = find_header_end(buf) {
                    break p;
                }
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF waiting for HTTP response headers");
                buf.extend_from_slice(&tmp[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
            buf.drain(..hdr_end + 4);
            let cl = head
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < cl {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP response body");
                buf.extend_from_slice(&tmp[..n]);
            }
            let body: Vec<u8> = buf.drain(..cl).collect();
            (head, body)
        }

        rt::block_on(async {
            let root = temp_dir("keep-alive");
            fs::write(root.join("hello.txt"), b"static-keepalive-ok").unwrap();

            let upstream = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = upstream.local_addr().unwrap();
            let up_task = rt::spawn(async move {
                for i in 1..=3usize {
                    let (mut sock, _) = upstream.accept().await.unwrap();
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await.unwrap();
                    let body = format!("proxied-{}", i);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            });

            let mut cfg = AetherConfig::default();
            cfg.ingress.routes.push(IngressRoute {
                host: "static-ka.local".to_string(),
                static_root: Some(root.to_string_lossy().into_owned()),
                ..IngressRoute::default()
            });
            cfg.ingress.routes.push(IngressRoute {
                host: "proxy-ka.local".to_string(),
                upstream: Some(format!("http://{}", up_addr)),
                ..IngressRoute::default()
            });
            let table = IngressCoordinator::for_test(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                let (sock, _) = proxy.accept().await.unwrap();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    true,
                    table,
                    chall,
                    ProxyConfig::test_with_cache(Arc::new(HotFileCache::default())),
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            let mut buf = Vec::new();

            // Req 1: static
            client
                .write_all(b"GET /hello.txt HTTP/1.1\r\nHost: static-ka.local\r\n\r\n")
                .await
                .unwrap();
            let (h1, b1) = read_one_http_response(&mut client, &mut buf).await;
            assert!(h1.starts_with("HTTP/1.1 200 OK"), "{}", h1);
            assert!(h1.contains("Keep-Alive: timeout=60, max=999"), "{}", h1);
            assert_eq!(b1, b"static-keepalive-ok");

            // Req 2: proxied #1
            client
                .write_all(b"GET /a HTTP/1.1\r\nHost: proxy-ka.local\r\n\r\n")
                .await
                .unwrap();
            let (h2, b2) = read_one_http_response(&mut client, &mut buf).await;
            assert!(h2.contains("Keep-Alive: timeout=60, max=998"), "{}", h2);
            assert_eq!(b2, b"proxied-1");

            // Req 3: static
            client
                .write_all(b"GET /hello.txt HTTP/1.1\r\nHost: static-ka.local\r\n\r\n")
                .await
                .unwrap();
            let (h3, b3) = read_one_http_response(&mut client, &mut buf).await;
            assert!(h3.contains("Keep-Alive: timeout=60, max=997"), "{}", h3);
            assert_eq!(b3, b"static-keepalive-ok");

            // Req 4: proxied #2
            client
                .write_all(b"GET /b HTTP/1.1\r\nHost: proxy-ka.local\r\n\r\n")
                .await
                .unwrap();
            let (h4, b4) = read_one_http_response(&mut client, &mut buf).await;
            assert!(h4.contains("Keep-Alive: timeout=60, max=996"), "{}", h4);
            assert_eq!(b4, b"proxied-2");

            // Req 5: proxied #3 with Connection: close
            client
                .write_all(b"GET /c HTTP/1.1\r\nHost: proxy-ka.local\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let (h5, b5) = read_one_http_response(&mut client, &mut buf).await;
            assert!(h5.contains("Connection: close"), "{}", h5);
            assert!(!h5.contains("Keep-Alive:"), "{}", h5);
            assert_eq!(b5, b"proxied-3");

            // Connection must be closed after Connection: close response.
            let mut eof_buf = [0u8; 16];
            let n = client.read(&mut eof_buf).await.unwrap();
            assert_eq!(n, 0, "expected clean EOF after Connection: close");

            up_task.await.unwrap();
            srv.await.unwrap();
            let _ = fs::remove_dir_all(&root);
        });
    }

    #[test]
    fn handle_http_connection_sends_tls_close_notify_on_connection_close() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        use webergency_stack_core::net::tls::{TlsAcceptor, TlsServerConfig};
        use webergency_stack_core::security::crypto::p256::P256Keypair;
        use webergency_stack_core::security::crypto::x509::generate_self_signed_p256_cert;

        let kp = P256Keypair::generate().unwrap();
        let (cert_der, _) =
            generate_self_signed_p256_cert("localhost", &["localhost", "127.0.0.1"], &kp);
        let mut tls_cfg = TlsServerConfig::new(vec![cert_der], kp);
        tls_cfg.allow_tls12 = true;
        let acceptor = Arc::new(TlsAcceptor::new(tls_cfg));

        let root = temp_dir("tls-close-notify");
        fs::write(root.join("index.html"), b"tls-close-notify-ok").unwrap();
        let mut cfg = AetherConfig::default();
        cfg.ingress.routes.push(IngressRoute {
            host: "localhost".to_string(),
            static_root: Some(root.to_string_lossy().into_owned()),
            ..IngressRoute::default()
        });
        let table = IngressCoordinator::for_test(RouteTable::build(
            &cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        let chall = crate::acme::new_challenge_store();
        let hot_cache = Arc::new(HotFileCache::default());

        let has_openssl = Command::new("openssl")
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let expected_conns = if has_openssl { 3 } else { 1 };

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let srv_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let async_listener = AsyncTcpListener::from_std(listener).unwrap();
                for _ in 0..expected_conns {
                    let (sock, _) = rt::timeout(Duration::from_secs(10), async_listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                    let tls_stream = acceptor.accept(sock).await.unwrap();
                    handle_http_connection(
                        ConnStream::Tls(tls_stream),
                        "127.0.0.1".to_string(),
                        true,
                        Arc::clone(&table),
                        Arc::clone(&chall),
                        ProxyConfig::test_with_cache(Arc::clone(&hot_cache)),
                    )
                    .await;
                }
            });
        });

        // 1. Native AsyncTlsStream client sees clean EOF (close_notify) on TLS 1.3.
        rt::block_on(async {
            let tcp = AsyncTcpStream::connect(addr).await.unwrap();
            let client_cfg = TlsClientConfig {
                verify_certificate: false,
                ..TlsClientConfig::default()
            };
            let mut tls = AsyncTlsStream::connect(tcp, "localhost", &client_cfg)
                .await
                .unwrap();
            tls.write_all(
                b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(e) => panic!("expected clean TLS close_notify EOF, got error: {}", e),
                }
            }
            let text = String::from_utf8_lossy(&received);
            assert!(text.contains("200 OK"), "unexpected response: {}", text);
            assert!(text.contains("Connection: close"), "unexpected response: {}", text);
            assert!(text.ends_with("tls-close-notify-ok"), "unexpected body: {}", text);
        });

        // 2. OpenSSL s_client WITHOUT -ignore_unexpected_eof passes cleanly on TLS 1.3 and TLS 1.2.
        if has_openssl {
            for proto in ["-tls1_3", "-tls1_2"] {
                let mut child = Command::new("openssl")
                    .args([
                        "s_client",
                        "-connect",
                        &addr.to_string(),
                        "-servername",
                        "localhost",
                        proto,
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                {
                    let stdin = child.stdin.as_mut().unwrap();
                    stdin
                        .write_all(
                            b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    stdin.flush().unwrap();
                }
                // Wait briefly so post-handshake tickets/alerts arrive before stdin closes.
                std::thread::sleep(Duration::from_millis(200));
                drop(child.stdin.take());
                let out = child.wait_with_output().unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    stdout.contains("tls-close-notify-ok"),
                    "openssl {} missing body:\nstdout:\n{}\nstderr:\n{}",
                    proto,
                    stdout,
                    stderr
                );
                assert!(
                    !stderr.to_ascii_lowercase().contains("unexpected eof while reading"),
                    "openssl {} saw unexpected EOF (missing close_notify):\n{}",
                    proto,
                    stderr
                );
                assert!(
                    out.status.success(),
                    "openssl {} exited non-zero ({:?}):\nstderr:\n{}",
                    proto,
                    out.status,
                    stderr
                );
            }
        }

        srv_thread.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn holds_request_during_startup_and_wakes_immediately_on_ready_ipc() {
        let up_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_probe.local_addr().unwrap();
        drop(up_probe);

        let coord = IngressCoordinator::for_test(RouteTable::build(
            &AetherConfig::default(),
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord.apply_service_state(
            "boot-api".to_string(),
            &["boot.local".to_string()],
            IngressServiceState::Starting,
            vec![],
        );

        let coord_req = Arc::clone(&coord);
        let chall = crate::acme::new_challenge_store();
        let pcfg = ProxyConfig {
            redirect_http_to_https: false,
            hsts_max_age: 0,
            hot_cache: Arc::new(HotFileCache::default()),
            upstream_connect_timeout_ms: 200,
            upstream_retry_attempts: 0,
            upstream_retry_backoff_ms: 200,
            upstream_hold_timeout_secs: 5,
            upstream_max_held_requests: 16,
        };

        let start = Instant::now();
        let req_handle = std::thread::spawn(move || {
            rt::block_on(async move {
                process_request(
                    IncomingRequest {
                        method: "GET".to_string(),
                        target: "/hello".to_string(),
                        host: "boot.local".to_string(),
                        headers: vec![],
                        body: vec![],
                    },
                    "127.0.0.1",
                    true,
                    &coord_req,
                    &chall,
                    &pcfg,
                    false,
                    None,
                )
                .await
            })
        });

        for _ in 0..50 {
            if coord.runtime_stats().held_requests >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(coord.runtime_stats().held_requests, 1);

        let up_std = std::net::TcpListener::bind(up_addr).unwrap();
        up_std.set_nonblocking(true).unwrap();
        let up_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let l = AsyncTcpListener::from_std(up_std).unwrap();
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await.unwrap();
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nboot-ready",
                )
                .await
                .unwrap();
                let _ = s.flush().await;
            });
        });

        let woken = coord.apply_service_state(
            "boot-api".to_string(),
            &["boot.local".to_string()],
            IngressServiceState::Ready,
            vec![format!("http://{}", up_addr)],
        );
        assert!(woken >= 1);

        let outcome = req_handle.join().unwrap();
        let elapsed = start.elapsed();
        up_thread.join().unwrap();

        match outcome {
            ProcessOutcome::Response(resp) => {
                assert_eq!(resp.status, 200);
                match resp.body {
                    ResponseBody::Bytes(b) => assert_eq!(b, b"boot-ready"),
                    ResponseBody::UpstreamFixed { mut upstream, mut leftover, remaining, .. } => {
                        let rem = remaining as usize;
                        let mut buf = [0u8; 64];
                        while leftover.len() < rem {
                            let n = rt::block_on(upstream.read(&mut buf)).unwrap();
                            if n == 0 { break; }
                            leftover.extend_from_slice(&buf[..n]);
                        }
                        assert_eq!(&leftover[..rem], b"boot-ready");
                    }
                    _ => panic!("unexpected body variant"),
                }
            }
            _ => panic!("expected Response"),
        }
        assert!(
            elapsed < Duration::from_millis(1500),
            "held request should wake immediately on Ready, took {:?}",
            elapsed
        );
        assert!(coord.runtime_stats().total_held_woken >= 1);
        assert_eq!(coord.runtime_stats().held_requests, 0);
    }

    #[test]
    fn fails_over_to_healthy_replica_and_marks_dead_replica_degraded() {
        let dead_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_probe.local_addr().unwrap();
        drop(dead_probe);

        let healthy_std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let healthy_addr = healthy_std.local_addr().unwrap();
        healthy_std.set_nonblocking(true).unwrap();

        let up_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let l = AsyncTcpListener::from_std(healthy_std).unwrap();
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await.unwrap();
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nreplica-2",
                )
                .await
                .unwrap();
                let _ = s.flush().await;
            });
        });

        let coord = IngressCoordinator::for_test(RouteTable::build(
            &AetherConfig::default(),
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord.apply_service_state(
            "ha-api".to_string(),
            &["ha.local".to_string()],
            IngressServiceState::Starting,
            vec![
                format!("http://{}", dead_addr),
                format!("http://{}", healthy_addr),
            ],
        );

        let chall = crate::acme::new_challenge_store();
        let pcfg = ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()));
        let outcome = rt::block_on(async move {
            process_request(
                IncomingRequest {
                    method: "GET".to_string(),
                    target: "/ping".to_string(),
                    host: "ha.local".to_string(),
                    headers: vec![],
                    body: vec![],
                },
                "127.0.0.1",
                true,
                &coord,
                &chall,
                &pcfg,
                false,
                None,
            )
            .await
        });
        up_thread.join().unwrap();

        match outcome {
            ProcessOutcome::Response(resp) => {
                assert_eq!(resp.status, 200);
                match resp.body {
                    ResponseBody::Bytes(b) => assert_eq!(b, b"replica-2"),
                    ResponseBody::UpstreamFixed { mut upstream, mut leftover, remaining, .. } => {
                        let rem = remaining as usize;
                        let mut buf = [0u8; 64];
                        while leftover.len() < rem {
                            let n = rt::block_on(upstream.read(&mut buf)).unwrap();
                            if n == 0 { break; }
                            leftover.extend_from_slice(&buf[..n]);
                        }
                        assert_eq!(&leftover[..rem], b"replica-2");
                    }
                    _ => panic!("expected bytes or upstream body"),
                }
            }
            _ => panic!("expected Response"),
        }
    }

    #[test]
    fn held_request_fails_fast_on_stopped_and_respects_max_held_cap() {
        let coord = IngressCoordinator::for_test(RouteTable::build(
            &AetherConfig::default(),
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord.apply_service_state(
            "stop-api".to_string(),
            &["stop.local".to_string()],
            IngressServiceState::Starting,
            vec![],
        );

        let chall1 = crate::acme::new_challenge_store();
        let chall2 = crate::acme::new_challenge_store();
        let pcfg = ProxyConfig {
            redirect_http_to_https: false,
            hsts_max_age: 0,
            hot_cache: Arc::new(HotFileCache::default()),
            upstream_connect_timeout_ms: 200,
            upstream_retry_attempts: 0,
            upstream_retry_backoff_ms: 200,
            upstream_hold_timeout_secs: 10,
            upstream_max_held_requests: 1,
        };

        let c1 = Arc::clone(&coord);
        let p1 = pcfg.clone();
        let t1 = std::thread::spawn(move || {
            rt::block_on(async move {
                process_request(
                    IncomingRequest {
                        method: "GET".to_string(),
                        target: "/".to_string(),
                        host: "stop.local".to_string(),
                        headers: vec![],
                        body: vec![],
                    },
                    "127.0.0.1",
                    true,
                    &c1,
                    &chall1,
                    &p1,
                    false,
                    None,
                )
                .await
            })
        });

        for _ in 0..50 {
            if coord.runtime_stats().held_requests >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(coord.runtime_stats().held_requests, 1);

        // 2nd request exceeds max_held=1 -> immediate 503 with Retry-After: 1
        let r2 = rt::block_on(process_request(
            IncomingRequest {
                method: "GET".to_string(),
                target: "/".to_string(),
                host: "stop.local".to_string(),
                headers: vec![],
                body: vec![],
            },
            "127.0.0.1",
            true,
            &coord,
            &chall2,
            &pcfg,
            false,
            None,
        ));
        match r2 {
            ProcessOutcome::Response(resp) => {
                assert_eq!(resp.status, 503);
                assert!(resp
                    .headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("retry-after") && v == "1"));
            }
            _ => panic!("expected 503 response"),
        }

        // Now push Stopped -> held 1st request wakes immediately and returns 503.
        let stop_start = Instant::now();
        coord.apply_service_state(
            "stop-api".to_string(),
            &["stop.local".to_string()],
            IngressServiceState::Stopped,
            vec![],
        );
        match t1.join().unwrap() {
            ProcessOutcome::Response(resp) => assert_eq!(resp.status, 503),
            _ => panic!("expected 503 response"),
        }
        assert!(stop_start.elapsed() < Duration::from_millis(1000));
    }

    #[test]
    fn post_is_not_retried_after_write_while_get_is_retried_on_early_reset() {
        let up_post = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let post_addr = up_post.local_addr().unwrap();
        up_post.set_nonblocking(true).unwrap();
        let post_hits = Arc::new(AtomicUsize::new(0));
        let post_hits_srv = Arc::clone(&post_hits);

        let post_srv = std::thread::spawn(move || {
            rt::block_on(async move {
                let l = AsyncTcpListener::from_std(up_post).unwrap();
                let (mut s, _) = l.accept().await.unwrap();
                post_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await.unwrap();
                drop(s);
            });
        });

        let up_get = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let get_addr = up_get.local_addr().unwrap();
        up_get.set_nonblocking(true).unwrap();
        let get_hits = Arc::new(AtomicUsize::new(0));
        let get_hits_srv = Arc::clone(&get_hits);

        let get_srv = std::thread::spawn(move || {
            rt::block_on(async move {
                let l = AsyncTcpListener::from_std(up_get).unwrap();
                let (mut s1, _) = l.accept().await.unwrap();
                get_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = s1.read(&mut buf).await.unwrap();
                drop(s1);
                let (mut s2, _) = l.accept().await.unwrap();
                get_hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = s2.read(&mut buf).await.unwrap();
                s2.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nretried!!",
                )
                .await
                .unwrap();
                let _ = s2.flush().await;
            });
        });

        let mut cfg = AetherConfig::default();
        cfg.ingress.routes.push(IngressRoute {
            host: "post.local".to_string(),
            upstream: Some(format!("http://{}", post_addr)),
            ..IngressRoute::default()
        });
        cfg.ingress.routes.push(IngressRoute {
            host: "get.local".to_string(),
            upstream: Some(format!("http://{}", get_addr)),
            ..IngressRoute::default()
        });
        let coord = IngressCoordinator::for_test(RouteTable::build(
            &cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        let chall = crate::acme::new_challenge_store();
        let pcfg = ProxyConfig {
            redirect_http_to_https: false,
            hsts_max_age: 0,
            hot_cache: Arc::new(HotFileCache::default()),
            upstream_connect_timeout_ms: 500,
            upstream_retry_attempts: 2,
            upstream_retry_backoff_ms: 20,
            upstream_hold_timeout_secs: 0,
            upstream_max_held_requests: 16,
        };

        let r_post = rt::block_on(process_request(
            IncomingRequest {
                method: "POST".to_string(),
                target: "/charge".to_string(),
                host: "post.local".to_string(),
                headers: vec![],
                body: b"{}".to_vec(),
            },
            "127.0.0.1",
            true,
            &coord,
            &chall,
            &pcfg,
            false,
            None,
        ));
        match r_post {
            ProcessOutcome::Response(resp) => assert_eq!(resp.status, 502),
            _ => panic!("expected 502 for POST early close"),
        }
        post_srv.join().unwrap();
        assert_eq!(post_hits.load(Ordering::SeqCst), 1, "POST must not retry after write");

        let r_get = rt::block_on(process_request(
            IncomingRequest {
                method: "GET".to_string(),
                target: "/status".to_string(),
                host: "get.local".to_string(),
                headers: vec![],
                body: vec![],
            },
            "127.0.0.1",
            true,
            &coord,
            &chall,
            &pcfg,
            false,
            None,
        ));
        match r_get {
            ProcessOutcome::Response(resp) => assert_eq!(resp.status, 200),
            _ => panic!("expected 200 for retried GET"),
        }
        get_srv.join().unwrap();
        assert_eq!(get_hits.load(Ordering::SeqCst), 2, "GET must retry on early close");
    }

    #[test]
    fn non_starting_empty_upstream_fails_fast_and_cold_start_applies_route_policy_and_cancel() {
        use std::sync::atomic::AtomicBool;

        // 1. Route with empty upstreams and NOT in Starting state fails immediately with 502.
        let mut empty_cfg = AetherConfig::default();
        empty_cfg.ingress.routes.push(IngressRoute {
            host: "noups.local".to_string(),
            upstream: None,
            static_root: None,
            ..IngressRoute::default()
        });
        let coord1 = IngressCoordinator::for_test(RouteTable::build(
            &empty_cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        let pcfg_hold = ProxyConfig {
            redirect_http_to_https: false,
            hsts_max_age: 0,
            hot_cache: Arc::new(HotFileCache::default()),
            upstream_connect_timeout_ms: 200,
            upstream_retry_attempts: 3,
            upstream_retry_backoff_ms: 50,
            upstream_hold_timeout_secs: 10,
            upstream_max_held_requests: 16,
        };
        let t0 = Instant::now();
        let r_noups = rt::block_on(process_request(
            IncomingRequest {
                method: "GET".to_string(),
                target: "/".to_string(),
                host: "noups.local".to_string(),
                headers: vec![],
                body: vec![],
            },
            "127.0.0.1",
            true,
            &coord1,
            &crate::acme::new_challenge_store(),
            &pcfg_hold,
            false,
            None,
        ));
        match r_noups {
            ProcessOutcome::Response(resp) => assert_eq!(resp.status, 502),
            _ => panic!("expected 502"),
        }
        assert!(t0.elapsed() < Duration::from_millis(500), "must not stall 10s");

        // 2. Cold-start Starting request enforces max_body_bytes + serves newly loaded static route once Ready.
        let root = temp_dir("cold-static");
        fs::write(root.join("index.html"), b"cold-static-ok").unwrap();
        let coord2 = IngressCoordinator::for_test(RouteTable::build(
            &AetherConfig::default(),
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord2.apply_service_state(
            "cold-site".to_string(),
            &["cold.local".to_string()],
            IngressServiceState::Starting,
            vec![],
        );
        let c2 = Arc::clone(&coord2);
        let p2 = pcfg_hold.clone();
        let req_static = std::thread::spawn(move || {
            rt::block_on(process_request(
                IncomingRequest {
                    method: "GET".to_string(),
                    target: "/index.html".to_string(),
                    host: "cold.local".to_string(),
                    headers: vec![],
                    body: vec![],
                },
                "127.0.0.1",
                true,
                &c2,
                &crate::acme::new_challenge_store(),
                &p2,
                false,
                None,
            ))
        });
        for _ in 0..50 {
            if coord2.runtime_stats().held_requests >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut ready_cfg = AetherConfig::default();
        ready_cfg.ingress.routes.push(IngressRoute {
            host: "cold.local".to_string(),
            static_root: Some(root.to_string_lossy().into_owned()),
            max_body_bytes: Some(4),
            ..IngressRoute::default()
        });
        let new_tbl = Arc::new(RouteTable::build(
            &ready_cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord2.replace_routes(new_tbl);
        match req_static.join().unwrap() {
            ProcessOutcome::Response(resp) => {
                assert_eq!(resp.status, 200);
                match resp.body {
                    ResponseBody::Cached(b) => assert_eq!(b.as_slice(), b"cold-static-ok"),
                    ResponseBody::FileStream { mut file, offset, length } => {
                        file.seek(SeekFrom::Start(offset)).unwrap();
                        let mut buf = vec![0u8; length as usize];
                        file.read_exact(&mut buf).unwrap();
                        assert_eq!(buf, b"cold-static-ok");
                    }
                    _ => panic!("expected static body"),
                }
            }
            _ => panic!("expected 200 static response"),
        }
        let _ = fs::remove_dir_all(&root);

        // 3. Cancelled HTTP/2 request exits promptly and releases held slot.
        let coord3 = IngressCoordinator::for_test(RouteTable::build(
            &AetherConfig::default(),
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord3.apply_service_state(
            "cancel-api".to_string(),
            &["cancel.local".to_string()],
            IngressServiceState::Starting,
            vec![],
        );
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_chk = Arc::clone(&cancelled);
        let c3 = Arc::clone(&coord3);
        let p3 = pcfg_hold;
        let cancel_handle = std::thread::spawn(move || {
            let chk = move || cancelled_chk.load(Ordering::Acquire);
            rt::block_on(process_request(
                IncomingRequest {
                    method: "GET".to_string(),
                    target: "/slow".to_string(),
                    host: "cancel.local".to_string(),
                    headers: vec![],
                    body: vec![],
                },
                "127.0.0.1",
                true,
                &c3,
                &crate::acme::new_challenge_store(),
                &p3,
                false,
                Some(&chk),
            ))
        });
        for _ in 0..50 {
            if coord3.runtime_stats().held_requests >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let tc = Instant::now();
        cancelled.store(true, Ordering::Release);
        match cancel_handle.join().unwrap() {
            ProcessOutcome::Response(resp) => assert_eq!(resp.status, 499),
            _ => panic!("expected 499 cancelled response"),
        }
        assert!(tc.elapsed() < Duration::from_millis(800));
        assert_eq!(coord3.runtime_stats().held_requests, 0);
    }

    #[test]
    fn upstream_pool_reuses_keepalive_connection_and_discards_stale() {
        let up_std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_std.local_addr().unwrap();
        up_std.set_nonblocking(true).unwrap();

        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_srv = Arc::clone(&accept_count);
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_srv = Arc::clone(&done);

        let srv_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let listener = AsyncTcpListener::from_std(up_std).unwrap();
                let mut conn_num = 0usize;
                while !done_srv.load(Ordering::Acquire) {
                    let Ok(Ok((mut sock, _))) =
                        rt::timeout(Duration::from_millis(100), listener.accept()).await
                    else {
                        continue;
                    };
                    conn_num += 1;
                    accept_count_srv.fetch_add(1, Ordering::AcqRel);
                    let mut req_num = 0usize;
                    let mut buf = vec![0u8; 4096];
                    while !done_srv.load(Ordering::Acquire) {
                        let mut filled = 0usize;
                        let mut closed = false;
                        while !buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                            match rt::timeout(Duration::from_millis(500), sock.read(&mut buf[filled..])).await {
                                Ok(Ok(0)) | Ok(Err(_)) => {
                                    closed = true;
                                    break;
                                }
                                Ok(Ok(n)) => filled += n,
                                Err(_) => {
                                    if done_srv.load(Ordering::Acquire) {
                                        closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if closed {
                            break;
                        }
                        let req_text = String::from_utf8_lossy(&buf[..filled]);
                        assert!(
                            req_text.to_ascii_lowercase().contains("connection: keep-alive"),
                            "expected upstream request to advertise keep-alive, got:\n{}",
                            req_text
                        );
                        req_num += 1;
                        if req_text.starts_with("GET /chunked ") {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n7\r\nchunked\r\n0\r\nX-Trailer: ok\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.flush().await;
                        } else if req_text.starts_with("GET /close-after ") {
                            let body = format!("c{}-r{}", conn_num, req_num);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.flush().await;
                            // Drop socket immediately after response so the pooled socket becomes stale!
                            break;
                        } else {
                            let body = format!("c{}-r{}", conn_num, req_num);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.flush().await;
                        }
                    }
                }
            });
        });

        let upstream_url = format!("http://{}", up_addr);
        let mut cfg = AetherConfig::default();
        cfg.ingress.routes.push(IngressRoute {
            host: "pool.local".to_string(),
            upstream: Some(upstream_url.clone()),
            ..IngressRoute::default()
        });
        let coord = IngressCoordinator::for_test(RouteTable::build(
            &cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        let chall = crate::acme::new_challenge_store();
        let pcfg = ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()));

        let do_req = |target: &str| -> String {
            let outcome = rt::block_on(process_request(
                IncomingRequest {
                    method: "GET".to_string(),
                    target: target.to_string(),
                    host: "pool.local".to_string(),
                    headers: vec![],
                    body: vec![],
                },
                "127.0.0.1",
                true,
                &coord,
                &chall,
                &pcfg,
                false,
                None,
            ));
            let ProcessOutcome::Response(resp) = outcome else {
                panic!("expected Response");
            };
            assert_eq!(resp.status, 200);
            match resp.body {
                ResponseBody::UpstreamFixed {
                    mut upstream,
                    mut leftover,
                    remaining,
                    pool_return,
                } => {
                    let excess = leftover.len() as u64 > remaining;
                    let rem = remaining as usize;
                    let mut buf = [0u8; 128];
                    while leftover.len() < rem {
                        let n = rt::block_on(upstream.read(&mut buf)).unwrap();
                        assert!(n > 0);
                        leftover.extend_from_slice(&buf[..n]);
                    }
                    if !excess
                        && let Some(pr) = pool_return
                    {
                        pr.release(upstream);
                    }
                    String::from_utf8_lossy(&leftover[..rem]).into_owned()
                }
                ResponseBody::UpstreamChunked {
                    mut upstream,
                    leftover,
                    pool_return,
                } => {
                    let cli_std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let cli_addr = cli_std.local_addr().unwrap();
                    cli_std.set_nonblocking(true).unwrap();
                    let (raw_body, clean) = rt::block_on(async {
                        let cl = AsyncTcpListener::from_std(cli_std).unwrap();
                        let client_fut = async move {
                            let mut c = AsyncTcpStream::connect(cli_addr).await.unwrap();
                            let mut out = Vec::new();
                            let mut tmp = [0u8; 256];
                            loop {
                                let n = c.read(&mut tmp).await.unwrap();
                                if n == 0 {
                                    break;
                                }
                                out.extend_from_slice(&tmp[..n]);
                            }
                            out
                        };
                        let srv_fut = async {
                            let (sock, _) = cl.accept().await.unwrap();
                            let mut cs = ConnStream::Tcp(sock);
                            let clean = stream_chunked_body(&mut upstream, &mut cs, &leftover)
                                .await
                                .unwrap();
                            cs.shutdown().await;
                            clean
                        };
                        let task = rt::spawn(client_fut);
                        let clean = srv_fut.await;
                        let out = task.await.unwrap();
                        (out, clean)
                    });
                    assert!(clean, "chunked response with trailer should remain pool-clean");
                    if let Some(pr) = pool_return {
                        pr.release(upstream);
                    }
                    String::from_utf8_lossy(&decode_chunked(&raw_body)).into_owned()
                }
                ResponseBody::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
                _ => panic!("unexpected body variant"),
            }
        };

        // 1. Three sequential requests (fixed, chunked+trailer, fixed) reuse 1 TCP connection.
        assert_eq!(do_req("/one"), "c1-r1");
        assert_eq!(coord.upstream_pool().idle_count(&upstream_url), 1);
        assert_eq!(do_req("/chunked"), "chunked");
        assert_eq!(coord.upstream_pool().idle_count(&upstream_url), 1);
        assert_eq!(do_req("/close-after"), "c1-r3");
        assert_eq!(accept_count.load(Ordering::Acquire), 1);

        // Give server thread a moment to drop the socket (FIN arrives on pooled fd).
        std::thread::sleep(Duration::from_millis(80));

        // 2. Fourth request sees stale pooled socket via peek(), discards it, and redials cleanly.
        assert_eq!(do_req("/fresh"), "c2-r1");
        assert_eq!(accept_count.load(Ordering::Acquire), 2);

        done.store(true, Ordering::Release);
        srv_thread.join().unwrap();
    }

    #[test]
    fn handle_http_connection_graceful_drain_on_shutdown() {
        let root = temp_dir("http1-drain");
        fs::write(root.join("index.html"), b"drain-ok").unwrap();
        let mut cfg = AetherConfig::default();
        cfg.ingress.routes.push(IngressRoute {
            host: "drain.local".to_string(),
            static_root: Some(root.to_string_lossy().into_owned()),
            ..IngressRoute::default()
        });
        let coord = IngressCoordinator::for_test(RouteTable::build(
            &cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        let chall = crate::acme::new_challenge_store();
        let pcfg = ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let coord_srv = Arc::clone(&coord);
        let srv_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let async_listener = AsyncTcpListener::from_std(listener).unwrap();
                let (sock, _) = async_listener.accept().await.unwrap();
                let _guard = coord_srv.track_connection();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    false,
                    coord_srv,
                    chall,
                    pcfg,
                )
                .await;
            });
        });

        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        use std::io::{Read as _, Write as _};
        client
            .write_all(b"GET /index.html HTTP/1.1\r\nHost: drain.local\r\nConnection: keep-alive\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 2048];
        let mut received = Vec::new();
        loop {
            let n = client.read(&mut buf).unwrap();
            received.extend_from_slice(&buf[..n]);
            if received.windows(8).any(|w| w == b"drain-ok") {
                break;
            }
        }
        let resp1 = String::from_utf8_lossy(&received);
        assert!(resp1.contains("HTTP/1.1 200 OK"));
        assert!(resp1.to_ascii_lowercase().contains("connection: keep-alive"));

        // Trigger graceful shutdown while Keep-Alive client is idle.
        let t0 = Instant::now();
        coord.begin_shutdown();
        let remaining = rt::block_on(coord.wait_for_drain(Duration::from_secs(2)));
        assert_eq!(remaining, 0, "expected active connection to drain to 0");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "idle keep-alive connection should drain quickly, took {:?}",
            t0.elapsed()
        );
        // Peer socket should now read clean EOF.
        let n = client.read(&mut buf).unwrap();
        assert_eq!(n, 0, "expected clean EOF after graceful drain");

        srv_thread.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn large_upload_holds_before_accepting_body_then_streams_and_enforces_limit() {
        let up_std = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_std.local_addr().unwrap();
        up_std.set_nonblocking(true).unwrap();

        let body_len = REQUEST_BODY_REPLAY_BUFFER_BYTES + 64 * 1024; // 320 KiB > 256 KiB replay cap
        let received_len = Arc::new(AtomicUsize::new(0));
        let received_len_srv = Arc::clone(&received_len);

        let up_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let l = AsyncTcpListener::from_std(up_std).unwrap();
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 16 * 1024];
                let hdr_end = loop {
                    let n = s.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = find_header_end(&buf) {
                        break pos;
                    }
                };
                let mut got = buf.len() - (hdr_end + 4);
                while got < body_len {
                    let n = s.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                received_len_srv.store(got, Ordering::Release);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nstreamedok"
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            });
        });

        let coord = IngressCoordinator::for_test(RouteTable::build(
            &AetherConfig::default(),
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord.apply_service_state(
            "upload-svc".to_string(),
            &["upload.local".to_string()],
            IngressServiceState::Starting,
            vec![],
        );
        let chall = crate::acme::new_challenge_store();
        let mut pcfg = ProxyConfig::test_with_cache(Arc::new(HotFileCache::default()));
        pcfg.upstream_hold_timeout_secs = 5;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let coord_srv = Arc::clone(&coord);
        let srv_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let l = AsyncTcpListener::from_std(listener).unwrap();
                let (sock, _) = l.accept().await.unwrap();
                handle_http_connection(
                    ConnStream::Tcp(sock),
                    "127.0.0.1".to_string(),
                    false,
                    coord_srv,
                    chall,
                    pcfg,
                )
                .await;
            });
        });

        use std::io::{Read as _, Write as _};
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Send ONLY headers with Expect: 100-continue; server MUST hold before emitting 100 Continue!
        let req_hdr = format!(
            "POST /upload HTTP/1.1\r\nHost: upload.local\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
            body_len
        );
        client.write_all(req_hdr.as_bytes()).unwrap();
        client.flush().unwrap();

        for _ in 0..50 {
            if coord.runtime_stats().held_requests >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(coord.runtime_stats().held_requests >= 1, "large upload must hold before reading body");

        // Now mark service Ready -> server emits 100 Continue and streams full 320 KiB body.
        coord.apply_service_state(
            "upload-svc".to_string(),
            &["upload.local".to_string()],
            IngressServiceState::Ready,
            vec![format!("http://{}", up_addr)],
        );

        let mut resp_buf = [0u8; 1024];
        let n1 = client.read(&mut resp_buf).unwrap();
        let cont = String::from_utf8_lossy(&resp_buf[..n1]);
        assert!(cont.contains("100 Continue"), "expected 100 Continue after Ready, got: {}", cont);

        let payload = vec![b'x'; body_len];
        client.write_all(&payload).unwrap();
        client.flush().unwrap();

        let mut final_resp = Vec::new();
        client.read_to_end(&mut final_resp).unwrap();
        let final_str = String::from_utf8_lossy(&final_resp);
        assert!(final_str.contains("200 OK"), "unexpected response: {}", final_str);
        assert!(final_str.contains("streamedok"));

        up_thread.join().unwrap();
        srv_thread.join().unwrap();
        assert_eq!(received_len.load(Ordering::Acquire), body_len);
    }

    #[test]
    fn test_build_routes_process_pod_and_health_gating() {
        use aether_common::system::manifest::ReplicasConfig;
        use aether_common::system::registry::{
            InstanceEntry, InstanceEvents, SandboxRegistryConfig,
        };
        use std::collections::HashMap;

        let make_reg = |mode: &str, reps: Option<Vec<u32>>, health: Option<HashMap<String, String>>| {
            let mut ports = HashMap::new();
            ports.insert("3003".to_string(), "https://app3.test.local".to_string());
            let mut reg = HashMap::new();
            reg.insert(
                "app3".to_string(),
                InstanceEntry {
                    name: "app3".to_string(),
                    package: "app3".to_string(),
                    version: "1.5.0".to_string(),
                    enabled: true,
                    events: InstanceEvents {
                        created: "2026-01-01T00:00:00Z".to_string(),
                        updated: "2026-01-01T00:00:00Z".to_string(),
                        started: None,
                        stopped: None,
                    },
                    sandbox: Some(SandboxRegistryConfig {
                        id: 20,
                        image: Some("img".to_string()),
                        command: vec![],
                        allowed_ips: vec![],
                        allowed_domains: vec![],
                        ports,
                        mounts: vec![],
                        workdir: None,
                        vpn: None,
                        limits: None,
                        health_check: None,
                        ingress: None,
                        replicas: Some(ReplicasConfig {
                            count: 3,
                            mode: mode.to_string(),
                            port_step: 1,
                            hash: None,
                            strategy: None,
                            max_surge: None,
                        }),
                        replica_sandboxes: reps,
                        static_config: None,
                        isolation: None,
                    }),
                    restart_count: None,
                    last_restart_secs: None,
                    restart_policy: None,
                    consecutive_failures: None,
                    backoff_until: None,
                    health_status: None,
                    replica_health: health,
                    last_exit_code: None,
                    crash_diagnosis: None,
                },
            );
            reg
        };

        let (_, ip20) = aether_common::system::utils::get_sandbox_ips(20);
        let (_, ip22) = aether_common::system::utils::get_sandbox_ips(22);

        let cfg = AetherConfig::default();
        let tmp = std::env::temp_dir().join(format!("aether-route-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let reg_path = tmp.join("instances.json");
        let write_reg = |reg: &HashMap<String, InstanceEntry>| {
            use webergency_stack_core::codec::ToJson;
            let mut obj = std::collections::BTreeMap::new();
            for (k, v) in reg {
                obj.insert(k.clone(), v.to_json());
            }
            let s = webergency_stack_core::codec::json::to_string_pretty(
                &webergency_stack_core::codec::ConfigValue::Object(obj),
            );
            std::fs::write(&reg_path, s).unwrap();
        };

        // process mode -> 3 stepped ports on 1 IP
        write_reg(&make_reg("process", None, None));
        let proc_routes = RouteTable::build(&cfg, &tmp, &reg_path);
        let (idx, r) = proc_routes.match_route("app3.test.local").expect("route");
        assert_eq!(idx, 0);
        assert_eq!(
            r.upstreams,
            vec![
                format!("http://{}:3003", ip20),
                format!("http://{}:3004", ip20),
                format!("http://{}:3005", ip20),
            ]
        );

        // pod mode -> 3 distinct IPs on port 3003, excluding UNHEALTHY replica 1
        let mut h = HashMap::new();
        h.insert("0".to_string(), "HEALTHY".to_string());
        h.insert("1".to_string(), "UNHEALTHY".to_string());
        h.insert("2".to_string(), "HEALTHY".to_string());
        write_reg(&make_reg("pod", Some(vec![20, 21, 22]), Some(h)));
        let pod_routes = RouteTable::build(&cfg, &tmp, &reg_path);
        let (_, pr) = pod_routes.match_route("app3.test.local").expect("route");
        assert_eq!(
            pr.upstreams,
            vec![
                format!("http://{}:3003", ip20),
                format!("http://{}:3003", ip22),
            ]
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_sticky_routing_header_cookie_ip_and_hrw_failover() {
        use aether_common::system::ReplicaHashSpec;

        let u1 = "http://10.200.1.2:3003".to_string();
        let u2 = "http://10.200.2.2:3003".to_string();
        let u3 = "http://10.200.3.2:3003".to_string();

        // Cookie parsing across multiple Cookie headers & pairs
        let hdrs = vec![
            ("Cookie".to_string(), "foo=1; session_id=user=42; bar=2".to_string()),
            ("X-Tenant-Id".to_string(), "acme-corp".to_string()),
        ];
        assert_eq!(extract_cookie_value(&hdrs, "session_id"), Some("user=42"));
        assert_eq!(extract_cookie_value(&hdrs, "missing"), None);
        assert_eq!(
            extract_affinity_key(&ReplicaHashSpec::Header("x-tenant-id".to_string()), "1.2.3.4", &hdrs),
            Some("acme-corp")
        );
        assert_eq!(
            extract_affinity_key(&ReplicaHashSpec::Cookie("session_id".to_string()), "1.2.3.4", &hdrs),
            Some("user=42")
        );
        assert_eq!(
            extract_affinity_key(&ReplicaHashSpec::ClientIp, "1.2.3.4", &hdrs),
            Some("1.2.3.4")
        );

        let make_route_table = |spec: Option<ReplicaHashSpec>, upstreams: Vec<String>| {
            let sec = IngressSecurityHeaders::default();
            let h_arc = Arc::new(Vec::new());
            RouteTable {
                routes: vec![ActiveRoute {
                    host: "app.local".to_string(),
                    upstreams,
                    tls_passthrough: false,
                    tls_insecure_skip_verify: false,
                    static_root: None,
                    canonical_static_root: None,
                    static_prefix: None,
                    static_routes: Vec::new(),
                    spa: false,
                    cert_mode: None,
                    websocket: true,
                    max_body_bytes: None,
                    rate_limit_rps: None,
                    preserve_host: true,
                    preview_prefix: false,
                    is_daemon_control: false,
                    replica_hash: spec,
                    route_domains: vec!["app.local".to_string()],
                    allowed_domains: Vec::new(),
                    security: sec.clone(),
                    sec_headers_https: Arc::clone(&h_arc),
                    sec_headers_http: Arc::clone(&h_arc),
                }],
                rr_counters: vec![AtomicUsize::new(0)],
                rate_limiters: HashMap::new(),
                default_security: sec,
                default_sec_headers_https: Arc::clone(&h_arc),
                default_sec_headers_http: h_arc,
                has_tls_passthrough: false,
            }
        };

        // Header pinning is 100% deterministic
        let rt_hdr = make_route_table(
            Some(ReplicaHashSpec::Header("x-tenant-id".to_string())),
            vec![u1.clone(), u2.clone(), u3.clone()],
        );
        let first = rt_hdr.ordered_upstreams_for_request(0, "1.2.3.4", &hdrs);
        for _ in 0..10 {
            assert_eq!(rt_hdr.ordered_upstreams_for_request(0, "9.9.9.9", &hdrs), first);
        }

        // Absent header falls back to round-robin
        let rr1 = rt_hdr.ordered_upstreams_for_request(0, "1.2.3.4", &[]);
        let rr2 = rt_hdr.ordered_upstreams_for_request(0, "1.2.3.4", &[]);
        assert_ne!(rr1[0], rr2[0]);

        // HRW stability: removing the non-primary upstream keeps the exact same primary
        let dropped = first[2].clone();
        let remaining: Vec<String> = vec![u1, u2, u3]
            .into_iter()
            .filter(|u| u != &dropped)
            .collect();
        let rt_after = make_route_table(
            Some(ReplicaHashSpec::Header("x-tenant-id".to_string())),
            remaining,
        );
        let after_order = rt_after.ordered_upstreams_for_request(0, "1.2.3.4", &hdrs);
        assert_eq!(after_order[0], first[0]);
    }

    #[test]
    fn test_hybrid_static_route_root_uses_staged_path_prefix() {
        use aether_common::system::manifest::{StaticConfig, StaticRouteConfig};
        use aether_common::system::registry::{InstanceEntry, InstanceEvents, SandboxRegistryConfig};

        let tmp = std::env::temp_dir().join(format!(
            "aether-ingress-hybrid-root-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let inst_dir = tmp.join("instances").join("hyb1");
        let release_dir = inst_dir.join(".static_releases").join("2.3.0-test");
        fs::create_dir_all(release_dir.join("assets")).unwrap();
        fs::write(release_dir.join("index.html"), "<h1>hybrid</h1>").unwrap();
        fs::write(release_dir.join("assets").join("app.js"), "console.log(1)").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&release_dir, inst_dir.join("static")).unwrap();

        let mut ports = HashMap::new();
        ports.insert("3002".to_string(), "hybrid.local".to_string());
        let mut reg: HashMap<String, InstanceEntry> = HashMap::new();
        reg.insert(
            "hyb1".to_string(),
            InstanceEntry {
                name: "hyb1".to_string(),
                package: "@ramp-utils/hyb1".to_string(),
                version: "2.3.0".to_string(),
                enabled: true,
                events: InstanceEvents {
                    created: "2026-12-29T00:00:00Z".to_string(),
                    updated: "2026-12-29T00:00:00Z".to_string(),
                    started: Some("2026-12-29T00:00:00Z".to_string()),
                    stopped: None,
                },
                sandbox: Some(SandboxRegistryConfig {
                    id: 1,
                    image: None,
                    command: vec!["node".to_string()],
                    allowed_ips: Vec::new(),
                    allowed_domains: Vec::new(),
                    ports,
                    mounts: Vec::new(),
                    workdir: None,
                    vpn: None,
                    limits: None,
                    health_check: None,
                    ingress: None,
                    replicas: None,
                    replica_sandboxes: None,
                    static_config: Some(StaticConfig {
                        mode: "hybrid".to_string(),
                        domain: None,
                        spa: false,
                        routes: vec![
                            StaticRouteConfig {
                                path: "/assets".to_string(),
                                dir: "public/assets".to_string(),
                                immutable: true,
                                spa: false,
                            },
                            StaticRouteConfig {
                                path: "/".to_string(),
                                dir: "public".to_string(),
                                immutable: false,
                                spa: false,
                            },
                        ],
                    }),
                    isolation: None,
                }),
                restart_count: None,
                last_restart_secs: None,
                restart_policy: None,
                consecutive_failures: None,
                backoff_until: None,
                health_status: None,
                replica_health: None,
                last_exit_code: None,
                crash_diagnosis: None,
            },
        );
        let reg_path = tmp.join("instances.json");
        fs::write(&reg_path, core_json::to_string_pretty(&reg)).unwrap();

        let cfg = AetherConfig::default();
        let table = RouteTable::build(&cfg, &tmp.join("instances"), &reg_path);
        let route = table
            .routes
            .iter()
            .find(|r| r.host == "hybrid.local")
            .expect("hybrid.local route must exist");

        let assets_sr = route
            .static_routes
            .iter()
            .find(|sr| sr.prefix == "/assets")
            .expect("/assets static route must exist");
        let root_sr = route
            .static_routes
            .iter()
            .find(|sr| sr.prefix == "/")
            .expect("/ static route must exist");

        assert_eq!(assets_sr.root, inst_dir.join("static").join("assets"));
        assert_eq!(root_sr.root, inst_dir.join("static"));
        assert!(assets_sr.canonical_root.is_some());
        assert!(root_sr.canonical_root.is_some());

        // Segment-boundary matching: /assets/app.js -> /assets, /assets -> /assets,
        // /assets-api/status must NOT match /assets (falls back to "/").
        let (m_root, m_rel, m_opts, ..) = match_static_prefix(route, "/assets/app.js").unwrap();
        assert_eq!(m_root, assets_sr.canonical_root.as_deref().unwrap());
        assert_eq!(m_rel, "/app.js");
        assert!(m_opts.immutable);

        let (m_root2, m_rel2, m_opts2, ..) = match_static_prefix(route, "/assets").unwrap();
        assert_eq!(m_root2, assets_sr.canonical_root.as_deref().unwrap());
        assert_eq!(m_rel2, "/");
        assert!(m_opts2.immutable);

        let (m_root3, m_rel3, m_opts3, ..) =
            match_static_prefix(route, "/assets-api/status").unwrap();
        assert_eq!(m_root3, root_sr.canonical_root.as_deref().unwrap());
        assert_eq!(m_rel3, "assets-api/status");
        assert!(!m_opts3.immutable);

        let _ = fs::remove_dir_all(&tmp);
    }
}
