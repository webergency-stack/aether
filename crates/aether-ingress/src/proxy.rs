use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{Shutdown, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aether_common::system::config::AetherConfig;
use aether_common::system::ingress::{
    IngressCertMode, IngressSecurityHeaders, build_effective_csp, build_effective_csrf_origins,
    ingress_host_matches, resolve_security_headers,
};
use aether_common::system::registry::{InstanceEntry, SandboxRegistryConfig};
use aether_common::system::static_assets::STATIC_LINK_NAME;
use aether_common::system::utils::get_sandbox_ips;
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
use crate::static_files::{
    STATIC_STREAM_CHUNK_SIZE, StaticBody, StaticServeOptions, compress_bytes,
    encoding_etag_suffix, is_compressible_mime, negotiate_dynamic_encoding,
    serve_static_request_with_cache,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_BUF_SIZE: usize = 16 * 1024;
const STREAM_BUF_SIZE: usize = 64 * 1024;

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

fn is_fingerprint_header(name: &str) -> bool {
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

fn header_list_contains(headers: &[(String, String)], name: &str) -> bool {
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
    pub immutable: bool,
    pub spa: bool,
    pub route_domains: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub security: IngressSecurityHeaders,
}

/// A resolved ingress route entry in the live routing table.
#[derive(Debug, Clone)]
pub struct ActiveRoute {
    pub host: String,
    pub upstreams: Vec<String>,
    pub tls_passthrough: bool,
    pub tls_insecure_skip_verify: bool,
    pub static_root: Option<PathBuf>,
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
    pub route_domains: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub security: IngressSecurityHeaders,
}

/// Live immutable routing snapshot swapped atomically on config/registry hot-reload.
pub struct RouteTable {
    routes: Vec<ActiveRoute>,
    rr_counters: Vec<AtomicUsize>,
    rate_limiters: HashMap<String, Arc<KeyedRateLimiter>>,
    default_security: IngressSecurityHeaders,
}

fn normalize_host(raw: &str) -> String {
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
            claimed_hosts.insert(host.clone());
            routes.push(ActiveRoute {
                route_domains: vec![host.clone()],
                allowed_domains: Vec::new(),
                security,
                host,
                upstreams,
                tls_passthrough: r.tls_passthrough,
                tls_insecure_skip_verify: r.tls_insecure_skip_verify,
                static_root: r.static_root.as_ref().map(PathBuf::from),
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
                    let sub_root = if sr.dir.is_empty() || sr.dir == "." {
                        static_link_dir.clone()
                    } else {
                        static_link_dir.join(sr.dir.trim_start_matches('/'))
                    };
                    discovered_static.push(DiscoveredStaticRoute {
                        prefix: sr.path.clone(),
                        root: sub_root,
                        immutable: sr.immutable,
                        spa: sr.spa || sc.spa,
                        route_domains: route_domains.clone(),
                        allowed_domains: allowed_domains.clone(),
                        security: security.clone(),
                    });
                }
            }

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
                        route_domains: route_domains.clone(),
                        allowed_domains: allowed_domains.clone(),
                        security: security.clone(),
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

                let upstreams = if let Some(ref rep_ids) = sb.replica_sandboxes
                    && !rep_ids.is_empty()
                {
                    let step = sb.replicas.as_ref().map(|r| r.port_step).unwrap_or(0);
                    let mode = sb
                        .replicas
                        .as_ref()
                        .map(|r| r.mode.as_str())
                        .unwrap_or("isolated");
                    rep_ids
                        .iter()
                        .enumerate()
                        .map(|(i, sbx_id)| {
                            let (_, ip) = get_sandbox_ips(*sbx_id);
                            let p = if mode == "shared" {
                                target_port.saturating_add(step.saturating_mul(i as u16))
                            } else {
                                target_port
                            };
                            format!("http://{}:{}", ip, p)
                        })
                        .collect()
                } else {
                    let (_, ip) = get_sandbox_ips(sb.id);
                    vec![format!("http://{}:{}", ip, target_port)]
                };

                routes.push(ActiveRoute {
                    host,
                    upstreams,
                    tls_passthrough: false,
                    tls_insecure_skip_verify: false,
                    static_root: None,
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
                    route_domains: route_domains.clone(),
                    allowed_domains: allowed_domains.clone(),
                    security: security.clone(),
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
                    routes.push(ActiveRoute {
                        route_domains: vec![pattern.clone()],
                        allowed_domains: Vec::new(),
                        security: global_sec.clone(),
                        host: pattern,
                        upstreams: vec![daemon_upstream.clone()],
                        tls_passthrough: false,
                        tls_insecure_skip_verify: false,
                        static_root: None,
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
                    });
                }
            }
        }

        // 4. Daemon control domain (config.domain -> aether-daemon)
        if let Some(ref domain) = config.domain {
            let host = normalize_host(domain);
            if !host.is_empty() && claimed_hosts.insert(host.clone()) {
                routes.push(ActiveRoute {
                    route_domains: vec![host.clone()],
                    allowed_domains: Vec::new(),
                    security: global_sec.clone(),
                    host,
                    upstreams: vec![daemon_upstream],
                    tls_passthrough: false,
                    tls_insecure_skip_verify: false,
                    static_root: None,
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
                });
            }
        }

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

enum ConnRead {
    Tcp(AsyncTcpStream),
    Tls(AsyncTlsReadHalf),
}

enum ConnWrite {
    Tcp(AsyncTcpStream, std::net::TcpStream),
    Tls(AsyncTlsWriteHalf),
}

impl ConnStream {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush().await,
            Self::Tls(s) => s.flush().await,
        }
    }

    fn into_split(self) -> io::Result<(ConnRead, ConnWrite)> {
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
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }
}

impl ConnWrite {
    async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(s, _) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    async fn shutdown(&mut self) {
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
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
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
    mut file: File,
    offset: u64,
    length: u64,
) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; STATIC_STREAM_CHUNK_SIZE];
    let mut remaining = length;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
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
async fn stream_chunked_body(
    upstream: &mut ConnStream,
    client: &mut ConnStream,
    initial: &[u8],
) -> io::Result<()> {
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
                        return Ok(());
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
                    state = State::Done;
                    break;
                }
                State::Done => break,
            }
        }

        if matches!(state, State::Done) {
            break;
        }

        match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut rbuf)).await {
            Ok(Ok(0)) => {
                if !matches!(state, State::Trailers | State::Done) {
                    let _ = client.write_all(b"0\r\n\r\n").await;
                }
                break;
            }
            Ok(Ok(n)) => pending.extend_from_slice(&rbuf[..n]),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream chunk read timed out")),
        }
    }

    client.flush().await
}

async fn read_http_request(
    stream: &mut ConnStream,
    max_body_bytes: usize,
) -> Result<Option<ParsedHttpRequest>, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        match stream.read(&mut chunk).await {
            Ok(0) => return Ok(None),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    return Err((431, "Request Header Fields Too Large"));
                }
            }
            Err(_) => return Ok(None),
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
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
    let _version = parts.next().unwrap_or("HTTP/1.1");

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    let is_chunked = header_get(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    if is_chunked {
        while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    body.extend_from_slice(&chunk[..n]);
                    if body.len() > max_body_bytes.saturating_add(1024) {
                        return Err((413, "Payload Too Large"));
                    }
                }
                Err(_) => break,
            }
        }
        body = decode_chunked(&body);
        if body.len() > max_body_bytes {
            return Err((413, "Payload Too Large"));
        }
    } else if let Some(cl_str) = header_get(&headers, "content-length") {
        let cl = cl_str.parse::<usize>().map_err(|_| (400, "Bad Request"))?;
        if cl > max_body_bytes {
            return Err((413, "Payload Too Large"));
        }
        while body.len() < cl {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(_) => return Err((400, "Bad Request")),
            }
        }
        body.truncate(cl);
    }

    Ok(Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    }))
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

async fn connect_upstream(
    parsed: &ParsedUpstream,
    insecure_skip_verify: bool,
) -> Result<ConnStream, String> {
    let addrs: Vec<_> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("Failed resolving upstream '{}:{}': {}", parsed.host, parsed.port, e))?
        .collect();
    let addr = addrs
        .first()
        .copied()
        .ok_or_else(|| format!("No address found for upstream '{}'", parsed.host))?;

    let tcp = rt::timeout(UPSTREAM_TIMEOUT, AsyncTcpStream::connect(addr))
        .await
        .map_err(|_| format!("Upstream connect timeout for '{}'", parsed.host_header))?
        .map_err(|e| format!("Upstream connect failed: {}", e))?;

    if parsed.https {
        let tls_cfg = if insecure_skip_verify {
            TlsClientConfig::danger_insecure_no_verify()
        } else {
            TlsClientConfig::default()
        };
        let connector = TlsConnector::new(tls_cfg).with_handshake_timeout(UPSTREAM_TIMEOUT);
        let tls = connector
            .connect(tcp, &parsed.host)
            .await
            .map_err(|e| format!("Upstream TLS handshake failed: {}", e))?;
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
) -> Option<(&'a Path, &'a str, StaticServeOptions, &'a IngressSecurityHeaders, &'a [String], &'a [String])> {
    let path_only = req_path.split('?').next().unwrap_or(req_path);

    // Hybrid instance static routes (longest prefix match)
    let mut best: Option<(&DiscoveredStaticRoute, usize)> = None;
    for sr in &route.static_routes {
        let pref = sr.prefix.as_str();
        if path_only == pref || path_only.starts_with(pref) {
            let len = pref.len();
            if best.is_none_or(|(_, b_len)| len > b_len) {
                best = Some((sr, len));
            }
        }
    }
    if let Some((sr, _)) = best {
        let stripped = path_only.strip_prefix(sr.prefix.as_str()).unwrap_or(path_only);
        let rel = if stripped.is_empty() { "/" } else { stripped };
        return Some((
            sr.root.as_path(),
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
        ));
    }

    // Route-level static_root
    if let Some(ref root) = route.static_root {
        if let Some(ref pref) = route.static_prefix {
            if let Some(stripped) = path_only.strip_prefix(pref.as_str()) {
                let rel = if stripped.is_empty() { "/" } else { stripped };
                return Some((
                    root.as_path(),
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
                ));
            }
        } else {
            return Some((
                root.as_path(),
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
            ));
        }
    }
    None
}

/// Parameters controlling how an accepted HTTP or terminated HTTPS connection is handled.
pub struct ProxyConfig {
    pub redirect_http_to_https: bool,
    pub hsts_max_age: u64,
    pub hot_cache: Arc<HotFileCache>,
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

/// Handles a single incoming HTTP/1.1 connection (plain `:80` or TLS-terminated `:443`).
pub async fn handle_http_connection(
    mut client: ConnStream,
    peer_ip: String,
    is_https: bool,
    routes: Arc<RouteTable>,
    challenge_store: Http01ChallengeStore,
    proxy_cfg: ProxyConfig,
) {
    let default_sec = effective_sec_with_proxy_hsts(routes.default_security(), &proxy_cfg);
    let default_sec_headers = build_security_response_headers(&default_sec, is_https, &[], &[]);

    let req = match read_http_request(&mut client, DEFAULT_MAX_BODY_BYTES).await {
        Ok(Some(r)) => r,
        Ok(None) => return,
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
            return;
        }
    };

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
        if let Some(val) = key_auth {
            write_simple_response(&mut client, 200, "OK", &val, &[], &default_sec_headers).await;
        } else {
            write_simple_response(
                &mut client,
                404,
                "Not Found",
                "Challenge not found\n",
                &[],
                &default_sec_headers,
            )
            .await;
        }
        return;
    }

    let raw_host = header_get(&req.headers, "host").unwrap_or("");
    let norm_host = normalize_host(raw_host);

    // 2. HTTP -> HTTPS redirect on :80 when enabled.
    if !is_https && proxy_cfg.redirect_http_to_https {
        let loc_host = if norm_host.is_empty() {
            raw_host
        } else {
            &norm_host
        };
        let location = format!("https://{}{}", loc_host, req.target);
        write_simple_response(
            &mut client,
            301,
            "Moved Permanently",
            "",
            &[("Location", &location)],
            &default_sec_headers,
        )
        .await;
        return;
    }

    // 3. Route lookup
    let Some((route_idx, route)) = routes.match_route(&norm_host) else {
        let err_domains: Vec<String> = if norm_host.is_empty() {
            Vec::new()
        } else {
            vec![norm_host.clone()]
        };
        let sec_hdrs = build_security_response_headers(&default_sec, is_https, &err_domains, &[]);
        write_simple_response(
            &mut client,
            404,
            "Not Found",
            "No ingress route configured\n",
            &[],
            &sec_hdrs,
        )
        .await;
        return;
    };

    let route_sec = effective_sec_with_proxy_hsts(&route.security, &proxy_cfg);
    let route_sec_headers = build_security_response_headers(
        &route_sec,
        is_https,
        &route.route_domains,
        &route.allowed_domains,
    );

    // Enforce route-specific body size limit (defense in depth)
    if let Some(limit) = route.max_body_bytes
        && req.body.len() > limit
    {
        write_simple_response(
            &mut client,
            413,
            "Payload Too Large",
            "Payload Too Large\n",
            &[],
            &route_sec_headers,
        )
        .await;
        return;
    }

    // 4. Per-IP token-bucket rate limiter
    if !routes.check_rate_limit(&route.host, &peer_ip) {
        write_simple_response(
            &mut client,
            429,
            "Too Many Requests",
            "Rate limit exceeded\n",
            &[("Retry-After", "1")],
            &route_sec_headers,
        )
        .await;
        return;
    }

    // 5. Auto-generated CSRF validation on state-changing requests
    if let Err(reason_msg) = check_csrf_request(
        &req.method,
        &req.target,
        &req.headers,
        &route.route_domains,
        &route_sec,
    ) {
        write_simple_response(
            &mut client,
            403,
            "Forbidden",
            reason_msg,
            &[],
            &route_sec_headers,
        )
        .await;
        return;
    }

    // 6. Static asset serving (pure static or hybrid prefix match) with true disk streaming
    let has_upstream = !route.upstreams.is_empty();
    if let Some((root, rel_path, static_opts, sr_sec, sr_domains, sr_allowed)) =
        match_static_prefix(route, &req.target)
    {
        let resp = serve_static_request_with_cache(
            root,
            rel_path,
            &req.method,
            &req.headers,
            &static_opts,
            Some(&proxy_cfg.hot_cache),
        );
        // For hybrid routes, fall through to upstream if a prefix didn't exist on disk.
        if !(has_upstream && resp.status == 404 && !static_opts.spa) {
            let eff_sr_sec = effective_sec_with_proxy_hsts(sr_sec, &proxy_cfg);
            let sr_sec_headers =
                build_security_response_headers(&eff_sr_sec, is_https, sr_domains, sr_allowed);
            let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
            for (k, v) in &resp.headers {
                if is_fingerprint_header(k) || header_list_contains(&sr_sec_headers, k) {
                    continue;
                }
                out.push_str(&format!("{}: {}\r\n", k, v));
            }
            for (k, v) in &sr_sec_headers {
                out.push_str(&format!("{}: {}\r\n", k, v));
            }
            out.push_str("Connection: close\r\n\r\n");
            if client.write_all(out.as_bytes()).await.is_err() {
                return;
            }
            match resp.body {
                StaticBody::Empty => {
                    let _ = client.flush().await;
                }
                StaticBody::Cached(bytes) => {
                    if client.write_all(&bytes).await.is_ok() {
                        let _ = client.flush().await;
                    }
                }
                StaticBody::FileStream {
                    file,
                    offset,
                    length,
                } => {
                    let _ = stream_file_to_conn(&mut client, file, offset, length).await;
                }
            }
            return;
        }
    }

    // 7. Reverse proxy to selected upstream
    let Some(upstream_url) = routes.next_upstream(route_idx) else {
        write_simple_response(
            &mut client,
            502,
            "Bad Gateway",
            "No upstream configured\n",
            &[],
            &route_sec_headers,
        )
        .await;
        return;
    };
    let parsed = match parse_upstream_url(upstream_url) {
        Ok(p) => p,
        Err(e) => {
            write_simple_response(&mut client, 502, "Bad Gateway", &e, &[], &route_sec_headers)
                .await;
            return;
        }
    };

    let mut upstream = match connect_upstream(&parsed, route.tls_insecure_skip_verify).await {
        Ok(u) => u,
        Err(e) => {
            write_simple_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("{}\n", e),
                &[],
                &route_sec_headers,
            )
            .await;
            return;
        }
    };

    let is_ws = route.websocket && is_websocket_upgrade(&req.headers);
    let rewritten_target = if route.preview_prefix {
        rewrite_preview_target(raw_host, &req.target)
    } else if !parsed.base_path.is_empty() {
        format!("{}{}", parsed.base_path, req.target)
    } else {
        req.target.clone()
    };

    let host_to_send = if route.preserve_host && !raw_host.is_empty() {
        raw_host
    } else {
        &parsed.host_header
    };

    let mut up_req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        req.method, rewritten_target, host_to_send
    );
    let existing_xff = header_get(&req.headers, "x-forwarded-for");
    let xff_val = match existing_xff {
        Some(prev) if !prev.is_empty() => format!("{}, {}", prev, peer_ip),
        _ => peer_ip.clone(),
    };
    let proto = if is_https { "https" } else { "http" };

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
    } else {
        up_req.push_str("Connection: close\r\n");
    }
    if !req.body.is_empty() {
        up_req.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    up_req.push_str("\r\n");

    let mut up_bytes = up_req.into_bytes();
    up_bytes.extend_from_slice(&req.body);
    if rt::timeout(UPSTREAM_TIMEOUT, upstream.write_all(&up_bytes))
        .await
        .is_err()
    {
        write_simple_response(
            &mut client,
            504,
            "Gateway Timeout",
            "Upstream write timed out\n",
            &[],
            &route_sec_headers,
        )
        .await;
        return;
    }

    // Read upstream response headers (bounded by MAX_HEADER_BYTES)
    let mut rbuf = Vec::with_capacity(4096);
    let mut rchunk = [0u8; 4096];
    let hdr_end = loop {
        match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut rchunk)).await {
            Ok(Ok(0)) => {
                write_simple_response(
                    &mut client,
                    502,
                    "Bad Gateway",
                    "Upstream closed connection\n",
                    &[],
                    &route_sec_headers,
                )
                .await;
                return;
            }
            Ok(Ok(n)) => {
                rbuf.extend_from_slice(&rchunk[..n]);
                if let Some(pos) = find_header_end(&rbuf) {
                    break pos;
                }
                if rbuf.len() > MAX_HEADER_BYTES {
                    write_simple_response(
                        &mut client,
                        502,
                        "Bad Gateway",
                        "Upstream headers too large\n",
                        &[],
                        &route_sec_headers,
                    )
                    .await;
                    return;
                }
            }
            Ok(Err(_)) => {
                write_simple_response(
                    &mut client,
                    502,
                    "Bad Gateway",
                    "Upstream read error\n",
                    &[],
                    &route_sec_headers,
                )
                .await;
                return;
            }
            Err(_) => {
                write_simple_response(
                    &mut client,
                    504,
                    "Gateway Timeout",
                    "Upstream timed out\n",
                    &[],
                    &route_sec_headers,
                )
                .await;
                return;
            }
        }
    };

    let resp_head = String::from_utf8_lossy(&rbuf[..hdr_end]).into_owned();
    let leftover = rbuf[hdr_end + 4..].to_vec();
    let mut lines = resp_head.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    // WebSocket 101 Switching Protocols bidirectional tunnel
    if is_ws && status_code == 101 {
        let mut resp_out = format!("{}\r\n\r\n", resp_head).into_bytes();
        resp_out.extend_from_slice(&leftover);
        if client.write_all(&resp_out).await.is_err() {
            return;
        }
        let _ = client.flush().await;
        let _ = relay_conn_bidirectional(client, upstream).await;
        return;
    }

    // Parse upstream headers, strip fingerprinting headers, and deduplicate managed security headers.
    let mut resp_hdrs = Vec::new();
    let mut is_chunked = false;
    let mut content_len: Option<u64> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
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

        let payload = if body.len() == expected
            && let Some(compressed) = compress_bytes(&body, enc)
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

        let mut out = format!("{}\r\n", status_line);
        for (k, v) in &resp_hdrs {
            out.push_str(&format!("{}: {}\r\n", k, v));
        }
        for (k, v) in &route_sec_headers {
            out.push_str(&format!("{}: {}\r\n", k, v));
        }
        out.push_str("Connection: close\r\n\r\n");
        if client.write_all(out.as_bytes()).await.is_ok()
            && client.write_all(&payload).await.is_ok()
        {
            let _ = client.flush().await;
        }
        return;
    }

    let mut out = format!("{}\r\n", status_line);
    for (k, v) in &resp_hdrs {
        if is_chunked && k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    if is_chunked && !no_body {
        out.push_str("Transfer-Encoding: chunked\r\n");
    }
    for (k, v) in &route_sec_headers {
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    out.push_str("Connection: close\r\n\r\n");

    if client.write_all(out.as_bytes()).await.is_err() {
        return;
    }

    if no_body {
        let _ = client.flush().await;
        return;
    }

    // Stream response body directly to client in 64 KiB chunks.
    if is_chunked {
        let _ = stream_chunked_body(&mut upstream, &mut client, &leftover).await;
    } else if let Some(cl) = content_len {
        let mut remaining = cl;
        if !leftover.is_empty() {
            let take = (remaining as usize).min(leftover.len());
            if client.write_all(&leftover[..take]).await.is_err() {
                return;
            }
            remaining -= take as u64;
        }
        let mut sbuf = vec![0u8; STREAM_BUF_SIZE];
        while remaining > 0 {
            let to_read = (remaining as usize).min(sbuf.len());
            match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut sbuf[..to_read])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if client.write_all(&sbuf[..n]).await.is_err() {
                        return;
                    }
                    remaining -= n as u64;
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let _ = client.flush().await;
    } else {
        if !leftover.is_empty() && client.write_all(&leftover).await.is_err() {
            return;
        }
        let mut sbuf = vec![0u8; STREAM_BUF_SIZE];
        loop {
            match rt::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut sbuf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if client.write_all(&sbuf[..n]).await.is_err() {
                        return;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let _ = client.flush().await;
    }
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
            let table = Arc::new(RouteTable::build(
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
                        ProxyConfig {
                            redirect_http_to_https: false,
                            hsts_max_age: 31_536_000,
                            hot_cache: Arc::new(HotFileCache::default()),
                        },
                    )
                    .await;
                }
            });

            // 1. Proxied 200 strips fingerprinting headers, deduplicates X-Content-Type-Options, emits HSTS preload
            let mut client1 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client1
                .write_all(b"GET /status HTTP/1.1\r\nHost: atlas.local\r\n\r\n")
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
                .write_all(b"POST /mutate HTTP/1.1\r\nHost: atlas.local\r\nOrigin: https://evil.example\r\n\r\n")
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
                .write_all(b"GET / HTTP/1.1\r\nHost: unknown.local\r\n\r\n")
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
                .write_all(b"GET /status HTTP/1.1\r\nHost: atlas.local\r\n\r\n")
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
            let table = Arc::new(RouteTable::build(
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
                        hsts_max_age: 31_536_000,
                        hot_cache: Arc::new(HotFileCache::default()),
                    },
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /big.bin HTTP/1.1\r\nHost: stream.local\r\n\r\n")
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
            let table = Arc::new(RouteTable::build(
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
                        hsts_max_age: 31_536_000,
                        hot_cache: Arc::new(HotFileCache::default()),
                    },
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /stream HTTP/1.1\r\nHost: chunked.local\r\n\r\n")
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
            let table = Arc::new(RouteTable::build(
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
                        hsts_max_age: 31_536_000,
                        hot_cache: Arc::new(HotFileCache::default()),
                    },
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /file.txt HTTP/1.1\r\nHost: static.local\r\nRange: bytes=999-\r\n\r\n")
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
            let table = Arc::new(RouteTable::build(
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
            let table = Arc::new(RouteTable::build(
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
                    },
                )
                .await;
            });

            let mut client = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(b"GET /api/health HTTP/1.1\r\nHost: atlas-l7.local\r\n\r\n")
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
                for _ in 0..5 {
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
            let table = Arc::new(RouteTable::build(
                &cfg,
                Path::new("/nonexistent/instances"),
                Path::new("/nonexistent/instances.json"),
            ));
            let chall = crate::acme::new_challenge_store();
            let hot_cache = Arc::new(HotFileCache::default());

            let proxy = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let proxy_addr = proxy.local_addr().unwrap();

            let srv = rt::spawn(async move {
                for _ in 0..5 {
                    let (sock, _) = proxy.accept().await.unwrap();
                    handle_http_connection(
                        ConnStream::Tcp(sock),
                        "127.0.0.1".to_string(),
                        true,
                        Arc::clone(&table),
                        Arc::clone(&chall),
                        ProxyConfig {
                            redirect_http_to_https: false,
                            hsts_max_age: 31_536_000,
                            hot_cache: Arc::clone(&hot_cache),
                        },
                    )
                    .await;
                }
            });

            // 1. Proxied JSON compressed with zstd, Content-Length updated, Vary appended, ETag scoped
            let mut c1 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c1.write_all(b"GET /api/data HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: gzip, zstd\r\n\r\n")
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

            // 2. Proxied JSON compressed with gzip when zstd;q=0
            let mut c2 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c2.write_all(b"GET /api/data HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd;q=0, gzip\r\n\r\n")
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
            c3.write_all(b"GET /events HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd, gzip\r\n\r\n")
                .await
                .unwrap();
            let raw3 = read_all_response(&mut c3).await;
            let end3 = find_header_end(&raw3).unwrap();
            let head3 = String::from_utf8_lossy(&raw3[..end3]);
            assert!(!head3.to_ascii_lowercase().contains("content-encoding:"));
            assert_eq!(&raw3[end3 + 4..], sse_body.as_bytes());

            // 4. Binary octet-stream left uncompressed
            let mut c4 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c4.write_all(b"GET /blob.bin HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd, gzip\r\n\r\n")
                .await
                .unwrap();
            let raw4 = read_all_response(&mut c4).await;
            let end4 = find_header_end(&raw4).unwrap();
            let head4 = String::from_utf8_lossy(&raw4[..end4]);
            assert!(!head4.to_ascii_lowercase().contains("content-encoding:"));
            assert_eq!(&raw4[end4 + 4..], bin_body.as_slice());

            // 5. Chunked JSON left streaming untouched
            let mut c5 = AsyncTcpStream::connect(proxy_addr).await.unwrap();
            c5.write_all(b"GET /chunked HTTP/1.1\r\nHost: api.local\r\nAccept-Encoding: zstd, gzip\r\n\r\n")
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
}
