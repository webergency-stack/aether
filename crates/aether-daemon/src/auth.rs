#![allow(unused_parens)]

use crate::state::{DaemonState, read_state};
use crate::web::{
    HeaderMap, IntoResponse, Json, Method, Next, Request, Response, State, StatusCode, header,
};
use aether_common::system;
use std::sync::{Arc, RwLock};

#[derive(Clone, Debug)]
pub enum Caller {
    Root,
    User(system::UserPrincipal),
}

impl Caller {
    pub fn is_readonly(&self) -> bool {
        matches!( self, Caller::User( p ) if !p.may_see_secrets() )
    }

    pub fn tenant_id(&self) -> &str {
        match self {
            Caller::Root => "*",
            Caller::User(p) => &p.tenant_id,
        }
    }

    pub fn is_global_scope(&self) -> bool {
        match self {
            Caller::Root => true,
            Caller::User(p) => p.is_global_scope(),
        }
    }

    pub fn can_access_tenant(&self, tenant_id: &str) -> bool {
        match self {
            Caller::Root => true,
            Caller::User(p) => p.can_access_tenant(tenant_id),
        }
    }

    pub fn has_capability(&self, cap: system::Capability) -> bool {
        match self {
            Caller::Root => true,
            Caller::User(p) => p.has_capability(cap),
        }
    }

    pub fn has_capability_for_tenant(&self, cap: system::Capability, tenant_id: &str) -> bool {
        match self {
            Caller::Root => true,
            Caller::User(p) => p.has_capability_for_tenant(cap, tenant_id),
        }
    }

    pub fn can_manage_identity(
        &self,
        target_tenant: &str,
        target_role: system::Role,
        target_perms: &[system::Capability],
    ) -> bool {
        match self {
            Caller::Root => true,
            Caller::User(p) => {
                p.can_manage_identity(target_tenant, target_role.as_str(), target_perms)
            }
        }
    }
}

impl<S: Sync> crate::web::FromRequest<S> for Caller {
    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Response> {
        req.extensions()
            .get::<Caller>()
            .cloned()
            .ok_or_else(unauthorized)
    }
}

pub fn presented_token(req: &Request) -> Option<String> {
    req.headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(|h| h.strip_prefix("Bearer ").unwrap_or(h).trim().to_string())
        .or_else(|| {
            req.headers()
                .get("x-api-token")
                .and_then(|h| h.to_str().ok())
                .map(|h| h.trim().to_string())
        })
        .filter(|s| !s.is_empty())
}

pub fn session_cookie(req: &Request) -> Option<String> {
    let raw = req.headers().get(header::COOKIE)?.to_str().ok()?;

    for part in raw.split(';') {
        let mut pair = part.trim().splitn(2, '=');

        if (pair.next() == Some("aether_session")) {
            return pair
                .next()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
        }
    }

    None
}

pub fn verify_origin_matches_host(origin_or_referer: &str, host_header: &str) -> bool {
    let host = host_header.trim();

    if (host.is_empty()
        || host.contains('/')
        || host.contains('@')
        || host.chars().any(|c| c.is_whitespace()))
    {
        return false;
    }

    let raw = origin_or_referer.trim();
    let after_scheme = if let Some(rest) = raw.strip_prefix("https://") {
        rest
    } else if let Some(rest) = raw.strip_prefix("http://") {
        rest
    } else {
        return false;
    };

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];

    if (authority.is_empty()
        || authority.contains('@')
        || authority.chars().any(|c| c.is_whitespace()))
    {
        return false;
    }

    authority.eq_ignore_ascii_case(host)
}

pub fn csrf_ok(req: &Request) -> bool {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    if (host.is_empty()) {
        return false;
    }

    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok())
    {
        return verify_origin_matches_host(origin, host);
    }

    if let Some(referer) = req
        .headers()
        .get(header::REFERER)
        .and_then(|h| h.to_str().ok())
    {
        return verify_origin_matches_host(referer, host);
    }

    false
}

pub fn is_tls_request_with_peer(
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
) -> bool {
    let trust_forwarded = peer_addr.is_some_and(|a| a.ip().is_loopback());

    if trust_forwarded
        && let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|h| h.to_str().ok())
        && let Some(first) = proto.split(',').next()
        && first.trim().eq_ignore_ascii_case("https")
    {
        return true;
    }

    false
}

pub fn is_tls_request(headers: &HeaderMap) -> bool {
    is_tls_request_with_peer(headers, None)
}

pub fn session_cookie_header(id: &str, clear: bool, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };

    if (clear) {
        return format!(
            "aether_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}"
        );
    }

    format!("aether_session={id}; HttpOnly; SameSite=Strict; Path=/{secure_attr}")
}

pub fn extract_client_ip_with_peer(
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
) -> String {
    let trust_forwarded = peer_addr.is_some_and(|a| a.ip().is_loopback());

    if trust_forwarded {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|h| h.to_str().ok())
            && let Some(first) = xff.split(',').next()
        {
            let trimmed = first.trim();

            if (trimmed.parse::<std::net::IpAddr>().is_ok()) {
                return trimmed.to_string();
            }
        }

        if let Some(real_ip) = headers.get("x-real-ip").and_then(|h| h.to_str().ok()) {
            let trimmed = real_ip.trim();

            if (trimmed.parse::<std::net::IpAddr>().is_ok()) {
                return trimmed.to_string();
            }
        }
    }

    if let Some(addr) = peer_addr {
        return addr.ip().to_string();
    }

    "local".to_string()
}

pub fn is_secret_read(path: &str) -> bool {
    path.contains("/env") || path.ends_with("/raw") || path.starts_with("/api/config")
}

pub fn is_log_or_event_stream(path: &str) -> bool {
    path == "/api/events"
        || path == "/api/instance/logs"
        || path.ends_with("/logs/stream")
        || (path.starts_with("/api/jobs/") && path.ends_with("/logs"))
        || path.ends_with("/egress")
        || path.ends_with("/egress/stream")
        || path.starts_with("/api/audit/logs")
}

pub fn is_global_only_route(path: &str) -> bool {
    path == "/api/config"
        || path == "/api/config/daemon/raw"
        || path == "/api/install-container-tool"
        || path == "/api/configure-runtime"
        || path == "/api/runtime/status"
        || path == "/api/runtime/install"
        || path.starts_with("/api/npm/")
        || path.starts_with("/api/service/")
        || path == "/api/certificates/clear"
        || path == "/api/daemon/logs/stream"
        || path == "/api/audit/logs"
        || path == "/api/doctor"
        || path == "/api/gc"
        || path == "/api/ingress/status"
        || path == "/api/ingress/routes"
        || path.starts_with("/api/ingress/routes/")
        || path == "/api/ingress/ca"
}

pub fn is_user_admin(path: &str) -> bool {
    path.starts_with("/api/users") || path.starts_with("/api/apikeys")
}

fn percent_decode_auth(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub(crate) fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(webergency_stack_core::json!({ "success": false, "error": message })),
    )
        .into_response()
}

const TARGET_ID_KEYS: &[&str] = &["instanceId", "instance_id", "id", "name"];

/// Inspects ALL target instance ID sources (path segment, query string, JSON body)
/// and rejects with `Err(400)` if two or more keys are present with conflicting values.
fn extract_target_instance_id(
    path: &str,
    query: Option<&str>,
    body: &[u8],
) -> Result<Option<String>, String> {
    if path.starts_with("/api/tasks")
        || path.starts_with("/api/jobs")
        || path.starts_with("/api/schedules")
        || path.starts_with("/api/usage")
        || path.starts_with("/api/receipts")
        || path.starts_with("/preview/")
        || path.starts_with("/api/npm/")
        || path.starts_with("/api/service/")
        || path.starts_with("/api/ingress/")
        || path == "/api/instance/create"
        || is_user_admin(path)
    {
        return Ok(None);
    }

    let mut found: Vec<(&str, String)> = Vec::new();

    if let Some(rest) = path.strip_prefix("/api/config/instance/") {
        let seg = rest.split('/').next().unwrap_or("").trim();
        if !seg.is_empty() {
            found.push(("path", percent_decode_auth(seg)));
        }
    } else if let Some(rest) = path.strip_prefix("/api/instance/") {
        let mut parts = rest.split('/');
        if let (Some(first), Some(_second)) = (parts.next(), parts.next()) {
            let seg = first.trim();
            if !seg.is_empty() && seg != "update" {
                found.push(("path", percent_decode_auth(seg)));
            }
        }
    }

    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && TARGET_ID_KEYS.contains(&k)
            {
                let decoded = percent_decode_auth(v).trim().to_string();
                if !decoded.is_empty() {
                    found.push((k, decoded));
                }
            }
        }
    }

    if !body.is_empty()
        && let Ok(val) = webergency_stack_core::codec::json::from_slice::<
            webergency_stack_core::codec::ConfigValue,
        >(body)
        && let Some(obj) = val.as_object()
    {
        for &key in TARGET_ID_KEYS {
            if let Some(raw) = obj.get(key).and_then(|v| v.as_str()) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    found.push((key, trimmed.to_string()));
                }
            }
        }
    }

    let Some((_, first_val)) = found.first() else {
        return Ok(None);
    };

    for (_, val) in found.iter().skip(1) {
        if val != first_val {
            return Err("Conflicting target instance identifiers in request".to_string());
        }
    }

    Ok(Some(first_val.clone()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PidOwner {
    Instance(String),
    Task { task_id: String, tenant_id: String },
}

fn parse_ppid_from_stat(stat_content: &str) -> Option<u32> {
    let close_paren = stat_content.rfind(')')?;
    let after = stat_content.get(close_paren + 1..)?.trim_start();
    let mut parts = after.split_whitespace();
    let _state = parts.next()?;
    let ppid_str = parts.next()?;
    ppid_str.parse::<u32>().ok()
}

fn extract_flag_value(cmdline: &str, flag: &str) -> Option<String> {
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        if *tok == flag
            && let Some(next) = tokens.get(idx + 1)
        {
            let trimmed = next.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        } else if let Some(val) = tok.strip_prefix(&format!("{}=", flag)) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn resolve_instance_id_from_raw(
    raw_id: &str,
    registry: &std::collections::HashMap<String, system::InstanceEntry>,
) -> Option<String> {
    let clean = raw_id.trim();
    if clean.is_empty() {
        return None;
    }
    if registry.contains_key(clean) {
        return Some(clean.to_string());
    }
    if let Ok(resolved) = system::resolve_instance_id(clean)
        && registry.contains_key(&resolved)
    {
        return Some(resolved);
    }
    if let Some(base) = clean.strip_suffix("_next")
        && registry.contains_key(base)
    {
        return Some(base.to_string());
    }
    if let Some((base, sfx)) = clean.rsplit_once('_')
        && sfx.chars().all(|c| c.is_ascii_digit())
        && registry.contains_key(base)
    {
        return Some(base.to_string());
    }
    if let Some((base, _)) = system::container::extract_instance_id_from_container_name(clean)
        && registry.contains_key(&base)
    {
        return Some(base);
    }
    None
}

fn resolve_owner_from_text(
    text: &str,
    registry: &std::collections::HashMap<String, system::InstanceEntry>,
    task_map: &std::collections::HashMap<String, (String, String)>,
) -> Option<PidOwner> {
    // 1. Check active task sessions first (`aether-task-<id>` contains underscores)
    for (task_id, (container_name, tenant_id)) in task_map {
        if text.contains(container_name) || text.contains(&format!("aether-task-{}", task_id)) {
            return Some(PidOwner::Task {
                task_id: task_id.clone(),
                tenant_id: tenant_id.clone(),
            });
        }
    }

    // 2. Check `aether-sandbox --id <inst>`
    if text.contains("aether-sandbox")
        && let Some(raw_id) = extract_flag_value(text, "--id")
    {
        if let Some(inst_id) = resolve_instance_id_from_raw(&raw_id, registry) {
            return Some(PidOwner::Instance(inst_id));
        }
        return Some(PidOwner::Instance(raw_id));
    }

    // 3. Check container name / cgroup token `aether-<name>`
    for tok in text.split(|c: char| c.is_whitespace() || c == '/' || c == ':' || c == ',') {
        let clean = tok
            .trim_start_matches("libpod-")
            .trim_start_matches("docker-")
            .trim_end_matches(".scope");
        if let Some(task_id) = clean.strip_prefix("aether-task-")
            && let Some((_, tenant_id)) = task_map.get(task_id)
        {
            return Some(PidOwner::Task {
                task_id: task_id.to_string(),
                tenant_id: tenant_id.clone(),
            });
        }
        if clean.starts_with("aether-")
            && let Some(inst_id) = resolve_instance_id_from_raw(clean, registry)
        {
            return Some(PidOwner::Instance(inst_id));
        }
    }

    // 4. Match registered instance IDs via existing process matcher
    for (inst_id, entry) in registry {
        if system::container::matches_instance_process(text, inst_id, None) {
            return Some(PidOwner::Instance(inst_id.clone()));
        }
        if let Some(ref sb) = entry.sandbox
            && let Some(ref reps) = sb.replica_sandboxes
        {
            for &rid in reps {
                if rid != sb.id
                    && system::container::matches_instance_process(
                        text,
                        &format!("{}_{}", inst_id, rid),
                        None,
                    )
                {
                    return Some(PidOwner::Instance(inst_id.clone()));
                }
            }
        }
    }

    None
}

pub fn resolve_pid_owner(
    pid: u32,
    task_sessions: &Arc<
        std::sync::Mutex<std::collections::HashMap<String, Arc<system::TaskSessionHandle>>>,
    >,
) -> Option<PidOwner> {
    if pid <= 1 {
        return None;
    }

    let registry = system::load_instance_registry();
    let task_map: std::collections::HashMap<String, (String, String)> = {
        let guard = task_sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .map(|(id, h)| (id.clone(), (h.container_name.clone(), h.tenant_id.clone())))
            .collect()
    };

    // 1. Check live process list snapshot
    let fast_procs = system::metrics::find_instance_processes_fast();
    if let Some(proc_info) = fast_procs.iter().find(|p| p.pid == pid)
        && let Some(owner) = resolve_owner_from_text(&proc_info.command, &registry, &task_map)
    {
        return Some(owner);
    }

    // 2. Inspect /proc/<pid>/{cmdline,cgroup} and walk up parent chain (up to 16 hops)
    let proc_root = std::path::Path::new("/proc");
    let mut current_pid = pid;
    for _ in 0..16 {
        let pid_dir = proc_root.join(current_pid.to_string());
        if !pid_dir.exists() {
            break;
        }
        if let Ok(cmdline_bytes) = std::fs::read(pid_dir.join("cmdline")) {
            let cmdline = String::from_utf8_lossy(&cmdline_bytes).replace('\0', " ");
            if let Some(owner) = resolve_owner_from_text(&cmdline, &registry, &task_map) {
                return Some(owner);
            }
        }
        if let Ok(cgroup_raw) = std::fs::read_to_string(pid_dir.join("cgroup"))
            && let Some(owner) = resolve_owner_from_text(&cgroup_raw, &registry, &task_map)
        {
            return Some(owner);
        }
        let stat_raw = match std::fs::read_to_string(pid_dir.join("stat")) {
            Ok(s) => s,
            Err(_) => break,
        };
        let ppid = match parse_ppid_from_stat(&stat_raw) {
            Some(p) if p > 1 && p != current_pid => p,
            _ => break,
        };
        current_pid = ppid;
    }

    None
}

pub fn authorize_pid_for_caller(
    caller: &Caller,
    pid: u32,
    expected_instance_id: Option<&str>,
    task_sessions: &Arc<
        std::sync::Mutex<std::collections::HashMap<String, Arc<system::TaskSessionHandle>>>,
    >,
) -> bool {
    if caller.is_global_scope() {
        return true;
    }

    let Some(owner) = resolve_pid_owner(pid, task_sessions) else {
        return false;
    };

    match owner {
        PidOwner::Instance(inst_id) => {
            if let Some(expected) = expected_instance_id {
                let resolved_expected =
                    system::resolve_instance_id(expected).unwrap_or_else(|_| expected.to_string());
                if inst_id != resolved_expected && inst_id != expected {
                    return false;
                }
            }
            caller.can_access_tenant(&system::get_instance_tenant(&inst_id))
        }
        PidOwner::Task { tenant_id, .. } => {
            if expected_instance_id.is_some() {
                return false;
            }
            caller.can_access_tenant(&tenant_id)
        }
    }
}

fn extract_pid_from_body(body: &[u8]) -> Option<u32> {
    if body.is_empty() {
        return None;
    }
    let val = webergency_stack_core::codec::json::from_slice::<
        webergency_stack_core::codec::ConfigValue,
    >(body)
    .ok()?;
    val.get("pid")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&p| p > 0)
}

pub fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(webergency_stack_core::json!( { "success": false, "error": "Unauthorized" } )),
    )
        .into_response()
}

pub fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(webergency_stack_core::json!( { "success": false, "error": "Forbidden" } )),
    )
        .into_response()
}

pub async fn auth_middleware(
    State(state): State<Arc<RwLock<DaemonState>>>,
    mut req: Request,
    next: Next,
) -> Response {
    let (store, machine_token, task_sessions) = {
        let guard = read_state(&state);
        (
            guard.identity.clone(),
            guard.machine_token.clone(),
            guard.task_sessions.clone(),
        )
    };

    let presented = presented_token(&req);
    let bearer_is_root = presented
        .as_ref()
        .zip(machine_token.as_ref())
        .map(|(got, expected)| system::constant_time_eq(got, expected))
        .unwrap_or(false);

    let (caller, via_cookie) = if bearer_is_root {
        (Caller::Root, false)
    } else if let Some(token) = presented.clone() {
        match store.validate_session(&token, system::unix_now()) {
            Ok(Some(principal)) => (Caller::User(principal), false),
            _ => return unauthorized(),
        }
    } else if let Some(id) = session_cookie(&req) {
        match store.validate_session(&id, system::unix_now()) {
            Ok(Some(principal)) => (Caller::User(principal), true),
            _ => return unauthorized(),
        }
    } else {
        return unauthorized();
    };

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let mutating =
        method != Method::get() && method != Method::head() && method != Method::options();

    if (mutating && via_cookie && !csrf_ok(&req)) {
        return forbidden();
    }

    if let Caller::User(ref principal) = caller {
        if path == "/api/session/sign-out" {
            req.extensions_mut().insert(caller);
            return next.run(req).await;
        }

        if path == "/metrics" || path == "/api/metrics" {
            if !principal.may_read_metrics() {
                return forbidden();
            }
            req.extensions_mut().insert(caller);
            return next.run(req).await;
        }

        if is_user_admin(&path) {
            if !principal.may_manage_users() {
                return forbidden();
            }
        } else if !mutating {
            if path == "/api/usage" {
                if !principal.may_read_state() && !principal.may_read_metrics() {
                    return forbidden();
                }
            } else if (path == "/api/state"
                || path == "/api/backups"
                || path.ends_with("/allowlist")
                || path.ends_with("/ports")
                || path.starts_with("/api/tasks")
                || path.starts_with("/api/jobs")
                || path.starts_with("/api/schedules")
                || path.starts_with("/api/receipts")
                || path == "/api/runtime/status"
                || path == "/api/doctor"
                || path == "/api/ingress/status"
                || path == "/api/ingress/ca")
                && !principal.may_read_state()
            {
                return forbidden();
            }

            if is_secret_read(&path) && !principal.may_see_secrets() {
                return forbidden();
            }

            if is_global_only_route(&path) && !principal.is_global_scope() {
                return forbidden();
            }

            if is_log_or_event_stream(&path)
                && !principal.has_capability(system::Capability::LogsRead)
                && !principal.may_see_secrets()
            {
                return forbidden();
            }
        } else {
            if !principal.may_change_state() {
                return forbidden();
            }

            if path == "/api/instance/create"
                || path == "/api/tasks"
                || path == "/api/tasks/run"
                || path == "/api/jobs"
                || path == "/api/schedules"
                || (path.starts_with("/api/tasks/") && path.ends_with("/fork"))
            {
                if !principal.may_create_pod() {
                    return forbidden();
                }

                if !req.body.is_empty()
                    && let Ok(val) = webergency_stack_core::codec::json::from_slice::<
                        webergency_stack_core::codec::ConfigValue,
                    >(&req.body)
                    && let Some(req_tenant) = val
                        .get_flexible("tenantId")
                        .or_else(|| val.get_flexible("tenant_id"))
                        .or_else(|| val.get_flexible("tenant"))
                        .and_then(|v| v.as_str())
                {
                    let trimmed = req_tenant.trim();
                    if !trimmed.is_empty() && !principal.can_access_tenant(trimmed) {
                        return forbidden();
                    }
                }
            } else if (path.starts_with("/api/tasks/")
                || path.starts_with("/api/jobs/")
                || path.starts_with("/api/schedules/"))
                && method == Method::delete()
            {
                if !principal.may_delete_pod() {
                    return forbidden();
                }
            } else if path.starts_with("/api/tasks/")
                || path.starts_with("/api/jobs/")
                || path.starts_with("/api/schedules/")
            {
                if !principal.may_update_pod() {
                    return forbidden();
                }
            } else if path == "/api/instance/remove" {
                if !principal.may_delete_pod() {
                    return forbidden();
                }
            } else if path == "/api/system/prune" {
                if !principal.may_delete_pod() || !principal.is_global_scope() {
                    return forbidden();
                }
            } else if path == "/api/instance/backup" || path == "/api/instance/restore" {
                if !principal.may_manage_backups() {
                    return forbidden();
                }
            } else if path == "/api/instance/logs" {
                if !principal.has_capability(system::Capability::LogsRead)
                    && !principal.may_see_secrets()
                {
                    return forbidden();
                }
            } else if path == "/api/npm/view"
                || path == "/api/instance/resolve-version"
                || path == "/api/instance/update/preview"
            {
                if !principal.may_update_pod() && !principal.may_create_pod() {
                    return forbidden();
                }
            } else if is_global_only_route(&path) {
                if !principal.has_capability(system::Capability::TenantAdmin)
                    || !principal.is_global_scope()
                {
                    return forbidden();
                }
            } else if path.starts_with("/api/config/instance/") {
                if !principal.may_update_pod() || !principal.may_see_secrets() {
                    return forbidden();
                }
            } else if !principal.may_update_pod() {
                return forbidden();
            }
        }

        let target_id = match extract_target_instance_id(&path, req.uri().query(), &req.body) {
            Ok(id) => id,
            Err(msg) => return bad_request(&msg),
        };

        if let Some(ref raw_id) = target_id {
            let resolved = system::resolve_instance_id(raw_id).unwrap_or_else(|_| raw_id.clone());
            let inst_tenant = system::get_instance_tenant(&resolved);
            if !principal.can_access_tenant(&inst_tenant) {
                return forbidden();
            }
        }

        if (path == "/api/kill" || path == "/api/stop" || path == "/api/instance/stop")
            && let Some(pid) = extract_pid_from_body(&req.body)
            && !authorize_pid_for_caller(&caller, pid, target_id.as_deref(), &task_sessions)
        {
            return forbidden();
        }
    } else if let Err(msg) = extract_target_instance_id(&path, req.uri().query(), &req.body) {
        return bad_request(&msg);
    }

    req.extensions_mut().insert(caller);
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::FromRequest;

    #[test]
    fn route_classification_helpers_cover_global_and_job_logs() {
        assert!(is_global_only_route("/api/config"));
        assert!(is_global_only_route("/api/config/daemon/raw"));
        assert!(is_global_only_route("/api/install-container-tool"));
        assert!(is_global_only_route("/api/configure-runtime"));
        assert!(is_global_only_route("/api/runtime/status"));
        assert!(is_global_only_route("/api/runtime/install"));
        assert!(is_global_only_route("/api/npm/registry"));
        assert!(is_global_only_route("/api/service/restart"));
        assert!(is_global_only_route("/api/certificates/clear"));
        assert!(is_global_only_route("/api/daemon/logs/stream"));
        assert!(is_global_only_route("/api/audit/logs"));
        assert!(is_global_only_route("/api/doctor"));
        assert!(is_global_only_route("/api/gc"));
        assert!(is_global_only_route("/api/ingress/status"));
        assert!(is_global_only_route("/api/ingress/routes"));
        assert!(is_global_only_route("/api/ingress/routes/atlas.example.com"));
        assert!(is_global_only_route("/api/ingress/ca"));
        assert!(!is_global_only_route("/api/config/instance/app1/env"));

        assert!(is_log_or_event_stream("/api/jobs/job_123/logs"));
        assert!(!is_log_or_event_stream("/api/jobs/job_123"));
    }

    #[test]
    fn caller_from_request_fails_closed_without_extension() {
        webergency_stack_core::rt::block_on(async {
            let mut req = Request::new(Method::get(), "/api/jobs".into());
            let res = Caller::from_request(&mut req, &()).await;
            assert!(res.is_err());
            assert_eq!(res.unwrap_err().status(), StatusCode::UNAUTHORIZED);
        });
    }
}
