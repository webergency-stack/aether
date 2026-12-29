use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson, json as core_json};
use webergency_stack_core::error::CodecError;

use crate::system::config::load_daemon_config;
use crate::system::ingress::send_sighup_to_ingress;
use crate::system::registry::{InstanceEntry, SandboxRegistryConfig};
use crate::system::utils::get_sandbox_ips;

/// Protocol version for the length-prefixed JSON daemon <-> ingress Unix socket protocol.
pub const INGRESS_IPC_VERSION: u32 = 1;

/// Maximum serialized JSON payload bytes per control frame (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Per-operation read/write timeout on the persistent synchronous IPC client socket.
pub const IPC_CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(250);

/// Lifecycle state pushed from `aether-daemon` / `aether-sandbox` to `aether-ingress`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressServiceState {
    Starting,
    Ready,
    Draining,
    Stopped,
}

impl IngressServiceState {
    pub fn as_str(&self) -> &'static str {
        match self {
            IngressServiceState::Starting => "starting",
            IngressServiceState::Ready => "ready",
            IngressServiceState::Draining => "draining",
            IngressServiceState::Stopped => "stopped",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "starting" => Ok(IngressServiceState::Starting),
            "ready" => Ok(IngressServiceState::Ready),
            "draining" => Ok(IngressServiceState::Draining),
            "stopped" => Ok(IngressServiceState::Stopped),
            other => Err(format!(
                "Invalid ingress service state '{}': expected starting, ready, draining, or stopped",
                other
            )),
        }
    }
}

impl ToJson for IngressServiceState {
    fn to_json(&self) -> ConfigValue {
        ConfigValue::String(self.as_str().to_string())
    }
}

impl FromJson for IngressServiceState {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let s = val.as_str().ok_or_else(|| {
            CodecError::from("Expected string for IngressServiceState")
        })?;
        IngressServiceState::parse(s).map_err(CodecError::from)
    }
}

/// Control messages sent from `aether-daemon` / `aether-sandbox` to `aether-ingress`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngressControlMsg {
    Reload {
        reason: Option<String>,
    },
    ServiceState {
        instance_id: String,
        hosts: Vec<String>,
        state: IngressServiceState,
        upstreams: Vec<String>,
    },
    CertsChanged {
        domains: Vec<String>,
    },
    Status,
    Ping,
}

impl ToJson for IngressControlMsg {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("v".to_string(), INGRESS_IPC_VERSION.to_json());
        match self {
            IngressControlMsg::Reload { reason } => {
                map.insert("op".to_string(), "reload".to_json());
                if let Some(r) = reason {
                    map.insert("reason".to_string(), r.to_json());
                }
            }
            IngressControlMsg::ServiceState {
                instance_id,
                hosts,
                state,
                upstreams,
            } => {
                map.insert("op".to_string(), "service_state".to_json());
                map.insert("instanceId".to_string(), instance_id.to_json());
                map.insert("hosts".to_string(), hosts.to_json());
                map.insert("state".to_string(), state.to_json());
                map.insert("upstreams".to_string(), upstreams.to_json());
            }
            IngressControlMsg::CertsChanged { domains } => {
                map.insert("op".to_string(), "certs_changed".to_json());
                map.insert("domains".to_string(), domains.to_json());
            }
            IngressControlMsg::Status => {
                map.insert("op".to_string(), "status".to_json());
            }
            IngressControlMsg::Ping => {
                map.insert("op".to_string(), "ping".to_json());
            }
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressControlMsg {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        if let Some(v) = val.get_as_opt::<u32>("v")?
            && v != INGRESS_IPC_VERSION
        {
            return Err(CodecError::from(format!(
                "Unsupported ingress IPC version {} (expected {})",
                v, INGRESS_IPC_VERSION
            )));
        }
        let op = val.get_as::<String>("op")?;
        match op.as_str() {
            "reload" => Ok(IngressControlMsg::Reload {
                reason: val.get_as_opt("reason")?,
            }),
            "service_state" => {
                let instance_id = if let Some(s) = val.get_as_opt::<String>("instanceId")? {
                    s
                } else {
                    val.get_as::<String>("instance_id")?
                };
                let hosts = val
                    .get_as_opt::<Vec<String>>("hosts")?
                    .unwrap_or_default();
                let state = val.get_as::<IngressServiceState>("state")?;
                let upstreams = val
                    .get_as_opt::<Vec<String>>("upstreams")?
                    .unwrap_or_default();
                Ok(IngressControlMsg::ServiceState {
                    instance_id,
                    hosts,
                    state,
                    upstreams,
                })
            }
            "certs_changed" => {
                let domains = val
                    .get_as_opt::<Vec<String>>("domains")?
                    .unwrap_or_default();
                Ok(IngressControlMsg::CertsChanged { domains })
            }
            "status" => Ok(IngressControlMsg::Status),
            "ping" => Ok(IngressControlMsg::Ping),
            other => Err(CodecError::from(format!(
                "Unknown ingress IPC op '{}'",
                other
            ))),
        }
    }
}

fn dual_get_num<T: FromJson>(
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

/// Live runtime telemetry reported by `aether-ingress` over the control socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngressRuntimeStats {
    pub pid: u32,
    pub uptime_secs: u64,
    pub control_rev: u64,
    pub active_routes: usize,
    pub held_requests: usize,
    pub total_retried: u64,
    pub total_held: u64,
    pub total_held_woken: u64,
    pub total_held_timed_out: u64,
    pub hot_cache_entries: usize,
    pub hot_cache_bytes: usize,
    pub hot_cache_hits: u64,
    pub starting_hosts: Vec<String>,
}

impl ToJson for IngressRuntimeStats {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("pid".to_string(), self.pid.to_json());
        map.insert("uptimeSecs".to_string(), self.uptime_secs.to_json());
        map.insert("controlRev".to_string(), self.control_rev.to_json());
        map.insert("activeRoutes".to_string(), self.active_routes.to_json());
        map.insert("heldRequests".to_string(), self.held_requests.to_json());
        map.insert("totalRetried".to_string(), self.total_retried.to_json());
        map.insert("totalHeld".to_string(), self.total_held.to_json());
        map.insert("totalHeldWoken".to_string(), self.total_held_woken.to_json());
        map.insert(
            "totalHeldTimedOut".to_string(),
            self.total_held_timed_out.to_json(),
        );
        map.insert(
            "hotCacheEntries".to_string(),
            self.hot_cache_entries.to_json(),
        );
        map.insert("hotCacheBytes".to_string(), self.hot_cache_bytes.to_json());
        map.insert("hotCacheHits".to_string(), self.hot_cache_hits.to_json());
        map.insert("startingHosts".to_string(), self.starting_hosts.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressRuntimeStats {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        Ok(Self {
            pid: dual_get_num(val, "pid", "pid")?.unwrap_or(0),
            uptime_secs: dual_get_num(val, "uptimeSecs", "uptime_secs")?.unwrap_or(0),
            control_rev: dual_get_num(val, "controlRev", "control_rev")?.unwrap_or(0),
            active_routes: dual_get_num(val, "activeRoutes", "active_routes")?.unwrap_or(0),
            held_requests: dual_get_num(val, "heldRequests", "held_requests")?.unwrap_or(0),
            total_retried: dual_get_num(val, "totalRetried", "total_retried")?.unwrap_or(0),
            total_held: dual_get_num(val, "totalHeld", "total_held")?.unwrap_or(0),
            total_held_woken: dual_get_num(val, "totalHeldWoken", "total_held_woken")?.unwrap_or(0),
            total_held_timed_out: dual_get_num(val, "totalHeldTimedOut", "total_held_timed_out")?
                .unwrap_or(0),
            hot_cache_entries: dual_get_num(val, "hotCacheEntries", "hot_cache_entries")?
                .unwrap_or(0),
            hot_cache_bytes: dual_get_num(val, "hotCacheBytes", "hot_cache_bytes")?.unwrap_or(0),
            hot_cache_hits: dual_get_num(val, "hotCacheHits", "hot_cache_hits")?.unwrap_or(0),
            starting_hosts: dual_get_num(val, "startingHosts", "starting_hosts")?
                .unwrap_or_default(),
        })
    }
}

/// Response frame returned by `aether-ingress` for every control command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngressControlAck {
    pub ok: bool,
    pub rev: u64,
    pub woken: usize,
    pub error: Option<String>,
    pub stats: Option<IngressRuntimeStats>,
}

impl ToJson for IngressControlAck {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("ok".to_string(), self.ok.to_json());
        map.insert("rev".to_string(), self.rev.to_json());
        map.insert("woken".to_string(), self.woken.to_json());
        if let Some(ref e) = self.error {
            map.insert("error".to_string(), e.to_json());
        }
        if let Some(ref st) = self.stats {
            map.insert("stats".to_string(), st.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for IngressControlAck {
    fn from_json(val: &ConfigValue) -> Result<Self, CodecError> {
        let stats = match val.get("stats") {
            Some(ConfigValue::Object(_)) => Some(IngressRuntimeStats::from_json(
                val.get("stats").unwrap(),
            )?),
            _ => None,
        };
        Ok(Self {
            ok: val.get_as_opt("ok")?.unwrap_or(false),
            rev: val.get_as_opt("rev")?.unwrap_or(0),
            woken: val.get_as_opt("woken")?.unwrap_or(0),
            error: val.get_as_opt("error")?,
            stats,
        })
    }
}

/// Encodes a [`ConfigValue`] as a 4-byte big-endian length-prefixed compact JSON frame.
pub fn encode_ipc_frame(val: &ConfigValue) -> Result<Vec<u8>, String> {
    let payload = core_json::to_json_string(val);
    let bytes = payload.as_bytes();
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "Ingress IPC frame too large ({} bytes > max {})",
            bytes.len(),
            MAX_IPC_FRAME_BYTES
        ));
    }
    let mut frame = Vec::with_capacity(4 + bytes.len());
    frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(bytes);
    Ok(frame)
}

/// Writes a length-prefixed JSON frame synchronously.
pub fn write_ipc_frame_sync<W: Write>(w: &mut W, val: &ConfigValue) -> Result<(), String> {
    let frame = encode_ipc_frame(val)?;
    w.write_all(&frame)
        .map_err(|e| format!("IPC write failed: {}", e))?;
    w.flush().map_err(|e| format!("IPC flush failed: {}", e))
}

/// Reads and parses a length-prefixed JSON frame synchronously.
/// Returns `Ok(None)` on clean EOF before the 4-byte length prefix.
pub fn read_ipc_frame_sync<R: Read>(r: &mut R) -> Result<Option<ConfigValue>, String> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("IPC length read failed: {}", e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "Invalid ingress IPC frame length {} (allowed 1..={})",
            len, MAX_IPC_FRAME_BYTES
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)
        .map_err(|e| format!("IPC payload read failed: {}", e))?;
    let text = std::str::from_utf8(&payload)
        .map_err(|e| format!("IPC payload invalid UTF-8: {}", e))?;
    core_json::parse_json(text)
        .map(Some)
        .map_err(|e| format!("IPC JSON parse failed: {}", e))
}

/// Resolves the control socket path (`AETHER_INGRESS_SOCKET` env override, else `config.ingress.control_socket`).
pub fn resolve_control_socket_path() -> PathBuf {
    if let Ok(env_path) = std::env::var("AETHER_INGRESS_SOCKET") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(load_daemon_config().ingress.control_socket)
}

/// Extracts normalized `(host, upstreams)` pairs for an instance entry, keeping
/// each port's upstreams strictly isolated to that port's host(s).
/// Resolves `(replica_index, ip, port)` tuples for an instance's replicas.
///
/// - `mode == "process"` (or legacy alias `"shared"`) with `count > 1`: single sandbox IP,
///   ports stepped as `base_port + i * step` (default `step = 1` when `0`).
/// - `mode == "pod"` (or any other multi-container mode) with `count > 1`: distinct sandbox IP
///   per replica from `replica_sandboxes` (falling back to `sb.id + i`), all on `base_port`.
/// - Otherwise (`count <= 1` or `None`): single `(0, ip, base_port)`.
pub fn resolve_replica_endpoints(
    sb: &SandboxRegistryConfig,
    base_port: u16,
) -> Vec<(usize, String, u16)> {
    if let Some(ref rep) = sb.replicas {
        let count = std::cmp::max(rep.count, 1) as usize;
        if count > 1 {
            if rep.mode == "process" || rep.mode == "shared" {
                let step = if rep.port_step == 0 { 1 } else { rep.port_step };
                let (_, ip) = get_sandbox_ips(sb.id);
                return (0..count)
                    .map(|i| {
                        let port = base_port.saturating_add(step.saturating_mul(i as u16));
                        (i, ip.clone(), port)
                    })
                    .collect();
            }
            return (0..count)
                .map(|i| {
                    let sbx_id = sb
                        .replica_sandboxes
                        .as_ref()
                        .and_then(|ids| ids.get(i).copied())
                        .unwrap_or_else(|| sb.id.saturating_add(i as u32));
                    let (_, ip) = get_sandbox_ips(sbx_id);
                    (i, ip, base_port)
                })
                .collect();
        }
    }

    let (_, ip) = get_sandbox_ips(sb.id);
    vec![(0, ip, base_port)]
}

/// Resolves deduplicated upstream `http://<ip>:<port>` URLs for an instance entry,
/// filtering to replicas marked `"HEALTHY"` in `replica_health` whenever at least one
/// replica is healthy. Falls back to all resolved endpoints during initial boot or when
/// no replica is currently marked `"HEALTHY"`.
pub fn resolve_healthy_replica_upstreams(entry: &InstanceEntry, base_port: u16) -> Vec<String> {
    let Some(ref sb) = entry.sandbox else {
        return Vec::new();
    };
    let endpoints = resolve_replica_endpoints(sb, base_port);
    let has_healthy = entry.replica_health.as_ref().is_some_and(|map| {
        endpoints.iter().any(|(idx, _, _)| {
            map.get(&idx.to_string())
                .is_some_and(|s| s.eq_ignore_ascii_case("HEALTHY"))
        })
    });

    let mut out = Vec::with_capacity(endpoints.len());
    for (idx, ip, port) in endpoints {
        if has_healthy
            && !entry
                .replica_health
                .as_ref()
                .and_then(|m| m.get(&idx.to_string()))
                .is_some_and(|s| s.eq_ignore_ascii_case("HEALTHY"))
        {
            continue;
        }
        let u = format!("http://{}:{}", ip, port);
        if !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

pub fn resolve_instance_host_upstreams(entry: &InstanceEntry) -> Vec<(String, Vec<String>)> {
    let Some(ref sb) = entry.sandbox else {
        return Vec::new();
    };
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    let push_host = |list: &mut Vec<(String, Vec<String>)>, raw: &str, ups: Vec<String>| {
        let h = crate::system::ingress::normalize_ingress_host(raw);
        if h.is_empty() {
            return;
        }
        if let Some((_, existing)) = list.iter_mut().find(|(eh, _)| eh == &h) {
            for u in ups {
                if !existing.contains(&u) {
                    existing.push(u);
                }
            }
        } else {
            list.push((h, ups));
        }
    };

    if sb.is_pure_static() {
        if let Some(d) = sb.static_config.as_ref().and_then(|s| s.domain.as_ref()) {
            push_host(&mut groups, d, Vec::new());
        }
        let mut sorted_keys: Vec<&String> = sb.ports.keys().collect();
        sorted_keys.sort();
        for k in sorted_keys {
            if let Some(url) = sb.ports.get(k) {
                push_host(&mut groups, url, Vec::new());
            }
        }
        return groups;
    }

    let mut sorted_keys: Vec<&String> = sb.ports.keys().collect();
    sorted_keys.sort();
    for k in sorted_keys {
        let Some(url) = sb.ports.get(k) else {
            continue;
        };
        let mut ups = Vec::new();
        if let Ok(base_port) = k.parse::<u16>() {
            ups = resolve_healthy_replica_upstreams(entry, base_port);
        }
        push_host(&mut groups, url, ups);
    }

    if let Some(d) = sb.static_config.as_ref().and_then(|s| s.domain.as_ref()) {
        push_host(&mut groups, d, Vec::new());
    }
    groups
}

/// Pushes an instance's lifecycle state per `(host, upstreams)` group so multi-port
/// instances never cross-route traffic between ports.
pub fn notify_instance_service_state(
    instance_id: &str,
    entry: &InstanceEntry,
    state: IngressServiceState,
) {
    let groups = resolve_instance_host_upstreams(entry);
    if groups.is_empty() {
        notify_ingress_reload();
        return;
    }
    for (host, ups) in groups {
        let send_ups: &[String] = match state {
            IngressServiceState::Starting | IngressServiceState::Stopped => &[],
            IngressServiceState::Ready | IngressServiceState::Draining => &ups,
        };
        notify_ingress_service_state(instance_id, &[host], state, send_ups);
    }
}

/// Extracts normalized hostnames and upstream `http://<ip>:<port>` URLs for an instance entry.
pub fn resolve_instance_hosts_and_upstreams(entry: &InstanceEntry) -> (Vec<String>, Vec<String>) {
    let mut hosts = Vec::new();
    let mut upstreams = Vec::new();
    for (h, ups) in resolve_instance_host_upstreams(entry) {
        if !hosts.contains(&h) {
            hosts.push(h);
        }
        for u in ups {
            if !upstreams.contains(&u) {
                upstreams.push(u);
            }
        }
    }
    (hosts, upstreams)
}

#[cfg(unix)]
fn persistent_client() -> &'static Mutex<Option<(PathBuf, std::os::unix::net::UnixStream)>> {
    static CLIENT: OnceLock<Mutex<Option<(PathBuf, std::os::unix::net::UnixStream)>>> =
        OnceLock::new();
    CLIENT.get_or_init(|| Mutex::new(None))
}

/// Sends a control message to `socket_path` over a persistent auto-reconnecting Unix socket.
/// Retries once cleanly with a fresh connection if the cached socket was closed or reset.
#[cfg(unix)]
pub fn send_ingress_control_msg_at(
    socket_path: &Path,
    msg: &IngressControlMsg,
) -> Result<IngressControlAck, String> {
    use std::os::unix::net::UnixStream;

    let msg_json = msg.to_json();
    let mut guard = persistent_client()
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    for attempt in 0..2 {
        let need_connect = match guard.as_ref() {
            Some((cached_path, _)) => cached_path.as_path() != socket_path,
            None => true,
        };
        if need_connect {
            let stream = UnixStream::connect(socket_path).map_err(|e| {
                format!(
                    "Failed connecting to ingress control socket '{}': {}",
                    socket_path.display(),
                    e
                )
            })?;
            let _ = stream.set_read_timeout(Some(IPC_CLIENT_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IPC_CLIENT_IO_TIMEOUT));
            *guard = Some((socket_path.to_path_buf(), stream));
        }

        let res = if let Some((_, ref mut stream)) = *guard {
            write_ipc_frame_sync(stream, &msg_json).and_then(|()| {
                match read_ipc_frame_sync(stream)? {
                    Some(val) => IngressControlAck::from_json(&val)
                        .map_err(|e| format!("Invalid IPC ack: {}", e)),
                    None => Err("Ingress control socket closed before ack".to_string()),
                }
            })
        } else {
            Err("Ingress control socket unavailable".to_string())
        };

        match res {
            Ok(ack) => return Ok(ack),
            Err(err) => {
                // Drop broken/stale cached socket and retry once with a fresh connection.
                *guard = None;
                if attempt == 1 {
                    return Err(err);
                }
            }
        }
    }

    Err("Ingress control socket send failed".to_string())
}

#[cfg(not(unix))]
pub fn send_ingress_control_msg_at(
    _socket_path: &Path,
    _msg: &IngressControlMsg,
) -> Result<IngressControlAck, String> {
    Err("Unix domain sockets are not supported on this platform".to_string())
}

/// Sends a control message to the configured `aether-ingress` control socket.
pub fn send_ingress_control_msg(msg: &IngressControlMsg) -> Result<IngressControlAck, String> {
    let sock = resolve_control_socket_path();
    send_ingress_control_msg_at(&sock, msg)
}

/// Sends a reload notification over the control socket, falling back to Linux `SIGHUP`.
pub fn notify_ingress_reload() {
    if send_ingress_control_msg(&IngressControlMsg::Reload { reason: None }).is_err() {
        send_sighup_to_ingress();
    }
}

/// Sends a reload notification with a diagnostic reason string, falling back to Linux `SIGHUP`.
pub fn notify_ingress_reload_with_reason(reason: &str) {
    let msg = IngressControlMsg::Reload {
        reason: Some(reason.to_string()),
    };
    if send_ingress_control_msg(&msg).is_err() {
        send_sighup_to_ingress();
    }
}

/// Pushes an instance lifecycle event (`Starting`/`Ready`/`Draining`/`Stopped`) to `aether-ingress`.
/// Falls back to Linux `SIGHUP` when the control socket is unreachable.
pub fn notify_ingress_service_state(
    instance_id: &str,
    hosts: &[String],
    state: IngressServiceState,
    upstreams: &[String],
) {
    let msg = IngressControlMsg::ServiceState {
        instance_id: instance_id.to_string(),
        hosts: hosts.to_vec(),
        state,
        upstreams: upstreams.to_vec(),
    };
    if send_ingress_control_msg(&msg).is_err() {
        send_sighup_to_ingress();
    }
}

/// Notifies `aether-ingress` that custom or managed certificates changed on disk.
pub fn notify_ingress_certs_changed(domains: &[String]) {
    let msg = IngressControlMsg::CertsChanged {
        domains: domains.to_vec(),
    };
    if send_ingress_control_msg(&msg).is_err() {
        send_sighup_to_ingress();
    }
}

/// Queries live runtime telemetry from `aether-ingress` over the control socket.
pub fn query_ingress_runtime_stats() -> Option<IngressRuntimeStats> {
    match send_ingress_control_msg(&IngressControlMsg::Status) {
        Ok(ack) if ack.ok => ack.stats,
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_frame_roundtrip_and_oversize_guard() {
        let msg = IngressControlMsg::ServiceState {
            instance_id: "ramp-api".to_string(),
            hosts: vec!["api.ramp.global".to_string()],
            state: IngressServiceState::Ready,
            upstreams: vec!["http://10.88.0.5:3000".to_string()],
        };
        let encoded = encode_ipc_frame(&msg.to_json()).unwrap();
        let mut cursor = io::Cursor::new(encoded);
        let decoded = read_ipc_frame_sync(&mut cursor).unwrap().unwrap();
        assert_eq!(IngressControlMsg::from_json(&decoded).unwrap(), msg);

        // Oversize frame rejected on encode and decode.
        let huge = ConfigValue::String("x".repeat(MAX_IPC_FRAME_BYTES + 16));
        assert!(encode_ipc_frame(&huge).is_err());

        let mut bad_len = Vec::new();
        bad_len.extend_from_slice(&((MAX_IPC_FRAME_BYTES + 1) as u32).to_be_bytes());
        assert!(read_ipc_frame_sync(&mut io::Cursor::new(bad_len)).is_err());
    }

    #[test]
    fn ipc_messages_and_ack_json_roundtrip() {
        for msg in [
            IngressControlMsg::Reload {
                reason: Some("route_upsert".to_string()),
            },
            IngressControlMsg::Reload { reason: None },
            IngressControlMsg::ServiceState {
                instance_id: "web".to_string(),
                hosts: vec!["web.example.com".to_string()],
                state: IngressServiceState::Starting,
                upstreams: vec![],
            },
            IngressControlMsg::CertsChanged {
                domains: vec!["a.example.com".to_string()],
            },
            IngressControlMsg::Status,
            IngressControlMsg::Ping,
        ] {
            let back = IngressControlMsg::from_json(&msg.to_json()).unwrap();
            assert_eq!(back, msg);
        }

        let ack = IngressControlAck {
            ok: true,
            rev: 42,
            woken: 7,
            error: None,
            stats: Some(IngressRuntimeStats {
                pid: 1234,
                uptime_secs: 99,
                control_rev: 42,
                active_routes: 5,
                held_requests: 2,
                total_retried: 11,
                total_held: 6,
                total_held_woken: 4,
                total_held_timed_out: 0,
                hot_cache_entries: 3,
                hot_cache_bytes: 8192,
                hot_cache_hits: 15,
                starting_hosts: vec!["boot.example.com".to_string()],
            }),
        };
        let back = IngressControlAck::from_json(&ack.to_json()).unwrap();
        assert_eq!(back, ack);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_uds_client_reuses_socket_and_reconnects_after_restart() {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static SEQ: AtomicUsize = AtomicUsize::new(0);
        // Keep path short for macOS 104-byte sun_path limit.
        let sock_path = PathBuf::from(format!(
            "/tmp/aether-ipc-t-{}-{}.sock",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&sock_path);

        let listener1 = UnixListener::bind(&sock_path).unwrap();
        let p1 = sock_path.clone();
        let t1 = std::thread::spawn(move || {
            let (mut conn, _) = listener1.accept().unwrap();
            // Expect 2 messages over the same persistent connection.
            for rev in [1u64, 2u64] {
                let raw = read_ipc_frame_sync(&mut conn).unwrap().unwrap();
                let _ = IngressControlMsg::from_json(&raw).unwrap();
                let ack = IngressControlAck {
                    ok: true,
                    rev,
                    woken: 0,
                    error: None,
                    stats: None,
                };
                write_ipc_frame_sync(&mut conn, &ack.to_json()).unwrap();
            }
            drop(conn);
            drop(listener1);
            let _ = std::fs::remove_file(&p1);
        });

        let a1 = send_ingress_control_msg_at(&sock_path, &IngressControlMsg::Ping).unwrap();
        assert!(a1.ok && a1.rev == 1);
        let a2 = send_ingress_control_msg_at(
            &sock_path,
            &IngressControlMsg::Reload {
                reason: Some("test".to_string()),
            },
        )
        .unwrap();
        assert!(a2.ok && a2.rev == 2);
        t1.join().unwrap();

        // Simulate ingress restart: bind new listener on the same path.
        let listener2 = UnixListener::bind(&sock_path).unwrap();
        let t2 = std::thread::spawn(move || {
            let (mut conn, _) = listener2.accept().unwrap();
            let raw = read_ipc_frame_sync(&mut conn).unwrap().unwrap();
            let _ = IngressControlMsg::from_json(&raw).unwrap();
            let ack = IngressControlAck {
                ok: true,
                rev: 99,
                woken: 3,
                error: None,
                stats: None,
            };
            write_ipc_frame_sync(&mut conn, &ack.to_json()).unwrap();
        });

        let a3 = send_ingress_control_msg_at(&sock_path, &IngressControlMsg::Ping).unwrap();
        assert!(a3.ok && a3.rev == 99 && a3.woken == 3);
        t2.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn resolve_instance_host_upstreams_isolates_multi_port_hosts() {
        use crate::system::registry::{InstanceEvents, SandboxRegistryConfig};
        use std::collections::HashMap;

        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "https://api.local".to_string());
        ports.insert("8080".to_string(), "https://admin.local".to_string());

        let entry = InstanceEntry {
            name: "multi".to_string(),
            package: "multi-pkg".to_string(),
            version: "1.0.0".to_string(),
            enabled: true,
            events: InstanceEvents {
                created: "2026-01-01T00:00:00Z".to_string(),
                updated: "2026-01-01T00:00:00Z".to_string(),
                started: None,
                stopped: None,
            },
            sandbox: Some(SandboxRegistryConfig {
                id: 5,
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
                replicas: None,
                replica_sandboxes: None,
                static_config: None,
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
        };

        let (_, ip) = get_sandbox_ips(5);
        let groups = resolve_instance_host_upstreams(&entry);
        assert_eq!(groups.len(), 2);
        let api_ups = &groups.iter().find(|(h, _)| h == "api.local").unwrap().1;
        let admin_ups = &groups.iter().find(|(h, _)| h == "admin.local").unwrap().1;
        assert_eq!(api_ups, &vec![format!("http://{}:3000", ip)]);
        assert_eq!(admin_ups, &vec![format!("http://{}:8080", ip)]);
    }

    #[test]
    fn resolve_replica_endpoints_and_health_gating_cover_process_and_pod_modes() {
        use crate::system::manifest::ReplicasConfig;
        use crate::system::registry::{InstanceEvents, SandboxRegistryConfig};
        use std::collections::HashMap;

        let make_entry = |mode: &str, replica_sandboxes: Option<Vec<u32>>| {
            let mut ports = HashMap::new();
            ports.insert("3003".to_string(), "https://app3.local".to_string());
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
                    id: 10,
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
                    replica_sandboxes,
                    static_config: None,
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
            }
        };

        let (_, ip10) = get_sandbox_ips(10);
        let (_, ip11) = get_sandbox_ips(11);
        let (_, ip12) = get_sandbox_ips(12);

        // process mode: single IP, stepped ports
        let mut proc_entry = make_entry("process", None);
        let proc_eps = resolve_replica_endpoints(proc_entry.sandbox.as_ref().unwrap(), 3003);
        assert_eq!(
            proc_eps,
            vec![
                (0, ip10.clone(), 3003),
                (1, ip10.clone(), 3004),
                (2, ip10.clone(), 3005),
            ]
        );
        assert_eq!(
            resolve_healthy_replica_upstreams(&proc_entry, 3003),
            vec![
                format!("http://{}:3003", ip10),
                format!("http://{}:3004", ip10),
                format!("http://{}:3005", ip10),
            ]
        );

        // health gating drops unhealthy replica 1 when siblings are healthy
        let mut health = HashMap::new();
        health.insert("0".to_string(), "HEALTHY".to_string());
        health.insert("1".to_string(), "UNHEALTHY".to_string());
        health.insert("2".to_string(), "HEALTHY".to_string());
        proc_entry.replica_health = Some(health);
        assert_eq!(
            resolve_healthy_replica_upstreams(&proc_entry, 3003),
            vec![
                format!("http://{}:3003", ip10),
                format!("http://{}:3005", ip10),
            ]
        );

        // pod mode: 3 distinct IPs, ALL base port 3003
        let mut pod_entry = make_entry("pod", Some(vec![10, 11, 12]));
        let pod_eps = resolve_replica_endpoints(pod_entry.sandbox.as_ref().unwrap(), 3003);
        assert_eq!(
            pod_eps,
            vec![
                (0, ip10.clone(), 3003),
                (1, ip11.clone(), 3003),
                (2, ip12.clone(), 3003),
            ]
        );

        // when none are marked HEALTHY, fall back to all 3 endpoints
        let mut all_bad = HashMap::new();
        all_bad.insert("0".to_string(), "UNHEALTHY".to_string());
        all_bad.insert("1".to_string(), "UNHEALTHY".to_string());
        all_bad.insert("2".to_string(), "UNHEALTHY".to_string());
        pod_entry.replica_health = Some(all_bad);
        assert_eq!(
            resolve_healthy_replica_upstreams(&pod_entry, 3003),
            vec![
                format!("http://{}:3003", ip10),
                format!("http://{}:3003", ip11),
                format!("http://{}:3003", ip12),
            ]
        );
    }
}
