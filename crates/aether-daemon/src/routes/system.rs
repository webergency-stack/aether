use crate::auth::Caller;
use crate::procfs::validate_allowed_service;
use crate::state::{
    ActionResponse, DaemonEvent, DaemonState, UsageSample, broadcast_event, read_state,
};
use crate::web::{
    CancellationToken, IntoResponse, Json, KeepAlive, Query, Request, Response, Sse, State,
    StatusCode, header,
};
use aether_common::system::System;
use aether_common::{npm, system};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use webergency_stack_core::codec::json as json_engine;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::json;
use webergency_stack_core::rt::select;
use webergency_stack_core::rt::sync::{broadcast, mpsc};
use webergency_stack_core::rt::task::{spawn, spawn_blocking};
use webergency_stack_core::rt::time::{MissedTickBehavior, interval};

#[derive(Debug, Clone, Default)]
pub struct StateQuery {
    pub view_mode: Option<String>,
    pub selected_instance: Option<String>,
    pub selected_pid: Option<u32>,
    pub selected_service: Option<String>,
    pub log_lines_count: Option<usize>,
    pub tenant: Option<String>,
}

impl FromJson for StateQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(StateQuery {
            view_mode: val
                .get_flexible("viewMode")
                .or_else(|| val.get_flexible("view_mode"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
            selected_instance: val
                .get_flexible("selectedInstance")
                .or_else(|| val.get_flexible("selected_instance"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
            selected_pid: val
                .get_flexible("selectedPid")
                .or_else(|| val.get_flexible("selected_pid"))
                .and_then(|v| v.as_u64())
                .map(|n| n as u32),
            selected_service: val
                .get_flexible("selectedService")
                .or_else(|| val.get_flexible("selected_service"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
            log_lines_count: val
                .get_flexible("logLinesCount")
                .or_else(|| val.get_flexible("log_lines_count"))
                .and_then(|v| v.as_usize()),
            tenant: val
                .get_flexible("tenant")
                .or_else(|| val.get_flexible("tenantId"))
                .or_else(|| val.get_flexible("tenant_id"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
        })
    }
}

pub(crate) fn matches_replica_filter(line: &str, replica_idx: usize) -> bool {
    let w_tag = format!("[Worker {}]", replica_idx);
    let r_tag = format!("[Replica {}]", replica_idx);
    line.contains(&w_tag) || line.contains(&r_tag)
}

pub(crate) fn read_last_lines(path: &Path, num_lines: usize) -> std::io::Result<Vec<String>> {
    read_last_lines_filtered(path, num_lines, None)
}

pub(crate) fn read_last_lines_filtered(
    path: &Path,
    num_lines: usize,
    replica: Option<usize>,
) -> std::io::Result<Vec<String>> {
    let mut file = fs::File::open(path)?;
    let file_size = file.metadata()?.len();
    if file_size == 0 {
        return Ok(Vec::new());
    }

    let mut buffer = Vec::new();
    let mut pos = file_size;
    let mut newlines = 0;
    let chunk_size = 4096;
    let mut current_chunk = vec![0; chunk_size];

    let max_buffer = if replica.is_some() {
        2 * 1024 * 1024
    } else {
        512 * 1024
    };
    let line_budget = if replica.is_some() {
        num_lines * 10
    } else {
        num_lines
    };

    loop {
        let read_size = if pos < chunk_size as u64 {
            pos as usize
        } else {
            chunk_size
        };

        pos -= read_size as u64;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut current_chunk[..read_size])?;

        for i in (0..read_size).rev() {
            let b = current_chunk[i];
            buffer.push(b);
            if b == b'\n' {
                newlines += 1;
                if newlines > line_budget {
                    buffer.pop();
                    break;
                }
            }
        }

        if newlines > line_budget || pos == 0 || buffer.len() >= max_buffer {
            break;
        }
    }

    buffer.reverse();
    let content = String::from_utf8_lossy(&buffer);
    let mut lines: Vec<String> = content
        .lines()
        .filter(|line| {
            if let Some(r_idx) = replica {
                matches_replica_filter(line, r_idx)
            } else {
                true
            }
        })
        .map(|s| s.to_string())
        .collect();

    if lines.len() > num_lines {
        let start = lines.len() - num_lines;
        lines = lines[start..].to_vec();
    }
    Ok(lines)
}

#[cfg(test)]
static TEST_SSE_KEEPALIVE_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(15_000);

#[cfg(test)]
pub(crate) fn set_test_sse_keepalive_ms(ms: u64) {
    TEST_SSE_KEEPALIVE_MS.store(ms, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn default_sse_keepalive() -> KeepAlive {
    #[cfg(test)]
    let dur =
        Duration::from_millis(TEST_SSE_KEEPALIVE_MS.load(std::sync::atomic::Ordering::Relaxed));
    #[cfg(not(test))]
    let dur = Duration::from_secs(15);
    KeepAlive::new().interval(dur)
}

pub(crate) async fn create_log_stream(
    log_path: std::path::PathBuf,
    cancel_token: CancellationToken,
) -> Response {
    create_log_stream_filtered(log_path, None, cancel_token).await
}

pub(crate) async fn create_log_stream_filtered(
    log_path: std::path::PathBuf,
    replica: Option<usize>,
    cancel_token: CancellationToken,
) -> Response {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
    let cancel_for_task = cancel_token.clone();

    spawn(async move {
        let mut last_offset = 0u64;
        let mut current_file: Option<std::fs::File> = std::fs::File::open(&log_path).ok();

        if let Some(ref mut file) = current_file
            && let Ok(metadata) = file.metadata()
        {
            let file_len = metadata.len();
            let seek_start = file_len.saturating_sub(16384);
            let _ = file.seek(SeekFrom::Start(seek_start));
            let mut buf = vec![0u8; (file_len - seek_start) as usize];
            if file.read_exact(&mut buf).is_ok() {
                let content = String::from_utf8_lossy(&buf);
                for line in content.lines() {
                    if let Some(r_idx) = replica
                        && !matches_replica_filter(line, r_idx)
                    {
                        continue;
                    }
                    let data = json!({ "line": line }).to_string();
                    if tx
                        .send(format!("data: {}\n\n", data).into_bytes())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            last_offset = file_len;
        }

        let mut poll_interval = interval(Duration::from_millis(250));
        poll_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            select! {
                _ = cancel_for_task.cancelled() => {
                    break;
                },
                _ = poll_interval.tick() => {
                    if current_file.is_none() {
                        current_file = std::fs::File::open(&log_path).ok();
                    }

                    if let Some(ref mut file) = current_file {
                        if let Ok(meta) = file.metadata() {
                            let cur_len = meta.len();
                            if cur_len < last_offset {
                                last_offset = 0;
                                let _ = file.seek(SeekFrom::Start(0));
                            }
                            if cur_len > last_offset {
                                let _ = file.seek(SeekFrom::Start(last_offset));
                                let to_read = std::cmp::min(cur_len - last_offset, 65536) as usize;
                                let mut buf = vec![0u8; to_read];
                                if let Ok(read_bytes) = file.read(&mut buf)
                                    && read_bytes > 0 {
                                        last_offset += read_bytes as u64;
                                        let text = String::from_utf8_lossy(&buf[..read_bytes]);
                                        for line in text.lines() {
                                            if !line.is_empty() {
                                                if let Some(r_idx) = replica
                                                    && !matches_replica_filter(line, r_idx) {
                                                        continue;
                                                    }
                                                let data = json!({ "line": line }).to_string();
                                                if tx.send(format!("data: {}\n\n", data).into_bytes()).await.is_err() {
                                                    return;
                                                }
                                            }
                                        }
                                    }
                            }
                        } else {
                            current_file = None;
                        }
                    }
                },
            }
        }
    });

    Sse::new(Response::sse(rx))
        .keep_alive(default_sse_keepalive())
        .with_cancel_token(cancel_token)
        .into_response()
}

pub async fn handle_dashboard_index() -> Response {
    let dist = std::path::PathBuf::from(
        std::env::var("AETHER_DASHBOARD_DIST")
            .unwrap_or_else(|_| "aether-dashboard/dist".to_string()),
    );
    let index = dist.join("index.html");
    if let Ok(raw) = spawn_blocking(move || std::fs::read_to_string(&index))
        .await
        .unwrap_or(Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing",
        )))
    {
        return ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], raw).into_response();
    }
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "<!doctype html><title>Aether</title><p>Sign in</p>",
    )
        .into_response()
}

pub async fn handle_events_sse(State(state): State<Arc<RwLock<DaemonState>>>) -> Response {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (mut rx, cancel_token) = {
        let guard = read_state(&state);
        guard
            .last_client_active
            .store(now_secs, std::sync::atomic::Ordering::Relaxed);
        (guard.event_tx.subscribe(), guard.cancel_token.clone())
    };

    let init_event = DaemonEvent::Connected {
        version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp: now_secs,
    };

    let (tx, rx_mpsc) = mpsc::channel::<Vec<u8>>(64);
    let cancel_for_task = cancel_token.clone();

    spawn(async move {
        let init_json = json_engine::to_string(&init_event);
        if tx
            .send(format!("data: {}\n\n", init_json).into_bytes())
            .await
            .is_err()
        {
            return;
        }

        loop {
            select! {
                _ = cancel_for_task.cancelled() => {
                    break;
                },
                msg = rx.recv() => {
                    match msg {
                        Ok(event) => {
                            let json = json_engine::to_string(&event);
                            if tx.send(format!("data: {}\n\n", json).into_bytes()).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::RecvError::Lagged(_)) => continue,
                        Err(broadcast::RecvError::Closed) => break,
                    }
                },
            }
        }
    });

    Sse::new(Response::sse(rx_mpsc))
        .keep_alive(default_sse_keepalive())
        .with_cancel_token(cancel_token)
        .into_response()
}

pub async fn handle_state(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Query(params): Query<StateQuery>,
    req: Request,
) -> Json<ConfigValue> {
    let caller = req
        .extensions()
        .get::<Caller>()
        .cloned()
        .unwrap_or(Caller::Root);
    let is_readonly = caller.is_readonly();
    let requested_tenant = params.tenant.clone();

    let view_mode = params.view_mode.unwrap_or_else(|| "processes".to_string());
    let selected_instance = params.selected_instance.unwrap_or_default();
    let selected_pid = params.selected_pid.unwrap_or(0);
    let selected_service = params.selected_service.unwrap_or_default();
    let log_lines_count = params.log_lines_count.unwrap_or(30);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (
        snapshot,
        mut selected_connections,
        instance_history,
        instance_network_history,
        found_log_path,
    ) = {
        let state_read = read_state(&state);
        state_read
            .last_client_active
            .store(now_secs, std::sync::atomic::Ordering::Relaxed);
        state_read.client_wants_services.store(
            view_mode == "services",
            std::sync::atomic::Ordering::Relaxed,
        );
        state_read.client_wants_processes.store(
            view_mode == "processes",
            std::sync::atomic::Ordering::Relaxed,
        );

        let snapshot = state_read.cached_snapshot.clone();
        let instances_arc = state_read.instances.clone();
        let mut selected_connections: Vec<system::ConnectionInfo> = Vec::new();
        let mut instance_history: Vec<UsageSample> = Vec::new();
        let mut instance_network_history: Vec<String> = Vec::new();
        let mut found_log_path: Option<String> = None;

        if (view_mode == "instances" || view_mode == "pods")
            && !selected_instance.is_empty()
            && let Some(instance) = instances_arc.iter().find(|p| p.id == selected_instance)
            && caller.can_access_tenant(&system::get_instance_tenant(&instance.id))
        {
            if instance.status == "RUNNING" {
                selected_connections = state_read
                    .previous_connections
                    .get(&instance.id)
                    .cloned()
                    .unwrap_or_default();
            }

            instance_history = state_read
                .instance_history
                .get(&instance.id)
                .cloned()
                .unwrap_or_default();
            instance_network_history = state_read
                .instance_network_history
                .get(&instance.id)
                .cloned()
                .unwrap_or_default();

            found_log_path = Some(instance.log_path.clone());
        }

        (
            snapshot,
            selected_connections,
            instance_history,
            instance_network_history,
            found_log_path,
        )
    };

    let mut instance_log_lines: Vec<String> = Vec::new();
    let mut aether_log_lines: Vec<String> = Vec::new();

    if (view_mode == "instances" || view_mode == "pods") && !selected_instance.is_empty() {
        if let Some(log_path_str) = found_log_path {
            if !is_readonly && log_lines_count > 0 {
                let (inst_lines, aether_lines) = spawn_blocking(move || {
                    let log_p = Path::new(&log_path_str);
                    let inst_lines = if log_p.exists() {
                        read_last_lines(log_p, log_lines_count)
                            .unwrap_or_else(|_| vec!["Error reading instance logs.".to_string()])
                    } else {
                        vec!["No instance log output available yet.".to_string()]
                    };

                    let aether_p = log_p.with_file_name("aether.log");
                    let aether_lines = if aether_p.exists() {
                        read_last_lines(&aether_p, log_lines_count)
                            .unwrap_or_else(|_| vec!["Error reading aether logs.".to_string()])
                    } else {
                        vec!["No aether log output available yet.".to_string()]
                    };
                    (inst_lines, aether_lines)
                })
                .await
                .unwrap_or_default();

                instance_log_lines = inst_lines;
                aether_log_lines = aether_lines;
            }
        } else if !is_readonly && log_lines_count > 0 {
            instance_log_lines = vec!["No instance selected.".to_string()];
            aether_log_lines = vec!["No instance selected.".to_string()];
        }
    } else if view_mode == "services" && !selected_service.is_empty() {
        if !is_readonly {
            if let Ok(valid_svc) = validate_allowed_service(&selected_service) {
                instance_log_lines = spawn_blocking(move || system::get_service_status(&valid_svc))
                    .await
                    .unwrap_or_default();
            } else {
                instance_log_lines = vec!["Service is not in the Aether allowlist.".to_string()];
            }
        }
    } else if selected_pid > 0 {
        selected_connections =
            spawn_blocking(move || system::get_process_connections(selected_pid))
                .await
                .unwrap_or_default();
    }

    let mut response = (*snapshot).clone();

    if let Some(ConfigValue::Array(raw_instances)) = response.get("instances").cloned() {
        let tenant_map = system::load_instance_tenants();
        let mut filtered = Vec::with_capacity(raw_instances.len());
        for mut item in raw_instances {
            let inst_id = item
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let inst_tenant = tenant_map
                .get(&inst_id)
                .cloned()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| "default".to_string());
            if !caller.can_access_tenant(&inst_tenant) {
                continue;
            }
            if let Some(ref req_t) = requested_tenant
                && !req_t.trim().is_empty()
                && req_t != "*"
                && req_t != &inst_tenant
            {
                continue;
            }
            if let ConfigValue::Object(ref mut obj) = item {
                obj.insert("tenantId".into(), ConfigValue::String(inst_tenant));
            }
            filtered.push(item);
        }
        response.insert("instances".into(), ConfigValue::Array(filtered));
    }

    if view_mode != "processes" || !caller.is_global_scope() {
        response.insert("processes".into(), ConfigValue::Array(vec![]));
    } else {
        let is_empty = response
            .get("processes")
            .and_then(|p| p.as_array())
            .map(|a| a.is_empty())
            .unwrap_or(true);
        if is_empty {
            let procs = spawn_blocking(|| {
                let mut temp_sys = System::new();
                temp_sys.refresh_processes();
                system::get_process_list(&mut temp_sys)
            })
            .await
            .unwrap_or_default();
            response.insert("processes".into(), procs.to_json());
        }
    }
    if view_mode != "services" || !caller.is_global_scope() {
        response.insert("services".into(), ConfigValue::Array(vec![]));
    }

    response.insert("selectedConnections".into(), selected_connections.to_json());
    response.insert("instanceLogLines".into(), instance_log_lines.to_json());
    response.insert("aetherLogLines".into(), aether_log_lines.to_json());
    response.insert("instanceHistory".into(), instance_history.to_json());
    response.insert(
        "instanceNetworkHistory".into(),
        instance_network_history.to_json(),
    );

    let mut value = ConfigValue::Object(response);
    // Pre-serialization redaction for Readonly principals (R8)
    if is_readonly {
        system::redact_secrets(&mut value);
    }

    Json(value)
}

pub async fn handle_metrics(
    State(state): State<Arc<RwLock<DaemonState>>>,
    req: Request,
) -> Response {
    let caller = req
        .extensions()
        .get::<Caller>()
        .cloned()
        .unwrap_or(Caller::Root);
    let path = req.uri().path().to_string();
    let wants_json = path == "/api/metrics"
        || req
            .headers()
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.contains("application/json"))
            .unwrap_or(false);

    let (instances_arc, snapshot) = {
        let guard = read_state(&state);
        (guard.instances.clone(), guard.cached_snapshot.clone())
    };
    let tenant_map = system::load_instance_tenants();
    let registry = system::load_instance_registry();

    // Collect union of registered instances and live instances visible to caller
    let mut seen = std::collections::HashSet::new();
    let mut metrics_items = Vec::new();
    let mut prom = String::new();
    prom.push_str("# HELP aether_instance_up Whether the pod instance is running (1 = running, 0 = stopped).\n");
    prom.push_str("# TYPE aether_instance_up gauge\n");
    prom.push_str("# HELP aether_instance_cpu_percent Pod CPU utilization percentage.\n");
    prom.push_str("# TYPE aether_instance_cpu_percent gauge\n");
    prom.push_str("# HELP aether_instance_memory_bytes Pod memory usage in bytes.\n");
    prom.push_str("# TYPE aether_instance_memory_bytes gauge\n");

    for inst in instances_arc.iter() {
        let tenant = tenant_map
            .get(&inst.id)
            .cloned()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        if !caller.can_access_tenant(&tenant) {
            continue;
        }
        seen.insert(inst.id.clone());
        let up = if inst.status == "RUNNING" { 1 } else { 0 };
        let pkg = inst.package.as_deref().unwrap_or("-");
        let mem_bytes = inst.rss * 1024;
        prom.push_str(&format!(
            "aether_instance_up{{id=\"{}\",tenant=\"{}\",package=\"{}\"}} {}\n",
            inst.id, tenant, pkg, up
        ));
        prom.push_str(&format!(
            "aether_instance_cpu_percent{{id=\"{}\",tenant=\"{}\"}} {:.2}\n",
            inst.id, tenant, inst.cpu
        ));
        prom.push_str(&format!(
            "aether_instance_memory_bytes{{id=\"{}\",tenant=\"{}\"}} {}\n",
            inst.id, tenant, mem_bytes
        ));
        metrics_items.push(json!({
            "id": inst.id,
            "name": inst.name,
            "tenantId": tenant,
            "package": inst.package,
            "version": inst.version,
            "status": inst.status,
            "cpuUsage": inst.cpu,
            "memory": mem_bytes,
        }));
    }

    for (id, entry) in registry.iter() {
        if seen.contains(id) {
            continue;
        }
        let tenant = tenant_map
            .get(id)
            .cloned()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        if !caller.can_access_tenant(&tenant) {
            continue;
        }
        prom.push_str(&format!(
            "aether_instance_up{{id=\"{}\",tenant=\"{}\",package=\"{}\"}} 0\n",
            id, tenant, entry.package
        ));
        prom.push_str(&format!(
            "aether_instance_cpu_percent{{id=\"{}\",tenant=\"{}\"}} 0.00\n",
            id, tenant
        ));
        prom.push_str(&format!(
            "aether_instance_memory_bytes{{id=\"{}\",tenant=\"{}\"}} 0\n",
            id, tenant
        ));
        metrics_items.push(json!({
            "id": id,
            "name": entry.name,
            "tenantId": tenant,
            "package": entry.package,
            "version": entry.version,
            "status": "STOPPED",
            "cpuUsage": 0.0,
            "memory": 0,
        }));
    }

    prom.push_str(&format!("aether_instances_total {}\n", metrics_items.len()));

    if wants_json {
        let mem = snapshot
            .get("memoryStats")
            .cloned()
            .unwrap_or(ConfigValue::Null);
        Json(json!({
            "success": true,
            "scope": caller.tenant_id(),
            "instancesCount": metrics_items.len(),
            "instances": metrics_items,
            "hostMemory": if caller.is_global_scope() { mem } else { ConfigValue::Null }
        }))
        .into_response()
    } else {
        (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            prom,
        )
            .into_response()
    }
}

pub async fn handle_install_container_tool() -> Json<ActionResponse> {
    let res = spawn_blocking(|| {
        if std::path::Path::new("/usr/bin/apt-get").exists() {
            let _ = std::process::Command::new("/usr/bin/apt-get")
                .arg("update")
                .status();
            std::process::Command::new("/usr/bin/apt-get")
                .args(["install", "-y", "podman"])
                .status()
                .map(|s| s.success())
                .map_err(|e| e.to_string())
        } else if std::path::Path::new("/usr/bin/dnf").exists() {
            std::process::Command::new("/usr/bin/dnf")
                .args(["install", "-y", "podman"])
                .status()
                .map(|s| s.success())
                .map_err(|e| e.to_string())
        } else if std::path::Path::new("/usr/bin/yum").exists() {
            std::process::Command::new("/usr/bin/yum")
                .args(["install", "-y", "podman"])
                .status()
                .map(|s| s.success())
                .map_err(|e| e.to_string())
        } else {
            Err("No supported package manager found on host".to_string())
        }
    })
    .await;

    match res {
        Ok(Ok(true)) => Json(ActionResponse {
            success: true,
            error: None,
        }),
        Ok(Ok(false)) => Json(ActionResponse {
            success: false,
            error: Some("Installation command failed".to_string()),
        }),
        Ok(Err(e)) => Json(ActionResponse {
            success: false,
            error: Some(e),
        }),
        Err(e) => Json(ActionResponse {
            success: false,
            error: Some(format!("Join error: {}", e)),
        }),
    }
}

pub struct ConfigRuntimePayload {
    pub runtime: String,
}

impl FromJson for ConfigRuntimePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ConfigRuntimePayload {
            runtime: val.get_as("runtime")?,
        })
    }
}

pub async fn handle_configure_runtime(
    Json(payload): Json<ConfigRuntimePayload>,
) -> Json<ActionResponse> {
    let success = spawn_blocking(move || {
        let mut config = system::load_daemon_config();
        config.runtime = payload.runtime;
        system::save_daemon_config(&config)
    })
    .await
    .unwrap_or(false);

    if success {
        Json(ActionResponse {
            success: true,
            error: None,
        })
    } else {
        Json(ActionResponse {
            success: false,
            error: Some("Failed to save daemon configuration".to_string()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct SaveConfigPayload {
    pub runtime: String,
    pub api_bind: String,
    pub instances_path: String,
    pub cpu_limit: Option<f64>,
    pub memory_limit: Option<String>,
}

impl FromJson for SaveConfigPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(SaveConfigPayload {
            runtime: val.get_or_default("runtime"),
            api_bind: val
                .get_flexible("apiBind")
                .or_else(|| val.get_flexible("api_bind"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            instances_path: val
                .get_flexible("instancesPath")
                .or_else(|| val.get_flexible("instances_path"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            cpu_limit: val.get_as_opt("cpuLimit")?,
            memory_limit: val.get_as_opt("memoryLimit")?,
        })
    }
}

pub async fn handle_save_config(Json(payload): Json<SaveConfigPayload>) -> Json<ActionResponse> {
    let success = spawn_blocking(move || {
        let mut config = system::load_daemon_config();
        config.runtime = payload.runtime;
        config.api_bind = payload.api_bind;
        config.instances_path = payload.instances_path;
        config.cpu_limit = payload.cpu_limit;
        config.memory_limit = payload.memory_limit;
        system::save_daemon_config(&config)
    })
    .await
    .unwrap_or(false);

    if success {
        Json(ActionResponse {
            success: true,
            error: None,
        })
    } else {
        Json(ActionResponse {
            success: false,
            error: Some("Failed to save daemon configuration".to_string()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct GetRawConfigResponse {
    pub success: bool,
    pub content: Option<String>,
    pub error: Option<String>,
}

impl ToJson for GetRawConfigResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(c) = &self.content {
            map.insert("content".to_string(), c.to_json());
        }
        if let Some(e) = &self.error {
            map.insert("error".to_string(), e.to_json());
        }
        ConfigValue::Object(map)
    }
}

pub struct SaveRawConfigPayload {
    pub content: String,
}

impl FromJson for SaveRawConfigPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(SaveRawConfigPayload {
            content: val.get_as("content")?,
        })
    }
}

pub async fn handle_get_daemon_config_raw() -> Json<GetRawConfigResponse> {
    let res = spawn_blocking(|| {
        let path = std::path::Path::new("/etc/aether/aether.yml");
        if !path.exists() {
            return GetRawConfigResponse {
                success: false,
                content: None,
                error: Some("Daemon config file does not exist".to_string()),
            };
        }
        match std::fs::read_to_string(path) {
            Ok(content) => GetRawConfigResponse {
                success: true,
                content: Some(content),
                error: None,
            },
            Err(e) => GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Error reading daemon config: {}", e)),
            },
        }
    })
    .await;

    match res {
        Ok(resp) => Json(resp),
        Err(e) => Json(GetRawConfigResponse {
            success: false,
            content: None,
            error: Some(format!("Join error: {}", e)),
        }),
    }
}

pub async fn handle_post_daemon_config_raw(
    Json(payload): Json<SaveRawConfigPayload>,
) -> Json<ActionResponse> {
    let content = payload.content;
    let res = spawn_blocking(move || system::save_daemon_config_raw(&content)).await;
    match res {
        Ok(Ok(())) => Json(ActionResponse {
            success: true,
            error: None,
        }),
        Ok(Err(e)) => Json(ActionResponse {
            success: false,
            error: Some(e),
        }),
        Err(e) => Json(ActionResponse {
            success: false,
            error: Some(format!("Join error: {}", e)),
        }),
    }
}

pub struct SaveRegistryPayload {
    pub name: String,
    pub url: String,
    pub token: Option<String>,
}

impl FromJson for SaveRegistryPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(SaveRegistryPayload {
            name: val.get_as("name")?,
            url: val.get_as("url")?,
            token: val.get_as_opt("token")?,
        })
    }
}

pub struct DeleteRegistryPayload {
    pub name: String,
}

impl FromJson for DeleteRegistryPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(DeleteRegistryPayload {
            name: val.get_as("name")?,
        })
    }
}

pub struct SaveOrganizationPayload {
    pub scope: String,
    pub registry: String,
}

impl FromJson for SaveOrganizationPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(SaveOrganizationPayload {
            scope: val.get_as("scope")?,
            registry: val.get_as("registry")?,
        })
    }
}

pub struct DeleteOrganizationPayload {
    pub scope: String,
}

impl FromJson for DeleteOrganizationPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(DeleteOrganizationPayload {
            scope: val.get_as("scope")?,
        })
    }
}

pub async fn handle_save_registry(
    Json(payload): Json<SaveRegistryPayload>,
) -> Json<ActionResponse> {
    let success = spawn_blocking(move || {
        let mut config = system::load_daemon_config();
        config.npm.registries.insert(
            payload.name,
            system::NpmRegistryConfig {
                url: payload.url,
                token: payload.token,
            },
        );
        system::save_daemon_config(&config)
    })
    .await
    .unwrap_or(false);

    if success {
        Json(ActionResponse {
            success: true,
            error: None,
        })
    } else {
        Json(ActionResponse {
            success: false,
            error: Some("Failed to save configuration".to_string()),
        })
    }
}

pub async fn handle_delete_registry(
    Json(payload): Json<DeleteRegistryPayload>,
) -> Json<ActionResponse> {
    let success = spawn_blocking(move || {
        let mut config = system::load_daemon_config();
        config.npm.registries.remove(&payload.name);
        system::save_daemon_config(&config)
    })
    .await
    .unwrap_or(false);

    if success {
        Json(ActionResponse {
            success: true,
            error: None,
        })
    } else {
        Json(ActionResponse {
            success: false,
            error: Some("Failed to save configuration".to_string()),
        })
    }
}

pub async fn handle_save_organization(
    Json(payload): Json<SaveOrganizationPayload>,
) -> Json<ActionResponse> {
    let success = spawn_blocking(move || {
        let mut config = system::load_daemon_config();
        let scope_clean = payload
            .scope
            .trim()
            .strip_prefix('@')
            .unwrap_or(payload.scope.trim())
            .to_string();
        config
            .npm
            .organizations
            .insert(scope_clean, payload.registry);
        system::save_daemon_config(&config)
    })
    .await
    .unwrap_or(false);

    if success {
        Json(ActionResponse {
            success: true,
            error: None,
        })
    } else {
        Json(ActionResponse {
            success: false,
            error: Some("Failed to save configuration".to_string()),
        })
    }
}

pub async fn handle_delete_organization(
    Json(payload): Json<DeleteOrganizationPayload>,
) -> Json<ActionResponse> {
    let success = spawn_blocking(move || {
        let mut config = system::load_daemon_config();
        let scope_clean = payload
            .scope
            .trim()
            .strip_prefix('@')
            .unwrap_or(payload.scope.trim())
            .to_string();
        config.npm.organizations.remove(&scope_clean);
        system::save_daemon_config(&config)
    })
    .await
    .unwrap_or(false);

    if success {
        Json(ActionResponse {
            success: true,
            error: None,
        })
    } else {
        Json(ActionResponse {
            success: false,
            error: Some("Failed to save configuration".to_string()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct NpmViewPayload {
    pub package: String,
}

impl FromJson for NpmViewPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(NpmViewPayload {
            package: val.get_as("package")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NpmViewResponse {
    pub success: bool,
    pub error: Option<String>,
    pub data: Option<ConfigValue>,
}

impl ToJson for NpmViewResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(ref v) = self.error {
            map.insert("error".to_string(), v.to_json());
        }
        if let Some(ref v) = self.data {
            map.insert("data".to_string(), v.clone());
        }
        ConfigValue::Object(map)
    }
}

pub async fn handle_npm_view(Json(payload): Json<NpmViewPayload>) -> Json<NpmViewResponse> {
    if payload.package.is_empty() {
        return Json(NpmViewResponse {
            success: false,
            error: Some("Package name cannot be empty".to_string()),
            data: None,
        });
    }

    let package = payload.package.clone();
    let res = spawn_blocking(move || {
        let config = system::load_daemon_config();
        let client = npm::NpmClient::from_config(&config.npm);
        client.view(&package)
    })
    .await;

    match res {
        Ok(Ok(json)) => Json(NpmViewResponse {
            success: true,
            error: None,
            data: Some(json),
        }),
        Ok(Err(e)) => Json(NpmViewResponse {
            success: false,
            error: Some(e),
            data: None,
        }),
        Err(e) => Json(NpmViewResponse {
            success: false,
            error: Some(format!("Thread join error: {}", e)),
            data: None,
        }),
    }
}

pub struct ServiceActionPayload {
    pub name: String,
}

impl FromJson for ServiceActionPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ServiceActionPayload {
            name: val.get_as("name")?,
        })
    }
}

async fn execute_allowed_service_action(
    action: &'static str,
    audit_event: &'static str,
    name: &str,
) -> Response {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        let err_msg = if trimmed.is_empty() {
            "Service name is empty".to_string()
        } else {
            "Invalid service name: flag-prefixed names are forbidden".to_string()
        };
        system::log_audit(
            audit_event,
            "client",
            Some(trimmed),
            "FAILURE",
            Some(&err_msg),
            None,
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some(err_msg),
            }),
        )
            .into_response();
    }

    let valid_service = match validate_allowed_service(trimmed) {
        Ok(svc) => svc,
        Err(err) => {
            system::log_audit(
                audit_event,
                "client",
                Some(trimmed),
                "FAILURE",
                Some(&err),
                None,
            );
            return (
                StatusCode::FORBIDDEN,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let svc_for_task = valid_service.clone();
    let res = spawn_blocking(move || {
        std::process::Command::new("systemctl")
            .arg(action)
            .arg(&svc_for_task)
            .status()
    })
    .await;

    match res {
        Ok(Ok(s)) if s.success() => {
            system::log_audit(
                audit_event,
                "client",
                Some(&valid_service),
                "SUCCESS",
                None,
                None,
            );
            Json(ActionResponse {
                success: true,
                error: None,
            })
            .into_response()
        }
        Ok(Ok(s)) => {
            let err_msg = format!("systemctl {} failed with status: {}", action, s);
            system::log_audit(
                audit_event,
                "client",
                Some(&valid_service),
                "FAILURE",
                Some(&err_msg),
                None,
            );
            Json(ActionResponse {
                success: false,
                error: Some(err_msg),
            })
            .into_response()
        }
        Ok(Err(e)) => {
            let err_msg = format!("Failed to execute systemctl: {}", e);
            system::log_audit(
                audit_event,
                "client",
                Some(&valid_service),
                "FAILURE",
                Some(&err_msg),
                None,
            );
            Json(ActionResponse {
                success: false,
                error: Some(err_msg),
            })
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_service_start(Json(payload): Json<ServiceActionPayload>) -> Response {
    execute_allowed_service_action("start", "SERVICE_START", &payload.name).await
}

pub async fn handle_service_stop(Json(payload): Json<ServiceActionPayload>) -> Response {
    execute_allowed_service_action("stop", "SERVICE_STOP", &payload.name).await
}

pub async fn handle_service_restart(Json(payload): Json<ServiceActionPayload>) -> Response {
    execute_allowed_service_action("restart", "SERVICE_RESTART", &payload.name).await
}

pub async fn handle_daemon_logs_stream(State(state): State<Arc<RwLock<DaemonState>>>) -> Response {
    let cancel_token = read_state(&state).cancel_token.clone();
    let log_path = std::path::PathBuf::from("/var/log/aether/daemon.log");
    create_log_stream(log_path, cancel_token).await
}

pub struct AuditQuery {
    pub limit: Option<usize>,
}

impl FromJson for AuditQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(AuditQuery {
            limit: val.get_as_opt("limit")?,
        })
    }
}

pub async fn handle_audit_logs(
    Query(params): Query<AuditQuery>,
) -> Json<Vec<system::audit::AuditEntry>> {
    let limit = params.limit.unwrap_or(100);
    let entries = spawn_blocking(move || system::audit::read_audit_logs(limit))
        .await
        .unwrap_or_default();
    Json(entries)
}

pub async fn handle_system_prune(
    State(state): State<Arc<RwLock<DaemonState>>>,
    payload: Option<Json<system::PruneOptions>>,
) -> Json<system::PruneResult> {
    let options = payload.map(|Json(o)| o).unwrap_or_default();
    let is_dry_run = options.dry_run;

    let res = spawn_blocking(move || system::prune_system(&options))
        .await
        .unwrap_or_else(|e| {
            let mut err_res = system::PruneResult::default();
            err_res
                .errors
                .push(format!("Join error during prune: {}", e));
            err_res
        });

    if !is_dry_run {
        system::log_audit(
            "SYSTEM_PRUNE",
            "client",
            None,
            "SUCCESS",
            None,
            Some(json!({
                "removedInstances": res.removed_instances,
                "removedNginxConfigs": res.removed_nginx_configs,
                "removedCerts": res.removed_certs,
                "removedContainers": res.removed_containers,
                "removedImages": res.removed_images,
                "removedNetns": res.removed_netns,
                "reclaimedBytes": res.reclaimed_bytes,
            })),
        );

        broadcast_event(
            &state,
            DaemonEvent::InstanceRegistryUpdated {
                count: system::load_instance_registry().len(),
            },
        );
    }

    Json(res)
}
