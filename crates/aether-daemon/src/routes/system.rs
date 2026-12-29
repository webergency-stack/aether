use crate::auth::Caller;
use crate::procfs::validate_allowed_service;
use crate::state::{
    ActionResponse, DaemonEvent, DaemonState, UsageSample, broadcast_event, read_state,
};
use crate::web::{
    CancellationToken, IntoResponse, Json, KeepAlive, Path as RoutePath, Query, Request, Response,
    Sse, State, StatusCode, header,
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
    caller: Caller,
) -> Json<ConfigValue> {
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

pub(crate) fn escape_prom_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

pub async fn handle_metrics(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    req: Request,
) -> Response {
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
        let esc_id = escape_prom_label(&inst.id);
        let esc_tenant = escape_prom_label(&tenant);
        let esc_pkg = escape_prom_label(pkg);
        prom.push_str(&format!(
            "aether_instance_up{{id=\"{}\",tenant=\"{}\",package=\"{}\"}} {}\n",
            esc_id, esc_tenant, esc_pkg, up
        ));
        prom.push_str(&format!(
            "aether_instance_cpu_percent{{id=\"{}\",tenant=\"{}\"}} {:.2}\n",
            esc_id, esc_tenant, inst.cpu
        ));
        prom.push_str(&format!(
            "aether_instance_memory_bytes{{id=\"{}\",tenant=\"{}\"}} {}\n",
            esc_id, esc_tenant, mem_bytes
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
        let esc_id = escape_prom_label(id);
        let esc_tenant = escape_prom_label(&tenant);
        let esc_pkg = escape_prom_label(&entry.package);
        prom.push_str(&format!(
            "aether_instance_up{{id=\"{}\",tenant=\"{}\",package=\"{}\"}} 0\n",
            esc_id, esc_tenant, esc_pkg
        ));
        prom.push_str(&format!(
            "aether_instance_cpu_percent{{id=\"{}\",tenant=\"{}\"}} 0.00\n",
            esc_id, esc_tenant
        ));
        prom.push_str(&format!(
            "aether_instance_memory_bytes{{id=\"{}\",tenant=\"{}\"}} 0\n",
            esc_id, esc_tenant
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

    // Enterprise sandbox, job queue & metering metrics (tenant-scoped)
    let (quota_arc, job_store_arc, metering_arc) = {
        let g = read_state(&state);
        (g.task_quota.clone(), g.job_store.clone(), g.metering.clone())
    };
    prom.push_str("# HELP aether_tasks_active_sessions Active ephemeral task sessions.\n");
    prom.push_str("# TYPE aether_tasks_active_sessions gauge\n");
    for (t, count) in quota_arc.all_tenant_active_sessions() {
        if caller.can_access_tenant(&t) {
            prom.push_str(&format!(
                "aether_tasks_active_sessions{{tenant=\"{}\"}} {}\n",
                escape_prom_label(&t),
                count
            ));
        }
    }
    let (queued_map, running_map) = job_store_arc.counts_by_tenant();
    prom.push_str("# HELP aether_jobs_queued Queued or retrying async jobs.\n");
    prom.push_str("# TYPE aether_jobs_queued gauge\n");
    for (t, count) in queued_map {
        if caller.can_access_tenant(&t) {
            prom.push_str(&format!(
                "aether_jobs_queued{{tenant=\"{}\"}} {}\n",
                escape_prom_label(&t),
                count
            ));
        }
    }
    prom.push_str("# HELP aether_jobs_running Currently running async jobs.\n");
    prom.push_str("# TYPE aether_jobs_running gauge\n");
    for (t, count) in running_map {
        if caller.can_access_tenant(&t) {
            prom.push_str(&format!(
                "aether_jobs_running{{tenant=\"{}\"}} {}\n",
                escape_prom_label(&t),
                count
            ));
        }
    }
    prom.push_str("# HELP aether_tasks_cpu_ms_total Billed task CPU milliseconds.\n");
    prom.push_str("# TYPE aether_tasks_cpu_ms_total counter\n");
    prom.push_str("# HELP aether_tasks_memory_mb_seconds_total Billed task memory MB-seconds.\n");
    prom.push_str("# TYPE aether_tasks_memory_mb_seconds_total counter\n");
    prom.push_str("# HELP aether_tasks_runs_total Task/job executions by outcome.\n");
    prom.push_str("# TYPE aether_tasks_runs_total counter\n");
    for sum in metering_arc.summarize(None, None, None) {
        if caller.can_access_tenant(&sum.tenant_id) {
            let esc_t = escape_prom_label(&sum.tenant_id);
            prom.push_str(&format!(
                "aether_tasks_runs_total{{tenant=\"{}\",outcome=\"succeeded\"}} {}\n",
                esc_t, sum.succeeded_runs
            ));
            prom.push_str(&format!(
                "aether_tasks_runs_total{{tenant=\"{}\",outcome=\"failed\"}} {}\n",
                esc_t, sum.failed_runs
            ));
            prom.push_str(&format!(
                "aether_tasks_cpu_ms_total{{tenant=\"{}\"}} {}\n",
                esc_t, sum.total_cpu_ms_billed
            ));
            prom.push_str(&format!(
                "aether_tasks_memory_mb_seconds_total{{tenant=\"{}\"}} {}\n",
                esc_t, sum.total_memory_mb_seconds_billed
            ));
        }
    }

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

fn run_pkg_cmd_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(), String> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn {} {:?}: {}", program, args, e))?;

    let stderr_handle = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.by_ref().take(8192).read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).trim().to_string()
        })
    });
    let stdout_handle = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut sink = std::io::sink();
            let _ = std::io::copy(&mut out, &mut sink);
        })
    });

    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.map(|h| h.join());
                    let _ = stderr_handle.map(|h| h.join());
                    return Err(format!(
                        "{} {:?} timed out after {}s",
                        program,
                        args,
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.map(|h| h.join());
                let _ = stderr_handle.map(|h| h.join());
                return Err(format!(
                    "Failed waiting on {} {:?}: {}",
                    program, args, e
                ));
            }
        }
    };

    let _ = stdout_handle.map(|h| h.join());
    let stderr_text = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if status.success() {
        Ok(())
    } else if stderr_text.is_empty() {
        Err(format!(
            "{} {:?} failed with status {}",
            program, args, status
        ))
    } else {
        Err(format!(
            "{} {:?} failed with status {}: {}",
            program, args, status, stderr_text
        ))
    }
}

pub async fn handle_install_container_tool() -> Json<ActionResponse> {
    let res = spawn_blocking(|| {
        let timeout = Duration::from_secs(300);
        if std::path::Path::new("/usr/bin/apt-get").exists() {
            run_pkg_cmd_with_timeout("/usr/bin/apt-get", &["update"], timeout)?;
            run_pkg_cmd_with_timeout("/usr/bin/apt-get", &["install", "-y", "podman"], timeout)
        } else if std::path::Path::new("/usr/bin/dnf").exists() {
            run_pkg_cmd_with_timeout("/usr/bin/dnf", &["install", "-y", "podman"], timeout)
        } else if std::path::Path::new("/usr/bin/yum").exists() {
            run_pkg_cmd_with_timeout("/usr/bin/yum", &["install", "-y", "podman"], timeout)
        } else {
            Err("No supported package manager found on host".to_string())
        }
    })
    .await;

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
) -> Response {
    let res = spawn_blocking(move || {
        system::with_config_write_lock(|| {
            let mut config = system::load_daemon_config();
            config.runtime = payload.runtime;
            if let Err(err) = system::validate_daemon_config(&config) {
                return Err((StatusCode::BAD_REQUEST, err));
            }
            if system::save_daemon_config(&config) {
                Ok(())
            } else {
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to save daemon configuration".to_string(),
                ))
            }
        })
    })
    .await;

    match res {
        Ok(Ok(())) => Json(ActionResponse {
            success: true,
            error: None,
        })
        .into_response(),
        Ok(Err((status, err))) => (
            status,
            Json(ActionResponse {
                success: false,
                error: Some(err),
            }),
        )
            .into_response(),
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

#[derive(Debug, Clone)]
pub struct RuntimeInstallPayload {
    pub isolation: String,
}

impl FromJson for RuntimeInstallPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(RuntimeInstallPayload {
            isolation: val.get_as("isolation")?,
        })
    }
}

pub async fn handle_runtime_status(caller: Caller) -> Response {
    if !caller.has_capability(system::Capability::StateRead) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let res = spawn_blocking(|| {
        let runtimes = system::get_isolation_runtime_statuses();
        let auto_install = system::load_daemon_config()
            .task_policy
            .auto_install_isolation;
        json!({
            "runtimes": runtimes.to_json(),
            "autoInstallIsolation": auto_install,
        })
    })
    .await;

    match res {
        Ok(val) => Json(val).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

pub(crate) fn parse_installable_isolation(raw: &str) -> Result<system::TaskIsolation, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gvisor" | "runsc" => Ok(system::TaskIsolation::Gvisor),
        "krun" | "libkrun" => Ok(system::TaskIsolation::Krun),
        "oci" | "default" => Err(
            "OCI runtime is built-in and does not require installation; expected 'gvisor' or 'krun'"
                .to_string(),
        ),
        "kata" => Err(
            "Isolation runtime 'kata' is no longer supported; expected 'gvisor' or 'krun'"
                .to_string(),
        ),
        other => Err(format!(
            "Invalid isolation '{}'; expected 'gvisor' or 'krun'",
            other
        )),
    }
}

pub async fn handle_runtime_install(
    caller: Caller,
    Json(payload): Json<RuntimeInstallPayload>,
) -> Response {
    if !caller.has_capability(system::Capability::TenantAdmin) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let iso = match parse_installable_isolation(&payload.isolation) {
        Ok(i) => i,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": msg,
                })),
            )
                .into_response();
        }
    };

    let iso_name = iso.as_str();
    let res = spawn_blocking(move || system::install_isolation_runtime(iso)).await;
    match res {
        Ok(Ok(status)) => {
            system::log_audit(
                "RUNTIME_INSTALL",
                "client",
                Some(iso_name),
                "SUCCESS",
                None,
                None,
            );
            Json(status.to_json()).into_response()
        }
        Ok(Err(err)) => {
            system::log_audit(
                "RUNTIME_INSTALL",
                "client",
                Some(iso_name),
                "FAILURE",
                Some(&err),
                None,
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": err,
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct SaveConfigPayload {
    pub runtime: Option<String>,
    pub api_bind: Option<String>,
    pub instances_path: Option<String>,
    pub cpu_limit: Option<Option<f64>>,
    pub memory_limit: Option<Option<String>>,
    pub domain: Option<Option<String>>,
    pub task_policy: Option<ConfigValue>,
}

fn snake_to_camel_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut upper_next = false;
    for ch in key.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

fn merge_task_policy_patch(
    existing: &system::TaskPolicy,
    patch: &ConfigValue,
) -> Result<system::TaskPolicy, String> {
    let patch_obj = patch
        .as_object()
        .ok_or_else(|| "task_policy must be an object".to_string())?;
    let mut merged = existing.to_json();
    let base_obj = merged
        .as_object_mut()
        .ok_or_else(|| "Failed to serialize existing task_policy".to_string())?;

    for (raw_k, v) in patch_obj {
        let camel_k = snake_to_camel_key(raw_k);
        base_obj.insert(camel_k, v.clone());
    }

    let updated = system::TaskPolicy::from_json(&merged)
        .map_err(|e| format!("Invalid task_policy: {}", e))?;
    if let Some(ref min_iso) = updated.min_isolation
        && !min_iso.trim().is_empty()
    {
        system::parse_task_isolation(min_iso)
            .map_err(|e| format!("Invalid task_policy.min_isolation: {}", e))?;
    }
    Ok(updated)
}

impl FromJson for SaveConfigPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let runtime = val
            .get_flexible("runtime")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty());
        let api_bind = val
            .get_flexible("apiBind")
            .or_else(|| val.get_flexible("api_bind"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty());
        let instances_path = val
            .get_flexible("instancesPath")
            .or_else(|| val.get_flexible("instances_path"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty());
        let cpu_limit = match val
            .get_flexible("cpuLimit")
            .or_else(|| val.get_flexible("cpu_limit"))
        {
            None => None,
            Some(v) if v.is_null() => Some(None),
            Some(v) => Some(Some(f64::from_json(v)?)),
        };
        let memory_limit = match val
            .get_flexible("memoryLimit")
            .or_else(|| val.get_flexible("memory_limit"))
        {
            None => None,
            Some(v) if v.is_null() => Some(None),
            Some(v) => Some(Some(String::from_json(v)?)),
        };
        let domain = match val.get_flexible("domain") {
            None => None,
            Some(v) if v.is_null() => Some(None),
            Some(v) => {
                let s = String::from_json(v)?;
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    Some(None)
                } else {
                    Some(Some(trimmed.to_string()))
                }
            }
        };
        let task_policy = val
            .get_flexible("taskPolicy")
            .or_else(|| val.get_flexible("task_policy"))
            .cloned();
        Ok(SaveConfigPayload {
            runtime,
            api_bind,
            instances_path,
            cpu_limit,
            memory_limit,
            domain,
            task_policy,
        })
    }
}

pub async fn handle_save_config(Json(payload): Json<SaveConfigPayload>) -> Response {
    let res = spawn_blocking(move || {
        system::with_config_write_lock(|| {
            let mut config = system::load_daemon_config();
            if let Some(runtime) = payload.runtime {
                config.runtime = runtime;
            }
            if let Some(api_bind) = payload.api_bind {
                config.api_bind = api_bind;
            }
            if let Some(instances_path) = payload.instances_path {
                config.instances_path = instances_path;
            }
            if let Some(cpu_limit) = payload.cpu_limit {
                config.cpu_limit = cpu_limit;
            }
            if let Some(memory_limit) = payload.memory_limit {
                config.memory_limit = memory_limit;
            }
            if let Some(domain) = payload.domain {
                config.domain = domain;
            }
            if let Some(ref patch) = payload.task_policy {
                match merge_task_policy_patch(&config.task_policy, patch) {
                    Ok(updated) => config.task_policy = updated,
                    Err(err) => return Err((StatusCode::BAD_REQUEST, err)),
                }
            }
            if let Err(err) = system::validate_daemon_config(&config) {
                return Err((StatusCode::BAD_REQUEST, err));
            }
            if system::save_daemon_config(&config) {
                Ok(())
            } else {
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to save daemon configuration".to_string(),
                ))
            }
        })
    })
    .await;

    match res {
        Ok(Ok(())) => Json(ActionResponse {
            success: true,
            error: None,
        })
        .into_response(),
        Ok(Err((status, err))) => (
            status,
            Json(ActionResponse {
                success: false,
                error: Some(err),
            }),
        )
            .into_response(),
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
        let path = system::get_config_path();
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
) -> Response {
    let content = payload.content;
    let res = spawn_blocking(move || {
        system::with_config_write_lock(|| {
            let parsed = system::yaml::from_yaml_str::<system::AetherConfig>(&content)
                .map_err(|e| format!("Invalid daemon YAML configuration: {}", e))?;
            system::validate_daemon_config(&parsed)?;
            system::save_daemon_config_raw(&content)
        })
    })
    .await;
    match res {
        Ok(Ok(())) => Json(ActionResponse {
            success: true,
            error: None,
        })
        .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some(e),
            }),
        )
            .into_response(),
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
        system::with_config_write_lock(|| {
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
        system::with_config_write_lock(|| {
            let mut config = system::load_daemon_config();
            config.npm.registries.remove(&payload.name);
            system::save_daemon_config(&config)
        })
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
        system::with_config_write_lock(|| {
            let mut config = system::load_daemon_config();
            let scope_clean = payload.scope.trim().to_string();
            config
                .npm
                .organizations
                .insert(scope_clean, payload.registry);
            system::save_daemon_config(&config)
        })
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
        system::with_config_write_lock(|| {
            let mut config = system::load_daemon_config();
            let trimmed = payload.scope.trim();
            if config.npm.organizations.remove(trimmed).is_none() {
                let alt = if let Some(stripped) = trimmed.strip_prefix('@') {
                    stripped.to_string()
                } else {
                    format!("@{}", trimmed)
                };
                config.npm.organizations.remove(&alt);
            }
            system::save_daemon_config(&config)
        })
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

#[derive(Debug, Clone, Default)]
pub struct GcPayload {
    pub dry_run: bool,
}

impl FromJson for GcPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let dry_run = val
            .get_flexible("dryRun")
            .or_else(|| val.get_flexible("dry_run"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(GcPayload { dry_run })
    }
}

pub async fn handle_doctor(caller: Caller) -> Response {
    if !caller.has_capability(system::Capability::StateRead) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let res = spawn_blocking(system::doctor::run_doctor).await;
    match res {
        Ok(report) => Json(report.to_json()).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

pub async fn handle_gc(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    payload: Option<Json<GcPayload>>,
) -> Response {
    if !caller.has_capability(system::Capability::TenantAdmin) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let dry_run = payload.map(|Json(p)| p.dry_run).unwrap_or(false);
    let active_ids: Vec<String> = {
        let sessions_arc = read_state(&state).task_sessions.clone();
        let guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
        guard.keys().cloned().collect()
    };

    let res = spawn_blocking(move || system::doctor::run_system_gc(dry_run, 3600, &active_ids))
        .await;
    match res {
        Ok(report) => {
            system::log_audit(
                "SYSTEM_GC",
                "client",
                None,
                "SUCCESS",
                None,
                Some(json!({
                    "dryRun": report.dry_run,
                    "removedStaticTempDirs": report.removed_static_temp_dirs.len(),
                    "removedContainers": report.removed_containers.len(),
                    "removedNetns": report.removed_netns.len(),
                    "removedNftTables": report.removed_nft_tables.len(),
                    "removedJobLogFiles": report.removed_job_log_files.len(),
                    "freedBytes": report.freed_bytes,
                    "errorCount": report.errors.len(),
                })),
            );
            Json(report.to_json()).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

fn normalize_ingress_host(raw: &str) -> String {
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

fn percent_decode_route_param(input: &str) -> String {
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
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_der_common_name(name_der: &[u8]) -> Option<String> {
    // Scan RDN Sequence for OID 2.5.4.3 (commonName: 0x06 0x03 0x55 0x04 0x03)
    const CN_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let pos = name_der
        .windows(CN_OID.len())
        .position(|w| w == CN_OID)?;
    let after = name_der.get(pos + CN_OID.len()..)?;
    if after.len() < 2 {
        return None;
    }
    let tag = after[0];
    // UTF8String (0x0c), PrintableString (0x13), IA5String (0x16), TeletexString (0x14)
    if !matches!(tag, 0x0c | 0x13 | 0x14 | 0x16) {
        return None;
    }
    let (len, offset) = if after[1] & 0x80 == 0 {
        (after[1] as usize, 2)
    } else {
        let len_bytes = (after[1] & 0x7f) as usize;
        if len_bytes == 0 || len_bytes > 2 || after.len() < 2 + len_bytes {
            return None;
        }
        let mut l = 0usize;
        for &b in &after[2..2 + len_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + len_bytes)
    };
    let val = after.get(offset..offset + len)?;
    let s = std::str::from_utf8(val).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn classify_cert_mode(path: &Path, storage_dir: &Path) -> &'static str {
    let rel = path.strip_prefix(storage_dir).unwrap_or(path);
    let mut comps = rel.components();
    if let Some(first) = comps.next() {
        let s = first.as_os_str().to_string_lossy().to_ascii_lowercase();
        if s == "ca" {
            return "self_ca";
        }
        if s == "acme" {
            return "acme";
        }
        if s == "custom" {
            return "custom";
        }
    }
    "auto"
}

fn scan_pem_cert_file(
    path: &Path,
    mode: &str,
    now_secs: u64,
    out: &mut Vec<system::ingress::IngressCertSummary>,
) {
    use webergency_stack_core::security::crypto::x509::X509Certificate;

    let Ok(pem) = fs::read_to_string(path) else {
        return;
    };
    if !pem.contains("-----BEGIN CERTIFICATE-----") {
        return;
    }
    let Ok(certs) = X509Certificate::from_pem_bundle(&pem) else {
        return;
    };
    let Some(leaf) = certs.first() else {
        return;
    };
    // Re-validate leaf via X509Certificate::from_der for canonical metadata extraction
    let cert = match X509Certificate::from_der(&leaf.raw_der) {
        Ok(c) => c,
        Err(_) => return,
    };
    let domain = cert
        .san_dns_names
        .first()
        .cloned()
        .or_else(|| cert.common_name.clone())
        .or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".to_string());
    let days_remaining = ((cert.not_after as i128 - now_secs as i128) / 86_400) as i64;
    let issuer = extract_der_common_name(&cert.issuer_der);
    out.push(system::ingress::IngressCertSummary {
        domain,
        mode: mode.to_string(),
        not_after_unix: cert.not_after,
        days_remaining,
        issuer,
        path: Some(path.display().to_string()),
    });
}

fn collect_ingress_cert_summaries(
    cfg: &system::ingress::IngressConfig,
) -> Vec<system::ingress::IngressCertSummary> {
    let mut summaries = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();
    let now_secs = system::unix_now();
    let storage_dir = Path::new(&cfg.cert_storage_dir);

    fn walk(
        dir: &Path,
        storage_dir: &Path,
        depth: usize,
        now_secs: u64,
        seen: &mut std::collections::HashSet<std::path::PathBuf>,
        out: &mut Vec<system::ingress::IngressCertSummary>,
    ) {
        if depth > 3 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(&path, storage_dir, depth + 1, now_secs, seen, out);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(ext.as_str(), "pem" | "crt" | "cer") {
                continue;
            }
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if fname.ends_with(".key.pem") || fname == "privkey.pem" || fname == "key.pem" {
                continue;
            }
            if seen.insert(path.clone()) {
                let mode = classify_cert_mode(&path, storage_dir);
                scan_pem_cert_file(&path, mode, now_secs, out);
            }
        }
    }

    if storage_dir.is_dir() {
        walk(
            storage_dir,
            storage_dir,
            0,
            now_secs,
            &mut seen_paths,
            &mut summaries,
        );
    }

    for entry in &cfg.custom_certs {
        let cert_path = Path::new(&entry.cert_path);
        if cert_path.is_file() && seen_paths.insert(cert_path.to_path_buf()) {
            scan_pem_cert_file(cert_path, "custom", now_secs, &mut summaries);
        }
    }

    summaries
}

pub async fn handle_ingress_status(caller: Caller) -> Response {
    if !caller.has_capability(system::Capability::StateRead) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let res = spawn_blocking(|| {
        let cfg = system::load_daemon_config();
        let redacted_cfg = cfg.ingress.to_redacted_json();
        let resolved_routes: Vec<ConfigValue> = cfg
            .ingress
            .routes
            .iter()
            .map(ToJson::to_json)
            .collect();
        let certs: Vec<ConfigValue> = collect_ingress_cert_summaries(&cfg.ingress)
            .iter()
            .map(ToJson::to_json)
            .collect();
        let runtime = match system::query_ingress_runtime_stats() {
            Some(st) => {
                let mut m = match st.to_json() {
                    ConfigValue::Object(obj) => obj,
                    _ => std::collections::BTreeMap::new(),
                };
                m.insert("connected".to_string(), ConfigValue::Bool(true));
                ConfigValue::Object(m)
            }
            None => json!({ "connected": false }),
        };
        json!({
            "config": redacted_cfg,
            "routes": resolved_routes,
            "certs": certs,
            "runtime": runtime,
        })
    })
    .await;

    match res {
        Ok(val) => Json(val).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

pub async fn handle_ingress_route_upsert(
    caller: Caller,
    Json(route): Json<system::ingress::IngressRoute>,
) -> Response {
    if !caller.has_capability(system::Capability::TenantAdmin) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let actor = match &caller {
        Caller::Root => "root".to_string(),
        Caller::User(p) => p.name.clone(),
    };

    let res = spawn_blocking(move || {
        system::with_config_write_lock(|| {
            let mut config = system::load_daemon_config();
            let norm_host = normalize_ingress_host(&route.host);
            let mut normalized_route = route.clone();
            normalized_route.host = norm_host.clone();

            let action = if let Some(existing) = config
                .ingress
                .routes
                .iter_mut()
                .find(|r| normalize_ingress_host(&r.host) == norm_host)
            {
                *existing = normalized_route.clone();
                "updated"
            } else {
                config.ingress.routes.push(normalized_route.clone());
                "created"
            };

            if let Err(err) = system::validate_daemon_config(&config) {
                return Err((StatusCode::BAD_REQUEST, err));
            }
            if !system::save_daemon_config(&config) {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to save daemon configuration".to_string(),
                ));
            }
            system::notify_ingress_reload_with_reason("route_upsert");

            system::log_audit(
                "INGRESS_ROUTE_UPSERT",
                &actor,
                Some(&norm_host),
                "SUCCESS",
                None,
                Some(json!({
                    "action": action,
                    "host": norm_host,
                    "upstream": normalized_route.upstream,
                    "tlsPassthrough": normalized_route.tls_passthrough,
                })),
            );

            Ok(json!({
                "success": true,
                "action": action,
                "route": normalized_route.to_json(),
            }))
        })
    })
    .await;

    match res {
        Ok(Ok(val)) => Json(val).into_response(),
        Ok(Err((status, err))) => (
            status,
            Json(json!({
                "success": false,
                "error": err,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

pub async fn handle_ingress_route_delete(
    caller: Caller,
    RoutePath(raw_host): RoutePath<String>,
) -> Response {
    if !caller.has_capability(system::Capability::TenantAdmin) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let decoded_host = percent_decode_route_param(&raw_host);
    let norm_host = normalize_ingress_host(&decoded_host);
    let actor = match &caller {
        Caller::Root => "root".to_string(),
        Caller::User(p) => p.name.clone(),
    };

    let res = spawn_blocking(move || {
        system::with_config_write_lock(|| {
            let mut config = system::load_daemon_config();
            let before_len = config.ingress.routes.len();
            config
                .ingress
                .routes
                .retain(|r| normalize_ingress_host(&r.host) != norm_host);
            if config.ingress.routes.len() == before_len {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("Ingress route '{}' not found", norm_host),
                ));
            }
            if let Err(err) = system::validate_daemon_config(&config) {
                return Err((StatusCode::BAD_REQUEST, err));
            }
            if !system::save_daemon_config(&config) {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to save daemon configuration".to_string(),
                ));
            }
            system::notify_ingress_reload_with_reason("route_delete");

            system::log_audit(
                "INGRESS_ROUTE_DELETE",
                &actor,
                Some(&norm_host),
                "SUCCESS",
                None,
                Some(json!({ "host": norm_host })),
            );

            Ok(json!({
                "success": true,
                "removed": norm_host,
            }))
        })
    })
    .await;

    match res {
        Ok(Ok(val)) => Json(val).into_response(),
        Ok(Err((status, err))) => (
            status,
            Json(json!({
                "success": false,
                "error": err,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

pub async fn handle_ingress_ca(caller: Caller) -> Response {
    if !caller.has_capability(system::Capability::StateRead) || !caller.is_global_scope() {
        return crate::auth::forbidden();
    }

    let res = spawn_blocking(|| {
        let cfg = system::load_daemon_config();
        let storage_dir = Path::new(&cfg.ingress.cert_storage_dir);
        let ca_path = storage_dir.join("ca").join("root-ca.crt");
        if !ca_path.is_file() {
            return None;
        }
        fs::read_to_string(&ca_path).ok()
    })
    .await;

    match res {
        Ok(Some(pem)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/x-pem-file")],
            pem,
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "Ingress Root CA certificate has not been generated yet",
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e),
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_config_payload_accepts_both_cases_and_preserves_omitted() {
        let camel: SaveConfigPayload =
            json_engine::from_str(r#"{"runtime":"docker","apiBind":"0.0.0.0:9090","cpuLimit":2.5}"#)
                .unwrap();
        assert_eq!(camel.runtime.as_deref(), Some("docker"));
        assert_eq!(camel.api_bind.as_deref(), Some("0.0.0.0:9090"));
        assert_eq!(camel.instances_path, None);
        assert_eq!(camel.cpu_limit, Some(Some(2.5)));
        assert_eq!(camel.memory_limit, None);

        let snake: SaveConfigPayload = json_engine::from_str(
            r#"{"api_bind":"127.0.0.1:8585","instances_path":"/data/inst","cpu_limit":null,"memory_limit":"1g"}"#,
        )
        .unwrap();
        assert_eq!(snake.runtime, None);
        assert_eq!(snake.api_bind.as_deref(), Some("127.0.0.1:8585"));
        assert_eq!(snake.instances_path.as_deref(), Some("/data/inst"));
        assert_eq!(snake.cpu_limit, Some(None));
        assert_eq!(snake.memory_limit, Some(Some("1g".to_string())));

        let empty_str: SaveConfigPayload =
            json_engine::from_str(r#"{"runtime":"","apiBind":"  ","instances_path":""}"#).unwrap();
        assert_eq!(empty_str.runtime, None);
        assert_eq!(empty_str.api_bind, None);
        assert_eq!(empty_str.instances_path, None);

        let extended: SaveConfigPayload = json_engine::from_str(
            r#"{"domain":"app.example.com","task_policy":{"auto_install_isolation":false,"job_worker_concurrency":6}}"#,
        )
        .unwrap();
        assert_eq!(extended.domain, Some(Some("app.example.com".to_string())));
        let mut base = system::TaskPolicy::default();
        base.max_tenant_sessions = 12;
        let merged = merge_task_policy_patch(&base, extended.task_policy.as_ref().unwrap()).unwrap();
        assert!(!merged.auto_install_isolation);
        assert_eq!(merged.job_worker_concurrency, 6);
        assert_eq!(merged.max_tenant_sessions, 12);
    }

    #[test]
    fn gc_payload_accepts_camel_and_snake_case() {
        let camel: GcPayload = json_engine::from_str(r#"{"dryRun":true}"#).unwrap();
        assert!(camel.dry_run);
        let snake: GcPayload = json_engine::from_str(r#"{"dry_run":true}"#).unwrap();
        assert!(snake.dry_run);
        let empty: GcPayload = json_engine::from_str(r#"{}"#).unwrap();
        assert!(!empty.dry_run);
    }
}
