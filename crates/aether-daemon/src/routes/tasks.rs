#![allow(unused_parens)]

use crate::auth::{Caller, forbidden};
use crate::state::{DaemonState, read_state};
use crate::web::{IntoResponse, Json, Path, Query, Response, State, StatusCode};
use aether_common::system::{
    self, PolicyError, TaskCreateRequest, TaskExecRequest, TaskForkRequest, TaskRunRequest,
    TaskStreamChunk,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::json;
use webergency_stack_core::rt::sync::mpsc;
use webergency_stack_core::rt::task::spawn_blocking;

const PREVIEW_MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
const PREVIEW_SANDBOX_CSP: &str = "sandbox allow-scripts allow-forms allow-popups";

static PENDING_TASK_IDS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn pending_task_ids() -> &'static Mutex<HashSet<String>> {
    PENDING_TASK_IDS.get_or_init(|| Mutex::new(HashSet::new()))
}

struct PendingTaskIdGuard {
    pending: &'static Mutex<HashSet<String>>,
    id: String,
}

impl Drop for PendingTaskIdGuard {
    fn drop(&mut self) {
        let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.id);
    }
}

fn try_reserve_task_id_in(
    sessions: &Mutex<HashMap<String, Arc<system::TaskSessionHandle>>>,
    pending: &Mutex<HashSet<String>>,
    id: &str,
) -> bool {
    let mut pguard = pending.lock().unwrap_or_else(|e| e.into_inner());
    if pguard.contains(id) {
        return false;
    }
    let sguard = sessions.lock().unwrap_or_else(|e| e.into_inner());
    if sguard.contains_key(id) {
        return false;
    }
    pguard.insert(id.to_string());
    true
}

fn try_reserve_task_id(
    state: &Arc<RwLock<DaemonState>>,
    id: &str,
) -> Option<PendingTaskIdGuard> {
    let sessions_arc = {
        let s = read_state(state);
        s.task_sessions.clone()
    };
    let pending = pending_task_ids();
    if try_reserve_task_id_in(&sessions_arc, pending, id) {
        Some(PendingTaskIdGuard {
            pending,
            id: id.to_string(),
        })
    } else {
        None
    }
}

struct CancelOnDrop {
    flag: Arc<AtomicBool>,
    disarmed: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if !self.disarmed {
            self.flag.store(true, Ordering::SeqCst);
        }
    }
}

fn ndjson_lines_cancellable(
    mut rx: mpsc::UnboundedReceiver<String>,
    cancel_flag: Arc<AtomicBool>,
) -> Response {
    let (tx_bytes, rx_bytes) = mpsc::channel(64);
    webergency_stack_core::rt::task::spawn(async move {
        let mut guard = CancelOnDrop {
            flag: cancel_flag,
            disarmed: false,
        };
        while let Some(line) = rx.recv().await {
            if tx_bytes.send(format!("{}\n", line).into_bytes()).await.is_err() {
                return;
            }
        }
        guard.disarmed = true;
    });
    Response::ndjson(rx_bytes)
}

fn require_caller(req: &crate::web::Request) -> Result<Caller, Response> {
    req.extensions().get::<Caller>().cloned().ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "success": false,
                "error": "Unauthorized"
            })),
        )
            .into_response()
    })
}

fn conflict_resp(msg: String) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "success": false,
            "error": msg
        })),
    )
        .into_response()
}

#[derive(Debug, Default)]
pub struct TaskStreamQuery {
    pub stream: Option<bool>,
}

impl FromJson for TaskStreamQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            stream: val.get_as_opt("stream")?,
        })
    }
}

#[derive(Debug, Default)]
pub struct TaskFileQuery {
    pub path: Option<String>,
    pub max_bytes: Option<usize>,
}

impl FromJson for TaskFileQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            path: val.get_as_opt("path")?,
            max_bytes: val
                .get_as_opt("maxBytes")?
                .or_else(|| val.get_as_opt("max_bytes").ok().flatten()),
        })
    }
}

#[derive(Debug, Default)]
pub struct TaskWriteFilesPayload {
    pub files: HashMap<String, String>,
}

impl FromJson for TaskWriteFilesPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            files: val.get_as_or("files", HashMap::new()),
        })
    }
}

fn reserved_task_sandbox_ids(state: &Arc<RwLock<DaemonState>>) -> HashSet<u32> {
    let sessions_arc = {
        let s = read_state(state);
        s.task_sessions.clone()
    };
    let guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
    guard.values().filter_map(|h| h.sandbox_id()).collect()
}

fn lookup_task_session(
    state: &Arc<RwLock<DaemonState>>,
    task_id: &str,
) -> Option<Arc<system::TaskSessionHandle>> {
    let sessions_arc = {
        let s = read_state(state);
        s.task_sessions.clone()
    };
    let guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
    guard.get(task_id).cloned()
}

fn not_found(task_id: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "success": false,
            "error": format!("Task session '{}' not found", task_id)
        })),
    )
        .into_response()
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "success": false,
            "error": msg
        })),
    )
        .into_response()
}

fn policy_error_resp(err: PolicyError) -> Response {
    match err {
        PolicyError::Forbidden(msg) => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "success": false,
                "error": msg,
                "code": "POLICY_DENIED"
            })),
        )
            .into_response(),
        PolicyError::BadRequest(msg) => bad_request(msg),
    }
}

fn quota_exceeded_resp(msg: String) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "success": false,
            "error": msg,
            "code": "QUOTA_EXCEEDED"
        })),
    )
        .into_response()
}

fn actor_name(caller: &Caller) -> String {
    match caller {
        Caller::Root => "root".to_string(),
        Caller::User(p) => format!("user:{}", p.name),
    }
}

fn has_image_template_or_caps(
    image: &str,
    template: Option<&str>,
    capabilities: &[String],
) -> bool {
    !image.trim().is_empty()
        || template.map(str::trim).is_some_and(|s| !s.is_empty())
        || capabilities.iter().any(|c| !c.trim().is_empty())
}

pub async fn handle_task_templates() -> Response {
    let templates = system::effective_task_templates();
    Json(json!({
        "success": true,
        "templates": templates.to_json()
    }))
    .into_response()
}

pub async fn handle_task_run(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Query(query): Query<TaskStreamQuery>,
    Json(mut payload): Json<TaskRunRequest>,
) -> Response {
    if !has_image_template_or_caps(&payload.image, payload.template.as_deref(), &payload.capabilities) {
        return bad_request("Must provide 'image', 'template', or 'capabilities'".to_string());
    }
    if payload.command.is_empty() {
        return bad_request("'command' must not be empty".to_string());
    }

    let effective_tenant = payload
        .tenant_id
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| {
            if caller.is_global_scope() {
                "default".to_string()
            } else {
                caller.tenant_id().to_string()
            }
        });
    if !caller.can_access_tenant(&effective_tenant) {
        return forbidden();
    }

    let had_tmpl = payload
        .template
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !payload.capabilities.is_empty();
    let templates = system::effective_task_templates();
    payload = match system::apply_template_to_run_request(&payload, &templates) {
        Ok(r) => r,
        Err(e) => return bad_request(e),
    };
    let resolved_from_tmpl = had_tmpl && payload.template.is_some();
    payload.tenant_id = Some(effective_tenant.clone());

    let policy = system::load_daemon_config().task_policy;
    let is_root = matches!(caller, Caller::Root);
    let (cpu_limit, mem_mb_limit) = match system::validate_task_run_policy(
        &mut payload,
        &policy,
        &effective_tenant,
        is_root,
        resolved_from_tmpl,
    ) {
        Ok(lims) => lims,
        Err(err) => return policy_error_resp(err),
    };

    let (quota, metering) = {
        let s = read_state(&state);
        (s.task_quota.clone(), s.metering.clone())
    };
    let lease = match quota.try_acquire_run(&effective_tenant, cpu_limit, mem_mb_limit, &policy) {
        Ok(l) => l,
        Err(msg) => return quota_exceeded_resp(msg),
    };
    let actor = actor_name(&caller);
    let net_mode = if payload.allowed_domains.is_empty()
        && payload.allowed_ips.is_empty()
        && payload.secret_injections.is_empty()
    {
        "none".to_string()
    } else {
        "allowlist".to_string()
    };
    let iso_str = payload.isolation.clone().unwrap_or_else(|| "oci".to_string());
    let tmpl_opt = payload.template.clone();
    let doms = payload.allowed_domains.clone();

    let reserved = reserved_task_sandbox_ids(&state);

    if query.stream.unwrap_or(false) {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let tx_chunk = tx.clone();
        let cancel_cb = cancel_flag.clone();
        let cb: Arc<dyn Fn(TaskStreamChunk) + Send + Sync> = Arc::new(move |chunk| {
            let line = match chunk {
                TaskStreamChunk::Stdout(data) => {
                    webergency_stack_core::codec::json::to_string(&json!({
                        "type": "stdout",
                        "data": data
                    }))
                }
                TaskStreamChunk::Stderr(data) => {
                    webergency_stack_core::codec::json::to_string(&json!({
                        "type": "stderr",
                        "data": data
                    }))
                }
            };
            if tx_chunk.send(line).is_err() {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        });

        let mut req_clone = payload.clone();
        // Template was already resolved above; clear template so aether-common skips re-resolution.
        req_clone.template = None;
        let tenant_clone = effective_tenant.clone();
        let cancel_for_run = cancel_flag.clone();
        webergency_stack_core::rt::spawn(async move {
            let res = spawn_blocking(move || {
                let _lease = lease;
                system::run_ephemeral_task_cancellable(
                    &req_clone,
                    &reserved,
                    Some(cb),
                    Some(cancel_for_run),
                )
            })
            .await;

            match res {
                Ok(Ok(exec_res)) => {
                    let (cpu_ms, mem_s) = system::ExecutionReceipt::compute_billed(
                        exec_res.duration_ms,
                        cpu_limit,
                        mem_mb_limit,
                    );
                    metering.record(system::ExecutionReceipt {
                        receipt_id: system::ExecutionReceipt::generate_id(),
                        timestamp_secs: system::unix_now(),
                        tenant_id: tenant_clone.clone(),
                        actor,
                        kind: "task_run".to_string(),
                        task_id: exec_res.task_id.clone(),
                        job_id: None,
                        schedule_id: None,
                        template: tmpl_opt,
                        image: payload.image.clone(),
                        isolation: iso_str,
                        network_mode: net_mode,
                        allowed_domains: doms,
                        duration_ms: exec_res.duration_ms,
                        cpu_limit,
                        memory_mb_limit: mem_mb_limit,
                        cpu_ms_billed: cpu_ms,
                        memory_mb_seconds_billed: mem_s,
                        exit_code: exec_res.exit_code,
                        exit_status: exec_res.exit_status.clone(),
                        exit_reason: exec_res.exit_reason.clone(),
                        workspace_bytes: 0,
                    });
                    system::log_audit(
                        "TASK_RUN",
                        "client",
                        Some(&exec_res.task_id),
                        if exec_res.success { "SUCCESS" } else { "FAILURE" },
                        exec_res.error.as_deref(),
                        Some(json!({
                            "tenantId": tenant_clone,
                            "image": payload.image,
                            "exitCode": exec_res.exit_code,
                            "exitStatus": exec_res.exit_status,
                            "timedOut": exec_res.timed_out
                        })),
                    );
                    let done = webergency_stack_core::codec::json::to_string(&json!({
                        "type": "done",
                        "result": exec_res.to_json()
                    }));
                    let _ = tx.send(done);
                }
                Ok(Err(err)) => {
                    let done = webergency_stack_core::codec::json::to_string(&json!({
                        "type": "error",
                        "error": err
                    }));
                    let _ = tx.send(done);
                }
                Err(err) => {
                    let done = webergency_stack_core::codec::json::to_string(&json!({
                        "type": "error",
                        "error": format!("Task worker failed: {}", err)
                    }));
                    let _ = tx.send(done);
                }
            }
        });

        return ndjson_lines_cancellable(rx, cancel_flag);
    }

    let img_for_audit = payload.image.clone();
    // Template was already resolved above; clear template so aether-common skips re-resolution.
    payload.template = None;
    let res = spawn_blocking(move || {
        let _lease = lease;
        system::run_ephemeral_task_cancellable(&payload, &reserved, None, None)
    })
    .await;
    match res {
        Ok(Ok(exec_res)) => {
            let (cpu_ms, mem_s) = system::ExecutionReceipt::compute_billed(
                exec_res.duration_ms,
                cpu_limit,
                mem_mb_limit,
            );
            metering.record(system::ExecutionReceipt {
                receipt_id: system::ExecutionReceipt::generate_id(),
                timestamp_secs: system::unix_now(),
                tenant_id: effective_tenant.clone(),
                actor,
                kind: "task_run".to_string(),
                task_id: exec_res.task_id.clone(),
                job_id: None,
                schedule_id: None,
                template: tmpl_opt,
                image: img_for_audit.clone(),
                isolation: iso_str,
                network_mode: net_mode,
                allowed_domains: doms,
                duration_ms: exec_res.duration_ms,
                cpu_limit,
                memory_mb_limit: mem_mb_limit,
                cpu_ms_billed: cpu_ms,
                memory_mb_seconds_billed: mem_s,
                exit_code: exec_res.exit_code,
                exit_status: exec_res.exit_status.clone(),
                exit_reason: exec_res.exit_reason.clone(),
                workspace_bytes: 0,
            });
            system::log_audit(
                "TASK_RUN",
                "client",
                Some(&exec_res.task_id),
                if exec_res.success { "SUCCESS" } else { "FAILURE" },
                exec_res.error.as_deref(),
                Some(json!({
                    "tenantId": effective_tenant,
                    "image": img_for_audit,
                    "exitCode": exec_res.exit_code,
                    "exitStatus": exec_res.exit_status,
                    "timedOut": exec_res.timed_out
                })),
            );
            Json(exec_res).into_response()
        }
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task worker failed: {}", err) })),
        )
            .into_response(),
    }
}

pub async fn handle_task_create(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json(mut payload): Json<TaskCreateRequest>,
) -> Response {
    if !has_image_template_or_caps(&payload.image, payload.template.as_deref(), &payload.capabilities) {
        return bad_request("Must provide 'image', 'template', or 'capabilities'".to_string());
    }
    let effective_tenant = payload
        .tenant_id
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| {
            if caller.is_global_scope() {
                "default".to_string()
            } else {
                caller.tenant_id().to_string()
            }
        });
    if !caller.can_access_tenant(&effective_tenant) {
        return forbidden();
    }

    let _id_guard = if let Some(ref req_id) = payload.id {
        let trimmed = req_id.trim();
        if !trimmed.is_empty() {
            if let Err(e) = system::validate_safe_identifier(trimmed) {
                return bad_request(e);
            }
            match try_reserve_task_id(&state, trimmed) {
                Some(g) => Some(g),
                None => {
                    return conflict_resp(format!("Task session '{}' already exists", trimmed));
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let had_tmpl = payload
        .template
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !payload.capabilities.is_empty();
    let templates = system::effective_task_templates();
    let (resolved_req, resolved_tmpl) = match system::apply_template_to_create_request(&payload, &templates) {
        Ok(r) => r,
        Err(e) => return bad_request(e),
    };
    payload = resolved_req;
    let resolved_from_tmpl = had_tmpl && resolved_tmpl.is_some();
    payload.tenant_id = Some(effective_tenant.clone());

    let policy = system::load_daemon_config().task_policy;
    let is_root = matches!(caller, Caller::Root);
    let (cpu_limit, mem_mb_limit) = match system::validate_task_create_policy(
        &mut payload,
        &policy,
        &effective_tenant,
        is_root,
        resolved_from_tmpl,
    ) {
        Ok(lims) => lims,
        Err(err) => return policy_error_resp(err),
    };

    let quota = read_state(&state).task_quota.clone();
    let lease = match quota.try_acquire_session(&effective_tenant, cpu_limit, mem_mb_limit, &policy) {
        Ok(l) => l,
        Err(msg) => return quota_exceeded_resp(msg),
    };

    let reserved = reserved_task_sandbox_ids(&state);
    let tenant_for_task = effective_tenant.clone();
    let img_for_audit = payload.image.clone();
    let resolved_tmpl_for_handle = resolved_tmpl.clone();
    // Template was already resolved above; clear template so aether-common skips re-resolution.
    payload.template = None;
    let res = spawn_blocking(move || {
        let mut handle = system::create_task_session(&payload, &tenant_for_task, &reserved)?;
        handle.template = resolved_tmpl_for_handle;
        handle.attach_quota_lease(lease);
        Ok::<_, String>(handle)
    })
    .await;

    match res {
        Ok(Ok(handle)) => {
            let info = handle.info();
            let id = handle.id.clone();
            let handle_arc = Arc::new(handle);
            let sessions_arc = {
                let s = read_state(&state);
                s.task_sessions.clone()
            };
            let duplicate = {
                let mut guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
                if guard.contains_key(&id) {
                    true
                } else {
                    guard.insert(id.clone(), handle_arc.clone());
                    false
                }
            };
            drop(_id_guard);
            if duplicate {
                let _ = spawn_blocking(move || handle_arc.teardown()).await;
                return conflict_resp(format!("Task session '{}' already exists", id));
            }

            system::log_audit(
                "TASK_CREATE",
                "client",
                Some(&id),
                "SUCCESS",
                None,
                Some(json!({
                    "tenantId": effective_tenant,
                    "image": img_for_audit,
                    "networkMode": info.network_mode
                })),
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "success": true,
                    "task": info.to_json()
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task worker failed: {}", err) })),
        )
            .into_response(),
    }
}

pub async fn handle_task_list(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
) -> Response {
    let sessions_arc = {
        let s = read_state(&state);
        s.task_sessions.clone()
    };
    let mut tasks: Vec<system::TaskSessionInfo> = {
        let guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|h| caller.can_access_tenant(&h.tenant_id))
            .map(|h| h.info())
            .collect()
    };
    tasks.sort_by_key(|t| t.created_at_secs);
    Json(json!({
        "success": true,
        "tasks": tasks.to_json()
    }))
    .into_response()
}

pub async fn handle_task_get(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(task_id): Path<String>,
) -> Response {
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    Json(json!({
        "success": true,
        "task": handle.info().to_json()
    }))
    .into_response()
}

pub async fn handle_task_exec(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(task_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let stream = req
        .uri()
        .query()
        .map(|q| {
            q.split('&').any(|pair| {
                matches!(
                    pair,
                    "stream=true" | "stream=1" | "stream=yes"
                )
            })
        })
        .unwrap_or(false);
    let payload: TaskExecRequest = match webergency_stack_core::codec::json::from_slice(&req.body) {
        Ok(p) => p,
        Err(e) => return bad_request(format!("Invalid JSON payload: {}", e)),
    };
    if payload.command.is_empty() {
        return bad_request("'command' must not be empty".to_string());
    }
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }

    if stream {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let tx_chunk = tx.clone();
        let cancel_cb = cancel_flag.clone();
        let cb: Arc<dyn Fn(TaskStreamChunk) + Send + Sync> = Arc::new(move |chunk| {
            if cancel_cb.load(Ordering::SeqCst) {
                return;
            }
            let line = match chunk {
                TaskStreamChunk::Stdout(data) => {
                    webergency_stack_core::codec::json::to_string(&json!({
                        "type": "stdout",
                        "data": data
                    }))
                }
                TaskStreamChunk::Stderr(data) => {
                    webergency_stack_core::codec::json::to_string(&json!({
                        "type": "stderr",
                        "data": data
                    }))
                }
            };
            if tx_chunk.send(line).is_err() {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        });

        let req_clone = payload.clone();
        let handle_task = handle.clone();
        let metering = read_state(&state).metering.clone();
        let actor = actor_name(&caller);
        let cancel_for_exec = cancel_flag.clone();
        webergency_stack_core::rt::spawn(async move {
            let res = spawn_blocking(move || {
                if cancel_for_exec.load(Ordering::SeqCst) {
                    return Err("Stream client disconnected before exec started".to_string());
                }
                system::exec_in_task_session(&handle_task, &req_clone, Some(cb))
            })
            .await;
            match res {
                Ok(Ok(exec_res)) => {
                    let (cpu_ms, mem_s) = system::ExecutionReceipt::compute_billed(
                        exec_res.duration_ms,
                        handle.cpu_limit,
                        handle.memory_mb_limit,
                    );
                    metering.record(system::ExecutionReceipt {
                        receipt_id: system::ExecutionReceipt::generate_id(),
                        timestamp_secs: system::unix_now(),
                        tenant_id: handle.tenant_id.clone(),
                        actor,
                        kind: "task_exec".to_string(),
                        task_id: exec_res.task_id.clone(),
                        job_id: None,
                        schedule_id: None,
                        template: handle.template.clone(),
                        image: handle.image.clone(),
                        isolation: handle.isolation.clone(),
                        network_mode: handle.network_mode.clone(),
                        allowed_domains: handle.allowed_domains.clone(),
                        duration_ms: exec_res.duration_ms,
                        cpu_limit: handle.cpu_limit,
                        memory_mb_limit: handle.memory_mb_limit,
                        cpu_ms_billed: cpu_ms,
                        memory_mb_seconds_billed: mem_s,
                        exit_code: exec_res.exit_code,
                        exit_status: exec_res.exit_status.clone(),
                        exit_reason: exec_res.exit_reason.clone(),
                        workspace_bytes: 0,
                    });
                    system::log_audit(
                        "TASK_EXEC",
                        "client",
                        Some(&exec_res.task_id),
                        if exec_res.success { "SUCCESS" } else { "FAILURE" },
                        exec_res.error.as_deref(),
                        Some(json!({
                            "exitCode": exec_res.exit_code,
                            "exitStatus": exec_res.exit_status,
                            "timedOut": exec_res.timed_out
                        })),
                    );
                    let done = webergency_stack_core::codec::json::to_string(&json!({
                        "type": "done",
                        "result": exec_res.to_json()
                    }));
                    let _ = tx.send(done);
                }
                Ok(Err(err)) => {
                    let done = webergency_stack_core::codec::json::to_string(&json!({
                        "type": "error",
                        "error": err
                    }));
                    let _ = tx.send(done);
                }
                Err(err) => {
                    let done = webergency_stack_core::codec::json::to_string(&json!({
                        "type": "error",
                        "error": format!("Task exec worker failed: {}", err)
                    }));
                    let _ = tx.send(done);
                }
            }
        });
        return ndjson_lines_cancellable(rx, cancel_flag);
    }

    let handle_task = handle.clone();
    let metering = read_state(&state).metering.clone();
    let actor = actor_name(&caller);
    let res =
        spawn_blocking(move || system::exec_in_task_session(&handle_task, &payload, None)).await;
    match res {
        Ok(Ok(exec_res)) => {
            let (cpu_ms, mem_s) = system::ExecutionReceipt::compute_billed(
                exec_res.duration_ms,
                handle.cpu_limit,
                handle.memory_mb_limit,
            );
            metering.record(system::ExecutionReceipt {
                receipt_id: system::ExecutionReceipt::generate_id(),
                timestamp_secs: system::unix_now(),
                tenant_id: handle.tenant_id.clone(),
                actor,
                kind: "task_exec".to_string(),
                task_id: exec_res.task_id.clone(),
                job_id: None,
                schedule_id: None,
                template: handle.template.clone(),
                image: handle.image.clone(),
                isolation: handle.isolation.clone(),
                network_mode: handle.network_mode.clone(),
                allowed_domains: handle.allowed_domains.clone(),
                duration_ms: exec_res.duration_ms,
                cpu_limit: handle.cpu_limit,
                memory_mb_limit: handle.memory_mb_limit,
                cpu_ms_billed: cpu_ms,
                memory_mb_seconds_billed: mem_s,
                exit_code: exec_res.exit_code,
                exit_status: exec_res.exit_status.clone(),
                exit_reason: exec_res.exit_reason.clone(),
                workspace_bytes: 0,
            });
            system::log_audit(
                "TASK_EXEC",
                "client",
                Some(&exec_res.task_id),
                if exec_res.success { "SUCCESS" } else { "FAILURE" },
                exec_res.error.as_deref(),
                Some(json!({
                    "exitCode": exec_res.exit_code,
                    "exitStatus": exec_res.exit_status,
                    "timedOut": exec_res.timed_out
                })),
            );
            Json(exec_res).into_response()
        }
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task exec worker failed: {}", err) })),
        )
            .into_response(),
    }
}

pub async fn handle_task_write_files(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(task_id): Path<String>,
    Json(payload): Json<TaskWriteFilesPayload>,
) -> Response {
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    handle.touch();
    let ws = handle.workspace_dir.clone();
    let files = payload.files;
    let count = files.len();
    let res = spawn_blocking(move || system::write_workspace_files(&ws, &files)).await;
    match res {
        Ok(Ok(())) => Json(json!({
            "success": true,
            "id": task_id,
            "written": count
        }))
        .into_response(),
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task write worker failed: {}", err) })),
        )
            .into_response(),
    }
}

pub async fn handle_task_read_files(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(task_id): Path<String>,
    Query(query): Query<TaskFileQuery>,
) -> Response {
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    handle.touch();
    let ws = handle.workspace_dir.clone();
    if let Some(rel_path) = query.path.filter(|p| !p.trim().is_empty()) {
        let max_bytes = system::clamp_max_output_bytes(query.max_bytes);
        let rel_clone = rel_path.clone();
        let res = spawn_blocking(move || system::read_workspace_file(&ws, &rel_clone, max_bytes))
            .await;
        match res {
            Ok(Ok(content)) => Json(json!({
                "success": true,
                "id": task_id,
                "path": rel_path,
                "content": content
            }))
            .into_response(),
            Ok(Err(err)) => bad_request(err),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "success": false, "error": format!("Task read worker failed: {}", err) })),
            )
                .into_response(),
        }
    } else {
        let res = spawn_blocking(move || system::list_workspace_files(&ws)).await;
        match res {
            Ok(Ok(files)) => Json(json!({
                "success": true,
                "id": task_id,
                "files": files
            }))
            .into_response(),
            Ok(Err(err)) => bad_request(err),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "success": false, "error": format!("Task list worker failed: {}", err) })),
            )
                .into_response(),
        }
    }
}

pub async fn handle_task_destroy(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(task_id): Path<String>,
) -> Response {
    let sessions_arc = {
        let s = read_state(&state);
        s.task_sessions.clone()
    };
    let handle = {
        let guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
        let Some(existing) = guard.get(&task_id) else {
            return not_found(&task_id);
        };
        if !caller.can_access_tenant(&existing.tenant_id) {
            return forbidden();
        }
        drop(guard);
        let mut wguard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
        wguard.remove(&task_id)
    };
    if let Some(h) = handle {
        let previews = read_state(&state).task_previews.clone();
        previews.revoke_for_task(&task_id);
        let _ = spawn_blocking(move || h.teardown()).await;
        system::log_audit("TASK_DESTROY", "client", Some(&task_id), "SUCCESS", None, None);
    }
    Json(json!({
        "success": true,
        "id": task_id
    }))
    .into_response()
}

fn percent_decode(input: &str) -> String {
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

fn query_param(req: &crate::web::Request, key: &str) -> Option<String> {
    let q = req.uri().query()?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

pub async fn handle_task_upload_file(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(task_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    let Some(rel_path) = query_param(&req, "path").filter(|s| !s.trim().is_empty()) else {
        return bad_request("Missing required 'path' query parameter".to_string());
    };
    handle.touch();
    let ws = handle.workspace_dir.clone();
    let data = req.body;
    let byte_len = data.len();
    let rel_clone = rel_path.clone();
    let res =
        spawn_blocking(move || system::write_workspace_file_bytes(&ws, &rel_clone, &data)).await;
    match res {
        Ok(Ok(())) => Json(json!({
            "success": true,
            "id": task_id,
            "path": rel_path,
            "bytes": byte_len
        }))
        .into_response(),
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task upload worker failed: {}", err) })),
        )
            .into_response(),
    }
}

pub async fn handle_task_download_file(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(task_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    let Some(rel_path) = query_param(&req, "path").filter(|s| !s.trim().is_empty()) else {
        return bad_request("Missing required 'path' query parameter".to_string());
    };
    handle.touch();
    let ws = handle.workspace_dir.clone();
    let rel_clone = rel_path.clone();
    let res =
        spawn_blocking(move || system::read_workspace_file_bytes(&ws, &rel_clone, 64 * 1024 * 1024))
            .await;
    match res {
        Ok(Ok(bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(crate::web::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .unwrap(),
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task download worker failed: {}", err) })),
        )
            .into_response(),
    }
}

pub async fn handle_task_upload_archive(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(task_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    let sub_path = query_param(&req, "path").filter(|s| !s.trim().is_empty());
    handle.touch();
    let ws = handle.workspace_dir.clone();
    let body = req.body;
    let res = spawn_blocking(move || {
        system::extract_workspace_tar_gz(&ws, &body, sub_path.as_deref())
    })
    .await;
    match res {
        Ok(Ok(extracted)) => Json(json!({
            "success": true,
            "id": task_id,
            "extracted": extracted
        }))
        .into_response(),
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task archive extract worker failed: {}", err) })),
        )
            .into_response(),
    }
}

pub async fn handle_task_download_archive(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(task_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    let sub_path = query_param(&req, "path").filter(|s| !s.trim().is_empty());
    handle.touch();
    let ws = handle.workspace_dir.clone();
    let res = spawn_blocking(move || {
        system::pack_workspace_tar_gz(&ws, sub_path.as_deref(), 64 * 1024 * 1024)
    })
    .await;
    match res {
        Ok(Ok(bytes)) => Response::builder()
            .status(StatusCode::OK)
            .header(crate::web::header::CONTENT_TYPE, "application/gzip")
            .body(bytes)
            .unwrap(),
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task archive pack worker failed: {}", err) })),
        )
            .into_response(),
    }
}

fn validate_fork_request_policy(
    check_req: &mut TaskCreateRequest,
    policy: &system::TaskPolicy,
    tenant_id: &str,
    is_root: bool,
    resolved_from_tmpl: bool,
) -> Result<(f64, u64), PolicyError> {
    system::validate_task_create_policy(check_req, policy, tenant_id, is_root, resolved_from_tmpl)
}

pub async fn handle_task_fork(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(task_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(source) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&source.tenant_id) {
        return forbidden();
    }
    let mut payload: TaskForkRequest = if req.body.is_empty() {
        TaskForkRequest::default()
    } else {
        match webergency_stack_core::codec::json::from_slice(&req.body) {
            Ok(p) => p,
            Err(e) => return bad_request(format!("Invalid JSON payload: {}", e)),
        }
    };

    let _id_guard = if let Some(ref req_id) = payload.id {
        let trimmed = req_id.trim();
        if !trimmed.is_empty() {
            if let Err(e) = system::validate_safe_identifier(trimmed) {
                return bad_request(e);
            }
            match try_reserve_task_id(&state, trimmed) {
                Some(g) => Some(g),
                None => {
                    return conflict_resp(format!("Task session '{}' already exists", trimmed));
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let policy = system::load_daemon_config().task_policy;
    let is_root = matches!(caller, Caller::Root);
    let mut policy_req = TaskCreateRequest {
        id: payload.id.clone(),
        image: source.image.clone(),
        template: source.template.clone(),
        capabilities: source.capabilities.clone(),
        workdir: Some(source.workdir.clone()),
        env: payload.env.clone(),
        mounts: Vec::new(),
        files: HashMap::new(),
        allowed_domains: payload
            .allowed_domains
            .clone()
            .unwrap_or_else(|| source.allowed_domains.clone()),
        allowed_ips: payload
            .allowed_ips
            .clone()
            .unwrap_or_else(|| source.allowed_ips.clone()),
        limits: payload.limits.clone().or_else(|| {
            Some(system::PodLimits {
                cpu: Some(source.cpu_limit),
                memory: Some(format!("{}m", source.memory_mb_limit)),
            })
        }),
        pids_limit: None,
        read_only_rootfs: None,
        isolation: payload
            .isolation
            .clone()
            .or_else(|| Some(source.isolation.clone())),
        ttl_seconds: payload.ttl_seconds.or(Some(source.ttl_seconds)),
        idle_timeout_seconds: payload
            .idle_timeout_seconds
            .or(Some(source.idle_timeout_seconds)),
        tenant_id: Some(source.tenant_id.clone()),
        user: source.user.clone(),
        expose_ports: source.expose_ports.clone(),
        secret_injections: Vec::new(),
    };
    let resolved_from_tmpl = source.template.is_some();
    let (cpu, mem_mb) = match validate_fork_request_policy(
        &mut policy_req,
        &policy,
        &source.tenant_id,
        is_root,
        resolved_from_tmpl,
    ) {
        Ok(lims) => lims,
        Err(err) => return policy_error_resp(err),
    };
    // Propagate policy-enforced isolation floor to fork_task_session.
    payload.isolation = policy_req.isolation;

    let quota = read_state(&state).task_quota.clone();
    let lease = match quota.try_acquire_session(&source.tenant_id, cpu, mem_mb, &policy) {
        Ok(l) => l,
        Err(msg) => return quota_exceeded_resp(msg),
    };

    let reserved = reserved_task_sandbox_ids(&state);
    let max_ws = policy.max_workspace_bytes;
    let src_clone = source.clone();
    let res = spawn_blocking(move || {
        let h = system::fork_task_session(&src_clone, &payload, &reserved, max_ws)?;
        h.attach_quota_lease(lease);
        Ok::<_, String>(h)
    })
    .await;

    match res {
        Ok(Ok(handle)) => {
            let info = handle.info();
            let new_id = handle.id.clone();
            let handle_arc = Arc::new(handle);
            let sessions_arc = read_state(&state).task_sessions.clone();
            let duplicate = {
                let mut guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
                if guard.contains_key(&new_id) {
                    true
                } else {
                    guard.insert(new_id.clone(), handle_arc.clone());
                    false
                }
            };
            drop(_id_guard);
            if duplicate {
                let _ = spawn_blocking(move || handle_arc.teardown()).await;
                return conflict_resp(format!("Task session '{}' already exists", new_id));
            }
            system::log_audit(
                "TASK_FORK",
                "client",
                Some(&new_id),
                "SUCCESS",
                None,
                Some(json!({ "sourceTaskId": task_id, "tenantId": info.tenant_id })),
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "success": true,
                    "sourceId": task_id,
                    "task": info.to_json()
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => bad_request(err),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Task fork worker failed: {}", err) })),
        )
            .into_response(),
    }
}

fn is_valid_header_name(name: &str) -> bool {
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

fn is_valid_header_value(value: &str) -> bool {
    !value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn build_preview_response(
    status: StatusCode,
    upstream_headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header("content-security-policy", PREVIEW_SANDBOX_CSP)
        .header("x-frame-options", "SAMEORIGIN")
        .header("x-robots-tag", "noindex")
        .header("referrer-policy", "no-referrer")
        .header("x-content-type-options", "nosniff");
    for (k, v) in upstream_headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding"
                | "content-length"
                | "connection"
                | "set-cookie"
                | "set-cookie2"
                | "content-security-policy"
                | "content-security-policy-report-only"
                | "x-frame-options"
                | "x-robots-tag"
                | "referrer-policy"
                | "x-content-type-options"
        ) {
            continue;
        }
        if !is_valid_header_name(&k) || !is_valid_header_value(&v) {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    match builder.body(body) {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "success": false, "error": "Invalid upstream preview response" })),
        )
            .into_response(),
    }
}

fn resolve_task_preview_upstream(handle: &system::TaskSessionHandle, port: u16) -> Result<String, String> {
    if let Some(sid) = handle.sandbox_id() {
        let (_, client_ip) = system::get_sandbox_ips(sid);
        return Ok(format!("{}:{}", client_ip, port));
    }
    let tool = handle.container_tool();
    let out = std::process::Command::new(&tool)
        .args(["port", &handle.container_name, &format!("{}/tcp", port)])
        .output()
        .map_err(|e| format!("Failed to resolve exposed port via {}: {}", tool, e))?;
    if !out.status.success() {
        return Err(format!(
            "Port {} is not exposed on offline task '{}'; create the task with exposePorts: [{}]",
            port, handle.id, port
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| format!("No host binding found for port {} on task '{}'", port, handle.id))?;
    Ok(line.to_string())
}

pub async fn handle_task_preview_create(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(task_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    let val: webergency_stack_core::codec::ConfigValue = if req.body.is_empty() {
        json!({})
    } else {
        match webergency_stack_core::codec::json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return bad_request(format!("Invalid JSON payload: {}", e)),
        }
    };
    let port = val.get_as_opt::<u16>("port").ok().flatten().unwrap_or(3000);
    if port == 0 {
        return bad_request("Preview port must be > 0".to_string());
    }
    let ttl_secs = val
        .get_as_opt::<u64>("ttlSeconds")
        .ok()
        .flatten()
        .or_else(|| val.get_as_opt::<u64>("ttl_seconds").ok().flatten())
        .unwrap_or(600);

    let upstream = if matches!(caller, Caller::Root)
        && let Some(ov) = val
            .get_as_opt::<String>("upstreamOverride")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
    {
        ov
    } else {
        if handle.sandbox_id().is_some() && !handle.expose_ports.contains(&port) {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "success": false,
                    "error": format!(
                        "Port {} is not listed in exposePorts for task '{}'",
                        port, handle.id
                    ),
                    "code": "PORT_NOT_EXPOSED"
                })),
            )
                .into_response();
        }
        match resolve_task_preview_upstream(&handle, port) {
            Ok(addr) => addr,
            Err(e) => return bad_request(e),
        }
    };

    let previews = read_state(&state).task_previews.clone();
    let lease = match previews.create_preview(&handle.id, &handle.tenant_id, port, &upstream, ttl_secs) {
        Ok(l) => l,
        Err(err) => {
            let status = if err.contains("limit reached") {
                StatusCode::TOO_MANY_REQUESTS
            } else if err.contains("CSPRNG") {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return (
                status,
                Json(json!({
                    "success": false,
                    "error": err
                })),
            )
                .into_response();
        }
    };
    system::log_audit(
        "TASK_PREVIEW_CREATE",
        "client",
        Some(&handle.id),
        "SUCCESS",
        None,
        Some(json!({
            "tenantId": handle.tenant_id,
            "port": port,
            "ttlSeconds": ttl_secs,
            "expiresAtSecs": lease.expires_at_secs
        })),
    );
    (
        StatusCode::CREATED,
        Json(json!({
            "success": true,
            "preview": lease.to_json()
        })),
    )
        .into_response()
}

pub async fn handle_task_preview_delete(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(task_id): Path<String>,
) -> Response {
    let Some(handle) = lookup_task_session(&state, &task_id) else {
        return not_found(&task_id);
    };
    if !caller.can_access_tenant(&handle.tenant_id) {
        return forbidden();
    }
    let previews = read_state(&state).task_previews.clone();
    let revoked = previews.revoke_for_task(&task_id);
    Json(json!({
        "success": true,
        "id": task_id,
        "revoked": revoked
    }))
    .into_response()
}

pub async fn preview_dispatch_middleware(
    State(state): State<Arc<RwLock<DaemonState>>>,
    req: crate::web::Request,
    next: crate::web::Next,
) -> Response {
    let path = req.uri().path().to_string();
    let Some(after_prefix) = path.strip_prefix("/preview/") else {
        return next.run(req).await;
    };

    let (token, rest_path) = match after_prefix.split_once('/') {
        Some((t, r)) => (t.to_string(), format!("/{}", r)),
        None => (after_prefix.to_string(), "/".to_string()),
    };
    if token.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "success": false, "error": "Preview token missing" })),
        )
            .into_response();
    }

    if req.body.len() > PREVIEW_MAX_REQUEST_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "success": false,
                "error": format!(
                    "Preview request body exceeds {} byte limit",
                    PREVIEW_MAX_REQUEST_BODY_BYTES
                )
            })),
        )
            .into_response();
    }

    let previews = read_state(&state).task_previews.clone();
    let Some(lease) = previews.lookup_valid(&token, system::unix_now()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "success": false, "error": "Preview URL not found or expired" })),
        )
            .into_response();
    };

    let query = req
        .uri()
        .query()
        .map(|q| format!("?{}", q))
        .unwrap_or_default();
    let target_url = format!("http://{}{}{}", lease.upstream_addr, rest_path, query);
    let method = req.method().as_str().to_string();
    let body = req.body.clone();
    let mut fwd_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in req.headers().iter() {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "authorization" | "cookie" | "x-api-token" | "connection" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        fwd_headers.push((k.to_string(), v.as_str().to_string()));
    }

    let res = spawn_blocking(move || {
        let client = webergency_stack_core::net::http::HttpClient::new()
            .timeout(std::time::Duration::from_secs(15))
            .with_max_redirects(0);
        let hdr_refs: Vec<(&str, &str)> = fwd_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        client.request_with_headers(&method, &target_url, &hdr_refs, &body)
    })
    .await;

    match res {
        Ok(Ok(upstream)) => {
            let status = StatusCode::from(upstream.status());
            build_preview_response(status, upstream.headers, upstream.body)
        }
        _ => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "success": false, "error": "Task preview upstream unreachable" })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_response_strips_set_cookie_enforces_sandbox_csp_and_skips_invalid_headers() {
        let headers = vec![
            ("Content-Type".to_string(), "text/html".to_string()),
            ("Set-Cookie".to_string(), "aether_session=evil; Path=/".to_string()),
            ("set-cookie2".to_string(), "x=y".to_string()),
            ("Content-Security-Policy".to_string(), "default-src *".to_string()),
            ("Referrer-Policy".to_string(), "unsafe-url".to_string()),
            ("X-Content-Type-Options".to_string(), "none".to_string()),
            ("Bad\r\nHeader".to_string(), "val".to_string()),
            ("X-Evil".to_string(), "ok\r\nSet-Cookie: bad=1".to_string()),
            ("X-Good".to_string(), "hello".to_string()),
        ];
        let resp = build_preview_response(StatusCode::OK, headers, b"<h1>hi</h1>".to_vec());
        assert_eq!(resp.status, StatusCode::OK);
        assert!(resp.headers.get("set-cookie").is_none());
        assert!(resp.headers.get("set-cookie2").is_none());
        assert!(resp.headers.get("x-evil").is_none());
        let csp = resp
            .headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(csp, PREVIEW_SANDBOX_CSP);
        assert!(!csp.contains("allow-same-origin"));
        assert_eq!(
            resp.headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            resp.headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers.get("x-good").and_then(|v| v.to_str().ok()),
            Some("hello")
        );
        assert_eq!(
            resp.headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("text/html")
        );
    }

    #[test]
    fn fork_policy_rejects_nan_cpu_isolation_downgrade_ttl_and_read_only_bypass() {
        let mut policy = system::TaskPolicy::default();
        policy.min_isolation = Some("gvisor".to_string());
        policy.max_ttl_seconds = 600;
        policy.enforce_read_only_rootfs = true;
        policy.allowed_image_prefixes = vec!["alpine:3.20".to_string()];

        let base_req = || TaskCreateRequest {
            id: Some("fork-1".to_string()),
            image: "alpine:3.20".to_string(),
            template: None,
            capabilities: Vec::new(),
            workdir: Some("/workspace".to_string()),
            env: HashMap::new(),
            mounts: Vec::new(),
            files: HashMap::new(),
            allowed_domains: Vec::new(),
            allowed_ips: Vec::new(),
            limits: Some(system::PodLimits {
                cpu: Some(1.0),
                memory: Some("256m".to_string()),
            }),
            pids_limit: None,
            read_only_rootfs: Some(true),
            isolation: Some("gvisor".to_string()),
            ttl_seconds: Some(300),
            idle_timeout_seconds: Some(120),
            tenant_id: Some("acme".to_string()),
            user: None,
            expose_ports: Vec::new(),
            secret_injections: Vec::new(),
        };

        // NaN CPU must be rejected.
        let mut nan_req = base_req();
        nan_req.limits = Some(system::PodLimits {
            cpu: Some(f64::NAN),
            memory: Some("256m".to_string()),
        });
        assert!(validate_fork_request_policy(&mut nan_req, &policy, "acme", false, false).is_err());

        // Isolation downgrade must be rejected for non-root caller.
        let mut iso_req = base_req();
        iso_req.isolation = Some("oci".to_string());
        assert!(matches!(
            validate_fork_request_policy(&mut iso_req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));

        // TTL exceeding policy ceiling must be rejected.
        let mut ttl_req = base_req();
        ttl_req.ttl_seconds = Some(9999);
        assert!(matches!(
            validate_fork_request_policy(&mut ttl_req, &policy, "acme", false, false),
            Err(PolicyError::BadRequest(_))
        ));

        // read_only_rootfs=false bypass must be rejected for non-root caller.
        let mut ro_req = base_req();
        ro_req.read_only_rootfs = Some(false);
        assert!(matches!(
            validate_fork_request_policy(&mut ro_req, &policy, "acme", false, false),
            Err(PolicyError::Forbidden(_))
        ));

        // Valid request passes.
        let mut ok_req = base_req();
        let (cpu, mem) =
            validate_fork_request_policy(&mut ok_req, &policy, "acme", false, false).unwrap();
        assert_eq!(cpu, 1.0);
        assert_eq!(mem, 256);
    }

    #[test]
    fn concurrent_duplicate_task_id_reservation_allows_only_one() {
        let sessions: Arc<Mutex<HashMap<String, Arc<system::TaskSessionHandle>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
        let wins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(8));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = sessions.clone();
            let p = pending.clone();
            let w = wins.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                if try_reserve_task_id_in(&s, &p, "dup-task-1") {
                    w.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(wins.load(Ordering::SeqCst), 1);

        // Once released, the ID can be reserved again.
        pending.lock().unwrap().remove("dup-task-1");
        assert!(try_reserve_task_id_in(&sessions, &pending, "dup-task-1"));
    }

    #[test]
    fn require_caller_fails_closed_with_401() {
        let req = crate::web::Request::builder()
            .uri("/api/tasks/t1/exec")
            .body(Vec::new())
            .unwrap();
        let resp = require_caller(&req).err().expect("missing caller must fail");
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    }
}
