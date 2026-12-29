#![allow(unused_parens)]

use crate::auth::{Caller, forbidden};
use crate::state::{DaemonState, read_state};
use crate::web::{IntoResponse, Json, Path, Response, State, StatusCode};
use aether_common::system::{self, JobStatus, JobSubmitRequest, PolicyError, TaskStreamChunk};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use webergency_stack_core::json;
use webergency_stack_core::rt::sync::{broadcast, mpsc};
use webergency_stack_core::rt::task::spawn_blocking;
use webergency_stack_core::rt::time::sleep;

static JOB_CANCEL_FLAGS: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();

fn job_cancel_flags() -> &'static Mutex<HashMap<String, Arc<AtomicBool>>> {
    JOB_CANCEL_FLAGS.get_or_init(|| Mutex::new(HashMap::new()))
}

struct JobCancelFlagGuard(String);

impl Drop for JobCancelFlagGuard {
    fn drop(&mut self) {
        let mut guard = job_cancel_flags().lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.0);
    }
}

fn register_job_cancel_flag(job_id: &str, flag: Arc<AtomicBool>) -> JobCancelFlagGuard {
    let mut guard = job_cancel_flags().lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(job_id.to_string(), flag);
    JobCancelFlagGuard(job_id.to_string())
}

pub fn signal_job_cancel(job_id: &str) -> bool {
    let guard = job_cancel_flags().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(flag) = guard.get(job_id) {
        flag.store(true, Ordering::SeqCst);
        true
    } else {
        false
    }
}

fn deliver_job_webhook_pinned(
    url: &str,
    secret: Option<&str>,
    payload_json: &str,
    allow_private: bool,
) -> (bool, Option<u16>) {
    let ts = system::unix_now();
    let ts_str = ts.to_string();
    let sig = secret
        .filter(|s| !s.is_empty())
        .map(|s| system::sign_webhook_payload(s, ts, payload_json.as_bytes()));

    let mut headers: Vec<(String, String)> = vec![("X-Aether-Timestamp".to_string(), ts_str)];
    if let Some(s) = sig {
        headers.push(("X-Aether-Signature".to_string(), s));
    }

    let mut last_status = None;
    for attempt in 0..3u64 {
        match system::ssrf::post_json_pinned(
            url,
            &headers,
            payload_json.as_bytes(),
            allow_private,
            Duration::from_secs(10),
        ) {
            Ok((code, _body)) => {
                last_status = Some(code);
                if (200..300).contains(&code) {
                    return (true, Some(code));
                }
            }
            Err(_) => {
                last_status = None;
            }
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_secs(1 << attempt));
        }
    }
    (false, last_status)
}

pub fn spawn_job_webhook(
    job_store: Arc<system::JobStore>,
    job: system::JobRecord,
    allow_private: bool,
) {
    if !job.status.is_terminal() {
        return;
    }
    let Some(ref wh_url) = job.webhook_url else {
        return;
    };
    let payload = webergency_stack_core::codec::json::to_string(&job.webhook_payload());
    let url_c = wh_url.clone();
    let sec_c = job.webhook_secret.clone();
    let jid_c = job.id.clone();
    webergency_stack_core::rt::spawn(async move {
        let (ok, code) = spawn_blocking(move || {
            deliver_job_webhook_pinned(&url_c, sec_c.as_deref(), &payload, allow_private)
        })
        .await
        .unwrap_or((false, None));
        let _ = spawn_blocking(move || {
            job_store.record_webhook_outcome(&jid_c, ok, code);
        })
        .await;
    });
}

fn actor_name(caller: &Caller) -> String {
    match caller {
        Caller::Root => "root".to_string(),
        Caller::User(p) => format!("user:{}", p.name),
    }
}

fn require_caller(req: &crate::web::Request) -> Result<Caller, Response> {
    req.extensions().get::<Caller>().cloned().ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "success": false, "error": "Unauthorized" })),
        )
            .into_response()
    })
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "success": false, "error": msg })),
    )
        .into_response()
}

fn internal_error(msg: String) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "success": false, "error": msg })),
    )
        .into_response()
}

fn not_found(id: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "success": false, "error": format!("Job '{}' not found", id) })),
    )
        .into_response()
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

pub async fn handle_job_submit(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json(mut payload): Json<JobSubmitRequest>,
) -> Response {
    if !has_image_template_or_caps(
        &payload.task.image,
        payload.task.template.as_deref(),
        &payload.task.capabilities,
    ) {
        return bad_request("Must provide 'image', 'template', or 'capabilities'".to_string());
    }
    if payload.task.command.is_empty() {
        return bad_request("'command' must not be empty".to_string());
    }

    let effective_tenant = payload
        .task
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

    let had_template_or_caps = payload
        .task
        .template
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !payload.task.capabilities.is_empty();
    let templates = system::effective_task_templates();
    let resolved_task = match system::apply_template_to_run_request(&payload.task, &templates) {
        Ok(r) => r,
        Err(e) => return bad_request(e),
    };
    let resolved_from_template = had_template_or_caps && resolved_task.template.is_some();
    payload.task = resolved_task;
    payload.task.tenant_id = Some(effective_tenant.clone());

    let policy = system::load_daemon_config().task_policy;
    let is_root = matches!(caller, Caller::Root);
    if let Err(err) = system::validate_task_run_policy(
        &mut payload.task,
        &policy,
        &effective_tenant,
        is_root,
        resolved_from_template,
    ) {
        return match err {
            PolicyError::Forbidden(m) => (
                StatusCode::FORBIDDEN,
                Json(json!({ "success": false, "error": m })),
            )
                .into_response(),
            PolicyError::BadRequest(m) => bad_request(m),
        };
    }

    if let Some(ref url) = payload.webhook_url
        && !url.trim().is_empty()
        && let Err(e) = system::validate_outbound_http_url(url, !policy.block_private_egress)
    {
        return bad_request(format!("Invalid webhookUrl: {}", e));
    }

    let job_store = {
        let s = read_state(&state);
        s.job_store.clone()
    };
    let tenant_for_submit = effective_tenant.clone();
    let actor = actor_name(&caller);
    let submit_res = spawn_blocking(move || {
        job_store.try_submit(&tenant_for_submit, &actor, payload, None)
    })
    .await;
    let (record, dedup) = match submit_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            return internal_error(format!("Failed to persist job submission: {}", err));
        }
        Err(err) => {
            return internal_error(format!("Job submit worker failed: {}", err));
        }
    };
    system::log_audit(
        "JOB_SUBMIT",
        "client",
        Some(&record.id),
        "SUCCESS",
        None,
        Some(json!({
            "tenantId": effective_tenant,
            "deduplicated": dedup,
            "priority": record.priority
        })),
    );
    let status = if dedup {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    (
        status,
        Json(json!({
            "success": true,
            "deduplicated": dedup,
            "job": record.to_public_json()
        })),
    )
        .into_response()
}

pub async fn handle_job_list(
    State(state): State<Arc<RwLock<DaemonState>>>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let status_filter = query_param(&req, "status");
    let job_store = {
        let s = read_state(&state);
        s.job_store.clone()
    };
    let jobs: Vec<_> = job_store
        .list(status_filter.as_deref())
        .into_iter()
        .filter(|j| caller.can_access_tenant(&j.tenant_id))
        .map(|j| j.to_public_json())
        .collect();
    Json(json!({
        "success": true,
        "jobs": jobs
    }))
    .into_response()
}

pub async fn handle_job_get(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(job_id): Path<String>,
) -> Response {
    let job_store = {
        let s = read_state(&state);
        s.job_store.clone()
    };
    let Some(job) = job_store.get(&job_id) else {
        return not_found(&job_id);
    };
    if !caller.can_access_tenant(&job.tenant_id) {
        return forbidden();
    }
    Json(json!({
        "success": true,
        "job": job.to_public_json()
    }))
    .into_response()
}

pub async fn handle_job_logs(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Path(job_id): Path<String>,
    req: crate::web::Request,
) -> Response {
    let caller = match require_caller(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let stream = query_param(&req, "stream")
        .map(|v| matches!(v.as_str(), "true" | "1" | "yes"))
        .unwrap_or(false);

    let (job_store, channels_arc) = {
        let s = read_state(&state);
        (s.job_store.clone(), s.job_log_channels.clone())
    };
    let Some(job) = job_store.get(&job_id) else {
        return not_found(&job_id);
    };
    if !caller.can_access_tenant(&job.tenant_id) {
        return forbidden();
    }

    if stream {
        let rx_opt = {
            let guard = channels_arc.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&job_id).map(|tx| tx.subscribe())
        };
        if let Some(mut rx) = rx_opt {
            let (tx, out_rx) = mpsc::unbounded_channel::<String>();
            webergency_stack_core::rt::spawn(async move {
                while let Ok(line) = rx.recv().await {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
            return Response::ndjson_lines(out_rx);
        }
    }

    let (stdout, stderr, exit_code) = job
        .last_result
        .as_ref()
        .map(|r| (r.stdout.clone(), r.stderr.clone(), Some(r.exit_code)))
        .unwrap_or_default();
    Json(json!({
        "success": true,
        "id": job.id,
        "status": job.status.as_str(),
        "stdout": stdout,
        "stderr": stderr,
        "exitCode": exit_code
    }))
    .into_response()
}

pub async fn handle_job_cancel(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(job_id): Path<String>,
) -> Response {
    let job_store = {
        let s = read_state(&state);
        s.job_store.clone()
    };
    let Some(existing) = job_store.get(&job_id) else {
        return not_found(&job_id);
    };
    if !caller.can_access_tenant(&existing.tenant_id) {
        return forbidden();
    }
    let was_already_terminal = existing.status.is_terminal();

    let store_for_cancel = job_store.clone();
    let jid_for_cancel = job_id.clone();
    let cancel_res = spawn_blocking(move || store_for_cancel.try_cancel(&jid_for_cancel)).await;
    let (updated, was_running) = match cancel_res {
        Ok(Ok(Some(pair))) => pair,
        Ok(Ok(None)) => return not_found(&job_id),
        Ok(Err(err)) => {
            return internal_error(format!("Failed to persist job cancellation: {}", err));
        }
        Err(err) => {
            return internal_error(format!("Job cancel worker failed: {}", err));
        }
    };

    signal_job_cancel(&job_id);

    if was_running {
        let cname = format!("aether-task-{}", job_id);
        let _ = spawn_blocking(move || {
            let tool = system::detect_container_runtime();
            let _ = Command::new(tool)
                .args(["rm", "-f", &cname])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        })
        .await;
    } else if !was_already_terminal && updated.status == JobStatus::Cancelled {
        let allow_priv = !system::load_daemon_config().task_policy.block_private_egress;
        spawn_job_webhook(job_store, updated.clone(), allow_priv);
    }

    system::log_audit("JOB_CANCEL", "client", Some(&job_id), "SUCCESS", None, None);
    Json(json!({
        "success": true,
        "job": updated.to_public_json()
    }))
    .into_response()
}

pub async fn handle_job_delete(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(job_id): Path<String>,
) -> Response {
    let job_store = {
        let s = read_state(&state);
        s.job_store.clone()
    };
    let Some(existing) = job_store.get(&job_id) else {
        return not_found(&job_id);
    };
    if !caller.can_access_tenant(&existing.tenant_id) {
        return forbidden();
    }
    let jid_for_delete = job_id.clone();
    let del_res = spawn_blocking(move || job_store.delete(&jid_for_delete)).await;
    match del_res {
        Ok(Ok(Some(_))) => {
            system::log_audit("JOB_DELETE", "client", Some(&job_id), "SUCCESS", None, None);
            Json(json!({ "success": true, "id": job_id })).into_response()
        }
        Ok(Ok(None)) => not_found(&job_id),
        Ok(Err(e)) => (
            StatusCode::CONFLICT,
            Json(json!({ "success": false, "error": e })),
        )
            .into_response(),
        Err(err) => internal_error(format!("Job delete worker failed: {}", err)),
    }
}

pub const DEFAULT_JOB_WORKER_CONCURRENCY: usize = 4;
const JOB_WORKER_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

async fn run_worker_pool_loop_async<CFut, Fut, DFut>(
    cancel_token: crate::web::CancellationToken,
    concurrency: usize,
    drain_timeout: Duration,
    mut claim_next: impl FnMut() -> CFut,
    on_drain_timeout: impl FnOnce() -> DFut,
) where
    CFut: Future<Output = Option<Fut>>,
    Fut: Future<Output = ()> + Send + 'static,
    DFut: Future<Output = ()>,
{
    let max_concurrency = concurrency.max(1);
    let mut in_flight: webergency_stack_core::rt::task::JoinSet<()> =
        webergency_stack_core::rt::task::JoinSet::new();

    loop {
        if cancel_token.is_cancelled() {
            break;
        }

        if in_flight.len() >= max_concurrency {
            webergency_stack_core::rt::select! {
                _ = cancel_token.cancelled() => break,
                _ = in_flight.join_next() => continue,
            }
        }

        let Some(job_fut) = claim_next().await else {
            if !in_flight.is_empty() {
                webergency_stack_core::rt::select! {
                    _ = cancel_token.cancelled() => break,
                    _ = webergency_stack_core::rt::time::timeout(
                        Duration::from_millis(500),
                        in_flight.join_next(),
                    ) => {}
                }
            } else {
                webergency_stack_core::rt::select! {
                    _ = cancel_token.cancelled() => break,
                    _ = sleep(Duration::from_millis(500)) => {}
                }
            }
            continue;
        };

        in_flight.spawn(job_fut);
    }

    if !in_flight.is_empty() {
        let drained = webergency_stack_core::rt::time::timeout(drain_timeout, async {
            while in_flight.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            on_drain_timeout().await;
        }
    }
}

#[cfg(test)]
async fn run_worker_pool_loop<Fut>(
    cancel_token: crate::web::CancellationToken,
    concurrency: usize,
    drain_timeout: Duration,
    mut claim_next: impl FnMut() -> Option<Fut>,
) where
    Fut: Future<Output = ()> + Send + 'static,
{
    run_worker_pool_loop_async(
        cancel_token,
        concurrency,
        drain_timeout,
        move || {
            let fut = claim_next();
            async move { fut }
        },
        || async {},
    )
    .await;
}

fn job_resources(job: &system::JobRecord) -> (f64, u64) {
    let cpu = job
        .request
        .limits
        .as_ref()
        .and_then(|l| l.cpu)
        .unwrap_or(1.0);
    let mem_mb = job
        .request
        .limits
        .as_ref()
        .and_then(|l| l.memory.as_deref())
        .and_then(|m| system::parse_memory_mb(m).ok())
        .unwrap_or(512);
    (cpu, mem_mb)
}

async fn execute_claimed_job(
    state: Arc<RwLock<DaemonState>>,
    job: system::JobRecord,
    cancel_flag: Arc<AtomicBool>,
    preacquired_lease: Option<(system::QuotaLease, f64, u64)>,
    active_jobs: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
) {
    let (job_store, quota, metering, sessions_arc, channels_arc) = {
        let s = read_state(&state);
        (
            s.job_store.clone(),
            s.task_quota.clone(),
            s.metering.clone(),
            s.task_sessions.clone(),
            s.job_log_channels.clone(),
        )
    };

    let policy = system::load_daemon_config().task_policy;
    let (lease, cpu, mem_mb) = match preacquired_lease {
        Some(triple) => triple,
        None => {
            let (cpu, mem_mb) = job_resources(&job);
            match quota.try_acquire_run(&job.tenant_id, cpu, mem_mb, &policy) {
                Ok(l) => (l, cpu, mem_mb),
                Err(msg) => {
                    let store_c = job_store.clone();
                    let jid_c = job.id.clone();
                    let requeued = spawn_blocking(move || {
                        store_c.requeue_due_to_quota(&jid_c, 2, msg)
                    })
                    .await
                    .ok()
                    .flatten();
                    if let Some(rec) = requeued
                        && rec.status.is_terminal()
                    {
                        spawn_job_webhook(job_store, rec, !policy.block_private_egress);
                    }
                    return;
                }
            }
        }
    };

    let _global_cancel_guard = register_job_cancel_flag(&job.id, cancel_flag.clone());
    {
        let mut guard = active_jobs.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(job.id.clone(), cancel_flag.clone());
    }
    struct ActiveJobGuard {
        map: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
        id: String,
    }
    impl Drop for ActiveJobGuard {
        fn drop(&mut self) {
            let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.id);
        }
    }
    let _active_guard = ActiveJobGuard {
        map: active_jobs,
        id: job.id.clone(),
    };

    let reserved: HashSet<u32> = {
        let guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().filter_map(|h| h.sandbox_id()).collect()
    };

    let (log_tx, _) = broadcast::channel::<String>(256);
    {
        let mut cg = channels_arc.lock().unwrap_or_else(|e| e.into_inner());
        cg.insert(job.id.clone(), log_tx.clone());
    }

    let tx_cb = log_tx.clone();
    let cb: Arc<dyn Fn(TaskStreamChunk) + Send + Sync> = Arc::new(move |chunk| {
        let line = match chunk {
            TaskStreamChunk::Stdout(data) => webergency_stack_core::codec::json::to_string(&json!({
                "type": "stdout",
                "data": data
            })),
            TaskStreamChunk::Stderr(data) => webergency_stack_core::codec::json::to_string(&json!({
                "type": "stderr",
                "data": data
            })),
        };
        let _ = tx_cb.send(line);
    });

    let mut run_req = job.request.clone();
    run_req.id = Some(job.id.clone());

    let job_id_for_run = job.id.clone();
    let cancel_for_run = cancel_flag.clone();
    let res = spawn_blocking(move || {
        let _lease = lease;
        system::run_ephemeral_task_cancellable(
            &run_req,
            &reserved,
            Some(cb),
            Some(cancel_for_run),
        )
    })
    .await;

    {
        let mut cg = channels_arc.lock().unwrap_or_else(|e| e.into_inner());
        cg.remove(&job_id_for_run);
    }

    let was_cancelled = cancel_flag.load(Ordering::SeqCst);
    let store_for_finish = job_store.clone();
    let jid_for_finish = job.id.clone();
    let updated_job = match res {
        Ok(Ok(exec_res)) => {
            let (cpu_ms, mem_s) =
                system::ExecutionReceipt::compute_billed(exec_res.duration_ms, cpu, mem_mb);
            metering.record(system::ExecutionReceipt {
                receipt_id: system::ExecutionReceipt::generate_id(),
                timestamp_secs: system::unix_now(),
                tenant_id: job.tenant_id.clone(),
                actor: job.actor.clone(),
                kind: "job".to_string(),
                task_id: exec_res.task_id.clone(),
                job_id: Some(job.id.clone()),
                schedule_id: job.schedule_id.clone(),
                template: job.request.template.clone(),
                image: job.request.image.clone(),
                isolation: job
                    .request
                    .isolation
                    .clone()
                    .unwrap_or_else(|| "oci".to_string()),
                network_mode: if job.request.allowed_domains.is_empty()
                    && job.request.allowed_ips.is_empty()
                    && job.request.secret_injections.is_empty()
                {
                    "none".to_string()
                } else {
                    "allowlist".to_string()
                },
                allowed_domains: job.request.allowed_domains.clone(),
                duration_ms: exec_res.duration_ms,
                cpu_limit: cpu,
                memory_mb_limit: mem_mb,
                cpu_ms_billed: cpu_ms,
                memory_mb_seconds_billed: mem_s,
                exit_code: exec_res.exit_code,
                exit_status: exec_res.exit_status.clone(),
                exit_reason: exec_res.exit_reason.clone(),
                workspace_bytes: 0,
            });
            spawn_blocking(move || {
                store_for_finish.finish_attempt(&jid_for_finish, Some(exec_res), None, was_cancelled)
            })
            .await
            .ok()
            .flatten()
        }
        Ok(Err(err)) => spawn_blocking(move || {
            store_for_finish.finish_attempt(&jid_for_finish, None, Some(err), was_cancelled)
        })
        .await
        .ok()
        .flatten(),
        Err(err) => {
            let msg = format!("Job worker error: {}", err);
            spawn_blocking(move || {
                store_for_finish.finish_attempt(&jid_for_finish, None, Some(msg), was_cancelled)
            })
            .await
            .ok()
            .flatten()
        }
    };

    if let Some(finished) = updated_job {
        spawn_job_webhook(job_store, finished, !policy.block_private_egress);
    }
}

pub fn spawn_job_worker_pool(
    state: Arc<RwLock<DaemonState>>,
    concurrency: usize,
) -> webergency_stack_core::rt::task::JoinHandle<()> {
    let cancel_token = read_state(&state).cancel_token.clone();
    webergency_stack_core::rt::spawn(async move {
        let active_jobs: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let state_for_claim = state.clone();
        let active_for_claim = active_jobs.clone();
        let state_for_timeout = state.clone();
        let active_for_timeout = active_jobs.clone();

        run_worker_pool_loop_async(
            cancel_token,
            concurrency,
            JOB_WORKER_DRAIN_TIMEOUT,
            move || {
                let state_c = state_for_claim.clone();
                let active_c = active_for_claim.clone();
                async move {
                    let (job_store, quota) = {
                        let s = read_state(&state_c);
                        (s.job_store.clone(), s.task_quota.clone())
                    };
                    let policy = system::load_daemon_config().task_policy;
                    let now = system::unix_now();

                    // Peek next due job without claiming so quota-blocked tenants don't consume worker slots.
                    let (peek_id, peek_tenant) = job_store.peek_next_due_tenant(now)?;
                    let peek_job = job_store.get(&peek_id)?;
                    let (cpu, mem_mb) = job_resources(&peek_job);

                    match quota.try_acquire_run(&peek_tenant, cpu, mem_mb, &policy) {
                        Ok(lease) => {
                            let store_for_claim = job_store.clone();
                            let target_id = peek_id.clone();
                            let claimed = spawn_blocking(move || {
                                store_for_claim.claim_next_due_if(now, |j| j.id == target_id)
                            })
                            .await
                            .ok()
                            .flatten();
                            let (job, cancel_flag) = claimed?;
                            Some(execute_claimed_job(
                                state_c,
                                job,
                                cancel_flag,
                                Some((lease, cpu, mem_mb)),
                                active_c,
                            ))
                        }
                        Err(msg) => {
                            // Claim this specific job and immediately requeue with exponential backoff so
                            // attempts remain exact and other tenants' due jobs can proceed.
                            let store_for_requeue = job_store.clone();
                            let target_id = peek_id.clone();
                            let requeued = spawn_blocking(move || {
                                let claimed = store_for_requeue
                                    .claim_next_due_if(now, |j| j.id == target_id)?;
                                let jid = claimed.0.id.clone();
                                store_for_requeue.requeue_due_to_quota(&jid, 2, msg)
                            })
                            .await
                            .ok()
                            .flatten();
                            if let Some(rec) = requeued
                                && rec.status.is_terminal()
                            {
                                spawn_job_webhook(job_store, rec, !policy.block_private_egress);
                            }
                            None
                        }
                    }
                }
            },
            move || async move {
                let pending: Vec<(String, Arc<AtomicBool>)> = {
                    let guard = active_for_timeout
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    guard
                        .iter()
                        .map(|(id, flag)| (id.clone(), flag.clone()))
                        .collect()
                };
                if pending.is_empty() {
                    return;
                }
                for (_, flag) in &pending {
                    flag.store(true, Ordering::SeqCst);
                }
                let job_store = read_state(&state_for_timeout).job_store.clone();
                let ids: Vec<String> = pending.into_iter().map(|(id, _)| id).collect();
                let _ = webergency_stack_core::rt::time::timeout(
                    Duration::from_secs(3),
                    spawn_blocking(move || {
                        let tool = system::detect_container_runtime();
                        for id in ids {
                            let cname = format!("aether-task-{}", id);
                            let _ = Command::new(&tool)
                                .args(["rm", "-f", &cname])
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status();
                            let _ = job_store.finish_attempt(
                                &id,
                                None,
                                Some("Interrupted by daemon shutdown (drain timeout)".to_string()),
                                false,
                            );
                        }
                    }),
                )
                .await;
            },
        )
        .await;
    })
}

pub fn resolve_job_worker_concurrency(configured: usize) -> usize {
    if configured == 0 {
        DEFAULT_JOB_WORKER_CONCURRENCY
    } else {
        configured.max(1)
    }
}

pub fn spawn_job_worker_loop(
    state: Arc<RwLock<DaemonState>>,
) -> webergency_stack_core::rt::task::JoinHandle<()> {
    let configured = system::load_daemon_config().task_policy.job_worker_concurrency;
    let concurrency = resolve_job_worker_concurrency(configured);
    spawn_job_worker_pool(state, concurrency)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn worker_pool_caps_concurrency_and_drains_on_cancel() {
        webergency_stack_core::rt::block_on(async {
            let cancel_token = crate::web::CancellationToken::new();
            let remaining = Arc::new(AtomicUsize::new(6));
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let completed = Arc::new(AtomicUsize::new(0));
            let claimed = Arc::new(AtomicUsize::new(0));

            let rem_c = remaining.clone();
            let act_c = active.clone();
            let peak_c = peak.clone();
            let done_c = completed.clone();
            let claimed_c = claimed.clone();
            let cancel_for_pool = cancel_token.clone();

            let pool_handle = webergency_stack_core::rt::spawn(async move {
                run_worker_pool_loop(
                    cancel_for_pool,
                    3,
                    Duration::from_secs(2),
                    move || {
                        let prev = rem_c.load(Ordering::SeqCst);
                        if prev == 0 {
                            return None;
                        }
                        rem_c.store(prev - 1, Ordering::SeqCst);
                        claimed_c.fetch_add(1, Ordering::SeqCst);
                        let act = act_c.clone();
                        let pk = peak_c.clone();
                        let dn = done_c.clone();
                        Some(async move {
                            let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
                            pk.fetch_max(cur, Ordering::SeqCst);
                            sleep(Duration::from_millis(60)).await;
                            act.fetch_sub(1, Ordering::SeqCst);
                            dn.fetch_add(1, Ordering::SeqCst);
                        })
                    },
                )
                .await;
            });

            // Wait until the first wave is definitely in flight, then cancel.
            while peak.load(Ordering::SeqCst) < 3 {
                sleep(Duration::from_millis(5)).await;
            }
            cancel_token.cancel();
            pool_handle.await.unwrap();

            assert!(
                peak.load(Ordering::SeqCst) <= 3,
                "concurrency exceeded limit: {}",
                peak.load(Ordering::SeqCst)
            );
            assert!(
                peak.load(Ordering::SeqCst) >= 2,
                "expected parallel execution, peak was {}",
                peak.load(Ordering::SeqCst)
            );
            assert_eq!(
                completed.load(Ordering::SeqCst),
                claimed.load(Ordering::SeqCst),
                "graceful drain must wait for all claimed in-flight jobs"
            );
            assert!(
                claimed.load(Ordering::SeqCst) <= 3,
                "pool should stop claiming after cancel"
            );
            assert_eq!(DEFAULT_JOB_WORKER_CONCURRENCY, 4);
            assert_eq!(resolve_job_worker_concurrency(0), 4);
            assert_eq!(resolve_job_worker_concurrency(1), 1);
            assert_eq!(resolve_job_worker_concurrency(12), 12);
        });
    }

    #[test]
    fn worker_pool_drain_times_out_cleanly() {
        webergency_stack_core::rt::block_on(async {
            let cancel_token = crate::web::CancellationToken::new();
            let started = Arc::new(AtomicUsize::new(0));
            let timed_out_flag = Arc::new(AtomicBool::new(false));
            let started_c = started.clone();
            let timed_out_c = timed_out_flag.clone();
            let cancel_for_pool = cancel_token.clone();

            let pool_handle = webergency_stack_core::rt::spawn(async move {
                run_worker_pool_loop_async(
                    cancel_for_pool,
                    2,
                    Duration::from_millis(80),
                    move || {
                        let start_now = started_c.load(Ordering::SeqCst) == 0;
                        if start_now {
                            started_c.fetch_add(1, Ordering::SeqCst);
                        }
                        async move {
                            if start_now {
                                Some(async move {
                                    sleep(Duration::from_secs(5)).await;
                                })
                            } else {
                                None
                            }
                        }
                    },
                    move || async move {
                        timed_out_c.store(true, Ordering::SeqCst);
                    },
                )
                .await;
            });

            while started.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(5)).await;
            }
            let t0 = std::time::Instant::now();
            cancel_token.cancel();
            pool_handle.await.unwrap();
            let elapsed = t0.elapsed();
            assert!(elapsed >= Duration::from_millis(60));
            assert!(elapsed < Duration::from_secs(2));
            assert!(timed_out_flag.load(Ordering::SeqCst));
        });
    }

    #[test]
    fn query_param_percent_decodes_values() {
        let req = crate::web::Request::builder()
            .uri("/api/jobs?status=running%20now&note=hello+world%21")
            .body(Vec::new())
            .unwrap();
        assert_eq!(query_param(&req, "status").as_deref(), Some("running now"));
        assert_eq!(query_param(&req, "note").as_deref(), Some("hello world!"));
        assert_eq!(query_param(&req, "missing"), None);
    }

    #[test]
    fn require_caller_fails_closed_with_401() {
        let req = crate::web::Request::builder()
            .uri("/api/jobs")
            .body(Vec::new())
            .unwrap();
        let resp = require_caller(&req).err().expect("missing caller must fail");
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn deliver_job_webhook_pinned_signs_payload_and_respects_allow_private() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}/hook", addr);

        // allow_private = false must block loopback before connecting
        let (ok_blocked, code_blocked) =
            deliver_job_webhook_pinned(&url, Some("whsec_test"), r#"{"ok":true}"#, false);
        assert!(!ok_blocked);
        assert_eq!(code_blocked, None);

        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                            let content_len = hdr_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() >= hdr_end + 4 + content_len {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let req = String::from_utf8_lossy(&buf).into_owned();
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            req
        });

        let payload = r#"{"event":"job.succeeded","id":"job_1"}"#;
        let (ok, code) = deliver_job_webhook_pinned(&url, Some("whsec_test"), payload, true);
        assert!(ok);
        assert_eq!(code, Some(200));

        let raw_req = srv.join().unwrap();
        let lower = raw_req.to_ascii_lowercase();
        assert!(lower.starts_with("post /hook http/1.1\r\n"), "req: {}", raw_req);
        assert!(lower.contains("content-type: application/json\r\n"), "req: {}", raw_req);
        assert!(raw_req.contains(payload), "req: {}", raw_req);

        let mut ts_val = None;
        let mut sig_val = None;
        for line in raw_req.lines() {
            if let Some((k, v)) = line.split_once(':') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "x-aether-timestamp" => ts_val = Some(v.trim().to_string()),
                    "x-aether-signature" => sig_val = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
        let ts: u64 = ts_val.expect("missing X-Aether-Timestamp").parse().unwrap();
        let expected_sig = system::sign_webhook_payload("whsec_test", ts, payload.as_bytes());
        assert_eq!(sig_val.as_deref(), Some(expected_sig.as_str()));
    }
}
