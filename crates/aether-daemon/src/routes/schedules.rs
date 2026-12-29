#![allow(unused_parens)]

use crate::auth::{Caller, forbidden};
use crate::state::{DaemonState, read_state};
use crate::web::{IntoResponse, Json, Path, Response, State, StatusCode};
use aether_common::system::{
    self, JobSubmitRequest, OverlapPolicy, PolicyError, ScheduleRecord, TaskRunRequest,
};
use std::collections::HashMap;
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use webergency_stack_core::codec::{ConfigValue, FromJson};
use webergency_stack_core::json;
use webergency_stack_core::rt::task::spawn_blocking;
use webergency_stack_core::rt::time::sleep;

#[derive(Debug, Clone)]
pub struct ScheduleCreateRequest {
    pub name: String,
    pub cron: String,
    pub timezone: String,
    pub overlap_policy: String,
    pub max_retries: u32,
    pub retry_backoff_seconds: u64,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub paused: bool,
    pub task: TaskRunRequest,
}

impl FromJson for ScheduleCreateRequest {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let task = if let Some(nested) = val.get("task")
            && nested.is_object()
        {
            TaskRunRequest::from_json(nested)?
        } else {
            TaskRunRequest::from_json(val)?
        };
        let timezone = val
            .get_as_opt::<String>("timezone")?
            .or_else(|| val.get_as_opt::<String>("tz").ok().flatten())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "UTC".to_string());
        Ok(Self {
            name: val.get_as_or("name", String::new()),
            cron: val.get_as("cron")?,
            timezone,
            overlap_policy: val
                .get_as_opt("overlapPolicy")?
                .or_else(|| val.get_as_opt("overlap_policy").ok().flatten())
                .unwrap_or_else(|| "skip".to_string()),
            max_retries: val
                .get_as_opt("maxRetries")?
                .or_else(|| val.get_as_opt("max_retries").ok().flatten())
                .unwrap_or(0)
                .clamp(0, 10),
            retry_backoff_seconds: val
                .get_as_opt("retryBackoffSeconds")?
                .or_else(|| val.get_as_opt("retry_backoff_seconds").ok().flatten())
                .unwrap_or(5)
                .clamp(1, 300),
            webhook_url: val
                .get_as_opt("webhookUrl")?
                .or_else(|| val.get_as_opt("webhook_url").ok().flatten()),
            webhook_secret: val
                .get_as_opt("webhookSecret")?
                .or_else(|| val.get_as_opt("webhook_secret").ok().flatten())
                .filter(|s: &String| !s.trim().is_empty()),
            paused: val.get_as_or("paused", false),
            task,
        })
    }
}

fn actor_name(caller: &Caller) -> String {
    match caller {
        Caller::Root => "root".to_string(),
        Caller::User(p) => format!("user:{}", p.name),
    }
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
        Json(json!({ "success": false, "error": format!("Schedule '{}' not found", id) })),
    )
        .into_response()
}

pub async fn handle_schedule_create(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json(mut payload): Json<ScheduleCreateRequest>,
) -> Response {
    if payload.task.command.is_empty() {
        return bad_request("'command' must not be empty".to_string());
    }
    let overlap = match OverlapPolicy::parse(&payload.overlap_policy) {
        Ok(o) => o,
        Err(e) => return bad_request(e),
    };
    let timezone = match system::schedules::validate_timezone(&payload.timezone) {
        Ok(tz) => tz,
        Err(e) => return bad_request(e),
    };
    let next_run = match system::schedules::next_cron_timestamp_in_tz(
        &payload.cron,
        system::unix_now(),
        &timezone,
    ) {
        Ok(ts) => ts,
        Err(e) => return bad_request(e),
    };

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

    let id = ScheduleRecord::generate_id();
    let rec = ScheduleRecord {
        id: id.clone(),
        name: if payload.name.trim().is_empty() {
            id.clone()
        } else {
            payload.name.trim().to_string()
        },
        tenant_id: effective_tenant,
        actor: actor_name(&caller),
        cron: payload.cron.trim().to_string(),
        timezone,
        paused: payload.paused,
        overlap_policy: overlap,
        max_retries: payload.max_retries,
        retry_backoff_seconds: payload.retry_backoff_seconds.clamp(1, 300),
        webhook_url: payload.webhook_url.filter(|u| !u.trim().is_empty()),
        webhook_secret: payload.webhook_secret.filter(|s| !s.trim().is_empty()),
        request: payload.task,
        created_at_secs: system::unix_now(),
        last_run_at_secs: None,
        next_run_at_secs: next_run,
        last_job_id: None,
        run_count: 0,
    };

    let sched_store = read_state(&state).schedule_store.clone();
    let save_res = spawn_blocking(move || sched_store.try_insert(rec)).await;
    let saved = match save_res {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return internal_error(format!("Failed to persist schedule: {}", err));
        }
        Err(err) => {
            return internal_error(format!("Schedule save worker failed: {}", err));
        }
    };
    system::log_audit(
        "SCHEDULE_CREATE",
        "client",
        Some(&saved.id),
        "SUCCESS",
        None,
        Some(json!({ "cron": saved.cron, "timezone": saved.timezone, "tenantId": saved.tenant_id })),
    );
    (
        StatusCode::CREATED,
        Json(json!({ "success": true, "schedule": saved.to_public_json() })),
    )
        .into_response()
}

pub async fn handle_schedule_list(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
) -> Response {
    let sched_store = read_state(&state).schedule_store.clone();
    let schedules: Vec<_> = sched_store
        .list()
        .into_iter()
        .filter(|s| caller.can_access_tenant(&s.tenant_id))
        .map(|s| s.to_public_json())
        .collect();
    Json(json!({ "success": true, "schedules": schedules })).into_response()
}

pub async fn handle_schedule_get(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(sched_id): Path<String>,
) -> Response {
    let sched_store = read_state(&state).schedule_store.clone();
    let Some(sched) = sched_store.get(&sched_id) else {
        return not_found(&sched_id);
    };
    if !caller.can_access_tenant(&sched.tenant_id) {
        return forbidden();
    }
    Json(json!({ "success": true, "schedule": sched.to_public_json() })).into_response()
}

pub async fn handle_schedule_pause(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(sched_id): Path<String>,
) -> Response {
    let sched_store = read_state(&state).schedule_store.clone();
    let Some(existing) = sched_store.get(&sched_id) else {
        return not_found(&sched_id);
    };
    if !caller.can_access_tenant(&existing.tenant_id) {
        return forbidden();
    }
    let id_c = sched_id.clone();
    match spawn_blocking(move || sched_store.try_set_paused(&id_c, true)).await {
        Ok(Ok(Some(updated))) => {
            Json(json!({ "success": true, "schedule": updated.to_public_json() })).into_response()
        }
        Ok(Ok(None)) => not_found(&sched_id),
        Ok(Err(err)) => internal_error(format!("Failed to pause schedule: {}", err)),
        Err(err) => internal_error(format!("Schedule pause worker failed: {}", err)),
    }
}

pub async fn handle_schedule_resume(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(sched_id): Path<String>,
) -> Response {
    let sched_store = read_state(&state).schedule_store.clone();
    let Some(existing) = sched_store.get(&sched_id) else {
        return not_found(&sched_id);
    };
    if !caller.can_access_tenant(&existing.tenant_id) {
        return forbidden();
    }
    let id_c = sched_id.clone();
    match spawn_blocking(move || sched_store.try_set_paused(&id_c, false)).await {
        Ok(Ok(Some(updated))) => {
            Json(json!({ "success": true, "schedule": updated.to_public_json() })).into_response()
        }
        Ok(Ok(None)) => not_found(&sched_id),
        Ok(Err(err)) => internal_error(format!("Failed to resume schedule: {}", err)),
        Err(err) => internal_error(format!("Schedule resume worker failed: {}", err)),
    }
}

fn revalidate_schedule_policy(
    sched: &ScheduleRecord,
    policy: &system::TaskPolicy,
    is_root: bool,
) -> Result<TaskRunRequest, String> {
    let mut task_req = sched.request.clone();
    let resolved_from_template = task_req.template.is_some();
    system::validate_task_run_policy(
        &mut task_req,
        policy,
        &sched.tenant_id,
        is_root,
        resolved_from_template,
    )
    .map_err(|e| match e {
        PolicyError::Forbidden(m) | PolicyError::BadRequest(m) => m,
    })?;
    if let Some(ref url) = sched.webhook_url
        && !url.trim().is_empty()
    {
        system::validate_outbound_http_url(url, !policy.block_private_egress)
            .map_err(|e| format!("Invalid webhookUrl: {}", e))?;
    }
    Ok(task_req)
}

pub async fn handle_schedule_trigger(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(sched_id): Path<String>,
) -> Response {
    let (sched_store, job_store) = {
        let s = read_state(&state);
        (s.schedule_store.clone(), s.job_store.clone())
    };
    let Some(sched) = sched_store.get(&sched_id) else {
        return not_found(&sched_id);
    };
    if !caller.can_access_tenant(&sched.tenant_id) {
        return forbidden();
    }

    let policy = system::load_daemon_config().task_policy;
    let is_root = matches!(caller, Caller::Root);
    let validated_task = match revalidate_schedule_policy(&sched, &policy, is_root) {
        Ok(req) => req,
        Err(reason) => {
            system::log_audit(
                "SCHEDULE_TRIGGER",
                "client",
                Some(&sched.id),
                "FAILURE",
                Some(&reason),
                Some(json!({ "tenantId": sched.tenant_id, "reason": "policy_denied" })),
            );
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "success": false, "error": reason })),
            )
                .into_response();
        }
    };

    let submit_req = JobSubmitRequest {
        task: validated_task,
        idempotency_key: None,
        priority: 0,
        max_retries: sched.max_retries,
        retry_backoff_seconds: sched.retry_backoff_seconds.clamp(1, 300),
        webhook_url: sched.webhook_url.clone(),
        webhook_secret: sched.webhook_secret.clone(),
        metadata: HashMap::from([("scheduleId".to_string(), sched.id.clone())]),
    };
    let tenant_c = sched.tenant_id.clone();
    let actor = actor_name(&caller);
    let sched_id_c = sched.id.clone();
    let submit_res = spawn_blocking(move || {
        job_store.try_submit(&tenant_c, &actor, submit_req, Some(sched_id_c))
    })
    .await;
    let (job, _) = match submit_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            system::log_audit(
                "SCHEDULE_TRIGGER",
                "client",
                Some(&sched.id),
                "FAILURE",
                Some(&err),
                Some(json!({ "tenantId": sched.tenant_id })),
            );
            return internal_error(format!("Failed to submit triggered job: {}", err));
        }
        Err(err) => {
            let msg = format!("Schedule trigger worker failed: {}", err);
            system::log_audit(
                "SCHEDULE_TRIGGER",
                "client",
                Some(&sched.id),
                "FAILURE",
                Some(&msg),
                Some(json!({ "tenantId": sched.tenant_id })),
            );
            return internal_error(msg);
        }
    };

    let sid_for_rec = sched.id.clone();
    let jid_for_rec = job.id.clone();
    let _ = spawn_blocking(move || {
        if let Err(e) = sched_store.try_record_triggered_job(&sid_for_rec, &jid_for_rec) {
            eprintln!("[aether] ERROR: failed to record triggered job for '{}': {}", sid_for_rec, e);
        }
    })
    .await;

    system::log_audit(
        "SCHEDULE_TRIGGER",
        "client",
        Some(&sched.id),
        "SUCCESS",
        None,
        Some(json!({ "tenantId": sched.tenant_id, "jobId": job.id })),
    );
    (
        StatusCode::ACCEPTED,
        Json(json!({ "success": true, "job": job.to_public_json() })),
    )
        .into_response()
}

pub async fn handle_schedule_delete(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Path(sched_id): Path<String>,
) -> Response {
    let sched_store = read_state(&state).schedule_store.clone();
    let Some(existing) = sched_store.get(&sched_id) else {
        return not_found(&sched_id);
    };
    if !caller.can_access_tenant(&existing.tenant_id) {
        return forbidden();
    }
    let id_c = sched_id.clone();
    match spawn_blocking(move || sched_store.try_delete(&id_c)).await {
        Ok(Ok(Some(_))) => Json(json!({ "success": true, "id": sched_id })).into_response(),
        Ok(Ok(None)) => not_found(&sched_id),
        Ok(Err(err)) => internal_error(format!("Failed to delete schedule: {}", err)),
        Err(err) => internal_error(format!("Schedule delete worker failed: {}", err)),
    }
}

pub fn spawn_schedule_ticker_loop(
    state: Arc<RwLock<DaemonState>>,
) -> webergency_stack_core::rt::task::JoinHandle<()> {
    let cancel_token = read_state(&state).cancel_token.clone();
    webergency_stack_core::rt::spawn(async move {
        loop {
            webergency_stack_core::rt::select! {
                _ = cancel_token.cancelled() => break,
                _ = sleep(Duration::from_secs(5)) => {}
            }
            let (sched_store, job_store) = {
                let s = read_state(&state);
                (s.schedule_store.clone(), s.job_store.clone())
            };
            let now = system::unix_now();
            let store_for_claim = sched_store.clone();
            let due = match spawn_blocking(move || store_for_claim.try_claim_due(now)).await {
                Ok(Ok(list)) => list,
                Ok(Err(e)) => {
                    eprintln!(
                        "[aether] ERROR: refusing to fire due schedules because persist failed: {}",
                        e
                    );
                    continue;
                }
                Err(e) => {
                    eprintln!("[aether] ERROR: schedule claim worker failed: {}", e);
                    continue;
                }
            };
            if due.is_empty() {
                continue;
            }

            let policy = system::load_daemon_config().task_policy;
            for sched in due {
                let active = job_store.active_jobs_for_schedule(&sched.id);
                if !active.is_empty() {
                    match sched.overlap_policy {
                        OverlapPolicy::Skip => {
                            // try_claim_due already advanced next_run_at_secs and set last_run_at_secs;
                            // restore the previous last_run_at_secs without reverting next_run_at_secs.
                            let store_c = sched_store.clone();
                            let sid = sched.id.clone();
                            let prev_last_run = sched.last_run_at_secs;
                            let _ = spawn_blocking(move || {
                                if let Some(mut cur) = store_c.get(&sid) {
                                    cur.last_run_at_secs = prev_last_run;
                                    let _ = store_c.try_insert(cur);
                                }
                            })
                            .await;
                            system::log_audit(
                                "SCHEDULE_SKIP",
                                "scheduler",
                                Some(&sched.id),
                                "SKIPPED",
                                Some("Previous scheduled job is still active"),
                                Some(json!({
                                    "tenantId": sched.tenant_id,
                                    "activeJobs": active
                                })),
                            );
                            continue;
                        }
                        OverlapPolicy::CancelPrevious => {
                            for jid in active {
                                crate::routes::jobs::signal_job_cancel(&jid);
                                let js_c = job_store.clone();
                                let jid_c = jid.clone();
                                let cancel_res = spawn_blocking(move || js_c.try_cancel(&jid_c)).await;
                                match cancel_res {
                                    Ok(Ok(Some((cancelled_job, was_running)))) => {
                                        if was_running {
                                            let cname = format!("aether-task-{}", jid);
                                            let _ = spawn_blocking(move || {
                                                let tool = system::detect_container_runtime();
                                                let _ = Command::new(tool)
                                                    .args(["rm", "-f", &cname])
                                                    .stdout(Stdio::null())
                                                    .stderr(Stdio::null())
                                                    .status();
                                            })
                                            .await;
                                        } else if cancelled_job.status.is_terminal() {
                                            crate::routes::jobs::spawn_job_webhook(
                                                job_store.clone(),
                                                cancelled_job,
                                                !policy.block_private_egress,
                                            );
                                        }
                                    }
                                    Ok(Err(e)) => {
                                        eprintln!(
                                            "[aether] ERROR: failed to cancel overlapping job '{}' for schedule '{}': {}",
                                            jid, sched.id, e
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                        OverlapPolicy::Queue => {}
                    }
                }

                let is_root = sched.actor == "root";
                let validated_task = match revalidate_schedule_policy(&sched, &policy, is_root) {
                    Ok(req) => req,
                    Err(reason) => {
                        let store_c = sched_store.clone();
                        let sid = sched.id.clone();
                        let _ = spawn_blocking(move || store_c.try_set_paused(&sid, true)).await;
                        system::log_audit(
                            "SCHEDULE_AUTO_PAUSE",
                            "scheduler",
                            Some(&sched.id),
                            "FAILURE",
                            Some(&reason),
                            Some(json!({
                                "tenantId": sched.tenant_id,
                                "reason": "policy_denied"
                            })),
                        );
                        continue;
                    }
                };

                let js_c = job_store.clone();
                let tenant_c = sched.tenant_id.clone();
                let actor_c = sched.actor.clone();
                let sched_id_c = sched.id.clone();
                let submit_req = JobSubmitRequest {
                    task: validated_task,
                    idempotency_key: None,
                    priority: 0,
                    max_retries: sched.max_retries,
                    retry_backoff_seconds: sched.retry_backoff_seconds.clamp(1, 300),
                    webhook_url: sched.webhook_url.clone(),
                    webhook_secret: sched.webhook_secret.clone(),
                    metadata: HashMap::from([("scheduleId".to_string(), sched.id.clone())]),
                };
                match spawn_blocking(move || {
                    js_c.try_submit(&tenant_c, &actor_c, submit_req, Some(sched_id_c))
                })
                .await
                {
                    Ok(Ok((job, _))) => {
                        let store_c = sched_store.clone();
                        let sid = sched.id.clone();
                        let jid = job.id.clone();
                        let _ = spawn_blocking(move || {
                            if let Err(e) = store_c.try_record_triggered_job(&sid, &jid) {
                                eprintln!(
                                    "[aether] ERROR: failed to record triggered job '{}' for schedule '{}': {}",
                                    jid, sid, e
                                );
                            }
                        })
                        .await;
                    }
                    Ok(Err(err)) => {
                        system::log_audit(
                            "SCHEDULE_TRIGGER",
                            "scheduler",
                            Some(&sched.id),
                            "FAILURE",
                            Some(&err),
                            Some(json!({ "tenantId": sched.tenant_id })),
                        );
                    }
                    Err(err) => {
                        let msg = format!("Schedule trigger worker failed: {}", err);
                        system::log_audit(
                            "SCHEDULE_TRIGGER",
                            "scheduler",
                            Some(&sched.id),
                            "FAILURE",
                            Some(&msg),
                            Some(json!({ "tenantId": sched.tenant_id })),
                        );
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_create_request_parses_retry_backoff_and_webhook_secret() {
        let val = json!({
            "name": "nightly",
            "cron": "0 2 * * *",
            "retryBackoffSeconds": 999,
            "webhookSecret": "s3cr3t",
            "image": "alpine:3.20",
            "command": ["echo", "ok"]
        });
        let req = ScheduleCreateRequest::from_json(&val).unwrap();
        assert_eq!(req.retry_backoff_seconds, 300);
        assert_eq!(req.webhook_secret.as_deref(), Some("s3cr3t"));

        let default_val = json!({
            "cron": "0 2 * * *",
            "webhook_secret": "   ",
            "image": "alpine:3.20",
            "command": ["echo", "ok"]
        });
        let req2 = ScheduleCreateRequest::from_json(&default_val).unwrap();
        assert_eq!(req2.retry_backoff_seconds, 5);
        assert_eq!(req2.webhook_secret, None);
        assert_eq!(req2.timezone, "UTC");
    }

    fn test_daemon_state(dir: &std::path::Path) -> Arc<RwLock<DaemonState>> {
        let (event_tx, _) = webergency_stack_core::rt::sync::broadcast::channel(8);
        Arc::new(RwLock::new(DaemonState {
            instance_history: HashMap::new(),
            instance_network_history: HashMap::new(),
            previous_connections: HashMap::new(),
            instances: Arc::new(Vec::new()),
            cached_snapshot: Arc::new(std::collections::BTreeMap::new()),
            last_client_active: std::sync::atomic::AtomicU64::new(0),
            updating_instances: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            registry_lock: Arc::new(std::sync::Mutex::new(())),
            client_wants_services: std::sync::atomic::AtomicBool::new(false),
            client_wants_processes: std::sync::atomic::AtomicBool::new(false),
            last_crash_restart: HashMap::new(),
            replica_crash_state: HashMap::new(),
            restarting_instances: std::collections::HashSet::new(),
            event_tx,
            identity: Arc::new(system::IdentityStore::open(dir)),
            machine_token: Some("tok".to_string()),
            sign_in_limiter: Arc::new(crate::state::SignInRateLimiter::new()),
            argon2_semaphore: Arc::new(webergency_stack_core::rt::sync::Semaphore::new(4)),
            cancel_token: crate::web::CancellationToken::new(),
            task_sessions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            task_quota: Arc::new(system::TaskQuotaTracker::new()),
            job_store: Arc::new(system::JobStore::open(dir.join("jobs.json"))),
            schedule_store: Arc::new(system::ScheduleStore::open(dir.join("schedules.json"))),
            metering: Arc::new(system::MeteringStore::open(dir.join("usage_receipts.jsonl"))),
            task_previews: Arc::new(system::TaskPreviewStore::new()),
            job_log_channels: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }))
    }

    #[test]
    fn schedule_create_request_and_handler_validate_timezone() {
        let req_tz = ScheduleCreateRequest::from_json(&json!({
            "cron": "0 9 * * *",
            "tz": " +02:00 ",
            "image": "alpine:3.20",
            "command": ["echo", "ok"]
        }))
        .unwrap();
        assert_eq!(req_tz.timezone, "+02:00");

        let req_empty = ScheduleCreateRequest::from_json(&json!({
            "cron": "0 9 * * *",
            "timezone": "   ",
            "image": "alpine:3.20",
            "command": ["echo", "ok"]
        }))
        .unwrap();
        assert_eq!(req_empty.timezone, "UTC");

        webergency_stack_core::rt::block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "aether-sched-tz-test-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let state = test_daemon_state(&dir);

            // Fixed offset accepted -> 201 Created
            let offset_req = ScheduleCreateRequest::from_json(&json!({
                "name": "offset-sched",
                "cron": "0 9 * * *",
                "timezone": "+02:00",
                "image": "alpine:3.20",
                "command": ["echo", "ok"]
            }))
            .unwrap();
            let offset_resp =
                handle_schedule_create(State(state.clone()), Caller::Root, Json(offset_req)).await;
            assert_eq!(offset_resp.status(), StatusCode::CREATED);
            let offset_body = offset_resp.into_body().into_bytes().await.unwrap();
            let offset_text = String::from_utf8_lossy(&offset_body);
            assert!(
                offset_text.contains("\"timezone\":\"+02:00\""),
                "body: {}",
                offset_text
            );

            // IANA timezone accepted when zoneinfo is present
            if std::path::Path::new("/usr/share/zoneinfo/Europe/Prague").exists() {
                let prague_req = ScheduleCreateRequest::from_json(&json!({
                    "name": "prague-sched",
                    "cron": "0 9 * * *",
                    "timezone": "Europe/Prague",
                    "image": "alpine:3.20",
                    "command": ["echo", "ok"]
                }))
                .unwrap();
                let prague_resp =
                    handle_schedule_create(State(state.clone()), Caller::Root, Json(prague_req))
                        .await;
                assert_eq!(prague_resp.status(), StatusCode::CREATED);
                let prague_body = prague_resp.into_body().into_bytes().await.unwrap();
                let prague_text = String::from_utf8_lossy(&prague_body);
                assert!(
                    prague_text.contains("\"timezone\":\"Europe/Prague\""),
                    "body: {}",
                    prague_text
                );
            }

            // Path traversal rejected -> 400 Bad Request
            let bad_req = ScheduleCreateRequest::from_json(&json!({
                "name": "bad-tz",
                "cron": "0 9 * * *",
                "timezone": "../etc/passwd",
                "image": "alpine:3.20",
                "command": ["echo", "ok"]
            }))
            .unwrap();
            let bad_resp = handle_schedule_create(State(state), Caller::Root, Json(bad_req)).await;
            assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
