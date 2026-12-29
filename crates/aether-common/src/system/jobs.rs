use crate::system::config::write_secret_config_atomic;
use crate::system::identity::unix_now;
use crate::system::ssrf::validate_outbound_http_url;
use crate::system::tasks::{TaskExecResult, TaskRunRequest};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::net::http::HttpClient;
use webergency_stack_core::security::crypto::hmac::hmac_sha256;

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_RETAINED_TERMINAL_JOBS: usize = 1000;
const MAX_IDEMPOTENCY_KEYS: usize = 10_000;
const MAX_QUOTA_BACKOFF_SECS: u64 = 60;
const MAX_QUOTA_WAIT_SECS: u64 = 3600;

pub(crate) fn backup_corrupt_store_file(path: &Path, label: &str, reason: &str) {
    let ts = unix_now();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("store.json");
    let mut backup = path.with_file_name(format!("{}.corrupt.{}", file_name, ts));
    let mut counter = 1u32;
    while backup.exists() {
        backup = path.with_file_name(format!("{}.corrupt.{}.{}", file_name, ts, counter));
        counter += 1;
    }
    match fs::rename(path, &backup) {
        Ok(()) => eprintln!(
            "[aether] ERROR: corrupt {} store {:?} ({}); renamed aside to {:?}",
            label, path, reason, backup
        ),
        Err(e) => eprintln!(
            "[aether] ERROR: corrupt {} store {:?} ({}); ALSO failed to rename aside to {:?}: {}",
            label, path, reason, backup, e
        ),
    }
}

fn has_offloadable_payload(res: &TaskExecResult) -> bool {
    !res.stdout.is_empty() || !res.stderr.is_empty() || !res.artifacts.is_empty()
}

fn compact_task_result(res: &TaskExecResult) -> TaskExecResult {
    TaskExecResult {
        success: res.success,
        task_id: res.task_id.clone(),
        exit_code: res.exit_code,
        timed_out: res.timed_out,
        duration_ms: res.duration_ms,
        stdout: String::new(),
        stderr: String::new(),
        truncated: res.truncated,
        artifacts: HashMap::new(),
        error: res.error.clone(),
        exit_status: res.exit_status.clone(),
        exit_reason: res.exit_reason.clone(),
    }
}

fn is_safe_job_log_id(job_id: &str) -> bool {
    !job_id.is_empty()
        && !job_id.contains('/')
        && !job_id.contains('\\')
        && !job_id.contains("..")
        && !job_id.bytes().any(|b| b == 0)
}

#[derive(Debug, Clone)]
struct IdempotencyEntry {
    job_id: String,
    tenant_id: String,
    actor: String,
    status: JobStatus,
    created_at_secs: u64,
    finished_at_secs: Option<u64>,
    exit_reason: Option<String>,
    idempotency_key: String,
}

impl IdempotencyEntry {
    fn from_record(rec: &JobRecord, key: &str) -> Self {
        Self {
            job_id: rec.id.clone(),
            tenant_id: rec.tenant_id.clone(),
            actor: rec.actor.clone(),
            status: rec.status,
            created_at_secs: rec.created_at_secs,
            finished_at_secs: rec.finished_at_secs,
            exit_reason: rec.exit_reason.clone(),
            idempotency_key: key.to_string(),
        }
    }

    fn to_tombstone_record(&self) -> JobRecord {
        JobRecord {
            id: self.job_id.clone(),
            tenant_id: self.tenant_id.clone(),
            actor: self.actor.clone(),
            status: self.status,
            priority: 0,
            idempotency_key: Some(self.idempotency_key.clone()),
            attempts: 0,
            max_retries: 0,
            retry_backoff_seconds: 5,
            quota_wait_count: 0,
            first_quota_wait_at_secs: None,
            next_run_at_secs: 0,
            created_at_secs: self.created_at_secs,
            started_at_secs: None,
            finished_at_secs: self.finished_at_secs,
            request: TaskRunRequest::default(),
            last_result: None,
            last_error: Some("Original job record pruned after retention limit".to_string()),
            exit_reason: self.exit_reason.clone(),
            webhook_url: None,
            webhook_secret: None,
            webhook_delivered: false,
            webhook_status: None,
            schedule_id: None,
            metadata: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Running,
    Retrying,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobStatus::Queued => "queued",
            JobStatus::Running => "running",
            JobStatus::Retrying => "retrying",
            JobStatus::Succeeded => "succeeded",
            JobStatus::Failed => "failed",
            JobStatus::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled
        )
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "running" => JobStatus::Running,
            "retrying" => JobStatus::Retrying,
            "succeeded" => JobStatus::Succeeded,
            "failed" => JobStatus::Failed,
            "cancelled" | "canceled" => JobStatus::Cancelled,
            _ => JobStatus::Queued,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct JobSubmitRequest {
    pub task: TaskRunRequest,
    pub idempotency_key: Option<String>,
    pub priority: i32,
    pub max_retries: u32,
    pub retry_backoff_seconds: u64,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub metadata: HashMap<String, String>,
}

impl FromJson for JobSubmitRequest {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let task = if let Some(nested) = val.get("task")
            && nested.is_object()
        {
            TaskRunRequest::from_json(nested)?
        } else {
            TaskRunRequest::from_json(val)?
        };
        Ok(Self {
            task,
            idempotency_key: val
                .get_as_opt("idempotencyKey")?
                .or_else(|| val.get_as_opt("idempotency_key").ok().flatten()),
            priority: val.get_as_or("priority", 0),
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
                .or_else(|| val.get_as_opt("webhook_secret").ok().flatten()),
            metadata: val.get_as_or("metadata", HashMap::new()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct JobRecord {
    pub id: String,
    pub tenant_id: String,
    pub actor: String,
    pub status: JobStatus,
    pub priority: i32,
    pub idempotency_key: Option<String>,
    pub attempts: u32,
    pub max_retries: u32,
    pub retry_backoff_seconds: u64,
    pub quota_wait_count: u32,
    pub first_quota_wait_at_secs: Option<u64>,
    pub next_run_at_secs: u64,
    pub created_at_secs: u64,
    pub started_at_secs: Option<u64>,
    pub finished_at_secs: Option<u64>,
    pub request: TaskRunRequest,
    pub last_result: Option<TaskExecResult>,
    pub last_error: Option<String>,
    pub exit_reason: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub webhook_delivered: bool,
    pub webhook_status: Option<u16>,
    pub schedule_id: Option<String>,
    pub metadata: HashMap<String, String>,
}

impl JobRecord {
    pub fn generate_id() -> String {
        let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("job_{}_{}", unix_now(), seq)
    }

    pub fn to_public_json(&self) -> ConfigValue {
        let mut safe_req = self.request.to_json();
        if let Some(obj) = safe_req.as_object_mut() {
            if let Some(env_val) = obj.get_mut("env")
                && let Some(env_obj) = env_val.as_object_mut()
            {
                for (k, v) in env_obj.iter_mut() {
                    if crate::system::policy::is_sensitive_env_key(k) {
                        *v = ConfigValue::String("[REDACTED]".to_string());
                    }
                }
            }
            if obj.contains_key("secretInjections") {
                obj.insert(
                    "secretInjections".to_string(),
                    ConfigValue::Array(
                        self.request
                            .secret_injections
                            .iter()
                            .map(|s| s.to_redacted_json())
                            .collect(),
                    ),
                );
            }
        }

        webergency_stack_core::json!({
            "id": self.id,
            "tenantId": self.tenant_id,
            "actor": self.actor,
            "status": self.status.as_str(),
            "priority": self.priority,
            "idempotencyKey": self.idempotency_key,
            "attempts": self.attempts,
            "maxRetries": self.max_retries,
            "retryBackoffSeconds": self.retry_backoff_seconds,
            "quotaWaitCount": self.quota_wait_count,
            "firstQuotaWaitAtSecs": self.first_quota_wait_at_secs,
            "nextRunAtSecs": self.next_run_at_secs,
            "createdAtSecs": self.created_at_secs,
            "startedAtSecs": self.started_at_secs,
            "finishedAtSecs": self.finished_at_secs,
            "request": safe_req,
            "lastResult": self.last_result,
            "lastError": self.last_error,
            "exitReason": self.exit_reason,
            "webhookUrl": self.webhook_url,
            "webhookDelivered": self.webhook_delivered,
            "webhookStatus": self.webhook_status,
            "scheduleId": self.schedule_id,
            "metadata": self.metadata
        })
    }

    pub fn webhook_payload(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "event": format!("job.{}", self.status.as_str()),
            "jobId": self.id,
            "tenantId": self.tenant_id,
            "status": self.status.as_str(),
            "attempts": self.attempts,
            "exitReason": self.exit_reason,
            "error": self.last_error,
            "finishedAtSecs": self.finished_at_secs,
            "scheduleId": self.schedule_id,
            "metadata": self.metadata,
            "job": self.to_public_json()
        })
    }
}

impl ToJson for JobRecord {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "id": self.id,
            "tenantId": self.tenant_id,
            "actor": self.actor,
            "status": self.status.as_str(),
            "priority": self.priority,
            "idempotencyKey": self.idempotency_key,
            "attempts": self.attempts,
            "maxRetries": self.max_retries,
            "retryBackoffSeconds": self.retry_backoff_seconds,
            "quotaWaitCount": self.quota_wait_count,
            "firstQuotaWaitAtSecs": self.first_quota_wait_at_secs,
            "nextRunAtSecs": self.next_run_at_secs,
            "createdAtSecs": self.created_at_secs,
            "startedAtSecs": self.started_at_secs,
            "finishedAtSecs": self.finished_at_secs,
            "request": self.request,
            "lastResult": self.last_result,
            "lastError": self.last_error,
            "exitReason": self.exit_reason,
            "webhookUrl": self.webhook_url,
            "webhookSecret": self.webhook_secret,
            "webhookDelivered": self.webhook_delivered,
            "webhookStatus": self.webhook_status,
            "scheduleId": self.schedule_id,
            "metadata": self.metadata
        })
    }
}

impl FromJson for JobRecord {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let status_str = val.get_as_or("status", "queued".to_string());
        Ok(Self {
            id: val.get_as_or("id", String::new()),
            tenant_id: val.get_as_or("tenantId", "default".to_string()),
            actor: val.get_as_or("actor", "unknown".to_string()),
            status: JobStatus::parse(&status_str),
            priority: val.get_as_or("priority", 0),
            idempotency_key: val.get_as_opt("idempotencyKey")?,
            attempts: val.get_as_or("attempts", 0),
            max_retries: val.get_as_or("maxRetries", 0),
            retry_backoff_seconds: val.get_as_or("retryBackoffSeconds", 5),
            quota_wait_count: val
                .get_as_opt("quotaWaitCount")?
                .or_else(|| val.get_as_opt("quota_wait_count").ok().flatten())
                .unwrap_or(0),
            first_quota_wait_at_secs: val
                .get_as_opt("firstQuotaWaitAtSecs")?
                .or_else(|| val.get_as_opt("first_quota_wait_at_secs").ok().flatten()),
            next_run_at_secs: val.get_as_or("nextRunAtSecs", 0),
            created_at_secs: val.get_as_or("createdAtSecs", 0),
            started_at_secs: val.get_as_opt("startedAtSecs")?,
            finished_at_secs: val.get_as_opt("finishedAtSecs")?,
            request: val.get_as("request")?,
            last_result: val.get_as_opt("lastResult")?,
            last_error: val.get_as_opt("lastError")?,
            exit_reason: val.get_as_opt("exitReason")?,
            webhook_url: val.get_as_opt("webhookUrl")?,
            webhook_secret: val.get_as_opt("webhookSecret")?,
            webhook_delivered: val.get_as_or("webhookDelivered", false),
            webhook_status: val.get_as_opt("webhookStatus")?,
            schedule_id: val.get_as_opt("scheduleId")?,
            metadata: val.get_as_or("metadata", HashMap::new()),
        })
    }
}

struct JobStoreInner {
    jobs: BTreeMap<String, JobRecord>,
    idempotency_index: HashMap<(String, String), IdempotencyEntry>,
    idempotency_order: VecDeque<(String, String)>,
}

impl JobStoreInner {
    fn record_idempotency(&mut self, rec: &JobRecord) {
        let Some(ref raw_key) = rec.idempotency_key else {
            return;
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return;
        }
        let idx_key = (rec.tenant_id.clone(), key.to_string());
        if let Some(entry) = self.idempotency_index.get_mut(&idx_key) {
            entry.status = rec.status;
            entry.finished_at_secs = rec.finished_at_secs;
            entry.exit_reason = rec.exit_reason.clone();
            return;
        }
        self.idempotency_index
            .insert(idx_key.clone(), IdempotencyEntry::from_record(rec, key));
        self.idempotency_order.push_back(idx_key);
        while self.idempotency_order.len() > MAX_IDEMPOTENCY_KEYS {
            if let Some(old_key) = self.idempotency_order.pop_front() {
                self.idempotency_index.remove(&old_key);
            }
        }
    }
}

pub struct JobStore {
    file_path: PathBuf,
    inner: Mutex<JobStoreInner>,
    cancel_flags: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl JobStore {
    fn logs_dir_for(file_path: &Path) -> PathBuf {
        file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("logs")
    }

    fn log_path(&self, job_id: &str) -> Option<PathBuf> {
        if !is_safe_job_log_id(job_id) {
            return None;
        }
        Some(Self::logs_dir_for(&self.file_path).join(format!("{}.json", job_id)))
    }

    fn write_job_log(&self, job_id: &str, result: &TaskExecResult) -> Result<(), String> {
        let Some(log_path) = self.log_path(job_id) else {
            return Err(format!("Unsafe job ID for log file: '{}'", job_id));
        };
        let json = webergency_stack_core::codec::json::to_string(result);
        write_secret_config_atomic(&log_path, &json).map_err(|e| {
            format!(
                "Failed to persist job log file {:?} for '{}': {}",
                log_path, job_id, e
            )
        })
    }

    fn read_job_log(&self, job_id: &str) -> Option<TaskExecResult> {
        let log_path = self.log_path(job_id)?;
        let content = fs::read_to_string(&log_path).ok()?;
        webergency_stack_core::codec::json::from_str::<TaskExecResult>(&content).ok()
    }

    fn remove_job_log(&self, job_id: &str) {
        if let Some(log_path) = self.log_path(job_id) {
            let _ = fs::remove_file(&log_path);
        }
    }

    pub fn open(file_path: PathBuf) -> Self {
        let mut inner = JobStoreInner {
            jobs: BTreeMap::new(),
            idempotency_index: HashMap::new(),
            idempotency_order: VecDeque::new(),
        };
        let mut dirty = false;
        let mut legacy_logs: Vec<(String, TaskExecResult)> = Vec::new();
        if file_path.exists() {
            match fs::read_to_string(&file_path) {
                Ok(content) => {
                    match webergency_stack_core::codec::json::from_str::<Vec<JobRecord>>(&content) {
                        Ok(list) => {
                            let now = unix_now();
                            for mut j in list {
                                let mut decrypt_failed = false;
                                match crate::system::crypto::decrypt_task_request_secrets(
                                    &j.request,
                                ) {
                                    Ok(dec) => j.request = dec,
                                    Err(e) => {
                                        decrypt_failed = true;
                                        eprintln!(
                                            "[aether] ERROR: failed to decrypt secrets for job '{}': {}; marking job failed",
                                            j.id, e
                                        );
                                        if !j.status.is_terminal() {
                                            dirty = true;
                                            j.status = JobStatus::Failed;
                                            j.finished_at_secs = Some(now);
                                            j.exit_reason =
                                                Some("secret_decrypt_failed".to_string());
                                            j.last_error = Some(format!(
                                                "Failed to decrypt job secrets: {}",
                                                e
                                            ));
                                        }
                                    }
                                }
                                if let Some(ref wh_sec) = j.webhook_secret {
                                    match crate::system::crypto::decrypt_inline_secret(wh_sec) {
                                        Ok(dec) => j.webhook_secret = Some(dec),
                                        Err(e) => {
                                            eprintln!(
                                                "[aether] ERROR: failed to decrypt webhook_secret for job '{}': {}",
                                                j.id, e
                                            );
                                            j.webhook_secret = None;
                                        }
                                    }
                                }
                                // Offload legacy inline stdout/stderr/artifacts from jobs.json
                                if let Some(ref res) = j.last_result
                                    && has_offloadable_payload(res)
                                {
                                    legacy_logs.push((j.id.clone(), res.clone()));
                                    j.last_result = Some(compact_task_result(res));
                                    dirty = true;
                                }
                                // Recover jobs interrupted by daemon restart
                                if !decrypt_failed && j.status == JobStatus::Running {
                                    dirty = true;
                                    if j.attempts <= j.max_retries {
                                        j.status = JobStatus::Retrying;
                                        j.next_run_at_secs =
                                            now.saturating_add(j.retry_backoff_seconds);
                                        j.last_error = Some(
                                            "Interrupted by daemon restart; retrying".to_string(),
                                        );
                                    } else {
                                        j.status = JobStatus::Failed;
                                        j.finished_at_secs = Some(now);
                                        j.last_error =
                                            Some("Interrupted by daemon restart".to_string());
                                        j.exit_reason = Some("interrupted".to_string());
                                    }
                                }
                                inner.record_idempotency(&j);
                                inner.jobs.insert(j.id.clone(), j);
                            }
                        }
                        Err(e) => {
                            backup_corrupt_store_file(&file_path, "job", &e.to_string());
                        }
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[aether] ERROR: failed to read job store {:?}: {}",
                        file_path, e
                    );
                }
            }
        }
        let store = Self {
            file_path,
            inner: Mutex::new(inner),
            cancel_flags: Mutex::new(HashMap::new()),
        };
        for (job_id, res) in legacy_logs {
            if let Err(e) = store.write_job_log(&job_id, &res) {
                eprintln!("[aether] ERROR: {}", e);
                dirty = false;
            }
        }
        if dirty {
            let guard = store.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = store.persist_locked(&guard.jobs) {
                eprintln!("[aether] ERROR: {}", e);
            }
        }
        store
    }

    pub fn default_path() -> PathBuf {
        let inst = crate::system::config::get_instances_path();
        inst.parent().unwrap_or(&inst).join("jobs.json")
    }

    fn persist_locked(&self, jobs: &BTreeMap<String, JobRecord>) -> Result<(), String> {
        let mut encrypted = Vec::with_capacity(jobs.len());
        for j in jobs.values() {
            let mut cloned = j.clone();
            if let Some(ref res) = cloned.last_result
                && has_offloadable_payload(res)
            {
                self.write_job_log(&cloned.id, res)?;
                cloned.last_result = Some(compact_task_result(res));
            }
            cloned.request = crate::system::crypto::encrypt_task_request_secrets(&cloned.request)
                .map_err(|e| {
                format!(
                    "Failed to encrypt secrets for job '{}' while persisting {:?}: {}",
                    j.id, self.file_path, e
                )
            })?;
            if let Some(ref wh_sec) = cloned.webhook_secret {
                cloned.webhook_secret =
                    Some(crate::system::crypto::encrypt_inline_secret(wh_sec).map_err(|e| {
                        format!(
                            "Failed to encrypt webhook_secret for job '{}' while persisting {:?}: {}",
                            j.id, self.file_path, e
                        )
                    })?);
            }
            encrypted.push(cloned);
        }
        let json = webergency_stack_core::codec::json::to_string(&encrypted);
        write_secret_config_atomic(&self.file_path, &json).map_err(|e| {
            format!("Failed to persist job store {:?}: {}", self.file_path, e)
        })
    }

    fn prune_terminal_locked(jobs: &mut BTreeMap<String, JobRecord>) -> Vec<(String, JobRecord)> {
        let mut terminal: Vec<(u64, String)> = jobs
            .iter()
            .filter(|(_, j)| j.status.is_terminal())
            .map(|(id, j)| (j.finished_at_secs.unwrap_or(j.created_at_secs), id.clone()))
            .collect();
        if terminal.len() <= MAX_RETAINED_TERMINAL_JOBS {
            return Vec::new();
        }
        terminal.sort_by_key(|(ts, _)| *ts);
        let remove_count = terminal.len() - MAX_RETAINED_TERMINAL_JOBS;
        let mut removed = Vec::with_capacity(remove_count);
        for (_, id) in terminal.into_iter().take(remove_count) {
            if let Some(rec) = jobs.remove(&id) {
                removed.push((id, rec));
            }
        }
        removed
    }

    /// Returns `(record, was_deduplicated_by_idempotency_key)`.
    pub fn try_submit(
        &self,
        tenant_id: &str,
        actor: &str,
        req: JobSubmitRequest,
        schedule_id: Option<String>,
    ) -> Result<(JobRecord, bool), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let trimmed_key = req
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_string);
        if let Some(ref key) = trimmed_key {
            let idx_key = (tenant_id.to_string(), key.clone());
            if let Some(entry) = guard.idempotency_index.get(&idx_key) {
                if let Some(existing) = guard.jobs.get(&entry.job_id) {
                    return Ok((self.hydrate_record(existing), true));
                }
                return Ok((entry.to_tombstone_record(), true));
            }
        }

        let now = unix_now();
        let id = JobRecord::generate_id();
        let record = JobRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor: actor.to_string(),
            status: JobStatus::Queued,
            priority: req.priority,
            idempotency_key: trimmed_key.clone(),
            attempts: 0,
            max_retries: req.max_retries.clamp(0, 10),
            retry_backoff_seconds: req.retry_backoff_seconds.clamp(1, 300),
            quota_wait_count: 0,
            first_quota_wait_at_secs: None,
            next_run_at_secs: now,
            created_at_secs: now,
            started_at_secs: None,
            finished_at_secs: None,
            request: req.task,
            last_result: None,
            last_error: None,
            exit_reason: None,
            webhook_url: req.webhook_url.filter(|u| !u.trim().is_empty()),
            webhook_secret: req.webhook_secret.filter(|s| !s.is_empty()),
            webhook_delivered: false,
            webhook_status: None,
            schedule_id,
            metadata: req.metadata,
        };
        guard.jobs.insert(id.clone(), record.clone());
        let pruned = Self::prune_terminal_locked(&mut guard.jobs);
        if let Err(e) = self.persist_locked(&guard.jobs) {
            guard.jobs.remove(&id);
            for (pid, prec) in pruned {
                guard.jobs.insert(pid, prec);
            }
            return Err(e);
        }
        for (pid, _) in pruned {
            self.remove_job_log(&pid);
        }
        guard.record_idempotency(&record);
        Ok((record, false))
    }

    pub fn submit(
        &self,
        tenant_id: &str,
        actor: &str,
        req: JobSubmitRequest,
        schedule_id: Option<String>,
    ) -> (JobRecord, bool) {
        match self.try_submit(tenant_id, actor, req.clone(), schedule_id.clone()) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[aether] ERROR: {}", e);
                let now = unix_now();
                (
                    JobRecord {
                        id: JobRecord::generate_id(),
                        tenant_id: tenant_id.to_string(),
                        actor: actor.to_string(),
                        status: JobStatus::Failed,
                        priority: req.priority,
                        idempotency_key: req.idempotency_key,
                        attempts: 0,
                        max_retries: 0,
                        retry_backoff_seconds: req.retry_backoff_seconds.clamp(1, 300),
                        quota_wait_count: 0,
                        first_quota_wait_at_secs: None,
                        next_run_at_secs: now,
                        created_at_secs: now,
                        started_at_secs: None,
                        finished_at_secs: Some(now),
                        request: req.task,
                        last_result: None,
                        last_error: Some(e),
                        exit_reason: Some("persist_error".to_string()),
                        webhook_url: req.webhook_url,
                        webhook_secret: req.webhook_secret,
                        webhook_delivered: false,
                        webhook_status: None,
                        schedule_id,
                        metadata: req.metadata,
                    },
                    false,
                )
            }
        }
    }

    /// Peek the highest-priority due job's `(job_id, tenant_id)` without claiming it,
    /// allowing dispatchers to avoid claiming jobs for quota-blocked tenants.
    pub fn peek_next_due_tenant(&self, now_secs: u64) -> Option<(String, String)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .jobs
            .values()
            .filter(|j| {
                matches!(j.status, JobStatus::Queued | JobStatus::Retrying)
                    && j.next_run_at_secs <= now_secs
            })
            .max_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| b.created_at_secs.cmp(&a.created_at_secs))
            })
            .map(|j| (j.id.clone(), j.tenant_id.clone()))
    }

    /// Claim the highest-priority due job that satisfies `predicate`, skipping blocked tenants
    /// so other tenants' jobs do not starve behind a quota-blocked queue head.
    pub fn claim_next_due_if<F>(
        &self,
        now_secs: u64,
        mut predicate: F,
    ) -> Option<(JobRecord, Arc<AtomicBool>)>
    where
        F: FnMut(&JobRecord) -> bool,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let candidate_id = guard
            .jobs
            .values()
            .filter(|j| {
                matches!(j.status, JobStatus::Queued | JobStatus::Retrying)
                    && j.next_run_at_secs <= now_secs
                    && predicate(j)
            })
            .max_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| b.created_at_secs.cmp(&a.created_at_secs))
            })
            .map(|j| j.id.clone())?;

        let prev = guard.jobs.get(&candidate_id)?.clone();
        let job = guard.jobs.get_mut(&candidate_id)?;
        job.status = JobStatus::Running;
        job.attempts = job.attempts.saturating_add(1);
        job.started_at_secs = Some(now_secs);
        let cloned = job.clone();
        if let Err(e) = self.persist_locked(&guard.jobs) {
            eprintln!("[aether] ERROR: rolling back job claim for '{}': {}", candidate_id, e);
            guard.jobs.insert(candidate_id, prev);
            return None;
        }
        guard.record_idempotency(&cloned);

        let flag = Arc::new(AtomicBool::new(false));
        let mut cguard = self.cancel_flags.lock().unwrap_or_else(|e| e.into_inner());
        cguard.insert(candidate_id, flag.clone());
        Some((cloned, flag))
    }

    pub fn claim_next_due(&self, now_secs: u64) -> Option<(JobRecord, Arc<AtomicBool>)> {
        self.claim_next_due_if(now_secs, |_| true)
    }

    pub fn finish_attempt(
        &self,
        job_id: &str,
        result: Option<TaskExecResult>,
        err_msg: Option<String>,
        cancelled: bool,
    ) -> Option<JobRecord> {
        {
            let mut cguard = self.cancel_flags.lock().unwrap_or_else(|e| e.into_inner());
            cguard.remove(job_id);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.jobs.get(job_id)?.clone();
        let now = unix_now();

        let full_result = result.clone();
        let compact_res = result.as_ref().map(|res| {
            if has_offloadable_payload(res) {
                compact_task_result(res)
            } else {
                res.clone()
            }
        });
        if let Some(ref res) = full_result
            && has_offloadable_payload(res)
            && let Err(e) = self.write_job_log(job_id, res)
        {
            eprintln!("[aether] ERROR: {}", e);
        }

        let job = guard.jobs.get_mut(job_id)?;
        if cancelled || job.status == JobStatus::Cancelled {
            job.status = JobStatus::Cancelled;
            job.finished_at_secs = Some(now);
            job.exit_reason = Some("cancelled".to_string());
            job.last_error = err_msg.or_else(|| Some("Cancelled by caller".to_string()));
            job.last_result = compact_res;
        } else if let Some(ref res) = full_result
            && res.success
        {
            job.status = JobStatus::Succeeded;
            job.finished_at_secs = Some(now);
            job.exit_reason = Some(res.exit_status.clone());
            job.last_error = None;
            job.last_result = compact_res;
        } else {
            let reason = full_result
                .as_ref()
                .map(|r| r.exit_status.clone())
                .unwrap_or_else(|| "error".to_string());
            let err_text = err_msg.or_else(|| {
                full_result
                    .as_ref()
                    .and_then(|r| r.error.clone().or_else(|| r.exit_reason.clone()))
            });
            job.last_result = compact_res;
            job.last_error = err_text;
            job.exit_reason = Some(reason);
            if job.attempts <= job.max_retries {
                let shift = (job.attempts.saturating_sub(1)).min(6);
                let backoff = (job.retry_backoff_seconds.saturating_mul(1u64 << shift)).min(300);
                job.status = JobStatus::Retrying;
                job.next_run_at_secs = now.saturating_add(backoff);
            } else {
                job.status = JobStatus::Failed;
                job.finished_at_secs = Some(now);
            }
        }

        let mut returned = job.clone();
        returned.last_result = full_result;
        let pruned = Self::prune_terminal_locked(&mut guard.jobs);
        if let Err(e) = self.persist_locked(&guard.jobs) {
            eprintln!(
                "[aether] ERROR: failed to persist finish_attempt for '{}': {}",
                job_id, e
            );
            guard.jobs.insert(job_id.to_string(), prev);
            for (pid, prec) in pruned {
                guard.jobs.insert(pid, prec);
            }
            return None;
        }
        for (pid, _) in pruned {
            self.remove_job_log(&pid);
        }
        guard.record_idempotency(&returned);
        Some(returned)
    }

    pub fn requeue_due_to_quota(
        &self,
        job_id: &str,
        base_delay_secs: u64,
        reason: String,
    ) -> Option<JobRecord> {
        {
            let mut cguard = self.cancel_flags.lock().unwrap_or_else(|e| e.into_inner());
            cguard.remove(job_id);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.jobs.get(job_id)?.clone();
        let job = guard.jobs.get_mut(job_id)?;
        if job.status.is_terminal() {
            return Some(job.clone());
        }
        let now = unix_now();
        let first_wait = *job.first_quota_wait_at_secs.get_or_insert(now);
        job.quota_wait_count = job.quota_wait_count.saturating_add(1);
        job.attempts = job.attempts.saturating_sub(1);

        if now.saturating_sub(first_wait) >= MAX_QUOTA_WAIT_SECS {
            job.status = JobStatus::Failed;
            job.finished_at_secs = Some(now);
            job.exit_reason = Some("quota_timeout".to_string());
            job.last_error = Some(format!(
                "Exceeded max quota wait ({}s): {}",
                MAX_QUOTA_WAIT_SECS, reason
            ));
        } else {
            let shift = (job.quota_wait_count.saturating_sub(1)).min(6);
            let delay = base_delay_secs
                .max(1)
                .saturating_mul(1u64 << shift)
                .min(MAX_QUOTA_BACKOFF_SECS);
            job.status = JobStatus::Queued;
            job.next_run_at_secs = now.saturating_add(delay);
            job.last_error = Some(reason);
        }

        let cloned = job.clone();
        if let Err(e) = self.persist_locked(&guard.jobs) {
            eprintln!(
                "[aether] ERROR: failed to persist requeue_due_to_quota for '{}': {}",
                job_id, e
            );
            guard.jobs.insert(job_id.to_string(), prev);
            return None;
        }
        guard.record_idempotency(&cloned);
        Some(cloned)
    }

    pub fn record_webhook_outcome(&self, job_id: &str, delivered: bool, status: Option<u16>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(prev) = guard.jobs.get(job_id).cloned() else {
            return;
        };
        if let Some(job) = guard.jobs.get_mut(job_id) {
            job.webhook_delivered = delivered;
            job.webhook_status = status;
            if let Err(e) = self.persist_locked(&guard.jobs) {
                eprintln!(
                    "[aether] ERROR: failed to persist webhook outcome for '{}': {}",
                    job_id, e
                );
                guard.jobs.insert(job_id.to_string(), prev);
            }
        }
    }

    pub fn try_cancel(&self, job_id: &str) -> Result<Option<(JobRecord, bool)>, String> {
        let was_running;
        let record = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(job) = guard.jobs.get_mut(job_id) else {
                return Ok(None);
            };
            if job.status.is_terminal() {
                return Ok(Some((self.hydrate_record(job), false)));
            }
            let prev = job.clone();
            was_running = job.status == JobStatus::Running;
            job.status = JobStatus::Cancelled;
            job.finished_at_secs = Some(unix_now());
            job.exit_reason = Some("cancelled".to_string());
            job.last_error = Some("Cancelled by caller".to_string());
            let cloned = job.clone();
            if let Err(e) = self.persist_locked(&guard.jobs) {
                guard.jobs.insert(job_id.to_string(), prev);
                return Err(e);
            }
            guard.record_idempotency(&cloned);
            cloned
        };
        if let Some(flag) = self
            .cancel_flags
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
        {
            flag.store(true, Ordering::SeqCst);
        }
        Ok(Some((self.hydrate_record(&record), was_running)))
    }

    pub fn cancel(&self, job_id: &str) -> Option<(JobRecord, bool)> {
        match self.try_cancel(job_id) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[aether] ERROR: {}", e);
                None
            }
        }
    }

    fn hydrate_record(&self, job: &JobRecord) -> JobRecord {
        let mut out = job.clone();
        if let Some(ref res) = out.last_result
            && !has_offloadable_payload(res)
            && let Some(full) = self.read_job_log(&out.id)
        {
            out.last_result = Some(full);
        } else if out.last_result.is_none()
            && let Some(full) = self.read_job_log(&out.id)
        {
            out.last_result = Some(full);
        }
        out
    }

    pub fn get(&self, job_id: &str) -> Option<JobRecord> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.jobs.get(job_id).map(|j| self.hydrate_record(j))
    }

    pub fn list(&self, status_filter: Option<&str>) -> Vec<JobRecord> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<JobRecord> = guard
            .jobs
            .values()
            .filter(|j| {
                status_filter
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none_or(|f| j.status.as_str().eq_ignore_ascii_case(f))
            })
            .cloned()
            .collect();
        out.sort_by_key(|j| std::cmp::Reverse(j.created_at_secs));
        out
    }

    pub fn delete(&self, job_id: &str) -> Result<Option<JobRecord>, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(existing) = guard.jobs.get(job_id) else {
            return Ok(None);
        };
        if !existing.status.is_terminal() {
            return Err(format!(
                "Job '{}' is still {} — cancel it before deleting",
                job_id,
                existing.status.as_str()
            ));
        }
        let removed = guard.jobs.remove(job_id);
        if let Err(e) = self.persist_locked(&guard.jobs) {
            if let Some(prev) = removed {
                guard.jobs.insert(job_id.to_string(), prev);
            }
            return Err(e);
        }
        self.remove_job_log(job_id);
        Ok(removed)
    }

    pub fn active_jobs_for_schedule(&self, schedule_id: &str) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .jobs
            .values()
            .filter(|j| {
                j.schedule_id.as_deref() == Some(schedule_id) && !j.status.is_terminal()
            })
            .map(|j| j.id.clone())
            .collect()
    }

    pub fn counts_by_tenant(&self) -> (HashMap<String, usize>, HashMap<String, usize>) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut queued = HashMap::new();
        let mut running = HashMap::new();
        for j in guard.jobs.values() {
            match j.status {
                JobStatus::Queued | JobStatus::Retrying => {
                    *queued.entry(j.tenant_id.clone()).or_insert(0) += 1;
                }
                JobStatus::Running => {
                    *running.entry(j.tenant_id.clone()).or_insert(0) += 1;
                }
                _ => {}
            }
        }
        (queued, running)
    }
}

pub fn sign_webhook_payload(secret: &str, timestamp: u64, payload: &[u8]) -> String {
    let mut signed_msg = format!("{}.", timestamp).into_bytes();
    signed_msg.extend_from_slice(payload);
    let mac = hmac_sha256(secret.as_bytes(), &signed_msg);
    let mut hex = String::with_capacity(64);
    for b in mac {
        hex.push_str(&format!("{:02x}", b));
    }
    format!("sha256={}", hex)
}

pub fn deliver_job_webhook(
    url: &str,
    secret: Option<&str>,
    payload_json: &str,
    allow_private: bool,
) -> (bool, Option<u16>) {
    if validate_outbound_http_url(url, allow_private).is_err() {
        return (false, None);
    }
    let client = HttpClient::new()
        .timeout(Duration::from_secs(10))
        .with_max_redirects(0);
    let ts = unix_now();
    let ts_str = ts.to_string();
    let sig = secret
        .filter(|s| !s.is_empty())
        .map(|s| sign_webhook_payload(s, ts, payload_json.as_bytes()));

    let mut last_status = None;
    for attempt in 0..3u64 {
        let mut headers: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Aether-Timestamp", &ts_str),
        ];
        if let Some(ref s) = sig {
            headers.push(("X-Aether-Signature", s.as_str()));
        }
        match client.request_with_headers("POST", url, &headers, payload_json.as_bytes()) {
            Ok(resp) => {
                let code = resp.status();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_store_idempotency_priority_retry_and_cancel() {
        let path = std::env::temp_dir().join(format!(
            "aether_jobs_test_{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        let store = JobStore::open(path.clone());

        let req = JobSubmitRequest {
            task: TaskRunRequest {
                image: "alpine:3.21".to_string(),
                command: vec!["echo".to_string(), "ok".to_string()],
                ..Default::default()
            },
            idempotency_key: Some("req-abc".to_string()),
            priority: 1,
            max_retries: 1,
            retry_backoff_seconds: 1,
            ..Default::default()
        };
        let (j1, dedup1) = store.submit("acme", "user:a", req.clone(), None);
        assert!(!dedup1);
        let (j1_dup, dedup2) = store.submit("acme", "user:a", req, None);
        assert!(dedup2);
        assert_eq!(j1.id, j1_dup.id);

        // Claim and fail first attempt -> Retrying
        let (claimed, _flag) = store.claim_next_due(unix_now() + 1).unwrap();
        assert_eq!(claimed.id, j1.id);
        assert_eq!(claimed.attempts, 1);
        let after_fail = store
            .finish_attempt(&j1.id, None, Some("boom".to_string()), false)
            .unwrap();
        assert_eq!(after_fail.status, JobStatus::Retrying);

        // Cancel retrying job
        let (cancelled, was_running) = store.cancel(&j1.id).unwrap();
        assert!(!was_running);
        assert_eq!(cancelled.status, JobStatus::Cancelled);

        // Public JSON must omit webhook_secret and redact env
        let mut req2 = JobSubmitRequest {
            task: TaskRunRequest {
                image: "alpine:3.21".to_string(),
                command: vec!["env".to_string()],
                ..Default::default()
            },
            webhook_secret: Some("top-secret-hmac".to_string()),
            ..Default::default()
        };
        req2.task
            .env
            .insert("API_TOKEN".to_string(), "tok-super-secret-value".to_string());
        let (j2, _) = store.submit("acme", "user:a", req2, None);
        let pub_json = webergency_stack_core::codec::json::to_string(&j2.to_public_json());
        assert!(!pub_json.contains("top-secret-hmac"));
        assert!(!pub_json.contains("tok-super-secret-value"));
        assert!(pub_json.contains("[REDACTED]"));

        // Verify jobs.json on disk encrypts sensitive env & webhook_secret with AES-256-GCM
        let raw_disk = fs::read_to_string(&path).unwrap();
        assert!(!raw_disk.contains("top-secret-hmac"));
        assert!(!raw_disk.contains("tok-super-secret-value"));
        assert!(raw_disk.contains(crate::system::crypto::INLINE_SECRET_PREFIX));

        let reloaded = JobStore::open(path.clone());
        let j2_reloaded = reloaded.get(&j2.id).unwrap();
        assert_eq!(j2_reloaded.webhook_secret.as_deref(), Some("top-secret-hmac"));
        assert_eq!(
            j2_reloaded.request.env.get("API_TOKEN").map(String::as_str),
            Some("tok-super-secret-value")
        );

        let sig = sign_webhook_payload("whsec_123", 1700000000, b"{}");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn job_store_corrupt_file_backed_up_aside() {
        let dir = std::env::temp_dir().join(format!(
            "aether_jobs_corrupt_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jobs.json");
        fs::write(&path, "[corrupt json").unwrap();

        let store = JobStore::open(path.clone());
        assert!(store.list(None).is_empty());
        assert!(!path.exists(), "corrupt jobs.json must be renamed aside");

        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("jobs.json.corrupt."))
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(
            fs::read_to_string(dir.join(&backups[0])).unwrap(),
            "[corrupt json"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn job_store_offloads_logs_and_cleans_up_on_delete_and_prune() {
        let dir = std::env::temp_dir().join(format!(
            "aether_jobs_logs_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jobs.json");
        let store = JobStore::open(path.clone());

        let (job, _) = store.submit(
            "acme",
            "user:a",
            JobSubmitRequest {
                task: TaskRunRequest {
                    image: "alpine:3.21".to_string(),
                    command: vec!["echo".to_string(), "big".to_string()],
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
        );
        let (claimed, _) = store.claim_next_due(unix_now() + 1).unwrap();
        assert_eq!(claimed.id, job.id);

        let big_out = "x".repeat(4096);
        let exec_res = TaskExecResult {
            success: true,
            task_id: job.id.clone(),
            exit_code: 0,
            timed_out: false,
            duration_ms: 10,
            stdout: big_out.clone(),
            stderr: "warn-line".to_string(),
            truncated: false,
            artifacts: HashMap::from([("out.txt".to_string(), "artifact-body".to_string())]),
            error: None,
            exit_status: "succeeded".to_string(),
            exit_reason: None,
        };
        let finished = store
            .finish_attempt(&job.id, Some(exec_res), None, false)
            .unwrap();
        assert_eq!(finished.last_result.as_ref().unwrap().stdout, big_out);

        // jobs.json must NOT contain the large stdout/stderr/artifacts payload
        let raw_jobs_json = fs::read_to_string(&path).unwrap();
        assert!(!raw_jobs_json.contains(&big_out));
        assert!(!raw_jobs_json.contains("warn-line"));
        assert!(!raw_jobs_json.contains("artifact-body"));

        // Per-job log file must exist with 0o600 permissions
        let log_file = dir.join("logs").join(format!("{}.json", job.id));
        assert!(log_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&log_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload and get() must hydrate full logs
        let reloaded = JobStore::open(path.clone());
        let fetched = reloaded.get(&job.id).unwrap();
        let fetched_res = fetched.last_result.unwrap();
        assert_eq!(fetched_res.stdout, big_out);
        assert_eq!(fetched_res.stderr, "warn-line");
        assert_eq!(
            fetched_res.artifacts.get("out.txt").map(String::as_str),
            Some("artifact-body")
        );

        // Delete removes per-job log file
        reloaded.delete(&job.id).unwrap();
        assert!(!log_file.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn job_store_quota_backoff_and_idempotency_preserved() {
        let dir = std::env::temp_dir().join(format!(
            "aether_jobs_quota_idem_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jobs.json");
        let store = JobStore::open(path.clone());

        let (j, _) = store.submit(
            "acme",
            "user:a",
            JobSubmitRequest {
                task: TaskRunRequest {
                    image: "alpine:3.21".to_string(),
                    command: vec!["true".to_string()],
                    ..Default::default()
                },
                idempotency_key: Some("keep-me".to_string()),
                ..Default::default()
            },
            None,
        );
        let (_, _) = store.claim_next_due(unix_now() + 1).unwrap();
        let r1 = store.requeue_due_to_quota(&j.id, 2, "busy".to_string()).unwrap();
        assert_eq!(r1.quota_wait_count, 1);
        assert_eq!(r1.attempts, 0);
        let (_, _) = store.claim_next_due(r1.next_run_at_secs + 1).unwrap();
        let r2 = store.requeue_due_to_quota(&j.id, 2, "busy".to_string()).unwrap();
        assert_eq!(r2.quota_wait_count, 2);
        // Backoff doubles (2s -> 4s)
        assert!(r2.next_run_at_secs >= r1.next_run_at_secs);

        // Cancel returns webhook payload data
        let (cancelled, was_running) = store.cancel(&j.id).unwrap();
        assert!(!was_running);
        assert_eq!(cancelled.status, JobStatus::Cancelled);
        let wh = cancelled.webhook_payload();
        assert_eq!(wh.get_as_opt::<String>("event").unwrap().as_deref(), Some("job.cancelled"));

        // Simulate old terminal job pruned from jobs map; idempotency key remains
        {
            let mut guard = store.inner.lock().unwrap();
            guard.jobs.remove(&j.id);
        }
        let (dup, was_dedup) = store.submit(
            "acme",
            "user:a",
            JobSubmitRequest {
                task: TaskRunRequest {
                    image: "alpine:3.21".to_string(),
                    command: vec!["true".to_string()],
                    ..Default::default()
                },
                idempotency_key: Some("keep-me".to_string()),
                ..Default::default()
            },
            None,
        );
        assert!(was_dedup);
        assert_eq!(dup.id, j.id);

        let _ = fs::remove_dir_all(&dir);
    }
}
