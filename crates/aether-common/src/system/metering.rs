use crate::system::identity::unix_now;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

const MAX_RECENT_RECEIPTS: usize = 2000;
const MAX_RECEIPT_FILE_BYTES: u64 = 50 * 1024 * 1024;
static RECEIPT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq)]
pub struct ExecutionReceipt {
    pub receipt_id: String,
    pub timestamp_secs: u64,
    pub tenant_id: String,
    pub actor: String,
    pub kind: String, // "task_run" | "task_exec" | "job"
    pub task_id: String,
    pub job_id: Option<String>,
    pub schedule_id: Option<String>,
    pub template: Option<String>,
    pub image: String,
    pub isolation: String,
    pub network_mode: String,
    pub allowed_domains: Vec<String>,
    pub duration_ms: u64,
    pub cpu_limit: f64,
    pub memory_mb_limit: u64,
    pub cpu_ms_billed: u64,
    pub memory_mb_seconds_billed: u64,
    pub exit_code: i32,
    pub exit_status: String,
    pub exit_reason: Option<String>,
    pub workspace_bytes: u64,
}

impl ExecutionReceipt {
    pub fn generate_id() -> String {
        let seq = RECEIPT_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("rcpt_{}_{}", unix_now(), seq)
    }

    pub fn compute_billed(duration_ms: u64, cpu_limit: f64, memory_mb_limit: u64) -> (u64, u64) {
        let cpu_ms = ((duration_ms as f64) * cpu_limit.max(0.01)).round() as u64;
        let mem_mb_secs = ((duration_ms as f64 / 1000.0) * (memory_mb_limit as f64)).round() as u64;
        (cpu_ms, mem_mb_secs)
    }
}

impl ToJson for ExecutionReceipt {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "receiptId": self.receipt_id,
            "timestampSecs": self.timestamp_secs,
            "tenantId": self.tenant_id,
            "actor": self.actor,
            "kind": self.kind,
            "taskId": self.task_id,
            "jobId": self.job_id,
            "scheduleId": self.schedule_id,
            "template": self.template,
            "image": self.image,
            "isolation": self.isolation,
            "networkMode": self.network_mode,
            "allowedDomains": self.allowed_domains,
            "durationMs": self.duration_ms,
            "cpuLimit": self.cpu_limit,
            "memoryMbLimit": self.memory_mb_limit,
            "cpuMsBilled": self.cpu_ms_billed,
            "memoryMbSecondsBilled": self.memory_mb_seconds_billed,
            "exitCode": self.exit_code,
            "exitStatus": self.exit_status,
            "exitReason": self.exit_reason,
            "workspaceBytes": self.workspace_bytes
        })
    }
}

impl FromJson for ExecutionReceipt {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            receipt_id: val.get_as_or("receiptId", String::new()),
            timestamp_secs: val.get_as_or("timestampSecs", 0),
            tenant_id: val.get_as_or("tenantId", "default".to_string()),
            actor: val.get_as_or("actor", "unknown".to_string()),
            kind: val.get_as_or("kind", "task_run".to_string()),
            task_id: val.get_as_or("taskId", String::new()),
            job_id: val.get_as_opt("jobId")?,
            schedule_id: val.get_as_opt("scheduleId")?,
            template: val.get_as_opt("template")?,
            image: val.get_as_or("image", String::new()),
            isolation: val.get_as_or("isolation", "oci".to_string()),
            network_mode: val.get_as_or("networkMode", "none".to_string()),
            allowed_domains: val.get_as_or("allowedDomains", Vec::new()),
            duration_ms: val.get_as_or("durationMs", 0),
            cpu_limit: val.get_as_or("cpuLimit", 1.0),
            memory_mb_limit: val.get_as_or("memoryMbLimit", 512),
            cpu_ms_billed: val.get_as_or("cpuMsBilled", 0),
            memory_mb_seconds_billed: val.get_as_or("memoryMbSecondsBilled", 0),
            exit_code: val.get_as_or("exitCode", 0),
            exit_status: val.get_as_or("exitStatus", "unknown".to_string()),
            exit_reason: val.get_as_opt("exitReason")?,
            workspace_bytes: val.get_as_or("workspaceBytes", 0),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantUsageSummary {
    pub tenant_id: String,
    pub total_runs: u64,
    pub succeeded_runs: u64,
    pub failed_runs: u64,
    pub oom_killed_runs: u64,
    pub timed_out_runs: u64,
    pub cancelled_runs: u64,
    pub total_duration_ms: u64,
    pub total_cpu_ms_billed: u64,
    pub total_memory_mb_seconds_billed: u64,
    pub total_workspace_bytes: u64,
}

impl TenantUsageSummary {
    fn absorb(&mut self, r: &ExecutionReceipt) {
        self.total_runs += 1;
        match r.exit_status.as_str() {
            "succeeded" => self.succeeded_runs += 1,
            "oom_killed" => {
                self.failed_runs += 1;
                self.oom_killed_runs += 1;
            }
            "timed_out" => {
                self.failed_runs += 1;
                self.timed_out_runs += 1;
            }
            "cancelled" => {
                self.failed_runs += 1;
                self.cancelled_runs += 1;
            }
            _ => self.failed_runs += 1,
        }
        self.total_duration_ms = self.total_duration_ms.saturating_add(r.duration_ms);
        self.total_cpu_ms_billed = self.total_cpu_ms_billed.saturating_add(r.cpu_ms_billed);
        self.total_memory_mb_seconds_billed = self
            .total_memory_mb_seconds_billed
            .saturating_add(r.memory_mb_seconds_billed);
        self.total_workspace_bytes = self.total_workspace_bytes.saturating_add(r.workspace_bytes);
    }
}

impl ToJson for TenantUsageSummary {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "tenantId": self.tenant_id,
            "totalRuns": self.total_runs,
            "succeededRuns": self.succeeded_runs,
            "failedRuns": self.failed_runs,
            "oomKilledRuns": self.oom_killed_runs,
            "timedOutRuns": self.timed_out_runs,
            "cancelledRuns": self.cancelled_runs,
            "totalDurationMs": self.total_duration_ms,
            "totalCpuMsBilled": self.total_cpu_ms_billed,
            "totalMemoryMbSecondsBilled": self.total_memory_mb_seconds_billed,
            "totalWorkspaceBytes": self.total_workspace_bytes
        })
    }
}

struct MeteringInner {
    recent: VecDeque<ExecutionReceipt>,
    totals: BTreeMap<String, TenantUsageSummary>,
    evicted_any: bool,
}

fn open_receipts_append(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata()
            && meta.permissions().mode() & 0o077 != 0
        {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    Ok(file)
}

fn scan_receipt_file(
    path: &Path,
    tenant_filter: Option<&str>,
    from_secs: Option<u64>,
    to_secs: Option<u64>,
    map: &mut BTreeMap<String, TenantUsageSummary>,
) {
    let Ok(file) = fs::File::open(path) else {
        return;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(r) = webergency_stack_core::codec::json::from_str::<ExecutionReceipt>(trimmed)
        else {
            continue;
        };
        if let Some(t) = tenant_filter
            && r.tenant_id != t
        {
            continue;
        }
        if let Some(f) = from_secs
            && r.timestamp_secs < f
        {
            continue;
        }
        if let Some(to) = to_secs
            && r.timestamp_secs > to
        {
            continue;
        }
        let entry = map
            .entry(r.tenant_id.clone())
            .or_insert_with(|| TenantUsageSummary {
                tenant_id: r.tenant_id.clone(),
                ..Default::default()
            });
        entry.absorb(&r);
    }
}

pub struct MeteringStore {
    file_path: PathBuf,
    inner: Mutex<MeteringInner>,
}

impl MeteringStore {
    pub fn open(file_path: PathBuf) -> Self {
        let mut inner = MeteringInner {
            recent: VecDeque::new(),
            totals: BTreeMap::new(),
            evicted_any: false,
        };
        if let Ok(file) = fs::File::open(&file_path) {
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(receipt) =
                    webergency_stack_core::codec::json::from_str::<ExecutionReceipt>(trimmed)
                {
                    let summary = inner
                        .totals
                        .entry(receipt.tenant_id.clone())
                        .or_insert_with(|| TenantUsageSummary {
                            tenant_id: receipt.tenant_id.clone(),
                            ..Default::default()
                        });
                    summary.absorb(&receipt);
                    if inner.recent.len() >= MAX_RECENT_RECEIPTS {
                        inner.recent.pop_front();
                        inner.evicted_any = true;
                    }
                    inner.recent.push_back(receipt);
                }
            }
        }
        Self {
            file_path,
            inner: Mutex::new(inner),
        }
    }

    pub fn default_path() -> PathBuf {
        let inst = crate::system::config::get_instances_path();
        inst.parent()
            .unwrap_or(&inst)
            .join("usage_receipts.jsonl")
    }

    pub fn record(&self, receipt: ExecutionReceipt) {
        let line = webergency_stack_core::codec::json::to_string(&receipt);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.file_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(&self.file_path)
            && meta.len() > MAX_RECEIPT_FILE_BYTES
        {
            let rotated = self.file_path.with_extension("jsonl.old");
            let _ = fs::rename(&self.file_path, &rotated);
        }
        if let Ok(mut file) = open_receipts_append(&self.file_path) {
            let _ = writeln!(file, "{}", line);
        }

        let summary = guard
            .totals
            .entry(receipt.tenant_id.clone())
            .or_insert_with(|| TenantUsageSummary {
                tenant_id: receipt.tenant_id.clone(),
                ..Default::default()
            });
        summary.absorb(&receipt);
        if guard.recent.len() >= MAX_RECENT_RECEIPTS {
            guard.recent.pop_front();
            guard.evicted_any = true;
        }
        guard.recent.push_back(receipt);
    }

    pub fn summarize(
        &self,
        tenant_filter: Option<&str>,
        from_secs: Option<u64>,
        to_secs: Option<u64>,
    ) -> Vec<TenantUsageSummary> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if from_secs.is_none() && to_secs.is_none() {
            return guard
                .totals
                .values()
                .filter(|s| tenant_filter.is_none_or(|t| s.tenant_id == t))
                .cloned()
                .collect();
        }

        let oldest_in_mem = guard.recent.front().map(|r| r.timestamp_secs);
        let need_disk_scan = match (oldest_in_mem, from_secs, to_secs) {
            (None, _, _) => true,
            (Some(o), Some(f), _) if f < o || (guard.evicted_any && f <= o) => true,
            (Some(o), _, Some(to)) if to < o => true,
            (_, None, Some(_)) if guard.evicted_any => true,
            _ => false,
        };

        let mut map: BTreeMap<String, TenantUsageSummary> = BTreeMap::new();
        if need_disk_scan {
            let rotated = self.file_path.with_extension("jsonl.old");
            if rotated.exists() {
                scan_receipt_file(&rotated, tenant_filter, from_secs, to_secs, &mut map);
            }
            scan_receipt_file(&self.file_path, tenant_filter, from_secs, to_secs, &mut map);
            return map.into_values().collect();
        }

        for r in &guard.recent {
            if let Some(t) = tenant_filter
                && r.tenant_id != t
            {
                continue;
            }
            if let Some(f) = from_secs
                && r.timestamp_secs < f
            {
                continue;
            }
            if let Some(to) = to_secs
                && r.timestamp_secs > to
            {
                continue;
            }
            let entry = map
                .entry(r.tenant_id.clone())
                .or_insert_with(|| TenantUsageSummary {
                    tenant_id: r.tenant_id.clone(),
                    ..Default::default()
                });
            entry.absorb(r);
        }
        map.into_values().collect()
    }

    pub fn recent_receipts(
        &self,
        tenant_filter: Option<&str>,
        limit: usize,
    ) -> Vec<ExecutionReceipt> {
        let cap = limit.clamp(1, MAX_RECENT_RECEIPTS);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .recent
            .iter()
            .rev()
            .filter(|r| tenant_filter.is_none_or(|t| r.tenant_id == t))
            .take(cap)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metering_store_persists_and_summarizes() {
        let path = std::env::temp_dir().join(format!(
            "aether_metering_test_{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        let store = MeteringStore::open(path.clone());
        let (cpu_ms, mem_s) = ExecutionReceipt::compute_billed(2000, 1.5, 512);
        assert_eq!(cpu_ms, 3000);
        assert_eq!(mem_s, 1024);
        store.record(ExecutionReceipt {
            receipt_id: "r1".to_string(),
            timestamp_secs: 1000,
            tenant_id: "acme".to_string(),
            actor: "user:alice".to_string(),
            kind: "task_run".to_string(),
            task_id: "t1".to_string(),
            job_id: None,
            schedule_id: None,
            template: Some("python".to_string()),
            image: "python:3.12-slim".to_string(),
            isolation: "gvisor".to_string(),
            network_mode: "none".to_string(),
            allowed_domains: Vec::new(),
            duration_ms: 2000,
            cpu_limit: 1.5,
            memory_mb_limit: 512,
            cpu_ms_billed: cpu_ms,
            memory_mb_seconds_billed: mem_s,
            exit_code: 0,
            exit_status: "succeeded".to_string(),
            exit_reason: None,
            workspace_bytes: 128,
        });

        let reloaded = MeteringStore::open(path.clone());
        let sum = reloaded.summarize(Some("acme"), None, None);
        assert_eq!(sum.len(), 1);
        assert_eq!(sum[0].total_runs, 1);
        assert_eq!(sum[0].succeeded_runs, 1);
        assert_eq!(sum[0].total_cpu_ms_billed, 3000);
        assert_eq!(reloaded.recent_receipts(Some("acme"), 10).len(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn metering_summarize_scans_disk_for_ranges_older_than_in_memory_window() {
        let path = std::env::temp_dir().join(format!(
            "aether_metering_disk_scan_{}.jsonl",
            std::process::id()
        ));
        let rotated = path.with_extension("jsonl.old");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&rotated);

        let make_receipt = |id: usize, ts: u64| ExecutionReceipt {
            receipt_id: format!("r{id}"),
            timestamp_secs: ts,
            tenant_id: "acme".to_string(),
            actor: "user:alice".to_string(),
            kind: "task_run".to_string(),
            task_id: format!("t{id}"),
            job_id: None,
            schedule_id: None,
            template: None,
            image: "alpine:3.21".to_string(),
            isolation: "gvisor".to_string(),
            network_mode: "none".to_string(),
            allowed_domains: Vec::new(),
            duration_ms: 1000,
            cpu_limit: 1.0,
            memory_mb_limit: 256,
            cpu_ms_billed: 1000,
            memory_mb_seconds_billed: 256,
            exit_code: 0,
            exit_status: "succeeded".to_string(),
            exit_reason: None,
            workspace_bytes: 0,
        };

        // Write 5 very old receipts into rotated .jsonl.old
        {
            let mut old_f = open_receipts_append(&rotated).unwrap();
            for i in 0..5 {
                let r = make_receipt(i, 100 + i as u64);
                writeln!(
                    old_f,
                    "{}",
                    webergency_stack_core::codec::json::to_string(&r)
                )
                .unwrap();
            }
        }
        // Write > MAX_RECENT_RECEIPTS receipts into main file so early ones are evicted from RAM
        {
            let mut f = open_receipts_append(&path).unwrap();
            for i in 0..(MAX_RECENT_RECEIPTS + 15) {
                let r = make_receipt(100 + i, 1000 + i as u64);
                writeln!(
                    f,
                    "{}",
                    webergency_stack_core::codec::json::to_string(&r)
                )
                .unwrap();
            }
        }

        let store = MeteringStore::open(path.clone());
        // Query early window covering rotated .jsonl.old only
        let old_sum = store.summarize(Some("acme"), Some(100), Some(104));
        assert_eq!(old_sum.len(), 1);
        assert_eq!(old_sum[0].total_runs, 5);

        // Query evicted window from start of main file
        let evicted_sum = store.summarize(Some("acme"), Some(1000), Some(1009));
        assert_eq!(evicted_sum.len(), 1);
        assert_eq!(evicted_sum[0].total_runs, 10);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&rotated);
    }
}
