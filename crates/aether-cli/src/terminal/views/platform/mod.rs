pub mod screen;

use crate::terminal::ClickAction;
use aether_common::system::TaskSessionInfo;
use webergency_stack_core::cli::tui::{ConfirmModalSpec, UiNode};
use webergency_stack_core::codec::ConfigValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformTab {
    Runtimes,
    Tasks,
    Jobs,
    Schedules,
    Usage,
}

impl PlatformTab {
    pub const ALL: [PlatformTab; 5] = [
        PlatformTab::Runtimes,
        PlatformTab::Tasks,
        PlatformTab::Jobs,
        PlatformTab::Schedules,
        PlatformTab::Usage,
    ];

    pub fn index(self) -> usize {
        match self {
            PlatformTab::Runtimes => 0,
            PlatformTab::Tasks => 1,
            PlatformTab::Jobs => 2,
            PlatformTab::Schedules => 3,
            PlatformTab::Usage => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            PlatformTab::Runtimes => "Runtimes",
            PlatformTab::Tasks => "Tasks",
            PlatformTab::Jobs => "Jobs",
            PlatformTab::Schedules => "Schedules",
            PlatformTab::Usage => "Usage",
        }
    }

    pub fn next(self) -> Self {
        let idx = (self.index() + 1) % Self::ALL.len();
        Self::ALL[idx]
    }

    pub fn prev(self) -> Self {
        let idx = (self.index() + Self::ALL.len() - 1) % Self::ALL.len();
        Self::ALL[idx]
    }

    #[cfg(test)]
    pub fn from_digit(ch: char) -> Option<Self> {
        match ch {
            '1' => Some(PlatformTab::Runtimes),
            '2' => Some(PlatformTab::Tasks),
            '3' => Some(PlatformTab::Jobs),
            '4' => Some(PlatformTab::Schedules),
            '5' => Some(PlatformTab::Usage),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformConfirm {
    InstallRuntime { isolation: String },
    RunGc,
    StopTask { task_id: String },
    DeleteJob { job_id: String },
    DeleteSchedule { schedule_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformConfirmDialog {
    pub kind: PlatformConfirm,
    pub yes_selected: bool,
}

impl PlatformConfirmDialog {
    pub fn new(kind: PlatformConfirm, yes_selected: bool) -> Self {
        Self { kind, yes_selected }
    }

    pub fn build_modal_node(&self) -> UiNode<ClickAction> {
        let spec = match &self.kind {
            PlatformConfirm::InstallRuntime { isolation } => ConfirmModalSpec {
                min_width: 56,
                title: " INSTALL ISOLATION RUNTIME ".to_string(),
                target_name: format!("Runtime: {}", truncate_chars(isolation, 40)),
                prompt: "Download/install and register this runtime on the daemon host?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            PlatformConfirm::RunGc => ConfirmModalSpec {
                min_width: 58,
                title: " RUN PLATFORM GARBAGE COLLECTION ".to_string(),
                target_name: "Static temps, stale containers, netns, nft & orphan job logs"
                    .to_string(),
                prompt: "Delete reclaimed artifacts now? (Use 'g' for dry-run)".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            PlatformConfirm::StopTask { task_id } => ConfirmModalSpec {
                min_width: 54,
                title: " STOP TASK SESSION ".to_string(),
                target_name: format!("Task: {}", truncate_chars(task_id, 42)),
                prompt: "Destroy this active sandbox task session?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            PlatformConfirm::DeleteJob { job_id } => ConfirmModalSpec {
                min_width: 54,
                title: " DELETE JOB ".to_string(),
                target_name: format!("Job: {}", truncate_chars(job_id, 42)),
                prompt: "Delete this job record and its log files?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            PlatformConfirm::DeleteSchedule { schedule_id } => ConfirmModalSpec {
                min_width: 54,
                title: " DELETE SCHEDULE ".to_string(),
                target_name: format!("Schedule: {}", truncate_chars(schedule_id, 38)),
                prompt: "Permanently delete this cron schedule?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
        };
        UiNode::ConfirmModal(spec)
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeRow {
    pub isolation: String,
    pub installed: bool,
    pub binary_path: Option<String>,
    pub registered_in_conf: bool,
    pub kvm_available: bool,
    pub auto_install_supported: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DoctorCheckRow {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DoctorReportView {
    pub overall: String,
    pub host_os: String,
    pub arch: String,
    pub source: String,
    pub checks: Vec<DoctorCheckRow>,
}

#[derive(Debug, Clone)]
pub struct GcReportView {
    pub dry_run: bool,
    pub static_temp_dirs: usize,
    pub containers: usize,
    pub netns: usize,
    pub nft_tables: usize,
    pub job_log_files: usize,
    pub freed_bytes: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct JobRow {
    pub id: String,
    pub tenant_id: String,
    pub status: String,
    pub attempts: u64,
    pub max_retries: u64,
    pub priority: i64,
    pub image: String,
    pub last_error: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_status: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScheduleRow {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    pub cron: String,
    pub timezone: String,
    pub paused: bool,
    pub next_run_at_secs: Option<u64>,
    pub run_count: u64,
    pub overlap_policy: String,
    pub last_job_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct QuotaSummaryView {
    pub tenant_id: String,
    pub active_runs: u64,
    pub max_concurrent_runs: u64,
    pub active_sessions: u64,
    pub max_sessions: u64,
    pub reserved_cpu: f64,
    pub max_total_cpu: f64,
    pub reserved_memory_mb: u64,
    pub max_total_memory_mb: u64,
    pub runs_last_minute: u64,
    pub runs_per_minute_limit: u64,
}

#[derive(Debug, Clone)]
pub struct UsageSummaryRow {
    pub tenant_id: String,
    pub total_runs: u64,
    pub succeeded_runs: u64,
    pub failed_runs: u64,
    pub oom_killed_runs: u64,
    pub total_cpu_ms_billed: u64,
    pub total_workspace_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ReceiptRow {
    pub tenant_id: String,
    pub kind: String,
    pub image: String,
    pub duration_ms: u64,
    pub exit_status: String,
}

#[derive(Debug, Clone)]
pub enum PlatformDataPayload {
    Runtimes(Vec<RuntimeRow>),
    Doctor(DoctorReportView),
    Gc(GcReportView),
    Tasks(Vec<TaskSessionInfo>),
    Jobs(Vec<JobRow>),
    Schedules(Vec<ScheduleRow>),
    Usage {
        quota: Option<QuotaSummaryView>,
        summaries: Vec<UsageSummaryRow>,
        receipts: Vec<ReceiptRow>,
    },
}

pub struct PlatformState {
    pub active_tab: PlatformTab,
    pub loading: bool,
    pub last_error: Option<String>,
    pub runtimes: Vec<RuntimeRow>,
    pub selected_runtime_index: usize,
    pub scroll_runtime_offset: usize,
    pub doctor_report: Option<DoctorReportView>,
    pub gc_report: Option<GcReportView>,
    pub tasks: Vec<TaskSessionInfo>,
    pub selected_task_index: usize,
    pub scroll_task_offset: usize,
    pub jobs: Vec<JobRow>,
    pub selected_job_index: usize,
    pub scroll_job_offset: usize,
    pub schedules: Vec<ScheduleRow>,
    pub selected_schedule_index: usize,
    pub scroll_schedule_offset: usize,
    pub usage_quota: Option<QuotaSummaryView>,
    pub usage_summaries: Vec<UsageSummaryRow>,
    pub receipts: Vec<ReceiptRow>,
    pub selected_receipt_index: usize,
    pub scroll_receipt_offset: usize,
    pub pending_confirm: Option<PlatformConfirmDialog>,
}

impl Default for PlatformState {
    fn default() -> Self {
        Self {
            active_tab: PlatformTab::Runtimes,
            loading: false,
            last_error: None,
            runtimes: Vec::new(),
            selected_runtime_index: 0,
            scroll_runtime_offset: 0,
            doctor_report: None,
            gc_report: None,
            tasks: Vec::new(),
            selected_task_index: 0,
            scroll_task_offset: 0,
            jobs: Vec::new(),
            selected_job_index: 0,
            scroll_job_offset: 0,
            schedules: Vec::new(),
            selected_schedule_index: 0,
            scroll_schedule_offset: 0,
            usage_quota: None,
            usage_summaries: Vec::new(),
            receipts: Vec::new(),
            selected_receipt_index: 0,
            scroll_receipt_offset: 0,
            pending_confirm: None,
        }
    }
}

impl PlatformState {
    pub fn clamp_selections(&mut self) {
        self.selected_runtime_index = clamp_index(self.selected_runtime_index, self.runtimes.len());
        self.selected_task_index = clamp_index(self.selected_task_index, self.tasks.len());
        self.selected_job_index = clamp_index(self.selected_job_index, self.jobs.len());
        self.selected_schedule_index =
            clamp_index(self.selected_schedule_index, self.schedules.len());
        self.selected_receipt_index = clamp_index(self.selected_receipt_index, self.receipts.len());
    }

    pub fn navigate_up(&mut self, step: usize) {
        match self.active_tab {
            PlatformTab::Runtimes => {
                self.selected_runtime_index = self.selected_runtime_index.saturating_sub(step);
            }
            PlatformTab::Tasks => {
                self.selected_task_index = self.selected_task_index.saturating_sub(step);
            }
            PlatformTab::Jobs => {
                self.selected_job_index = self.selected_job_index.saturating_sub(step);
            }
            PlatformTab::Schedules => {
                self.selected_schedule_index = self.selected_schedule_index.saturating_sub(step);
            }
            PlatformTab::Usage => {
                self.selected_receipt_index = self.selected_receipt_index.saturating_sub(step);
            }
        }
    }

    pub fn navigate_down(&mut self, step: usize) {
        match self.active_tab {
            PlatformTab::Runtimes => {
                let max = self.runtimes.len().saturating_sub(1);
                self.selected_runtime_index = self.selected_runtime_index.saturating_add(step).min(max);
            }
            PlatformTab::Tasks => {
                let max = self.tasks.len().saturating_sub(1);
                self.selected_task_index = self.selected_task_index.saturating_add(step).min(max);
            }
            PlatformTab::Jobs => {
                let max = self.jobs.len().saturating_sub(1);
                self.selected_job_index = self.selected_job_index.saturating_add(step).min(max);
            }
            PlatformTab::Schedules => {
                let max = self.schedules.len().saturating_sub(1);
                self.selected_schedule_index = self.selected_schedule_index.saturating_add(step).min(max);
            }
            PlatformTab::Usage => {
                let max = self.receipts.len().saturating_sub(1);
                self.selected_receipt_index = self.selected_receipt_index.saturating_add(step).min(max);
            }
        }
    }

    pub fn select_row(&mut self, idx: usize) {
        match self.active_tab {
            PlatformTab::Runtimes => {
                self.selected_runtime_index = clamp_index(idx, self.runtimes.len());
            }
            PlatformTab::Tasks => {
                self.selected_task_index = clamp_index(idx, self.tasks.len());
            }
            PlatformTab::Jobs => {
                self.selected_job_index = clamp_index(idx, self.jobs.len());
            }
            PlatformTab::Schedules => {
                self.selected_schedule_index = clamp_index(idx, self.schedules.len());
            }
            PlatformTab::Usage => {
                self.selected_receipt_index = clamp_index(idx, self.receipts.len());
            }
        }
    }

    pub fn apply_payload(&mut self, payload: PlatformDataPayload) {
        self.loading = false;
        self.last_error = None;
        match payload {
            PlatformDataPayload::Runtimes(rows) => {
                self.runtimes = rows;
            }
            PlatformDataPayload::Doctor(report) => {
                self.doctor_report = Some(report);
            }
            PlatformDataPayload::Gc(report) => {
                self.gc_report = Some(report);
            }
            PlatformDataPayload::Tasks(rows) => {
                self.tasks = rows;
            }
            PlatformDataPayload::Jobs(rows) => {
                self.jobs = rows;
            }
            PlatformDataPayload::Schedules(rows) => {
                self.schedules = rows;
            }
            PlatformDataPayload::Usage {
                quota,
                summaries,
                receipts,
            } => {
                self.usage_quota = quota;
                self.usage_summaries = summaries;
                self.receipts = receipts;
            }
        }
        self.clamp_selections();
    }
}

pub fn clamp_index(idx: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        idx.min(len - 1)
    }
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

pub fn pad_chars(s: &str, width: usize) -> String {
    let truncated = truncate_chars(s, width);
    let len = truncated.chars().count();
    if len >= width {
        truncated
    } else {
        format!("{}{}", truncated, " ".repeat(width - len))
    }
}

pub fn parse_runtimes_json(val: &ConfigValue) -> Vec<RuntimeRow> {
    let Some(arr) = val.get("runtimes").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .map(|item| RuntimeRow {
            isolation: item
                .get("isolation")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string(),
            installed: item
                .get("installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            binary_path: item
                .get("binaryPath")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            registered_in_conf: item
                .get("registeredInConf")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            kvm_available: item
                .get("kvmAvailable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            auto_install_supported: item
                .get("autoInstallSupported")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            notes: item
                .get("notes")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        })
        .collect()
}

pub fn parse_doctor_json(val: &ConfigValue, source: &str) -> DoctorReportView {
    let checks = val
        .get("checks")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|item| DoctorCheckRow {
                    name: item
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                    status: item
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                    detail: item
                        .get("detail")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    remediation: item
                        .get("remediation")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string()),
                })
                .collect()
        })
        .unwrap_or_default();

    DoctorReportView {
        overall: val
            .get("overall")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string(),
        host_os: val
            .get("hostOs")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        arch: val
            .get("arch")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        source: source.to_string(),
        checks,
    }
}

pub fn parse_gc_json(val: &ConfigValue) -> GcReportView {
    let arr_len = |key: &str| {
        val.get(key)
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0)
    };
    let errors = val
        .get("errors")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    GcReportView {
        dry_run: val
            .get("dryRun")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        static_temp_dirs: arr_len("removedStaticTempDirs"),
        containers: arr_len("removedContainers"),
        netns: arr_len("removedNetns"),
        nft_tables: arr_len("removedNftTables"),
        job_log_files: arr_len("removedJobLogFiles"),
        freed_bytes: val
            .get("freedBytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        errors,
    }
}

pub fn parse_jobs_json(val: &ConfigValue) -> Vec<JobRow> {
    let Some(arr) = val.get("jobs").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .map(|item| JobRow {
            id: item
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            tenant_id: item
                .get("tenantId")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string(),
            status: item
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string(),
            attempts: item.get("attempts").and_then(|v| v.as_u64()).unwrap_or(0),
            max_retries: item
                .get("maxRetries")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            priority: item.get("priority").and_then(|v| v.as_i64()).unwrap_or(0),
            image: item
                .get("request")
                .and_then(|r| r.get("image"))
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_string(),
            last_error: item
                .get("lastError")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            webhook_url: item
                .get("webhookUrl")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            webhook_status: item
                .get("webhookStatus")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
        })
        .collect()
}

pub fn parse_schedules_json(val: &ConfigValue) -> Vec<ScheduleRow> {
    let Some(arr) = val.get("schedules").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .map(|item| ScheduleRow {
            id: item
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            name: item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            tenant_id: item
                .get("tenantId")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string(),
            cron: item
                .get("cron")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            timezone: item
                .get("timezone")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("UTC")
                .to_string(),
            paused: item
                .get("paused")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            next_run_at_secs: item.get("nextRunAtSecs").and_then(|v| v.as_u64()),
            run_count: item.get("runCount").and_then(|v| v.as_u64()).unwrap_or(0),
            overlap_policy: item
                .get("overlapPolicy")
                .and_then(|v| v.as_str())
                .unwrap_or("skip")
                .to_string(),
            last_job_id: item
                .get("lastJobId")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
        })
        .collect()
}

pub fn parse_usage_json(val: &ConfigValue) -> (Option<QuotaSummaryView>, Vec<UsageSummaryRow>) {
    let quota = val.get("quota").map(|q| QuotaSummaryView {
        tenant_id: q
            .get("tenantId")
            .and_then(|v| v.as_str())
            .unwrap_or("*")
            .to_string(),
        active_runs: q.get("activeRuns").and_then(|v| v.as_u64()).unwrap_or(0),
        max_concurrent_runs: q
            .get("maxConcurrentRuns")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        active_sessions: q
            .get("activeSessions")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        max_sessions: q.get("maxSessions").and_then(|v| v.as_u64()).unwrap_or(0),
        reserved_cpu: q
            .get("reservedCpu")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0),
        max_total_cpu: q
            .get("maxTotalCpu")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0),
        reserved_memory_mb: q
            .get("reservedMemoryMb")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        max_total_memory_mb: q
            .get("maxTotalMemoryMb")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        runs_last_minute: q
            .get("runsLastMinute")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        runs_per_minute_limit: q
            .get("runsPerMinuteLimit")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    });

    let summaries = val
        .get("summaries")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|s| UsageSummaryRow {
                    tenant_id: s
                        .get("tenantId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("default")
                        .to_string(),
                    total_runs: s.get("totalRuns").and_then(|v| v.as_u64()).unwrap_or(0),
                    succeeded_runs: s.get("succeededRuns").and_then(|v| v.as_u64()).unwrap_or(0),
                    failed_runs: s.get("failedRuns").and_then(|v| v.as_u64()).unwrap_or(0),
                    oom_killed_runs: s.get("oomKilledRuns").and_then(|v| v.as_u64()).unwrap_or(0),
                    total_cpu_ms_billed: s
                        .get("totalCpuMsBilled")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    total_workspace_bytes: s
                        .get("totalWorkspaceBytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();

    (quota, summaries)
}

pub fn parse_receipts_json(val: &ConfigValue) -> Vec<ReceiptRow> {
    let Some(arr) = val.get("receipts").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .map(|r| ReceiptRow {
            tenant_id: r
                .get("tenantId")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string(),
            kind: r
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            image: r
                .get("image")
                .and_then(|v| v.as_str())
                .unwrap_or("-")
                .to_string(),
            duration_ms: r.get("durationMs").and_then(|v| v.as_u64()).unwrap_or(0),
            exit_status: r
                .get("exitStatus")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_tab_navigation_wraps_and_maps_digits() {
        let mut tab = PlatformTab::Runtimes;
        assert_eq!(tab.prev(), PlatformTab::Usage);
        tab = tab.next();
        assert_eq!(tab, PlatformTab::Tasks);
        tab = tab.next().next().next();
        assert_eq!(tab, PlatformTab::Usage);
        assert_eq!(tab.next(), PlatformTab::Runtimes);

        assert_eq!(PlatformTab::from_digit('1'), Some(PlatformTab::Runtimes));
        assert_eq!(PlatformTab::from_digit('2'), Some(PlatformTab::Tasks));
        assert_eq!(PlatformTab::from_digit('3'), Some(PlatformTab::Jobs));
        assert_eq!(PlatformTab::from_digit('4'), Some(PlatformTab::Schedules));
        assert_eq!(PlatformTab::from_digit('5'), Some(PlatformTab::Usage));
        assert_eq!(PlatformTab::from_digit('6'), None);
        assert_eq!(PlatformTab::from_digit('0'), None);
    }

    #[test]
    fn platform_truncate_and_pad_handle_utf8_and_narrow_widths() {
        let utf8 = "🚀🔥✨éàü日本語テスト文字列";
        for w in [0, 1, 2, 3, 4, 5, 8, 12, 50] {
            let t = truncate_chars(utf8, w);
            assert!(t.chars().count() <= w);
            let p = pad_chars(utf8, w);
            assert_eq!(p.chars().count(), w);
        }
        assert_eq!(truncate_chars("abcdef", 0), "");
        assert_eq!(truncate_chars("abcdef", 2), "ab");
        assert_eq!(truncate_chars("abcdef", 3), "abc");
        assert_eq!(truncate_chars("abcdef", 5), "ab...");
        assert_eq!(truncate_chars("abc", 5), "abc");
        assert_eq!(pad_chars("hi", 5), "hi   ");
    }

    #[test]
    fn platform_state_empty_navigation_never_panics() {
        let mut state = PlatformState::default();
        for tab in PlatformTab::ALL {
            state.active_tab = tab;
            state.navigate_down(10);
            state.navigate_up(10);
            state.select_row(999);
            state.clamp_selections();
        }
        assert_eq!(state.selected_runtime_index, 0);
        assert_eq!(state.selected_task_index, 0);
        assert_eq!(state.selected_job_index, 0);
        assert_eq!(state.selected_schedule_index, 0);
        assert_eq!(state.selected_receipt_index, 0);
    }
}
