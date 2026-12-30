use crate::client::DaemonClient;
use crate::types;
use std::time::Instant;
use webergency_stack_core::cli::tui::{
    Activity, ActivityStep, CommandPalette, PaletteItem, TreeNode, TreeView, terminal,
};

pub mod actions;
pub mod confirm;
pub mod drawing;
pub mod forms;
pub mod header_stats;
pub mod input;
pub mod render;
pub mod table;
pub mod views;

use forms::ActiveForm;

#[derive(Clone, Debug, PartialEq)]
pub enum ClickAction {
    SelectView(ViewMode),
    SelectInstanceTab(InstanceTab),
    SortProcesses(SortBy),
    SortServices(ServiceSort),
    SelectProcessRow(usize),
    SelectInstanceRow(usize),
    SelectServiceRow(usize),
    ClickFormField(usize, usize),
    SelectRegistryRow(usize),
    EditRegistryRow(usize),
    SelectOrgRow(usize),
    EditOrgRow(usize),
    ClickAddRegistry,
    ClickAddOrg,
    SelectDropdownOption(usize),
    ContextMenuOption(usize),
    FormSubmitActive,
    FormCancelActive,
    ConfirmChoice(bool),
    TriggerKey(char),
    SelectCertificateRow(usize),
    SelectPlatformTab(views::platform::PlatformTab),
    SelectPlatformRow(usize),
    CloseHelp,
}

pub type TouchRegion = webergency_stack_core::cli::tui::TouchRegion<ClickAction>;
pub use webergency_stack_core::cli::tui::MenuColor;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ViewMode {
    Processes,
    Instances,
    Services,
    OS,
    Settings,
    Certificates,
    Platform,
    LogInspect,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SettingsFocus {
    RegistriesList,
    RegistriesAdd,
    OrganizationsList,
    OrganizationsAdd,
}

pub struct ContextMenuOption {
    pub label: String,
    pub color: MenuColor,
    pub callback: Box<dyn Fn(&mut TerminalManager) + Send + Sync + 'static>,
}

pub struct ContextMenu {
    pub x: usize,
    pub y: usize,
    pub options: Vec<ContextMenuOption>,
    pub selected_idx: usize,
}

impl ContextMenu {
    pub fn to_core_menu(&self) -> webergency_stack_core::cli::tui::ContextMenu<usize> {
        let mut core_menu = webergency_stack_core::cli::tui::ContextMenu::new(
            self.x,
            self.y,
            self.options
                .iter()
                .enumerate()
                .map(
                    |(idx, o)| webergency_stack_core::cli::tui::ContextMenuOption {
                        label: o.label.clone(),
                        color: o.color,
                        action: idx,
                    },
                )
                .collect(),
        );
        core_menu.selected_idx = self.selected_idx;
        core_menu
    }

    pub fn max_label_len(&self) -> usize {
        self.options
            .iter()
            .map(|o| o.label.len())
            .max()
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ServiceFilter {
    All,
    Active,
    Inactive,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ServiceSort {
    Name,
    Uptime,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InstanceAction {
    Stop,
    Restart,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InstanceTab {
    Details,
    Networking,
    InstanceLog,
    AetherLog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogInspectSource {
    Instance,
    Aether,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SortBy {
    Pid,
    Cpu,
    Mem,
    Rss,
    Command,
}

#[derive(Debug, Clone)]
pub struct CertbotPromptState {
    pub instance_id: String,
    pub image: String,
    pub command: Vec<String>,
    pub domains: Vec<String>,
    pub current_domain_idx: usize,
    pub approvals: std::collections::HashMap<String, bool>,
}

#[allow(dead_code)]
pub enum TaskResult {
    ActivityStatus {
        id: String,
        status: String,
    },
    ActivityProgress {
        id: String,
        percent: u8,
        status: String,
    },
    ActivitySuccess {
        id: String,
        message: String,
        result_id: Option<String>,
    },
    ActivityFailed {
        id: String,
        message: String,
    },
    CertCheckRequired {
        id: String,
        name: String,
        image: String,
        command: Vec<String>,
        missing_domains: Vec<String>,
    },
    DaemonEvent(types::DaemonEvent),
    StateSnapshot(Box<types::StateResponse>),
    StateSnapshotError,
    PackageVersionsForCreate {
        package: String,
        versions: Vec<String>,
    },
    PackageVersionsForUpdate {
        instance_id: String,
        versions: Vec<String>,
    },
    InstanceLogsLoaded {
        title: String,
        source: LogInspectSource,
        result: Result<Vec<String>, String>,
    },
    OpenTextEditor(crate::editor::TextEditor),
    OpenCapabilitiesEditor(crate::capabilities::CapabilitiesEditor),
    OpenPortVariablesForm(forms::PortVariablesForm),
    UpdatePreviewLoaded {
        instance_id: String,
        target_version: String,
        preview: aether_common::system::MigrationPreview,
    },
    UpdatePreviewFailed {
        instance_id: String,
        error: String,
    },
    EnvEditorLoaded {
        instance_id: String,
        raw_env: String,
        raw_example: String,
    },
    PortEditorLoaded {
        instance_id: String,
        active_ports: std::collections::HashMap<String, String>,
        exposed_ports: std::collections::HashMap<String, String>,
    },
    QuickActionComplete {
        status_msg: String,
        duration_ms: u64,
        refresh: bool,
    },
    RuntimeSwitched {
        runtime: String,
    },
    PlatformDataLoaded(views::platform::PlatformDataPayload),
    PlatformLoadError(String),
}

pub struct TerminalManager {
    pub(crate) processes: Vec<types::ProcessInfo>,
    pub(crate) filtered_processes: Vec<types::ProcessInfo>,
    pub(crate) selected_connections: Vec<types::ConnectionInfo>,
    pub(crate) selected_index: usize,
    pub(crate) scroll_offset: usize,
    pub(crate) sort_by: SortBy,
    pub(crate) sort_desc: bool,
    pub(crate) filter_query: String,
    pub(crate) is_filter_mode: bool,
    pub(crate) view_mode: ViewMode,
    pub(crate) instances: Vec<types::InstanceInfo>,
    pub(crate) selected_instance_index: usize,
    pub(crate) scroll_instance_offset: usize,
    pub(crate) services: Vec<types::ServiceInfo>,
    pub(crate) selected_service_index: usize,
    pub(crate) scroll_service_offset: usize,
    pub(crate) instance_log_lines: Vec<String>,
    pub(crate) aether_log_lines: Vec<String>,
    pub(crate) selected_instance_tab: InstanceTab,
    pub(crate) log_inspect_source: LogInspectSource,
    pub(crate) hostname: String,
    pub(crate) os_name: String,
    pub(crate) os_version: String,
    pub(crate) instance_history: Vec<types::UsageSample>,
    pub(crate) instance_network_history: Vec<String>,
    pub(crate) cpu_percentages: Vec<f64>,
    pub(crate) memory_stats: Option<types::MemoryStats>,
    pub(crate) load_average: Vec<f64>,
    pub(crate) started_at: Option<String>,
    pub(crate) uptime: Option<u64>,
    pub(crate) disks: Vec<types::DiskInfo>,
    pub(crate) filtered_services: Vec<types::ServiceInfo>,
    pub(crate) service_filter: ServiceFilter,
    pub(crate) service_sort: ServiceSort,
    pub(crate) service_sort_desc: bool,
    pub(crate) has_podman: bool,
    pub(crate) has_docker: bool,
    pub(crate) configured_runtime: String,
    pub(crate) api_bind: String,
    pub(crate) instances_path: String,
    pub(crate) cpu_limit: Option<f64>,
    pub(crate) memory_limit: Option<String>,
    pub(crate) active_form: Option<ActiveForm>,
    pub(crate) active_confirm: Option<confirm::ConfirmDialog>,
    pub(crate) toast: Option<webergency_stack_core::cli::tui::ToastMessage>,
    pub(crate) last_backend_poll: Instant,
    pub(crate) terminal_width: u16,
    pub(crate) terminal_height: u16,
    pub(crate) diff_engine: webergency_stack_core::cli::tui::ScreenDiffEngine,

    pub(crate) npm_registries: std::collections::HashMap<String, types::NpmRegistryConfig>,
    pub(crate) npm_organizations: std::collections::HashMap<String, String>,
    pub(crate) selected_registry_index: usize,
    pub(crate) scroll_registry_offset: usize,
    pub(crate) selected_org_index: usize,
    pub(crate) scroll_org_offset: usize,

    pub(crate) activities: Vec<Activity>,
    pub(crate) settings_focus: SettingsFocus,
    pub(crate) touch_regions: Vec<TouchRegion>,
    pub(crate) last_click_time: Option<Instant>,
    pub(crate) last_click_pos: Option<(usize, usize)>,
    pub(crate) context_menu: Option<ContextMenu>,
    pub(crate) packages: Vec<types::PackageInfo>,
    pub(crate) client: DaemonClient,
    pub(crate) task_tx: std::sync::mpsc::Sender<TaskResult>,
    pub(crate) task_rx: std::sync::mpsc::Receiver<TaskResult>,
    pub(crate) event_thread_stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(crate) event_thread_handle: Option<std::thread::JoinHandle<()>>,
    pub(crate) editor_state: Option<crate::editor::TextEditor>,
    pub(crate) capabilities_state: Option<crate::capabilities::CapabilitiesEditor>,
    pub(crate) certificates: Vec<types::CertificateInfo>,
    pub(crate) selected_certificate_index: usize,
    pub(crate) scroll_certificate_offset: usize,

    pub(crate) log_viewer: webergency_stack_core::cli::tui::LogViewer,
    pub(crate) show_help: bool,
    pub(crate) command_palette: Option<CommandPalette<ClickAction>>,
    pub(crate) process_tree_mode: bool,
    pub(crate) process_tree_prefixes: std::collections::HashMap<u32, String>,
    pub(crate) process_tree_collapsed: std::collections::HashSet<u32>,
    pub(crate) right_pane_scroll: usize,
    pub(crate) state_fetch_in_flight: bool,
    pub(crate) platform: views::platform::PlatformState,
}

impl TerminalManager {
    pub fn new() -> Self {
        let (task_tx, task_rx) = std::sync::mpsc::channel();
        TerminalManager {
            client: DaemonClient::new(),
            task_tx,
            task_rx,
            event_thread_stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            event_thread_handle: None,
            editor_state: None,
            capabilities_state: None,
            processes: Vec::new(),
            filtered_processes: Vec::new(),
            selected_connections: Vec::new(),
            selected_index: 0,
            scroll_offset: 0,
            sort_by: SortBy::Cpu,
            sort_desc: true,
            filter_query: String::new(),
            is_filter_mode: false,
            view_mode: ViewMode::Instances,
            instances: Vec::new(),
            selected_instance_index: 0,
            scroll_instance_offset: 0,
            services: Vec::new(),
            selected_service_index: 0,
            scroll_service_offset: 0,
            instance_log_lines: Vec::new(),
            aether_log_lines: Vec::new(),
            selected_instance_tab: InstanceTab::Details,
            log_inspect_source: LogInspectSource::Instance,
            hostname: String::new(),
            os_name: String::new(),
            os_version: String::new(),
            instance_history: Vec::new(),
            instance_network_history: Vec::new(),
            cpu_percentages: Vec::new(),
            memory_stats: None,
            load_average: Vec::new(),
            certificates: Vec::new(),
            selected_certificate_index: 0,
            scroll_certificate_offset: 0,
            started_at: None,
            uptime: None,
            disks: Vec::new(),
            filtered_services: Vec::new(),
            service_filter: ServiceFilter::All,
            service_sort: ServiceSort::Name,
            service_sort_desc: false,
            has_podman: true,
            has_docker: false,
            configured_runtime: "podman".to_string(),
            api_bind: "127.0.0.1:8585".to_string(),
            instances_path: "/var/lib/aether/instances".to_string(),
            cpu_limit: None,
            memory_limit: None,
            active_form: None,
            active_confirm: None,
            toast: None,
            last_backend_poll: Instant::now(),
            terminal_width: 80,
            terminal_height: 24,
            diff_engine: webergency_stack_core::cli::tui::ScreenDiffEngine::default(),
            npm_registries: std::collections::HashMap::new(),
            npm_organizations: std::collections::HashMap::new(),
            selected_registry_index: 0,
            scroll_registry_offset: 0,
            log_viewer: webergency_stack_core::cli::tui::LogViewer::default(),
            selected_org_index: 0,
            scroll_org_offset: 0,

            activities: Vec::new(),
            settings_focus: SettingsFocus::RegistriesAdd,
            touch_regions: Vec::new(),
            last_click_time: None,
            last_click_pos: None,
            context_menu: None,
            packages: Vec::new(),
            show_help: false,
            command_palette: None,
            process_tree_mode: false,
            process_tree_prefixes: std::collections::HashMap::new(),
            process_tree_collapsed: std::collections::HashSet::new(),
            right_pane_scroll: 0,
            state_fetch_in_flight: false,
            platform: views::platform::PlatformState::default(),
        }
    }

    pub(crate) fn open_confirm(&mut self, kind: confirm::ConfirmKind, yes_selected: bool) {
        self.active_confirm = Some(confirm::ConfirmDialog::new(kind, yes_selected));
    }

    pub(crate) fn format_instance_display_name(&self, id: &str) -> String {
        if let Some(inst) = self.instances.iter().find(|i| i.id == id) {
            let friendly_name = inst
                .name
                .as_deref()
                .or(inst.package.as_deref())
                .unwrap_or("");
            if !friendly_name.is_empty() {
                format!("{} [{}]", friendly_name, id)
            } else {
                id.to_string()
            }
        } else {
            id.to_string()
        }
    }

    pub fn take_task_rx(&mut self) -> std::sync::mpsc::Receiver<TaskResult> {
        self.event_thread_stop
            .store(false, std::sync::atomic::Ordering::Release);
        let handle = self
            .client
            .subscribe_events_with_stop(self.task_tx.clone(), self.event_thread_stop.clone());
        self.event_thread_handle = Some(handle);
        let _ = self.update_data();
        let (_dummy_tx, dummy_rx) = std::sync::mpsc::channel();
        std::mem::replace(&mut self.task_rx, dummy_rx)
    }

    pub fn shutdown_event_thread(&mut self) {
        self.event_thread_stop
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(handle) = self.event_thread_handle.take() {
            let deadline = Instant::now() + std::time::Duration::from_millis(150);
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }

    pub fn handle_task_result(&mut self, res: TaskResult) {
        match res {
            TaskResult::ActivityStatus { id, status } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.push_step(ActivityStep::Spinner { status });
                }
            }
            TaskResult::ActivityProgress {
                id,
                percent,
                status,
            } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.push_step(ActivityStep::Progress { percent, status });
                }
            }
            TaskResult::ActivitySuccess {
                id,
                message,
                result_id,
            } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.complete(message.clone());
                }
                if id.starts_with("stop-") {
                    let instance_name = id.trim_start_matches("stop-");
                    if let Some(inst) = self.instances.iter_mut().find(|p| p.id == instance_name) {
                        inst.status = "STOPPED".to_string();
                        inst.pid = None;
                        inst.started_at = None;
                        inst.uptime = None;
                    }
                }
                if id.starts_with("start-") || id.starts_with("restart-") {
                    let instance_name = if id.starts_with("start-") {
                        id.trim_start_matches("start-")
                    } else {
                        id.trim_start_matches("restart-")
                    };
                    if let Some(inst) = self.instances.iter_mut().find(|p| p.id == instance_name) {
                        inst.status = "RUNNING".to_string();
                    }
                }
                if id.starts_with("remove-") || id.starts_with("uninstall-") {
                    self.selected_instance_index = 0;
                    self.scroll_instance_offset = 0;
                }
                if id.starts_with("create-") {
                    let instance_name = id.trim_start_matches("create-").to_string();
                    let query_id = result_id.clone().unwrap_or_else(|| instance_name.clone());
                    self.continue_to_env_editor(&query_id);
                }
                if id.starts_with("generate-certs-") {
                    let instance_id = id.trim_start_matches("generate-certs-").to_string();
                    self.open_confirm(confirm::ConfirmKind::StartNewInstance(instance_id), true);
                }
                self.show_status(&message.to_uppercase(), 5000);
            }
            TaskResult::ActivityFailed { id, message } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.fail(message.clone());
                }
                if id.starts_with("stop-") {
                    let instance_name = id.trim_start_matches("stop-");
                    if let Some(inst) = self.instances.iter_mut().find(|p| p.id == instance_name) {
                        inst.status = "RUNNING".to_string();
                    }
                }
                if id.starts_with("start-") || id.starts_with("restart-") {
                    let instance_name = if id.starts_with("start-") {
                        id.trim_start_matches("start-")
                    } else {
                        id.trim_start_matches("restart-")
                    };
                    if let Some(inst) = self.instances.iter_mut().find(|p| p.id == instance_name) {
                        inst.status = "STOPPED".to_string();
                    }
                }
                if id.starts_with("generate-certs-") {
                    let instance_id = id.trim_start_matches("generate-certs-").to_string();
                    self.open_confirm(confirm::ConfirmKind::StartNewInstance(instance_id), true);
                }
                self.show_status(&format!("FAILED: {}", message.to_uppercase()), 6000);
            }
            TaskResult::CertCheckRequired {
                id,
                name,
                image,
                command,
                missing_domains,
            } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.fail("SSL Certificate Required".to_string());
                }
                self.activities.retain(|a| a.id != id);
                if let Some(inst) = self.instances.iter_mut().find(|p| p.id == name) {
                    inst.status = "STOPPED".to_string();
                }

                self.open_confirm(
                    confirm::ConfirmKind::CertbotPrompt(CertbotPromptState {
                        instance_id: name,
                        image,
                        command,
                        domains: missing_domains,
                        current_domain_idx: 0,
                        approvals: std::collections::HashMap::new(),
                    }),
                    true,
                );
                self.show_status("SSL CERTIFICATE GENERATION REQUIRED", 5000);
            }
            TaskResult::DaemonEvent(event) => match event {
                types::DaemonEvent::Connected {
                    version: _,
                    timestamp: _,
                } => {
                    self.request_state_snapshot_async();
                }
                types::DaemonEvent::InstanceStatusChanged {
                    id,
                    status,
                    pid,
                    started_at,
                    uptime,
                } => {
                    if let Some(inst) = self.instances.iter_mut().find(|p| p.id == id) {
                        inst.status = status.clone();
                        if let Some(p) = pid {
                            inst.pid = Some(p);
                        } else if status == "STOPPED" || status == "EXITED" || status == "FAILED" {
                            inst.pid = None;
                        }
                        if started_at.is_some() {
                            inst.started_at = started_at;
                        } else if status == "STOPPED" || status == "EXITED" || status == "FAILED" {
                            inst.started_at = None;
                        }
                        if uptime.is_some() {
                            inst.uptime = uptime;
                        } else if status == "STOPPED" || status == "EXITED" || status == "FAILED" {
                            inst.uptime = None;
                        }
                    } else {
                        self.request_state_snapshot_async();
                    }
                }
                types::DaemonEvent::InstanceHealthChanged {
                    id: _,
                    health_status: _,
                    message: _,
                } => {
                    self.request_state_snapshot_async();
                }
                types::DaemonEvent::InstanceRegistryUpdated { count: _ } => {
                    self.request_state_snapshot_async();
                }
                types::DaemonEvent::RollingUpdateProgress {
                    id,
                    stage: _,
                    message,
                    percent,
                } => {
                    let act_id = format!("update-{}", id);
                    if let Some(act) = self.activities.iter_mut().find(|a| a.id == act_id) {
                        if let Some(p) = percent {
                            act.push_step(ActivityStep::Progress {
                                percent: p,
                                status: message,
                            });
                        } else {
                            act.push_step(ActivityStep::Spinner { status: message });
                        }
                    }
                }
                types::DaemonEvent::ProcessExited {
                    pid: _,
                    instance_id,
                    exit_code: _,
                } => {
                    if let Some(inst_id) = instance_id
                        && let Some(inst) = self.instances.iter_mut().find(|p| p.id == inst_id)
                    {
                        inst.status = "STOPPED".to_string();
                        inst.pid = None;
                        inst.started_at = None;
                        inst.uptime = None;
                    }
                }
                types::DaemonEvent::SystemMetricsTick {
                    cpu_percentages,
                    ram_used,
                    ram_total,
                } => {
                    self.cpu_percentages = cpu_percentages;
                    if let Some(ref mut ms) = self.memory_stats {
                        ms.used = ram_used;
                        ms.total = ram_total;
                        if ram_total > 0 {
                            ms.percentage = (ram_used as f64 / ram_total as f64) * 100.0;
                        }
                    }
                }
            },
            TaskResult::StateSnapshot(resp) => {
                self.state_fetch_in_flight = false;
                self.apply_state_response(*resp);
            }
            TaskResult::StateSnapshotError => {
                self.state_fetch_in_flight = false;
            }
            TaskResult::PackageVersionsForCreate { package, versions } => {
                if let Some(ActiveForm::CreateInstance(ref mut f)) = self.active_form {
                    f.version.options = versions;
                    f.version.selected_idx = 0;
                    f.version.active_idx = 0;
                    f.last_fetched_package = Some(package);
                }
                self.show_status("PACKAGE VERSIONS LOADED", 2000);
            }
            TaskResult::PackageVersionsForUpdate {
                instance_id: _,
                versions,
            } => {
                let mut select = forms::SelectField::new(versions, "latest");
                select.selected_idx = 0;
                select.active_idx = 0;
                self.active_form = Some(ActiveForm::UpdateInstance(
                    forms::UpdateInstanceForm::new(select),
                ));
                self.show_status("VERSIONS LOADED", 2000);
            }
            TaskResult::InstanceLogsLoaded {
                title,
                source,
                result,
            } => match result {
                Ok(lines) => {
                    let preserved_query = if !self.log_viewer.search_query.is_empty() {
                        self.log_viewer.search_query.clone()
                    } else if !self.filter_query.is_empty() {
                        self.filter_query.clone()
                    } else {
                        String::new()
                    };
                    let preserved_filter_only = self.log_viewer.filter_only;
                    let preserved_follow = if self.view_mode == ViewMode::LogInspect {
                        self.log_viewer.follow_tail
                    } else {
                        true
                    };
                    self.log_inspect_source = source;
                    self.log_viewer.open(title, lines);
                    self.log_viewer.filter_only = preserved_filter_only;
                    self.log_viewer.follow_tail = preserved_follow;
                    if !preserved_query.is_empty() {
                        self.log_viewer.set_search(&preserved_query);
                    }
                    self.view_mode = ViewMode::LogInspect;
                    self.show_status("LOGS LOADED", 2000);
                }
                Err(err) => {
                    self.show_status(&format!("Error: {}", err), 4000);
                }
            },
            TaskResult::OpenTextEditor(editor) => {
                self.editor_state = Some(editor);
            }
            TaskResult::UpdatePreviewLoaded {
                instance_id,
                target_version,
                preview,
            } => {
                let has_env_changes = !preview.variable_diffs.is_empty()
                    || !preview.renames.is_empty()
                    || !preview.default_changes.is_empty();
                let has_port_changes = !preview.port_diff.added.is_empty()
                    || !preview.port_diff.removed.is_empty()
                    || preview.port_diff.renamed.iter().any(|r| r.explicit);
                if !has_env_changes && !has_port_changes {
                    let port_override = if preview.port_diff.auto_migrated
                        && !preview.port_diff.auto_migrated_ports.is_empty()
                    {
                        Some(preview.port_diff.auto_migrated_ports)
                    } else {
                        None
                    };
                    self.execute_update_instance_reconciled(
                        &instance_id,
                        &target_version,
                        None,
                        None,
                        false,
                        port_override,
                    );
                } else {
                    self.active_form = Some(ActiveForm::EnvMigration(
                        forms::EnvMigrationForm::from_preview(&instance_id, &preview),
                    ));
                    self.show_status("REVIEW ENV MIGRATION BEFORE DEPLOY", 4000);
                }
            }
            TaskResult::UpdatePreviewFailed {
                instance_id: _,
                error,
            } => {
                self.show_status(&format!("Preview failed: {}", error), 5000);
            }
            TaskResult::EnvEditorLoaded {
                instance_id,
                raw_env,
                raw_example,
            } => {
                let is_running = self
                    .instances
                    .iter()
                    .find(|i| i.id == instance_id)
                    .map(|i| i.status.eq_ignore_ascii_case("RUNNING"))
                    .unwrap_or(false);
                self.active_form = Some(ActiveForm::EnvEditor(forms::EnvEditorForm::from_raw(
                    &instance_id,
                    &raw_env,
                    &raw_example,
                    is_running,
                )));
                self.show_status(".ENV SCHEMA LOADED", 2000);
            }
            TaskResult::PortEditorLoaded {
                instance_id,
                active_ports,
                exposed_ports,
            } => {
                self.active_form = Some(ActiveForm::PortEditor(forms::PortEditorForm::from_maps(
                    &instance_id,
                    &active_ports,
                    &exposed_ports,
                )));
                self.show_status("PORT BINDINGS LOADED", 2000);
            }
            TaskResult::OpenCapabilitiesEditor(cap_editor) => {
                self.capabilities_state = Some(cap_editor);
            }
            TaskResult::OpenPortVariablesForm(port_form) => {
                self.active_form = Some(ActiveForm::PortVariables(port_form));
            }
            TaskResult::QuickActionComplete {
                status_msg,
                duration_ms,
                refresh,
            } => {
                self.show_status(&status_msg, duration_ms);
                if refresh {
                    self.request_state_snapshot_async();
                }
            }
            TaskResult::RuntimeSwitched { runtime } => {
                self.configured_runtime = runtime;
                self.show_status("CONFIGURED TO USE DOCKER", 3000);
                self.request_state_snapshot_async();
            }
            TaskResult::PlatformDataLoaded(payload) => {
                self.platform.apply_payload(payload);
            }
            TaskResult::PlatformLoadError(err) => {
                self.platform.loading = false;
                self.platform.last_error = Some(err.clone());
                self.show_status(&format!("ERROR: {}", err), 5000);
            }
        }
    }

    pub fn update_data(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        while let Ok(res) = self.task_rx.try_recv() {
            self.handle_task_result(res);
        }

        if let Ok((w, h)) = terminal::size()
            && (w != self.terminal_width || h != self.terminal_height)
        {
            self.terminal_width = w;
            self.terminal_height = h;
            self.diff_engine.invalidate();
            print!("\x1b[2J\x1b[H");
        }

        if self.context_menu.is_some()
            || self.active_confirm.is_some()
            || self.active_form.is_some()
            || self.command_palette.is_some()
            || self.show_help
        {
            return Ok(());
        }

        self.request_state_snapshot_async();
        Ok(())
    }

    pub(crate) fn request_state_snapshot_async(&mut self) {
        if self.state_fetch_in_flight {
            return;
        }
        self.state_fetch_in_flight = true;

        let selected_instance = self
            .instances
            .get(self.selected_instance_index)
            .map(|p| p.id.clone())
            .unwrap_or_default();
        let selected_pid = self
            .filtered_processes
            .get(self.selected_index)
            .map(|p| p.pid)
            .unwrap_or(0);
        let selected_service = self
            .filtered_services
            .get(self.selected_service_index)
            .map(|s| s.name.clone())
            .unwrap_or_default();
        let log_lines_count = if self.selected_instance_tab == InstanceTab::InstanceLog
            || self.selected_instance_tab == InstanceTab::AetherLog
            || self.view_mode == ViewMode::LogInspect
        {
            100
        } else {
            30
        };

        let view_mode_str = match self.view_mode {
            ViewMode::Processes => "processes",
            ViewMode::Instances => "instances",
            ViewMode::Services => "services",
            ViewMode::OS => "os",
            ViewMode::Settings => "settings",
            ViewMode::Certificates => "certificates",
            ViewMode::Platform => "instances",
            ViewMode::LogInspect => "instances",
        };

        let client = self.client.clone();
        let tx = self.task_tx.clone();
        std::thread::spawn(move || {
            match client.fetch_state(
                view_mode_str,
                &selected_instance,
                selected_pid,
                &selected_service,
                log_lines_count,
            ) {
                Ok(resp) => {
                    let _ = tx.send(TaskResult::StateSnapshot(Box::new(resp)));
                }
                Err(_) => {
                    let _ = tx.send(TaskResult::StateSnapshotError);
                }
            }
        });
    }

    pub(crate) fn apply_state_response(&mut self, response: types::StateResponse) {
        let selected_instance_id = self
            .instances
            .get(self.selected_instance_index)
            .map(|p| p.id.clone())
            .unwrap_or_default();

        self.cpu_percentages = response.cpu_percentages;
        self.memory_stats = Some(response.memory_stats);
        if !response.processes.is_empty() || self.view_mode == ViewMode::Processes {
            self.processes = response.processes;
        }
        self.instances = response.instances;
        if !response.services.is_empty() || self.view_mode == ViewMode::Services {
            self.services = response.services;
        }
        self.selected_connections = response.selected_connections;
        self.instance_log_lines = response.instance_log_lines;
        self.aether_log_lines = response.aether_log_lines;
        self.instance_history = response.instance_history;
        self.instance_network_history = response.instance_network_history;
        self.load_average = response.load_average;
        self.started_at = response.started_at;
        self.uptime = response.uptime;
        self.disks = response.disks;
        self.hostname = response.hostname;
        self.os_name = response.os_name;
        self.os_version = response.os_version;
        self.configured_runtime = response.configured_runtime;
        self.api_bind = response.api_bind;
        self.instances_path = response.instances_path;
        self.cpu_limit = response.cpu_limit;
        self.memory_limit = response.memory_limit;
        self.has_podman = response.has_podman;
        self.has_docker = response.has_docker;
        self.npm_registries = response.npm.registries;
        self.npm_organizations = response.npm.organizations;
        self.packages = response.packages;
        self.certificates = response.certificates.unwrap_or_default();
        if self.selected_certificate_index >= self.certificates.len()
            && !self.certificates.is_empty()
        {
            self.selected_certificate_index = self.certificates.len() - 1;
        }

        self.update_filtered_services();

        if (self.view_mode == ViewMode::Processes) {
            self.update_filtered_list();
        } else if (self.view_mode == ViewMode::Instances || self.view_mode == ViewMode::LogInspect)
        {
            if !selected_instance_id.is_empty()
                && let Some(new_idx) = self
                    .instances
                    .iter()
                    .position(|p| p.id == selected_instance_id)
            {
                self.selected_instance_index = new_idx;
            }
            if (self.selected_instance_index >= self.instances.len() && !self.instances.is_empty())
            {
                self.selected_instance_index = self.instances.len() - 1;
            }
            if self.view_mode == ViewMode::LogInspect {
                let incoming = match self.log_inspect_source {
                    LogInspectSource::Instance => self.instance_log_lines.clone(),
                    LogInspectSource::Aether => self.aether_log_lines.clone(),
                };
                if !incoming.is_empty() {
                    self.sync_log_viewer_lines(&incoming);
                }
            }
        }
    }

    pub(crate) fn sync_log_viewer_lines(&mut self, incoming: &[String]) {
        if incoming.is_empty() {
            return;
        }
        if self.log_viewer.lines.is_empty() {
            for line in incoming {
                self.log_viewer.push_line(line.clone());
            }
            return;
        }
        if self.log_viewer.lines.ends_with(incoming) {
            return;
        }
        let max_overlap = self.log_viewer.lines.len().min(incoming.len());
        let mut overlap = 0usize;
        for k in (1..=max_overlap).rev() {
            let existing_tail = &self.log_viewer.lines[self.log_viewer.lines.len() - k..];
            if existing_tail == &incoming[..k] {
                overlap = k;
                break;
            }
        }
        for line in &incoming[overlap..] {
            self.log_viewer.push_line(line.clone());
        }
    }

    pub(crate) fn update_filtered_list(&mut self) {
        let selected_pid = self
            .filtered_processes
            .get(self.selected_index)
            .map(|p| p.pid);

        if (self.filter_query.is_empty()) {
            self.filtered_processes = self.processes.clone();
        } else {
            let q = self.filter_query.to_lowercase();

            self.filtered_processes = self
                .processes
                .iter()
                .filter(|p| {
                    p.name.to_lowercase().contains(&q)
                        || p.pid.to_string().contains(&q)
                        || p.command.to_lowercase().contains(&q)
                })
                .cloned()
                .collect();
        }

        if self.process_tree_mode {
            self.rebuild_process_tree();
        } else {
            self.sort_processes();
        }

        if let Some(pid) = selected_pid
            && let Some(new_idx) = self.filtered_processes.iter().position(|p| p.pid == pid)
        {
            self.selected_index = new_idx;
        }

        if (self.selected_index >= self.filtered_processes.len()
            && !self.filtered_processes.is_empty())
        {
            self.selected_index = self.filtered_processes.len() - 1;
        }
    }

    pub(crate) fn rebuild_process_tree(&mut self) {
        let mut by_pid: std::collections::HashMap<u32, types::ProcessInfo> =
            std::collections::HashMap::with_capacity(self.filtered_processes.len());
        let mut children_map: std::collections::HashMap<u32, Vec<u32>> =
            std::collections::HashMap::new();

        let mut pids: Vec<u32> = self.filtered_processes.iter().map(|p| p.pid).collect();
        pids.sort_unstable();

        for p in &self.filtered_processes {
            by_pid.insert(p.pid, p.clone());
        }
        for p in &self.filtered_processes {
            if p.ppid != p.pid && by_pid.contains_key(&p.ppid) {
                children_map.entry(p.ppid).or_default().push(p.pid);
            }
        }
        for list in children_map.values_mut() {
            list.sort_unstable();
        }

        fn build_node(
            pid: u32,
            by_pid: &std::collections::HashMap<u32, types::ProcessInfo>,
            children_map: &std::collections::HashMap<u32, Vec<u32>>,
            visited: &mut std::collections::HashSet<u32>,
        ) -> TreeNode<u32> {
            visited.insert(pid);
            let label = by_pid
                .get(&pid)
                .map(|p| p.command.clone())
                .unwrap_or_default();
            let mut node = TreeNode::new(pid, label);
            if let Some(kids) = children_map.get(&pid) {
                for &kid in kids {
                    if !visited.contains(&kid) {
                        node.children
                            .push(build_node(kid, by_pid, children_map, visited));
                    }
                }
            }
            node
        }

        let mut roots = Vec::new();
        let mut visited = std::collections::HashSet::new();
        for &pid in &pids {
            if let Some(p) = by_pid.get(&pid)
                && (p.ppid == p.pid || !by_pid.contains_key(&p.ppid))
                && !visited.contains(&pid)
            {
                roots.push(build_node(pid, &by_pid, &children_map, &mut visited));
            }
        }
        for &pid in &pids {
            if !visited.contains(&pid) {
                roots.push(build_node(pid, &by_pid, &children_map, &mut visited));
            }
        }

        let mut tree = TreeView::new(roots);
        tree.expand_all();
        for collapsed_pid in &self.process_tree_collapsed {
            tree.expanded.remove(collapsed_pid);
        }
        let rows = tree.visible_rows();
        self.process_tree_prefixes.clear();
        let mut ordered = Vec::with_capacity(rows.len());
        for row in &rows {
            self.process_tree_prefixes
                .insert(row.id, row.tree_prefix.clone());
            if let Some(proc) = by_pid.get(&row.id) {
                ordered.push(proc.clone());
            }
        }
        self.filtered_processes = ordered;
    }

    pub(crate) fn process_tree_prefix_for_pid(&self, pid: u32) -> &str {
        self.process_tree_prefixes
            .get(&pid)
            .map(|s| s.as_str())
            .unwrap_or("")
    }

    pub(crate) fn toggle_selected_process_branch(&mut self) {
        if let Some(proc) = self.filtered_processes.get(self.selected_index) {
            let pid = proc.pid;
            if !self.process_tree_collapsed.remove(&pid) {
                self.process_tree_collapsed.insert(pid);
            }
            self.update_filtered_list();
        }
    }

    pub(crate) fn open_command_palette(&mut self) {
        let items = vec![
            PaletteItem::new(
                "Navigation",
                "Switch to Host Processes View",
                Some("Tab"),
                ClickAction::SelectView(ViewMode::Processes),
            ),
            PaletteItem::new(
                "Navigation",
                "Switch to Sandbox Instances View",
                Some("Tab"),
                ClickAction::SelectView(ViewMode::Instances),
            ),
            PaletteItem::new(
                "Navigation",
                "Switch to Systemd Services View",
                Some("Tab"),
                ClickAction::SelectView(ViewMode::Services),
            ),
            PaletteItem::new(
                "Navigation",
                "Switch to Host OS Maintenance View",
                Some("Tab"),
                ClickAction::SelectView(ViewMode::OS),
            ),
            PaletteItem::new(
                "Navigation",
                "Switch to Daemon & NPM Settings View",
                Some("Tab"),
                ClickAction::SelectView(ViewMode::Settings),
            ),
            PaletteItem::new(
                "Navigation",
                "Switch to SSL Certificates View",
                Some("Tab"),
                ClickAction::SelectView(ViewMode::Certificates),
            ),
            PaletteItem::new(
                "Navigation",
                "Switch to Platform View (Runtimes, Tasks, Jobs, Schedules, Usage)",
                Some("7"),
                ClickAction::SelectView(ViewMode::Platform),
            ),
            PaletteItem::new(
                "Instances",
                "Create New Sandbox Instance",
                Some("c"),
                ClickAction::TriggerKey('c'),
            ),
            PaletteItem::new(
                "Instances",
                "Rolling Update Selected Instance",
                Some("u"),
                ClickAction::TriggerKey('u'),
            ),
            PaletteItem::new(
                "Instances",
                "Start / Stop Selected Instance",
                Some("s"),
                ClickAction::TriggerKey('s'),
            ),
            PaletteItem::new(
                "Instances",
                "Restart Selected Instance",
                Some("r"),
                ClickAction::TriggerKey('r'),
            ),
            PaletteItem::new(
                "Instances",
                "Edit Instance .env Variables",
                Some("e"),
                ClickAction::TriggerKey('e'),
            ),
            PaletteItem::new(
                "Instances",
                "Configure Instance Port Variables",
                Some("p"),
                ClickAction::TriggerKey('p'),
            ),
            PaletteItem::new(
                "Instances",
                "Edit Instance Security Capabilities",
                Some("a"),
                ClickAction::TriggerKey('a'),
            ),
            PaletteItem::new(
                "Instances",
                "Open Full-Screen Log Inspector",
                Some("l"),
                ClickAction::TriggerKey('l'),
            ),
            PaletteItem::new(
                "Instances",
                "Filter Instance Logs by Regex",
                Some("/"),
                ClickAction::TriggerKey('/'),
            ),
            PaletteItem::new(
                "Processes",
                "Toggle Hierarchical Process Tree (PPID)",
                Some("t"),
                ClickAction::TriggerKey('t'),
            ),
            PaletteItem::new(
                "Processes",
                "Search / Filter Processes",
                Some("/"),
                ClickAction::TriggerKey('/'),
            ),
            PaletteItem::new(
                "Processes",
                "Terminate Selected Process (SIGKILL)",
                Some("k"),
                ClickAction::TriggerKey('k'),
            ),
            PaletteItem::new(
                "Settings",
                "Add New NPM Registry",
                None,
                ClickAction::ClickAddRegistry,
            ),
            PaletteItem::new(
                "Settings",
                "Add New NPM Organization Scope",
                None,
                ClickAction::ClickAddOrg,
            ),
            PaletteItem::new(
                "Help",
                "Show Keyboard Shortcut Reference",
                Some("?"),
                ClickAction::TriggerKey('?'),
            ),
        ];
        self.command_palette = Some(CommandPalette::new(" AETHER COMMAND PALETTE ", items));
    }

    fn sort_processes(&mut self) {
        self.filtered_processes.sort_by(|a, b| {
            let cmp = match (self.sort_by) {
                SortBy::Pid => a.pid.cmp(&b.pid),
                SortBy::Cpu => a
                    .cpu
                    .partial_cmp(&b.cpu)
                    .unwrap_or(std::cmp::Ordering::Equal),
                SortBy::Mem => a
                    .mem
                    .partial_cmp(&b.mem)
                    .unwrap_or(std::cmp::Ordering::Equal),
                SortBy::Rss => a.rss.cmp(&b.rss),
                SortBy::Command => a.command.to_lowercase().cmp(&b.command.to_lowercase()),
            };

            if (self.sort_desc) { cmp.reverse() } else { cmp }
        });
    }

    fn update_filtered_services(&mut self) {
        let selected_name = self
            .filtered_services
            .get(self.selected_service_index)
            .map(|s| s.name.clone());

        // 1. Filter
        self.filtered_services = self
            .services
            .iter()
            .filter(|s| match (self.service_filter) {
                ServiceFilter::All => true,
                ServiceFilter::Active => s.active.to_lowercase() == "active",
                ServiceFilter::Inactive => s.active.to_lowercase() != "active",
            })
            .cloned()
            .collect();

        // 2. Sort
        self.filtered_services.sort_by(|a, b| {
            let cmp = match (self.service_sort) {
                ServiceSort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                ServiceSort::Uptime => {
                    let a_up = aether_common::system::utils::calculate_uptime_secs(
                        a.started_at.as_deref(),
                    );
                    let b_up = aether_common::system::utils::calculate_uptime_secs(
                        b.started_at.as_deref(),
                    );
                    a_up.cmp(&b_up)
                }
            };

            if (self.service_sort_desc) {
                cmp.reverse()
            } else {
                cmp
            }
        });

        if let Some(name) = selected_name
            && let Some(new_idx) = self.filtered_services.iter().position(|s| s.name == name)
        {
            self.selected_service_index = new_idx;
        }

        // Keep selection index bounded
        if (self.selected_service_index >= self.filtered_services.len()
            && !self.filtered_services.is_empty())
        {
            self.selected_service_index = self.filtered_services.len() - 1;
        }
    }

    pub(crate) fn show_status(&mut self, msg: &str, duration_ms: u64) {
        use webergency_stack_core::cli::tui::{ToastLevel, ToastMessage};
        let upper = msg.to_uppercase();
        let level = if upper.contains("FAILED") || upper.contains("ERROR") {
            ToastLevel::Error
        } else if upper.contains("REQUIRED") || upper.contains("WARNING") {
            ToastLevel::Warning
        } else if upper.contains("SUCCESS")
            || upper.contains("SAVED")
            || upper.contains("CLEARED")
            || upper.contains("CREATED")
        {
            ToastLevel::Success
        } else {
            ToastLevel::Info
        };
        self.toast = Some(ToastMessage::new(
            msg,
            level,
            std::time::Duration::from_millis(duration_ms),
        ));
    }

    pub(crate) fn is_linux_host(&self) -> bool {
        let name = self.os_name.to_lowercase();
        !name.is_empty()
            && !name.contains("mac")
            && !name.contains("darwin")
            && !name.contains("windows")
    }

    pub fn is_context_menu_active(&self) -> bool {
        self.context_menu.is_some()
    }

    #[cfg(test)]
    pub(crate) fn compute_render_diff(&mut self, final_buffer: &str) -> Option<String> {
        self.diff_engine.compute_diff(final_buffer)
    }

    pub fn render_frame(&mut self) -> String {
        if let Some(ref toast) = self.toast
            && toast.is_expired()
        {
            self.toast = None;
        }

        if let Some(ref mut editor) = self.editor_state {
            editor.render(self.terminal_width as usize, self.terminal_height as usize)
        } else if let Some(ref mut cap_editor) = self.capabilities_state {
            cap_editor.render(self.terminal_width as usize, self.terminal_height as usize)
        } else {
            let mut touch_regions = std::mem::take(&mut self.touch_regions);
            let buf = render::render(self, &mut touch_regions);
            self.touch_regions = touch_regions;
            buf
        }
    }
}

impl webergency_stack_core::cli::tui::TuiApplication for TerminalManager {
    type Message = TaskResult;

    fn on_resize(&mut self, width: u16, height: u16) {
        self.terminal_width = width;
        self.terminal_height = height;
        self.diff_engine.invalidate();
    }

    fn on_event(&mut self, event: webergency_stack_core::cli::tui::Event) -> bool {
        let should_exit = self.handle_event(event);
        if !should_exit
            && (self.has_active_activities()
                || (!self.is_context_menu_active()
                    && self.last_backend_poll.elapsed() >= std::time::Duration::from_secs(2)))
        {
            let _ = self.update_data();
            self.last_backend_poll = Instant::now();
        }
        should_exit
    }

    fn on_message(&mut self, msg: Self::Message) {
        self.handle_task_result(msg);
    }

    fn on_tick(&mut self) {
        self.tick_activities();
        if let Some(ref toast) = self.toast
            && toast.is_expired()
        {
            self.toast = None;
        }
        if !self.is_context_menu_active()
            && self.last_backend_poll.elapsed() >= std::time::Duration::from_secs(2)
        {
            let _ = self.update_data();
            self.last_backend_poll = Instant::now();
        }
    }

    fn tick_interval(&self) -> std::time::Duration {
        if self.has_active_activities() {
            std::time::Duration::from_millis(100)
        } else {
            std::time::Duration::from_millis(250)
        }
    }

    fn render(&mut self, width: u16, height: u16) -> String {
        self.terminal_width = width;
        self.terminal_height = height;
        self.render_frame()
    }

    fn take_force_redraw(&mut self) -> bool {
        std::mem::take(&mut self.diff_engine.force_full_redraw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MemoryStats;
    use std::time::Duration;

    #[test]
    fn test_cpu_metrics_calculation() {
        let mut manager = TerminalManager::new();
        // 12 cpus with 50% load each = 600% total cpu load
        manager.cpu_percentages = vec![50.0; 12];
        manager.memory_stats = Some(MemoryStats {
            total: 16 * 1024 * 1024 * 1024,
            free: 12 * 1024 * 1024 * 1024,
            used: 4 * 1024 * 1024 * 1024,
            active: 4 * 1024 * 1024 * 1024,
            reclaimable: 0,
            percentage: 25.0,
        });

        let num_cpus = manager.cpu_percentages.len();
        let total_cpu_percent: f64 = manager.cpu_percentages.iter().sum();
        let max_cpu_percent = num_cpus as f64 * 100.0;

        assert_eq!(num_cpus, 12);
        assert_eq!(total_cpu_percent, 600.0);
        assert_eq!(max_cpu_percent, 1200.0);

        // Verify that render_frame can be called without panic
        let _ = manager.render_frame();
    }

    #[test]
    fn test_instance_status_event_with_started_at() {
        let mut manager = TerminalManager::new();
        let inst = types::InstanceInfo {
            id: "inst-1".to_string(),
            name: Some("test-instance".to_string()),
            package: Some("@test/pkg".to_string()),
            version: "1.0.0".to_string(),
            status: "STOPPED".to_string(),
            pid: None,
            image: "alpine".to_string(),
            command: vec!["sleep".to_string()],
            domains: vec![],
            ips: vec![],
            log_path: "/tmp/log".to_string(),
            sandbox_id: Some(1),
            cpu: 0.0,
            mem: 0.0,
            rss: 0,
            ports: None,
            started_at: None,
            uptime: None,
            health_status: None,
            replicas: None,
            replica_sandboxes: None,
            replica_details: None,
            last_exit_code: None,
            crash_diagnosis: None,
        };
        manager.instances.push(inst);

        let started_timestamp = "2026-09-04T12:00:00Z".to_string();
        manager.handle_task_result(TaskResult::DaemonEvent(
            types::DaemonEvent::InstanceStatusChanged {
                id: "inst-1".to_string(),
                status: "RUNNING".to_string(),
                pid: Some(1234),
                started_at: Some(started_timestamp.clone()),
                uptime: None,
            },
        ));

        assert_eq!(manager.instances[0].status, "RUNNING");
        assert_eq!(manager.instances[0].pid, Some(1234));
        assert_eq!(manager.instances[0].started_at, Some(started_timestamp));

        // When stopping
        manager.handle_task_result(TaskResult::DaemonEvent(
            types::DaemonEvent::InstanceStatusChanged {
                id: "inst-1".to_string(),
                status: "STOPPED".to_string(),
                pid: None,
                started_at: None,
                uptime: None,
            },
        ));

        assert_eq!(manager.instances[0].status, "STOPPED");
        assert_eq!(manager.instances[0].started_at, None);
    }

    #[test]
    fn test_types_deserialization_without_uptime() {
        let json_data = r#"{
            "id": "inst-1",
            "version": "1.0.0",
            "status": "RUNNING",
            "image": "alpine",
            "command": ["sleep"],
            "domains": [],
            "ips": [],
            "logPath": "/tmp/log",
            "cpu": 1.5,
            "mem": 2.0,
            "rss": 1024,
            "startedAt": "2026-09-04T12:00:00Z"
        }"#;

        let parsed: types::InstanceInfo =
            webergency_stack_core::codec::json::from_str(json_data).expect("Must deserialize");
        assert_eq!(parsed.id, "inst-1");
        assert_eq!(parsed.started_at, Some("2026-09-04T12:00:00Z".to_string()));
        assert_eq!(parsed.uptime, None);
    }

    #[test]
    fn test_differential_render_no_changes() {
        let mut manager = TerminalManager::new();
        let frame = "LINE 1\r\nLINE 2\r\nLINE 3";

        // First frame: must be full redraw
        let diff1 = manager.compute_render_diff(frame);
        assert!(diff1.is_some());
        let out1 = diff1.unwrap();
        assert!(out1.starts_with("\x1b[H"));
        assert!(out1.contains("LINE 1"));
        assert!(out1.contains("LINE 2"));
        assert!(out1.contains("LINE 3"));

        // Second frame with same content: must be None (zero bytes sent!)
        let diff2 = manager.compute_render_diff(frame);
        assert!(
            diff2.is_none(),
            "Identical frame must yield None (zero bytes)"
        );
    }

    #[test]
    fn test_differential_render_single_line_change() {
        let mut manager = TerminalManager::new();
        let frame1 = "LINE 1\r\nLINE 2\r\nLINE 3";
        let _ = manager.compute_render_diff(frame1);

        // Frame 2: Only LINE 2 changed
        let frame2 = "LINE 1\r\nLINE 2 UPDATED\r\nLINE 3";
        let diff2 = manager.compute_render_diff(frame2);
        assert!(diff2.is_some());
        let out2 = diff2.unwrap();

        // Must reposition directly to row 2
        assert!(out2.contains("\x1b[2;1HLINE 2 UPDATED"));
        // Must NOT contain unchanged rows
        assert!(!out2.contains("LINE 1"));
        assert!(!out2.contains("LINE 3"));
        // Must park cursor at home
        assert!(out2.ends_with("\x1b[H"));
    }

    #[test]
    fn test_force_full_redraw() {
        let mut manager = TerminalManager::new();
        let frame = "LINE 1\r\nLINE 2";
        let _ = manager.compute_render_diff(frame);

        // Force full redraw
        manager.diff_engine.force_full_redraw = true;
        let diff = manager.compute_render_diff(frame);
        assert!(diff.is_some());
        let out = diff.unwrap();
        assert!(out.starts_with("\x1b[H"));
        assert!(out.contains("LINE 1"));
        assert!(out.contains("LINE 2"));
    }

    #[test]
    fn test_periodic_keyframe_triggers_full_redraw() {
        let mut manager = TerminalManager::new();
        let frame = "ROW A\r\nROW B";
        let _ = manager.compute_render_diff(frame);

        // No changes initially
        assert!(manager.compute_render_diff(frame).is_none());

        // Backdate last_keyframe by 61 seconds
        manager.diff_engine.last_keyframe = Instant::now() - Duration::from_secs(61);

        // Next render must trigger a keyframe (full redraw) even though lines haven't changed!
        let diff = manager.compute_render_diff(frame);
        assert!(diff.is_some(), "Keyframe timer must trigger full redraw");
        let out = diff.unwrap();
        assert!(out.starts_with("\x1b[H"));
        assert!(out.contains("ROW A"));
        assert!(out.contains("ROW B"));
    }

    #[test]
    fn test_threshold_promotes_to_full_render_and_resets_timer() {
        let mut manager = TerminalManager::new();
        let frame1 = "LINE 1\r\nLINE 2\r\nLINE 3\r\nLINE 4";
        let _ = manager.compute_render_diff(frame1);

        // Case A: 1 line changed out of 4 (25% < 50%) -> Differential mode, timer NOT reset
        manager.diff_engine.last_keyframe = Instant::now() - Duration::from_secs(30);
        let frame_sub_threshold = "LINE 1\r\nLINE 2 UPDATED\r\nLINE 3\r\nLINE 4";
        let diff_sub = manager.compute_render_diff(frame_sub_threshold).unwrap();
        assert!(diff_sub.contains("\x1b[2;1HLINE 2 UPDATED"));
        assert!(!diff_sub.contains("LINE 1"));
        assert!(
            manager.diff_engine.last_keyframe.elapsed() >= Duration::from_secs(29),
            "Sub-threshold diff must NOT reset timer"
        );

        // Case B: 2 lines changed out of 4 (50% >= 50%) -> Promoted to full render, timer IS reset
        let frame_majority = "LINE 1\r\nLINE 2 CHANGED\r\nLINE 3 CHANGED\r\nLINE 4";
        let diff_maj = manager.compute_render_diff(frame_majority).unwrap();
        assert!(
            diff_maj.starts_with("\x1b[H"),
            "Majority change must be full render"
        );
        assert!(diff_maj.contains("LINE 1"));
        assert!(diff_maj.contains("LINE 2 CHANGED"));
        assert!(diff_maj.contains("LINE 3 CHANGED"));
        assert!(diff_maj.contains("LINE 4"));
        assert!(
            manager.diff_engine.last_keyframe.elapsed() < Duration::from_secs(2),
            "Majority change must reset keyframe timer"
        );
    }

    #[test]
    fn test_process_exited_clears_pid_and_uptime() {
        let mut manager = TerminalManager::new();
        let inst = types::InstanceInfo {
            id: "inst-test".to_string(),
            name: Some("test".to_string()),
            package: None,
            version: "1.0.0".to_string(),
            status: "RUNNING".to_string(),
            pid: Some(9999),
            image: "alpine".to_string(),
            command: vec!["sleep".to_string()],
            domains: vec![],
            ips: vec![],
            log_path: "/tmp/log".to_string(),
            sandbox_id: None,
            cpu: 0.0,
            mem: 0.0,
            rss: 0,
            ports: None,
            started_at: Some("2026-09-04T12:00:00Z".to_string()),
            uptime: Some(120),
            health_status: None,
            replicas: None,
            replica_sandboxes: None,
            replica_details: None,
            last_exit_code: None,
            crash_diagnosis: None,
        };
        manager.instances.push(inst);

        manager.handle_task_result(TaskResult::DaemonEvent(types::DaemonEvent::ProcessExited {
            pid: 9999,
            instance_id: Some("inst-test".to_string()),
            exit_code: Some(0),
        }));

        assert_eq!(manager.instances[0].status, "STOPPED");
        assert_eq!(manager.instances[0].pid, None);
        assert_eq!(manager.instances[0].started_at, None);
        assert_eq!(manager.instances[0].uptime, None);
    }

    #[test]
    fn test_update_filtered_list_preserves_selected_pid() {
        let mut manager = TerminalManager::new();
        manager.processes = vec![
            types::ProcessInfo {
                pid: 101,
                ppid: 1,
                cpu: 10.0,
                mem: 1.0,
                rss: 100,
                state: "R".to_string(),
                command: "app1".to_string(),
                name: "app1".to_string(),
                started_at: None,
                uptime: None,
            },
            types::ProcessInfo {
                pid: 202,
                ppid: 1,
                cpu: 50.0,
                mem: 1.0,
                rss: 100,
                state: "R".to_string(),
                command: "app2".to_string(),
                name: "app2".to_string(),
                started_at: None,
                uptime: None,
            },
        ];

        // Initially select PID 101 (at index 0 when unsorted or sorted by CPU ascending)
        manager.sort_by = SortBy::Cpu;
        manager.sort_desc = false;
        manager.selected_index = 0;
        manager.update_filtered_list();
        assert_eq!(manager.filtered_processes[manager.selected_index].pid, 101);

        // Now sort by CPU descending - PID 202 moves to index 0, PID 101 moves to index 1
        manager.sort_desc = true;
        manager.update_filtered_list();

        // Selected index must follow PID 101 to index 1, not stay at index 0
        assert_eq!(manager.filtered_processes[manager.selected_index].pid, 101);
        assert_eq!(manager.selected_index, 1);
    }

    #[test]
    fn test_update_filtered_services_preserves_selected_name() {
        let mut manager = TerminalManager::new();
        manager.services = vec![
            types::ServiceInfo {
                name: "alpha.service".to_string(),
                load: "loaded".to_string(),
                active: "active".to_string(),
                sub: "running".to_string(),
                description: "Alpha".to_string(),
                started_at: Some("2026-09-04T10:00:00Z".to_string()),
                uptime: None,
            },
            types::ServiceInfo {
                name: "beta.service".to_string(),
                load: "loaded".to_string(),
                active: "active".to_string(),
                sub: "running".to_string(),
                description: "Beta".to_string(),
                started_at: Some("2026-09-04T12:00:00Z".to_string()),
                uptime: None,
            },
        ];

        // Sort ascending by name: alpha at 0, beta at 1
        manager.service_sort = ServiceSort::Name;
        manager.service_sort_desc = false;
        manager.selected_service_index = 0; // alpha
        manager.update_filtered_services();
        assert_eq!(
            manager.filtered_services[manager.selected_service_index].name,
            "alpha.service"
        );

        // Sort descending: beta at 0, alpha at 1
        manager.service_sort_desc = true;
        manager.update_filtered_services();

        // Selected index must follow "alpha.service" to index 1
        assert_eq!(
            manager.filtered_services[manager.selected_service_index].name,
            "alpha.service"
        );
        assert_eq!(manager.selected_service_index, 1);
    }

    #[test]
    fn test_format_rss() {
        let manager = TerminalManager::new();
        assert_eq!(manager.format_rss(512), "512K");
        assert_eq!(manager.format_rss(1024), "1.0M");
        assert_eq!(manager.format_rss(2048), "2.0M");
        assert_eq!(manager.format_rss(2560), "2.5M");
        assert_eq!(manager.format_rss(1024 * 1024), "1.0G");
        assert_eq!(manager.format_rss(2 * 1024 * 1024), "2.0G");
    }

    #[test]
    fn test_unified_confirm_dialog_and_toast_footer() {
        let mut manager = TerminalManager::new();
        assert_eq!(manager.view_mode, ViewMode::Instances);
        manager.view_mode = ViewMode::Processes;
        manager.terminal_width = 120;
        manager.terminal_height = 30;

        manager.show_status("SAVED SUCCESSFULLY!", 5000);
        assert!(manager.toast.is_some());

        manager.open_confirm(
            confirm::ConfirmKind::DeleteRegistry("npm-private".to_string()),
            false,
        );
        assert!(manager.active_confirm.is_some());

        let frame = manager.render_frame();
        assert!(frame.contains("SAVED SUCCESSFULLY!"));
        assert!(frame.contains("npm-private"));
        assert!(
            manager
                .touch_regions
                .iter()
                .any(|r| r.action == ClickAction::ConfirmChoice(true))
        );
        assert!(
            manager
                .touch_regions
                .iter()
                .any(|r| r.action == ClickAction::ConfirmChoice(false))
        );

        manager.execute_click_action(ClickAction::ConfirmChoice(false), 0);
        assert!(manager.active_confirm.is_none());
    }

    #[test]
    fn test_mouse_wheel_scrolling_and_clickable_footer_regions() {
        use webergency_stack_core::cli::tui::{MouseButton, MouseEvent, MouseEventKind};

        let mut manager = TerminalManager::new();
        assert_eq!(manager.view_mode, ViewMode::Instances);
        manager.view_mode = ViewMode::Processes;
        manager.terminal_width = 120;
        manager.terminal_height = 30;
        manager.processes = vec![
            types::ProcessInfo {
                pid: 10,
                ppid: 1,
                cpu: 20.0,
                mem: 1.0,
                rss: 100,
                state: "R".to_string(),
                command: "first".to_string(),
                name: "first".to_string(),
                started_at: None,
                uptime: None,
            },
            types::ProcessInfo {
                pid: 20,
                ppid: 1,
                cpu: 10.0,
                mem: 1.0,
                rss: 100,
                state: "R".to_string(),
                command: "second".to_string(),
                name: "second".to_string(),
                started_at: None,
                uptime: None,
            },
        ];
        manager.update_filtered_list();
        let _ = manager.render_frame();

        assert!(
            manager
                .touch_regions
                .iter()
                .any(|r| r.action == ClickAction::TriggerKey('q'))
        );

        assert_eq!(manager.selected_index, 0);
        manager.handle_mouse(MouseEvent {
            kind: MouseEventKind::Scroll(MouseButton::WheelDown),
            column: 10,
            row: 10,
        });
        assert_eq!(manager.selected_index, 1);

        manager.handle_mouse(MouseEvent {
            kind: MouseEventKind::Scroll(MouseButton::WheelUp),
            column: 10,
            row: 10,
        });
        assert_eq!(manager.selected_index, 0);
    }

    #[test]
    fn test_instances_view_live_regex_log_filtering_and_log_inspect_streaming() {
        use webergency_stack_core::cli::tui::{KeyCode, KeyEvent, KeyModifiers, strip_ansi};

        let mut manager = TerminalManager::new();
        manager.terminal_width = 140;
        manager.terminal_height = 40;
        manager.view_mode = ViewMode::Instances;
        manager.instances = vec![types::InstanceInfo {
            id: "inst-regex".to_string(),
            name: Some("api-pod".to_string()),
            package: Some("@test/api".to_string()),
            version: "1.0.0".to_string(),
            status: "RUNNING".to_string(),
            pid: Some(1234),
            image: "alpine".to_string(),
            command: vec!["node".to_string()],
            domains: vec![],
            ips: vec![],
            log_path: "/tmp/log".to_string(),
            sandbox_id: Some(1),
            cpu: 2.0,
            mem: 1.0,
            rss: 2048,
            ports: None,
            started_at: Some("2026-11-10T10:00:00Z".to_string()),
            uptime: Some(60),
            health_status: Some("HEALTHY".to_string()),
            replicas: None,
            replica_sandboxes: None,
            replica_details: None,
            last_exit_code: None,
            crash_diagnosis: None,
        }];
        manager.instance_log_lines = vec![
            "2026-11-10 10:00:01 INFO Starting server".to_string(),
            "2026-11-10 10:00:02 WARN Slow db query".to_string(),
            "2026-11-10 10:00:03 ERROR Connection timeout".to_string(),
        ];

        // Press '/' in Instances view to enter regex log filter mode
        manager.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
        assert!(manager.is_filter_mode);
        for ch in "ERROR|WARN".chars() {
            manager.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        manager.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(!manager.is_filter_mode);
        assert_eq!(manager.filter_query, "ERROR|WARN");

        let rendered = strip_ansi(&manager.render_frame());
        assert!(rendered.contains("[Regex: ERROR|WARN (2 matches)]"));
        assert!(rendered.contains("Slow db query"));
        assert!(rendered.contains("Connection timeout"));
        assert!(!rendered.contains("Starting server"));

        // Transition into LogInspect via InstanceLogsLoaded and verify filter inheritance + streaming sync
        manager.handle_task_result(TaskResult::InstanceLogsLoaded {
            title: "api-pod [inst-regex] — Process Log (instance.log)".to_string(),
            source: LogInspectSource::Instance,
            result: Ok(manager.instance_log_lines.clone()),
        });
        assert_eq!(manager.view_mode, ViewMode::LogInspect);
        assert_eq!(manager.log_inspect_source, LogInspectSource::Instance);
        assert_eq!(manager.log_viewer.search_query, "ERROR|WARN");
        assert_eq!(manager.log_viewer.search_matches, vec![1, 2]);

        manager.log_viewer.filter_only = true;
        manager.sync_log_viewer_lines(&[
            "2026-11-10 10:00:02 WARN Slow db query".to_string(),
            "2026-11-10 10:00:03 ERROR Connection timeout".to_string(),
            "2026-11-10 10:00:04 INFO Heartbeat".to_string(),
            "2026-11-10 10:00:05 ERROR Pool exhausted".to_string(),
        ]);
        assert_eq!(manager.log_viewer.lines.len(), 5);
        assert_eq!(manager.log_viewer.search_matches, vec![1, 2, 4]);
        assert!(manager.log_viewer.filter_only);

        // Switch into Aether Management Log tab via '4', clear regex filter, and fullscreen LogInspectSource::Aether
        manager.view_mode = ViewMode::Instances;
        manager.filter_query.clear();
        manager.aether_log_lines = vec![
            "[2026-12-30T07:00:00Z] [BACKUP] Created backup 'inst-regex.tar.gz'".to_string(),
            "[2026-12-30T07:01:00Z] [RESTART] Restart requested (strategy=blue-green)".to_string(),
        ];
        manager.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        assert_eq!(manager.selected_instance_tab, InstanceTab::AetherLog);
        let aether_frame = strip_ansi(&manager.render_frame());
        assert!(aether_frame.contains("AETHER MANAGEMENT LOG (aether.log)"));
        assert!(aether_frame.contains("[BACKUP]"));
        assert!(aether_frame.contains("[RESTART]"));

        manager.handle_task_result(TaskResult::InstanceLogsLoaded {
            title: "api-pod [inst-regex] — Aether Management Log (aether.log)".to_string(),
            source: LogInspectSource::Aether,
            result: Ok(manager.aether_log_lines.clone()),
        });
        assert_eq!(manager.view_mode, ViewMode::LogInspect);
        assert_eq!(manager.log_inspect_source, LogInspectSource::Aether);
        assert!(manager.log_viewer.lines[0].contains("[BACKUP]"));

        // Verify CLI regex log filtering helper
        let cli_filtered = crate::filter_log_lines_by_regex(
            vec![
                "2026-11-10 10:00:02 WARN Slow db query".to_string(),
                "2026-11-10 10:00:03 ERROR Connection timeout".to_string(),
                "2026-11-10 10:00:05 ERROR Pool exhausted".to_string(),
            ],
            Some(r"ERROR.*(timeout|exhausted)"),
        );
        assert_eq!(cli_filtered.len(), 2);
    }
}

impl Drop for TerminalManager {
    fn drop(&mut self) {
        self.shutdown_event_thread();
    }
}
