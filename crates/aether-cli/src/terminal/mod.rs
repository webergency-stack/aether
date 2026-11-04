use std::io::{stdout, Write};
use std::time::{Duration, Instant};
use webergency_stack_core::tui::{
    cursor, execute,
    EnableMouseCapture, DisableMouseCapture,
    terminal, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use crate::types;
use crate::client::DaemonClient;

pub mod fields;
pub mod forms;
pub mod dialog;
pub mod utils;
pub mod views;
pub mod confirm;
pub mod render;
pub mod activity;
pub mod header_stats;
pub mod drawing;
pub mod table;
pub mod actions;
pub mod input;

use activity::{Activity, ActivityStep};

use forms::ActiveForm;

#[derive(Clone, Debug, PartialEq)]
pub enum ClickAction
{
    SelectView( ViewMode ),
    SelectInstanceTab( InstanceTab ),
    SortProcesses( SortBy ),
    SelectProcessRow( usize ),
    SelectInstanceRow( usize ),
    SelectServiceRow( usize ),
    ClickFormField( usize, usize ),
    SelectRegistryRow( usize ),
    EditRegistryRow( usize ),
    SelectOrgRow( usize ),
    EditOrgRow( usize ),
    ClickAddRegistry,
    ClickAddOrg,
    SelectDropdownOption( usize ),
    ContextMenuOption( usize ),
    FormSubmitActive,
    FormCancelActive,
    ConfirmInstance( bool ),
    ConfirmCertbotPrompt( bool ),
    ConfirmKill( bool ),
    ConfirmSystem( bool ),
    ConfirmInstall( bool ),
    ConfirmUseDocker( bool ),
    ConfirmDeleteRegistry( bool ),
    ConfirmDeleteOrg( bool ),
    ConfirmStopService( bool ),
    ConfirmRestartService( bool ),
    ConfirmRemoveInstance( bool ),
    ConfirmStartNewInstance( bool ),
    SelectCertificateRow( usize ),
    ConfirmClearCertificate( bool ),
}

#[derive(Clone, Debug)]
pub struct TouchRegion
{
    pub bounds_x: std::ops::Range<usize>,
    pub bounds_y: std::ops::Range<usize>,
    pub z_index: i32,
    pub action: ClickAction,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ViewMode
{
    Processes,
    Instances,
    Services,
    OS,
    Settings,
    Certificates,
    LogInspect
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SettingsFocus
{
    RegistriesList,
    RegistriesAdd,
    OrganizationsList,
    OrganizationsAdd,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MenuColor {
    Red,
    Yellow,
    Normal,
}

pub struct ContextMenuOption {
    pub label: String,
    pub color: MenuColor,
    pub callback: Box<dyn Fn(&mut TerminalManager) + Send + Sync + 'static>,
}

pub struct ContextMenu {
    pub x           : usize,
    pub y           : usize,
    pub options     : Vec<ContextMenuOption>,
    pub selected_idx: usize,
}



#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ServiceFilter
{
    All,
    Active,
    Inactive
}



#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ServiceSort
{
    Name,
    Uptime
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InstanceAction
{
    Stop,
    Restart,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InstanceTab
{
    Details,
    Networking,
    InstanceLog,
    AetherLog,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SortBy
{
    Pid,
    Cpu,
    Mem,
    Rss,
    Command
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
    ActivityStatus { id: String, status: String },
    ActivityProgress { id: String, percent: u8, status: String },
    ActivitySuccess { id: String, message: String, result_id: Option<String> },
    ActivityFailed { id: String, message: String },
    CertCheckRequired {
        id: String,
        name: String,
        image: String,
        command: Vec<String>,
        missing_domains: Vec<String>,
    },
    DaemonEvent(types::DaemonEvent),
}

pub struct TerminalManager
{
    pub(crate) processes       : Vec<types::ProcessInfo>,
    pub(crate) filtered_processes: Vec<types::ProcessInfo>,
    pub(crate) selected_connections: Vec<types::ConnectionInfo>,
    pub(crate) selected_index  : usize,
    pub(crate) scroll_offset   : usize,
    pub(crate) sort_by         : SortBy,
    pub(crate) sort_desc       : bool,
    pub(crate) filter_query    : String,
    pub(crate) is_filter_mode  : bool,
    pub(crate) is_confirm_kill : bool,
    pub(crate) view_mode       : ViewMode,
    pub(crate) instances       : Vec<types::InstanceInfo>,
    pub(crate) selected_instance_index : usize,
    pub(crate) scroll_instance_offset  : usize,
    pub(crate) services        : Vec<types::ServiceInfo>,
    pub(crate) selected_service_index : usize,
    pub(crate) scroll_service_offset  : usize,
    pub(crate) instance_log_lines      : Vec<String>,
    pub(crate) aether_log_lines        : Vec<String>,
    pub(crate) selected_instance_tab   : InstanceTab,
    pub(crate) confirm_instance_action : Option<InstanceAction>,
    pub(crate) confirm_instance_yes    : bool,
    pub(crate) confirm_kill_yes  : bool,
    pub(crate) hostname        : String,
    pub(crate) os_name         : String,
    pub(crate) os_version      : String,
    pub(crate) confirm_system_action   : Option<( bool, String )>,
    pub(crate) confirm_system_yes      : bool,
    pub(crate) confirm_install_tool    : Option<bool>,
    pub(crate) confirm_install_yes     : bool,
    pub(crate) instance_history        : Vec<types::UsageSample>,
    pub(crate) instance_network_history: Vec<String>,
    pub(crate) cpu_percentages : Vec<f64>,
    pub(crate) memory_stats    : Option<types::MemoryStats>,
    pub(crate) load_average    : Vec<f64>,
    pub(crate) started_at      : Option<String>,
    pub(crate) uptime          : Option<u64>,
    pub(crate) disks           : Vec<types::DiskInfo>,
    pub(crate) filtered_services: Vec<types::ServiceInfo>,
    pub(crate) service_filter  : ServiceFilter,
    pub(crate) service_sort    : ServiceSort,
    pub(crate) service_sort_desc: bool,
    pub(crate) has_podman      : bool,
    pub(crate) has_docker      : bool,
    pub(crate) configured_runtime: String,
    pub(crate) api_bind        : String,
    pub(crate) instances_path  : String,
    pub(crate) cpu_limit       : Option<f64>,
    pub(crate) memory_limit    : Option<String>,
    pub(crate) active_form     : Option<ActiveForm>,
    pub(crate) confirm_use_docker: Option<bool>,
    pub(crate) confirm_use_docker_yes: bool,
    pub(crate) terminal_width  : u16,
    pub(crate) terminal_height : u16,
    pub(crate) prev_screen_lines: Vec<String>,
    pub(crate) force_full_redraw: bool,
    pub(crate) last_keyframe   : Instant,

    pub(crate) npm_registries          : std::collections::HashMap<String, types::NpmRegistryConfig>,
    pub(crate) npm_organizations       : std::collections::HashMap<String, String>,
    pub(crate) selected_registry_index : usize,
    pub(crate) scroll_registry_offset  : usize,
    pub(crate) selected_org_index      : usize,
    pub(crate) scroll_org_offset       : usize,

    pub(crate) confirm_remove_instance: Option<String>,
    pub(crate) confirm_remove_instance_yes: bool,
    pub(crate) confirm_delete_registry : Option<String>,
    pub(crate) confirm_delete_registry_yes: bool,
    pub(crate) confirm_delete_org      : Option<String>,
    pub(crate) confirm_delete_org_yes  : bool,
    pub(crate) activities       : Vec<Activity>,
    pub(crate) confirm_stop_service    : Option<String>,
    pub(crate) confirm_stop_service_yes: bool,
    pub(crate) confirm_restart_service : Option<String>,
    pub(crate) confirm_restart_service_yes: bool,
    pub(crate) settings_focus  : SettingsFocus,
    pub(crate) touch_regions   : Vec<TouchRegion>,
    pub(crate) last_click_time : Option<Instant>,
    pub(crate) last_click_pos  : Option<(usize, usize)>,
    pub(crate) context_menu    : Option<ContextMenu>,
    pub(crate) packages        : Vec<types::PackageInfo>,
    pub(crate) client          : DaemonClient,
    pub(crate) task_tx          : std::sync::mpsc::Sender<TaskResult>,
    pub(crate) task_rx          : std::sync::mpsc::Receiver<TaskResult>,
    pub(crate) editor_state    : Option<crate::editor::TextEditor>,
    pub(crate) capabilities_state : Option<crate::capabilities::CapabilitiesEditor>,
    pub(crate) certbot_prompt   : Option<CertbotPromptState>,
    pub(crate) certbot_prompt_yes: bool,
    pub(crate) confirm_start_new_instance: Option<String>,
    pub(crate) confirm_start_new_instance_yes: bool,
    pub(crate) certificates     : Vec<types::CertificateInfo>,
    pub(crate) selected_certificate_index: usize,
    pub(crate) scroll_certificate_offset: usize,
    pub(crate) confirm_clear_certificate: Option<String>,
    pub(crate) confirm_clear_certificate_yes: bool,

    pub(crate) inspect_log_lines      : Vec<String>,
    pub(crate) inspect_scroll_offset   : usize,
    pub(crate) inspect_search_query    : String,
    pub(crate) inspect_search_results  : Vec<usize>,
    pub(crate) inspect_search_index    : usize,
    pub(crate) is_inspect_search_mode  : bool,
    pub(crate) inspect_date_dialog     : Option<String>,
    pub(crate) inspect_date_template   : String,
    pub(crate) inspect_date_format_msg : String,
}

impl TerminalManager
{
    pub fn new() -> Self
    {
        let (task_tx, task_rx) = std::sync::mpsc::channel();
        TerminalManager
        {
            client: DaemonClient::new(),
            task_tx,
            task_rx,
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
            is_confirm_kill: false,
            view_mode: ViewMode::Processes,
            instances: Vec::new(),
            selected_instance_index: 0,
            scroll_instance_offset: 0,
            services: Vec::new(),
            selected_service_index: 0,
            scroll_service_offset: 0,
            instance_log_lines: Vec::new(),
            aether_log_lines: Vec::new(),
            selected_instance_tab: InstanceTab::Details,
            confirm_instance_action: None,
            confirm_instance_yes: false,
            confirm_kill_yes: false,
            hostname: String::new(),
            os_name: String::new(),
            os_version: String::new(),
            confirm_system_action: None,
            confirm_system_yes: false,
            confirm_install_tool: None,
            confirm_install_yes: false,
            instance_history: Vec::new(),
            instance_network_history: Vec::new(),
            cpu_percentages: Vec::new(),
            memory_stats: None,
            load_average: Vec::new(),
            certbot_prompt: None,
            certbot_prompt_yes: false,
            confirm_start_new_instance: None,
            confirm_start_new_instance_yes: true,
            certificates: Vec::new(),
            selected_certificate_index: 0,
            scroll_certificate_offset: 0,
            confirm_clear_certificate: None,
            confirm_clear_certificate_yes: false,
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
            confirm_use_docker: None,
            confirm_use_docker_yes: false,
            terminal_width: 80,
            terminal_height: 24,
            prev_screen_lines: Vec::new(),
            force_full_redraw: true,
            last_keyframe: Instant::now(),
            npm_registries: std::collections::HashMap::new(),
            npm_organizations: std::collections::HashMap::new(),
            selected_registry_index: 0,
            scroll_registry_offset: 0,

            inspect_log_lines: Vec::new(),
            inspect_scroll_offset: 0,
            inspect_search_query: String::new(),
            inspect_search_results: Vec::new(),
            inspect_search_index: 0,
            is_inspect_search_mode: false,
            inspect_date_dialog: None,
            inspect_date_template: String::new(),
            inspect_date_format_msg: String::new(),
            selected_org_index: 0,
            scroll_org_offset: 0,

            confirm_remove_instance: None,
            confirm_remove_instance_yes: false,
            confirm_delete_registry: None,
            confirm_delete_registry_yes: false,
            confirm_delete_org: None,
            confirm_delete_org_yes: false,
            activities: Vec::new(),
            confirm_stop_service: None,
            confirm_stop_service_yes: false,
            confirm_restart_service: None,
            confirm_restart_service_yes: false,
            settings_focus: SettingsFocus::RegistriesAdd,
            touch_regions: Vec::new(),
            last_click_time: None,
            last_click_pos: None,
            context_menu: None,
            packages: Vec::new(),
        }
    }

    pub(crate) fn format_instance_display_name(&self, id: &str) -> String {
        if let Some(inst) = self.instances.iter().find(|i| i.id == id) {
            let friendly_name = inst.name.as_deref()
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

    pub fn init( &mut self ) -> Result<(), Box<dyn std::error::Error>>
    {
        enable_raw_mode()?;
        execute!( stdout(), EnterAlternateScreen, cursor::Hide, EnableMouseCapture )?;
        
        let ( w, h ) = terminal::size()?;
        self.terminal_width = w;
        self.terminal_height = h;

        self.client.subscribe_events(self.task_tx.clone());

        Ok(())
    }

    pub fn take_task_rx( &mut self ) -> std::sync::mpsc::Receiver<TaskResult>
    {
        let (_dummy_tx, dummy_rx) = std::sync::mpsc::channel();
        std::mem::replace(&mut self.task_rx, dummy_rx)
    }

    pub fn cleanup_and_exit( &self )
    {
        let _ = disable_raw_mode();
        let _ = execute!( stdout(), LeaveAlternateScreen, cursor::Show, DisableMouseCapture );
        std::process::exit( 0 );
    }

    pub fn handle_task_result(&mut self, res: TaskResult) {
        match res {
            TaskResult::ActivityStatus { id, status } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.push_step(ActivityStep::Spinner { status });
                }
            }
            TaskResult::ActivityProgress { id, percent, status } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.push_step(ActivityStep::Progress { percent, status });
                }
            }
            TaskResult::ActivitySuccess { id, message, result_id } => {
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
                    self.confirm_start_new_instance = Some(instance_id);
                    self.confirm_start_new_instance_yes = true;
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
                    self.confirm_start_new_instance = Some(instance_id);
                    self.confirm_start_new_instance_yes = true;
                }
                self.show_status(&format!("FAILED: {}", message.to_uppercase()), 6000);
            }
            TaskResult::CertCheckRequired { id, name, image, command, missing_domains } => {
                if let Some(act) = self.activities.iter_mut().find(|a| a.id == id) {
                    act.fail("SSL Certificate Required".to_string());
                }
                self.activities.retain(|a| a.id != id);
                if let Some(inst) = self.instances.iter_mut().find(|p| p.id == name) {
                    inst.status = "STOPPED".to_string();
                }
                
                self.certbot_prompt = Some(CertbotPromptState {
                    instance_id: name,
                    image,
                    command,
                    domains: missing_domains,
                    current_domain_idx: 0,
                    approvals: std::collections::HashMap::new(),
                });
                self.certbot_prompt_yes = true;
                self.show_status("SSL CERTIFICATE GENERATION REQUIRED", 5000);
            }
            TaskResult::DaemonEvent(event) => {
                match event {
                    types::DaemonEvent::Connected { version: _, timestamp: _ } => {
                        let _ = self.fetch_state_snapshot();
                    }
                    types::DaemonEvent::InstanceStatusChanged { id, status, pid, started_at, uptime } => {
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
                            let _ = self.fetch_state_snapshot();
                        }
                    }
                    types::DaemonEvent::InstanceHealthChanged { id: _, health_status: _, message: _ } => {
                        let _ = self.fetch_state_snapshot();
                    }
                    types::DaemonEvent::InstanceRegistryUpdated { count: _ } => {
                        let _ = self.fetch_state_snapshot();
                    }
                    types::DaemonEvent::RollingUpdateProgress { id, stage: _, message, percent } => {
                        let act_id = format!("update-{}", id);
                        if let Some(act) = self.activities.iter_mut().find(|a| a.id == act_id) {
                            if let Some(p) = percent {
                                act.push_step(ActivityStep::Progress { percent: p, status: message });
                            } else {
                                act.push_step(ActivityStep::Spinner { status: message });
                            }
                        }
                    }
                    types::DaemonEvent::ProcessExited { pid: _, instance_id, exit_code: _ } => {
                        if let Some(inst_id) = instance_id {
                            if let Some(inst) = self.instances.iter_mut().find(|p| p.id == inst_id) {
                                inst.status = "STOPPED".to_string();
                                inst.pid = None;
                                inst.started_at = None;
                                inst.uptime = None;
                            }
                        }
                    }
                    types::DaemonEvent::SystemMetricsTick { cpu_percentages, ram_used, ram_total } => {
                        self.cpu_percentages = cpu_percentages;
                        if let Some(ref mut ms) = self.memory_stats {
                            ms.used = ram_used;
                            ms.total = ram_total;
                            if ram_total > 0 {
                                ms.percentage = (ram_used as f64 / ram_total as f64) * 100.0;
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn update_data( &mut self ) -> Result<(), Box<dyn std::error::Error>>
    {
        while let Ok(res) = self.task_rx.try_recv() {
            self.handle_task_result(res);
        }

        if let Ok(( w, h )) = terminal::size()
        {
            if( w != self.terminal_width || h != self.terminal_height )
            {
                self.terminal_width = w;
                self.terminal_height = h;
                self.force_full_redraw = true;
                print!( "\x1b[2J\x1b[H" );
            }
        }

        if self.context_menu.is_some()
            || self.confirm_instance_action.is_some()
            || self.confirm_remove_instance.is_some()
            || self.active_form.is_some()
            || self.certbot_prompt.is_some()
            || self.is_confirm_kill
            || self.confirm_system_action.is_some()
            || self.confirm_install_tool.is_some()
            || self.confirm_use_docker.is_some()
            || self.confirm_stop_service.is_some()
            || self.confirm_restart_service.is_some()
            || self.confirm_delete_registry.is_some()
            || self.confirm_delete_org.is_some()
            || self.confirm_start_new_instance.is_some()
            || self.confirm_clear_certificate.is_some()
        {
            return Ok(());
        }

        self.fetch_state_snapshot()
    }

    pub fn fetch_state_snapshot( &mut self ) -> Result<(), Box<dyn std::error::Error>>
    {
        let selected_instance_id = self.instances.get( self.selected_instance_index ).map( |p| p.id.clone() ).unwrap_or_default();
        let selected_instance = self.instances.get( self.selected_instance_index ).map( |p| p.id.as_str() ).unwrap_or( "" );
        let selected_pid = self.filtered_processes.get( self.selected_index ).map( |p| p.pid ).unwrap_or( 0 );
        let selected_service = self.filtered_services.get( self.selected_service_index ).map( |s| s.name.as_str() ).unwrap_or( "" );
        let log_lines_count = if self.selected_instance_tab == InstanceTab::InstanceLog || self.selected_instance_tab == InstanceTab::AetherLog { 100 } else { 30 };

        let view_mode_str = match( self.view_mode )
        {
            ViewMode::Processes => "processes",
            ViewMode::Instances => "instances",
            ViewMode::Services => "services",
            ViewMode::OS => "os",
            ViewMode::Settings => "settings",
            ViewMode::Certificates => "certificates",
            ViewMode::LogInspect => "instances"
        };

        let response = self.client.fetch_state(
            view_mode_str,
            selected_instance,
            selected_pid,
            selected_service,
            log_lines_count,
        )?;

        self.cpu_percentages = response.cpu_percentages;
        self.memory_stats = Some( response.memory_stats );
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
        if self.selected_certificate_index >= self.certificates.len() && !self.certificates.is_empty() {
            self.selected_certificate_index = self.certificates.len() - 1;
        }

        self.update_filtered_services();

        if( self.view_mode == ViewMode::Processes )
        {
            self.update_filtered_list();
        }
        else if( self.view_mode == ViewMode::Instances )
        {
            // Re-resolve selected_instance_index by ID to maintain stable selection
            if !selected_instance_id.is_empty() {
                if let Some(new_idx) = self.instances.iter().position(|p| p.id == selected_instance_id) {
                    self.selected_instance_index = new_idx;
                }
            }
            if( self.selected_instance_index >= self.instances.len() && !self.instances.is_empty() )
            {
                self.selected_instance_index = self.instances.len() - 1;
            }
        }

        Ok(())
    }

    fn update_filtered_list( &mut self )
    {
        let selected_pid = self.filtered_processes.get( self.selected_index ).map( |p| p.pid );

        if( self.filter_query.is_empty() )
        {
            self.filtered_processes = self.processes.clone();
        }
        else
        {
            let q = self.filter_query.to_lowercase();

            self.filtered_processes = self.processes
                .iter()
                .filter( |p| {
                    p.name.to_lowercase().contains( &q )
                        || p.pid.to_string().contains( &q )
                        || p.command.to_lowercase().contains( &q )
                })
                .cloned()
                .collect();
        }

        self.sort_processes();

        if let Some( pid ) = selected_pid {
            if let Some( new_idx ) = self.filtered_processes.iter().position( |p| p.pid == pid ) {
                self.selected_index = new_idx;
            }
        }

        if( self.selected_index >= self.filtered_processes.len() && !self.filtered_processes.is_empty() )
        {
            self.selected_index = self.filtered_processes.len() - 1;
        }
    }

    fn sort_processes( &mut self )
    {
        self.filtered_processes.sort_by( |a, b| {
            let cmp = match( self.sort_by )
            {
                SortBy::Pid => a.pid.cmp( &b.pid ),
                SortBy::Cpu => a.cpu.partial_cmp( &b.cpu ).unwrap_or( std::cmp::Ordering::Equal ),
                SortBy::Mem => a.mem.partial_cmp( &b.mem ).unwrap_or( std::cmp::Ordering::Equal ),
                SortBy::Rss => a.rss.cmp( &b.rss ),
                SortBy::Command => a.command.to_lowercase().cmp( &b.command.to_lowercase() )
            };

            if( self.sort_desc )
            {
                cmp.reverse()
            }
            else
            {
                cmp
            }
        });
    }

    fn update_filtered_services( &mut self )
    {
        let selected_name = self.filtered_services.get( self.selected_service_index ).map( |s| s.name.clone() );

        // 1. Filter
        self.filtered_services = self.services
            .iter()
            .filter( |s| {
                match( self.service_filter )
                {
                    ServiceFilter::All => true,
                    ServiceFilter::Active => s.active.to_lowercase() == "active",
                    ServiceFilter::Inactive => s.active.to_lowercase() != "active"
                }
            })
            .cloned()
            .collect();

        // 2. Sort
        self.filtered_services.sort_by( |a, b| {
            let cmp = match( self.service_sort )
            {
                ServiceSort::Name => a.name.to_lowercase().cmp( &b.name.to_lowercase() ),
                ServiceSort::Uptime => {
                    let a_up = aether_common::system::utils::calculate_uptime_secs(a.started_at.as_deref());
                    let b_up = aether_common::system::utils::calculate_uptime_secs(b.started_at.as_deref());
                    a_up.cmp(&b_up)
                }
            };

            if( self.service_sort_desc )
            {
                cmp.reverse()
            }
            else
            {
                cmp
            }
        });

        if let Some( name ) = selected_name {
            if let Some( new_idx ) = self.filtered_services.iter().position( |s| s.name == name ) {
                self.selected_service_index = new_idx;
            }
        }

        // Keep selection index bounded
        if( self.selected_service_index >= self.filtered_services.len() && !self.filtered_services.is_empty() )
        {
            self.selected_service_index = self.filtered_services.len() - 1;
        }
    }

    fn send_daemon_command( &self, endpoint: &str, body: webergency_stack_core::config::ConfigValue ) -> bool
    {
        self.client.send_command( endpoint, body )
    }

    fn show_status( &mut self, _msg: &str, _duration_ms: u64 )
    {
    }

    pub(crate) fn is_linux_host( &self ) -> bool
    {
        let name = self.os_name.to_lowercase();
        !name.is_empty() && !name.contains( "mac" ) && !name.contains( "darwin" ) && !name.contains( "windows" )
    }

    pub fn is_context_menu_active( &self ) -> bool
    {
        self.context_menu.is_some()
    }









    pub(crate) fn compute_render_diff(&mut self, final_buffer: &str) -> Option<String> {
        // Periodic keyframe check: at least once every 60 seconds, trigger a self-healing full screen refresh
        if self.last_keyframe.elapsed() >= Duration::from_secs(60) {
            self.force_full_redraw = true;
        }

        let current_lines: Vec<&str> = final_buffer.split('\n').map(|l| l.trim_end_matches('\r')).collect();

        if self.force_full_redraw || self.prev_screen_lines.is_empty() || self.prev_screen_lines.len() != current_lines.len() {
            self.prev_screen_lines = current_lines.into_iter().map(|s| s.to_string()).collect();
            self.last_keyframe = Instant::now();
            self.force_full_redraw = false;
            return Some(format!("\x1b[H{}", final_buffer));
        }

        // Count which lines changed
        let changed_indices: Vec<usize> = current_lines.iter().enumerate()
            .filter(|(idx, line)| self.prev_screen_lines.get(*idx).map(|s| s.as_str()) != Some(*line))
            .map(|(idx, _)| idx)
            .collect();

        if changed_indices.is_empty() {
            return None;
        }

        let total_lines = current_lines.len();
        // If 50% or more of the screen changed, promote to full render and restart keyframe timer
        let is_majority_changed = total_lines > 0 && (changed_indices.len() * 2 >= total_lines);

        if is_majority_changed {
            self.prev_screen_lines = current_lines.into_iter().map(|s| s.to_string()).collect();
            self.last_keyframe = Instant::now();
            self.force_full_redraw = false;
            Some(format!("\x1b[H{}", final_buffer))
        } else {
            use std::fmt::Write as _;
            let mut diff_buffer = String::new();
            for idx in changed_indices {
                let line = current_lines[idx];
                let _ = write!(diff_buffer, "\x1b[{};1H{}", idx + 1, line);
                if !line.ends_with("\x1b[K") {
                    diff_buffer.push_str("\x1b[K");
                }
            }

            diff_buffer.push_str("\x1b[H");
            self.prev_screen_lines = current_lines.into_iter().map(|s| s.to_string()).collect();
            Some(diff_buffer)
        }
    }

    pub fn render( &mut self )
    {
        let final_buffer = if let Some(ref editor) = self.editor_state {
            editor.render(self.terminal_width as usize, self.terminal_height as usize)
        } else if let Some(ref cap_editor) = self.capabilities_state {
            cap_editor.render(self.terminal_width as usize, self.terminal_height as usize)
        } else {
            let mut touch_regions = std::mem::take( &mut self.touch_regions );
            let buf = render::render( self, &mut touch_regions );
            self.touch_regions = touch_regions;
            buf
        };

        if let Some(output) = self.compute_render_diff(&final_buffer) {
            print!("{}", output);
            let _ = stdout().flush();
        }
    }






}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::types::MemoryStats;

    #[test]
    fn test_cpu_metrics_calculation()
    {
        let mut manager = TerminalManager::new();
        // 12 cpus with 50% load each = 600% total cpu load
        manager.cpu_percentages = vec![50.0; 12];
        manager.memory_stats = Some( MemoryStats {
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

        assert_eq!( num_cpus, 12 );
        assert_eq!( total_cpu_percent, 600.0 );
        assert_eq!( max_cpu_percent, 1200.0 );

        // Verify that render can be called without panic
        manager.render();
    }

    #[test]
    fn test_instance_status_event_with_started_at()
    {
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
        };
        manager.instances.push(inst);

        let started_timestamp = "2026-09-04T12:00:00Z".to_string();
        manager.handle_task_result(TaskResult::DaemonEvent(types::DaemonEvent::InstanceStatusChanged {
            id: "inst-1".to_string(),
            status: "RUNNING".to_string(),
            pid: Some(1234),
            started_at: Some(started_timestamp.clone()),
            uptime: None,
        }));

        assert_eq!(manager.instances[0].status, "RUNNING");
        assert_eq!(manager.instances[0].pid, Some(1234));
        assert_eq!(manager.instances[0].started_at, Some(started_timestamp));

        // When stopping
        manager.handle_task_result(TaskResult::DaemonEvent(types::DaemonEvent::InstanceStatusChanged {
            id: "inst-1".to_string(),
            status: "STOPPED".to_string(),
            pid: None,
            started_at: None,
            uptime: None,
        }));

        assert_eq!(manager.instances[0].status, "STOPPED");
        assert_eq!(manager.instances[0].started_at, None);
    }

    #[test]
    fn test_types_deserialization_without_uptime()
    {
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

        let parsed: types::InstanceInfo = webergency_stack_core::config::json::from_str(json_data).expect("Must deserialize");
        assert_eq!(parsed.id, "inst-1");
        assert_eq!(parsed.started_at, Some("2026-09-04T12:00:00Z".to_string()));
        assert_eq!(parsed.uptime, None);
    }

    #[test]
    fn test_differential_render_no_changes()
    {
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
        assert!(diff2.is_none(), "Identical frame must yield None (zero bytes)");
    }

    #[test]
    fn test_differential_render_single_line_change()
    {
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
    fn test_force_full_redraw()
    {
        let mut manager = TerminalManager::new();
        let frame = "LINE 1\r\nLINE 2";
        let _ = manager.compute_render_diff(frame);

        // Force full redraw
        manager.force_full_redraw = true;
        let diff = manager.compute_render_diff(frame);
        assert!(diff.is_some());
        let out = diff.unwrap();
        assert!(out.starts_with("\x1b[H"));
        assert!(out.contains("LINE 1"));
        assert!(out.contains("LINE 2"));
    }

    #[test]
    fn test_periodic_keyframe_triggers_full_redraw()
    {
        let mut manager = TerminalManager::new();
        let frame = "ROW A\r\nROW B";
        let _ = manager.compute_render_diff(frame);

        // No changes initially
        assert!(manager.compute_render_diff(frame).is_none());

        // Backdate last_keyframe by 61 seconds
        manager.last_keyframe = Instant::now() - Duration::from_secs(61);

        // Next render must trigger a keyframe (full redraw) even though lines haven't changed!
        let diff = manager.compute_render_diff(frame);
        assert!(diff.is_some(), "Keyframe timer must trigger full redraw");
        let out = diff.unwrap();
        assert!(out.starts_with("\x1b[H"));
        assert!(out.contains("ROW A"));
        assert!(out.contains("ROW B"));
    }

    #[test]
    fn test_threshold_promotes_to_full_render_and_resets_timer()
    {
        let mut manager = TerminalManager::new();
        let frame1 = "LINE 1\r\nLINE 2\r\nLINE 3\r\nLINE 4";
        let _ = manager.compute_render_diff(frame1);

        // Case A: 1 line changed out of 4 (25% < 50%) -> Differential mode, timer NOT reset
        manager.last_keyframe = Instant::now() - Duration::from_secs(30);
        let frame_sub_threshold = "LINE 1\r\nLINE 2 UPDATED\r\nLINE 3\r\nLINE 4";
        let diff_sub = manager.compute_render_diff(frame_sub_threshold).unwrap();
        assert!(diff_sub.contains("\x1b[2;1HLINE 2 UPDATED"));
        assert!(!diff_sub.contains("LINE 1"));
        assert!(manager.last_keyframe.elapsed() >= Duration::from_secs(29), "Sub-threshold diff must NOT reset timer");

        // Case B: 2 lines changed out of 4 (50% >= 50%) -> Promoted to full render, timer IS reset
        let frame_majority = "LINE 1\r\nLINE 2 CHANGED\r\nLINE 3 CHANGED\r\nLINE 4";
        let diff_maj = manager.compute_render_diff(frame_majority).unwrap();
        assert!(diff_maj.starts_with("\x1b[H"), "Majority change must be full render");
        assert!(diff_maj.contains("LINE 1"));
        assert!(diff_maj.contains("LINE 2 CHANGED"));
        assert!(diff_maj.contains("LINE 3 CHANGED"));
        assert!(diff_maj.contains("LINE 4"));
        assert!(manager.last_keyframe.elapsed() < Duration::from_secs(2), "Majority change must reset keyframe timer");
    }

    #[test]
    fn test_process_exited_clears_pid_and_uptime()
    {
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
    fn test_update_filtered_list_preserves_selected_pid()
    {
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
    fn test_update_filtered_services_preserves_selected_name()
    {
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
        assert_eq!(manager.filtered_services[manager.selected_service_index].name, "alpha.service");

        // Sort descending: beta at 0, alpha at 1
        manager.service_sort_desc = true;
        manager.update_filtered_services();

        // Selected index must follow "alpha.service" to index 1
        assert_eq!(manager.filtered_services[manager.selected_service_index].name, "alpha.service");
        assert_eq!(manager.selected_service_index, 1);
    }

    #[test]
    fn test_format_rss()
    {
        let manager = TerminalManager::new();
        assert_eq!(manager.format_rss(512), "512K");
        assert_eq!(manager.format_rss(1024), "1.0M");
        assert_eq!(manager.format_rss(2048), "2.0M");
        assert_eq!(manager.format_rss(2560), "2.5M");
        assert_eq!(manager.format_rss(1024 * 1024), "1.0G");
        assert_eq!(manager.format_rss(2 * 1024 * 1024), "2.0G");
    }
}

