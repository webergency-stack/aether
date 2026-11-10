use crate::terminal::{CertbotPromptState, ClickAction, InstanceAction, TerminalManager};
pub use webergency_stack_core::cli::tui::{
    ConfirmModalSpec, ConfirmResult, UiNode, handle_confirm_key,
};

#[derive(Debug, Clone)]
pub enum ConfirmKind {
    KillProcess,
    InstanceAction(InstanceAction),
    RemoveInstance(String),
    StartNewInstance(String),
    CertbotPrompt(CertbotPromptState),
    SystemAction { is_upgrade: bool, cmd: String },
    InstallTool,
    UseDocker,
    StopService(String),
    RestartService(String),
    DeleteRegistry(String),
    DeleteOrg(String),
    ClearCertificate(String),
}

#[derive(Debug, Clone)]
pub struct ConfirmDialog {
    pub kind: ConfirmKind,
    pub yes_selected: bool,
}

impl ConfirmDialog {
    pub fn new(kind: ConfirmKind, yes_selected: bool) -> Self {
        Self { kind, yes_selected }
    }

    pub fn build_modal_node(&self, mgr: &TerminalManager) -> Option<UiNode<ClickAction>> {
        let spec = match &self.kind {
            ConfirmKind::KillProcess => {
                let proc = mgr.filtered_processes.get(mgr.selected_index)?;
                let dialog_width = 54;
                let target_name = format!("PID {} ({})", proc.pid, proc.command);
                let max_len = dialog_width - 6;
                let mut display_name = target_name;
                if display_name.len() > max_len {
                    display_name.truncate(max_len - 3);
                    display_name.push_str("...");
                }
                ConfirmModalSpec {
                    min_width: dialog_width,
                    title: " TERMINATE PROCESS ".to_string(),
                    target_name: display_name,
                    prompt: "Are you sure you want to send SIGKILL?".to_string(),
                    yes_selected: self.yes_selected,
                    on_yes: ClickAction::ConfirmChoice(true),
                    on_no: ClickAction::ConfirmChoice(false),
                }
            }
            ConfirmKind::InstanceAction(action) => {
                let instance = mgr.instances.get(mgr.selected_instance_index)?;
                let title = match action {
                    InstanceAction::Stop => " STOP INSTANCE ",
                    InstanceAction::Restart => " RESTART INSTANCE ",
                };
                let prompt = format!(
                    "Are you sure you want to {}?",
                    match action {
                        InstanceAction::Stop => "stop this instance",
                        InstanceAction::Restart => "restart this instance",
                    }
                );
                ConfirmModalSpec {
                    min_width: 54,
                    title: title.to_string(),
                    target_name: format!(
                        "Instance: {}",
                        mgr.format_instance_display_name(&instance.id)
                    ),
                    prompt,
                    yes_selected: self.yes_selected,
                    on_yes: ClickAction::ConfirmChoice(true),
                    on_no: ClickAction::ConfirmChoice(false),
                }
            }
            ConfirmKind::RemoveInstance(name) => ConfirmModalSpec {
                min_width: 54,
                title: " REMOVE INSTANCE ".to_string(),
                target_name: format!("Instance: {}", mgr.format_instance_display_name(name)),
                prompt: "Are you sure you want to remove this instance?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::StartNewInstance(instance_id) => ConfirmModalSpec {
                min_width: 54,
                title: " START INSTANCE ".to_string(),
                target_name: format!(
                    "Instance: {}",
                    mgr.format_instance_display_name(instance_id)
                ),
                prompt: "Instance created. Start it now?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::CertbotPrompt(prompt_state) => {
                let domain = prompt_state.domains.get(prompt_state.current_domain_idx)?;
                ConfirmModalSpec {
                    min_width: 54,
                    title: " GENERATE SSL CERTIFICATE ".to_string(),
                    target_name: format!("Domain: {}", domain),
                    prompt: "Generate SSL certificate via certbot?".to_string(),
                    yes_selected: self.yes_selected,
                    on_yes: ClickAction::ConfirmChoice(true),
                    on_no: ClickAction::ConfirmChoice(false),
                }
            }
            ConfirmKind::SystemAction { is_upgrade, cmd } => {
                let dialog_width = 54;
                let title = if *is_upgrade {
                    " SYSTEM DISTRO UPGRADE "
                } else {
                    " SYSTEM PACKAGE UPDATE "
                };
                let inner_width = dialog_width - 2;
                let target_name = if cmd.len() > inner_width - 10 {
                    format!("Run: {}...", &cmd[0..(inner_width - 13)])
                } else {
                    format!("Run: {}", cmd)
                };
                ConfirmModalSpec {
                    min_width: dialog_width,
                    title: title.to_string(),
                    target_name,
                    prompt: "Are you sure you want to proceed?".to_string(),
                    yes_selected: self.yes_selected,
                    on_yes: ClickAction::ConfirmChoice(true),
                    on_no: ClickAction::ConfirmChoice(false),
                }
            }
            ConfirmKind::InstallTool => ConfirmModalSpec {
                min_width: 54,
                title: " INSTALL PODMAN CONTAINER TOOL ".to_string(),
                target_name: "Runs package manager installer natively.".to_string(),
                prompt: "Are you sure you want to install Podman?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::UseDocker => ConfirmModalSpec {
                min_width: 54,
                title: " USE DOCKER CONTAINER TOOL ".to_string(),
                target_name: "Configures client settings permanently.".to_string(),
                prompt: "Use Docker and suppress future Podman warnings?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::StopService(name) => ConfirmModalSpec {
                min_width: 54,
                title: "\x1b[1;31m STOP SERVICE \x1b[0m".to_string(),
                target_name: format!("Service: {}", name),
                prompt: "Are you sure you want to stop this service?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::RestartService(name) => ConfirmModalSpec {
                min_width: 54,
                title: "\x1b[1;33m RESTART SERVICE \x1b[0m".to_string(),
                target_name: format!("Service: {}", name),
                prompt: "Are you sure you want to restart this service?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::DeleteRegistry(name) => ConfirmModalSpec {
                min_width: 58,
                title: " DELETE NPM REGISTRY ".to_string(),
                target_name: format!("Registry: {}", name),
                prompt: "Are you sure you want to delete this registry?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::DeleteOrg(scope) => ConfirmModalSpec {
                min_width: 58,
                title: " DELETE SCOPE MAPPING ".to_string(),
                target_name: format!("Scope: {}", scope),
                prompt: "Are you sure you want to delete this scope mapping?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
            ConfirmKind::ClearCertificate(name) => ConfirmModalSpec {
                min_width: 54,
                title: " CLEAR CERTIFICATE ".to_string(),
                target_name: format!("Certificate: {}", name),
                prompt: "Are you sure you want to clear/delete this certificate?".to_string(),
                yes_selected: self.yes_selected,
                on_yes: ClickAction::ConfirmChoice(true),
                on_no: ClickAction::ConfirmChoice(false),
            },
        };

        Some(UiNode::ConfirmModal(spec))
    }
}
