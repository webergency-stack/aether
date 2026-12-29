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

pub(crate) fn truncate_with_ellipsis(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let char_count = s.chars().count();
    if char_count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

pub(crate) fn format_kill_target(pid: u32, command: &str, dialog_width: usize) -> String {
    let target_name = format!("PID {} ({})", pid, command);
    let max_len = dialog_width.saturating_sub(6);
    truncate_with_ellipsis(&target_name, max_len)
}

pub(crate) fn format_system_action_target(cmd: &str, dialog_width: usize) -> String {
    let inner_width = dialog_width.saturating_sub(2);
    let max_cmd = inner_width.saturating_sub(10);
    format!("Run: {}", truncate_with_ellipsis(cmd, max_cmd))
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
                let display_name = format_kill_target(proc.pid, &proc.command, dialog_width);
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
                    title: " GENERATE TLS CERTIFICATE ".to_string(),
                    target_name: format!("Domain: {}", domain),
                    prompt: "Generate TLS certificate for aether-ingress?".to_string(),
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
                let target_name = format_system_action_target(cmd, dialog_width);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_with_ellipsis_utf8_and_narrow_widths() {
        // Multi-byte UTF-8 command that would panic on byte slicing
        let utf8_cmd = "🚀🔥✨éàü日本語コマンドを実行するとても長いコマンドライン引数です_追加の文字でさらに長くします";
        let killed = format_kill_target(4242, utf8_cmd, 54);
        assert!(killed.ends_with("..."));
        assert!(killed.chars().count() <= 48);

        let sys_target = format_system_action_target(utf8_cmd, 54);
        assert!(sys_target.starts_with("Run: "));
        assert!(sys_target.ends_with("..."));

        // Narrow dialog widths (< 15, < 10, < 4, 0) must never underflow or panic
        for width in [0, 1, 2, 5, 6, 8, 9, 10, 12, 13, 14, 15, 20] {
            let _ = format_kill_target(1, utf8_cmd, width);
            let _ = format_system_action_target(utf8_cmd, width);
        }

        assert_eq!(truncate_with_ellipsis("abcdef", 0), "");
        assert_eq!(truncate_with_ellipsis("abcdef", 2), "ab");
        assert_eq!(truncate_with_ellipsis("abcdef", 3), "abc");
        assert_eq!(truncate_with_ellipsis("abcdef", 5), "ab...");
        assert_eq!(truncate_with_ellipsis("abc", 5), "abc");
    }
}
