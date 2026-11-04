use crate::terminal::{TerminalManager, TouchRegion, ClickAction};
use crate::terminal::dialog::draw_confirm_dialog;

pub fn draw_dialog_content(
    mgr: &TerminalManager,
    start_x: usize,
    start_y: usize,
    dialog_width: usize,
    regions: &mut Vec<TouchRegion>,
) -> Option<(usize, usize, Vec<String>)> {
    if let Some((is_upgrade, ref cmd)) = mgr.confirm_system_action {
        let title = if is_upgrade { " SYSTEM DISTRO UPGRADE " } else { " SYSTEM PACKAGE UPDATE " };
        let prompt = "Are you sure you want to proceed?";
        
        let inner_width = dialog_width - 2;
        let target_name = if cmd.len() > inner_width - 10 {
            format!("Run: {}...", &cmd[0..(inner_width - 13)])
        } else {
            format!("Run: {}", cmd)
        };

        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, prompt,
            mgr.confirm_system_yes,
            ClickAction::ConfirmSystem(true), ClickAction::ConfirmSystem(false),
            regions
        );
        return Some((w, h, lines));
    }

    if let Some(_) = mgr.confirm_install_tool {
        let title = " INSTALL PODMAN CONTAINER TOOL ";
        let prompt = "Are you sure you want to install Podman?";
        let target_name = "Runs package manager installer natively.";

        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, target_name, prompt,
            mgr.confirm_install_yes,
            ClickAction::ConfirmInstall(true), ClickAction::ConfirmInstall(false),
            regions
        );
        return Some((w, h, lines));
    }

    if let Some(_) = mgr.confirm_use_docker {
        let title = " USE DOCKER CONTAINER TOOL ";
        let prompt = "Use Docker and suppress future Podman warnings?";
        let target_name = "Configures client settings permanently.";

        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, target_name, prompt,
            mgr.confirm_use_docker_yes,
            ClickAction::ConfirmUseDocker(true), ClickAction::ConfirmUseDocker(false),
            regions
        );
        return Some((w, h, lines));
    }

    None
}
