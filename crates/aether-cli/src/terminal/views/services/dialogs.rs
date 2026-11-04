use crate::terminal::{TerminalManager, TouchRegion, ClickAction};
use crate::terminal::dialog::draw_confirm_dialog;

pub fn draw_dialog_content(
    mgr: &TerminalManager,
    start_x: usize,
    start_y: usize,
    dialog_width: usize,
    regions: &mut Vec<TouchRegion>,
) -> Option<(usize, usize, Vec<String>)> {
    if let Some(ref name) = mgr.confirm_stop_service {
        let title = " STOP SERVICE ";
        let prompt = "Are you sure you want to stop this service?";
        let target_name = format!("Service: {}", name);

        let formatted_title = format!("\x1b[1;31m{}\x1b[0m", title); // Red title
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, prompt,
            mgr.confirm_stop_service_yes,
            ClickAction::ConfirmStopService(true), ClickAction::ConfirmStopService(false),
            regions
        );
        return Some((w, h, lines));
    }

    if let Some(ref name) = mgr.confirm_restart_service {
        let title = " RESTART SERVICE ";
        let prompt = "Are you sure you want to restart this service?";
        let target_name = format!("Service: {}", name);

        let formatted_title = format!("\x1b[1;33m{}\x1b[0m", title); // Yellow title
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, prompt,
            mgr.confirm_restart_service_yes,
            ClickAction::ConfirmRestartService(true), ClickAction::ConfirmRestartService(false),
            regions
        );
        return Some((w, h, lines));
    }

    None
}
