use crate::terminal::{TerminalManager, TouchRegion, ClickAction};
use crate::terminal::dialog::draw_confirm_dialog;

pub fn draw_dialog_content(
    mgr: &TerminalManager,
    start_x: usize,
    start_y: usize,
    dialog_width: usize,
    regions: &mut Vec<TouchRegion>,
) -> Option<(usize, usize, Vec<String>)> {
    if !mgr.is_confirm_kill {
        return None;
    }

    if let Some(proc) = mgr.filtered_processes.get(mgr.selected_index) {
        let title = " TERMINATE PROCESS ";
        let prompt = "Are you sure you want to send SIGKILL?";
        let target_name = format!("PID {} ({})", proc.pid, proc.command);

        let max_len = dialog_width - 6;
        let mut display_name = target_name.clone();
        if display_name.len() > max_len {
            display_name.truncate(max_len - 3);
            display_name.push_str("...");
        }

        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &display_name, prompt,
            mgr.confirm_kill_yes,
            ClickAction::ConfirmKill(true), ClickAction::ConfirmKill(false),
            regions
        );
        return Some((w, h, lines));
    }

    None
}
