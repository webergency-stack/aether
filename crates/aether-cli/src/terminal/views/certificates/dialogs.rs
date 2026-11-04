use crate::terminal::{TerminalManager, TouchRegion, ClickAction};
use crate::terminal::dialog::draw_confirm_dialog;

pub fn draw_dialog_content(
    mgr: &mut TerminalManager,
    start_x: usize,
    start_y: usize,
    dialog_width: usize,
    regions: &mut Vec<TouchRegion>,
) -> Option<(usize, usize, Vec<String>)> {
    if let Some(ref name) = mgr.confirm_clear_certificate {
        let title = " CLEAR CERTIFICATE ";
        let prompt = "Are you sure you want to clear/delete this certificate?";
        let target_name = format!("Certificate: {}", name);
        let formatted_title = format!("\x1b[1;37m{}\x1b[0m", title);
        let (w, h, lines) = draw_confirm_dialog(
            start_x, start_y, dialog_width,
            &formatted_title, &target_name, prompt,
            mgr.confirm_clear_certificate_yes,
            ClickAction::ConfirmClearCertificate(true), ClickAction::ConfirmClearCertificate(false),
            regions
        );
        return Some((w, h, lines));
    }
    None
}
