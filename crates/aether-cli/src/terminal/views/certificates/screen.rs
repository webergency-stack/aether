use crate::terminal::{TerminalManager, TouchRegion, ClickAction};
use crate::terminal::utils::StringExt;

pub fn draw_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
    regions: &mut Vec<TouchRegion>,
    header_y: usize,
) -> Vec<String> {
    crate::terminal::utils::calculate_scroll_offset(
        mgr.selected_certificate_index,
        &mut mgr.scroll_certificate_offset,
        view_height,
        mgr.certificates.len(),
    );
    let scroll_offset = mgr.scroll_certificate_offset;

    let name_width = left_width.saturating_sub(25).max(15);
    let exp_width = 24;

    let mut lines = Vec::new();
    for i in 0..view_height {
        let idx = scroll_offset + i;
        let line = if let Some(indicator) = mgr.check_paginator(i, scroll_offset, view_height, mgr.certificates.len(), left_width) {
            indicator
        } else if idx < mgr.certificates.len() {
            regions.push(TouchRegion {
                bounds_x: 0..left_width,
                bounds_y: (header_y + 1 + i)..(header_y + 2 + i),
                z_index: 0,
                action: ClickAction::SelectCertificateRow(idx),
            });
            let cert = &mgr.certificates[idx];
            let is_selected = idx == mgr.selected_certificate_index;

            let prefix = if is_selected { "·" } else { " " };
            let display_name = format!("{}{}", prefix, cert.name);
            let name_val = display_name.chars().take(name_width).collect::<String>().pad_end(name_width);
            let exp_val = cert.expiration.chars().take(exp_width).collect::<String>().pad_start(exp_width);
            
            let display_line = format!("{} {}", name_val, exp_val);
            mgr.finalize_row_line(is_selected, &display_line, left_width)
        } else {
            " ".repeat(left_width)
        };
        lines.push(line);
    }
    lines
}

pub fn draw_right_pane(
    mgr: &mut TerminalManager,
    right_width: usize,
    view_height: usize,
    _regions: &mut Vec<TouchRegion>,
    _header_y: usize,
) -> Vec<String> {
    let mut lines = Vec::new();

    if let Some(cert) = mgr.certificates.get(mgr.selected_certificate_index) {
        lines.push(format!(" \x1b[1;36mCERTIFICATE INFORMATION\x1b[0m"));
        lines.push(String::new());
        lines.push(format!("   \x1b[1mCertificate Name:\x1b[0m   {}", cert.name));
        lines.push(format!("   \x1b[1mExpiration Date:\x1b[0m    {}", cert.expiration));
        lines.push(String::new());
        lines.push(format!(" \x1b[1;33mCOVERED DOMAINS\x1b[0m"));
        lines.push(String::new());

        for domain in &cert.domains {
            lines.push(format!("   • {}", domain));
        }

        lines.push(String::new());
        lines.push(format!(" \x1b[1;35mAVAILABLE ACTIONS\x1b[0m"));
        lines.push(String::new());
        lines.push(format!("   \x1b[1m[x] Clear/Delete Certificate\x1b[0m"));
        lines.push(format!("       Removes this certificate from LetsEncrypt storage using certbot."));
        lines.push(format!("       Any enabled instances using these domains will prevent this."));
    } else {
        lines.push(format!(" \x1b[1;90mNo certificate selected\x1b[0m"));
    }

    let mut output = Vec::new();
    for i in 0..view_height {
        let line = if i < lines.len() {
            mgr.truncate_ansi(&lines[i], right_width).pad_end(right_width)
        } else {
            " ".repeat(right_width)
        };
        output.push(line);
    }
    output
}
