use crate::terminal::{TerminalManager, TouchRegion, ClickAction};
use crate::terminal::utils::{format_uptime, format_duration_from_timestamp, StringExt};

pub fn draw_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
    regions: &mut Vec<TouchRegion>,
    header_y: usize,
) -> Vec<String> {
    crate::terminal::utils::calculate_scroll_offset(
        mgr.selected_service_index,
        &mut mgr.scroll_service_offset,
        view_height,
        mgr.filtered_services.len(),
    );
    let scroll_offset = mgr.scroll_service_offset;

    let service_name_width = left_width.saturating_sub(35).max(12);
    let show_load = left_width >= 35;
    let show_active = left_width >= 43;
    let show_sub = left_width >= 51;
    let show_uptime = left_width >= 59;

    let mut lines = Vec::new();
    for i in 0..view_height {
        let idx = scroll_offset + i;
        let line = if let Some(indicator) = mgr.check_paginator(i, scroll_offset, view_height, mgr.filtered_services.len(), left_width) {
            indicator
        } else if idx < mgr.filtered_services.len() {
            regions.push(TouchRegion {
                bounds_x: 0..left_width,
                bounds_y: (header_y + 1 + i)..(header_y + 2 + i),
                z_index: 0,
                action: ClickAction::SelectServiceRow(idx),
            });
            let service = &mgr.filtered_services[idx];
            let is_selected = idx == mgr.selected_service_index;

            let col_name_val = mgr.format_first_column(is_selected, &service.name, service_name_width);
            let load_val = if show_load { service.load.chars().take(8).collect::<String>().pad_start(8) } else { "".to_string() };
            
            let colored_active = if service.active == "active" {
                "\x1b[32mactive\x1b[0m"
            } else if service.active == "failed" {
                "\x1b[31mfailed\x1b[0m"
            } else {
                "\x1b[90minactive\x1b[0m"
            };
            let active_padding = " ".repeat(8usize.saturating_sub(service.active.len()));
            let active_val = if show_active { format!("{}{}", active_padding, colored_active) } else { "".to_string() };
            
            let sub_val = if show_sub { service.sub.chars().take(8).collect::<String>().pad_start(8) } else { "".to_string() };
            let formatted_uptime = if service.active == "active" {
                service.started_at.as_deref()
                    .map(|s| format_duration_from_timestamp(Some(s)))
                    .or_else(|| service.uptime.map(format_uptime))
                    .unwrap_or_else(|| "-".to_string())
            } else {
                "-".to_string()
            };
            let uptime_val = if show_uptime { formatted_uptime.pad_start(8) } else { "".to_string() };
            
            let mut row_parts = vec![col_name_val];
            if !load_val.is_empty() { row_parts.push(load_val); }
            if !active_val.is_empty() { row_parts.push(active_val); }
            if !sub_val.is_empty() { row_parts.push(sub_val); }
            if !uptime_val.is_empty() { row_parts.push(uptime_val); }
            
            let display_line = row_parts.join(" ");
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
    for i in 0..view_height {
        let line = if i < mgr.instance_log_lines.len() {
            let log_line = &mgr.instance_log_lines[i];
            mgr.truncate_ansi(log_line, right_width).pad_end(right_width)
        } else {
            " ".repeat(right_width)
        };
        lines.push(line);
    }
    lines
}
