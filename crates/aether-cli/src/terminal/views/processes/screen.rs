use crate::terminal::{TerminalManager, TouchRegion, ClickAction, SortBy};
use crate::terminal::utils::{format_uptime, format_duration_from_timestamp, StringExt};

pub fn draw_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
    regions: &mut Vec<TouchRegion>,
    header_y: usize,
) -> Vec<String> {
    crate::terminal::utils::calculate_scroll_offset(
        mgr.selected_index,
        &mut mgr.scroll_offset,
        view_height,
        mgr.filtered_processes.len(),
    );

    // Register column headers sorting click regions once
    register_sort_headers(regions, left_width, header_y);

    let mut lines = Vec::new();

    for i in 0..view_height {
        let proc_index = mgr.scroll_offset + i;
        let line = if mgr.scroll_offset > 0 && i == 0 {
            mgr.format_more_indicator(mgr.scroll_offset + 1, true, left_width)
        } else if mgr.filtered_processes.len() > mgr.scroll_offset + view_height && i == view_height - 1 {
            let remaining = mgr.filtered_processes.len() - (mgr.scroll_offset + view_height - 1);
            mgr.format_more_indicator(remaining, false, left_width)
        } else if proc_index < mgr.filtered_processes.len() {
            regions.push(TouchRegion {
                bounds_x: 0..left_width,
                bounds_y: (header_y + 1 + i)..(header_y + 2 + i),
                z_index: 0,
                action: ClickAction::SelectProcessRow(proc_index),
            });
            let proc = &mgr.filtered_processes[proc_index];
            let is_selected = proc_index == mgr.selected_index;

            let prefix = if is_selected { "·" } else { " " };
            let col_pid = format!("{}{}", prefix, proc.pid.to_string().pad_start(5));
            let col_ppid = if left_width >= 55 { proc.ppid.to_string().pad_start(6) } else { "".to_string() };
            let col_cpu = format!("{:.1}%", proc.cpu).pad_start(6);
            let col_mem = if left_width >= 48 { format!("{:.1}%", proc.mem).pad_start(6) } else { "".to_string() };
            let col_rss = if left_width >= 60 { mgr.format_rss(proc.rss).pad_start(8) } else { "".to_string() };
            let col_state = if left_width >= 52 { proc.state.chars().take(5).collect::<String>().pad_start(5) } else { "".to_string() };
            let uptime_str = proc.started_at.as_deref()
                .map(|s| format_duration_from_timestamp(Some(s)))
                .or_else(|| proc.uptime.map(format_uptime))
                .unwrap_or_else(|| "-".to_string());
            let col_uptime = if left_width >= 68 { uptime_str.pad_start(8) } else { "".to_string() };

            let mut parts = vec![col_pid];

            if !col_ppid.is_empty() { parts.push(col_ppid); }
            parts.push(col_cpu);
            if !col_mem.is_empty() { parts.push(col_mem); }
            if !col_rss.is_empty() { parts.push(col_rss); }
            if !col_state.is_empty() { parts.push(col_state); }
            if !col_uptime.is_empty() { parts.push(col_uptime); }

            let parts_len = parts.iter().map(|s| s.len()).sum::<usize>() + parts.len() - 1;
            let cmd_width = left_width.saturating_sub(parts_len).saturating_sub(1);
            
            let col_cmd = proc.command.chars().take(cmd_width).collect::<String>().pad_end(cmd_width);
            parts.push(col_cmd);

            let row_str = parts.join(" ");
            mgr.finalize_row_line(is_selected, &row_str, left_width)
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
        let line = if i < mgr.selected_connections.len() {
            let conn = &mgr.selected_connections[i];
            let conn_line = mgr.format_connection_line_colored(conn, right_width);
            let conn_line_padded = format!(" {}", conn_line);
            mgr.finalize_row_line(false, &conn_line_padded, right_width)
        } else if i == 0 && mgr.selected_connections.is_empty() {
            let no_conn_msg = " \x1b[90m(no active internet connections)\x1b[0m";
            mgr.finalize_row_line(false, no_conn_msg, right_width)
        } else {
            " ".repeat(right_width)
        };
        lines.push(line);
    }
    lines
}

fn register_sort_headers(regions: &mut Vec<TouchRegion>, left_width: usize, header_y: usize) {
    let mut current_offset = 1;
    regions.push(TouchRegion {
        bounds_x: current_offset..current_offset + 5,
        bounds_y: header_y..header_y + 1,
        z_index: 0,
        action: ClickAction::SortProcesses(SortBy::Pid),
    });
    current_offset += 6;

    if left_width >= 55 {
        regions.push(TouchRegion {
            bounds_x: current_offset..current_offset + 6,
            bounds_y: header_y..header_y + 1,
            z_index: 0,
            action: ClickAction::SortProcesses(SortBy::Pid), // Legacy mapped sorting key
        });
        current_offset += 7;
    }

    regions.push(TouchRegion {
        bounds_x: current_offset..current_offset + 6,
        bounds_y: header_y..header_y + 1,
        z_index: 0,
        action: ClickAction::SortProcesses(SortBy::Cpu),
    });
    current_offset += 7;

    if left_width >= 48 {
        regions.push(TouchRegion {
            bounds_x: current_offset..current_offset + 6,
            bounds_y: header_y..header_y + 1,
            z_index: 0,
            action: ClickAction::SortProcesses(SortBy::Mem),
        });
        current_offset += 7;
    }

    if left_width >= 60 {
        regions.push(TouchRegion {
            bounds_x: current_offset..current_offset + 8,
            bounds_y: header_y..header_y + 1,
            z_index: 0,
            action: ClickAction::SortProcesses(SortBy::Rss),
        });
        current_offset += 9;
    }

    if left_width >= 52 {
        current_offset += 6;
    }
    if left_width >= 68 {
        current_offset += 9;
    }

    regions.push(TouchRegion {
        bounds_x: current_offset..left_width,
        bounds_y: header_y..header_y + 1,
        z_index: 0,
        action: ClickAction::SortProcesses(SortBy::Command),
    });
}
