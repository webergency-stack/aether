use crate::terminal::table::{self, SortDirection};
use crate::terminal::{ClickAction, SortBy, TerminalManager};
use aether_common::system::utils::format_duration_from_timestamp;
use webergency_stack_core::cli::tui::{
    AnsiStringExt as StringExt, DataTableRow, DataTableSpec, InteractiveHeader, PaginatorStyle,
    UiNode, format_uptime, update_scroll_offset,
};

pub fn build_left_header(
    mgr: &TerminalManager,
    left_width: usize,
) -> InteractiveHeader<ClickAction> {
    let cols = table::processes_columns();
    let layout = table::compute_layout(&cols, left_width);

    let sort_col = if mgr.process_tree_mode {
        None
    } else {
        Some(match mgr.sort_by {
            SortBy::Pid => 0,
            SortBy::Cpu => 2,
            SortBy::Mem => 3,
            SortBy::Rss => 4,
            SortBy::Command => 7,
        })
    };
    let sort_dir = if mgr.sort_desc {
        SortDirection::Desc
    } else {
        SortDirection::Asc
    };

    layout.build_interactive_header(&cols, 0, sort_col, sort_dir, |idx| match idx {
        0 | 1 => Some(ClickAction::SortProcesses(SortBy::Pid)),
        2 => Some(ClickAction::SortProcesses(SortBy::Cpu)),
        3 => Some(ClickAction::SortProcesses(SortBy::Mem)),
        4 => Some(ClickAction::SortProcesses(SortBy::Rss)),
        7 => Some(ClickAction::SortProcesses(SortBy::Command)),
        _ => None,
    })
}

pub fn build_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    update_scroll_offset(
        mgr.selected_index,
        &mut mgr.scroll_offset,
        view_height,
        mgr.filtered_processes.len(),
    );

    let cols = table::processes_columns();
    let layout = table::compute_layout(&cols, left_width);

    let scroll_offset = mgr.scroll_offset;
    let total_items = mgr.filtered_processes.len();
    let mut rows = Vec::with_capacity(view_height);

    for i in 0..view_height {
        let proc_index = scroll_offset + i;
        if proc_index < total_items {
            let proc = &mgr.filtered_processes[proc_index];
            let is_selected = proc_index == mgr.selected_index;

            let prefix = if is_selected { "·" } else { " " };
            let col_pid = format!("{}{}", prefix, proc.pid.to_string().pad_start(7));
            let col_ppid = proc.ppid.to_string();
            let col_cpu = format!("{:.1}%", proc.cpu);
            let col_mem = format!("{:.1}%", proc.mem);
            let col_rss = mgr.format_rss(proc.rss);
            let col_state = proc.state.chars().take(6).collect::<String>();
            let col_uptime = proc
                .started_at
                .as_deref()
                .map(|s| format_duration_from_timestamp(Some(s)))
                .or_else(|| proc.uptime.map(format_uptime))
                .unwrap_or_else(|| "-".to_string());

            let cmd_w = layout.width(7).max(1);
            let raw_cmd = if mgr.process_tree_mode {
                format!(
                    "{}{}",
                    mgr.process_tree_prefix_for_pid(proc.pid),
                    proc.command
                )
            } else {
                proc.command.clone()
            };
            let col_cmd = raw_cmd.chars().take(cmd_w).collect::<String>();

            let values = vec![
                col_pid, col_ppid, col_cpu, col_mem, col_rss, col_state, col_uptime, col_cmd,
            ];
            let row_str = layout.build_row(&cols, &values);
            let line = mgr.finalize_row_line(is_selected, &row_str, left_width);
            rows.push(DataTableRow::new(
                line,
                Some(ClickAction::SelectProcessRow(proc_index)),
            ));
        }
    }

    UiNode::DataTable(DataTableSpec {
        rows,
        scroll_offset,
        total_items,
        paginator_style: PaginatorStyle::MoreAboveBelow,
        empty_lines: Vec::new(),
        z_index: 0,
    })
}

pub fn build_right_pane(
    mgr: &mut TerminalManager,
    right_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    let max_scroll = mgr.selected_connections.len().saturating_sub(view_height);
    let scroll = mgr.right_pane_scroll.min(max_scroll);

    let mut lines = Vec::with_capacity(view_height);
    for i in 0..view_height {
        let conn_idx = scroll + i;
        let line = if conn_idx < mgr.selected_connections.len() {
            let conn = &mgr.selected_connections[conn_idx];
            let conn_line = mgr.format_connection_line_colored(conn, right_width);
            let conn_line_padded = format!(" {}", conn_line);
            mgr.finalize_row_line(false, &conn_line_padded, right_width)
        } else if i == 0 && mgr.selected_connections.is_empty() {
            let no_conn_msg = " \x1b[90m(no active internet connections)\x1b[0m";
            mgr.finalize_row_line(false, no_conn_msg, right_width)
        } else {
            String::new()
        };
        lines.push(line);
    }

    UiNode::Lines(lines)
}
