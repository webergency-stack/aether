use crate::terminal::table::{self, SortDirection};
use crate::terminal::{ClickAction, ServiceSort, TerminalManager};
use aether_common::system::utils::format_duration_from_timestamp;
use webergency_stack_core::cli::tui::{
    DataTableRow, DataTableSpec, InteractiveHeader, PaginatorStyle, UiNode, format_uptime,
    update_scroll_offset,
};

pub fn build_left_header(
    mgr: &TerminalManager,
    left_width: usize,
) -> InteractiveHeader<ClickAction> {
    let cols = table::services_columns();
    let layout = table::compute_layout(&cols, left_width.saturating_sub(1));

    let sort_col = Some(match mgr.service_sort {
        ServiceSort::Name => 0,
        ServiceSort::Uptime => 4,
    });
    let sort_dir = if mgr.service_sort_desc {
        SortDirection::Desc
    } else {
        SortDirection::Asc
    };

    layout.build_interactive_header(&cols, 1, sort_col, sort_dir, |idx| match idx {
        0 => Some(ClickAction::SortServices(ServiceSort::Name)),
        4 => Some(ClickAction::SortServices(ServiceSort::Uptime)),
        _ => None,
    })
}

pub fn build_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    update_scroll_offset(
        mgr.selected_service_index,
        &mut mgr.scroll_service_offset,
        view_height,
        mgr.filtered_services.len(),
    );
    let scroll_offset = mgr.scroll_service_offset;
    let total_items = mgr.filtered_services.len();

    let cols = table::services_columns();
    let layout = table::compute_layout(&cols, left_width.saturating_sub(1));

    let mut rows = Vec::with_capacity(view_height);
    for i in 0..view_height {
        let idx = scroll_offset + i;
        if idx < total_items {
            let service = &mgr.filtered_services[idx];
            let is_selected = idx == mgr.selected_service_index;

            let unit_w = layout.width(0).max(2);
            let prefix = if is_selected { "·" } else { " " };
            let name_truncated: String = service
                .name
                .chars()
                .take(unit_w.saturating_sub(1))
                .collect();
            let col_name_val = format!("{}{}", prefix, name_truncated);
            let load_val = service.load.chars().take(8).collect::<String>();

            let colored_active = if service.active == "active" {
                "\x1b[32mactive\x1b[0m".to_string()
            } else if service.active == "failed" {
                "\x1b[31mfailed\x1b[0m".to_string()
            } else {
                "\x1b[90minactive\x1b[0m".to_string()
            };

            let sub_val = service.sub.chars().take(8).collect::<String>();
            let formatted_uptime = if service.active == "active" {
                service
                    .started_at
                    .as_deref()
                    .map(|s| format_duration_from_timestamp(Some(s)))
                    .or_else(|| service.uptime.map(format_uptime))
                    .unwrap_or_else(|| "-".to_string())
            } else {
                "-".to_string()
            };

            let values = vec![
                col_name_val,
                load_val,
                colored_active,
                sub_val,
                formatted_uptime,
            ];
            let display_line = layout.build_row(&cols, &values);
            let line = mgr.finalize_row_line(is_selected, &display_line, left_width);
            rows.push(DataTableRow::new(
                line,
                Some(ClickAction::SelectServiceRow(idx)),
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
    _right_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    let max_scroll = mgr.instance_log_lines.len().saturating_sub(view_height);
    let scroll = mgr.right_pane_scroll.min(max_scroll);
    let visible: Vec<String> = mgr
        .instance_log_lines
        .iter()
        .skip(scroll)
        .take(view_height)
        .cloned()
        .collect();
    UiNode::Lines(visible)
}
