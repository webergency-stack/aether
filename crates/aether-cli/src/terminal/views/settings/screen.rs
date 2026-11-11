use crate::terminal::{ClickAction, SettingsFocus, TerminalManager};
use crate::types;
use webergency_stack_core::cli::tui::{
    AnsiStringExt as StringExt, DataTableRow, DataTableSpec, InteractiveLine, PaginatorStyle,
    SectionActionButton, SectionHeaderSpec, SizeSpec, UiNode, update_scroll_offset,
};

pub fn build_left_pane(
    mgr: &mut TerminalManager,
    _left_width: usize,
    _view_height: usize,
) -> UiNode<ClickAction> {
    let mut display_lines = vec![
        InteractiveLine::plain(String::new()),
        InteractiveLine::plain(format!(
            "  Container Runtime:    \x1b[1;37m{}\x1b[0m",
            mgr.configured_runtime
        )),
        InteractiveLine::plain(format!(
            "  API Bind Address:     \x1b[1;37m{}\x1b[0m",
            mgr.api_bind
        )),
        InteractiveLine::plain(format!(
            "  Instances Path:       \x1b[1;37m{}\x1b[0m",
            mgr.instances_path
        )),
        InteractiveLine::plain(format!(
            "  Default CPU Limit:    \x1b[1;37m{}\x1b[0m",
            mgr.cpu_limit
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".to_string())
        )),
        InteractiveLine::plain(format!(
            "  Default Memory Limit: \x1b[1;37m{}\x1b[0m",
            mgr.memory_limit
                .clone()
                .unwrap_or_else(|| "none".to_string())
        )),
        InteractiveLine::plain(String::new()),
    ];

    if mgr.active_form.is_none() {
        display_lines.push(
            InteractiveLine::plain(
                "  \x1b[90mPress \x1b[1m[e]\x1b[90m to Edit Daemon settings.\x1b[0m",
            )
            .with_span(2..36, 0, ClickAction::TriggerKey('e')),
        );
    }

    UiNode::InteractiveLines(display_lines)
}

pub fn build_right_pane(
    mgr: &mut TerminalManager,
    right_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    let num_regs = mgr.npm_registries.len();
    let ideal_h_reg = 2 + num_regs.max(1);
    let cap_h_reg = (view_height / 2).max(4);
    let h_reg = ideal_h_reg.min(cap_h_reg);
    let h_org = view_height.saturating_sub(h_reg).saturating_sub(1);

    let reg_list_h = h_reg.saturating_sub(2);
    update_scroll_offset(
        mgr.selected_registry_index,
        &mut mgr.scroll_registry_offset,
        reg_list_h,
        mgr.npm_registries.len(),
    );

    let org_list_h = h_org.saturating_sub(2);
    update_scroll_offset(
        mgr.selected_org_index,
        &mut mgr.scroll_org_offset,
        org_list_h,
        mgr.npm_organizations.len(),
    );

    // 1. NPM Registries Section
    let reg_header = UiNode::SectionHeader(SectionHeaderSpec {
        title: " \x1b[1;35mNPM REGISTRIES\x1b[0m".to_string(),
        button: Some(SectionActionButton {
            label: "+ Add".to_string(),
            focused: mgr.settings_focus == SettingsFocus::RegistriesAdd,
            z_index: 0,
            on_click: ClickAction::ClickAddRegistry,
        }),
    });

    let w_name = 16;
    let w_token = 18;
    let w_url = right_width.saturating_sub(w_name).saturating_sub(w_token);
    let reg_col_header = format!(
        "\x1b[4;90m{}{}{}\x1b[0m",
        " REGISTRY".pad_end(w_name),
        "URL".pad_end(w_url),
        "TOKEN".pad_end(w_token)
    );

    let mut reg_list: Vec<(&String, &types::NpmRegistryConfig)> =
        mgr.npm_registries.iter().collect();
    reg_list.sort_by_key(|(k, _)| *k);
    let reg_total = reg_list.len();
    let reg_scroll = mgr.scroll_registry_offset;
    let mut reg_rows = Vec::with_capacity(reg_list_h);

    for i in 0..reg_list_h {
        let reg_index = reg_scroll + i;
        if reg_index < reg_total {
            let (name, cfg) = reg_list[reg_index];
            let is_selected = mgr.settings_focus == SettingsFocus::RegistriesList
                && reg_index == mgr.selected_registry_index;

            let col_name_val = mgr.format_first_column(is_selected, name, w_name);
            let col_url_val = cfg
                .url
                .chars()
                .take(w_url)
                .collect::<String>()
                .pad_end(w_url);
            let token_masked = if let Some(ref token) = cfg.token {
                if token.len() > 6 {
                    format!("{}*****", &token[0..6])
                } else {
                    "*****".to_string()
                }
            } else {
                "none".to_string()
            };
            let col_token_val = token_masked
                .chars()
                .take(w_token)
                .collect::<String>()
                .pad_end(w_token);

            let row_str = format!("{}{}{}", col_name_val, col_url_val, col_token_val);
            let line = mgr.finalize_row_line(is_selected, &row_str, right_width);
            reg_rows.push(DataTableRow::new(
                line,
                Some(ClickAction::SelectRegistryRow(reg_index)),
            ));
        }
    }

    let reg_empty = mgr.finalize_row_line(
        false,
        " \x1b[90mNo NPM registries configured yet.\x1b[0m",
        right_width,
    );
    let reg_table = UiNode::DataTable(DataTableSpec {
        rows: reg_rows,
        scroll_offset: reg_scroll,
        total_items: reg_total,
        paginator_style: PaginatorStyle::MoreAboveBelow,
        empty_lines: vec![reg_empty],
        z_index: 0,
    });

    // 2. Organization Scopes Section
    let org_header = UiNode::SectionHeader(SectionHeaderSpec {
        title: " \x1b[1;35mORGANIZATION SCOPES\x1b[0m".to_string(),
        button: Some(SectionActionButton {
            label: "+ Add".to_string(),
            focused: mgr.settings_focus == SettingsFocus::OrganizationsAdd,
            z_index: 0,
            on_click: ClickAction::ClickAddOrg,
        }),
    });

    let w_scope = 24;
    let w_target = right_width.saturating_sub(w_scope);
    let org_col_header = format!(
        "\x1b[4;90m{}{}\x1b[0m",
        " NAMESPACE".pad_end(w_scope),
        "REGISTRY".pad_end(w_target)
    );

    let mut org_list: Vec<(&String, &String)> = mgr.npm_organizations.iter().collect();
    org_list.sort_by_key(|(k, _)| *k);
    let org_total = org_list.len();
    let org_scroll = mgr.scroll_org_offset;
    let mut org_rows = Vec::with_capacity(org_list_h);

    for i in 0..org_list_h {
        let org_index = org_scroll + i;
        if org_index < org_total {
            let (scope, reg_name) = org_list[org_index];
            let is_selected = mgr.settings_focus == SettingsFocus::OrganizationsList
                && org_index == mgr.selected_org_index;

            let col_scope_val = mgr.format_first_column(is_selected, scope, w_scope);
            let col_reg_val = reg_name
                .chars()
                .take(w_target)
                .collect::<String>()
                .pad_end(w_target);

            let row_str = format!("{}{}", col_scope_val, col_reg_val);
            let line = mgr.finalize_row_line(is_selected, &row_str, right_width);
            org_rows.push(DataTableRow::new(
                line,
                Some(ClickAction::SelectOrgRow(org_index)),
            ));
        }
    }

    let org_empty = mgr.finalize_row_line(
        false,
        " \x1b[90mNo organization scopes mapped yet.\x1b[0m",
        right_width,
    );
    let org_table = UiNode::DataTable(DataTableSpec {
        rows: org_rows,
        scroll_offset: org_scroll,
        total_items: org_total,
        paginator_style: PaginatorStyle::MoreAboveBelow,
        empty_lines: vec![org_empty],
        z_index: 0,
    });

    UiNode::VStack(vec![
        (SizeSpec::Fixed(1), reg_header),
        (SizeSpec::Fixed(1), UiNode::Lines(vec![reg_col_header])),
        (SizeSpec::Fixed(reg_list_h), reg_table),
        (SizeSpec::Fixed(1), UiNode::Empty),
        (SizeSpec::Fixed(1), org_header),
        (SizeSpec::Fixed(1), UiNode::Lines(vec![org_col_header])),
        (SizeSpec::Fill(1), org_table),
    ])
}
