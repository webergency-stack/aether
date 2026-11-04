use crate::terminal::{TerminalManager, TouchRegion, ClickAction, SettingsFocus};
use crate::terminal::utils::{StringExt};
use crate::types;

pub fn draw_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
    _regions: &mut Vec<TouchRegion>,
    _header_y: usize,
) -> Vec<String> {
    let display_lines = vec![
        String::new(),
        format!("  Container Runtime:    \x1b[1;37m{}\x1b[0m", mgr.configured_runtime),
        format!("  API Bind Address:     \x1b[1;37m{}\x1b[0m", mgr.api_bind),
        format!("  Instances Path:       \x1b[1;37m{}\x1b[0m", mgr.instances_path),
        format!("  Default CPU Limit:    \x1b[1;37m{}\x1b[0m", mgr.cpu_limit.map(|v| v.to_string()).unwrap_or_else(|| "none".to_string())),
        format!("  Default Memory Limit: \x1b[1;37m{}\x1b[0m", mgr.memory_limit.clone().unwrap_or_else(|| "none".to_string())),
        String::new(),
        if mgr.active_form.is_none() {
            "  \x1b[90mPress \x1b[1m[e]\x1b[90m to Edit Daemon settings.\x1b[0m".to_string()
        } else {
            String::new()
        },
    ];

    let mut output = Vec::new();
    for i in 0..view_height {
        let line = if i < display_lines.len() {
            mgr.truncate_ansi(&display_lines[i], left_width).pad_end(left_width)
        } else {
            " ".repeat(left_width)
        };
        output.push(line);
    }
    output
}

pub fn draw_right_pane(
    mgr: &mut TerminalManager,
    right_width: usize,
    view_height: usize,
    regions: &mut Vec<TouchRegion>,
    header_y: usize,
) -> Vec<String> {
    let num_regs = mgr.npm_registries.len();
    let ideal_h_reg = 2 + num_regs.max(1);
    let cap_h_reg = (view_height / 2).max(4);
    let h_reg = ideal_h_reg.min(cap_h_reg);
    let h_org = view_height.saturating_sub(h_reg).saturating_sub(1);

    // Scroll offset calculations
    let reg_list_h = h_reg.saturating_sub(2);
    crate::terminal::utils::calculate_scroll_offset(
        mgr.selected_registry_index,
        &mut mgr.scroll_registry_offset,
        reg_list_h,
        mgr.npm_registries.len(),
    );

    let org_list_h = h_org.saturating_sub(2);
    crate::terminal::utils::calculate_scroll_offset(
        mgr.selected_org_index,
        &mut mgr.scroll_org_offset,
        org_list_h,
        mgr.npm_organizations.len(),
    );

    let left_width = mgr.terminal_width as usize - right_width - 2;

    let mut output = Vec::new();

    for i in 0..view_height {
        let line;

        if i < h_reg {
            if i == 0 {
                let title_text = " \x1b[1;35mNPM REGISTRIES\x1b[0m";
                let add_btn = if mgr.settings_focus == SettingsFocus::RegistriesAdd {
                    "\x1b[1;36m+ Add\x1b[0m"
                } else {
                    "\x1b[90m+ Add\x1b[0m"
                };
                let title_visible = 15; 
                let btn_visible = 5;
                let space_needed = right_width.saturating_sub(title_visible).saturating_sub(btn_visible).saturating_sub(2);
                let header_text = format!("{}{}{}  ", title_text, " ".repeat(space_needed), add_btn);
                line = mgr.truncate_ansi(&header_text, right_width).pad_end(right_width);

                let start_add_x = left_width + 2 + right_width.saturating_sub(7);
                regions.push(TouchRegion {
                    bounds_x: start_add_x..(left_width + 2 + right_width),
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 0,
                    action: ClickAction::ClickAddRegistry,
                });
            } else if i == 1 {
                let w_name = 16;
                let w_token = 18;
                let w_url = right_width.saturating_sub(w_name).saturating_sub(w_token);
                let col_reg_name = " REGISTRY".pad_end(w_name);
                let col_reg_url = "URL".pad_end(w_url);
                let col_reg_token = "TOKEN".pad_end(w_token);
                let reg_col_header = format!("\x1b[4;90m{}{}{}\x1b[0m", col_reg_name, col_reg_url, col_reg_token);
                line = mgr.truncate_ansi(&reg_col_header, right_width).pad_end(right_width);
            } else {
                let mut reg_list: Vec<(&String, &types::NpmRegistryConfig)> = mgr.npm_registries.iter().collect();
                reg_list.sort_by_key(|(k, _)| *k);

                let reg_index = mgr.scroll_registry_offset + i - 2;
                if mgr.scroll_registry_offset > 0 && i == 2 {
                    line = mgr.format_more_indicator(mgr.scroll_registry_offset + 1, true, right_width);
                } else if reg_list.len() > mgr.scroll_registry_offset + (h_reg - 2) && i == h_reg - 1 {
                    let remaining = reg_list.len() - (mgr.scroll_registry_offset + h_reg - 3);
                    line = mgr.format_more_indicator(remaining, false, right_width);
                } else if reg_index < reg_list.len() {
                    let (name, cfg) = reg_list[reg_index];
                    let is_selected = mgr.settings_focus == SettingsFocus::RegistriesList && reg_index == mgr.selected_registry_index;
                    
                    regions.push(TouchRegion {
                        bounds_x: (left_width + 2)..(left_width + 2 + right_width),
                        bounds_y: (header_y + 1 + i)..(header_y + 2 + i),
                        z_index: 0,
                        action: ClickAction::SelectRegistryRow(reg_index),
                    });

                    let w_name = 16;
                    let w_token = 18;
                    let w_url = right_width.saturating_sub(w_name).saturating_sub(w_token);

                    let col_name_val = mgr.format_first_column(is_selected, name, w_name);
                    let col_url_val = cfg.url.chars().take(w_url).collect::<String>().pad_end(w_url);
                    
                    let token_masked = if let Some(ref token) = cfg.token {
                        if token.len() > 6 {
                            format!("{}*****", &token[0..6])
                        } else {
                            "*****".to_string()
                        }
                    } else {
                        "none".to_string()
                    };
                    let col_token_val = token_masked.chars().take(w_token).collect::<String>().pad_end(w_token);

                    let row_str = format!("{}{}{}", col_name_val, col_url_val, col_token_val);
                    line = mgr.finalize_row_line(is_selected, &row_str, right_width);
                } else if reg_list.is_empty() && i == 2 {
                    let no_reg_msg = " \x1b[90mNo NPM registries configured yet.\x1b[0m";
                    line = mgr.finalize_row_line(false, no_reg_msg, right_width);
                } else {
                    line = " ".repeat(right_width);
                }
            }
        } else if i == h_reg {
            line = " ".repeat(right_width);
        } else {
            // Organizations/Scopes Section
            let j = i - h_reg - 1;
            if j == 0 {
                let title_text = " \x1b[1;35mORGANIZATION SCOPES\x1b[0m";
                let add_btn = if mgr.settings_focus == SettingsFocus::OrganizationsAdd {
                    "\x1b[1;36m+ Add\x1b[0m"
                } else {
                    "\x1b[90m+ Add\x1b[0m"
                };
                let title_visible = 20;
                let btn_visible = 5;
                let space_needed = right_width.saturating_sub(title_visible).saturating_sub(btn_visible).saturating_sub(2);
                let header_text = format!("{}{}{}  ", title_text, " ".repeat(space_needed), add_btn);
                line = mgr.truncate_ansi(&header_text, right_width).pad_end(right_width);

                let start_add_x = left_width + 2 + right_width.saturating_sub(7);
                regions.push(TouchRegion {
                    bounds_x: start_add_x..(left_width + 2 + right_width),
                    bounds_y: (header_y + 1 + i)..(header_y + 2 + i),
                    z_index: 0,
                    action: ClickAction::ClickAddOrg,
                });
            } else if j == 1 {
                let w_scope = 24;
                let w_target = right_width.saturating_sub(w_scope);
                let col_scope_name = " NAMESPACE".pad_end(w_scope);
                let col_target_reg = "REGISTRY".pad_end(w_target);
                let org_col_header = format!("\x1b[4;90m{}{}\x1b[0m", col_scope_name, col_target_reg);
                line = mgr.truncate_ansi(&org_col_header, right_width).pad_end(right_width);
            } else {
                let mut org_list: Vec<(&String, &String)> = mgr.npm_organizations.iter().collect();
                org_list.sort_by_key(|(k, _)| *k);

                let org_index = mgr.scroll_org_offset + j - 2;
                let max_j = view_height.saturating_sub(h_reg).saturating_sub(2);
                let org_view_height = view_height.saturating_sub(h_reg).saturating_sub(3);

                if mgr.scroll_org_offset > 0 && j == 2 {
                    line = mgr.format_more_indicator(mgr.scroll_org_offset + 1, true, right_width);
                } else if org_list.len() > mgr.scroll_org_offset + org_view_height && j == max_j {
                    let remaining = org_list.len() - (mgr.scroll_org_offset + org_view_height - 1);
                    line = mgr.format_more_indicator(remaining, false, right_width);
                } else if org_index < org_list.len() {
                    let (scope, reg_name) = org_list[org_index];
                    let is_selected = mgr.settings_focus == SettingsFocus::OrganizationsList && org_index == mgr.selected_org_index;
                    
                    regions.push(TouchRegion {
                        bounds_x: (left_width + 2)..(left_width + 2 + right_width),
                        bounds_y: (header_y + 1 + i)..(header_y + 2 + i),
                        z_index: 0,
                        action: ClickAction::SelectOrgRow(org_index),
                    });

                    let w_scope = 24;
                    let w_target = right_width.saturating_sub(w_scope);

                    let col_scope_val = mgr.format_first_column(is_selected, scope, w_scope);
                    let col_reg_val = reg_name.chars().take(w_target).collect::<String>().pad_end(w_target);

                    let row_str = format!("{}{}", col_scope_val, col_reg_val);
                    line = mgr.finalize_row_line(is_selected, &row_str, right_width);
                } else if org_list.is_empty() && j == 2 {
                    let no_org_msg = " \x1b[90mNo organization scopes mapped yet.\x1b[0m";
                    line = mgr.finalize_row_line(false, no_org_msg, right_width);
                } else {
                    line = " ".repeat(right_width);
                }
            }
        }

        output.push(line);
    }

    output
}
