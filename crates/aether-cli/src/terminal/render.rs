use crate::terminal::{TerminalManager, TouchRegion, ViewMode, ClickAction, ServiceFilter, ServiceSort, MenuColor, forms::{ActiveForm, Form}};
use crate::terminal::utils::{strip_ansi, StringExt};
use crate::terminal::views;
use crate::terminal::header_stats::render_header_stats;
use crate::terminal::table;

fn split_ansi_line_at(line: &str, split_col: usize) -> (String, String) {
    let mut left = String::new();
    let mut right = String::new();
    let mut visible_cols = 0;
    let mut in_ansi = false;
    let mut current_ansi = String::new();
    let mut active_style = String::new();
    let mut right_prepended = false;

    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            in_ansi = true;
            current_ansi.push(c);
            continue;
        }
        if in_ansi {
            current_ansi.push(c);
            if c == 'm' {
                in_ansi = false;

                if current_ansi == "\x1b[0m" {
                    active_style.clear();
                } else {
                    active_style.push_str(&current_ansi);
                }

                if visible_cols < split_col {
                    left.push_str(&current_ansi);
                } else {
                    if !right_prepended && !active_style.is_empty() {
                        right.push_str(&active_style);
                        right_prepended = true;
                    }
                    right.push_str(&current_ansi);
                }
                current_ansi.clear();
            }
            continue;
        }

        if visible_cols < split_col {
            left.push(c);
        } else {
            if !right_prepended && !active_style.is_empty() {
                right.push_str(&active_style);
                right_prepended = true;
            }
            right.push(c);
        }
        visible_cols += 1;
    }
    if !current_ansi.is_empty() {
        if visible_cols < split_col {
            left.push_str(&current_ansi);
        } else {
            if !right_prepended && !active_style.is_empty() {
                right.push_str(&active_style);
            }
            right.push_str(&current_ansi);
        }
    }
    (left, right)
}

pub fn render(mgr: &mut TerminalManager, touch_regions: &mut Vec<TouchRegion>) -> String {
    if mgr.view_mode == ViewMode::LogInspect {
        return views::logs::draw_screen(mgr, mgr.terminal_width as usize, mgr.terminal_height as usize);
    }

    let width = mgr.terminal_width as usize;
    let height = mgr.terminal_height;
    let show_split_screen = width >= 70 && mgr.view_mode != ViewMode::Processes;

    let left_width = if show_split_screen {
        if mgr.view_mode == ViewMode::Instances {
            width / 2
        } else {
            (width as f32 * 0.40) as usize
        }
    } else {
        width as usize
    };

    let right_width = if show_split_screen {
        (width as usize).saturating_sub(left_width).saturating_sub(2)
    } else {
        0
    };
    
    let mut buffer = String::new();

    let host_val = if !mgr.hostname.is_empty() { &mgr.hostname } else { "aether-host" };
    let os_val = if !mgr.os_name.is_empty() {
        format!("{} {}", mgr.os_name, mgr.os_version)
    } else {
        "Ubuntu 24.04".to_string()
    };

    // 1. Build clickable tabs for the top header row
    let mut tabs_str = String::new();
    let tabs = vec![
        (ViewMode::Processes, "Host"),
        (ViewMode::Instances, "Instances"),
        (ViewMode::Services, "Services"),
        (ViewMode::OS, "OS"),
        (ViewMode::Settings, "Settings"),
        (ViewMode::Certificates, "Certificates"),
    ];

    tabs_str.push_str("AETHER MONITOR │ ");

    // Register top tabs touch regions directly using helper
    let mut current_tab_x = 18;
    for (mode, label) in &tabs {
        let len = label.len() + 4; // "[ " + label + " ]"
        touch_regions.push(TouchRegion {
            bounds_x: current_tab_x..current_tab_x + len,
            bounds_y: 0..1,
            z_index: 0,
            action: ClickAction::SelectView(*mode),
        });
        current_tab_x += len + 2;
    }

    for (mode, label) in &tabs {
        let is_active = mgr.view_mode == *mode;
        let tab_text = if is_active {
            let color = match mode {
                ViewMode::Processes => "\x1b[1;96m",
                ViewMode::Instances => "\x1b[1;92m",
                ViewMode::Services => "\x1b[1;93m",
                ViewMode::OS => "\x1b[1;95m",
                ViewMode::Settings => "\x1b[1;94m",
                ViewMode::Certificates => "\x1b[1;91m",
                ViewMode::LogInspect => "\x1b[90m",
            };
            format!("{}[ {} ]\x1b[0m", color, label)
        } else {
            format!("\x1b[90m[ {} ]\x1b[0m", label)
        };
        tabs_str.push_str(&tab_text);
        tabs_str.push_str("  ");
    }

    let host_info = format!("│ \x1b[1;37m{}\x1b[0m \x1b[90m({})\x1b[0m", host_val, os_val);
    let header_left = format!("{}{}", tabs_str, host_info);
    let num_cpus = mgr.cpu_percentages.len();
    
    let compact_status = if mgr.view_mode != ViewMode::Processes {
        let left_visible = strip_ansi(&header_left).chars().count();
        let available_width = (width as usize).saturating_sub(left_visible).saturating_sub(4);
        if available_width < 22 {
            String::new()
        } else {
            let bar_width = if available_width >= 12 + 40 {
                20
            } else {
                let computed = available_width.saturating_sub(12) / 2;
                computed.max(5).min(20)
            };

            let total_cpu_percent: f64 = mgr.cpu_percentages.iter().sum();
            let max_cpu_percent = num_cpus as f64 * 100.0;
            let cpu_ratio = if max_cpu_percent > 0.0 { total_cpu_percent / max_cpu_percent } else { 0.0 };
            
            let cpu_bar = mgr.draw_bar("CPU", cpu_ratio * 100.0, bar_width + 5, false);
            let ram_bar = if let Some(ref mem) = mgr.memory_stats {
                let active_percent = if mem.total > 0 { (mem.active as f64 / mem.total as f64) * 100.0 } else { 0.0 };
                let reclaimable_percent = if mem.total > 0 { (mem.reclaimable as f64 / mem.total as f64) * 100.0 } else { 0.0 };
                mgr.draw_ram_bar("RAM[", "]", active_percent, reclaimable_percent, bar_width + 5, "RAM")
            } else {
                format!("RAM[{}]", " ".repeat(bar_width))
            };
            
            format!("{}  {}", cpu_bar, ram_bar)
        }
    } else {
        String::new()
    };

    let header_str = if !compact_status.is_empty() {
        let left_visible = strip_ansi(&header_left).chars().count();
        let right_visible = strip_ansi(&compact_status).chars().count();
        let space_needed = (width as usize).saturating_sub(left_visible).saturating_sub(right_visible);
        format!("{}{}{}", header_left, " ".repeat(space_needed), compact_status)
    } else {
        header_left
    };

    buffer.push_str(&mgr.truncate_ansi(&header_str, width as usize));
    buffer.push_str("\x1b[K\r\n");
    buffer.push_str("\x1b[K\r\n"); // Empty row below the header

    let stats = render_header_stats(mgr, width, height);

    if stats.show_header_stats {
        for line in stats.cpu_lines {
            buffer.push_str(&mgr.truncate_ansi(&line, width));
            buffer.push_str("\x1b[K\r\n");
        }
        buffer.push_str(&mgr.truncate_ansi(&stats.total_cpu_and_mem_row, width));
        buffer.push_str("\x1b[K\r\n");
        for line in stats.disk_lines {
            buffer.push_str(&mgr.truncate_ansi(&line, width));
            buffer.push_str("\x1b[K\r\n");
        }
        buffer.push_str(&mgr.truncate_ansi(&stats.summary_line, width));
        buffer.push_str("\x1b[K\r\n");
    }

    mgr.tick_activities();
    let activity_count = mgr.activities.len();

    let mut reserved_lines = if activity_count > 0 { 6 } else { 4 };
    if stats.show_header_stats {
        reserved_lines += stats.r + stats.r_disk + 2;
    }
    reserved_lines += activity_count;

    let view_height = (height as usize).saturating_sub(reserved_lines);
    let header_y = if stats.show_header_stats { stats.r + stats.r_disk + 4 } else { 2 };

    let left_header_line;
    let mut right_header_line = String::new();

    match mgr.view_mode {
        ViewMode::Processes => {
            let col_pid = "PID".pad_start(5);
            let col_ppid = if left_width >= 55 { "PPID".pad_start(6) } else { "".to_string() };
            let col_cpu = "CPU%".pad_start(6);
            let col_mem = if left_width >= 48 { "MEM%".pad_start(6) } else { "".to_string() };
            let col_rss = if left_width >= 60 { mgr.format_rss(0).pad_start(8) } else { "".to_string() };
            let col_state = if left_width >= 52 { "STATE".pad_start(5) } else { "".to_string() };
            let col_uptime = if left_width >= 68 { "UPTIME".pad_start(8) } else { "".to_string() };
            let mut header_parts = vec![col_pid];

            if !col_ppid.is_empty() { header_parts.push(col_ppid); }
            header_parts.push(col_cpu);
            if !col_mem.is_empty() { header_parts.push(col_mem); }
            if !col_rss.is_empty() { header_parts.push("RSS".pad_start(8)); }
            if !col_state.is_empty() { header_parts.push(col_state); }
            if !col_uptime.is_empty() { header_parts.push(col_uptime); }

            let parts_len = header_parts.iter().map(|s| s.len()).sum::<usize>() + header_parts.len() - 1;
            let cmd_width = left_width.saturating_sub(parts_len).saturating_sub(1);
            let col_cmd = "COMMAND".pad_end(cmd_width);
            header_parts.push(col_cmd);

            left_header_line = header_parts.join(" ");

            if show_split_screen {
                right_header_line = "PROCESS INTERNET CONNECTIONS (LSOF)".pad_end(right_width);
            }
        }
        ViewMode::Instances => {
            let inst_cols = table::instances_columns();
            let inst_layout = table::compute_layout(&inst_cols, left_width.saturating_sub(1));
            left_header_line = inst_layout.build_header(&inst_cols);

            if show_split_screen {
                right_header_line = "INSTANCE DETAILS & LIVE LOG TAIL".pad_end(right_width);
            }
        }
        ViewMode::Services => {
            let service_name_width = left_width.saturating_sub(35).max(12);
            let col_load = if left_width >= 35 { "LOAD".pad_start(8) } else { "".to_string() };
            let col_active = if left_width >= 43 { "ACTIVE".pad_start(8) } else { "".to_string() };
            let col_sub = if left_width >= 51 { "SUB".pad_start(8) } else { "".to_string() };
            let col_uptime = if left_width >= 59 { "UPTIME".pad_start(8) } else { "".to_string() };

            let mut header_parts = vec!["UNIT".pad_end(service_name_width.saturating_sub(1))];
            if !col_load.is_empty() { header_parts.push(col_load); }
            if !col_active.is_empty() { header_parts.push(col_active); }
            if !col_sub.is_empty() { header_parts.push(col_sub); }
            if !col_uptime.is_empty() { header_parts.push(col_uptime); }

            left_header_line = header_parts.join(" ");

            if show_split_screen {
                right_header_line = "SYSTEMD SERVICE STATUS & LOGS".pad_end(right_width);
            }
        }
        ViewMode::OS => {
            left_header_line = "HOST OS SYSTEM MAINTENANCE".pad_end(left_width);
            if show_split_screen {
                right_header_line = "SYSTEM SERVICE METRICS & HARDWARE".pad_end(right_width);
            }
        }
        ViewMode::Settings => {
            left_header_line = "GLOBAL DAEMON SETTINGS".pad_end(left_width);
            if show_split_screen {
                right_header_line = "NPM SCOPED REGISTRY CONFIGURATIONS".pad_end(right_width);
            }
        }
        ViewMode::Certificates => {
            left_header_line = "SSL CERTIFICATES ON HOST".pad_end(left_width);
            if show_split_screen {
                right_header_line = "CERTIFICATE DETAILS & COVERED DOMAINS".pad_end(right_width);
            }
        }
        ViewMode::LogInspect => {
            left_header_line = String::new();
        }
    }

    let raw_left_header = mgr.truncate_ansi(&format!(" {}", left_header_line), left_width).pad_end(left_width);
    let combined_header = if show_split_screen {
        let raw_right_header = mgr.truncate_ansi(&format!(" {}", right_header_line), right_width).pad_end(right_width);
        format!("\x1b[7m{}\x1b[27m  \x1b[7m{}\x1b[27m", raw_left_header, raw_right_header)
    } else {
        format!("\x1b[7m{}\x1b[27m", raw_left_header)
    };

    buffer.push_str(&combined_header);
    buffer.push_str("\x1b[K\r\n");

    // Render left & right panes using dynamic screen submodules
    let left_lines = match mgr.view_mode {
        ViewMode::Processes => views::processes::screen::draw_left_pane(mgr, left_width, view_height, touch_regions, header_y),
        ViewMode::Instances => views::instances::screen::draw_left_pane(mgr, left_width, view_height, touch_regions, header_y),
        ViewMode::Services => views::services::screen::draw_left_pane(mgr, left_width, view_height, touch_regions, header_y),
        ViewMode::OS => views::os::screen::draw_left_pane(mgr, left_width, view_height, touch_regions, header_y),
        ViewMode::Settings => views::settings::screen::draw_left_pane(mgr, left_width, view_height, touch_regions, header_y),
        ViewMode::Certificates => views::certificates::screen::draw_left_pane(mgr, left_width, view_height, touch_regions, header_y),
        ViewMode::LogInspect => Vec::new(),
    };

    let right_lines = if show_split_screen {
        match mgr.view_mode {
            ViewMode::Processes => views::processes::screen::draw_right_pane(mgr, right_width, view_height, touch_regions, header_y),
            ViewMode::Instances => views::instances::screen::draw_right_pane(mgr, right_width, view_height, touch_regions, header_y),
            ViewMode::Services => views::services::screen::draw_right_pane(mgr, right_width, view_height, touch_regions, header_y),
            ViewMode::OS => views::os::screen::draw_right_pane(mgr, right_width, view_height, touch_regions, header_y),
            ViewMode::Settings => views::settings::screen::draw_right_pane(mgr, right_width, view_height, touch_regions, header_y),
            ViewMode::Certificates => views::certificates::screen::draw_right_pane(mgr, right_width, view_height, touch_regions, header_y),
            ViewMode::LogInspect => Vec::new(),
        }
    } else {
        vec!["".to_string(); view_height]
    };

    for i in 0..view_height {
        let combined_row = if show_split_screen {
            let padded_left = mgr.truncate_ansi(&left_lines[i], left_width).pad_end(left_width);
            let padded_right = mgr.truncate_ansi(&right_lines[i], right_width).pad_end(right_width);
            format!("{}  {}", padded_left, padded_right)
        } else {
            mgr.truncate_ansi(&left_lines[i], left_width).pad_end(left_width)
        };
        
        buffer.push_str(&combined_row);
        buffer.push_str("\x1b[K\r\n");
    }

    // Footer Hotkeys Hint Text
    let footer_line = if mgr.is_filter_mode {
        format!(" \x1b[1mSEARCH FILTER:\x1b[0m {}█", mgr.filter_query)
    } else {
        let mut line = match mgr.view_mode {
            ViewMode::Processes => "\x1b[1m[/]\x1b[0m Search | \x1b[1m[k]\x1b[0m Kill Process | Sort: \x1b[1m[p]\x1b[0m PID \x1b[1m[c]\x1b[0m CPU \x1b[1m[m]\x1b[0m MEM \x1b[1m[r]\x1b[0m RSS \x1b[1m[n]\x1b[0m Name | \x1b[1m[s]\x1b[0m Rev".to_string(),
            ViewMode::Instances => "\x1b[1m[c]\x1b[0m Create Instance | \x1b[1m[u]\x1b[0m Update | \x1b[1m[x]\x1b[0m Remove | \x1b[1m[s]/[t]/[r]\x1b[0m Start/Stop/Restart | \x1b[1m[l]\x1b[0m Inspect Log | \x1b[1m[1-3]\x1b[0m Tabs".to_string(),
            ViewMode::Services => {
                let filter_str = match mgr.service_filter {
                    ServiceFilter::All => "ALL",
                    ServiceFilter::Active => "ACTIVE",
                    ServiceFilter::Inactive => "INACTIVE"
                };
                let sort_str = match mgr.service_sort {
                    ServiceSort::Name => if mgr.service_sort_desc { "NAME▼" } else { "NAME▲" },
                    ServiceSort::Uptime => if mgr.service_sort_desc { "UPTIME▼" } else { "UPTIME▲" }
                };
                format!("Filter: \x1b[1m[f]\x1b[0m ({}) | Sort: \x1b[1m[n]\x1b[0m Name \x1b[1m[t]\x1b[0m Uptime ({})", filter_str, sort_str)
            }
            ViewMode::OS => "Manage host operating system packages and updates".to_string(),
            ViewMode::Settings => "\x1b[1m[e]\x1b[0m Edit Settings | \x1b[1m[a]\x1b[0m Add NPM Scope | \x1b[1m[d]\x1b[0m Delete NPM Scope".to_string(),
            ViewMode::Certificates => "\x1b[1m[x]\x1b[0m Clear/Delete Certificate".to_string(),
            ViewMode::LogInspect => String::new(),
        };

        if mgr.view_mode == ViewMode::OS && mgr.is_linux_host() {
            line.push_str(" | \x1b[1m[u]\x1b[0m OS Update | \x1b[1m[g]\x1b[0m OS Upgrade");
        }
        let show_podman_warning = mgr.configured_runtime == "podman" && !mgr.has_podman && mgr.is_linux_host();
        if show_podman_warning && (mgr.view_mode == ViewMode::OS || mgr.view_mode == ViewMode::Instances) {
            line.push_str(" | \x1b[1m[i]\x1b[0m Install Podman");
            if mgr.has_docker {
                line.push_str(" | \x1b[1m[d]\x1b[0m Use Docker");
            }
        }
        line
    };

    buffer.push_str(&mgr.truncate_ansi(&footer_line, width as usize));
    buffer.push_str("\x1b[K");

    if activity_count > 0 {
        buffer.push_str("\r\n");
        let delimiter = "─".repeat(width as usize);
        buffer.push_str(&format!("\x1b[2;90m{}\x1b[0m", delimiter));
        buffer.push_str("\x1b[K\r\n");
        
        for (idx, act) in mgr.activities.iter().enumerate() {
            let line = act.render_line();
            let truncated = mgr.truncate_ansi(&line, width).pad_end(width);
            buffer.push_str(&truncated);
            if idx + 1 < activity_count {
                buffer.push_str("\x1b[K\r\n");
            } else {
                buffer.push_str("\x1b[K");
            }
        }
    }

    let mut raw_lines: Vec<String> = buffer.lines().map(|l| l.to_string()).collect();
    raw_lines.truncate(mgr.terminal_height as usize);
    while raw_lines.len() < mgr.terminal_height as usize {
        raw_lines.push(String::new());
    }
    let mut final_buffer = String::new();

    // 2. Delegate Active Dialog Overlay
    let dialog_res = match mgr.view_mode {
        ViewMode::Processes => views::processes::dialogs::draw_dialog_content(mgr, 0, 0, 54, touch_regions),
        ViewMode::Instances => {
            let width = if let Some(ref form) = mgr.active_form {
                match form {
                    ActiveForm::CreateInstance(_) | ActiveForm::UpdateInstance(_) | ActiveForm::PortVariables(_) => 66,
                    _ => 54,
                }
            } else {
                54
            };
            views::instances::dialogs::draw_dialog_content(mgr, 0, 0, width, touch_regions)
        }
        ViewMode::OS => views::os::dialogs::draw_dialog_content(mgr, 0, 0, 54, touch_regions),
        ViewMode::Settings => {
            let width = if mgr.confirm_delete_registry.is_some() || mgr.confirm_delete_org.is_some() {
                58
            } else if let Some(ref form) = mgr.active_form {
                match form {
                    ActiveForm::Registry(_) | ActiveForm::Org(_) => 66,
                    _ => 72,
                }
            } else {
                72
            };
            views::settings::dialogs::draw_dialog_content(mgr, 0, 0, width, touch_regions)
        }
        ViewMode::Services => views::services::dialogs::draw_dialog_content(mgr, 0, 0, 54, touch_regions),
        ViewMode::Certificates => views::certificates::dialogs::draw_dialog_content(mgr, 0, 0, 54, touch_regions),
        ViewMode::LogInspect => None,
    };

    if let Some((dialog_width, dialog_height, dialog_content)) = dialog_res {
        let center_y = (mgr.terminal_height as usize) / 2;
        let center_x = (mgr.terminal_width as usize) / 2;
        
        let start_y = center_y.saturating_sub(dialog_height / 2);
        let start_x = center_x.saturating_sub(dialog_width / 2);

        // Register TouchRegions again with exact center start coordinates
        touch_regions.clear();
        
        // Re-add top header tabs touch coordinates
        let mut current_tab_x = 18;
        for (mode, label) in &tabs {
            let len = label.len() + 4;
            touch_regions.push(TouchRegion {
                bounds_x: current_tab_x..current_tab_x + len,
                bounds_y: 0..1,
                z_index: 0,
                action: ClickAction::SelectView(*mode),
            });
            current_tab_x += len + 2;
        }

        // Re-evaluate dialog content with precise center start offsets
        let dialog_content_centered = match mgr.view_mode {
            ViewMode::Processes => views::processes::dialogs::draw_dialog_content(mgr, start_x, start_y, dialog_width, touch_regions).map(|r| r.2),
            ViewMode::Instances => views::instances::dialogs::draw_dialog_content(mgr, start_x, start_y, dialog_width, touch_regions).map(|r| r.2),
            ViewMode::OS => views::os::dialogs::draw_dialog_content(mgr, start_x, start_y, dialog_width, touch_regions).map(|r| r.2),
            ViewMode::Settings => views::settings::dialogs::draw_dialog_content(mgr, start_x, start_y, dialog_width, touch_regions).map(|r| r.2),
            ViewMode::Certificates => views::certificates::dialogs::draw_dialog_content(mgr, start_x, start_y, dialog_width, touch_regions).map(|r| r.2),
            _ => None,
        }.unwrap_or(dialog_content);

        let mut final_lines = Vec::new();
        for r in 0..mgr.terminal_height as usize {
            if r < raw_lines.len() {
                let plain_bg = strip_ansi(&raw_lines[r]);
                let bg_chars: Vec<char> = plain_bg.chars().collect();
                let mut padded_bg = bg_chars.clone();
                while padded_bg.len() < mgr.terminal_width as usize {
                    padded_bg.push(' ');
                }

                let line_str = if r >= start_y && r < start_y + dialog_height {
                    let dy = r - start_y;
                    let left_bg: String = padded_bg.iter().take(start_x).collect();
                    let right_bg: String = padded_bg.iter().skip(start_x + dialog_width).collect();
                    let dialog_line = &dialog_content_centered[dy];
                    
                    format!("\x1b[2;90m{}\x1b[0m{}\x1b[2;90m{}\x1b[0m", left_bg, dialog_line, right_bg)
                } else {
                    let full_bg: String = padded_bg.iter().collect();
                    format!("\x1b[2;90m{}\x1b[0m", full_bg)
                };
                final_lines.push(line_str);
            }
        }

        // Overlay context menu if present
        if let Some(ref menu) = mgr.context_menu {
            let max_opt_len = menu.options.iter().map(|o| o.label.len()).max().unwrap_or(0);
            let content_width = max_opt_len + 2;
            let menu_w = content_width + 2;
            let menu_h = menu.options.len() + 2;
            let draw_x = menu.x.min(mgr.terminal_width as usize - menu_w);
            let draw_y = menu.y.min(mgr.terminal_height as usize - menu_h);

            for (idx, _) in menu.options.iter().enumerate() {
                touch_regions.push(TouchRegion {
                    bounds_x: draw_x..(draw_x + menu_w),
                    bounds_y: (draw_y + 1 + idx)..(draw_y + 2 + idx),
                    z_index: 10,
                    action: ClickAction::ContextMenuOption(idx),
                });
            }

            let reset = "\x1b[0m";
            let border_color = "\x1b[1;36m"; // Cyan border
            let mut menu_lines = Vec::new();
            menu_lines.push(format!("{}┌{}┐{}", border_color, "─".repeat(content_width), reset));
            for (idx, opt) in menu.options.iter().enumerate() {
                let opt_padded = format!(" {}", opt.label).pad_end(content_width);
                let color_prefix = match opt.color {
                    MenuColor::Red => {
                        if idx == menu.selected_idx { "\x1b[1;30m\x1b[41m" } else { "\x1b[31m" }
                    }
                    MenuColor::Yellow => {
                        if idx == menu.selected_idx { "\x1b[1;30m\x1b[43m" } else { "\x1b[33m" }
                    }
                    MenuColor::Normal => {
                        if idx == menu.selected_idx { "\x1b[1;30m\x1b[46m" } else { "\x1b[37m" }
                    }
                };
                let line = format!("{}│{}{}\x1b[0m{}│{}", border_color, color_prefix, opt_padded, border_color, reset);
                menu_lines.push(line);
            }
            menu_lines.push(format!("{}└{}┘{}", border_color, "─".repeat(content_width), reset));

            for dy in 0..menu_h {
                let r = draw_y + dy;
                if r < final_lines.len() {
                    let (left_bg, rest) = split_ansi_line_at(&final_lines[r], draw_x);
                    let (_, right_bg) = split_ansi_line_at(&rest, menu_w);
                    let menu_line = &menu_lines[dy];

                    final_lines[r] = format!("{}\x1b[0m{}{}", left_bg, menu_line, right_bg);
                }
            }
        }

        // Overlay dropdown menu if present
        let mut dropdown_select = None;
        let mut dropdown_x = 0;
        let mut dropdown_y = 0;

        if let Some(ref active_form) = mgr.active_form {
            if let Some((select, rel_x, rel_y)) = active_form.open_dropdown() {
                dropdown_select = Some(select);
                dropdown_x = start_x + rel_x;
                dropdown_y = start_y + rel_y;
            }
        }

        if let Some(select) = dropdown_select {
            let total_opts = select.options.len();
            let active = select.active_idx;
            let window_size = 6;
            let start_opt_idx = if total_opts <= window_size {
                0
            } else {
                if active < window_size / 2 {
                    0
                } else if active >= total_opts - window_size / 2 {
                    total_opts - window_size
                } else {
                    active - window_size / 2
                }
            };

            let menu_w = 39;
            let menu_h = total_opts.min(window_size);

            for dy in 0..menu_h {
                let opt_idx = start_opt_idx + dy;
                if opt_idx < total_opts {
                    let r = dropdown_y + dy;
                    if r < final_lines.len() {
                        let opt_str = select.render_option(opt_idx, 39);
                        let (left_bg, rest) = split_ansi_line_at(&final_lines[r], dropdown_x);
                        let (_, right_bg) = split_ansi_line_at(&rest, menu_w);
                        final_lines[r] = format!("{}\x1b[0m{}{}", left_bg, opt_str, right_bg);
                    }
                }
            }
        }

        for (r, line) in final_lines.iter().enumerate() {
            final_buffer.push_str(line);
            if r + 1 < mgr.terminal_height as usize {
                final_buffer.push_str("\x1b[K\r\n");
            } else {
                final_buffer.push_str("\x1b[K");
            }
        }
    } else {
        let mut final_lines = raw_lines;
        if let Some(ref menu) = mgr.context_menu {
            let max_opt_len = menu.options.iter().map(|o| o.label.len()).max().unwrap_or(0);
            let content_width = max_opt_len + 2;
            let menu_w = content_width + 2;
            let menu_h = menu.options.len() + 2;
            let draw_x = menu.x.min(mgr.terminal_width as usize - menu_w);
            let draw_y = menu.y.min(mgr.terminal_height as usize - menu_h);

            for (idx, _) in menu.options.iter().enumerate() {
                touch_regions.push(TouchRegion {
                    bounds_x: draw_x..(draw_x + menu_w),
                    bounds_y: (draw_y + 1 + idx)..(draw_y + 2 + idx),
                    z_index: 10,
                    action: ClickAction::ContextMenuOption(idx),
                });
            }

            let reset = "\x1b[0m";
            let border_color = "\x1b[1;36m"; // Cyan border
            let mut menu_lines = Vec::new();
            menu_lines.push(format!("{}┌{}┐{}", border_color, "─".repeat(content_width), reset));
            for (idx, opt) in menu.options.iter().enumerate() {
                let opt_padded = format!(" {}", opt.label).pad_end(content_width);
                let color_prefix = match opt.color {
                    MenuColor::Red => {
                        if idx == menu.selected_idx { "\x1b[1;30m\x1b[41m" } else { "\x1b[31m" }
                    }
                    MenuColor::Yellow => {
                        if idx == menu.selected_idx { "\x1b[1;30m\x1b[43m" } else { "\x1b[33m" }
                    }
                    MenuColor::Normal => {
                        if idx == menu.selected_idx { "\x1b[1;30m\x1b[46m" } else { "\x1b[37m" }
                    }
                };
                let line = format!("{}│{}{}\x1b[0m{}│{}", border_color, color_prefix, opt_padded, border_color, reset);
                menu_lines.push(line);
            }
            menu_lines.push(format!("{}└{}┘{}", border_color, "─".repeat(content_width), reset));

            for dy in 0..menu_h {
                let r = draw_y + dy;
                if r < final_lines.len() {
                    let (left_bg, rest) = split_ansi_line_at(&final_lines[r], draw_x);
                    let (_, right_bg) = split_ansi_line_at(&rest, menu_w);
                    let menu_line = &menu_lines[dy];

                    final_lines[r] = format!("{}\x1b[0m{}{}", left_bg, menu_line, right_bg);
                }
            }
        }

        for (r, line) in final_lines.iter().enumerate() {
            final_buffer.push_str(line);
            if r + 1 < mgr.terminal_height as usize {
                final_buffer.push_str("\x1b[K\r\n");
            } else {
                final_buffer.push_str("\x1b[K");
            }
        }
    }

    final_buffer
}
