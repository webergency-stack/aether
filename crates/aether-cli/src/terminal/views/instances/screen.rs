use crate::terminal::{TerminalManager, TouchRegion, ClickAction, InstanceTab};
use crate::terminal::utils::{format_uptime, format_duration_from_timestamp, StringExt};

pub fn draw_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
    regions: &mut Vec<TouchRegion>,
    header_y: usize,
) -> Vec<String> {
    let show_podman_warning = mgr.configured_runtime == "podman" && !mgr.has_podman && mgr.is_linux_host();

    let mut lines = Vec::new();

    if show_podman_warning {
        let warning_lines = if mgr.has_docker {
            vec![
                format!(" \x1b[1;31mWARNING: Podman is not installed on the remote Linux host!\x1b[0m"),
                String::new(),
                format!("   We prefer Podman for running sandbox instances."),
                format!("   However, Docker is currently available on this machine."),
                String::new(),
                format!("   \x1b[1;32mPress [i] to Install Podman Container Tool\x1b[0m"),
                format!("   \x1b[1;33mPress [d] to Use Docker Instead (Skip warning in future)\x1b[0m"),
            ]
        } else {
            vec![
                format!(" \x1b[1;31mWARNING: Neither Podman nor Docker is installed on the remote host!\x1b[0m"),
                String::new(),
                format!("   A container tool is required to supervise and run sandbox instances."),
                format!("   Would you like to install Podman on this machine?"),
                String::new(),
                format!("   \x1b[1;32mPress [i] to Install Podman Container Tool\x1b[0m"),
            ]
        };

        for i in 0..view_height {
            let line = if i < warning_lines.len() {
                mgr.truncate_ansi(&warning_lines[i], left_width).pad_end(left_width)
            } else {
                " ".repeat(left_width)
            };
            lines.push(line);
        }
    } else {
        crate::terminal::utils::calculate_scroll_offset(
            mgr.selected_instance_index,
            &mut mgr.scroll_instance_offset,
            view_height,
            mgr.instances.len(),
        );
        let scroll_offset = mgr.scroll_instance_offset;

        let cols = crate::terminal::table::instances_columns();
        let layout = crate::terminal::table::compute_layout(&cols, left_width.saturating_sub(1));

        for i in 0..view_height {
            let idx = scroll_offset + i;
            let line = if let Some(indicator) = mgr.check_paginator(i, scroll_offset, view_height, mgr.instances.len(), left_width) {
                indicator
            } else if idx < mgr.instances.len() {
                regions.push(TouchRegion {
                    bounds_x: 0..left_width,
                    bounds_y: (header_y + 1 + i)..(header_y + 2 + i),
                    z_index: 0,
                    action: ClickAction::SelectInstanceRow(idx),
                });
                let instance = &mgr.instances[idx];
                let is_selected = idx == mgr.selected_instance_index;

                let prefix = if is_selected { "·" } else { " " };
                let transitioning_activity = mgr.activities.iter().find(|act| {
                    (act.id == format!("start-{}", instance.id)
                        || act.id == format!("stop-{}", instance.id)
                        || act.id == format!("restart-{}", instance.id)
                        || act.id == format!("update-{}", instance.id))
                        && act.completed_at.is_none()
                });
                let status_icon = if let Some(act) = transitioning_activity {
                    let frames = ["◜", "◠", "◝", "◞", "◡", "◟"];
                    let spinner_char = frames[act.spinner_frame % frames.len()];
                    format!("\x1b[1;36m{}\x1b[0m", spinner_char)
                } else if instance.status == "STOPPING" || instance.status == "STARTING" || instance.status == "RESTARTING" || instance.status == "UPDATING" {
                    let frames = ["◜", "◠", "◝", "◞", "◡", "◟"];
                    let frame_idx = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() / 150) as usize % frames.len();
                    format!("\x1b[1;36m{}\x1b[0m", frames[frame_idx])
                } else if instance.status == "RUNNING" {
                    "\x1b[32m▶\x1b[0m".to_string()
                } else if instance.status == "PAUSED" {
                    "\x1b[33m⏸\x1b[0m".to_string()
                } else {
                    "\x1b[31m■\x1b[0m".to_string()
                };

                let mut display_name = instance.name.as_deref().unwrap_or(&instance.id).to_string();
                if let Some(ref rep) = instance.replicas {
                    if rep.count > 1 {
                        display_name = format!("{} [{}x {}]", display_name, rep.count, rep.mode);
                    }
                }

                let raw_pkg = instance.package.as_deref().unwrap_or("—");
                let cleaned_pkg = if raw_pkg.starts_with('@') {
                    if let Some(pos) = raw_pkg.find('/') {
                        raw_pkg[pos + 1..].to_string()
                    } else {
                        raw_pkg.to_string()
                    }
                } else {
                    raw_pkg.to_string()
                };

                let version_val = instance.version.clone();
                let uptime_val = if instance.status == "RUNNING" {
                    instance.started_at.as_deref()
                        .map(|s| format_duration_from_timestamp(Some(s)))
                        .or_else(|| instance.uptime.map(format_uptime))
                        .unwrap_or_else(|| "-".to_string())
                } else {
                    "-".to_string()
                };

                let cpu_val = if instance.status == "RUNNING" { format!("{:.1}%", instance.cpu) } else { "-".to_string() };
                let mem_val = if instance.status == "RUNNING" { format!("{:.1}%", instance.mem) } else { "-".to_string() };
                let rss_val = if instance.status == "RUNNING" { mgr.format_rss(instance.rss) } else { "-".to_string() };

                let values = vec![
                    status_icon,
                    display_name,
                    version_val,
                    cleaned_pkg,
                    uptime_val,
                    cpu_val,
                    mem_val,
                    rss_val,
                ];

                let table_row = layout.build_row(&cols, &values);
                let display_line = format!("{}{}", prefix, table_row);
                mgr.finalize_row_line(is_selected, &display_line, left_width)
            } else {
                " ".repeat(left_width)
            };
            lines.push(line);
        }
    }

    lines
}

pub fn draw_right_pane(
    mgr: &mut TerminalManager,
    right_width: usize,
    view_height: usize,
    regions: &mut Vec<TouchRegion>,
    header_y: usize,
) -> Vec<String> {
    let mut lines = Vec::new();

    if let Some(instance) = mgr.instances.get(mgr.selected_instance_index) {
        let history = &mgr.instance_history;
        let cpu_vals: Vec<f64> = history.iter().map(|h| h.cpu).collect();
        let rss_vals: Vec<f64> = history.iter().map(|h| h.rss as f64).collect();
        let mut w_sec = 5;
        let mut duration_label = "5s".to_string();

        if history.len() > 1 {
            let first = history.first().unwrap();
            let last = history.last().unwrap();
            let elapsed_seconds = ((last.timestamp - first.timestamp) / 1000).max(5);
            w_sec = elapsed_seconds.min(900);
            
            if w_sec < 60 {
                duration_label = format!("{}s", w_sec);
            } else {
                let mins = w_sec / 60;
                let secs = w_sec % 60;
                duration_label = if secs > 0 { format!("{}m {}s", mins, secs) } else { format!("{}m", mins) };
            }
        }

        let max_cpu = if !cpu_vals.is_empty() { cpu_vals.iter().copied().fold(0.0, f64::max) } else { 0.0 };
        let avg_cpu = if !cpu_vals.is_empty() { cpu_vals.iter().sum::<f64>() / cpu_vals.len() as f64 } else { 0.0 };
        let max_rss = if !rss_vals.is_empty() { rss_vals.iter().copied().fold(0.0, f64::max) } else { 0.0 };
        let avg_rss = if !rss_vals.is_empty() { rss_vals.iter().sum::<f64>() / rss_vals.len() as f64 } else { 0.0 };

        let cpu_chart_lines = mgr.draw_history_chart(history, "cpu", right_width, 1, 100.0, w_sec);
        let ram_chart_lines = mgr.draw_history_chart(history, "rss", right_width, 1, max_rss.max(524288.0), w_sec);

        let details_info_lines: Vec<String> = if mgr.selected_instance_tab == InstanceTab::Details {
            let transitioning_activity = mgr.activities.iter().find(|act| {
                (act.id == format!("start-{}", instance.id)
                    || act.id == format!("stop-{}", instance.id)
                    || act.id == format!("restart-{}", instance.id)
                    || act.id == format!("update-{}", instance.id))
                    && act.completed_at.is_none()
            });
            let status_col = if let Some(act) = transitioning_activity {
                format!("\x1b[1;36m{}\x1b[0m", act.action.to_uppercase())
            } else if instance.status == "STARTING" {
                "\x1b[1;36mSTARTING\x1b[0m".to_string()
            } else if instance.status == "STOPPING" {
                "\x1b[1;36mSTOPPING\x1b[0m".to_string()
            } else if instance.status == "RESTARTING" {
                "\x1b[1;36mRESTARTING\x1b[0m".to_string()
            } else if instance.status == "UPDATING" {
                "\x1b[1;36mUPDATING\x1b[0m".to_string()
            } else if instance.status == "RUNNING" {
                "\x1b[32mRUNNING\x1b[0m".to_string()
            } else {
                "\x1b[90mSTOPPED\x1b[0m".to_string()
            };
            let uptime_str = if instance.status == "RUNNING" {
                instance.started_at.as_deref()
                    .map(|s| format_duration_from_timestamp(Some(s)))
                    .or_else(|| instance.uptime.map(format_uptime))
                    .unwrap_or_else(|| "-".to_string())
            } else {
                "-".to_string()
            };
            let display_name = instance.name.as_deref().unwrap_or(&instance.id);
            let replicas_badge = if let Some(ref rep) = instance.replicas {
                if rep.count > 1 {
                    format!(" | \x1b[1m\x1b[33mREPLICAS:\x1b[0m {}x ({})", rep.count, rep.mode)
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            let health_badge = if let Some(ref h) = instance.health_status {
                let col = if h == "HEALTHY" {
                    "\x1b[32m"
                } else if h.starts_with("DEGRADED") {
                    "\x1b[33m"
                } else {
                    "\x1b[31m"
                };
                format!(" | \x1b[1m\x1b[33mHEALTH:\x1b[0m {}{}\x1b[0m", col, h)
            } else {
                String::new()
            };
            let line1 = format!("\x1b[1m\x1b[33mINSTANCE:\x1b[0m {} ({}) | \x1b[1m\x1b[33mPACKAGE:\x1b[0m {} | \x1b[1m\x1b[33mSTATUS:\x1b[0m {} | \x1b[1m\x1b[33mSBX ID:\x1b[0m {}{}{}| \x1b[1m\x1b[33mUPTIME:\x1b[0m {}", display_name, instance.id, instance.package.as_deref().unwrap_or("—"), status_col, instance.sandbox_id.map(|s| s.to_string()).unwrap_or_else(|| "-".to_string()), replicas_badge, health_badge, uptime_str);

            let line2 = format!("\x1b[1m\x1b[33mIMG:\x1b[0m {} | \x1b[1m\x1b[33mCMD:\x1b[0m {}", instance.image, instance.command.join(" "));

            let mut reg_domains = Vec::new();
            if let Some(ref ports) = instance.ports {
                for url in ports.values() {
                    if !url.is_empty() {
                        reg_domains.push(url.clone());
                    }
                }
            }
            let reg_domains_str = if reg_domains.is_empty() { "(none)".to_string() } else { reg_domains.join(", ") };
            let line3 = format!("\x1b[1m\x1b[33mENDPOINTS:\x1b[0m {}", reg_domains_str);

            let line4 = format!("\x1b[1m\x1b[33mOUTBOUND:\x1b[0m {} | \x1b[1m\x1b[33mIPS:\x1b[0m {}", instance.domains.join(", "), instance.ips.join(", "));

            let mut list = vec![line1, line2, line3, line4];

            if let Some(ref rep_details) = instance.replica_details {
                if !rep_details.is_empty() {
                    let rep_cfg = instance.replicas.as_ref();
                    let count = rep_details.len();
                    let mode = rep_cfg.map(|r| r.mode.as_str()).unwrap_or("process");
                    let hash_info = rep_cfg.and_then(|r| r.hash.as_deref())
                        .map(|h| format!(", hash: {}", h))
                        .unwrap_or_default();
                    list.push(format!("\x1b[1m\x1b[33mREPLICAS ({}x {}{}) :\x1b[0m", count, mode, hash_info));
                    for rep in rep_details {
                        let slot_str = rep.slot.map(|s| format!("Slot #{}", s)).unwrap_or_else(|| "-".to_string());
                        let status_bullet = match rep.status.as_str() {
                            "RUNNING" => "\x1b[32m● RUNNING\x1b[0m",
                            "STOPPED" => "\x1b[31m■ STOPPED\x1b[0m",
                            "STARTING" => "\x1b[36m▲ STARTING\x1b[0m",
                            _ => &rep.status,
                        };
                        let health_bullet = match rep.health_status.as_deref() {
                            Some("HEALTHY") => " \x1b[32m[HEALTHY]\x1b[0m",
                            Some("UNHEALTHY") => " \x1b[31m[UNHEALTHY]\x1b[0m",
                            Some("STARTING") => " \x1b[36m[STARTING]\x1b[0m",
                            Some(s) if s.starts_with("DEGRADED") => " \x1b[33m[DEGRADED]\x1b[0m",
                            Some(_) => "",
                            None => "",
                        };
                        let rss_str = mgr.format_rss(rep.rss);
                        let cpu_str = format!("{:.1}%", rep.cpu);
                        let cname = if rep.container_name.len() > 24 {
                            format!("{}...", &rep.container_name[..21])
                        } else {
                            rep.container_name.clone()
                        };
                        list.push(format!("  \x1b[90m•\x1b[0m [{}] {:<8} ({}:{})  {:<24}  {}{:<12}  {:<9} {}",
                            rep.index,
                            slot_str,
                            rep.ip,
                            rep.port,
                            cname,
                            status_bullet,
                            health_bullet,
                            rss_str,
                            cpu_str,
                        ));
                    }
                }
            }

            let live_cpu_text = if instance.status == "RUNNING" { format!("{:.1}%", instance.cpu) } else { "-".to_string() };
            let line_cpu = format!("\x1b[1m\x1b[35mCPU:\x1b[0m {} | \x1b[1m\x1b[35mHISTORY ({}):\x1b[0m Max: {:.1}% | Avg: {:.1}%", live_cpu_text, duration_label, max_cpu, avg_cpu);
            let line_cpu_chart = cpu_chart_lines.get(0).cloned().unwrap_or_default();

            let live_rss_text = if instance.status == "RUNNING" { mgr.format_rss(instance.rss) } else { "-".to_string() };
            let max_rss_str = if max_rss > 0.0 { mgr.format_rss(max_rss as u64) } else { "-".to_string() };
            let avg_rss_str = if avg_rss > 0.0 { mgr.format_rss(avg_rss as u64) } else { "-".to_string() };
            let line_ram = format!("\x1b[1m\x1b[36mRAM:\x1b[0m {} | \x1b[1m\x1b[36mHISTORY ({}):\x1b[0m Max: {} | Avg: {}", live_rss_text, duration_label, max_rss_str, avg_rss_str);
            let line_ram_chart = ram_chart_lines.get(0).cloned().unwrap_or_default();

            let conn_strings: Vec<String> = mgr.selected_connections.iter().map(|c| {
                if !c.remote.is_empty() && c.remote != "N/A" {
                    format!("\x1b[32m{}\x1b[0m {}->{}", c.protocol.to_uppercase(), c.local, c.remote)
                } else {
                    format!("\x1b[90m{} {} ({})\x1b[0m", c.protocol.to_uppercase(), c.local, c.state)
                }
            }).collect();
            let conns_list = if conn_strings.is_empty() { "(none)".to_string() } else { conn_strings.join(", ") };
            let line_net = format!("\x1b[1m\x1b[33mNET:\x1b[0m {}", conns_list);

            let line_log_hdr = "\x1b[1m\x1b[34mLIVE LOG TAIL (instance.log):\x1b[0m".to_string();

            list.push(line_cpu);
            list.push(line_cpu_chart);
            list.push(line_ram);
            list.push(line_ram_chart);
            list.push(line_net);
            list.push(line_log_hdr);

            list
        } else {
            Vec::new()
        };

        for i in 0..view_height {
            let line = if i == 0 {
                // Register detail tabs touch bounds
                let rx_start = right_width.saturating_sub(75).max(0);
                regions.push(TouchRegion {
                    bounds_x: (right_width - rx_start).saturating_sub(62)..(right_width - rx_start).saturating_sub(51),
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::Details),
                });
                regions.push(TouchRegion {
                    bounds_x: (right_width - rx_start).saturating_sub(47)..(right_width - rx_start).saturating_sub(33),
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::Networking),
                });
                regions.push(TouchRegion {
                    bounds_x: (right_width - rx_start).saturating_sub(29)..(right_width - rx_start).saturating_sub(15),
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::InstanceLog),
                });
                regions.push(TouchRegion {
                    bounds_x: (right_width - rx_start).saturating_sub(11)..(right_width - rx_start).saturating_sub(0),
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::AetherLog),
                });

                // Workaround exact touch calculations inside layout widths
                let rx_actual_start = mgr.terminal_width as usize - right_width + 3;
                regions.push(TouchRegion {
                    bounds_x: rx_actual_start + 9..rx_actual_start + 20,
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::Details),
                });
                regions.push(TouchRegion {
                    bounds_x: rx_actual_start + 24..rx_actual_start + 38,
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::Networking),
                });
                regions.push(TouchRegion {
                    bounds_x: rx_actual_start + 42..rx_actual_start + 56,
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::InstanceLog),
                });
                regions.push(TouchRegion {
                    bounds_x: rx_actual_start + 60..rx_actual_start + 72,
                    bounds_y: (header_y + 1)..(header_y + 2),
                    z_index: 1,
                    action: ClickAction::SelectInstanceTab(InstanceTab::AetherLog),
                });

                let tab_details = if mgr.selected_instance_tab == InstanceTab::Details { "\x1b[7m\x1b[1m DETAILS \x1b[22m\x1b[27m" } else { " DETAILS " };
                let tab_net = if mgr.selected_instance_tab == InstanceTab::Networking { "\x1b[7m\x1b[1m NETWORKING \x1b[22m\x1b[27m" } else { " NETWORKING " };
                let tab_ilog = if mgr.selected_instance_tab == InstanceTab::InstanceLog { "\x1b[7m\x1b[1m INSTANCE LOG \x1b[22m\x1b[27m" } else { " INSTANCE LOG " };
                let tab_alog = if mgr.selected_instance_tab == InstanceTab::AetherLog { "\x1b[7m\x1b[1m AETHER LOG \x1b[22m\x1b[27m" } else { " AETHER LOG " };
                mgr.truncate_ansi(&format!("\x1b[1mTabs: [1]{} [2]{} [3]{} [a]{}\x1b[0m", tab_details, tab_net, tab_ilog, tab_alog), right_width)
            } else {
                match mgr.selected_instance_tab {
                    InstanceTab::Details => {
                        if i >= 1 && i <= details_info_lines.len() {
                            mgr.truncate_ansi(&details_info_lines[i - 1], right_width)
                        } else {
                            let header_count = details_info_lines.len() + 1;
                            let log_rows_count = view_height.saturating_sub(header_count);
                            let log_index = i.saturating_sub(header_count);

                            let visible_logs = if mgr.instance_log_lines.len() >= log_rows_count {
                                &mgr.instance_log_lines[mgr.instance_log_lines.len() - log_rows_count..]
                            } else {
                                &mgr.instance_log_lines[..]
                            };

                            if log_index < visible_logs.len() {
                                mgr.truncate_ansi(&visible_logs[log_index], right_width)
                            } else {
                                " ".repeat(right_width)
                            }
                        }
                    }
                    InstanceTab::Networking => {
                        let net_rows_count = view_height.saturating_sub(1);
                        let log_index = i.saturating_sub(1);

                        let visible_net = if mgr.instance_network_history.len() >= net_rows_count {
                            &mgr.instance_network_history[mgr.instance_network_history.len() - net_rows_count..]
                        } else {
                            &mgr.instance_network_history[..]
                        };

                        if log_index < visible_net.len() {
                            mgr.truncate_ansi(&visible_net[log_index], right_width)
                        } else {
                            " ".repeat(right_width)
                        }
                    }
                    InstanceTab::InstanceLog => {
                        let log_rows_count = view_height.saturating_sub(1);
                        let log_index = i.saturating_sub(1);

                        let visible_logs = if mgr.instance_log_lines.len() >= log_rows_count {
                            &mgr.instance_log_lines[mgr.instance_log_lines.len() - log_rows_count..]
                        } else {
                            &mgr.instance_log_lines[..]
                        };

                        if log_index < visible_logs.len() {
                            mgr.truncate_ansi(&visible_logs[log_index], right_width)
                        } else {
                            " ".repeat(right_width)
                        }
                    }
                    InstanceTab::AetherLog => {
                        let log_rows_count = view_height.saturating_sub(1);
                        let log_index = i.saturating_sub(1);

                        let visible_logs = if mgr.aether_log_lines.len() >= log_rows_count {
                            &mgr.aether_log_lines[mgr.aether_log_lines.len() - log_rows_count..]
                        } else {
                            &mgr.aether_log_lines[..]
                        };

                        if log_index < visible_logs.len() {
                            mgr.truncate_ansi(&visible_logs[log_index], right_width)
                        } else {
                            " ".repeat(right_width)
                        }
                    }
                }
            };
            lines.push(line);
        }
    } else {
        for _ in 0..view_height {
            lines.push(" ".repeat(right_width));
        }
    }

    lines
}
