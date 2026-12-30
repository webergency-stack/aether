use crate::terminal::{ClickAction, InstanceTab, TerminalManager};
use aether_common::system::utils::format_duration_from_timestamp;
use webergency_stack_core::cli::tui::{
    DataTableRow, DataTableSpec, InteractiveLine, PaginatorStyle, RegexMatcher, SizeSpec,
    SubTabBarSpec, SubTabItem, UiNode, colorize_log_severity, format_uptime,
    highlight_regex_with_matcher, strip_ansi, update_scroll_offset,
};

fn filter_and_highlight_log_lines(lines: &[String], query: &str) -> (Vec<String>, usize) {
    if query.is_empty() {
        let colored: Vec<String> = lines.iter().map(|l| colorize_log_severity(l)).collect();
        let len = colored.len();
        return (colored, len);
    }

    let matcher = RegexMatcher::new(query);
    let mut matched = Vec::new();
    for line in lines {
        let clean = strip_ansi(line);
        if matcher.is_match(&clean) {
            matched.push(highlight_regex_with_matcher(
                &clean,
                &matcher,
                "\x1b[1;30;43m",
            ));
        }
    }
    let count = matched.len();
    (matched, count)
}

pub(crate) fn compute_history_window_secs(first_ts: u64, last_ts: u64) -> u64 {
    let elapsed_seconds = (last_ts.saturating_sub(first_ts) / 1000).max(5);
    elapsed_seconds.min(900)
}

pub(crate) fn format_replica_container_name(container_name: &str) -> String {
    crate::terminal::confirm::truncate_with_ellipsis(container_name, 24)
}

pub fn build_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    let show_podman_warning =
        mgr.configured_runtime == "podman" && !mgr.has_podman && mgr.is_linux_host();

    if show_podman_warning {
        let warning_lines = if mgr.has_docker {
            vec![
                InteractiveLine::plain(
                    " \x1b[1;31mWARNING: Podman is not installed on the remote Linux host!\x1b[0m",
                ),
                InteractiveLine::plain(String::new()),
                InteractiveLine::plain("   We prefer Podman for running sandbox instances."),
                InteractiveLine::plain(
                    "   However, Docker is currently available on this machine.",
                ),
                InteractiveLine::plain(String::new()),
                InteractiveLine::plain(
                    "   \x1b[1;32mPress [i] to Install Podman Container Tool\x1b[0m",
                )
                .with_span(3..45, 0, ClickAction::TriggerKey('i')),
                InteractiveLine::plain(
                    "   \x1b[1;33mPress [d] to Use Docker Instead (Skip warning in future)\x1b[0m",
                )
                .with_span(3..59, 0, ClickAction::TriggerKey('d')),
            ]
        } else {
            vec![
                InteractiveLine::plain(
                    " \x1b[1;31mWARNING: Neither Podman nor Docker is installed on the remote host!\x1b[0m",
                ),
                InteractiveLine::plain(String::new()),
                InteractiveLine::plain(
                    "   A container tool is required to supervise and run sandbox instances.",
                ),
                InteractiveLine::plain("   Would you like to install Podman on this machine?"),
                InteractiveLine::plain(String::new()),
                InteractiveLine::plain(
                    "   \x1b[1;32mPress [i] to Install Podman Container Tool\x1b[0m",
                )
                .with_span(3..45, 0, ClickAction::TriggerKey('i')),
            ]
        };

        return UiNode::InteractiveLines(warning_lines);
    }

    update_scroll_offset(
        mgr.selected_instance_index,
        &mut mgr.scroll_instance_offset,
        view_height,
        mgr.instances.len(),
    );
    let scroll_offset = mgr.scroll_instance_offset;
    let total_items = mgr.instances.len();

    let cols = crate::terminal::table::instances_columns();
    let layout = crate::terminal::table::compute_layout(&cols, left_width.saturating_sub(1));

    let mut rows = Vec::with_capacity(view_height);
    for i in 0..view_height {
        let idx = scroll_offset + i;
        if idx < total_items {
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
            } else if instance.status == "STOPPING"
                || instance.status == "STARTING"
                || instance.status == "RESTARTING"
                || instance.status == "UPDATING"
            {
                let frames = ["◜", "◠", "◝", "◞", "◡", "◟"];
                let frame_idx = (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
                    / 150) as usize
                    % frames.len();
                format!("\x1b[1;36m{}\x1b[0m", frames[frame_idx])
            } else if instance.status == "RUNNING" {
                "\x1b[32m▶\x1b[0m".to_string()
            } else if instance.status == "PAUSED" {
                "\x1b[33m⏸\x1b[0m".to_string()
            } else {
                "\x1b[31m■\x1b[0m".to_string()
            };

            let mut display_name = instance.name.as_deref().unwrap_or(&instance.id).to_string();
            if let Some(ref rep) = instance.replicas
                && rep.count > 1
            {
                display_name = format!("{} [{}x {}]", display_name, rep.count, rep.mode);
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
                instance
                    .started_at
                    .as_deref()
                    .map(|s| format_duration_from_timestamp(Some(s)))
                    .or_else(|| instance.uptime.map(format_uptime))
                    .unwrap_or_else(|| "-".to_string())
            } else {
                "-".to_string()
            };

            let cpu_val = if instance.status == "RUNNING" {
                format!("{:.1}%", instance.cpu)
            } else {
                "-".to_string()
            };
            let mem_val = if instance.status == "RUNNING" {
                format!("{:.1}%", instance.mem)
            } else {
                "-".to_string()
            };
            let rss_val = if instance.status == "RUNNING" {
                mgr.format_rss(instance.rss)
            } else {
                "-".to_string()
            };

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
            let line = mgr.finalize_row_line(is_selected, &display_line, left_width);
            rows.push(DataTableRow::new(
                line,
                Some(ClickAction::SelectInstanceRow(idx)),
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
    let Some(instance) = mgr.instances.get(mgr.selected_instance_index) else {
        return UiNode::Empty;
    };

    let sub_tabs = UiNode::SubTabBar(SubTabBarSpec {
        prefix: "Tabs: ".to_string(),
        tabs: vec![
            SubTabItem {
                key: "1".to_string(),
                label: "DETAILS".to_string(),
                active: mgr.selected_instance_tab == InstanceTab::Details,
                on_click: ClickAction::SelectInstanceTab(InstanceTab::Details),
            },
            SubTabItem {
                key: "2".to_string(),
                label: "NETWORKING".to_string(),
                active: mgr.selected_instance_tab == InstanceTab::Networking,
                on_click: ClickAction::SelectInstanceTab(InstanceTab::Networking),
            },
            SubTabItem {
                key: "3".to_string(),
                label: "PROCESS LOG".to_string(),
                active: mgr.selected_instance_tab == InstanceTab::InstanceLog,
                on_click: ClickAction::SelectInstanceTab(InstanceTab::InstanceLog),
            },
            SubTabItem {
                key: "4".to_string(),
                label: "AETHER LOG".to_string(),
                active: mgr.selected_instance_tab == InstanceTab::AetherLog,
                on_click: ClickAction::SelectInstanceTab(InstanceTab::AetherLog),
            },
        ],
        z_index: 1,
    });

    let body_height = view_height.saturating_sub(1);
    let mut body_lines = Vec::with_capacity(body_height);

    match mgr.selected_instance_tab {
        InstanceTab::Details => {
            let history = &mgr.instance_history;
            let cpu_vals: Vec<f64> = history.iter().map(|h| h.cpu).collect();
            let rss_vals: Vec<f64> = history.iter().map(|h| h.rss as f64).collect();
            let mut w_sec = 5;
            let mut duration_label = "5s".to_string();

            if history.len() > 1 {
                let first = history.first().unwrap();
                let last = history.last().unwrap();
                w_sec = compute_history_window_secs(first.timestamp, last.timestamp);

                if w_sec < 60 {
                    duration_label = format!("{}s", w_sec);
                } else {
                    let mins = w_sec / 60;
                    let secs = w_sec % 60;
                    duration_label = if secs > 0 {
                        format!("{}m {}s", mins, secs)
                    } else {
                        format!("{}m", mins)
                    };
                }
            }

            let max_cpu = if !cpu_vals.is_empty() {
                cpu_vals.iter().copied().fold(0.0, f64::max)
            } else {
                0.0
            };
            let avg_cpu = if !cpu_vals.is_empty() {
                cpu_vals.iter().sum::<f64>() / cpu_vals.len() as f64
            } else {
                0.0
            };
            let max_rss = if !rss_vals.is_empty() {
                rss_vals.iter().copied().fold(0.0, f64::max)
            } else {
                0.0
            };
            let avg_rss = if !rss_vals.is_empty() {
                rss_vals.iter().sum::<f64>() / rss_vals.len() as f64
            } else {
                0.0
            };

            let cpu_chart_lines =
                mgr.draw_history_chart(history, "cpu", right_width, 1, 100.0, w_sec);
            let ram_chart_lines = mgr.draw_history_chart(
                history,
                "rss",
                right_width,
                1,
                max_rss.max(524288.0),
                w_sec,
            );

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
                instance
                    .started_at
                    .as_deref()
                    .map(|s| format_duration_from_timestamp(Some(s)))
                    .or_else(|| instance.uptime.map(format_uptime))
                    .unwrap_or_else(|| "-".to_string())
            } else {
                "-".to_string()
            };
            let display_name = instance.name.as_deref().unwrap_or(&instance.id);
            let replicas_badge = if let Some(ref rep) = instance.replicas {
                if rep.count > 1 {
                    format!(
                        " | \x1b[1m\x1b[33mREPLICAS:\x1b[0m {}x ({})",
                        rep.count, rep.mode
                    )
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
            let line1 = format!(
                "\x1b[1m\x1b[33mINSTANCE:\x1b[0m {} ({}) | \x1b[1m\x1b[33mPACKAGE:\x1b[0m {} | \x1b[1m\x1b[33mSTATUS:\x1b[0m {} | \x1b[1m\x1b[33mSBX ID:\x1b[0m {}{}{}| \x1b[1m\x1b[33mUPTIME:\x1b[0m {}",
                display_name,
                instance.id,
                instance.package.as_deref().unwrap_or("—"),
                status_col,
                instance
                    .sandbox_id
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                replicas_badge,
                health_badge,
                uptime_str
            );

            let line2 = format!(
                "\x1b[1m\x1b[33mIMG:\x1b[0m {} | \x1b[1m\x1b[33mCMD:\x1b[0m {}",
                instance.image,
                instance.command.join(" ")
            );

            let mut reg_domains = Vec::new();
            if let Some(ref ports) = instance.ports {
                for url in ports.values() {
                    if !url.is_empty() {
                        reg_domains.push(url.clone());
                    }
                }
            }
            let reg_domains_str = if reg_domains.is_empty() {
                "(none)".to_string()
            } else {
                reg_domains.join(", ")
            };
            let line3 = format!("\x1b[1m\x1b[33mENDPOINTS:\x1b[0m {}", reg_domains_str);

            let line4 = format!(
                "\x1b[1m\x1b[33mOUTBOUND:\x1b[0m {} | \x1b[1m\x1b[33mIPS:\x1b[0m {}",
                instance.domains.join(", "),
                instance.ips.join(", ")
            );

            body_lines.push(line1);
            body_lines.push(line2);
            body_lines.push(line3);
            body_lines.push(line4);

            if let Some(ref diag) = instance.crash_diagnosis
                && !diag.is_empty()
            {
                let exit_badge = instance
                    .last_exit_code
                    .map(|code| format!(" (Exit {})", code))
                    .unwrap_or_default();
                let remediation = instance
                    .last_exit_code
                    .map(|code| {
                        let d = aether_common::system::utils::diagnose_exit_code(
                            code,
                            diag.contains("OOM"),
                        );
                        format!(" — \x1b[90m{}\x1b[0m", d.remediation)
                    })
                    .unwrap_or_default();
                body_lines.push(format!(
                    "\x1b[1m\x1b[31mCRASH DIAGNOSIS:\x1b[0m \x1b[31m{}{}\x1b[0m{}",
                    diag, exit_badge, remediation
                ));
            }

            if let Some(ref rep_details) = instance.replica_details
                && !rep_details.is_empty()
            {
                let rep_cfg = instance.replicas.as_ref();
                let count = rep_details.len();
                let mode = rep_cfg.map(|r| r.mode.as_str()).unwrap_or("process");
                let hash_info = rep_cfg
                    .and_then(|r| r.hash.as_deref())
                    .map(|h| format!(", hash: {}", h))
                    .unwrap_or_default();
                body_lines.push(format!(
                    "\x1b[1m\x1b[33mREPLICAS ({}x {}{}) :\x1b[0m",
                    count, mode, hash_info
                ));
                for rep in rep_details {
                    let slot_str = rep
                        .slot
                        .map(|s| format!("Slot #{}", s))
                        .unwrap_or_else(|| "-".to_string());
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
                    let cname = format_replica_container_name(&rep.container_name);
                    body_lines.push(format!(
                        "  \x1b[90m•\x1b[0m [{}] {:<8} ({}:{})  {:<24}  {}{:<12}  {:<9} {}",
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

            let live_cpu_text = if instance.status == "RUNNING" {
                format!("{:.1}%", instance.cpu)
            } else {
                "-".to_string()
            };
            let line_cpu = format!(
                "\x1b[1m\x1b[35mCPU:\x1b[0m {} | \x1b[1m\x1b[35mHISTORY ({}):\x1b[0m Max: {:.1}% | Avg: {:.1}%",
                live_cpu_text, duration_label, max_cpu, avg_cpu
            );
            let line_cpu_chart = cpu_chart_lines.first().cloned().unwrap_or_default();

            let live_rss_text = if instance.status == "RUNNING" {
                mgr.format_rss(instance.rss)
            } else {
                "-".to_string()
            };
            let max_rss_str = if max_rss > 0.0 {
                mgr.format_rss(max_rss as u64)
            } else {
                "-".to_string()
            };
            let avg_rss_str = if avg_rss > 0.0 {
                mgr.format_rss(avg_rss as u64)
            } else {
                "-".to_string()
            };
            let line_ram = format!(
                "\x1b[1m\x1b[36mRAM:\x1b[0m {} | \x1b[1m\x1b[36mHISTORY ({}):\x1b[0m Max: {} | Avg: {}",
                live_rss_text, duration_label, max_rss_str, avg_rss_str
            );
            let line_ram_chart = ram_chart_lines.first().cloned().unwrap_or_default();

            let conn_strings: Vec<String> = mgr
                .selected_connections
                .iter()
                .map(|c| {
                    if !c.remote.is_empty() && c.remote != "N/A" {
                        format!(
                            "\x1b[32m{}\x1b[0m {}->{}",
                            c.protocol.to_uppercase(),
                            c.local,
                            c.remote
                        )
                    } else {
                        format!(
                            "\x1b[90m{} {} ({})\x1b[0m",
                            c.protocol.to_uppercase(),
                            c.local,
                            c.state
                        )
                    }
                })
                .collect();
            let conns_list = if conn_strings.is_empty() {
                "(none)".to_string()
            } else {
                conn_strings.join(", ")
            };
            let line_net = format!("\x1b[1m\x1b[33mNET:\x1b[0m {}", conns_list);
            let (filtered_logs, match_count) =
                filter_and_highlight_log_lines(&mgr.instance_log_lines, &mgr.filter_query);
            let line_log_hdr = if !mgr.filter_query.is_empty() {
                format!(
                    "\x1b[1m\x1b[34mLIVE LOG TAIL (instance.log):\x1b[0m \x1b[1;33m[Regex: {} ({} matches)]\x1b[0m",
                    mgr.filter_query, match_count
                )
            } else {
                "\x1b[1m\x1b[34mLIVE LOG TAIL (instance.log):\x1b[0m".to_string()
            };

            body_lines.push(line_cpu);
            body_lines.push(line_cpu_chart);
            body_lines.push(line_ram);
            body_lines.push(line_ram_chart);
            body_lines.push(line_net);
            body_lines.push(line_log_hdr);

            let log_rows_count = body_height.saturating_sub(body_lines.len());
            let visible_logs = if filtered_logs.len() >= log_rows_count {
                &filtered_logs[filtered_logs.len() - log_rows_count..]
            } else {
                &filtered_logs[..]
            };
            body_lines.extend(visible_logs.iter().cloned());
        }
        InstanceTab::Networking => {
            let (filtered_net, match_count) =
                filter_and_highlight_log_lines(&mgr.instance_network_history, &mgr.filter_query);
            if !mgr.filter_query.is_empty() {
                body_lines.push(format!(
                    "\x1b[1;33m[Regex: {} ({} matches)]\x1b[0m \x1b[90m(Press Esc to clear, / to edit)\x1b[0m",
                    mgr.filter_query, match_count
                ));
            }
            let avail = body_height.saturating_sub(body_lines.len());
            let visible_net = if filtered_net.len() >= avail {
                &filtered_net[filtered_net.len() - avail..]
            } else {
                &filtered_net[..]
            };
            body_lines.extend(visible_net.iter().cloned());
        }
        InstanceTab::InstanceLog => {
            let (filtered_logs, match_count) =
                filter_and_highlight_log_lines(&mgr.instance_log_lines, &mgr.filter_query);
            let hdr = if !mgr.filter_query.is_empty() {
                format!(
                    "\x1b[1;34mPROCESS LOG (instance.log)\x1b[0m  \x1b[1;33m[Regex: {} ({} matches)]\x1b[0m \x1b[90m(Esc clear, / edit)\x1b[0m",
                    mgr.filter_query, match_count
                )
            } else {
                "\x1b[1;34mPROCESS LOG (instance.log)\x1b[0m  \x1b[90m[i] Fullscreen  [4/a] Aether Log  [/] Filter\x1b[0m".to_string()
            };
            body_lines.push(hdr);
            let avail = body_height.saturating_sub(body_lines.len());
            let visible_logs = if filtered_logs.len() >= avail {
                &filtered_logs[filtered_logs.len() - avail..]
            } else {
                &filtered_logs[..]
            };
            body_lines.extend(visible_logs.iter().cloned());
        }
        InstanceTab::AetherLog => {
            let (filtered_logs, match_count) =
                filter_and_highlight_log_lines(&mgr.aether_log_lines, &mgr.filter_query);
            let hdr = if !mgr.filter_query.is_empty() {
                format!(
                    "\x1b[1;36mAETHER MANAGEMENT LOG (aether.log)\x1b[0m  \x1b[1;33m[Regex: {} ({} matches)]\x1b[0m \x1b[90m(Esc clear, / edit)\x1b[0m",
                    mgr.filter_query, match_count
                )
            } else {
                "\x1b[1;36mAETHER MANAGEMENT LOG (aether.log)\x1b[0m  \x1b[90m[i] Fullscreen  [3] Process Log  [/] Filter\x1b[0m".to_string()
            };
            body_lines.push(hdr);
            let avail = body_height.saturating_sub(body_lines.len());
            let visible_logs = if filtered_logs.len() >= avail {
                &filtered_logs[filtered_logs.len() - avail..]
            } else {
                &filtered_logs[..]
            };
            body_lines.extend(visible_logs.iter().cloned());
        }
    }

    UiNode::VStack(vec![
        (SizeSpec::Fixed(1), sub_tabs),
        (SizeSpec::Fill(1), UiNode::Lines(body_lines)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replica_name_truncation_utf8_safe() {
        let utf8_name = "aether-レプリカ-αβγδεζηθικλμνξ";
        let truncated = format_replica_container_name(utf8_name);
        assert!(truncated.ends_with("..."));
        assert!(truncated.chars().count() <= 24);

        let short = "aether-rep-0";
        assert_eq!(format_replica_container_name(short), short);
    }

    #[test]
    fn test_history_window_secs_saturates_on_out_of_order_timestamps() {
        assert_eq!(compute_history_window_secs(50_000, 10_000), 5);
        assert_eq!(compute_history_window_secs(10_000, 10_000), 5);
        assert_eq!(compute_history_window_secs(10_000, 42_000), 32);
        assert_eq!(compute_history_window_secs(0, 5_000_000), 900);
    }
}
