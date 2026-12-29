use crate::terminal::header_stats::render_header_stats;
use crate::terminal::table;
use crate::terminal::views;
use crate::terminal::{
    ClickAction, ServiceFilter, ServiceSort, TerminalManager, TouchRegion, ViewMode,
};
use std::rc::Rc;
use webergency_stack_core::cli::tui::{
    AnsiStringExt as StringExt, CommandPaletteModalSpec, ContextMenuSpec, FooterBinding,
    HelpModalSpec, HelpSection, InteractiveHeader, ScreenSpec, SizeSpec, SplitPaneSpec,
    TopTabBarSpec, TuiTab, UiCanvas, UiNode, render_compact_cpu_ram_status,
    render_top_tab_bar_regions, strip_ansi,
};

fn build_top_tabs(active_mode: ViewMode) -> Vec<TuiTab<ClickAction>> {
    let tabs = [
        (ViewMode::Instances, "Instances", "\x1b[1;92m"),
        (ViewMode::Processes, "Host", "\x1b[1;96m"),
        (ViewMode::Services, "Services", "\x1b[1;93m"),
        (ViewMode::OS, "OS", "\x1b[1;95m"),
        (ViewMode::Settings, "Settings", "\x1b[1;94m"),
        (ViewMode::Certificates, "Certificates", "\x1b[1;91m"),
        (ViewMode::Platform, "7:Platform", "\x1b[1;96m"),
    ];
    tabs.into_iter()
        .map(|(mode, label, color)| TuiTab {
            label: label.to_string(),
            active_ansi_color: color,
            is_active: active_mode == mode,
            on_click: ClickAction::SelectView(mode),
        })
        .collect()
}

fn build_footer_node(mgr: &TerminalManager) -> UiNode<ClickAction> {
    if mgr.is_filter_mode {
        return UiNode::Lines(vec![format!(
            " \x1b[1mSEARCH FILTER:\x1b[0m {}█",
            mgr.filter_query
        )]);
    }

    let show_podman_warning =
        mgr.configured_runtime == "podman" && !mgr.has_podman && mgr.is_linux_host();

    let mut bindings = match mgr.view_mode {
        ViewMode::Processes => vec![
            FooterBinding {
                key: "/",
                label: "Search",
                on_click: ClickAction::TriggerKey('/'),
            },
            FooterBinding {
                key: "k",
                label: "Kill",
                on_click: ClickAction::TriggerKey('k'),
            },
            FooterBinding {
                key: "p",
                label: "PID",
                on_click: ClickAction::TriggerKey('p'),
            },
            FooterBinding {
                key: "c",
                label: "CPU",
                on_click: ClickAction::TriggerKey('c'),
            },
            FooterBinding {
                key: "m",
                label: "MEM",
                on_click: ClickAction::TriggerKey('m'),
            },
            FooterBinding {
                key: "r",
                label: "RSS",
                on_click: ClickAction::TriggerKey('r'),
            },
            FooterBinding {
                key: "n",
                label: "Name",
                on_click: ClickAction::TriggerKey('n'),
            },
            FooterBinding {
                key: "t",
                label: if mgr.process_tree_mode {
                    "Flat"
                } else {
                    "Tree"
                },
                on_click: ClickAction::TriggerKey('t'),
            },
            FooterBinding {
                key: "s",
                label: "Rev",
                on_click: ClickAction::TriggerKey('s'),
            },
            FooterBinding {
                key: "q",
                label: "Quit",
                on_click: ClickAction::TriggerKey('q'),
            },
        ],
        ViewMode::Instances => vec![
            FooterBinding {
                key: "/",
                label: "Filter Logs",
                on_click: ClickAction::TriggerKey('/'),
            },
            FooterBinding {
                key: "c",
                label: "Create",
                on_click: ClickAction::TriggerKey('c'),
            },
            FooterBinding {
                key: "u",
                label: "Update",
                on_click: ClickAction::TriggerKey('u'),
            },
            FooterBinding {
                key: "x",
                label: "Remove",
                on_click: ClickAction::TriggerKey('x'),
            },
            FooterBinding {
                key: "s",
                label: "Start/Stop",
                on_click: ClickAction::TriggerKey('s'),
            },
            FooterBinding {
                key: "r",
                label: "Restart",
                on_click: ClickAction::TriggerKey('r'),
            },
            FooterBinding {
                key: "l",
                label: "Logs",
                on_click: ClickAction::TriggerKey('l'),
            },
            FooterBinding {
                key: "e",
                label: "Config",
                on_click: ClickAction::TriggerKey('e'),
            },
            FooterBinding {
                key: "v",
                label: ".env",
                on_click: ClickAction::TriggerKey('v'),
            },
            FooterBinding {
                key: "C",
                label: "Caps",
                on_click: ClickAction::TriggerKey('C'),
            },
            FooterBinding {
                key: "b",
                label: "Backup",
                on_click: ClickAction::TriggerKey('b'),
            },
        ],
        ViewMode::Services => {
            let filter_label = match mgr.service_filter {
                ServiceFilter::All => "Filter: ALL",
                ServiceFilter::Active => "Filter: ACTIVE",
                ServiceFilter::Inactive => "Filter: INACTIVE",
            };
            let name_sort_label = if mgr.service_sort == ServiceSort::Name {
                if mgr.service_sort_desc {
                    "Sort: NAME▼"
                } else {
                    "Sort: NAME▲"
                }
            } else {
                "Sort: Name"
            };
            let uptime_sort_label = if mgr.service_sort == ServiceSort::Uptime {
                if mgr.service_sort_desc {
                    "Sort: UPTIME▼"
                } else {
                    "Sort: UPTIME▲"
                }
            } else {
                "Sort: Uptime"
            };
            vec![
                FooterBinding {
                    key: "f",
                    label: filter_label,
                    on_click: ClickAction::TriggerKey('f'),
                },
                FooterBinding {
                    key: "n",
                    label: name_sort_label,
                    on_click: ClickAction::TriggerKey('n'),
                },
                FooterBinding {
                    key: "t",
                    label: uptime_sort_label,
                    on_click: ClickAction::TriggerKey('t'),
                },
                FooterBinding {
                    key: "q",
                    label: "Quit",
                    on_click: ClickAction::TriggerKey('q'),
                },
            ]
        }
        ViewMode::OS => {
            let mut b = Vec::new();
            if mgr.is_linux_host() {
                b.push(FooterBinding {
                    key: "u",
                    label: "OS Update",
                    on_click: ClickAction::TriggerKey('u'),
                });
                b.push(FooterBinding {
                    key: "g",
                    label: "OS Upgrade",
                    on_click: ClickAction::TriggerKey('g'),
                });
            }
            b.push(FooterBinding {
                key: "q",
                label: "Quit",
                on_click: ClickAction::TriggerKey('q'),
            });
            b
        }
        ViewMode::Settings => vec![
            FooterBinding {
                key: "e",
                label: "Edit Settings",
                on_click: ClickAction::TriggerKey('e'),
            },
            FooterBinding {
                key: "E",
                label: "Raw YAML",
                on_click: ClickAction::TriggerKey('E'),
            },
            FooterBinding {
                key: "a",
                label: "Add NPM Scope",
                on_click: ClickAction::TriggerKey('a'),
            },
            FooterBinding {
                key: "d",
                label: "Delete NPM Scope",
                on_click: ClickAction::TriggerKey('d'),
            },
            FooterBinding {
                key: "q",
                label: "Quit",
                on_click: ClickAction::TriggerKey('q'),
            },
        ],
        ViewMode::Certificates => vec![
            FooterBinding {
                key: "x",
                label: "Clear/Delete Certificate",
                on_click: ClickAction::TriggerKey('x'),
            },
            FooterBinding {
                key: "q",
                label: "Quit",
                on_click: ClickAction::TriggerKey('q'),
            },
        ],
        ViewMode::Platform => {
            use crate::terminal::views::platform::PlatformTab;
            let mut b = vec![FooterBinding {
                key: "1-5",
                label: "Tab",
                on_click: ClickAction::TriggerKey(']'),
            }];
            match mgr.platform.active_tab {
                PlatformTab::Runtimes => {
                    b.push(FooterBinding {
                        key: "i",
                        label: "Install",
                        on_click: ClickAction::TriggerKey('i'),
                    });
                    b.push(FooterBinding {
                        key: "d",
                        label: "Doctor",
                        on_click: ClickAction::TriggerKey('d'),
                    });
                    b.push(FooterBinding {
                        key: "g",
                        label: "GC Dry",
                        on_click: ClickAction::TriggerKey('g'),
                    });
                    b.push(FooterBinding {
                        key: "G",
                        label: "GC Run",
                        on_click: ClickAction::TriggerKey('G'),
                    });
                }
                PlatformTab::Tasks => {
                    b.push(FooterBinding {
                        key: "x",
                        label: "Stop",
                        on_click: ClickAction::TriggerKey('x'),
                    });
                }
                PlatformTab::Jobs => {
                    b.push(FooterBinding {
                        key: "c",
                        label: "Cancel",
                        on_click: ClickAction::TriggerKey('c'),
                    });
                    b.push(FooterBinding {
                        key: "x",
                        label: "Delete",
                        on_click: ClickAction::TriggerKey('x'),
                    });
                }
                PlatformTab::Schedules => {
                    b.push(FooterBinding {
                        key: "p",
                        label: "Pause/Resume",
                        on_click: ClickAction::TriggerKey('p'),
                    });
                    b.push(FooterBinding {
                        key: "t",
                        label: "Trigger",
                        on_click: ClickAction::TriggerKey('t'),
                    });
                    b.push(FooterBinding {
                        key: "x",
                        label: "Delete",
                        on_click: ClickAction::TriggerKey('x'),
                    });
                }
                PlatformTab::Usage => {}
            }
            b.push(FooterBinding {
                key: "R",
                label: "Refresh",
                on_click: ClickAction::TriggerKey('R'),
            });
            b.push(FooterBinding {
                key: "q",
                label: "Quit",
                on_click: ClickAction::TriggerKey('q'),
            });
            b
        }
        ViewMode::LogInspect => Vec::new(),
    };

    if show_podman_warning
        && (mgr.view_mode == ViewMode::OS || mgr.view_mode == ViewMode::Instances)
    {
        bindings.push(FooterBinding {
            key: "i",
            label: "Install Podman",
            on_click: ClickAction::TriggerKey('i'),
        });
        if mgr.has_docker {
            bindings.push(FooterBinding {
                key: "d",
                label: "Use Docker",
                on_click: ClickAction::TriggerKey('d'),
            });
        }
    }

    if mgr.view_mode != ViewMode::LogInspect {
        bindings.push(FooterBinding {
            key: ":",
            label: "Cmd",
            on_click: ClickAction::TriggerKey(':'),
        });
        bindings.push(FooterBinding {
            key: "?",
            label: "Help",
            on_click: ClickAction::TriggerKey('?'),
        });
    }

    UiNode::FooterBar {
        bindings,
        toast: mgr.toast.clone(),
    }
}

pub fn render(mgr: &mut TerminalManager, touch_regions: &mut Vec<TouchRegion>) -> String {
    if mgr.view_mode == ViewMode::LogInspect {
        return mgr
            .log_viewer
            .render(mgr.terminal_width as usize, mgr.terminal_height as usize);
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
        width
    };

    let right_width = if show_split_screen {
        width.saturating_sub(left_width).saturating_sub(2)
    } else {
        0
    };

    let host_val = if !mgr.hostname.is_empty() {
        &mgr.hostname
    } else {
        "aether-host"
    };
    let os_val = if !mgr.os_name.is_empty() {
        format!("{} {}", mgr.os_name, mgr.os_version)
    } else {
        "Ubuntu 24.04".to_string()
    };

    // 1. Declarative Top Tab Bar
    let top_tabs = build_top_tabs(mgr.view_mode);
    let host_info = format!(
        "│ \x1b[1;37m{}\x1b[0m \x1b[90m({})\x1b[0m",
        host_val, os_val
    );

    let compact_status = if mgr.view_mode != ViewMode::Processes {
        let mut dummy = Vec::new();
        let tabs_str = render_top_tab_bar_regions("AETHER MONITOR", &top_tabs, 0, &mut dummy);
        let left_visible = strip_ansi(&format!("{}{}", tabs_str, host_info))
            .chars()
            .count();
        let available_width = width.saturating_sub(left_visible).saturating_sub(4);
        let mem_tuple = mgr
            .memory_stats
            .as_ref()
            .map(|m| (m.active, m.reclaimable, m.total));
        render_compact_cpu_ram_status(&mgr.cpu_percentages, mem_tuple, available_width)
    } else {
        String::new()
    };

    let top_bar_node = UiNode::TopTabBar(TopTabBarSpec {
        app_title: "AETHER MONITOR".to_string(),
        tabs: top_tabs,
        middle_label: Some(host_info),
        right_status: if compact_status.is_empty() {
            None
        } else {
            Some(compact_status)
        },
    });

    // 2. System Header Stats
    let stats = render_header_stats(mgr, width, height);
    let mut stats_lines = Vec::new();
    if stats.show_header_stats {
        stats_lines.extend(stats.cpu_lines);
        stats_lines.push(stats.total_cpu_and_mem_row);
        stats_lines.extend(stats.disk_lines);
        stats_lines.push(stats.summary_line);
    }

    mgr.tick_activities();
    let activity_count = mgr.activities.len();

    let mut reserved_lines = if activity_count > 0 { 6 } else { 4 };
    if stats.show_header_stats {
        reserved_lines += stats.r + stats.r_disk + 2;
    }
    reserved_lines += activity_count;

    let view_height = (height as usize).saturating_sub(reserved_lines);

    // 3. Declarative Split Pane Headers & Bodies
    let (left_header, right_header) = match mgr.view_mode {
        ViewMode::Processes => {
            let lh = views::processes::screen::build_left_header(mgr, left_width);
            let rh = if show_split_screen {
                InteractiveHeader::plain(format!(
                    " {}",
                    "PROCESS INTERNET CONNECTIONS (LSOF)".pad_end(right_width)
                ))
            } else {
                InteractiveHeader::new()
            };
            (lh, rh)
        }
        ViewMode::Instances => {
            let inst_cols = table::instances_columns();
            let inst_layout = table::compute_layout(&inst_cols, left_width.saturating_sub(1));
            let lh = InteractiveHeader::plain(format!(" {}", inst_layout.build_header(&inst_cols)));
            let rh = if show_split_screen {
                InteractiveHeader::plain(format!(
                    " {}",
                    "INSTANCE DETAILS & LIVE LOG TAIL".pad_end(right_width)
                ))
            } else {
                InteractiveHeader::new()
            };
            (lh, rh)
        }
        ViewMode::Services => {
            let lh = views::services::screen::build_left_header(mgr, left_width);
            let rh = if show_split_screen {
                InteractiveHeader::plain(format!(
                    " {}",
                    "SYSTEMD SERVICE STATUS & LOGS".pad_end(right_width)
                ))
            } else {
                InteractiveHeader::new()
            };
            (lh, rh)
        }
        ViewMode::OS => (
            InteractiveHeader::plain(format!(
                " {}",
                "HOST OS SYSTEM MAINTENANCE".pad_end(left_width)
            )),
            InteractiveHeader::plain(format!(
                " {}",
                "SYSTEM SERVICE METRICS & HARDWARE".pad_end(right_width)
            )),
        ),
        ViewMode::Settings => (
            InteractiveHeader::plain(format!(" {}", "GLOBAL DAEMON SETTINGS".pad_end(left_width))),
            InteractiveHeader::plain(format!(
                " {}",
                "NPM SCOPED REGISTRY CONFIGURATIONS".pad_end(right_width)
            )),
        ),
        ViewMode::Certificates => (
            views::certificates::screen::build_left_header(left_width),
            InteractiveHeader::plain(format!(
                " {}",
                "CERTIFICATE DETAILS & COVERED DOMAINS".pad_end(right_width)
            )),
        ),
        ViewMode::Platform => (
            views::platform::screen::build_left_header(mgr, left_width),
            views::platform::screen::build_right_header(mgr, right_width),
        ),
        ViewMode::LogInspect => (InteractiveHeader::new(), InteractiveHeader::new()),
    };

    let left_node = match mgr.view_mode {
        ViewMode::Processes => {
            views::processes::screen::build_left_pane(mgr, left_width, view_height)
        }
        ViewMode::Instances => {
            views::instances::screen::build_left_pane(mgr, left_width, view_height)
        }
        ViewMode::Services => {
            views::services::screen::build_left_pane(mgr, left_width, view_height)
        }
        ViewMode::OS => views::os::screen::build_left_pane(mgr, left_width, view_height),
        ViewMode::Settings => {
            views::settings::screen::build_left_pane(mgr, left_width, view_height)
        }
        ViewMode::Certificates => {
            views::certificates::screen::build_left_pane(mgr, left_width, view_height)
        }
        ViewMode::Platform => {
            views::platform::screen::build_left_pane(mgr, left_width, view_height)
        }
        ViewMode::LogInspect => UiNode::Empty,
    };

    let right_node = if show_split_screen {
        match mgr.view_mode {
            ViewMode::Processes => {
                views::processes::screen::build_right_pane(mgr, right_width, view_height)
            }
            ViewMode::Instances => {
                views::instances::screen::build_right_pane(mgr, right_width, view_height)
            }
            ViewMode::Services => {
                views::services::screen::build_right_pane(mgr, right_width, view_height)
            }
            ViewMode::OS => views::os::screen::build_right_pane(mgr, right_width, view_height),
            ViewMode::Settings => {
                views::settings::screen::build_right_pane(mgr, right_width, view_height)
            }
            ViewMode::Certificates => {
                views::certificates::screen::build_right_pane(mgr, right_width, view_height)
            }
            ViewMode::Platform => {
                views::platform::screen::build_right_pane(mgr, right_width, view_height)
            }
            ViewMode::LogInspect => UiNode::Empty,
        }
    } else {
        UiNode::Empty
    };

    let split_pane_node = UiNode::SplitPane(SplitPaneSpec {
        show_right: show_split_screen,
        left_width,
        gap: 2,
        left_header,
        right_header,
        left: Box::new(left_node),
        right: Box::new(right_node),
    });

    // 4. Declarative Footer Bar & Activity Lines
    let footer_node = build_footer_node(mgr);

    let mut root_children = vec![
        (SizeSpec::Fixed(1), top_bar_node),
        (SizeSpec::Fixed(1), UiNode::Empty),
    ];
    if !stats_lines.is_empty() {
        root_children.push((
            SizeSpec::Fixed(stats_lines.len()),
            UiNode::Lines(stats_lines),
        ));
    }
    root_children.push((SizeSpec::Fixed(view_height + 1), split_pane_node));
    root_children.push((SizeSpec::Fixed(1), footer_node));

    if activity_count > 0 {
        let mut activity_lines = vec![format!("\x1b[2;90m{}\x1b[0m", "─".repeat(width))];
        for act in &mgr.activities {
            activity_lines.push(act.render_line());
        }
        root_children.push((
            SizeSpec::Fixed(activity_lines.len()),
            UiNode::Lines(activity_lines),
        ));
    }

    // 5. Active Modal & Context Menu Overlays
    let modal_node = build_active_modal(mgr);

    let context_menu_spec = mgr.context_menu.as_ref().map(|menu| ContextMenuSpec {
        menu: Rc::new(menu.to_core_menu()),
        z_index: 10,
        on_select: Rc::new(ClickAction::ContextMenuOption),
    });

    let screen_node = UiNode::Screen(ScreenSpec {
        root: Box::new(UiNode::VStack(root_children)),
        modal: modal_node.map(Box::new),
        context_menu: context_menu_spec,
        preserve_top_bar_on_modal: true,
    });

    let mut canvas = UiCanvas::new(width, height as usize);
    canvas.render_root(&screen_node);
    let (frame, regions) = canvas.into_frame(true);
    *touch_regions = regions;
    frame
}

fn build_active_modal(mgr: &TerminalManager) -> Option<UiNode<ClickAction>> {
    if mgr.show_help {
        return Some(UiNode::HelpModal(build_help_modal_spec(mgr)));
    }

    if let Some(ref palette) = mgr.command_palette {
        return Some(UiNode::CommandPaletteModal(CommandPaletteModalSpec {
            palette: Rc::new(palette.clone()),
            max_visible: 10,
            z_index: 30,
        }));
    }

    if let Some(ref pconfirm) = mgr.platform.pending_confirm {
        return Some(pconfirm.build_modal_node());
    }

    if let Some(ref confirm) = mgr.active_confirm {
        return confirm.build_modal_node(mgr);
    }

    mgr.active_form
        .as_ref()?
        .to_modal_spec(mgr)
        .map(UiNode::FormModal)
}

fn build_help_modal_spec(mgr: &TerminalManager) -> HelpModalSpec<ClickAction> {
    let global_sec = HelpSection::new(
        "Global Navigation & Overlays",
        vec![
            ("Tab / Shift+Tab", "Cycle top-level views"),
            ("Ctrl+P / :", "Open fuzzy Command Palette"),
            ("?", "Toggle this keyboard shortcut reference"),
            ("↑ / ↓ / PgUp / PgDn", "Navigate table rows"),
            ("Home / End", "Jump to first / last row"),
            ("q / Esc", "Quit or close active overlay"),
        ],
    );

    let view_sec = match mgr.view_mode {
        ViewMode::Processes => HelpSection::new(
            "Host Processes View",
            vec![
                ("/", "Filter processes by command or PID"),
                ("t", "Toggle Hierarchical Process Tree (PPID)"),
                ("Enter / Space", "Expand / collapse process tree branch"),
                (
                    "p / c / m / r / n",
                    "Sort by PID / CPU% / MEM% / RSS / Command",
                ),
                ("s", "Reverse current sort direction"),
                ("k", "Terminate selected process (SIGKILL)"),
            ],
        ),
        ViewMode::Instances => HelpSection::new(
            "Sandbox Instances View",
            vec![
                (
                    "1 / 2 / 3 / a",
                    "Switch right-pane tab (Details / Net / Logs)",
                ),
                ("/", "Live regex filter & highlight instance logs"),
                ("c", "Create new sandbox instance"),
                ("u", "Blue-Green Rolling Update instance"),
                ("s / r / x", "Start/Stop, Restart, or Remove instance"),
                ("e / p / C", "Edit .env variables, Ports, or Capabilities"),
                ("l", "Open full-screen live Log Inspector"),
            ],
        ),
        ViewMode::Services => HelpSection::new(
            "Systemd Services View",
            vec![
                ("f", "Cycle filter (All / Active / Inactive)"),
                ("n / u / o", "Sort by Unit Name / Uptime / Reverse"),
                ("s / r", "Start/Stop or Restart selected service"),
                ("e / d", "Enable or Disable service at boot"),
                ("l", "Open full-screen service Log Inspector"),
            ],
        ),
        ViewMode::OS => HelpSection::new(
            "Host OS Maintenance View",
            vec![
                ("u", "Run OS package manager update & upgrade"),
                ("g", "Run full OS distribution release upgrade"),
                ("i / d", "Install Podman or switch runtime to Docker"),
            ],
        ),
        ViewMode::Settings => HelpSection::new(
            "Daemon & NPM Registry Settings View",
            vec![
                ("e", "Edit global daemon configuration"),
                ("a", "Add new NPM registry or organization scope"),
                ("Enter", "Edit selected registry or organization"),
                ("x / Del", "Delete selected registry or organization"),
            ],
        ),
        ViewMode::Certificates => HelpSection::new(
            "SSL Certificates View",
            vec![("x / Del", "Clear/Delete selected Let's Encrypt certificate")],
        ),
        ViewMode::Platform => HelpSection::new(
            "Platform View (Runtimes / Tasks / Jobs / Schedules / Usage)",
            vec![
                ("1-5 / [ / ]", "Switch sub-tab"),
                ("R", "Refresh active sub-tab asynchronously"),
                ("i / d / g / G", "Runtimes: Install, Doctor, GC dry-run, GC run"),
                ("c / x", "Jobs: Cancel / Delete; Tasks: Stop"),
                ("p / t / x", "Schedules: Pause/Resume, Trigger now, Delete"),
            ],
        ),
        ViewMode::LogInspect => HelpSection::new(
            "Full-Screen Log Inspector",
            vec![
                ("/", "Regex search & highlight log lines"),
                ("r / g", "Toggle Filter Only mode (matching lines)"),
                ("n / N", "Jump to next / previous regex match"),
                ("f", "Toggle auto-follow tail"),
                ("t", "Jump to timestamp (Go to Date)"),
                ("q / Esc", "Return to previous view"),
            ],
        ),
    };

    HelpModalSpec {
        title: " AETHER TUI KEYBOARD SHORTCUTS ".to_string(),
        min_width: 68,
        sections: vec![global_sec, view_sec],
        on_close: ClickAction::CloseHelp,
    }
}
