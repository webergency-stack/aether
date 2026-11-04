use crate::terminal::{TerminalManager, TouchRegion};
use crate::terminal::utils::{format_uptime, format_duration_from_timestamp, StringExt};

pub fn draw_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
    _regions: &mut Vec<TouchRegion>,
    _header_y: usize,
) -> Vec<String> {
    let mut lines = vec![
        format!(" \x1b[1;36mHOST OPERATING SYSTEM DETAILS\x1b[0m"),
        String::new(),
        format!("   \x1b[1mOS Name:\x1b[0m      {}", mgr.os_name),
        format!("   \x1b[1mOS Version:\x1b[0m   {}", mgr.os_version),
        format!("   \x1b[1mHost Uptime:\x1b[0m  {}", mgr.started_at.as_deref()
            .map(|s| format_duration_from_timestamp(Some(s)))
            .or_else(|| mgr.uptime.map(format_uptime))
            .unwrap_or_else(|| "-".to_string())),
        String::new(),
        format!(" \x1b[1;33mAVAILABLE OS MAINTENANCE ACTIONS\x1b[0m"),
        String::new(),
        format!("   \x1b[1m[u] OS Packages Update\x1b[0m"),
        format!("       Runs package manager updates to sync all installed packages."),
        format!("       Command: apt-get update && apt-get upgrade -y (or dnf/yum equivalent)"),
        String::new(),
        format!("   \x1b[1m[g] OS Distro Release Upgrade\x1b[0m"),
        format!("       Performs full distribution release upgrade to next OS version."),
        format!("       Command: do-release-upgrade"),
    ];

    let show_podman_warning = mgr.configured_runtime == "podman" && !mgr.has_podman && mgr.is_linux_host();
    if show_podman_warning {
        lines.push(String::new());
        lines.push(format!("   \x1b[1m[i]\x1b[0m \x1b[1;31mInstall Podman Container Tool\x1b[0m"));
        lines.push(format!("       Installs Podman container dependencies on the host machine."));
        lines.push(format!("       Command: apt-get install -y podman / dnf install -y podman"));

        if mgr.has_docker {
            lines.push(String::new());
            lines.push(format!("   \x1b[1m[d]\x1b[0m \x1b[1;33mUse Docker Instead\x1b[0m"));
            lines.push(format!("       Suppresses warnings about missing Podman and configures client to use Docker."));
        }
    }

    let mut output = Vec::new();
    for i in 0..view_height {
        let line = if i < lines.len() {
            mgr.truncate_ansi(&lines[i], left_width).pad_end(left_width)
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
    _regions: &mut Vec<TouchRegion>,
    _header_y: usize,
) -> Vec<String> {
    let num_cpus = mgr.cpu_percentages.len();
    let right_lines = vec![
        format!(" \x1b[1;35mHOST SYSTEM SERVICES STATUS\x1b[0m"),
        String::new(),
        format!("   \x1b[1maether-daemon.service:\x1b[0m      active (running)"),
        format!("   \x1b[1maether-sandbox.service:\x1b[0m     active (running)"),
        format!("   \x1b[1mpodman.service / docker.service:\x1b[0m active (running)"),
        String::new(),
        format!(" \x1b[1;35mHOST SYSTEM RESOURCE METRICS\x1b[0m"),
        String::new(),
        format!("   Total CPU Cores:      {}", num_cpus),
        format!("   Total Memory Capacity: {:.2} GB", if let Some(ref mem) = mgr.memory_stats { mem.total as f64 / (1024.0 * 1024.0 * 1024.0) } else { 0.0 }),
    ];

    let mut output = Vec::new();
    for i in 0..view_height {
        let line = if i < right_lines.len() {
            mgr.truncate_ansi(&right_lines[i], right_width).pad_end(right_width)
        } else {
            " ".repeat(right_width)
        };
        output.push(line);
    }
    output
}
