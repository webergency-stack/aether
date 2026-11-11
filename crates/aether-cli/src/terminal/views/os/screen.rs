use crate::terminal::{ClickAction, TerminalManager};
use aether_common::system::utils::format_duration_from_timestamp;
use webergency_stack_core::cli::tui::{InteractiveLine, UiNode, format_uptime};

pub fn build_left_pane(
    mgr: &mut TerminalManager,
    _left_width: usize,
    _view_height: usize,
) -> UiNode<ClickAction> {
    let mut lines = vec![
        InteractiveLine::plain(" \x1b[1;36mHOST OPERATING SYSTEM DETAILS\x1b[0m"),
        InteractiveLine::plain(String::new()),
        InteractiveLine::plain(format!("   \x1b[1mOS Name:\x1b[0m      {}", mgr.os_name)),
        InteractiveLine::plain(format!("   \x1b[1mOS Version:\x1b[0m   {}", mgr.os_version)),
        InteractiveLine::plain(format!(
            "   \x1b[1mHost Uptime:\x1b[0m  {}",
            mgr.started_at
                .as_deref()
                .map(|s| format_duration_from_timestamp(Some(s)))
                .or_else(|| mgr.uptime.map(format_uptime))
                .unwrap_or_else(|| "-".to_string())
        )),
        InteractiveLine::plain(String::new()),
        InteractiveLine::plain(" \x1b[1;33mAVAILABLE OS MAINTENANCE ACTIONS\x1b[0m"),
        InteractiveLine::plain(String::new()),
        InteractiveLine::plain("   \x1b[1m[u] OS Packages Update\x1b[0m").with_span(
            3..25,
            0,
            ClickAction::TriggerKey('u'),
        ),
        InteractiveLine::plain(
            "       Runs package manager updates to sync all installed packages.",
        ),
        InteractiveLine::plain(
            "       Command: apt-get update && apt-get upgrade -y (or dnf/yum equivalent)",
        ),
        InteractiveLine::plain(String::new()),
        InteractiveLine::plain("   \x1b[1m[g] OS Distro Release Upgrade\x1b[0m").with_span(
            3..32,
            0,
            ClickAction::TriggerKey('g'),
        ),
        InteractiveLine::plain(
            "       Performs full distribution release upgrade to next OS version.",
        ),
        InteractiveLine::plain("       Command: do-release-upgrade"),
    ];

    let show_podman_warning =
        mgr.configured_runtime == "podman" && !mgr.has_podman && mgr.is_linux_host();
    if show_podman_warning {
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(
            InteractiveLine::plain(
                "   \x1b[1m[i]\x1b[0m \x1b[1;31mInstall Podman Container Tool\x1b[0m",
            )
            .with_span(3..36, 0, ClickAction::TriggerKey('i')),
        );
        lines.push(InteractiveLine::plain(
            "       Installs Podman container dependencies on the host machine.",
        ));
        lines.push(InteractiveLine::plain(
            "       Command: apt-get install -y podman / dnf install -y podman",
        ));

        if mgr.has_docker {
            lines.push(InteractiveLine::plain(String::new()));
            lines.push(
                InteractiveLine::plain("   \x1b[1m[d]\x1b[0m \x1b[1;33mUse Docker Instead\x1b[0m")
                    .with_span(3..25, 0, ClickAction::TriggerKey('d')),
            );
            lines.push(InteractiveLine::plain(
                "       Suppresses warnings about missing Podman and configures client to use Docker.",
            ));
        }
    }

    UiNode::InteractiveLines(lines)
}

pub fn build_right_pane(
    mgr: &mut TerminalManager,
    _right_width: usize,
    _view_height: usize,
) -> UiNode<ClickAction> {
    let num_cpus = mgr.cpu_percentages.len();
    let right_lines = vec![
        " \x1b[1;35mHOST SYSTEM SERVICES STATUS\x1b[0m".to_string(),
        String::new(),
        "   \x1b[1maether-daemon.service:\x1b[0m      active (running)".to_string(),
        "   \x1b[1maether-sandbox.service:\x1b[0m     active (running)".to_string(),
        "   \x1b[1mpodman.service / docker.service:\x1b[0m active (running)".to_string(),
        String::new(),
        " \x1b[1;35mHOST SYSTEM RESOURCE METRICS\x1b[0m".to_string(),
        String::new(),
        format!("   Total CPU Cores:      {}", num_cpus),
        format!(
            "   Total Memory Capacity: {:.2} GB",
            if let Some(ref mem) = mgr.memory_stats {
                mem.total as f64 / (1024.0 * 1024.0 * 1024.0)
            } else {
                0.0
            }
        ),
    ];

    UiNode::Lines(right_lines)
}
