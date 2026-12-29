use crate::terminal::views::platform::{PlatformTab, pad_chars, truncate_chars};
use crate::terminal::{ClickAction, TerminalManager};
use webergency_stack_core::cli::tui::{
    DataTableRow, DataTableSpec, InteractiveHeader, InteractiveLine, PaginatorStyle, UiNode,
    format_bytes, strip_ansi, update_scroll_offset,
};

pub fn build_left_header(mgr: &TerminalManager, left_width: usize) -> InteractiveHeader<ClickAction> {
    let mut header = InteractiveHeader::new();
    let mut plain = String::from(" ");
    let mut rendered = String::from(" ");

    for (idx, tab) in PlatformTab::ALL.iter().enumerate() {
        if idx > 0 {
            plain.push_str(" │ ");
            rendered.push_str(" \x1b[90m│\x1b[0m ");
        }
        let label = format!("{}:{}", idx + 1, tab.label());
        let start = plain.chars().count();
        plain.push_str(&label);
        let end = plain.chars().count();

        if mgr.platform.active_tab == *tab {
            rendered.push_str(&format!("\x1b[1;96m{}\x1b[0m", label));
        } else {
            rendered.push_str(&format!("\x1b[90m{}\x1b[0m", label));
        }
        header
            .click_spans
            .push((start..end, 1, ClickAction::SelectPlatformTab(*tab)));
    }

    let visible = strip_ansi(&rendered).chars().count();
    if visible < left_width {
        rendered.push_str(&" ".repeat(left_width - visible));
    }
    header.text = rendered;
    header
}

pub fn build_right_header(mgr: &TerminalManager, right_width: usize) -> InteractiveHeader<ClickAction> {
    let title = match mgr.platform.active_tab {
        PlatformTab::Runtimes => "RUNTIME DETAILS, DOCTOR & GC",
        PlatformTab::Tasks => "TASK SESSION DETAILS",
        PlatformTab::Jobs => "JOB DETAILS",
        PlatformTab::Schedules => "SCHEDULE DETAILS",
        PlatformTab::Usage => "RECENT EXECUTION RECEIPTS",
    };
    InteractiveHeader::plain(format!(" {}", pad_chars(title, right_width.saturating_sub(1))))
}

pub fn build_left_pane(
    mgr: &mut TerminalManager,
    left_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    let usable_w = left_width.saturating_sub(1);
    let mut lines_header = Vec::new();
    if mgr.platform.loading {
        lines_header.push(" \x1b[93mRefreshing...\x1b[0m".to_string());
    }
    if let Some(ref err) = mgr.platform.last_error {
        lines_header.push(format!(
            " \x1b[1;31mERR:\x1b[0m {}",
            truncate_chars(err, usable_w.saturating_sub(5))
        ));
    }
    let body_height = view_height.saturating_sub(lines_header.len() + 1);

    match mgr.platform.active_tab {
        PlatformTab::Runtimes => build_runtimes_left(mgr, left_width, usable_w, body_height, lines_header),
        PlatformTab::Tasks => build_tasks_left(mgr, left_width, usable_w, body_height, lines_header),
        PlatformTab::Jobs => build_jobs_left(mgr, left_width, usable_w, body_height, lines_header),
        PlatformTab::Schedules => build_schedules_left(mgr, left_width, usable_w, body_height, lines_header),
        PlatformTab::Usage => build_usage_left(mgr, usable_w, lines_header),
    }
}

fn build_table_node(
    col_header: String,
    rows: Vec<DataTableRow<ClickAction>>,
    scroll_offset: usize,
    total_items: usize,
    empty_msg: &str,
    left_width: usize,
    prefix_lines: Vec<String>,
) -> UiNode<ClickAction> {
    use webergency_stack_core::cli::tui::SizeSpec;
    let mut children = Vec::new();
    if !prefix_lines.is_empty() {
        children.push((SizeSpec::Fixed(prefix_lines.len()), UiNode::Lines(prefix_lines)));
    }
    children.push((SizeSpec::Fixed(1), UiNode::Lines(vec![col_header])));
    let empty_line = pad_chars(empty_msg, left_width);
    children.push((
        SizeSpec::Fill(1),
        UiNode::DataTable(DataTableSpec {
            rows,
            scroll_offset,
            total_items,
            paginator_style: PaginatorStyle::MoreAboveBelow,
            empty_lines: vec![format!("\x1b[90m{}\x1b[0m", empty_line)],
            z_index: 0,
        }),
    ));
    UiNode::VStack(children)
}

fn build_runtimes_left(
    mgr: &mut TerminalManager,
    left_width: usize,
    usable_w: usize,
    body_height: usize,
    prefix_lines: Vec<String>,
) -> UiNode<ClickAction> {
    let total = mgr.platform.runtimes.len();
    update_scroll_offset(
        mgr.platform.selected_runtime_index,
        &mut mgr.platform.scroll_runtime_offset,
        body_height,
        total,
    );
    let scroll = mgr.platform.scroll_runtime_offset;

    let w_rt = 9usize.min(usable_w);
    let w_inst = 6usize.min(usable_w.saturating_sub(w_rt));
    let w_reg = 5usize.min(usable_w.saturating_sub(w_rt + w_inst));
    let w_kvm = 5usize.min(usable_w.saturating_sub(w_rt + w_inst + w_reg));
    let w_notes = usable_w.saturating_sub(w_rt + w_inst + w_reg + w_kvm + 1);

    let col_header = format!(
        "\x1b[4;90m {}{}{}{}{}\x1b[0m",
        pad_chars("RUNTIME", w_rt),
        pad_chars("INST", w_inst),
        pad_chars("CONF", w_reg),
        pad_chars("KVM", w_kvm),
        pad_chars("NOTES", w_notes),
    );

    let mut rows = Vec::new();
    for i in 0..body_height {
        let idx = scroll + i;
        if let Some(rt) = mgr.platform.runtimes.get(idx) {
            let is_sel = idx == mgr.platform.selected_runtime_index;
            let prefix = if is_sel { "·" } else { " " };
            let inst_str = if rt.installed { "yes" } else { "no" };
            let reg_str = if rt.registered_in_conf { "yes" } else { "no" };
            let kvm_str = if rt.kvm_available { "yes" } else { "no" };
            let notes = rt.notes.as_deref().unwrap_or("-");
            let raw = format!(
                "{}{}{}{}{}{}",
                prefix,
                pad_chars(&rt.isolation, w_rt),
                pad_chars(inst_str, w_inst),
                pad_chars(reg_str, w_reg),
                pad_chars(kvm_str, w_kvm),
                pad_chars(notes, w_notes),
            );
            let line = mgr.finalize_row_line(is_sel, &raw, left_width);
            rows.push(DataTableRow::new(line, Some(ClickAction::SelectPlatformRow(idx))));
        }
    }

    build_table_node(
        col_header,
        rows,
        scroll,
        total,
        " No runtime status loaded. Press [R] to refresh.",
        left_width,
        prefix_lines,
    )
}

fn build_tasks_left(
    mgr: &mut TerminalManager,
    left_width: usize,
    usable_w: usize,
    body_height: usize,
    prefix_lines: Vec<String>,
) -> UiNode<ClickAction> {
    let total = mgr.platform.tasks.len();
    update_scroll_offset(
        mgr.platform.selected_task_index,
        &mut mgr.platform.scroll_task_offset,
        body_height,
        total,
    );
    let scroll = mgr.platform.scroll_task_offset;

    let w_id = 14usize.min(usable_w);
    let w_tenant = 10usize.min(usable_w.saturating_sub(w_id));
    let w_status = 9usize.min(usable_w.saturating_sub(w_id + w_tenant));
    let w_iso = 8usize.min(usable_w.saturating_sub(w_id + w_tenant + w_status));
    let w_img = usable_w.saturating_sub(w_id + w_tenant + w_status + w_iso + 1);

    let col_header = format!(
        "\x1b[4;90m {}{}{}{}{}\x1b[0m",
        pad_chars("TASK ID", w_id),
        pad_chars("TENANT", w_tenant),
        pad_chars("STATUS", w_status),
        pad_chars("ISO", w_iso),
        pad_chars("IMAGE", w_img),
    );

    let mut rows = Vec::new();
    for i in 0..body_height {
        let idx = scroll + i;
        if let Some(t) = mgr.platform.tasks.get(idx) {
            let is_sel = idx == mgr.platform.selected_task_index;
            let prefix = if is_sel { "·" } else { " " };
            let raw = format!(
                "{}{}{}{}{}{}",
                prefix,
                pad_chars(&t.id, w_id),
                pad_chars(&t.tenant_id, w_tenant),
                pad_chars(&t.status, w_status),
                pad_chars(&t.isolation, w_iso),
                pad_chars(&t.image, w_img),
            );
            let line = mgr.finalize_row_line(is_sel, &raw, left_width);
            rows.push(DataTableRow::new(line, Some(ClickAction::SelectPlatformRow(idx))));
        }
    }

    build_table_node(
        col_header,
        rows,
        scroll,
        total,
        " No active task sessions.",
        left_width,
        prefix_lines,
    )
}

fn build_jobs_left(
    mgr: &mut TerminalManager,
    left_width: usize,
    usable_w: usize,
    body_height: usize,
    prefix_lines: Vec<String>,
) -> UiNode<ClickAction> {
    let total = mgr.platform.jobs.len();
    update_scroll_offset(
        mgr.platform.selected_job_index,
        &mut mgr.platform.scroll_job_offset,
        body_height,
        total,
    );
    let scroll = mgr.platform.scroll_job_offset;

    let w_id = 12usize.min(usable_w);
    let w_tenant = 9usize.min(usable_w.saturating_sub(w_id));
    let w_status = 10usize.min(usable_w.saturating_sub(w_id + w_tenant));
    let w_att = 6usize.min(usable_w.saturating_sub(w_id + w_tenant + w_status));
    let w_pri = 4usize.min(usable_w.saturating_sub(w_id + w_tenant + w_status + w_att));
    let w_img = usable_w.saturating_sub(w_id + w_tenant + w_status + w_att + w_pri + 1);

    let col_header = format!(
        "\x1b[4;90m {}{}{}{}{}{}\x1b[0m",
        pad_chars("JOB ID", w_id),
        pad_chars("TENANT", w_tenant),
        pad_chars("STATUS", w_status),
        pad_chars("ATT", w_att),
        pad_chars("PRI", w_pri),
        pad_chars("IMAGE", w_img),
    );

    let mut rows = Vec::new();
    for i in 0..body_height {
        let idx = scroll + i;
        if let Some(j) = mgr.platform.jobs.get(idx) {
            let is_sel = idx == mgr.platform.selected_job_index;
            let prefix = if is_sel { "·" } else { " " };
            let att = format!("{}/{}", j.attempts, j.max_retries);
            let pri = j.priority.to_string();
            let raw = format!(
                "{}{}{}{}{}{}{}",
                prefix,
                pad_chars(&j.id, w_id),
                pad_chars(&j.tenant_id, w_tenant),
                pad_chars(&j.status, w_status),
                pad_chars(&att, w_att),
                pad_chars(&pri, w_pri),
                pad_chars(&j.image, w_img),
            );
            let line = mgr.finalize_row_line(is_sel, &raw, left_width);
            rows.push(DataTableRow::new(line, Some(ClickAction::SelectPlatformRow(idx))));
        }
    }

    build_table_node(
        col_header,
        rows,
        scroll,
        total,
        " No async jobs found.",
        left_width,
        prefix_lines,
    )
}

fn build_schedules_left(
    mgr: &mut TerminalManager,
    left_width: usize,
    usable_w: usize,
    body_height: usize,
    prefix_lines: Vec<String>,
) -> UiNode<ClickAction> {
    let total = mgr.platform.schedules.len();
    update_scroll_offset(
        mgr.platform.selected_schedule_index,
        &mut mgr.platform.scroll_schedule_offset,
        body_height,
        total,
    );
    let scroll = mgr.platform.scroll_schedule_offset;

    let w_id = 12usize.min(usable_w);
    let w_cron = 12usize.min(usable_w.saturating_sub(w_id));
    let w_tz = 12usize.min(usable_w.saturating_sub(w_id + w_cron));
    let w_paused = 7usize.min(usable_w.saturating_sub(w_id + w_cron + w_tz));
    let w_next = usable_w.saturating_sub(w_id + w_cron + w_tz + w_paused + 1);

    let col_header = format!(
        "\x1b[4;90m {}{}{}{}{}\x1b[0m",
        pad_chars("ID", w_id),
        pad_chars("CRON", w_cron),
        pad_chars("TZ", w_tz),
        pad_chars("PAUSED", w_paused),
        pad_chars("NEXT RUN", w_next),
    );

    let mut rows = Vec::new();
    for i in 0..body_height {
        let idx = scroll + i;
        if let Some(s) = mgr.platform.schedules.get(idx) {
            let is_sel = idx == mgr.platform.selected_schedule_index;
            let prefix = if is_sel { "·" } else { " " };
            let paused_str = if s.paused { "yes" } else { "no" };
            let next_str = s
                .next_run_at_secs
                .map(|ts| ts.to_string())
                .unwrap_or_else(|| "-".to_string());
            let raw = format!(
                "{}{}{}{}{}{}",
                prefix,
                pad_chars(&s.id, w_id),
                pad_chars(&s.cron, w_cron),
                pad_chars(&s.timezone, w_tz),
                pad_chars(paused_str, w_paused),
                pad_chars(&next_str, w_next),
            );
            let line = mgr.finalize_row_line(is_sel, &raw, left_width);
            rows.push(DataTableRow::new(line, Some(ClickAction::SelectPlatformRow(idx))));
        }
    }

    build_table_node(
        col_header,
        rows,
        scroll,
        total,
        " No cron schedules configured.",
        left_width,
        prefix_lines,
    )
}

fn build_usage_left(
    mgr: &TerminalManager,
    usable_w: usize,
    prefix_lines: Vec<String>,
) -> UiNode<ClickAction> {
    let mut lines: Vec<InteractiveLine<ClickAction>> = prefix_lines
        .into_iter()
        .map(InteractiveLine::plain)
        .collect();

    lines.push(InteractiveLine::plain(" \x1b[1;36mLIVE QUOTA STATUS\x1b[0m"));
    if let Some(ref q) = mgr.platform.usage_quota {
        lines.push(InteractiveLine::plain(format!(
            "   Tenant:       {}",
            truncate_chars(&q.tenant_id, usable_w.saturating_sub(17))
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Active Runs:  {} / {}",
            q.active_runs, q.max_concurrent_runs
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Sessions:     {} / {}",
            q.active_sessions, q.max_sessions
        )));
        lines.push(InteractiveLine::plain(format!(
            "   CPU Reserved: {:.2} / {:.2}",
            q.reserved_cpu, q.max_total_cpu
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Mem Reserved: {} / {} MiB",
            q.reserved_memory_mb, q.max_total_memory_mb
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Rate Limit:   {} / {} runs/min",
            q.runs_last_minute, q.runs_per_minute_limit
        )));
    } else {
        lines.push(InteractiveLine::plain(
            "   \x1b[90mNo quota data loaded. Press [R] to refresh.\x1b[0m",
        ));
    }

    lines.push(InteractiveLine::plain(String::new()));
    lines.push(InteractiveLine::plain(" \x1b[1;33mTENANT SUMMARIES\x1b[0m"));
    if mgr.platform.usage_summaries.is_empty() {
        lines.push(InteractiveLine::plain("   \x1b[90mNo metered executions yet.\x1b[0m"));
    } else {
        for s in &mgr.platform.usage_summaries {
            let line = format!(
                "   {}: {} runs ({} ok, {} fail, {} oom) cpu={}ms ws={}",
                s.tenant_id,
                s.total_runs,
                s.succeeded_runs,
                s.failed_runs,
                s.oom_killed_runs,
                s.total_cpu_ms_billed,
                format_bytes(s.total_workspace_bytes),
            );
            lines.push(InteractiveLine::plain(truncate_chars(&line, usable_w)));
        }
    }

    UiNode::InteractiveLines(lines)
}

pub fn build_right_pane(
    mgr: &mut TerminalManager,
    right_width: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    let usable_w = right_width.saturating_sub(1);
    match mgr.platform.active_tab {
        PlatformTab::Runtimes => build_runtimes_right(mgr, usable_w),
        PlatformTab::Tasks => build_tasks_right(mgr, usable_w),
        PlatformTab::Jobs => build_jobs_right(mgr, usable_w),
        PlatformTab::Schedules => build_schedules_right(mgr, usable_w),
        PlatformTab::Usage => build_usage_right(mgr, right_width, usable_w, view_height),
    }
}

fn build_runtimes_right(mgr: &TerminalManager, usable_w: usize) -> UiNode<ClickAction> {
    let mut lines = Vec::new();
    lines.push(InteractiveLine::plain(" \x1b[1;36mSELECTED RUNTIME\x1b[0m"));
    if let Some(rt) = mgr.platform.runtimes.get(mgr.platform.selected_runtime_index) {
        lines.push(InteractiveLine::plain(format!("   Isolation:   {}", rt.isolation)));
        lines.push(InteractiveLine::plain(format!("   Installed:   {}", if rt.installed { "yes" } else { "no" })));
        lines.push(InteractiveLine::plain(format!("   Registered:  {}", if rt.registered_in_conf { "yes" } else { "no" })));
        lines.push(InteractiveLine::plain(format!("   /dev/kvm:    {}", if rt.kvm_available { "available" } else { "unavailable" })));
        lines.push(InteractiveLine::plain(format!(
            "   Binary:      {}",
            truncate_chars(rt.binary_path.as_deref().unwrap_or("-"), usable_w.saturating_sub(16))
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Auto-Install: {}",
            if rt.auto_install_supported { "supported" } else { "manual" }
        )));
        if let Some(ref notes) = rt.notes {
            lines.push(InteractiveLine::plain(format!(
                "   Notes:       {}",
                truncate_chars(notes, usable_w.saturating_sub(16))
            )));
        }
        lines.push(InteractiveLine::plain(
            "   \x1b[90mKeys: [i] Install  [d] Doctor  [g] GC dry-run  [G] GC run  [R] Refresh\x1b[0m",
        ));
    } else {
        lines.push(InteractiveLine::plain("   \x1b[90mNo runtime selected.\x1b[0m"));
    }

    if let Some(ref gc) = mgr.platform.gc_report {
        lines.push(InteractiveLine::plain(String::new()));
        let mode = if gc.dry_run { "DRY-RUN" } else { "APPLIED" };
        lines.push(InteractiveLine::plain(format!(
            " \x1b[1;33mGARBAGE COLLECTION ({})\x1b[0m",
            mode
        )));
        let summary = format!(
            "   temps={} ctrs={} netns={} nft={} logs={} freed={}",
            gc.static_temp_dirs,
            gc.containers,
            gc.netns,
            gc.nft_tables,
            gc.job_log_files,
            format_bytes(gc.freed_bytes),
        );
        lines.push(InteractiveLine::plain(truncate_chars(&summary, usable_w)));
        if !gc.errors.is_empty() {
            lines.push(InteractiveLine::plain(format!(
                "   \x1b[1;31mErrors ({}):\x1b[0m {}",
                gc.errors.len(),
                truncate_chars(&gc.errors[0], usable_w.saturating_sub(15))
            )));
        }
    }

    if let Some(ref doc) = mgr.platform.doctor_report {
        lines.push(InteractiveLine::plain(String::new()));
        let overall_color = match doc.overall.as_str() {
            "ok" => "\x1b[1;32m",
            "warn" => "\x1b[1;33m",
            "fail" => "\x1b[1;31m",
            _ => "\x1b[1m",
        };
        lines.push(InteractiveLine::plain(format!(
            " \x1b[1;35mDOCTOR PREFLIGHT\x1b[0m  {}{}\x1b[0m  \x1b[90m({} {}/{})\x1b[0m",
            overall_color,
            doc.overall.to_uppercase(),
            doc.source,
            doc.host_os,
            doc.arch,
        )));
        for c in &doc.checks {
            let badge = match c.status.as_str() {
                "ok" => "\x1b[32m[ok]  \x1b[0m",
                "warn" => "\x1b[33m[warn]\x1b[0m",
                "fail" => "\x1b[31m[fail]\x1b[0m",
                _ => "[?]   ",
            };
            let detail_budget = usable_w.saturating_sub(36);
            lines.push(InteractiveLine::plain(format!(
                "   {} {} {}",
                badge,
                pad_chars(&c.name, 26.min(usable_w.saturating_sub(10))),
                truncate_chars(&c.detail, detail_budget)
            )));
            if let Some(ref rem) = c.remediation {
                lines.push(InteractiveLine::plain(format!(
                    "          \x1b[90mfix: {}\x1b[0m",
                    truncate_chars(rem, usable_w.saturating_sub(15))
                )));
            }
        }
    } else {
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(InteractiveLine::plain(
            "   \x1b[90mPress [d] to run Doctor preflight checks.\x1b[0m",
        ));
    }

    UiNode::InteractiveLines(lines)
}

fn build_tasks_right(mgr: &TerminalManager, usable_w: usize) -> UiNode<ClickAction> {
    let mut lines = Vec::new();
    lines.push(InteractiveLine::plain(" \x1b[1;36mACTIVE TASK SESSION\x1b[0m"));
    if let Some(t) = mgr.platform.tasks.get(mgr.platform.selected_task_index) {
        lines.push(InteractiveLine::plain(format!("   ID:          {}", t.id)));
        lines.push(InteractiveLine::plain(format!("   Tenant:      {}", t.tenant_id)));
        lines.push(InteractiveLine::plain(format!("   Status:      {}", t.status)));
        lines.push(InteractiveLine::plain(format!("   Isolation:   {}", t.isolation)));
        lines.push(InteractiveLine::plain(format!("   Network:     {}", t.network_mode)));
        lines.push(InteractiveLine::plain(format!(
            "   Image:       {}",
            truncate_chars(&t.image, usable_w.saturating_sub(16))
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Container:   {}",
            truncate_chars(&t.container_name, usable_w.saturating_sub(16))
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Workdir:     {}",
            truncate_chars(&t.workdir, usable_w.saturating_sub(16))
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Exec Count:  {}  TTL: {}s  Idle: {}s",
            t.exec_count, t.ttl_seconds, t.idle_timeout_seconds
        )));
        if !t.capabilities.is_empty() {
            lines.push(InteractiveLine::plain(format!(
                "   Caps:        {}",
                truncate_chars(&t.capabilities.join(", "), usable_w.saturating_sub(16))
            )));
        }
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(InteractiveLine::plain(
            "   \x1b[90mKeys: [x] Stop/Destroy session  [R] Refresh\x1b[0m",
        ));
    } else {
        lines.push(InteractiveLine::plain("   \x1b[90mNo task session selected.\x1b[0m"));
    }
    UiNode::InteractiveLines(lines)
}

fn build_jobs_right(mgr: &TerminalManager, usable_w: usize) -> UiNode<ClickAction> {
    let mut lines = Vec::new();
    lines.push(InteractiveLine::plain(" \x1b[1;36mJOB DETAILS\x1b[0m"));
    if let Some(j) = mgr.platform.jobs.get(mgr.platform.selected_job_index) {
        lines.push(InteractiveLine::plain(format!("   Job ID:      {}", j.id)));
        lines.push(InteractiveLine::plain(format!("   Tenant:      {}", j.tenant_id)));
        lines.push(InteractiveLine::plain(format!("   Status:      {}", j.status)));
        lines.push(InteractiveLine::plain(format!(
            "   Attempts:    {} / {}",
            j.attempts, j.max_retries
        )));
        lines.push(InteractiveLine::plain(format!("   Priority:    {}", j.priority)));
        lines.push(InteractiveLine::plain(format!(
            "   Image:       {}",
            truncate_chars(&j.image, usable_w.saturating_sub(16))
        )));
        if let Some(ref url) = j.webhook_url {
            lines.push(InteractiveLine::plain(format!(
                "   Webhook:     {}",
                truncate_chars(url, usable_w.saturating_sub(16))
            )));
        }
        if let Some(ref ws) = j.webhook_status {
            lines.push(InteractiveLine::plain(format!("   WH Status:   {}", ws)));
        }
        if let Some(ref err) = j.last_error {
            lines.push(InteractiveLine::plain(format!(
                "   \x1b[31mLast Error:\x1b[0m  {}",
                truncate_chars(err, usable_w.saturating_sub(16))
            )));
        }
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(InteractiveLine::plain(
            "   \x1b[90mKeys: [c] Cancel job  [x] Delete job  [R] Refresh\x1b[0m",
        ));
    } else {
        lines.push(InteractiveLine::plain("   \x1b[90mNo job selected.\x1b[0m"));
    }
    UiNode::InteractiveLines(lines)
}

fn build_schedules_right(mgr: &TerminalManager, usable_w: usize) -> UiNode<ClickAction> {
    let mut lines = Vec::new();
    lines.push(InteractiveLine::plain(" \x1b[1;36mSCHEDULE DETAILS\x1b[0m"));
    if let Some(s) = mgr.platform.schedules.get(mgr.platform.selected_schedule_index) {
        lines.push(InteractiveLine::plain(format!("   ID:          {}", s.id)));
        lines.push(InteractiveLine::plain(format!(
            "   Name:        {}",
            truncate_chars(&s.name, usable_w.saturating_sub(16))
        )));
        lines.push(InteractiveLine::plain(format!("   Tenant:      {}", s.tenant_id)));
        lines.push(InteractiveLine::plain(format!("   Cron:        {}", s.cron)));
        lines.push(InteractiveLine::plain(format!("   Timezone:    {}", s.timezone)));
        lines.push(InteractiveLine::plain(format!(
            "   Paused:      {}",
            if s.paused { "yes" } else { "no" }
        )));
        lines.push(InteractiveLine::plain(format!(
            "   Overlap:     {}",
            s.overlap_policy
        )));
        lines.push(InteractiveLine::plain(format!("   Run Count:   {}", s.run_count)));
        lines.push(InteractiveLine::plain(format!(
            "   Next Run:    {}",
            s.next_run_at_secs
                .map(|ts| ts.to_string())
                .unwrap_or_else(|| "-".to_string())
        )));
        if let Some(ref lj) = s.last_job_id {
            lines.push(InteractiveLine::plain(format!("   Last Job:    {}", lj)));
        }
        lines.push(InteractiveLine::plain(String::new()));
        lines.push(InteractiveLine::plain(
            "   \x1b[90mKeys: [p] Pause/Resume  [t] Trigger now  [x] Delete  [R] Refresh\x1b[0m",
        ));
    } else {
        lines.push(InteractiveLine::plain("   \x1b[90mNo schedule selected.\x1b[0m"));
    }
    UiNode::InteractiveLines(lines)
}

fn build_usage_right(
    mgr: &mut TerminalManager,
    right_width: usize,
    usable_w: usize,
    view_height: usize,
) -> UiNode<ClickAction> {
    let body_height = view_height.saturating_sub(1);
    let total = mgr.platform.receipts.len();
    update_scroll_offset(
        mgr.platform.selected_receipt_index,
        &mut mgr.platform.scroll_receipt_offset,
        body_height,
        total,
    );
    let scroll = mgr.platform.scroll_receipt_offset;

    let w_tenant = 10usize.min(usable_w);
    let w_kind = 9usize.min(usable_w.saturating_sub(w_tenant));
    let w_status = 10usize.min(usable_w.saturating_sub(w_tenant + w_kind));
    let w_dur = 8usize.min(usable_w.saturating_sub(w_tenant + w_kind + w_status));
    let w_img = usable_w.saturating_sub(w_tenant + w_kind + w_status + w_dur + 1);

    let col_header = format!(
        "\x1b[4;90m {}{}{}{}{}\x1b[0m",
        pad_chars("TENANT", w_tenant),
        pad_chars("KIND", w_kind),
        pad_chars("STATUS", w_status),
        pad_chars("DUR(ms)", w_dur),
        pad_chars("IMAGE", w_img),
    );

    let mut rows = Vec::new();
    for i in 0..body_height {
        let idx = scroll + i;
        if let Some(r) = mgr.platform.receipts.get(idx) {
            let is_sel = idx == mgr.platform.selected_receipt_index;
            let prefix = if is_sel { "·" } else { " " };
            let dur = r.duration_ms.to_string();
            let raw = format!(
                "{}{}{}{}{}{}",
                prefix,
                pad_chars(&r.tenant_id, w_tenant),
                pad_chars(&r.kind, w_kind),
                pad_chars(&r.exit_status, w_status),
                pad_chars(&dur, w_dur),
                pad_chars(&r.image, w_img),
            );
            let line = mgr.finalize_row_line(is_sel, &raw, right_width);
            rows.push(DataTableRow::new(line, Some(ClickAction::SelectPlatformRow(idx))));
        }
    }

    build_table_node(
        col_header,
        rows,
        scroll,
        total,
        " No execution receipts recorded yet.",
        right_width,
        Vec::new(),
    )
}
