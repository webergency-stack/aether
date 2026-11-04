use crate::terminal::TerminalManager;
use crate::terminal::ViewMode;

pub struct HeaderStats {
    pub show_header_stats: bool,
    pub r: usize,
    pub r_disk: usize,
    pub cpu_lines: Vec<String>,
    pub total_cpu_and_mem_row: String,
    pub disk_lines: Vec<String>,
    pub summary_line: String,
}

pub fn render_header_stats(mgr: &TerminalManager, width: usize, height: u16) -> HeaderStats {
    let w_full = width;
    let num_cpus = mgr.cpu_percentages.len();

    // Calculate individual CPU layout
    let c_max = ((w_full + 1) / 14).min(8).max(1);
    let mut c_optimal = 1;
    for c in (1..=c_max).rev() {
        if num_cpus % c == 0 {
            c_optimal = c;
            break;
        }
    }
    if c_optimal == 1 && c_max > 1 {
        c_optimal = c_max;
    }

    let c = c_optimal;
    let r = (num_cpus + c - 1) / c;
    let cell_w = (w_full.saturating_sub(c - 1)) / c;

    let mut cpu_lines = Vec::new();
    for row in 0..r {
        let mut row_cells = Vec::new();
        for col in 0..c {
            let idx = row * c + col;
            if idx < num_cpus {
                let percent = mgr.cpu_percentages[idx];
                let label = format!("{:>3}", idx + 1);
                row_cells.push(mgr.draw_bar(&label, percent, cell_w, false));
            } else {
                row_cells.push(" ".repeat(cell_w));
            }
        }
        cpu_lines.push(row_cells.join(" "));
    }

    // Total CPU and RAM metrics
    let w_half_left = w_full / 2;
    let w_half_right = w_full.saturating_sub(w_half_left).saturating_sub(2);

    let total_cpu_percent: f64 = mgr.cpu_percentages.iter().sum();
    let max_cpu_percent = num_cpus as f64 * 100.0;
    let fill_ratio = if max_cpu_percent > 0.0 { total_cpu_percent / max_cpu_percent } else { 0.0 };

    let cpu_prefix = "CPU[";
    let cpu_suffix = format!("] {:>4}%/{:>4}%", total_cpu_percent.ceil() as usize, max_cpu_percent.ceil() as usize);
    let cpu_fallback = format!("CPU {:>4}%/{:>4}%", total_cpu_percent.ceil() as usize, max_cpu_percent.ceil() as usize);
    let total_cpu_line = mgr.draw_generic_bar(&cpu_prefix, &cpu_suffix, fill_ratio * 100.0, w_half_left, &cpu_fallback);

    let mut mem_line = String::new();
    if let Some(ref mem) = mgr.memory_stats {
        let mem_active_gb = mem.active as f64 / (1024.0 * 1024.0 * 1024.0);
        let mem_total_gb = mem.total as f64 / (1024.0 * 1024.0 * 1024.0);
        
        let mem_prefix = "RAM[";
        let mem_suffix = format!("] {:>5.1}G/{:>5.1}G", mem_active_gb, mem_total_gb);
        let mem_fallback = format!("RAM {:>5.1}G/{:>5.1}G", mem_active_gb, mem_total_gb);
        
        let active_percent = if mem.total > 0 { (mem.active as f64 / mem.total as f64) * 100.0 } else { 0.0 };
        let reclaimable_percent = if mem.total > 0 { (mem.reclaimable as f64 / mem.total as f64) * 100.0 } else { 0.0 };
        
        mem_line = mgr.draw_ram_bar(&mem_prefix, &mem_suffix, active_percent, reclaimable_percent, w_half_right, &mem_fallback);
    }
    let total_cpu_and_mem_row = format!("{}  {}", total_cpu_line, mem_line);

    // Disks layout
    let num_disks = mgr.disks.len();
    let c_disk = num_disks.min(4).max(1);
    let r_disk = (num_disks + c_disk - 1) / c_disk;
    let cell_w_disk = (w_full.saturating_sub(c_disk - 1)) / c_disk;

    let mut disk_lines = Vec::new();
    for row in 0..r_disk {
        let mut disk_row_cells = Vec::new();
        for col in 0..c_disk {
            let idx = row * c_disk + col;
            if idx < num_disks {
                let disk = &mgr.disks[idx];
                let used_gb = disk.used as f64 / (1024.0 * 1024.0 * 1024.0);
                let total_gb = disk.total as f64 / (1024.0 * 1024.0 * 1024.0);
                let mut label = disk.mount_point.clone();
                if label.len() > 10 {
                    label = label.chars().take(10).collect();
                }
                disk_row_cells.push(mgr.draw_disk_bar(&label, used_gb, total_gb, disk.percentage, cell_w_disk));
            } else {
                disk_row_cells.push(" ".repeat(cell_w_disk));
            }
        }
        disk_lines.push(disk_row_cells.join(" "));
    }

    // Summary line
    let tasks_count = mgr.processes.len();
    let running_count = mgr.processes.iter().filter(|p| p.state.starts_with('R') || p.state.starts_with("RUN")).count();
    let load_str = if mgr.load_average.len() >= 3 {
        format!("{:.2} {:.2} {:.2}", mgr.load_average[0], mgr.load_average[1], mgr.load_average[2])
    } else {
        "0.00 0.00 0.00".to_string()
    };
    let uptime_secs = mgr.started_at.as_deref()
        .map(|s| aether_common::system::utils::calculate_uptime_secs(Some(s)))
        .or(mgr.uptime)
        .unwrap_or(0);
    let days = uptime_secs / (3600 * 24);
    let hours = (uptime_secs % (3600 * 24)) / 3600;
    let mins = (uptime_secs % 3600) / 60;
    let uptime_str = if days > 0 {
        format!("{}d, {}h {}m", days, hours, mins)
    } else {
        format!("{}h {}m", hours, mins)
    };
    let summary_line = format!(" Tasks: \x1b[1m{}\x1b[22m ({}) | Load: \x1b[1m{}\x1b[22m | Up: \x1b[1m{}\x1b[22m", tasks_count, running_count, load_str, uptime_str);

    let show_header_stats = mgr.view_mode == ViewMode::Processes && height >= 10 && (height as usize).saturating_sub(r + r_disk + 5) >= 4;

    HeaderStats {
        show_header_stats,
        r,
        r_disk,
        cpu_lines,
        total_cpu_and_mem_row,
        disk_lines,
        summary_line,
    }
}
