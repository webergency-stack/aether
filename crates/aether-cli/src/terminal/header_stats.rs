use crate::terminal::{TerminalManager, ViewMode};
pub use webergency_stack_core::cli::tui::{
    DiskMountStat, SystemHeaderInput, SystemHeaderLayout as HeaderStats, render_system_header_grid,
};

pub fn render_header_stats( mgr: &TerminalManager, width: usize, height: u16 ) -> HeaderStats
{
    let disks: Vec<DiskMountStat> = mgr
        .disks
        .iter()
        .map( |d| DiskMountStat {
            mount_point: d.mount_point.clone(),
            used_bytes: d.used,
            total_bytes: d.total,
            percentage: d.percentage,
        } )
        .collect();

    let mem_tuple = mgr
        .memory_stats
        .as_ref()
        .map( |m| ( m.active, m.reclaimable, m.total ) );

    let running_count = mgr
        .processes
        .iter()
        .filter( |p| p.state.starts_with( 'R' ) || p.state.starts_with( "RUN" ) )
        .count();

    let uptime_secs = mgr
        .started_at
        .as_deref()
        .map( |s| aether_common::system::utils::calculate_uptime_secs( Some( s ) ) )
        .or( mgr.uptime )
        .unwrap_or( 0 );

    let input = SystemHeaderInput {
        cpu_percentages: &mgr.cpu_percentages,
        mem_active_reclaimable_total: mem_tuple,
        disks: &disks,
        tasks_total: mgr.processes.len(),
        tasks_running: running_count,
        load_average: &mgr.load_average,
        uptime_secs,
        is_primary_view: mgr.view_mode == ViewMode::Processes,
    };

    render_system_header_grid( &input, width, height )
}
