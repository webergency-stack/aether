use crate::state::{
    DaemonEvent, DaemonState, UsageSample, any_instance_updating, broadcast_event,
    compute_packages_from_instances, is_instance_updating, read_state, sync_instance_state,
    write_state,
};
use aether_common::system::{self, Pid, System};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use webergency_stack_core::codec::ToJson;
use webergency_stack_core::rt::select;
use webergency_stack_core::rt::sync::CancellationToken;
use webergency_stack_core::rt::task::{JoinHandle, spawn, spawn_blocking};
use webergency_stack_core::rt::time::sleep;

/// Computes per-replica exponential crash backoff for pod mode.
/// Returns `(next_consecutive_failures, backoff_secs, is_crash_loop_backoff)`.
pub(crate) fn compute_replica_crash_backoff(prev_failures: u32) -> (u32, u64, bool) {
    let next = prev_failures.saturating_add(1);
    if next >= 5 {
        (next, 60, true)
    } else {
        let secs = std::cmp::min(1u64 << next.saturating_sub(1), 60);
        (next, secs, false)
    }
}

/// Parses a pod-mode replica container suffix.
/// - `"1"` -> `Some((false, 1))`
/// - `"next_1"` -> `Some((true, 1))`
/// - anything else -> `None`
pub(crate) fn parse_pod_replica_suffix(suffix: &str) -> Option<(bool, usize)> {
    if let Some(rest) = suffix.strip_prefix("next_") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return rest.parse::<usize>().ok().map(|idx| (true, idx));
        }
        return None;
    }
    if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
        return suffix.parse::<usize>().ok().map(|idx| (false, idx));
    }
    None
}

pub async fn handle_fast_crash_event(
    inst_id: &str,
    suffix: Option<&str>,
    state: &Arc<RwLock<DaemonState>>,
) {
    // If this specific instance is updating, ignore crash restart (rollout manages container lifecycle)
    if is_instance_updating(state, inst_id) {
        return;
    }

    let debounce_key = format!("{}:{}", inst_id, suffix.unwrap_or("main"));
    {
        let mut s = write_state(state);
        if s.restarting_instances.contains(inst_id) {
            println!(
                "[CRASH MONITOR] Ignoring container exit for '{}' during intentional restart.",
                inst_id
            );
            return;
        }
        let now = std::time::Instant::now();
        if let Some(last) = s.last_crash_restart.get(&debounce_key)
            && (*last > now || now.duration_since(*last) < Duration::from_millis(2000))
        {
            return;
        }
        s.last_crash_restart.insert(debounce_key, now);
    }

    let reg_lock = read_state(state).registry_lock.clone();
    let mut reg = {
        let _g = reg_lock.lock().unwrap_or_else(|e| e.into_inner());
        system::load_instance_registry()
    };
    let entry = match reg.get_mut(inst_id) {
        Some(e) => e,
        None => return,
    };

    if !entry.enabled || entry.events.stopped.is_some() {
        return;
    }

    let policy = entry.restart_policy.as_deref().unwrap_or("on-failure");
    if policy == "no" || policy == "never" {
        return;
    }

    // Individual pod-replica self-healing: when `mode: "pod"` with `count > 1` and a single
    // replica container dies, respawn ONLY that replica while healthy siblings keep serving traffic.
    if let Some(sfx) = suffix
        && let Some((dead_is_next, idx)) = parse_pod_replica_suffix(sfx)
        && let Some(ref sb) = entry.sandbox
        && let Some(ref rep) = sb.replicas
        && rep.mode == "pod"
        && rep.count > 1
        && idx < rep.count as usize
    {
        let procs = spawn_blocking(system::metrics::find_instance_processes_fast)
            .await
            .unwrap_or_default();

        // Check if this dead container belongs to a drained old Blue generation.
        let opposite_alive = procs.iter().any(|p| {
            if !system::container::matches_instance_process(&p.command, inst_id, None) {
                return false;
            }
            if let Some(live_sfx) =
                system::container::extract_instance_suffix(&p.command, inst_id)
                && let Some((live_is_next, _)) = parse_pod_replica_suffix(&live_sfx)
            {
                return live_is_next != dead_is_next;
            }
            false
        });
        if opposite_alive {
            println!(
                "[CRASH MONITOR] Ignoring exit of stale generation pod '{}_{}' (opposite generation is live).",
                inst_id, sfx
            );
            return;
        }

        // Wait briefly to confirm this specific replica actually stopped.
        let mut rep_still_alive = false;
        for _ in 0..6 {
            let cur = spawn_blocking(system::metrics::find_instance_processes_fast)
                .await
                .unwrap_or_default();
            rep_still_alive = cur
                .iter()
                .any(|p| system::container::matches_instance_process(&p.command, inst_id, Some(sfx)));
            if !rep_still_alive {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        if rep_still_alive {
            return;
        }

        let sid = sb
            .replica_sandboxes
            .as_ref()
            .and_then(|v| v.get(idx).copied())
            .unwrap_or_else(|| sb.id.saturating_add(idx as u32));
        let image = entry.resolved_image();
        let cmd_parts: Vec<String> = if sb.command.is_empty() {
            vec!["bash".to_string()]
        } else {
            sb.command.clone()
        };

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let rep_key = format!("{}:{}", inst_id, idx);
        let (consecutive, backoff_secs, is_crash_loop) = {
            let mut s = write_state(state);
            if let Some(&(_, backoff_until)) = s.replica_crash_state.get(&rep_key)
                && now_secs < backoff_until
            {
                println!(
                    "[CRASH RESTART] Pod replica '{}[{}]' backoff active ({}s remaining).",
                    inst_id,
                    idx,
                    backoff_until.saturating_sub(now_secs)
                );
                return;
            }
            let prev_f = s
                .replica_crash_state
                .get(&rep_key)
                .map(|&(f, _)| f)
                .unwrap_or(0);
            let (next_f, b_secs, crash_loop) = compute_replica_crash_backoff(prev_f);
            s.replica_crash_state
                .insert(rep_key.clone(), (next_f, now_secs + b_secs));
            (next_f, b_secs, crash_loop)
        };

        // Immediately mark this replica UNHEALTHY / CRASH_LOOP_BACKOFF and reload ingress so
        // traffic shifts to healthy siblings immediately.
        let health_label = if is_crash_loop {
            "CRASH_LOOP_BACKOFF"
        } else {
            "UNHEALTHY"
        };
        let mut status_msg = None;
        {
            let _g = reg_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut fresh_reg = system::load_instance_registry();
            if let Some(e) = fresh_reg.get_mut(inst_id) {
                let mut hmap = e.replica_health.clone().unwrap_or_default();
                hmap.insert(idx.to_string(), health_label.to_string());
                let healthy_n = hmap
                    .values()
                    .filter(|v| v.eq_ignore_ascii_case("HEALTHY"))
                    .count();
                let overall = if healthy_n > 0 {
                    format!("DEGRADED ({}/{})", healthy_n, rep.count)
                } else if is_crash_loop {
                    "CRASH_LOOP_BACKOFF".to_string()
                } else {
                    "UNHEALTHY".to_string()
                };
                e.health_status = Some(overall.clone());
                status_msg = Some(overall);
                e.replica_health = Some(hmap);
                let cloned = e.clone();
                system::save_instance_registry(&fresh_reg);
                system::notify_instance_service_state(
                    inst_id,
                    &cloned,
                    system::IngressServiceState::Ready,
                );
            }
        }

        if is_crash_loop {
            let msg = format!(
                "Replica #{} reached {} rapid failures — backing off {}s",
                idx, consecutive, backoff_secs
            );
            println!("[CRASH RESTART] {} ({})", inst_id, msg);
            system::container::log_aether_event(inst_id, &format!("[CRASH RESTART] {}", msg));
            broadcast_event(
                state,
                DaemonEvent::InstanceHealthChanged {
                    id: inst_id.to_string(),
                    health_status: status_msg.unwrap_or_else(|| "CRASH_LOOP_BACKOFF".to_string()),
                    message: Some(msg),
                },
            );
            return;
        }

        let eff_id = format!("{}_{}", inst_id, sfx);
        let inst_id_owned = inst_id.to_string();
        let sfx_owned = sfx.to_string();
        println!(
            "[CRASH RESTART] Pod replica '{}[{}]' (slot {}, failure #{}, backoff {}s) died — respawning individual replica while siblings serve traffic.",
            inst_id, idx, sid, consecutive, backoff_secs
        );
        system::container::log_aether_event(
            inst_id,
            &format!(
                "[CRASH RESTART] Pod replica '{}[{}]' (slot {}, failure #{}, backoff {}s) died — respawning individual replica while siblings serve traffic.",
                inst_id, idx, sid, consecutive, backoff_secs
            ),
        );

        let spawned = spawn_blocking(move || {
            let cfg = system::load_daemon_config();
            let tool = if cfg.runtime == "docker" {
                "docker"
            } else {
                "podman"
            };
            let _ = std::process::Command::new(tool)
                .args(["rm", "-f", &format!("aether-{}", eff_id)])
                .status();
            let _ = system::nftables::teardown_nftables_pod(&eff_id);
            let _ = system::netlink::teardown_sandbox_network(&eff_id, sid);
            system::spawn_pod_custom(
                &inst_id_owned,
                &image,
                &cmd_parts,
                Some(sid),
                Some(&sfx_owned),
                true,
                Some(idx),
            )
        })
        .await
        .unwrap_or(false);

        if spawned {
            sync_instance_state(state).await;
        }
        return;
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let backoff_until = entry.backoff_until.unwrap_or(0);
    if now_secs < backoff_until {
        println!(
            "[CRASH RESTART] Pod '{}' died but backoff is active until {}s (remaining: {}s).",
            inst_id,
            backoff_until,
            backoff_until.saturating_sub(now_secs)
        );
        return;
    }

    let mut still_running = false;
    for _ in 0..6 {
        let procs = spawn_blocking(system::metrics::find_instance_processes_fast)
            .await
            .unwrap_or_default();
        still_running = procs
            .iter()
            .any(|p| system::container::matches_instance_process(&p.command, inst_id, None));
        if !still_running {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }

    if still_running {
        println!(
            "[CRASH MONITOR] Container exited for '{}', but other instance processes are still active. Ignoring.",
            inst_id
        );
        return;
    }

    let consecutive = entry.consecutive_failures.unwrap_or(0) + 1;
    let restart_count = entry.restart_count.unwrap_or(0) + 1;
    let inst_id_for_diag = inst_id.to_string();
    let exit_diag =
        spawn_blocking(move || system::inspect_container_exit_diagnosis(&inst_id_for_diag))
            .await
            .unwrap_or(None);
    if let Some(ref diag) = exit_diag {
        entry.last_exit_code = Some(diag.exit_code);
        entry.crash_diagnosis = Some(diag.summary.clone());
    }

    let backoff_secs = if consecutive >= 5 {
        entry.health_status = Some("CRASH_LOOP_BACKOFF".to_string());
        let msg = match exit_diag.as_ref() {
            Some(diag) => format!("Reached 5 rapid failures ({})", diag.summary),
            None => "Reached 5 rapid failures".to_string(),
        };
        broadcast_event(
            state,
            DaemonEvent::InstanceHealthChanged {
                id: inst_id.to_string(),
                health_status: "CRASH_LOOP_BACKOFF".to_string(),
                message: Some(msg),
            },
        );
        println!(
            "[CRASH RESTART] Pod '{}' reached 5 rapid failures. Entering CRASH_LOOP_BACKOFF (60s delay).",
            inst_id
        );
        60
    } else {
        std::cmp::min(1u64 << consecutive.saturating_sub(1), 60)
    };

    let image = entry.resolved_image();
    let cmd_parts: Vec<String> = entry
        .sandbox
        .as_ref()
        .map(|s| {
            if s.command.is_empty() {
                vec!["bash".to_string()]
            } else {
                s.command.clone()
            }
        })
        .unwrap_or_else(|| vec!["bash".to_string()]);

    println!(
        "[CRASH RESTART] Pod '{}' died. Instant fast-path restarting #{} (failures: {}) with {}s backoff...",
        inst_id, restart_count, consecutive, backoff_secs
    );
    broadcast_event(
        state,
        DaemonEvent::InstanceStatusChanged {
            id: inst_id.to_string(),
            status: "RESTARTING".to_string(),
            pid: None,
            started_at: None,
            uptime: None,
        },
    );

    let inst_id_owned = inst_id.to_string();
    let restarted = spawn_blocking(move || {
        system::restart_pod_on_crash(
            &inst_id_owned,
            &image,
            &cmd_parts,
            consecutive,
            restart_count,
            backoff_secs,
        )
    })
    .await
    .unwrap_or(false);

    if restarted {
        sync_instance_state(state).await;
    }
}

#[cfg(unix)]
fn set_fd_nonblocking(fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
    unsafe extern "C" {
        fn fcntl(fd: std::ffi::c_int, cmd: std::ffi::c_int, ...) -> std::ffi::c_int;
    }

    const F_GETFL: std::ffi::c_int = 3;
    const F_SETFL: std::ffi::c_int = 4;
    #[cfg(target_os = "linux")]
    const O_NONBLOCK: std::ffi::c_int = 0x800;
    #[cfg(not(target_os = "linux"))]
    const O_NONBLOCK: std::ffi::c_int = 0x0004;

    // SAFETY: `fd` is a valid open file descriptor owned by the caller.
    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PollLoopExit {
    Cancelled,
    Eof,
    Error,
}

#[cfg(unix)]
pub(crate) fn poll_nonblocking_lines<R, F>(
    reader: &mut R,
    cancel_token: &CancellationToken,
    poll_timeout_ms: i32,
    allow_broken_pipe_resync: bool,
    mut on_line: F,
) -> PollLoopExit
where
    R: std::io::Read + std::os::unix::io::AsRawFd,
    F: FnMut(&str),
{
    #[repr(C)]
    struct PollFd {
        fd: std::ffi::c_int,
        events: std::ffi::c_short,
        revents: std::ffi::c_short,
    }

    #[cfg(target_os = "macos")]
    type NfdsT = std::ffi::c_uint;
    #[cfg(not(target_os = "macos"))]
    type NfdsT = std::ffi::c_ulong;

    unsafe extern "C" {
        fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: std::ffi::c_int) -> std::ffi::c_int;
    }

    const POLLIN: std::ffi::c_short = 0x0001;
    const POLLERR: std::ffi::c_short = 0x0008;
    const POLLHUP: std::ffi::c_short = 0x0010;
    const POLLNVAL: std::ffi::c_short = 0x0020;

    let fd = reader.as_raw_fd();
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];

    loop {
        if cancel_token.is_cancelled() {
            return PollLoopExit::Cancelled;
        }

        let mut pfd = PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        };

        // SAFETY: `pfd` points to a single valid `PollFd` on the stack for the duration of `poll`.
        let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, poll_timeout_ms) };
        if cancel_token.is_cancelled() {
            return PollLoopExit::Cancelled;
        }

        if rc == 0 {
            continue;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return PollLoopExit::Error;
        }

        loop {
            if cancel_token.is_cancelled() {
                return PollLoopExit::Cancelled;
            }

            match reader.read(&mut buf) {
                Ok(0) => {
                    if !pending.is_empty() {
                        let tail = String::from_utf8_lossy(&pending);
                        let cleaned = tail.trim_end_matches(['\r', '\n']);
                        if !cleaned.is_empty() {
                            on_line(cleaned);
                        }
                    }
                    return PollLoopExit::Eof;
                }
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    let mut cursor = 0usize;
                    while let Some(rel) = pending[cursor..].iter().position(|&b| b == b'\n') {
                        let line_end = cursor + rel;
                        let text = String::from_utf8_lossy(&pending[cursor..line_end]);
                        let cleaned = text.trim_end_matches(['\r', '\n']);
                        on_line(cleaned);
                        cursor = line_end + 1;
                    }
                    if cursor > 0 {
                        pending.drain(..cursor);
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0
                    {
                        return PollLoopExit::Eof;
                    }
                    break;
                }
                Err(e)
                    if allow_broken_pipe_resync && e.kind() == std::io::ErrorKind::BrokenPipe =>
                {
                    // `/dev/kmsg` returns EPIPE when ring buffer entries were overwritten;
                    // the kernel automatically advances the descriptor to the next valid record.
                    continue;
                }
                Err(_) => {
                    return PollLoopExit::Error;
                }
            }
        }
    }
}

fn sleep_cancellable_blocking(cancel_token: &CancellationToken, total: Duration) -> bool {
    let deadline = std::time::Instant::now() + total;
    while std::time::Instant::now() < deadline {
        if cancel_token.is_cancelled() {
            return true;
        }
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        std::thread::sleep(rem.min(Duration::from_millis(50)));
    }
    cancel_token.is_cancelled()
}

pub(crate) fn dispatch_container_event_line(line: &str, state: &Arc<RwLock<DaemonState>>) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }

    if let Ok(val) = webergency_stack_core::codec::json::from_str::<
        webergency_stack_core::codec::ConfigValue,
    >(trimmed)
    {
        let name = val.get("Name").and_then(|n| n.as_str()).or_else(|| {
            val.get("Actor")
                .and_then(|a| a.get("Attributes"))
                .and_then(|attr| attr.get("name"))
                .and_then(|n| n.as_str())
        });

        if let Some(raw_name) = name
            && let Some((inst_id, suffix)) =
                system::container::extract_instance_id_from_container_name(raw_name)
        {
            let status = val
                .get("Status")
                .and_then(|s| s.as_str())
                .or_else(|| val.get("Action").and_then(|a| a.as_str()))
                .unwrap_or("");

            if status == "died" || status == "die" {
                let state_clone = state.clone();
                spawn(async move {
                    handle_fast_crash_event(&inst_id, suffix.as_deref(), &state_clone).await;
                });
            }
        }
    }
}

/// Spawns `program` with `args`, monitors its JSON event lines cooperatively until EOF or
/// `cancel_token` cancellation, and guarantees `child.kill()` + `child.wait()` so the event
/// monitor subprocess is terminated and reaped without zombie/orphan processes.
/// Returns `(Option<child_pid>, was_cancelled)`.
pub(crate) fn run_event_monitor_process(
    program: &str,
    args: &[&str],
    state: &Arc<RwLock<DaemonState>>,
    cancel_token: &CancellationToken,
) -> Result<(u32, bool), std::io::Error> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::null());

    let mut child = cmd.spawn()?;
    let child_pid = child.id();

    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Ok((child_pid, cancel_token.is_cancelled()));
    };

    #[cfg(unix)]
    let cancelled = {
        use std::os::unix::io::AsRawFd;
        if set_fd_nonblocking(stdout.as_raw_fd()).is_ok() {
            let exit = poll_nonblocking_lines(&mut stdout, cancel_token, 100, false, |line| {
                dispatch_container_event_line(line, state);
            });
            exit == PollLoopExit::Cancelled
        } else {
            use std::io::BufRead;
            let reader = std::io::BufReader::new(stdout);
            for line_res in reader.lines() {
                if cancel_token.is_cancelled() {
                    break;
                }
                match line_res {
                    Ok(line) => dispatch_container_event_line(&line, state),
                    Err(_) => break,
                }
            }
            cancel_token.is_cancelled()
        }
    };

    #[cfg(not(unix))]
    let cancelled = {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stdout);
        for line_res in reader.lines() {
            if cancel_token.is_cancelled() {
                break;
            }
            match line_res {
                Ok(line) => dispatch_container_event_line(&line, state),
                Err(_) => break,
            }
        }
        cancel_token.is_cancelled()
    };

    let _ = child.kill();
    let _ = child.wait();

    Ok((child_pid, cancelled))
}

pub fn start_container_event_monitor(
    state: Arc<RwLock<DaemonState>>,
    cancel_token: CancellationToken,
) -> JoinHandle<()> {
    spawn_blocking(move || {
        let event_args = [
            "events",
            "--filter",
            "type=container",
            "--filter",
            "event=died",
            "--filter",
            "event=die",
            "--format",
            "{{json .}}",
        ];

        while !cancel_token.is_cancelled() {
            let config = system::load_daemon_config();
            let runtime = if config.runtime == "docker" {
                "docker"
            } else {
                "podman"
            };

            println!("[EVENTS] Starting container event listener ({})", runtime);
            match run_event_monitor_process(runtime, &event_args, &state, &cancel_token) {
                Ok((_, true)) => break,
                Ok((_, false)) => {
                    if cancel_token.is_cancelled() {
                        break;
                    }
                    eprintln!("[EVENTS] Event stream closed. Reconnecting in 2s...");
                    if sleep_cancellable_blocking(&cancel_token, Duration::from_secs(2)) {
                        break;
                    }
                }
                Err(e) => {
                    if cancel_token.is_cancelled() {
                        break;
                    }
                    eprintln!(
                        "[EVENTS] Failed to spawn container event listener ({}): {}. Retrying in 3s...",
                        runtime, e
                    );
                    if sleep_cancellable_blocking(&cancel_token, Duration::from_secs(3)) {
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(target_os = "linux")]
pub fn start_kmsg_egress_listener(
    instances_path: std::path::PathBuf,
    cancel_token: CancellationToken,
) -> JoinHandle<()> {
    spawn_blocking(move || {
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::fs::OpenOptionsExt;

        const O_NONBLOCK: i32 = 0x800;

        let mut file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open("/dev/kmsg")
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!(
                    "[Egress Monitor] Cannot open /dev/kmsg: {}. Direct IP logging from kernel will be disabled.",
                    e
                );
                return;
            }
        };

        let _ = file.seek(SeekFrom::End(0));

        let mut egress_handles: HashMap<String, (std::fs::File, std::time::Instant)> = HashMap::new();
        let _ = poll_nonblocking_lines(&mut file, &cancel_token, 200, true, |line| {
            if let Some(ev) = system::parse_kernel_egress_log(line) {
                if system::validate_safe_identifier(&ev.instance_id).is_err() {
                    return;
                }
                let ts =
                    webergency_stack_core::rt::time::UtcDateTime::now().format("%Y-%m-%d %H:%M:%S");
                let entry_line = ev.to_egress_log_line(&ts);

                let needs_open = match egress_handles.get(&ev.instance_id) {
                    Some((_, opened_at)) => opened_at.elapsed() >= Duration::from_secs(5),
                    None => true,
                };
                if needs_open {
                    if egress_handles.len() >= 64 && !egress_handles.contains_key(&ev.instance_id) {
                        egress_handles.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(5));
                        if egress_handles.len() >= 64 {
                            egress_handles.clear();
                        }
                    }
                    let inst_egress_log = instances_path.join(&ev.instance_id).join("egress.log");
                    if let Ok(out_f) = std::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .append(true)
                        .open(&inst_egress_log)
                    {
                        egress_handles.insert(ev.instance_id.clone(), (out_f, std::time::Instant::now()));
                    } else {
                        egress_handles.remove(&ev.instance_id);
                    }
                }
                if let Some((out_f, _)) = egress_handles.get_mut(&ev.instance_id)
                    && writeln!(out_f, "{}", entry_line).is_err()
                {
                    egress_handles.remove(&ev.instance_id);
                }
            }
        });
    })
}

#[cfg(not(target_os = "linux"))]
pub fn start_kmsg_egress_listener(
    _instances_path: std::path::PathBuf,
    _cancel_token: CancellationToken,
) -> JoinHandle<()> {
    spawn(async {})
}

/// Dedicated background task running instance HTTP health checks concurrently
/// so slow or hanging replicas never stall the 1s monitor/metrics/SSE loop.
fn spawn_health_check_loop(
    state_clone: Arc<RwLock<DaemonState>>,
    cancel_token: CancellationToken,
) -> JoinHandle<()> {
    spawn(async move {
        let sem = Arc::new(webergency_stack_core::rt::sync::Semaphore::new(16));
        while !cancel_token.is_cancelled() {
            let mut slept = 0u64;
            while slept < 3000 && !cancel_token.is_cancelled() {
                sleep(Duration::from_millis(200)).await;
                slept += 200;
            }
            if cancel_token.is_cancelled() {
                break;
            }

            let reg = system::load_instance_registry_arc();
            let mut probe_tasks = Vec::new();
            for (inst_id, entry) in reg.iter() {
                if entry.enabled
                    && entry.events.started.is_some()
                    && entry.events.stopped.is_none()
                    && let Some(ref sb) = entry.sandbox
                    && let Some(ref hc) = sb.health_check
                {
                    let base_port = system::select_primary_port(&sb.ports, hc.port);
                    let timeout = std::cmp::max(hc.timeout_seconds, 1) as u64;
                    let expected_status = hc.expected_status;

                    let replica_targets: Vec<(usize, String)> =
                        system::resolve_replica_endpoints(sb, base_port)
                            .into_iter()
                            .map(|(idx, ip, port)| {
                                (idx, format!("http://{}:{}{}", ip, port, hc.path))
                            })
                            .collect();

                    let inst_id_owned = inst_id.clone();
                    let mut rep_handles = Vec::with_capacity(replica_targets.len());
                    for (idx, url) in replica_targets {
                        let sem_c = Arc::clone(&sem);
                        rep_handles.push(spawn(async move {
                            let _permit = sem_c.acquire().await;
                            let res = spawn_blocking(move || {
                                let probe_client = webergency_stack_core::net::http::HttpClient::new()
                                    .timeout(Duration::from_secs(timeout));
                                let status =
                                    probe_client.get(&url).map(|res| res.status()).unwrap_or(0);
                                (idx, status == expected_status)
                            })
                            .await
                            .unwrap_or((idx, false));
                            res
                        }));
                    }
                    probe_tasks.push((inst_id_owned, rep_handles));
                }
            }
            drop(reg);

            let mut probe_updates: Vec<(String, Vec<(usize, bool)>)> =
                Vec::with_capacity(probe_tasks.len());
            for (inst_id, handles) in probe_tasks {
                let mut results = Vec::with_capacity(handles.len());
                for h in handles {
                    if let Ok(pair) = h.await {
                        results.push(pair);
                    }
                }
                probe_updates.push((inst_id, results));
            }

            let mut ingress_sync_ids: Vec<String> = Vec::new();
            let mut health_events: Vec<DaemonEvent> = Vec::new();
            if !probe_updates.is_empty() {
                let reg_lock = read_state(&state_clone).registry_lock.clone();
                let _g = reg_lock.lock().unwrap_or_else(|e| e.into_inner());
                let mut fresh_reg = system::load_instance_registry();
                let mut reg_changed = false;

                for (inst_id, probe_results) in probe_updates {
                    let Some(entry) = fresh_reg.get_mut(&inst_id) else {
                        continue;
                    };
                    let total_reps = probe_results.len();
                    let healthy_reps = probe_results.iter().filter(|(_, ok)| *ok).count();

                    let mut rep_map = entry.replica_health.clone().unwrap_or_default();
                    let mut rep_health_changed = false;
                    let mut healed_keys = Vec::new();
                    for (idx, ok) in &probe_results {
                        let status_str = if *ok {
                            healed_keys.push(format!("{}:{}", inst_id, idx));
                            "HEALTHY"
                        } else {
                            "UNHEALTHY"
                        };
                        let old = rep_map.insert(idx.to_string(), status_str.to_string());
                        if old.as_deref() != Some(status_str) {
                            rep_health_changed = true;
                        }
                    }
                    if !healed_keys.is_empty() {
                        let mut s = write_state(&state_clone);
                        for hk in healed_keys {
                            s.replica_crash_state.remove(&hk);
                        }
                    }
                    entry.replica_health = Some(rep_map);

                    let new_status = if total_reps == 0 {
                        "UNHEALTHY".to_string()
                    } else if healthy_reps == total_reps {
                        "HEALTHY".to_string()
                    } else if healthy_reps > 0 {
                        format!("DEGRADED ({}/{})", healthy_reps, total_reps)
                    } else {
                        "UNHEALTHY".to_string()
                    };

                    if entry.health_status.as_deref() != Some(&new_status) || rep_health_changed {
                        if entry.health_status.as_deref() != Some(&new_status) {
                            entry.health_status = Some(new_status.clone());
                            health_events.push(DaemonEvent::InstanceHealthChanged {
                                id: inst_id.clone(),
                                health_status: new_status,
                                message: None,
                            });
                        }
                        if rep_health_changed {
                            ingress_sync_ids.push(inst_id);
                        }
                        reg_changed = true;
                    }
                }

                if reg_changed {
                    system::save_instance_registry(&fresh_reg);
                }
            }
            for ev in health_events {
                broadcast_event(&state_clone, ev);
            }
            for inst_id in ingress_sync_ids {
                let _ = spawn_blocking(move || {
                    system::sync_ingress_upstream_health(&inst_id);
                })
                .await;
            }
        }
    })
}

pub fn start_background_monitor(
    state_clone: Arc<RwLock<DaemonState>>,
    hostname_for_loop: String,
    os_name_for_loop: String,
    os_version_for_loop: String,
    has_podman: bool,
    has_docker: bool,
    cancel_token: CancellationToken,
) -> JoinHandle<()> {
    let _health_handle = spawn_health_check_loop(state_clone.clone(), cancel_token.clone());
    spawn(async move {
        let mut sys = System::new();
        let mut iter_count: u32 = 0;
        let mut service_tick: u32 = 0;
        let mut conn_tick: u32 = 0;
        let mut disk_tick: u32 = 0;
        let mut restart_tick: u32 = 0;
        let mut health_check_tick: u32 = 0;
        let mut last_tls_renewal = std::time::Instant::now();
        let mut log_rotation_tick: u32 = 0;
        let mut cert_tick: u32 = 0;
        let mut cached_services: Vec<system::ServiceInfo> = Vec::new();
        let mut cached_disks: Vec<system::DiskInfo> = Vec::new();
        let mut cached_certs: Vec<system::CertificateInfo> = Vec::new();
        let mut previous_instance_statuses: HashMap<String, (String, Option<u32>)> = HashMap::new();
        let mut missed_ticks: HashMap<String, u32> = HashMap::new();
        let mut metrics_tick: u32 = 0;

        loop {
            if cancel_token.is_cancelled() {
                break;
            }

            // Reap only explicitly tracked detached sandbox PIDs (R18)
            system::reap_tracked_sandbox_pids();

            iter_count += 1;
            if iter_count >= 120 {
                drop(sys);
                sys = System::new();
                iter_count = 0;
            }

            sys.refresh_cpu_usage();
            sys.refresh_memory();

            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let last_active = {
                let s = read_state(&state_clone);
                s.last_client_active
                    .load(std::sync::atomic::Ordering::Relaxed)
            };
            let client_attached = now_secs.saturating_sub(last_active) <= 10;
            let is_any_updating = any_instance_updating(&state_clone);
            let client_wants_services = {
                let s = read_state(&state_clone);
                s.client_wants_services
                    .load(std::sync::atomic::Ordering::Relaxed)
            };
            let client_wants_processes = {
                let s = read_state(&state_clone);
                s.client_wants_processes
                    .load(std::sync::atomic::Ordering::Relaxed)
            };

            let last_processes = if client_attached && client_wants_processes {
                sys.refresh_processes();
                let list = system::get_process_list(&mut sys);
                Arc::new(list)
            } else {
                let fast_procs = spawn_blocking(system::find_instance_processes_fast)
                    .await
                    .unwrap_or_default();
                let cores = sys.cpus().len() as f64;
                let cpu_divisor = if cores > 0.0 { cores } else { 1.0 };
                let total_mem = sys.total_memory();
                let mut procs = Vec::with_capacity(fast_procs.len());
                for mut p in fast_procs {
                    let pid_val = Pid::from_u32(p.pid);
                    if sys.refresh_process(pid_val)
                        && let Some(sp) = sys.process(pid_val)
                    {
                        p.cpu = sp.cpu_usage() as f64 / cpu_divisor;
                        p.mem = if total_mem > 0 {
                            (sp.memory() as f64 / total_mem as f64) * 100.0
                        } else {
                            0.0
                        };
                        p.rss = sp.memory() / 1024;
                        p.started_at = Some(
                            webergency_stack_core::rt::time::UtcDateTime::from_unix_secs(
                                sp.start_time(),
                            )
                            .to_rfc3339(),
                        );
                        p.uptime = None;
                    }
                    procs.push(p);
                }
                Arc::new(procs)
            };

            let cpu_percentages: Vec<f64> =
                sys.cpus().iter().map(|c| c.cpu_usage() as f64).collect();
            let memory_stats = system::get_memory_stats(&sys);
            let instances = system::list_instances(&last_processes).await;

            for inst in &instances {
                let current = (inst.status.clone(), inst.pid);
                if let Some(prev) = previous_instance_statuses.get(&inst.id)
                    && *prev != current
                {
                    broadcast_event(
                        &state_clone,
                        DaemonEvent::InstanceStatusChanged {
                            id: inst.id.clone(),
                            status: inst.status.clone(),
                            pid: inst.pid,
                            started_at: inst.started_at.clone(),
                            uptime: inst.uptime,
                        },
                    );
                }
                previous_instance_statuses.insert(inst.id.clone(), current);
            }
            previous_instance_statuses.retain(|id, _| instances.iter().any(|i| i.id == *id));

            metrics_tick += 1;
            if metrics_tick >= 2 {
                metrics_tick = 0;
                broadcast_event(
                    &state_clone,
                    DaemonEvent::SystemMetricsTick {
                        cpu_percentages: cpu_percentages.clone(),
                        ram_used: memory_stats.used,
                        ram_total: memory_stats.total,
                    },
                );
            }

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let cutoff = now.saturating_sub(15 * 60 * 1000);

            let load = System::load_average();
            let load_average = vec![load.one, load.five, load.fifteen];
            let uptime = System::uptime();

            let disk_threshold = if client_attached { 15 } else { 300 };
            disk_tick += 1;
            if disk_tick >= disk_threshold {
                cached_disks = spawn_blocking(system::get_disk_list)
                    .await
                    .unwrap_or_default();
                disk_tick = 0;
            }

            let should_watch_services =
                is_any_updating || (client_attached && client_wants_services);
            if should_watch_services {
                let service_threshold = if client_attached { 10 } else { 300 };
                service_tick += 1;
                if service_tick >= service_threshold || cached_services.is_empty() {
                    cached_services = system::get_systemctl_services(&sys);
                    service_tick = 0;
                }
            } else {
                service_tick = 0;
            }

            conn_tick += 1;
            let mut all_instance_conns = HashMap::new();
            if conn_tick >= 3 {
                conn_tick = 0;
                let mut conn_handles = Vec::new();
                for instance in &instances {
                    if let Some(instance_pid) = instance.pid
                        && instance.status == "RUNNING"
                    {
                        let inst_id = instance.id.clone();
                        let procs_arc = Arc::clone(&last_processes);
                        conn_handles.push(spawn(async move {
                            let conns = system::get_pod_connections(instance_pid, &procs_arc).await;
                            (inst_id, conns)
                        }));
                    }
                }
                for h in conn_handles {
                    if let Ok((inst_id, current_conns)) = h.await {
                        all_instance_conns.insert(inst_id, current_conns);
                    }
                }
            }

            cert_tick += 1;
            if cert_tick >= 5 || cached_certs.is_empty() {
                cert_tick = 0;
                cached_certs = spawn_blocking(system::list_certificates)
                    .await
                    .unwrap_or_default();
            }

            // 1. Periodic Reconciliation Safety Net (every 3 seconds)
            restart_tick += 1;
            if restart_tick >= 3 {
                restart_tick = 0;
                let reg_lock = read_state(&state_clone).registry_lock.clone();
                let reg = system::load_instance_registry_arc();
                let mut cleared_failures: Vec<String> = Vec::new();
                let mut crash_loop_ids: Vec<String> = Vec::new();
                let mut exit_diags: Vec<(String, i32, String)> = Vec::new();

                for (inst_id, entry) in reg.iter() {
                    // Per-instance update check (R20)
                    if is_instance_updating(&state_clone, inst_id) {
                        continue;
                    }

                    if entry.enabled
                        && entry.events.started.is_some()
                        && entry.events.stopped.is_none()
                    {
                        if entry
                            .sandbox
                            .as_ref()
                            .map(|s| s.is_pure_static())
                            .unwrap_or(false)
                        {
                            continue;
                        }
                        let policy = entry.restart_policy.as_deref().unwrap_or("on-failure");
                        if policy == "no" || policy == "never" {
                            if entry.crash_diagnosis.is_none() {
                                let inst_id_for_diag = inst_id.clone();
                                if let Some(diag) = spawn_blocking(move || {
                                    system::inspect_container_exit_diagnosis(&inst_id_for_diag)
                                })
                                .await
                                .unwrap_or(None)
                                {
                                    exit_diags.push((
                                        inst_id.clone(),
                                        diag.exit_code,
                                        diag.summary,
                                    ));
                                }
                            }
                            continue;
                        }
                        let is_running = instances
                            .iter()
                            .any(|i| i.id == *inst_id && i.status == "RUNNING");
                        let sandbox_alive = is_running
                            || last_processes.iter().any(|p| {
                                system::container::matches_instance_process(
                                    &p.command, inst_id, None,
                                )
                            });

                        let container_alive = if sandbox_alive {
                            true
                        } else {
                            let inst_id_for_check = inst_id.clone();
                            spawn_blocking(move || {
                                system::container::is_container_running(&inst_id_for_check)
                            })
                            .await
                            .unwrap_or(false)
                        };

                        if container_alive {
                            missed_ticks.remove(inst_id);
                            let last_restart = entry.last_restart_secs.unwrap_or(0);
                            if entry.consecutive_failures.unwrap_or(0) > 0
                                && last_restart > 0
                                && now_secs.saturating_sub(last_restart) > 300
                            {
                                cleared_failures.push(inst_id.clone());
                            }
                            continue;
                        }

                        let is_restarting = {
                            let s = read_state(&state_clone);
                            s.restarting_instances.contains(inst_id)
                        };
                        if is_restarting {
                            continue;
                        }

                        let missed = missed_ticks.entry(inst_id.clone()).or_insert(0);
                        *missed += 1;
                        if *missed < 2 {
                            continue;
                        }

                        let consecutive = entry.consecutive_failures.unwrap_or(0);
                        let backoff_until = entry.backoff_until.unwrap_or(0);

                        if now_secs >= backoff_until {
                            let next_consecutive = consecutive + 1;
                            let next_restart_count = entry.restart_count.unwrap_or(0) + 1;

                            let backoff_secs = if next_consecutive >= 5 {
                                crash_loop_ids.push(inst_id.clone());
                                broadcast_event(
                                    &state_clone,
                                    DaemonEvent::InstanceHealthChanged {
                                        id: inst_id.clone(),
                                        health_status: "CRASH_LOOP_BACKOFF".to_string(),
                                        message: Some("Reached 5 rapid failures".to_string()),
                                    },
                                );
                                println!(
                                    "[CRASH RESTART] Pod '{}' reached 5 rapid failures. Entering CRASH_LOOP_BACKOFF (60s delay).",
                                    inst_id
                                );
                                60
                            } else {
                                std::cmp::min(1u64 << next_consecutive.saturating_sub(1), 60)
                            };

                            missed_ticks.remove(inst_id);

                            let image = entry.resolved_image();
                            let cmd_parts: Vec<String> = entry
                                .sandbox
                                .as_ref()
                                .map(|s| {
                                    if s.command.is_empty() {
                                        vec!["bash".to_string()]
                                    } else {
                                        s.command.clone()
                                    }
                                })
                                .unwrap_or_else(|| vec!["bash".to_string()]);

                            println!(
                                "[CRASH RESTART] Pod '{}' missed in events. Reconciler fallback restarting #{} (failures: {}) with {}s backoff...",
                                inst_id, next_restart_count, next_consecutive, backoff_secs
                            );
                            broadcast_event(
                                &state_clone,
                                DaemonEvent::InstanceStatusChanged {
                                    id: inst_id.clone(),
                                    status: "RESTARTING".to_string(),
                                    pid: None,
                                    started_at: None,
                                    uptime: None,
                                },
                            );
                            let inst_id_owned = inst_id.clone();
                            let _ = spawn_blocking(move || {
                                system::restart_pod_on_crash(
                                    &inst_id_owned,
                                    &image,
                                    &cmd_parts,
                                    next_consecutive,
                                    next_restart_count,
                                    backoff_secs,
                                )
                            })
                            .await;
                        }
                    }
                }

                if !cleared_failures.is_empty()
                    || !crash_loop_ids.is_empty()
                    || !exit_diags.is_empty()
                {
                    let _g = reg_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let mut fresh_reg = system::load_instance_registry();
                    let mut changed = false;
                    for id in cleared_failures {
                        if let Some(entry) = fresh_reg.get_mut(&id) {
                            entry.consecutive_failures = Some(0);
                            changed = true;
                        }
                    }
                    for id in crash_loop_ids {
                        if let Some(entry) = fresh_reg.get_mut(&id) {
                            entry.health_status = Some("CRASH_LOOP_BACKOFF".to_string());
                            changed = true;
                        }
                    }
                    for (id, exit_code, summary) in exit_diags {
                        if let Some(entry) = fresh_reg.get_mut(&id) {
                            entry.last_exit_code = Some(exit_code);
                            entry.crash_diagnosis = Some(summary);
                            changed = true;
                        }
                    }
                    if changed {
                        system::save_instance_registry(&fresh_reg);
                    }
                }
            }

            // 2. Expired/idle ephemeral agentic task reaping (health probes run in dedicated concurrent task)
            health_check_tick += 1;
            if health_check_tick >= 3 {
                health_check_tick = 0;
                // Reap expired or idle ephemeral agentic task sessions
                let expired_tasks: Vec<Arc<system::TaskSessionHandle>> = {
                    let sessions_arc = {
                        let s = read_state(&state_clone);
                        s.task_sessions.clone()
                    };
                    let mut guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
                    let expired_ids: Vec<String> = guard
                        .iter()
                        .filter(|(_, h)| h.is_expired(now_secs))
                        .map(|(id, _)| id.clone())
                        .collect();
                    expired_ids
                        .into_iter()
                        .filter_map(|id| guard.remove(&id))
                        .collect()
                };
                let previews_arc = read_state(&state_clone).task_previews.clone();
                previews_arc.reap_expired(now_secs);
                for h in expired_tasks {
                    let tid = h.id.clone();
                    previews_arc.revoke_for_task(&tid);
                    let _ = spawn_blocking(move || h.teardown()).await;
                    system::log_audit(
                        "TASK_REAP",
                        "monitor",
                        Some(&tid),
                        "SUCCESS",
                        Some("Expired TTL or idle timeout"),
                        None,
                    );
                }
            }

            // 3. Periodic TLS Certificate Renewal Check
            if system::certificate_renewal_due(last_tls_renewal.elapsed().as_secs()) {
                last_tls_renewal = std::time::Instant::now();
                spawn_blocking(|| {
                    let _ = system::renew_certificates_and_reload();
                });
            }

            // 4. Log Rotation Check (every 60 seconds)
            log_rotation_tick += 1;
            if log_rotation_tick >= 60 {
                log_rotation_tick = 0;
                let max_log_bytes = 20 * 1024 * 1024;
                let max_log_files = 5;

                spawn_blocking(move || {
                    let daemon_log = std::path::Path::new("/var/log/aether/daemon.log");
                    let _ = system::rotate_log_if_needed(daemon_log, max_log_bytes, max_log_files);

                    let log_dir = std::path::Path::new("/var/log/aether");
                    if let Ok(entries) = std::fs::read_dir(log_dir) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if path.extension().and_then(|e| e.to_str()) == Some("log") {
                                let _ = system::rotate_log_if_needed(
                                    &path,
                                    max_log_bytes,
                                    max_log_files,
                                );
                            }
                        }
                    }

                    let inst_dir = system::get_instances_path();
                    if let Ok(entries) = std::fs::read_dir(inst_dir) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if p.is_dir() {
                                let _ = system::rotate_log_if_needed(
                                    &p.join("instance.log"),
                                    max_log_bytes,
                                    max_log_files,
                                );
                                let _ = system::rotate_log_if_needed(
                                    &p.join("aether.log"),
                                    max_log_bytes,
                                    max_log_files,
                                );
                                let _ = system::rotate_log_if_needed(
                                    &p.join("egress.log"),
                                    max_log_bytes,
                                    max_log_files,
                                );
                            }
                        }
                    }
                });
            }

            let config_for_loop = system::load_daemon_config_arc();

            {
                let mut state_write = write_state(&state_clone);

                for instance in &instances {
                    let history = state_write
                        .instance_history
                        .entry(instance.id.clone())
                        .or_default();

                    history.push(UsageSample {
                        timestamp: now,
                        cpu: instance.cpu,
                        rss: instance.rss,
                    });

                    history.retain(|s| s.timestamp >= cutoff);
                    if history.len() > 100 {
                        let drain_count = history.len() - 100;
                        history.drain(..drain_count);
                    }

                    if instance.status == "RUNNING" && instance.pid.is_some() {
                        if let Some(fresh_conns) = all_instance_conns.remove(&instance.id) {
                            let prev_conns = state_write
                                .previous_connections
                                .get(&instance.id)
                                .cloned()
                                .unwrap_or_default();

                            let match_conn =
                                |a: &system::ConnectionInfo, b: &system::ConnectionInfo| {
                                    a.protocol == b.protocol
                                        && a.local == b.local
                                        && a.remote == b.remote
                                };

                            let started: Vec<system::ConnectionInfo> = fresh_conns
                                .iter()
                                .filter(|c| !prev_conns.iter().any(|p| match_conn(c, p)))
                                .cloned()
                                .collect();

                            let stopped: Vec<system::ConnectionInfo> = prev_conns
                                .iter()
                                .filter(|p| !fresh_conns.iter().any(|c| match_conn(c, p)))
                                .cloned()
                                .collect();

                            if !started.is_empty() || !stopped.is_empty() {
                                let history_log = state_write
                                    .instance_network_history
                                    .entry(instance.id.clone())
                                    .or_default();
                                let seconds = (SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs()
                                    % 86400) as u32;
                                let hours = seconds / 3600;
                                let minutes = (seconds % 3600) / 60;
                                let secs = seconds % 60;
                                let time_str = format!("{:02}:{:02}:{:02}", hours, minutes, secs);

                                for c in started {
                                    let detail = if !c.remote.is_empty() && c.remote != "N/A" {
                                        format!("{}->{}", c.local, c.remote)
                                    } else {
                                        format!("{} (LISTEN)", c.local)
                                    };
                                    history_log.push(format!(
                                        "[{}] \x1b[32mSTARTED\x1b[0m: {} {}",
                                        time_str,
                                        c.protocol.to_uppercase(),
                                        detail
                                    ));
                                }

                                for c in stopped {
                                    let detail = if !c.remote.is_empty() && c.remote != "N/A" {
                                        format!("{}->{}", c.local, c.remote)
                                    } else {
                                        format!("{} (LISTEN)", c.local)
                                    };
                                    history_log.push(format!(
                                        "[{}] \x1b[31mSTOPPED\x1b[0m: {} {}",
                                        time_str,
                                        c.protocol.to_uppercase(),
                                        detail
                                    ));
                                }

                                if history_log.len() > 100 {
                                    let drain_count = history_log.len() - 100;
                                    history_log.drain(..drain_count);
                                }
                            }

                            state_write
                                .previous_connections
                                .insert(instance.id.clone(), fresh_conns);
                        }
                    } else {
                        state_write.previous_connections.remove(&instance.id);
                    }
                }
                let active_ids: std::collections::HashSet<String> =
                    instances.iter().map(|i| i.id.clone()).collect();
                state_write
                    .instance_history
                    .retain(|id, _| active_ids.contains(id));
                state_write
                    .instance_network_history
                    .retain(|id, _| active_ids.contains(id));
                state_write
                    .previous_connections
                    .retain(|id, _| active_ids.contains(id));

                let packages = compute_packages_from_instances(&instances);

                let mut snapshot = std::collections::BTreeMap::new();
                snapshot.insert(
                    "hostname".into(),
                    webergency_stack_core::codec::ConfigValue::String(hostname_for_loop.clone()),
                );
                snapshot.insert(
                    "osName".into(),
                    webergency_stack_core::codec::ConfigValue::String(os_name_for_loop.clone()),
                );
                snapshot.insert(
                    "osVersion".into(),
                    webergency_stack_core::codec::ConfigValue::String(os_version_for_loop.clone()),
                );
                snapshot.insert(
                    "hasPodman".into(),
                    webergency_stack_core::codec::ConfigValue::Bool(has_podman),
                );
                snapshot.insert(
                    "hasDocker".into(),
                    webergency_stack_core::codec::ConfigValue::Bool(has_docker),
                );
                snapshot.insert(
                    "configuredRuntime".into(),
                    config_for_loop.runtime.to_json(),
                );
                snapshot.insert("apiBind".into(), config_for_loop.api_bind.to_json());
                snapshot.insert(
                    "instancesPath".into(),
                    config_for_loop.instances_path.to_json(),
                );
                snapshot.insert("cpuLimit".into(), config_for_loop.cpu_limit.to_json());
                snapshot.insert("memoryLimit".into(), config_for_loop.memory_limit.to_json());
                snapshot.insert("npm".into(), config_for_loop.npm.to_json());
                snapshot.insert("cpuPercentages".into(), cpu_percentages.to_json());
                snapshot.insert("memoryStats".into(), memory_stats.to_json());
                let procs_to_serialize = if client_wants_processes {
                    &*last_processes
                } else {
                    &[] as &[system::ProcessInfo]
                };
                snapshot.insert("processes".into(), procs_to_serialize.to_json());
                snapshot.insert("instances".into(), instances.to_json());
                snapshot.insert("services".into(), cached_services.to_json());
                snapshot.insert("disks".into(), cached_disks.to_json());
                snapshot.insert("loadAverage".into(), load_average.to_json());
                let host_boot_time = webergency_stack_core::rt::time::UtcDateTime::now()
                    - std::time::Duration::from_secs(uptime);
                let host_started_at = host_boot_time.to_rfc3339();
                snapshot.insert("startedAt".into(), host_started_at.to_json());
                snapshot.insert("packages".into(), packages.to_json());
                snapshot.insert("certificates".into(), cached_certs.to_json());
                snapshot.insert(
                    "selectedConnections".into(),
                    webergency_stack_core::codec::ConfigValue::Array(vec![]),
                );
                snapshot.insert(
                    "instanceLogLines".into(),
                    webergency_stack_core::codec::ConfigValue::Array(vec![]),
                );
                snapshot.insert(
                    "aetherLogLines".into(),
                    webergency_stack_core::codec::ConfigValue::Array(vec![]),
                );
                snapshot.insert(
                    "instanceHistory".into(),
                    webergency_stack_core::codec::ConfigValue::Array(vec![]),
                );
                snapshot.insert(
                    "instanceNetworkHistory".into(),
                    webergency_stack_core::codec::ConfigValue::Array(vec![]),
                );

                state_write.instances = Arc::new(instances);
                state_write.cached_snapshot = Arc::new(snapshot);
            }

            let sleep_ms = if client_attached { 1000 } else { 2500 };
            select! {
                _ = cancel_token.cancelled() => {
                    break;
                },
                _ = sleep(Duration::from_millis(sleep_ms)) => {},
            }
        }
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::state::SignInRateLimiter;
    use std::collections::{BTreeMap, HashSet};
    use std::io::Write;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::sync::Mutex;

    fn dummy_daemon_state(cancel_token: CancellationToken) -> Arc<RwLock<DaemonState>> {
        let dir = std::env::temp_dir().join(format!(
            "aether-mon-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let (event_tx, _) = webergency_stack_core::rt::sync::broadcast::channel(8);
        Arc::new(RwLock::new(DaemonState {
            instance_history: HashMap::new(),
            instance_network_history: HashMap::new(),
            previous_connections: HashMap::new(),
            instances: Arc::new(Vec::new()),
            cached_snapshot: Arc::new(BTreeMap::new()),
            last_client_active: std::sync::atomic::AtomicU64::new(0),
            updating_instances: Arc::new(Mutex::new(HashSet::new())),
            registry_lock: Arc::new(Mutex::new(())),
            client_wants_services: std::sync::atomic::AtomicBool::new(false),
            client_wants_processes: std::sync::atomic::AtomicBool::new(false),
            last_crash_restart: HashMap::new(),
            replica_crash_state: HashMap::new(),
            restarting_instances: HashSet::new(),
            event_tx,
            identity: Arc::new(system::IdentityStore::open(&dir)),
            machine_token: None,
            sign_in_limiter: Arc::new(SignInRateLimiter::new()),
            argon2_semaphore: Arc::new(webergency_stack_core::rt::sync::Semaphore::new(2)),
            cancel_token,
            task_sessions: Arc::new(Mutex::new(HashMap::new())),
            task_quota: Arc::new(system::TaskQuotaTracker::new()),
            job_store: Arc::new(system::JobStore::open(dir.join("jobs.json"))),
            schedule_store: Arc::new(system::ScheduleStore::open(dir.join("schedules.json"))),
            metering: Arc::new(system::MeteringStore::open(dir.join("usage_receipts.jsonl"))),
            task_previews: Arc::new(system::TaskPreviewStore::new()),
            job_log_channels: Arc::new(Mutex::new(HashMap::new())),
        }))
    }

    #[test]
    fn event_monitor_process_kills_and_reaps_child_on_cancellation() {
        let cancel_token = CancellationToken::new();
        let state = dummy_daemon_state(cancel_token.clone());
        let cancel_trigger = cancel_token.clone();

        let killer_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            cancel_trigger.cancel();
        });

        let started = std::time::Instant::now();
        let (child_pid, was_cancelled) =
            run_event_monitor_process("/bin/sleep", &["30"], &state, &cancel_token)
                .expect("spawn /bin/sleep monitor substitute");
        killer_thread.join().unwrap();

        assert!(was_cancelled, "expected cancellation exit");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "monitor process should terminate promptly on cancellation"
        );
        assert!(
            !webergency_stack_core::sys::service::is_pid_alive(child_pid),
            "monitor child PID {} must be killed and reaped without zombies",
            child_pid
        );
    }

    #[test]
    fn poll_nonblocking_lines_reads_frames_and_wakes_on_cancel() {
        unsafe extern "C" {
            fn pipe(fds: *mut std::ffi::c_int) -> std::ffi::c_int;
        }

        let mut fds = [-1i32; 2];
        // SAFETY: `fds` points to a 2-element array for POSIX `pipe(2)`.
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);

        // SAFETY: `fds[0]` and `fds[1]` are newly created valid pipe descriptors.
        let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        // SAFETY: `fds[1]` is the write end of the newly created pipe.
        let mut writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        set_fd_nonblocking(reader.as_raw_fd()).unwrap();

        let cancel_token = CancellationToken::new();
        let cancel_for_writer = cancel_token.clone();

        let writer_handle = std::thread::spawn(move || {
            writeln!(writer, "alpha-line").unwrap();
            writeln!(writer, "beta-line").unwrap();
            writer.flush().unwrap();
            std::thread::sleep(Duration::from_millis(120));
            cancel_for_writer.cancel();
            // Keep `writer` open until after `cancel()` to prove `poll(2)` wakes on an idle fd!
            std::thread::sleep(Duration::from_millis(150));
            drop(writer);
        });

        let mut seen = Vec::new();
        let exit = poll_nonblocking_lines(&mut reader, &cancel_token, 50, true, |line| {
            seen.push(line.to_string());
        });

        assert_eq!(exit, PollLoopExit::Cancelled);
        assert_eq!(
            seen,
            vec!["alpha-line".to_string(), "beta-line".to_string()]
        );
        writer_handle.join().unwrap();
    }

    #[test]
    fn test_parse_pod_replica_suffix() {
        assert_eq!(parse_pod_replica_suffix("0"), Some((false, 0)));
        assert_eq!(parse_pod_replica_suffix("2"), Some((false, 2)));
        assert_eq!(parse_pod_replica_suffix("next_1"), Some((true, 1)));
        assert_eq!(parse_pod_replica_suffix("next_12"), Some((true, 12)));
        assert_eq!(parse_pod_replica_suffix("next"), None);
        assert_eq!(parse_pod_replica_suffix("main"), None);
        assert_eq!(parse_pod_replica_suffix(""), None);
        assert_eq!(parse_pod_replica_suffix("next_"), None);
    }

    #[test]
    fn test_compute_replica_crash_backoff() {
        assert_eq!(compute_replica_crash_backoff(0), (1, 1, false));
        assert_eq!(compute_replica_crash_backoff(1), (2, 2, false));
        assert_eq!(compute_replica_crash_backoff(2), (3, 4, false));
        assert_eq!(compute_replica_crash_backoff(3), (4, 8, false));
        assert_eq!(compute_replica_crash_backoff(4), (5, 60, true));
        assert_eq!(compute_replica_crash_backoff(9), (10, 60, true));
    }
}
