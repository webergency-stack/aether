use super::scale::publish_ingress_after_health_gate;
use crate::system::config::{get_instances_path, load_daemon_config};
use crate::system::ingress::notify_ingress_reload;
use crate::system::ingress_ipc::{IngressServiceState, notify_instance_service_state};
use crate::system::metrics::{get_process_list, is_process_alive};
use crate::system::registry::{load_instance_registry, save_instance_registry};
use crate::system::utils::{allocate_sandbox_id, get_current_iso_time};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use webergency_stack_core::obs::host::System;

static TRACKED_SANDBOX_PIDS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<u32>>> =
    std::sync::OnceLock::new();

fn tracked_pids_set() -> &'static std::sync::Mutex<std::collections::HashSet<u32>> {
    TRACKED_SANDBOX_PIDS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

pub fn register_tracked_sandbox_pid(pid: u32) {
    if pid > 0
        && let Ok(mut set) = tracked_pids_set().lock()
    {
        set.insert(pid);
    }
}

pub fn unregister_tracked_sandbox_pid(pid: u32) {
    if let Ok(mut set) = tracked_pids_set().lock() {
        set.remove(&pid);
    }
}

pub fn get_tracked_sandbox_pids() -> Vec<u32> {
    tracked_pids_set()
        .lock()
        .map(|set| set.iter().copied().collect())
        .unwrap_or_default()
}

/// Reaps only explicitly tracked detached `aether-sandbox` child PIDs via `waitpid(pid, WNOHANG)`.
pub fn reap_tracked_sandbox_pids() -> Vec<u32> {
    #[cfg(unix)]
    unsafe extern "C" {
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    }
    #[cfg(unix)]
    const WNOHANG: i32 = 1;
    #[cfg(unix)]
    const ESRCH: i32 = 3;
    #[cfg(unix)]
    const ECHILD: i32 = 10;

    let pids = get_tracked_sandbox_pids();
    let mut reaped = Vec::new();
    for pid in pids {
        #[cfg(unix)]
        unsafe {
            let mut status: i32 = 0;
            let res = waitpid(pid as i32, &mut status, WNOHANG);
            if res == pid as i32 {
                unregister_tracked_sandbox_pid(pid);
                reaped.push(pid);
            } else if res == -1 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == ECHILD || err == ESRCH {
                    unregister_tracked_sandbox_pid(pid);
                }
            }
        }
    }
    reaped
}

pub fn extract_instance_suffix(command_line: &str, instance_id: &str) -> Option<String> {
    let tokens: Vec<&str> = command_line.split_whitespace().collect();

    // 1. Check container name tokens (--name aether-<id>_<suffix> or -n aether-<id>_<suffix>)
    for (idx, token) in tokens.iter().enumerate() {
        let container_val = if (*token == "--name" || *token == "-n") && idx + 1 < tokens.len() {
            Some(tokens[idx + 1])
        } else if let Some(val) = token.strip_prefix("--name=") {
            Some(val)
        } else {
            token.strip_prefix("-n=")
        };

        if let Some(cname) = container_val
            && let Some((parsed_id, parsed_sfx)) = extract_instance_id_from_container_name(cname)
            && parsed_id == instance_id
        {
            return parsed_sfx;
        }
    }

    // 2. Check aether-sandbox CLI arguments (--id <id> --suffix <suffix>)
    if command_line.contains("aether-sandbox")
        || command_line.contains("sandbox.js")
        || command_line.contains("sandbox.ts")
    {
        let mut id_matched = false;
        let mut actual_suffix: Option<String> = None;

        let mut i = 0;
        while i < tokens.len() {
            if (tokens[i] == "--id" || tokens[i] == "-id") && i + 1 < tokens.len() {
                if tokens[i + 1] == instance_id {
                    id_matched = true;
                }
                i += 2;
                continue;
            }
            if (tokens[i] == "--suffix" || tokens[i] == "-suffix") && i + 1 < tokens.len() {
                actual_suffix = Some(tokens[i + 1].to_string());
                i += 2;
                continue;
            }
            i += 1;
        }

        if !id_matched {
            let id_dir = format!("/{}/", instance_id);
            let id_end = format!("/{}", instance_id);
            if command_line.contains(&id_dir) || command_line.ends_with(&id_end) {
                id_matched = true;
            }
        }

        if id_matched {
            return actual_suffix;
        }
    }

    None
}

pub fn matches_instance_process(
    command_line: &str,
    instance_id: &str,
    suffix: Option<&str>,
) -> bool {
    let tokens: Vec<&str> = command_line.split_whitespace().collect();
    for (idx, token) in tokens.iter().enumerate() {
        let container_val = if (*token == "--name" || *token == "-n") && idx + 1 < tokens.len() {
            Some(tokens[idx + 1])
        } else if let Some(val) = token.strip_prefix("--name=") {
            Some(val)
        } else {
            token.strip_prefix("-n=")
        };

        if let Some(cname) = container_val
            && let Some((parsed_id, parsed_sfx)) = extract_instance_id_from_container_name(cname)
            && parsed_id == instance_id
        {
            let matches_sfx = match suffix {
                None => true,
                Some("main") => {
                    parsed_sfx.is_none()
                        || parsed_sfx
                            .as_deref()
                            .map(|s| s.parse::<usize>().is_ok())
                            .unwrap_or(false)
                }
                Some("next") => {
                    parsed_sfx.as_deref() == Some("next")
                        || parsed_sfx
                            .as_deref()
                            .map(|s| s.starts_with("next"))
                            .unwrap_or(false)
                }
                Some(expected) => {
                    parsed_sfx.as_deref() == Some(expected)
                        || parsed_sfx
                            .as_deref()
                            .map(|s| s.starts_with(&format!("{}_", expected)))
                            .unwrap_or(false)
                }
            };
            if matches_sfx {
                return true;
            }
        }
    }

    if !command_line.contains("aether-sandbox")
        && !command_line.contains("sandbox.js")
        && !command_line.contains("sandbox.ts")
    {
        return false;
    }

    let mut id_matched = false;
    let mut actual_suffix: Option<&str> = None;

    let mut i = 0;
    while i < tokens.len() {
        if (tokens[i] == "--id" || tokens[i] == "-id") && i + 1 < tokens.len() {
            if tokens[i + 1] == instance_id {
                id_matched = true;
            }
            i += 2;
            continue;
        }
        if (tokens[i] == "--suffix" || tokens[i] == "-suffix") && i + 1 < tokens.len() {
            actual_suffix = Some(tokens[i + 1]);
            i += 2;
            continue;
        }
        i += 1;
    }

    if !id_matched {
        let id_dir = format!("/{}/", instance_id);
        let id_end = format!("/{}", instance_id);
        if command_line.contains(&id_dir) || command_line.ends_with(&id_end) {
            id_matched = true;
        }
    }

    if !id_matched {
        return false;
    }

    match suffix {
        None => true,
        Some("main") => {
            actual_suffix.is_none()
                || actual_suffix
                    .map(|s| s.parse::<usize>().is_ok())
                    .unwrap_or(false)
        }
        Some("next") => {
            actual_suffix == Some("next")
                || actual_suffix
                    .map(|s| s.starts_with("next"))
                    .unwrap_or(false)
        }
        Some(expected) => {
            actual_suffix == Some(expected)
                || actual_suffix
                    .map(|s| s.starts_with(&format!("{}_", expected)))
                    .unwrap_or(false)
        }
    }
}

pub fn is_container_running(instance_id: &str) -> bool {
    let config = load_daemon_config();
    let runtime = if config.runtime == "docker" {
        "docker"
    } else {
        "podman"
    };
    let clean_id = instance_id.strip_suffix("_next").unwrap_or(instance_id);

    for candidate in &[
        format!("aether-{}", clean_id),
        format!("aether-{}_next", clean_id),
    ] {
        let output = std::process::Command::new(runtime)
            .args(["inspect", "-f", "{{.State.Running}}", candidate])
            .output();

        if let Ok(out) = output
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            if s.trim() == "true" {
                return true;
            }
        }
    }
    false
}

pub fn get_container_pid(instance_id: &str) -> Option<u32> {
    let config = load_daemon_config();
    let runtime = if config.runtime == "docker" {
        "docker"
    } else {
        "podman"
    };
    let clean_id = instance_id.strip_suffix("_next").unwrap_or(instance_id);

    for candidate in &[
        format!("aether-{}", clean_id),
        format!("aether-{}_next", clean_id),
    ] {
        let output = std::process::Command::new(runtime)
            .args(["inspect", "-f", "{{.State.Pid}}", candidate])
            .output();

        if let Ok(out) = output
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Ok(p) = s.trim().parse::<u32>()
                && p > 0
            {
                return Some(p);
            }
        }
    }
    None
}

pub fn parse_inspect_exit_output(raw: &str) -> Option<crate::system::utils::CrashDiagnosis> {
    let line = raw.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }
    let (code_str, oom_str) = line.split_once(':')?;
    let exit_code = code_str.trim().parse::<i32>().ok()?;
    let oom_killed = oom_str.trim().eq_ignore_ascii_case("true");
    Some(crate::system::utils::diagnose_exit_code(
        exit_code, oom_killed,
    ))
}

pub fn inspect_container_exit_diagnosis(
    container_name: &str,
) -> Option<crate::system::utils::CrashDiagnosis> {
    let trimmed = container_name.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let config = load_daemon_config();
    let runtime = if config.runtime == "docker" {
        "docker"
    } else {
        "podman"
    };

    let mut candidates = Vec::new();
    if trimmed.starts_with("aether-") {
        candidates.push(trimmed.to_string());
    } else {
        let clean_id = trimmed.strip_suffix("_next").unwrap_or(trimmed);
        candidates.push(format!("aether-{}", clean_id));
        candidates.push(format!("aether-{}_next", clean_id));
        candidates.push(format!("aether-{}-0", clean_id));
        candidates.push(format!("aether-{}_0", clean_id));
    }

    for candidate in &candidates {
        let output = std::process::Command::new(runtime)
            .args([
                "inspect",
                "--format",
                "{{.State.ExitCode}}:{{.State.OOMKilled}}",
                candidate,
            ])
            .output();

        if let Ok(out) = output
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Some(diag) = parse_inspect_exit_output(&s) {
                return Some(diag);
            }
        }
    }
    None
}

pub fn extract_instance_id_from_container_name(name: &str) -> Option<(String, Option<String>)> {
    let clean = name.trim_start_matches('/');
    let target = clean.strip_prefix("aether-")?;

    // If target ends with a worker suffix e.g. -0, -1, strip it to get the base container name
    let base = if let Some((prefix, worker_idx)) = target.rsplit_once('-') {
        if !worker_idx.is_empty() && worker_idx.chars().all(|c| c.is_ascii_digit()) {
            prefix
        } else {
            target
        }
    } else {
        target
    };

    if let Some((id, sfx)) = base.split_once('_') {
        Some((id.to_string(), Some(sfx.to_string())))
    } else {
        Some((base.to_string(), None))
    }
}

pub fn spawn_pod_custom_pid(
    instance_id: &str,
    image: &str,
    command: &[String],
    sandbox_id_override: Option<u32>,
    suffix: Option<&str>,
    _no_nginx: bool,
    replica_index: Option<usize>,
) -> Option<u32> {
    let instances_path = get_instances_path();
    let log_path = instances_path.join(instance_id).join("instance.log");
    let parent = log_path.parent().unwrap();
    if !parent.exists() {
        let _ = fs::create_dir_all(parent);
    }

    let aether_log_path = log_path.with_file_name("aether.log");

    let out_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&aether_log_path)
        .ok()?;

    let err_file = out_file.try_clone().ok()?;

    let registry_path = instances_path
        .parent()
        .map(|p| p.join("instances.json"))
        .unwrap_or_else(|| instances_path.join("instances.json"));
    let absolute_registry_path = registry_path.to_string_lossy().to_string();

    let mut exe_dir = std::env::current_exe().unwrap_or_default();
    exe_dir.pop();
    let sandbox_bin = exe_dir.join("aether-sandbox");

    let sandbox_bin_path = if sandbox_bin.exists() {
        sandbox_bin
    } else {
        PathBuf::from("aether-sandbox")
    };

    let mut args = vec![
        "--config".to_string(),
        absolute_registry_path,
        "--id".to_string(),
        instance_id.to_string(),
    ];

    if let Some(sid) = sandbox_id_override {
        args.push("--sandbox-id".to_string());
        args.push(sid.to_string());
    }

    if let Some(sfx) = suffix {
        args.push("--suffix".to_string());
        args.push(sfx.to_string());
    }

    if let Some(r_idx) = replica_index {
        args.push("--replica-index".to_string());
        args.push(r_idx.to_string());
    }

    if !image.is_empty() {
        args.push("--image".to_string());
        args.push(image.to_string());
    }

    args.push("--".to_string());
    args.extend(command.iter().cloned());

    let child = Command::new(sandbox_bin_path)
        .args(&args)
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .stdin(Stdio::null())
        .spawn();

    match child {
        Ok(c) => {
            let pid = c.id();
            register_tracked_sandbox_pid(pid);
            Some(pid)
        }
        Err(_) => None,
    }
}

pub fn spawn_pod_custom(
    instance_id: &str,
    image: &str,
    command: &[String],
    sandbox_id_override: Option<u32>,
    suffix: Option<&str>,
    no_nginx: bool,
    replica_index: Option<usize>,
) -> bool {
    spawn_pod_custom_pid(
        instance_id,
        image,
        command,
        sandbox_id_override,
        suffix,
        no_nginx,
        replica_index,
    )
    .is_some()
}

pub fn start_pod(instance_id: &str, image: &str, command: &[String]) -> bool {
    let registry = load_instance_registry();
    let entry_opt = registry.get(instance_id).cloned();
    let sb_opt = entry_opt.as_ref().and_then(|e| e.sandbox.as_ref());
    let mode_label = sb_opt
        .and_then(|s| s.static_config.as_ref())
        .map(|sc| sc.mode.as_str())
        .unwrap_or("dynamic");
    log_aether_event(
        instance_id,
        &format!(
            "[START] Starting instance '{}' (image={}, mode={})",
            instance_id, image, mode_label
        ),
    );

    // Pure static mode: no container, no sandbox — activate release symlink and signal ingress reload directly.
    if let Some(sb) = sb_opt
        && sb.is_pure_static()
    {
        let version = entry_opt
            .as_ref()
            .map(|e| e.version.as_str())
            .unwrap_or("1.0.0");
        if let Ok(rel_dir) = crate::system::static_assets::static_release_dir(instance_id, version)
        {
            let parked = crate::system::static_assets::static_releases_dir(instance_id)
                .join(format!(".staging-{}", version));
            if rel_dir.is_dir() || parked.is_dir() {
                if let Err(err) =
                    crate::system::static_assets::activate_static_release(instance_id, version)
                {
                    log_aether_event(
                        instance_id,
                        &format!("[START] Failed to activate static release '{}': {}", version, err),
                    );
                    return false;
                }
            }
        }
        if !crate::system::static_assets::static_link_path(instance_id).exists() {
            log_aether_event(
                instance_id,
                "[START] Cannot start pure static instance: no staged static release found.",
            );
            return false;
        }
        let mut reg_update = load_instance_registry();
        let ready_entry = if let Some(entry) = reg_update.get_mut(instance_id) {
            entry.enabled = true;
            entry.events.started = Some(get_current_iso_time());
            entry.events.stopped = None;
            entry.consecutive_failures = Some(0);
            entry.health_status = Some("HEALTHY".to_string());
            let cloned = entry.clone();
            save_instance_registry(&reg_update);
            Some(cloned)
        } else {
            None
        };
        if let Some(ref e) = ready_entry {
            notify_instance_service_state(instance_id, e, IngressServiceState::Ready);
        } else {
            notify_ingress_reload();
        }
        log_aether_event(
            instance_id,
            &format!("[START] Pure static site active (version {}).", version),
        );
        return true;
    }

    // Signal ingress that this instance is starting so incoming requests hold instead of 502ing.
    if let Some(ref e) = entry_opt {
        notify_instance_service_state(instance_id, e, IngressServiceState::Starting);
    }

    // Hybrid mode: ensure static symlink points to current version before starting container
    if let Some(sb) = sb_opt
        && sb.has_static_assets()
        && !crate::system::static_assets::static_link_path(instance_id).exists()
    {
        let version = entry_opt
            .as_ref()
            .map(|e| e.version.as_str())
            .unwrap_or("1.0.0");
        let _ = crate::system::static_assets::activate_static_release(instance_id, version);
    }

    let replicas_opt = sb_opt.and_then(|s| s.replicas.as_ref());
    let has_health_check = sb_opt.and_then(|s| s.health_check.as_ref()).is_some();

    let ok = if let Some(rep) = replicas_opt {
        if rep.count > 1 && rep.mode == "pod" {
            let mut assigned_ids = std::collections::HashSet::new();
            for (other_id, other) in &registry {
                if other_id != instance_id
                    && let Some(ref other_sb) = other.sandbox
                {
                    assigned_ids.insert(other_sb.id);
                    if let Some(ref other_replicas) = other_sb.replica_sandboxes {
                        for rid in other_replicas {
                            assigned_ids.insert(*rid);
                        }
                    }
                }
            }

            let primary_id = sb_opt.map(|s| s.id).unwrap_or(1);
            assigned_ids.insert(primary_id);

            let mut pod_sandbox_ids = vec![primary_id];
            for _ in 1..rep.count {
                let next_id = allocate_sandbox_id(&assigned_ids, None).unwrap_or(1);
                assigned_ids.insert(next_id);
                pod_sandbox_ids.push(next_id);
            }

            let mut reg_update = load_instance_registry();
            if let Some(e) = reg_update.get_mut(instance_id) {
                if let Some(ref mut s) = e.sandbox {
                    s.replica_sandboxes = Some(pod_sandbox_ids.clone());
                }
                save_instance_registry(&reg_update);
            }

            let mut all_ok = true;
            for (idx, &sid) in pod_sandbox_ids.iter().enumerate() {
                let suffix_str = format!("{}", idx);
                let spawned = spawn_pod_custom(
                    instance_id,
                    image,
                    command,
                    Some(sid),
                    Some(&suffix_str),
                    true,
                    Some(idx),
                );
                if !spawned {
                    all_ok = false;
                }
            }

            if !has_health_check {
                notify_ingress_reload();
            }

            all_ok
        } else {
            let mut reg_update = load_instance_registry();
            if let Some(e) = reg_update.get_mut(instance_id)
                && let Some(ref mut s) = e.sandbox
                && s.replica_sandboxes.is_some()
            {
                s.replica_sandboxes = None;
                save_instance_registry(&reg_update);
            }
            spawn_pod_custom(instance_id, image, command, None, None, true, None)
        }
    } else {
        let mut reg_update = load_instance_registry();
        if let Some(e) = reg_update.get_mut(instance_id)
            && let Some(ref mut s) = e.sandbox
            && s.replica_sandboxes.is_some()
        {
            s.replica_sandboxes = None;
            save_instance_registry(&reg_update);
        }
        spawn_pod_custom(instance_id, image, command, None, None, true, None)
    };

    if ok {
        log_aether_event(instance_id, "[START] Pod instance spawned successfully.");
        std::thread::sleep(std::time::Duration::from_millis(500));

        let mut registry = load_instance_registry();
        let ready_entry = if let Some(entry) = registry.get_mut(instance_id) {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            entry.enabled = true;
            entry.events.started = Some(get_current_iso_time());
            entry.events.stopped = None;
            entry.backoff_until = Some(now_secs + 15);
            entry.consecutive_failures = Some(0);
            if entry
                .sandbox
                .as_ref()
                .and_then(|s| s.health_check.as_ref())
                .is_some()
            {
                entry.health_status = Some("STARTING".to_string());
            } else {
                entry.health_status = Some("HEALTHY".to_string());
            }
            let cloned = entry.clone();
            save_instance_registry(&registry);
            Some(cloned)
        } else {
            None
        };
        if has_health_check {
            publish_ingress_after_health_gate(instance_id);
        } else if let Some(ref e) = ready_entry {
            notify_instance_service_state(instance_id, e, IngressServiceState::Ready);
        } else {
            notify_ingress_reload();
        }
        true
    } else {
        log_aether_event(instance_id, "[START] Failed to spawn pod instance.");
        false
    }
}

pub fn restart_pod_on_crash(
    instance_id: &str,
    image: &str,
    command: &[String],
    consecutive_failures: u32,
    restart_count: u32,
    backoff_secs: u64,
) -> bool {
    let exit_diag = inspect_container_exit_diagnosis(instance_id);
    let ok = start_pod(instance_id, image, command);
    if ok {
        let diag_suffix = exit_diag
            .as_ref()
            .map(|d| format!(" [reason: {}]", d.summary))
            .unwrap_or_default();
        log_aether_event(
            instance_id,
            &format!(
                "Pod instance crash-restarted (restart #{}, failures: {}){}.",
                restart_count, consecutive_failures, diag_suffix
            ),
        );
        let mut registry = load_instance_registry();
        if let Some(entry) = registry.get_mut(instance_id) {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            entry.enabled = true;
            entry.events.started = Some(get_current_iso_time());
            entry.events.stopped = None;
            entry.restart_count = Some(restart_count);
            entry.consecutive_failures = Some(consecutive_failures);
            entry.last_restart_secs = Some(now_secs);
            entry.backoff_until = Some(now_secs + backoff_secs);
            if let Some(diag) = exit_diag {
                entry.last_exit_code = Some(diag.exit_code);
                entry.crash_diagnosis = Some(diag.summary);
            }
            if entry
                .sandbox
                .as_ref()
                .and_then(|s| s.health_check.as_ref())
                .is_some()
            {
                entry.health_status = Some("STARTING".to_string());
            } else {
                entry.health_status = Some("HEALTHY".to_string());
            }
            save_instance_registry(&registry);
        }
        true
    } else {
        false
    }
}

pub fn stop_pod_custom(pid: u32, instance_id: &str, sandbox_id: u32, suffix: Option<&str>) -> bool {
    let effective_id = if let Some(sfx) = suffix {
        format!("{}_{}", instance_id, sfx)
    } else {
        instance_id.to_string()
    };

    if pid > 0 && is_process_alive(pid) {
        let _ = webergency_stack_core::sys::process::send_signal(
            pid,
            webergency_stack_core::sys::process::ProcessSignal::Term,
        );
    }

    // Wait up to 3s for graceful exit
    for _ in 0..30 {
        if !is_process_alive(pid) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // Force kill if still alive
    if is_process_alive(pid) {
        let _ = webergency_stack_core::sys::process::send_signal(
            pid,
            webergency_stack_core::sys::process::ProcessSignal::Kill,
        );

        for _ in 0..20 {
            if !is_process_alive(pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    // Safety net: do daemon-side cleanup regardless of whether the sandbox cleaned up
    if !effective_id.is_empty() {
        let config = load_daemon_config();
        let container_tool = if config.runtime == "docker" {
            "docker"
        } else {
            "podman"
        };
        let container_name = format!("aether-{}", effective_id);

        // Batch remove main container and any replica/worker containers swiftly
        let mut rm_names = vec![container_name];
        if effective_id == instance_id || effective_id == format!("{}_next", instance_id) {
            for w in 0..32 {
                rm_names.push(format!("aether-{}-{}", effective_id, w));
                rm_names.push(format!("aether-{}_{}", effective_id, w));
            }
        }
        let mut rm_args = vec!["rm", "-f"];
        let name_refs: Vec<&str> = rm_names.iter().map(|s| s.as_str()).collect();
        rm_args.extend(name_refs);
        let _ = Command::new(container_tool).args(&rm_args).status();

        // Clean teardown: atomic nftables table deletion and netlink teardown
        let _ = crate::system::nftables::teardown_nftables_pod(&effective_id);
        let _ = crate::system::netlink::teardown_sandbox_network(&effective_id, sandbox_id);
    }

    !is_process_alive(pid)
}

pub fn stop_pod(pid: u32, instance_id: &str) -> bool {
    let mut sb_id = 1;
    let mut replica_sbxs = None;
    let registry = load_instance_registry();
    if let Some(entry) = registry.get(instance_id)
        && let Some(ref sb) = entry.sandbox
    {
        if sb.is_pure_static() {
            let mut reg_update = load_instance_registry();
            let stopped_entry = if let Some(entry) = reg_update.get_mut(instance_id) {
                let cloned = entry.clone();
                entry.enabled = false;
                entry.events.stopped = Some(get_current_iso_time());
                entry.events.started = None;
                entry.health_status = None;
                save_instance_registry(&reg_update);
                Some(cloned)
            } else {
                None
            };
            if let Some(ref e) = stopped_entry {
                notify_instance_service_state(instance_id, e, IngressServiceState::Stopped);
            } else {
                notify_ingress_reload();
            }
            log_aether_event(
                instance_id,
                "[STOP] Pure static site stopped (ingress reload signaled).",
            );
            return true;
        }
        sb_id = sb.id;
        replica_sbxs = sb.replica_sandboxes.clone();
    }

    if !instance_id.is_empty() {
        log_aether_event(
            instance_id,
            &format!("[STOP] Stopping instance '{}'...", instance_id),
        );
    }

    let stopped = if !instance_id.is_empty() {
        let mut sys = System::new_all();
        sys.refresh_all();
        let procs = get_process_list(&mut sys);
        let matching: Vec<_> = procs
            .into_iter()
            .filter(|p| matches_instance_process(&p.command, instance_id, None))
            .collect();
        if !matching.is_empty() {
            let mut all_stopped = true;
            for p in &matching {
                let sfx = extract_instance_suffix(&p.command, instance_id);
                let s_id = if let Some(ref s_str) = sfx {
                    if let Ok(idx) = s_str.parse::<usize>() {
                        replica_sbxs
                            .as_ref()
                            .and_then(|arr| arr.get(idx).copied())
                            .unwrap_or(sb_id)
                    } else if let Some((_, idx_str)) = s_str.split_once('_') {
                        if let Ok(idx) = idx_str.parse::<usize>() {
                            replica_sbxs
                                .as_ref()
                                .and_then(|arr| arr.get(idx).copied())
                                .unwrap_or(sb_id)
                        } else {
                            sb_id
                        }
                    } else {
                        sb_id
                    }
                } else {
                    sb_id
                };
                if !stop_pod_custom(p.pid, instance_id, s_id, sfx.as_deref()) {
                    all_stopped = false;
                }
            }
            all_stopped
        } else if pid > 0 {
            stop_pod_custom(pid, instance_id, sb_id, None)
        } else {
            for sfx in [None, Some("next")] {
                let eff_id = if let Some(s) = sfx {
                    format!("{}_{}", instance_id, s)
                } else {
                    instance_id.to_string()
                };
                let container_name = format!("aether-{}", eff_id);
                let config = load_daemon_config();
                let container_tool = if config.runtime == "docker" {
                    "docker"
                } else {
                    "podman"
                };
                let _ = Command::new(container_tool)
                    .args(["rm", "-f", &container_name])
                    .status();
                let _ = crate::system::nftables::teardown_nftables_pod(&eff_id);
                let _ = crate::system::netlink::teardown_sandbox_network(&eff_id, sb_id);
            }
            true
        }
    } else {
        stop_pod_custom(pid, instance_id, sb_id, None)
    };

    if stopped && !instance_id.is_empty() {
        let mut registry = load_instance_registry();
        if let Some(entry) = registry.get_mut(instance_id) {
            let cloned = entry.clone();
            entry.enabled = false;
            entry.events.stopped = Some(get_current_iso_time());
            entry.events.started = None;
            entry.health_status = None;
            save_instance_registry(&registry);
            notify_instance_service_state(instance_id, &cloned, IngressServiceState::Stopped);
            log_aether_event(
                instance_id,
                "[STOP] Pod instance successfully stopped and cleaned up.",
            );
        }
    }
    stopped
}

pub fn container_image_exists(image_name: &str) -> bool {
    let config = load_daemon_config();
    let runtime = config.runtime;

    if runtime.is_empty() {
        return false;
    }

    let status = std::process::Command::new(&runtime)
        .arg("image")
        .arg("inspect")
        .arg(image_name)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    match status {
        Ok(s) => s.success(),
        Err(_) => false,
    }
}

pub fn sanitize_image_name(name: &str) -> String {
    name.replace("@", "").replace("/", "-")
}

pub fn extract_variables(val: &str, detected_vars: &mut std::collections::HashSet<String>) {
    let mut current_var = String::new();
    let mut in_var = false;
    for c in val.chars() {
        if c == '$' {
            in_var = true;
            if !current_var.is_empty() {
                detected_vars.insert(current_var.clone());
                current_var.clear();
            }
        } else if in_var {
            if c.is_alphanumeric() || c == '_' {
                current_var.push(c);
            } else {
                in_var = false;
                if !current_var.is_empty() {
                    detected_vars.insert(current_var.clone());
                    current_var.clear();
                }
            }
        }
    }
    if in_var && !current_var.is_empty() {
        detected_vars.insert(current_var);
    }
}

pub fn run_bundler_cmd(
    package: &str,
    version: &str,
    instance_name: &str,
    instance_id: &str,
    image_name: &str,
    _has_image: bool,
) -> Result<(), String> {
    let mut exe_dir = std::env::current_exe().unwrap_or_default();
    exe_dir.pop();
    let bundler_bin = exe_dir.join("aether-bundler");
    let bundler_path = if bundler_bin.exists() {
        bundler_bin
    } else {
        std::path::PathBuf::from("aether-bundler")
    };

    let mut cmd = Command::new(bundler_path);
    if !version.is_empty() {
        cmd.arg(format!("{}@{}", package, version));
    } else {
        cmd.arg(package);
    }
    cmd.arg("--name");
    cmd.arg(instance_name);
    cmd.arg("--id");
    cmd.arg(instance_id);
    cmd.arg("--image-name");
    cmd.arg(image_name);

    let instances_path = crate::system::config::get_instances_path();
    cmd.arg("--instances-path");
    cmd.arg(instances_path.to_string_lossy().to_string());

    let status = cmd
        .status()
        .map_err(|e| format!("Failed to execute bundler: {}", e))?;
    if !status.success() {
        return Err("Bundler execution failed".to_string());
    }
    Ok(())
}

pub fn log_aether_event(instance_id: &str, message: &str) {
    let instances_path = get_instances_path();
    let log_path = instances_path.join(instance_id).join("aether.log");

    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let timestamp = get_current_iso_time();
    let log_line = format!("[{}] {}\n", timestamp, message);

    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        use std::io::Write;
        let _ = file.write_all(log_line.as_bytes());
    }
}
