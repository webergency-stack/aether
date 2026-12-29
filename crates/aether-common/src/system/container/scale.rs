use super::spawn::{
    extract_instance_suffix, log_aether_event, matches_instance_process,
    reap_tracked_sandbox_pids, spawn_pod_custom_pid,
};

fn evaluate_candidate_liveness<F: Fn(u32) -> bool>(cand_pids: &[u32], alive_fn: F) -> bool {
    !cand_pids.is_empty() && cand_pids.iter().all(|&pid| alive_fn(pid))
}

pub(crate) fn build_rolling_waves(total: usize, max_surge: u32) -> Vec<Vec<usize>> {
    if total == 0 {
        return Vec::new();
    }
    let step = std::cmp::max(max_surge as usize, 1);
    (0..total)
        .collect::<Vec<_>>()
        .chunks(step)
        .map(|c| c.to_vec())
        .collect()
}

fn cleanup_pod_replica_resources(
    container_tool: &str,
    eff_id: &str,
    sandbox_id: u32,
) {
    let cname = format!("aether-{}", eff_id);
    let _ = Command::new(container_tool)
        .args(["rm", "-f", &cname])
        .status();
    let _ = crate::system::nftables::teardown_nftables_pod(eff_id);
    let _ = crate::system::netlink::teardown_sandbox_network(eff_id, sandbox_id);
}

fn rollout_pod_rolling(
    instance_id: &str,
    image_name: &str,
    running_is_next: bool,
    target_count: u32,
    max_surge: u32,
    progress: Option<crate::system::container::lifecycle::ProgressCallback<'_>>,
) -> Result<(), String> {
    let report = |stage: &str, msg: &str, pct: Option<u8>| {
        log_aether_event(instance_id, msg);
        if let Some(cb) = progress {
            cb(stage, msg, pct);
        }
    };

    let registry_cur = load_instance_registry();
    let entry = registry_cur
        .get(instance_id)
        .cloned()
        .ok_or_else(|| format!("Instance {} not found", instance_id))?;
    let sb = entry
        .sandbox
        .as_ref()
        .ok_or_else(|| "Sandbox config missing".to_string())?;
    let command_parts: Vec<String> = if sb.command.is_empty() {
        vec!["bash".to_string()]
    } else {
        sb.command.clone()
    };
    let base_port = crate::system::select_primary_port(
        &sb.ports,
        sb.health_check.as_ref().and_then(|hc| hc.port),
    );
    let hc_opt = sb.health_check.clone();
    let drain_secs = sb
        .ingress
        .as_ref()
        .and_then(|i| i.drain_timeout_seconds)
        .unwrap_or(5);

    let config = load_daemon_config();
    let container_tool = if config.runtime == "docker" {
        "docker"
    } else {
        "podman"
    };

    let mut assigned_ids = std::collections::HashSet::new();
    for (other_id, other) in &registry_cur {
        if other_id != instance_id
            && let Some(ref other_sb) = other.sandbox
        {
            assigned_ids.insert(other_sb.id);
            if let Some(ref other_reps) = other_sb.replica_sandboxes {
                for rid in other_reps {
                    assigned_ids.insert(*rid);
                }
            }
        }
    }

    let mut live_sids: Vec<u32> = sb
        .replica_sandboxes
        .clone()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec![sb.id]);
    for &sid in &live_sids {
        assigned_ids.insert(sid);
    }

    let old_base_sfx: Option<&str> = if running_is_next { Some("next") } else { None };
    let new_base_sfx: Option<&str> = if running_is_next { None } else { Some("next") };
    let old_len = live_sids.len();

    let waves = build_rolling_waves(target_count as usize, max_surge);
    let total_waves = waves.len();

    for (wave_idx, wave) in waves.iter().enumerate() {
        let wave_num = wave_idx + 1;
        let pct_base = (20 + (wave_idx * 65 / total_waves.max(1))) as u8;
        let mut wave_sids = Vec::with_capacity(wave.len());
        let mut wave_pids = Vec::with_capacity(wave.len());
        let mut wave_endpoints = Vec::with_capacity(wave.len());
        let mut wave_sfxs = Vec::with_capacity(wave.len());

        report(
            "RollingWave",
            &format!(
                "Rolling wave {}/{} (maxSurge={}): spawning {} pod(s)...",
                wave_num,
                total_waves,
                max_surge.max(1),
                wave.len()
            ),
            Some(pct_base),
        );

        let mut spawned_ok = true;
        for &idx in wave {
            let sid = allocate_sandbox_id(&assigned_ids, None).unwrap_or(1);
            assigned_ids.insert(sid);
            let sfx = if let Some(cs) = new_base_sfx {
                format!("{}_{}", cs, idx)
            } else {
                format!("{}", idx)
            };
            let (_, ip) = get_sandbox_ips(sid);
            wave_sids.push((idx, sid));
            wave_endpoints.push((ip, base_port));
            wave_sfxs.push(sfx.clone());
            if let Some(pid) = spawn_pod_custom_pid(
                instance_id,
                image_name,
                &command_parts,
                Some(sid),
                Some(&sfx),
                true,
                Some(idx),
            ) {
                wave_pids.push(pid);
            } else {
                spawned_ok = false;
                break;
            }
        }

        let mut wave_healthy = false;
        if spawned_ok && !wave_pids.is_empty() {
            let started = std::time::Instant::now();
            while started.elapsed() < std::time::Duration::from_secs(30) {
                std::thread::sleep(std::time::Duration::from_millis(250));
                let _ = reap_tracked_sandbox_pids();
                if !evaluate_candidate_liveness(&wave_pids, is_process_alive) {
                    report(
                        "Failed",
                        &format!(
                            "[Rolling] Wave {}/{} candidate pod exited prematurely.",
                            wave_num, total_waves
                        ),
                        None,
                    );
                    break;
                }
                if let Some(ref hc) = hc_opt {
                    let mut all_ok = true;
                    for (cand_ip, cand_port) in &wave_endpoints {
                        let url = format!("http://{}:{}{}", cand_ip, cand_port, hc.path);
                        let timeout_dur = std::time::Duration::from_secs(
                            std::cmp::max(hc.timeout_seconds, 1) as u64,
                        );
                        match webergency_stack_core::net::http::HttpClient::new()
                            .timeout(timeout_dur)
                            .get(&url)
                        {
                            Ok(resp) if resp.status() == hc.expected_status => {}
                            _ => {
                                all_ok = false;
                                break;
                            }
                        }
                    }
                    if all_ok {
                        wave_healthy = true;
                        break;
                    }
                } else if started.elapsed() >= std::time::Duration::from_secs(2) {
                    wave_healthy = true;
                    break;
                }
            }
        }

        if !wave_healthy {
            for &cpid in &wave_pids {
                if is_process_alive(cpid) {
                    let _ = webergency_stack_core::sys::process::send_signal(
                        cpid,
                        webergency_stack_core::sys::process::ProcessSignal::Kill,
                    );
                }
            }
            let _ = reap_tracked_sandbox_pids();
            for ((_, sid), sfx) in wave_sids.iter().zip(wave_sfxs.iter()) {
                let eff = format!("{}_{}", instance_id, sfx);
                cleanup_pod_replica_resources(container_tool, &eff, *sid);
            }
            return Err(format!(
                "Rolling wave {}/{} failed health checks; existing healthy pods remain active",
                wave_num, total_waves
            ));
        }

        // Capture old pod slots replaced by this wave so we drain and remove them safely.
        let mut replaced: Vec<(usize, u32)> = Vec::new();
        for &(idx, new_sid) in &wave_sids {
            if idx < live_sids.len() {
                replaced.push((idx, live_sids[idx]));
                live_sids[idx] = new_sid;
            } else {
                live_sids.push(new_sid);
            }
        }

        // Publish updated live_sids to registry & signal ingress Ready immediately.
        let mut reg_update = load_instance_registry();
        if let Some(e) = reg_update.get_mut(instance_id) {
            let now_iso = get_current_iso_time();
            if let Some(ref mut s) = e.sandbox {
                s.id = live_sids[0];
                s.replica_sandboxes = Some(live_sids.clone());
            }
            e.events.updated = now_iso;
            let mut hmap = e.replica_health.clone().unwrap_or_default();
            for &(idx, _) in &wave_sids {
                hmap.insert(idx.to_string(), "HEALTHY".to_string());
            }
            e.replica_health = Some(hmap);
            let cloned = e.clone();
            save_instance_registry(&reg_update);
            notify_instance_service_state(instance_id, &cloned, IngressServiceState::Ready);
        }

        if !replaced.is_empty() {
            report(
                "Draining",
                &format!(
                    "Rolling wave {}/{} healthy; draining {} replaced pod(s) ({}s)...",
                    wave_num,
                    total_waves,
                    replaced.len(),
                    drain_secs
                ),
                Some((pct_base + 10).min(95)),
            );
            std::thread::sleep(std::time::Duration::from_secs(drain_secs as u64));

            let mut sys = System::new_all();
            sys.refresh_all();
            let procs = get_process_list(&mut sys);
            for (old_idx, old_sid) in replaced {
                let old_sfx = if let Some(obs) = old_base_sfx {
                    format!("{}_{}", obs, old_idx)
                } else {
                    format!("{}", old_idx)
                };
                for p in &procs {
                    if matches_instance_process(&p.command, instance_id, Some(&old_sfx))
                        && is_process_alive(p.pid)
                    {
                        let _ = webergency_stack_core::sys::process::send_signal(
                            p.pid,
                            webergency_stack_core::sys::process::ProcessSignal::Term,
                        );
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
                for p in &procs {
                    if matches_instance_process(&p.command, instance_id, Some(&old_sfx))
                        && is_process_alive(p.pid)
                    {
                        let _ = webergency_stack_core::sys::process::send_signal(
                            p.pid,
                            webergency_stack_core::sys::process::ProcessSignal::Kill,
                        );
                    }
                }
                let eff = format!("{}_{}", instance_id, old_sfx);
                cleanup_pod_replica_resources(container_tool, &eff, old_sid);
                assigned_ids.remove(&old_sid);
            }
        }
    }

    // Shrink trailing pods if scaling down (`old_len > target_count`).
    if old_len > target_count as usize {
        let removed_sids: Vec<(usize, u32)> = live_sids
            .drain(target_count as usize..)
            .enumerate()
            .map(|(off, sid)| (target_count as usize + off, sid))
            .collect();
        let mut reg_update = load_instance_registry();
        if let Some(e) = reg_update.get_mut(instance_id) {
            if let Some(ref mut s) = e.sandbox {
                s.id = live_sids[0];
                s.replica_sandboxes = if live_sids.len() > 1 {
                    Some(live_sids.clone())
                } else {
                    None
                };
            }
            if let Some(ref mut hmap) = e.replica_health {
                for (rem_idx, _) in &removed_sids {
                    hmap.remove(&rem_idx.to_string());
                }
            }
            let cloned = e.clone();
            save_instance_registry(&reg_update);
            notify_instance_service_state(instance_id, &cloned, IngressServiceState::Ready);
        }
        std::thread::sleep(std::time::Duration::from_secs(drain_secs as u64));
        let mut sys = System::new_all();
        sys.refresh_all();
        let procs = get_process_list(&mut sys);
        for (old_idx, old_sid) in removed_sids {
            let old_sfx = if let Some(obs) = old_base_sfx {
                format!("{}_{}", obs, old_idx)
            } else {
                format!("{}", old_idx)
            };
            for p in &procs {
                if matches_instance_process(&p.command, instance_id, Some(&old_sfx))
                    && is_process_alive(p.pid)
                {
                    let _ = webergency_stack_core::sys::process::send_signal(
                        p.pid,
                        webergency_stack_core::sys::process::ProcessSignal::Kill,
                    );
                }
            }
            let eff = format!("{}_{}", instance_id, old_sfx);
            cleanup_pod_replica_resources(container_tool, &eff, old_sid);
        }
    }

    let mut reg_final = load_instance_registry();
    let (target_version, has_static_assets, ready_after_static) =
        if let Some(e) = reg_final.get_mut(instance_id) {
            let now_iso = get_current_iso_time();
            e.enabled = true;
            e.events.started = Some(now_iso.clone());
            e.events.stopped = None;
            e.events.updated = now_iso;
            e.consecutive_failures = Some(0);
            e.health_status = Some("HEALTHY".to_string());
            let ver = e.version.clone();
            let has_st = e
                .sandbox
                .as_ref()
                .map(|s| s.has_static_assets())
                .unwrap_or(false);
            let cloned = e.clone();
            save_instance_registry(&reg_final);
            (ver, has_st, Some(cloned))
        } else {
            (String::new(), false, None)
        };

    if has_static_assets && !target_version.is_empty() {
        if let Err(err) =
            crate::system::static_assets::activate_static_release(instance_id, &target_version)
        {
            log_aether_event(
                instance_id,
                &format!(
                    "Warning: Failed to flip static symlink to '{}' during rolling cutover: {}",
                    target_version, err
                ),
            );
        } else {
            log_aether_event(
                instance_id,
                &format!(
                    "[Rolling] Static symlink flipped to version '{}'.",
                    target_version
                ),
            );
            let pruned = crate::system::static_assets::prune_static_releases(instance_id, 3);
            if !pruned.is_empty() {
                log_aether_event(
                    instance_id,
                    &format!("Pruned old static releases: {}", pruned.join(", ")),
                );
            }
            if let Some(ref e) = ready_after_static {
                notify_instance_service_state(instance_id, e, IngressServiceState::Ready);
            }
        }
    }

    report(
        "Completed",
        "Rolling surge rollout completed successfully (Zero Downtime)!",
        Some(100),
    );
    Ok(())
}
use crate::system::config::load_daemon_config;
use crate::system::ingress::notify_ingress_reload;
use crate::system::ingress_ipc::{IngressServiceState, notify_instance_service_state};
use crate::system::metrics::{get_process_list, is_process_alive};
use crate::system::registry::{load_instance_registry, save_instance_registry};
use crate::system::utils::{allocate_sandbox_id, get_current_iso_time, get_sandbox_ips};
use std::process::Command;
use webergency_stack_core::obs::host::System;

pub(crate) fn probe_endpoints(
    sb: &crate::system::registry::SandboxRegistryConfig,
) -> Vec<(String, u16)> {
    let base_port = crate::system::select_primary_port(
        &sb.ports,
        sb.health_check.as_ref().and_then(|hc| hc.port),
    );
    crate::system::resolve_replica_endpoints(sb, base_port)
        .into_iter()
        .map(|(_, ip, port)| (ip, port))
        .collect()
}

pub fn sync_ingress_upstream_health(instance_id: &str) {
    let registry = load_instance_registry();
    let Some(entry) = registry.get(instance_id) else {
        return;
    };
    let Some(sb) = entry.sandbox.as_ref() else {
        return;
    };
    if sb.health_check.is_none() {
        return;
    }
    notify_ingress_reload();
}

pub fn publish_ingress_after_health_gate(instance_id: &str) {
    let registry = load_instance_registry();
    let Some(entry) = registry.get(instance_id).cloned() else {
        return;
    };
    let Some(sb) = entry.sandbox.clone() else {
        return;
    };
    let Some(hc) = sb.health_check.clone() else {
        return;
    };

    let endpoints = probe_endpoints(&sb);
    let timeout = std::time::Duration::from_secs(std::cmp::max(hc.timeout_seconds, 1) as u64);
    let started = std::time::Instant::now();
    let mut results: Vec<(usize, bool)> = endpoints
        .iter()
        .enumerate()
        .map(|(idx, _)| (idx, false))
        .collect();

    while started.elapsed() < std::time::Duration::from_secs(30) {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut all_ok = true;
        results.clear();
        for (idx, (ip, port)) in endpoints.iter().enumerate() {
            let url = format!("http://{}:{}{}", ip, port, hc.path);
            let ok = webergency_stack_core::net::http::HttpClient::new()
                .timeout(timeout)
                .get(&url)
                .map(|resp| resp.status() == hc.expected_status)
                .unwrap_or(false);
            if !ok {
                all_ok = false;
            }
            results.push((idx, ok));
        }
        if all_ok {
            break;
        }
    }

    let healthy_count = results.iter().filter(|(_, ok)| *ok).count();
    let total = results.len();
    let status = if total == 0 || healthy_count == 0 {
        "UNHEALTHY".to_string()
    } else if healthy_count == total {
        "HEALTHY".to_string()
    } else {
        format!("DEGRADED ({}/{})", healthy_count, total)
    };

    let mut registry = load_instance_registry();
    let updated_entry = if let Some(entry) = registry.get_mut(instance_id) {
        let mut map = std::collections::HashMap::new();
        for (idx, ok) in &results {
            map.insert(
                idx.to_string(),
                if *ok { "HEALTHY" } else { "UNHEALTHY" }.to_string(),
            );
        }
        entry.replica_health = Some(map);
        entry.health_status = Some(status);
        let cloned = entry.clone();
        save_instance_registry(&registry);
        Some(cloned)
    } else {
        None
    };

    if let Some(ref e) = updated_entry
        && healthy_count > 0
    {
        notify_instance_service_state(instance_id, e, IngressServiceState::Ready);
        log_aether_event(instance_id, "Ingress ServiceState::Ready signaled after health gate.");
        return;
    }
    notify_ingress_reload();
    log_aether_event(instance_id, "Ingress reload signaled after health gate.");
}

pub fn rollout_pod_blue_green(
    instance_id: &str,
    image_name: &str,
    progress: Option<crate::system::container::lifecycle::ProgressCallback<'_>>,
) -> Result<(), String> {
    let report = |stage: &str, msg: &str, pct: Option<u8>| {
        log_aether_event(instance_id, msg);
        if let Some(cb) = progress {
            cb(stage, msg, pct);
        }
    };

    let mut sys = System::new_all();
    sys.refresh_all();
    let processes = get_process_list(&mut sys);
    let mut matching_procs: Vec<_> = processes
        .iter()
        .filter(|p| matches_instance_process(&p.command, instance_id, None))
        .collect();

    if matching_procs.is_empty() {
        return Err(format!(
            "Cannot perform blue-green rollout: instance '{}' is not running",
            instance_id
        ));
    }

    // Prefer supervisor aether-sandbox first
    matching_procs.sort_by_key(|p| {
        if p.command.contains("aether-sandbox") {
            0
        } else {
            1
        }
    });

    let running_proc = matching_procs.first();
    let _running_pid = running_proc.map(|p| p.pid);
    let running_suffix = matching_procs
        .iter()
        .find_map(|p| extract_instance_suffix(&p.command, instance_id));

    let registry_cur = load_instance_registry();
    let entry = registry_cur
        .get(instance_id)
        .cloned()
        .ok_or_else(|| format!("Instance {} not found", instance_id))?;
    let sb = entry
        .sandbox
        .as_ref()
        .ok_or_else(|| "Sandbox config missing".to_string())?;
    let old_sandbox_id = sb.id;
    let command_parts: Vec<String> = if sb.command.is_empty() {
        vec!["bash".to_string()]
    } else {
        sb.command.clone()
    };

    // Allocate a new unique sandbox ID for candidate Green pod (avoiding old_sandbox_id and all other instances)
    let mut assigned_ids = std::collections::HashSet::new();
    for (other_id, other) in &registry_cur {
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
    assigned_ids.insert(old_sandbox_id);
    if let Some(ref old_replicas) = sb.replica_sandboxes {
        for rid in old_replicas {
            assigned_ids.insert(*rid);
        }
    }
    let candidate_sandbox_id =
        allocate_sandbox_id(&assigned_ids, Some(old_sandbox_id)).unwrap_or(1);
    assigned_ids.insert(candidate_sandbox_id);

    let (cand_sandbox_ids, cand_endpoints): (Vec<u32>, Vec<(String, u16)>) = if let Some(ref rep) =
        sb.replicas
    {
        let count = std::cmp::max(rep.count, 1);
        let step = rep.port_step;
        let base_port = crate::system::select_primary_port(
            &sb.ports,
            sb.health_check.as_ref().and_then(|hc| hc.port),
        );

        if count > 1 && rep.mode == "pod" {
            let mut sids = vec![candidate_sandbox_id];
            for _ in 1..count {
                let next_id = allocate_sandbox_id(&assigned_ids, Some(old_sandbox_id)).unwrap_or(1);
                assigned_ids.insert(next_id);
                sids.push(next_id);
            }
            let endpoints = sids
                .iter()
                .map(|&sid| {
                    let (_, ip) = get_sandbox_ips(sid);
                    (ip, base_port)
                })
                .collect();
            (sids, endpoints)
        } else if count > 1 && (rep.mode == "process" || rep.mode == "shared") {
            let eff_step = if step == 0 { 1 } else { step };
            let (_, ip) = get_sandbox_ips(candidate_sandbox_id);
            let endpoints = (0..count)
                .map(|idx| (ip.clone(), base_port.saturating_add(idx as u16 * eff_step)))
                .collect();
            (vec![candidate_sandbox_id], endpoints)
        } else {
            let (_, ip) = get_sandbox_ips(candidate_sandbox_id);
            (vec![candidate_sandbox_id], vec![(ip, base_port)])
        }
    } else {
        let base_port = crate::system::select_primary_port(
            &sb.ports,
            sb.health_check.as_ref().and_then(|hc| hc.port),
        );
        let (_, ip) = get_sandbox_ips(candidate_sandbox_id);
        (vec![candidate_sandbox_id], vec![(ip, base_port)])
    };

    let running_is_next = running_suffix
        .as_deref()
        .map(|s| s.starts_with("next"))
        .unwrap_or(false);

    // Optional rolling surge cutover for pod-mode multi-container deployments.
    if let Some(ref rep) = sb.replicas
        && rep.mode == "pod"
        && rep.count > 1
        && rep.strategy.as_deref() == Some("rolling")
        && sb.replica_sandboxes.as_ref().is_some_and(|v| !v.is_empty())
    {
        let surge = rep.max_surge.unwrap_or(1).clamp(1, rep.count);
        return rollout_pod_rolling(
            instance_id,
            image_name,
            running_is_next,
            rep.count,
            surge,
            progress,
        );
    }

    let candidate_suffix = if running_is_next { None } else { Some("next") };

    report(
        "Spawning",
        &format!("Spawning candidate pod on slot {}...", candidate_sandbox_id),
        Some(40),
    );

    let mut cand_pids = Vec::new();
    let spawned_ok = if let Some(ref rep) = sb.replicas {
        if rep.count > 1 && rep.mode == "pod" {
            let mut all_ok = true;
            for (idx, &sid) in cand_sandbox_ids.iter().enumerate() {
                let sfx = if let Some(cs) = candidate_suffix {
                    format!("{}_{}", cs, idx)
                } else {
                    format!("{}", idx)
                };
                if let Some(pid) = spawn_pod_custom_pid(
                    instance_id,
                    image_name,
                    &command_parts,
                    Some(sid),
                    Some(&sfx),
                    true,
                    Some(idx),
                ) {
                    cand_pids.push(pid);
                } else {
                    all_ok = false;
                }
            }
            all_ok
        } else if let Some(pid) = spawn_pod_custom_pid(
            instance_id,
            image_name,
            &command_parts,
            Some(candidate_sandbox_id),
            candidate_suffix,
            true,
            None,
        ) {
            cand_pids.push(pid);
            true
        } else {
            false
        }
    } else if let Some(pid) = spawn_pod_custom_pid(
        instance_id,
        image_name,
        &command_parts,
        Some(candidate_sandbox_id),
        candidate_suffix,
        true,
        None,
    ) {
        cand_pids.push(pid);
        true
    } else {
        false
    };

    if !spawned_ok || cand_pids.is_empty() {
        for &cpid in &cand_pids {
            if is_process_alive(cpid) {
                let _ = webergency_stack_core::sys::process::send_signal(
                    cpid,
                    webergency_stack_core::sys::process::ProcessSignal::Kill,
                );
            }
        }
        let _ = reap_tracked_sandbox_pids();
        report("Failed", "Failed to spawn candidate pod", None);
        return Err("Failed to spawn candidate pod".to_string());
    }

    // Health Check Gating Loop (up to 30 seconds)
    let mut healthy = false;
    let health_check_config = sb.health_check.clone();

    let hc_path = health_check_config
        .as_ref()
        .map(|hc| hc.path.as_str())
        .unwrap_or("/health");
    report(
        "HealthCheck",
        &format!(
            "Verifying candidate health check on {} across {} endpoints...",
            hc_path,
            cand_endpoints.len()
        ),
        Some(60),
    );

    let start_time = std::time::Instant::now();
    while start_time.elapsed() < std::time::Duration::from_secs(30) {
        std::thread::sleep(std::time::Duration::from_millis(250));

        let _ = reap_tracked_sandbox_pids();

        // Verify all spawned candidate supervisor processes are still alive (zombie-safe)
        if !evaluate_candidate_liveness(&cand_pids, is_process_alive) {
            report(
                "Failed",
                "[Blue-Green] Candidate pod exited prematurely during boot.",
                None,
            );
            healthy = false;
            break;
        }

        if let Some(ref hc) = health_check_config {
            let mut all_ok = true;
            for (cand_ip, cand_port) in &cand_endpoints {
                let url = format!("http://{}:{}{}", cand_ip, cand_port, hc.path);
                let timeout_dur =
                    std::time::Duration::from_secs(std::cmp::max(hc.timeout_seconds, 1) as u64);

                let res = webergency_stack_core::net::http::HttpClient::new()
                    .timeout(timeout_dur)
                    .get(&url);
                match res {
                    Ok(resp) if resp.status() == hc.expected_status => {}
                    _ => {
                        all_ok = false;
                        break;
                    }
                }
            }
            if all_ok {
                healthy = true;
                break;
            }
        } else {
            // If no health check endpoint configured, wait 2s and confirm all candidates remain alive
            if start_time.elapsed() >= std::time::Duration::from_secs(2)
                && evaluate_candidate_liveness(&cand_pids, is_process_alive)
            {
                healthy = true;
                break;
            }
        }
    }

    if healthy {
        // Cutover: explicitly stating that server is now listening for new traffic
        report(
            "Cutover",
            "Server is now listening for new traffic",
            Some(80),
        );

        // 1. Update registry with candidate sandbox ID and fresh start timestamp
        let mut reg_update = load_instance_registry();
        if let Some(e) = reg_update.get_mut(instance_id) {
            let now_iso = get_current_iso_time();
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            if let Some(ref mut s) = e.sandbox {
                s.id = candidate_sandbox_id;
                s.replica_sandboxes = if cand_sandbox_ids.len() > 1 {
                    Some(cand_sandbox_ids.clone())
                } else {
                    None
                };
            }
            e.enabled = true;
            e.events.started = Some(now_iso.clone());
            e.events.stopped = None;
            e.events.updated = now_iso;
            e.consecutive_failures = Some(0);
            e.last_restart_secs = Some(now_secs);
            e.backoff_until = Some(now_secs + 15);
            e.health_status = Some("HEALTHY".to_string());
            let mut rep_map = std::collections::HashMap::new();
            for idx in 0..cand_endpoints.len() {
                rep_map.insert(idx.to_string(), "HEALTHY".to_string());
            }
            e.replica_health = Some(rep_map);
            save_instance_registry(&reg_update);
        }

        // 2. For hybrid instances, atomically flip `static` symlink at cutover before signaling ingress reload
        if sb.has_static_assets() {
            let target_version = load_instance_registry()
                .get(instance_id)
                .map(|e| e.version.clone())
                .unwrap_or_default();
            if !target_version.is_empty() {
                if let Err(err) = crate::system::static_assets::activate_static_release(
                    instance_id,
                    &target_version,
                ) {
                    log_aether_event(
                        instance_id,
                        &format!(
                            "Warning: Failed to flip static symlink to '{}' during cutover: {}",
                            target_version, err
                        ),
                    );
                } else {
                    log_aether_event(
                        instance_id,
                        &format!(
                            "[Blue-Green] Static symlink flipped to version '{}'.",
                            target_version
                        ),
                    );
                }
            }
        }

        // 3. Push Ready state with new candidate upstreams (triggers instant reload + wakes held waiters)
        let reg_after = load_instance_registry();
        if let Some(e) = reg_after.get(instance_id) {
            notify_instance_service_state(instance_id, e, IngressServiceState::Ready);
        } else {
            notify_ingress_reload();
        }
        log_aether_event(
            instance_id,
            "[Blue-Green] Signaled aether-ingress Ready with new upstream IP.",
        );

        // 3. Graceful Draining: wait drain_timeout_seconds before stopping old Blue container
        let drain_secs = sb
            .ingress
            .as_ref()
            .and_then(|i| i.drain_timeout_seconds)
            .unwrap_or(5);
        report(
            "Draining",
            &format!(
                "Draining in-flight connections on old container ({}s)...",
                drain_secs
            ),
            Some(90),
        );
        std::thread::sleep(std::time::Duration::from_secs(drain_secs as u64));

        report(
            "Drained",
            "Old container is drained. Stopping previous container...",
            Some(95),
        );

        // 4. Terminate old container processes and cleanup old netns/veth
        let old_effective_id = if running_is_next {
            format!("{}_next", instance_id)
        } else {
            instance_id.to_string()
        };

        // Send SIGTERM to supervisor aether-sandbox first so it initiates worker shutdowns
        for p in &matching_procs {
            if p.command.contains("aether-sandbox") && is_process_alive(p.pid) {
                let _ = webergency_stack_core::sys::process::send_signal(
                    p.pid,
                    webergency_stack_core::sys::process::ProcessSignal::Term,
                );
            }
        }

        // Wait up to 1s for supervisor to exit
        for _ in 0..10 {
            let supervisor_alive = matching_procs
                .iter()
                .any(|p| p.command.contains("aether-sandbox") && is_process_alive(p.pid));
            if !supervisor_alive {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }

        // Kill any remaining old processes in one swift pass
        for p in &matching_procs {
            if is_process_alive(p.pid) {
                let _ = webergency_stack_core::sys::process::send_signal(
                    p.pid,
                    webergency_stack_core::sys::process::ProcessSignal::Kill,
                );
            }
        }

        // Batch stop & remove all old containers in a SINGLE command
        let config = load_daemon_config();
        let container_tool = if config.runtime == "docker" {
            "docker"
        } else {
            "podman"
        };
        let mut rm_names = vec![format!("aether-{}", old_effective_id)];
        for w in 0..32 {
            rm_names.push(format!("aether-{}-{}", old_effective_id, w));
            rm_names.push(format!("aether-{}_{}", old_effective_id, w));
        }
        let mut rm_args = vec!["rm", "-f"];
        let rm_refs: Vec<&str> = rm_names.iter().map(|s| s.as_str()).collect();
        rm_args.extend(rm_refs);
        let _ = Command::new(container_tool).args(&rm_args).status();

        // Teardown old network and nftables tables
        let _ = crate::system::nftables::teardown_nftables_pod(&old_effective_id);
        let _ = crate::system::netlink::teardown_sandbox_network(&old_effective_id, old_sandbox_id);
        if let Some(ref rep_sids) = sb.replica_sandboxes {
            for (idx, &sid) in rep_sids.iter().enumerate() {
                let old_rep_id = format!("{}_{}", old_effective_id, idx);
                let _ = crate::system::nftables::teardown_nftables_pod(&old_rep_id);
                let _ = crate::system::netlink::teardown_sandbox_network(&old_rep_id, sid);
            }
        }

        if sb.has_static_assets() {
            let pruned = crate::system::static_assets::prune_static_releases(instance_id, 3);
            if !pruned.is_empty() {
                log_aether_event(
                    instance_id,
                    &format!("Pruned old static releases: {}", pruned.join(", ")),
                );
            }
        }

        report(
            "Completed",
            "Rollout completed successfully (Zero Downtime)!",
            Some(100),
        );
        Ok(())
    } else {
        report(
            "Failed",
            "[Blue-Green] Rollout aborted: Candidate failed health checks. Safely rolling back...",
            None,
        );

        // Stop candidate pods in batch
        let config = load_daemon_config();
        let container_tool = if config.runtime == "docker" {
            "docker"
        } else {
            "podman"
        };
        let cand_effective_id = if let Some(cs) = candidate_suffix {
            format!("{}_{}", instance_id, cs)
        } else {
            instance_id.to_string()
        };

        for &cpid in &cand_pids {
            if is_process_alive(cpid) {
                let _ = webergency_stack_core::sys::process::send_signal(
                    cpid,
                    webergency_stack_core::sys::process::ProcessSignal::Kill,
                );
            }
        }
        let _ = reap_tracked_sandbox_pids();

        let mut rm_names = vec![format!("aether-{}", cand_effective_id)];
        for w in 0..32 {
            rm_names.push(format!("aether-{}-{}", cand_effective_id, w));
            rm_names.push(format!("aether-{}_{}", cand_effective_id, w));
        }
        let mut rm_args = vec!["rm", "-f"];
        let rm_refs: Vec<&str> = rm_names.iter().map(|s| s.as_str()).collect();
        rm_args.extend(rm_refs);
        let _ = Command::new(container_tool).args(&rm_args).status();

        for (idx, &sid) in cand_sandbox_ids.iter().enumerate() {
            let eff = if cand_sandbox_ids.len() > 1 {
                format!("{}_{}", cand_effective_id, idx)
            } else {
                cand_effective_id.clone()
            };
            let _ = crate::system::nftables::teardown_nftables_pod(&eff);
            let _ = crate::system::netlink::teardown_sandbox_network(&eff, sid);
        }
        Err("Candidate pod failed health checks".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::evaluate_candidate_liveness;

    #[test]
    fn test_evaluate_candidate_liveness() {
        assert!(!evaluate_candidate_liveness(&[], |_| true));
        assert!(evaluate_candidate_liveness(&[101, 102], |_| true));
        assert!(!evaluate_candidate_liveness(&[101, 102], |pid| pid == 101));
        assert!(!evaluate_candidate_liveness(&[101], |_| false));
    }

    #[test]
    fn test_build_rolling_waves() {
        assert_eq!(super::build_rolling_waves(0, 1), Vec::<Vec<usize>>::new());
        assert_eq!(
            super::build_rolling_waves(3, 1),
            vec![vec![0], vec![1], vec![2]]
        );
        assert_eq!(
            super::build_rolling_waves(5, 2),
            vec![vec![0, 1], vec![2, 3], vec![4]]
        );
        assert_eq!(super::build_rolling_waves(3, 0), vec![vec![0], vec![1], vec![2]]);
    }
}
