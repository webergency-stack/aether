use super::spawn::{
    extract_instance_suffix, log_aether_event, matches_instance_process, spawn_pod_custom,
};
use crate::system::config::load_daemon_config;
use crate::system::metrics::{get_process_list, is_process_alive};
use crate::system::nginx::{
    down_indexes_from_probe, generate_nginx_config_for_sandbox, setup_nginx_proxy,
};
use crate::system::registry::{load_instance_registry, save_instance_registry};
use crate::system::utils::{allocate_sandbox_id, get_current_iso_time, get_sandbox_ips};
use std::process::Command;
use webergency_stack_core::obs::host::System;

pub(crate) fn probe_endpoints(
    sb: &crate::system::registry::SandboxRegistryConfig,
) -> Vec<(String, u16)> {
    let base_port = sb
        .health_check
        .as_ref()
        .and_then(|hc| hc.port)
        .or_else(|| sb.ports.keys().next().and_then(|k| k.parse::<u16>().ok()))
        .unwrap_or(80);

    if let Some(ref rep) = sb.replicas {
        let count = std::cmp::max(rep.count, 1);
        let step = rep.port_step;
        if count > 1 && rep.mode == "pod" {
            return (0..count)
                .map(|idx| {
                    let sid = sb
                        .replica_sandboxes
                        .as_ref()
                        .and_then(|ids| ids.get(idx as usize).copied())
                        .unwrap_or(sb.id + idx);
                    let (_, ip) = get_sandbox_ips(sid);
                    (ip, base_port + (idx as u16 * step))
                })
                .collect();
        }
        if count > 1 && rep.mode == "process" {
            let (_, ip) = get_sandbox_ips(sb.id);
            return (0..count)
                .map(|idx| (ip.clone(), base_port + (idx as u16 * step)))
                .collect();
        }
    }

    let (_, ip) = get_sandbox_ips(sb.id);
    vec![(ip, base_port)]
}

pub(crate) fn write_nginx_for_entry(
    instance_id: &str,
    sb: &crate::system::registry::SandboxRegistryConfig,
    down: &[usize],
) {
    if sb.ports.is_empty() && !sb.is_pure_static() {
        return;
    }
    if let Some(conf) = generate_nginx_config_for_sandbox(instance_id, sb, down) {
        setup_nginx_proxy(instance_id, &conf);
    }
}

pub fn sync_nginx_upstream_health(instance_id: &str) {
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
    let endpoints = probe_endpoints(sb);
    let health = entry.replica_health.clone().unwrap_or_default();
    let mode = sb
        .replicas
        .as_ref()
        .map(|r| r.mode.clone())
        .unwrap_or_else(|| "pod".to_string());
    let replica_infos: Vec<crate::system::daemon_ext::ReplicaInfo> = endpoints
        .iter()
        .enumerate()
        .map(|(idx, (ip, port))| crate::system::daemon_ext::ReplicaInfo {
            index: idx,
            mode: mode.clone(),
            slot: Some(sb.id),
            ip: ip.clone(),
            port: *port,
            container_name: format!("aether-{}-{}", instance_id, idx),
            status: "RUNNING".to_string(),
            pid: None,
            cpu: 0.0,
            rss: 0,
            health_status: health.get(&idx.to_string()).cloned(),
        })
        .collect();
    let ready_ports = crate::system::daemon_ext::select_ready_replica_ports(&replica_infos);
    let results: Vec<(usize, bool)> = endpoints
        .iter()
        .enumerate()
        .map(|(idx, (_, port))| {
            let is_ready = health
                .get(&idx.to_string())
                .map(|status| status == "HEALTHY")
                .unwrap_or_else(|| ready_ports.contains(port));
            (idx, is_ready)
        })
        .collect();
    let down = down_indexes_from_probe(&results);
    write_nginx_for_entry(instance_id, sb, &down);
}

pub fn publish_nginx_after_health_gate(instance_id: &str) {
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

    let down = down_indexes_from_probe(&results);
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
    if let Some(entry) = registry.get_mut(instance_id) {
        let mut map = std::collections::HashMap::new();
        for (idx, ok) in &results {
            map.insert(
                idx.to_string(),
                if *ok { "HEALTHY" } else { "UNHEALTHY" }.to_string(),
            );
        }
        entry.replica_health = Some(map);
        entry.health_status = Some(status);
        save_instance_registry(&registry);
    }

    write_nginx_for_entry(instance_id, &sb, &down);
    log_aether_event(instance_id, "Nginx upstream published after health gate.");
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
        let base_port = sb
            .health_check
            .as_ref()
            .and_then(|hc| hc.port)
            .or_else(|| sb.ports.keys().next().and_then(|k| k.parse::<u16>().ok()))
            .unwrap_or(80);

        if count > 1 && rep.mode == "pod" {
            let mut sids = vec![candidate_sandbox_id];
            for _ in 1..count {
                let next_id = allocate_sandbox_id(&assigned_ids, Some(old_sandbox_id)).unwrap_or(1);
                assigned_ids.insert(next_id);
                sids.push(next_id);
            }
            let endpoints = sids
                .iter()
                .enumerate()
                .map(|(idx, &sid)| {
                    let (_, ip) = get_sandbox_ips(sid);
                    (ip, base_port + (idx as u16 * step))
                })
                .collect();
            (sids, endpoints)
        } else if count > 1 && rep.mode == "process" {
            let (_, ip) = get_sandbox_ips(candidate_sandbox_id);
            let endpoints = (0..count)
                .map(|idx| (ip.clone(), base_port + (idx as u16 * step)))
                .collect();
            (vec![candidate_sandbox_id], endpoints)
        } else {
            let (_, ip) = get_sandbox_ips(candidate_sandbox_id);
            (vec![candidate_sandbox_id], vec![(ip, base_port)])
        }
    } else {
        let base_port = sb
            .health_check
            .as_ref()
            .and_then(|hc| hc.port)
            .or_else(|| sb.ports.keys().next().and_then(|k| k.parse::<u16>().ok()))
            .unwrap_or(80);
        let (_, ip) = get_sandbox_ips(candidate_sandbox_id);
        (vec![candidate_sandbox_id], vec![(ip, base_port)])
    };

    let running_is_next = running_suffix
        .as_deref()
        .map(|s| s.starts_with("next"))
        .unwrap_or(false);
    let candidate_suffix = if running_is_next { None } else { Some("next") };

    report(
        "Spawning",
        &format!("Spawning candidate pod on slot {}...", candidate_sandbox_id),
        Some(40),
    );

    let spawned_ok = if let Some(ref rep) = sb.replicas {
        if rep.count > 1 && rep.mode == "pod" {
            let mut all_ok = true;
            for (idx, &sid) in cand_sandbox_ids.iter().enumerate() {
                let sfx = if let Some(cs) = candidate_suffix {
                    format!("{}_{}", cs, idx)
                } else {
                    format!("{}", idx)
                };
                let ok = spawn_pod_custom(
                    instance_id,
                    image_name,
                    &command_parts,
                    Some(sid),
                    Some(&sfx),
                    true,
                    Some(idx),
                );
                if !ok {
                    all_ok = false;
                }
            }
            all_ok
        } else {
            spawn_pod_custom(
                instance_id,
                image_name,
                &command_parts,
                Some(candidate_sandbox_id),
                candidate_suffix,
                true,
                None,
            )
        }
    } else {
        spawn_pod_custom(
            instance_id,
            image_name,
            &command_parts,
            Some(candidate_sandbox_id),
            candidate_suffix,
            true,
            None,
        )
    };

    if !spawned_ok {
        report("Failed", "Failed to spawn candidate pod", None);
        return Err("Failed to spawn candidate pod".to_string());
    }

    // Give process a moment to initialize
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Find candidate PID
    let mut sys_poll = System::new_all();
    sys_poll.refresh_all();
    let mut cand_procs: Vec<_> = get_process_list(&mut sys_poll)
        .into_iter()
        .filter(|p| {
            matches_instance_process(&p.command, instance_id, candidate_suffix.or(Some("main")))
        })
        .collect();
    cand_procs.sort_by_key(|p| {
        if p.command.contains("aether-sandbox") {
            0
        } else {
            1
        }
    });
    let cand_pid = cand_procs.first().map(|p| p.pid);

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
        std::thread::sleep(std::time::Duration::from_millis(500));

        // Verify candidate process is still alive
        if let Some(cpid) = cand_pid
            && !is_process_alive(cpid)
        {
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
            // If no health check endpoint configured, wait 2s to verify process stability
            if start_time.elapsed() >= std::time::Duration::from_secs(2) {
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
                s.replica_sandboxes = Some(cand_sandbox_ids.clone());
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

        // 2. For hybrid instances, atomically flip `static` symlink at cutover before reloading Nginx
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

        // 3. Safe atomic Nginx reload pointing to candidate set
        let mut updated_sb = sb.clone();
        updated_sb.id = candidate_sandbox_id;
        updated_sb.replica_sandboxes = Some(cand_sandbox_ids.clone());
        if (!updated_sb.ports.is_empty() || updated_sb.is_pure_static())
            && let Some(nginx_config) =
                generate_nginx_config_for_sandbox(instance_id, &updated_sb, &[])
        {
            let reloaded = setup_nginx_proxy(instance_id, &nginx_config);
            if reloaded {
                log_aether_event(
                    instance_id,
                    "[Blue-Green] Nginx successfully reloaded with new upstream IP.",
                );
            } else {
                log_aether_event(
                    instance_id,
                    "Warning: Nginx reload failed during blue-green cutover.",
                );
            }
        }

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

        if let Some(cpid) = cand_pid
            && is_process_alive(cpid)
        {
            let _ = webergency_stack_core::sys::process::send_signal(
                cpid,
                webergency_stack_core::sys::process::ProcessSignal::Kill,
            );
        }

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
        Err("Candidate pod failed health checks. Previous container remains active.".to_string())
    }
}
