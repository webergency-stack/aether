use super::certs::resolve_instance_sandbox_config;
use super::scale::rollout_pod_blue_green;
use super::spawn::{
    container_image_exists, extract_variables, log_aether_event, matches_instance_process,
    run_bundler_cmd, sanitize_image_name, start_pod, stop_pod,
};
use crate::system::config::{get_instances_path, load_daemon_config};
use crate::system::metrics::get_process_list;
use crate::system::registry::{
    InstanceEntry, InstanceEvents, PodLimits, SandboxRegistryConfig, load_instance_registry,
    save_instance_registry, validate_bind_mount, validate_image_ref, validate_workdir,
};
use crate::system::utils::{generate_instance_id, get_current_iso_time, get_veth_names};
use std::collections::HashMap;
use std::fs;
use std::process::Command;
use webergency_stack_core::obs::host::System;

/// Specification for creating a custom OCI/dev container instance without npm bundling.
#[derive(Debug, Clone)]
pub struct CustomInstanceSpec {
    pub name: String,
    pub image: String,
    pub command: Vec<String>,
    pub mounts: Vec<String>,
    pub workdir: Option<String>,
    pub ports: HashMap<String, String>,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub limits: Option<PodLimits>,
    pub isolation: Option<String>,
    pub start: bool,
}

/// Creates a custom container instance backed by an arbitrary OCI/Podman image and optional
/// repository bind mounts, workdir, ports, and egress domain/IP allowlists (no npm bundling).
pub fn create_custom_instance(spec: CustomInstanceSpec) -> Result<String, String> {
    crate::system::utils::validate_safe_identifier(&spec.name)?;
    let image = validate_image_ref(&spec.image)?;

    let mut validated_mounts = Vec::with_capacity(spec.mounts.len());
    for m in &spec.mounts {
        validated_mounts.push(validate_bind_mount(m)?);
    }

    let validated_workdir = match &spec.workdir {
        Some(w) if !w.trim().is_empty() => Some(validate_workdir(w)?),
        _ => None,
    };

    let command = if spec.command.is_empty() {
        vec!["sleep".to_string(), "infinity".to_string()]
    } else {
        spec.command.clone()
    };

    let mut registry = load_instance_registry();
    if registry.values().any(|e| e.name == spec.name) {
        return Err(format!("Instance '{}' already exists", spec.name));
    }

    let mut instance_id = generate_instance_id();
    while registry.contains_key(&instance_id) {
        instance_id = generate_instance_id();
    }

    let mut used_sandbox_ids: Vec<u32> = registry
        .values()
        .filter_map(|e| e.sandbox.as_ref().map(|s| s.id))
        .collect();
    used_sandbox_ids.sort_unstable();
    let mut sandbox_id: u32 = 1;
    while used_sandbox_ids.contains(&sandbox_id) {
        sandbox_id += 1;
    }

    let instance_dir = get_instances_path().join(&instance_id);
    fs::create_dir_all(instance_dir.join("storage"))
        .map_err(|e| format!("Failed to create instance directory: {}", e))?;

    let normalized_isolation = match spec.isolation.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(crate::system::tasks::parse_task_isolation(raw)?.as_str().to_string()),
        None => None,
    };

    let now = get_current_iso_time();
    let sandbox_cfg = SandboxRegistryConfig {
        id: sandbox_id,
        image: Some(image.clone()),
        command: command.clone(),
        allowed_ips: spec.allowed_ips.clone(),
        allowed_domains: spec.allowed_domains.clone(),
        ports: spec.ports.clone(),
        mounts: validated_mounts.clone(),
        workdir: validated_workdir.clone(),
        vpn: None,
        limits: spec.limits.clone(),
        health_check: None,
        ingress: None,
        replicas: None,
        replica_sandboxes: None,
        static_config: None,
        isolation: normalized_isolation,
    };

    let entry = InstanceEntry {
        name: spec.name.clone(),
        package: format!("image:{}", image),
        version: "custom".to_string(),
        enabled: spec.start,
        events: InstanceEvents {
            created: now.clone(),
            updated: now,
            started: None,
            stopped: None,
        },
        sandbox: Some(sandbox_cfg.clone()),
        restart_count: Some(0),
        last_restart_secs: None,
        restart_policy: Some("on-failure".to_string()),
        consecutive_failures: Some(0),
        backoff_until: None,
        health_status: None,
        replica_health: None,
        last_exit_code: None,
        crash_diagnosis: None,
    };

    // Write pod.json inside the instance directory so aether-sandbox has full declarative metadata
    let pod_json_val = webergency_stack_core::json!({
        "name": spec.name,
        "image": image,
        "command": command,
        "ports": spec.ports,
        "allowedDomains": spec.allowed_domains,
        "allowedIPs": spec.allowed_ips,
        "mounts": validated_mounts,
        "workdir": validated_workdir,
        "limits": spec.limits
    });
    let _ = fs::write(
        instance_dir.join("pod.json"),
        webergency_stack_core::codec::json::to_string_pretty(&pod_json_val),
    );

    registry.insert(instance_id.clone(), entry);
    save_instance_registry(&registry);

    log_aether_event(
        &instance_id,
        &format!(
            "[INSTALL] Created custom container instance '{}' (image={}, mounts={})",
            spec.name,
            image,
            validated_mounts.len()
        ),
    );

    if spec.start {
        start_pod(&instance_id, &image, &command);
    }

    Ok(instance_id)
}

pub fn resolve_package_latest_version(package: &str) -> Result<String, String> {
    let config = load_daemon_config();
    let client = crate::npm::NpmClient::from_config(&config.npm);
    let data = client.view(package)?;
    let latest = data
        .get("dist-tags")
        .and_then(|d| d.get("latest"))
        .and_then(|l| l.as_str())
        .ok_or_else(|| format!("Could not find 'latest' dist-tag for package '{}'", package))?;
    Ok(latest.to_string())
}

pub fn resolve_instance_target_version(instance_id: &str, version: &str) -> Result<String, String> {
    let v_trimmed = version.trim();
    let v_clean = v_trimmed.strip_prefix('v').unwrap_or(v_trimmed);
    if !v_clean.is_empty() && v_clean != "latest" {
        return Ok(v_clean.to_string());
    }

    let registry = load_instance_registry();
    let entry = registry
        .get(instance_id)
        .or_else(|| registry.values().find(|e| e.name == instance_id))
        .ok_or_else(|| format!("Instance '{}' not found in registry", instance_id))?;
    resolve_package_latest_version(&entry.package)
}

pub fn create_instance(
    package: &str,
    instance_name: &str,
    version: Option<&str>,
    start: bool,
) -> Result<String, String> {
    crate::system::utils::validate_safe_identifier(instance_name)?;
    let resolved_version = match version {
        Some(v) => {
            let v_trimmed = v.trim();
            let v_clean = v_trimmed.strip_prefix('v').unwrap_or(v_trimmed);
            if !v_clean.is_empty() && v_clean != "latest" {
                v_clean.to_string()
            } else {
                resolve_package_latest_version(package).unwrap_or_else(|_| "1.0.0".to_string())
            }
        }
        None => resolve_package_latest_version(package).unwrap_or_else(|_| "1.0.0".to_string()),
    };

    let image_name = format!(
        "aether-{}:{}",
        sanitize_image_name(package),
        resolved_version
    );

    let has_image = container_image_exists(&image_name);

    let registry = load_instance_registry();
    if registry.values().any(|entry| entry.name == instance_name) {
        return Err("instance with the same name already exists".to_string());
    }

    let mut instance_id = generate_instance_id();
    while registry.contains_key(&instance_id) {
        instance_id = generate_instance_id();
    }

    run_bundler_cmd(
        package,
        &resolved_version,
        instance_name,
        &instance_id,
        &image_name,
        has_image,
    )?;

    let mut registry = load_instance_registry();
    let current_time = get_current_iso_time();
    let sandbox_config = registry.get(&instance_id).and_then(|e| e.sandbox.clone());

    let new_entry = InstanceEntry {
        name: instance_name.to_string(),
        package: package.to_string(),
        version: resolved_version.clone(),
        enabled: start,
        events: InstanceEvents {
            created: current_time.clone(),
            updated: current_time,
            started: None,
            stopped: None,
        },
        sandbox: sandbox_config.clone(),
        restart_count: None,
        last_restart_secs: None,
        restart_policy: Some("on-failure".to_string()),
        consecutive_failures: None,
        backoff_until: None,
        health_status: None,
        replica_health: None,
        last_exit_code: None,
        crash_diagnosis: None,
    };
    registry.insert(instance_id.clone(), new_entry);
    save_instance_registry(&registry);
    log_aether_event(
        &instance_id,
        &format!(
            "[INSTALL] Instance '{}' (package {} version {}) created",
            instance_name, package, resolved_version
        ),
    );

    // Parse variables from .env.example if copied by bundler, persist exclusively in .env.enc
    let instances_path = get_instances_path();
    let env_example_path = instances_path.join(&instance_id).join(".env.example");
    let mut variables = if env_example_path.exists() {
        fs::read_to_string(&env_example_path)
            .map(|content| crate::system::crypto::parse_env_str(&content))
            .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    };

    // Also extract dynamic variable references from domain patterns & ports values in sandbox config
    let mut detected_vars = std::collections::HashSet::new();
    if let Some(ref sb) = sandbox_config {
        for d in &sb.allowed_domains {
            extract_variables(d, &mut detected_vars);
        }
        for (k, v) in &sb.ports {
            extract_variables(k, &mut detected_vars);
            extract_variables(v, &mut detected_vars);
        }
    }

    for var_name in detected_vars {
        variables.entry(var_name).or_insert_with(String::new);
    }

    crate::system::crypto::save_instance_env(&instance_id, &variables)?;

    let config_json = webergency_stack_core::json!({});
    let config_path = instances_path.join(&instance_id).join("config.json");
    let _ = fs::write(
        &config_path,
        webergency_stack_core::codec::json::to_string_pretty(&config_json),
    );

    // Resolve the raw ports and other properties into the registry
    let _ = resolve_instance_sandbox_config(&instance_id);

    if start {
        // Don't start if there are empty variables that need user input
        let has_empty_vars = variables.values().any(|v| v.is_empty());
        if has_empty_vars {
            log_aether_event(
                &instance_id,
                "Instance created but not started: port variables need configuration first.",
            );
            let mut reg = load_instance_registry();
            if let Some(entry) = reg.get_mut(&instance_id) {
                entry.enabled = false;
                save_instance_registry(&reg);
            }
        } else {
            let registry_final = load_instance_registry();
            if let Some(entry) = registry_final.get(&instance_id)
                && let Some(sandbox) = &entry.sandbox
            {
                let image = entry.resolved_image();
                let command = if sandbox.command.is_empty() {
                    vec!["bash".to_string()]
                } else {
                    sandbox.command.clone()
                };
                start_pod(&instance_id, &image, &command);
            }
        }
    }

    Ok(instance_id)
}

pub fn remove_instance(instance_id: &str) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    log_aether_event(
        instance_id,
        "Removing instance and cleaning all associated resources...",
    );

    // 1. Gather configured domains before removing from registry
    let configured_domains = crate::system::utils::get_instance_https_domains(instance_id);

    let mut registry = load_instance_registry();
    let was_in_registry = registry.contains_key(instance_id);

    // 2. Stop running pod processes if active
    let mut sys = System::new_all();
    sys.refresh_all();
    let processes = get_process_list(&mut sys);
    if let Some(running_proc) = processes
        .iter()
        .find(|p| matches_instance_process(&p.command, instance_id, None))
    {
        stop_pod(running_proc.pid, instance_id);
    }

    // 3. Force stop and remove container sandboxes
    let config = load_daemon_config();
    let container_tool = if config.runtime == "docker" {
        "docker"
    } else {
        "podman"
    };
    let mut remove_containers = vec![
        format!("aether-{}", instance_id),
        format!("aether-{}_next", instance_id),
    ];
    for w in 0..32 {
        remove_containers.push(format!("aether-{}-{}", instance_id, w));
        remove_containers.push(format!("aether-{}_next-{}", instance_id, w));
        remove_containers.push(format!("aether-{}_{}", instance_id, w));
        remove_containers.push(format!("aether-{}_next_{}", instance_id, w));
    }
    let mut rm_args = vec!["rm", "-f"];
    let name_refs: Vec<&str> = remove_containers.iter().map(|s| s.as_str()).collect();
    rm_args.extend(name_refs);
    let _ = Command::new(container_tool).args(&rm_args).status();

    let sb_id = registry
        .get(instance_id)
        .and_then(|e| e.sandbox.as_ref())
        .map(|s| s.id)
        .unwrap_or(1);

    // 4. Clean up network namespace and veth interfaces
    let ns = format!("aether_ns_{}", instance_id);
    let _ = Command::new("ip").args(["netns", "delete", &ns]).status();
    let ns_next = format!("aether_ns_{}_next", instance_id);
    let _ = Command::new("ip")
        .args(["netns", "delete", &ns_next])
        .status();
    let (veth, _) = get_veth_names(instance_id, sb_id);
    let _ = Command::new("ip").args(["link", "delete", &veth]).status();
    let old_veth = format!("veth_h_{}", instance_id);
    let _ = Command::new("ip")
        .args(["link", "delete", &old_veth])
        .status();

    // 5. Remove instance directory and persistent storage
    let instances_path = get_instances_path();
    let dir = instances_path.join(instance_id);
    if dir.exists() {
        let _ = fs::remove_dir_all(dir);
    }

    // 6. Update registry
    if was_in_registry {
        registry.remove(instance_id);
        save_instance_registry(&registry);
    }

    // 7. Notify native ingress that instance domains are stopped & reload routes
    if !configured_domains.is_empty() {
        crate::system::ingress_ipc::notify_ingress_service_state(
            instance_id,
            &configured_domains,
            crate::system::ingress_ipc::IngressServiceState::Stopped,
            &[],
        );
    } else {
        crate::system::ingress::notify_ingress_reload();
    }

    // 8. Clean up unshared SSL certificates
    let updated_registry = load_instance_registry();
    let protected_domain = load_daemon_config().domain;
    for domain in configured_domains {
        if crate::system::prune::is_protected_certificate(&domain, protected_domain.as_deref()) {
            continue;
        }

        // Check if any remaining instance uses this domain
        let mut domain_still_used = false;
        for other_id in updated_registry.keys() {
            let other_domains = crate::system::utils::get_instance_https_domains(other_id);
            for other_d in other_domains {
                if crate::system::utils::match_domain_pattern(&domain, &other_d)
                    || crate::system::utils::match_domain_pattern(&other_d, &domain)
                {
                    domain_still_used = true;
                    break;
                }
            }
            if domain_still_used {
                break;
            }
        }

        if !domain_still_used
            && let Some(cert_dir) = crate::system::utils::find_cert_dir_for_domain(&domain)
            && !crate::system::prune::is_protected_certificate(
                &cert_dir,
                protected_domain.as_deref(),
            )
        {
            log_aether_event(
                instance_id,
                &format!(
                    "Deleting unshared SSL certificate '{}' for domain '{}'...",
                    cert_dir, domain
                ),
            );
            let _ = crate::system::daemon_ext::delete_certificate(&cert_dir);
        }
    }

    Ok(())
}

pub fn update_instance(instance_id: &str, new_version: &str) -> Result<(), String> {
    update_instance_reconciled(instance_id, new_version, None, None)
}

pub fn update_instance_reconciled(
    instance_id: &str,
    new_version: &str,
    reconciled_vars: Option<std::collections::HashMap<String, String>>,
    custom_ports: Option<std::collections::HashMap<String, String>>,
) -> Result<(), String> {
    update_instance_reconciled_with_progress(
        instance_id,
        new_version,
        reconciled_vars,
        custom_ports,
        None,
    )
}

pub type ProgressCallback<'a> = &'a (dyn Fn(&str, &str, Option<u8>) + Send + Sync);

pub fn update_instance_reconciled_with_progress(
    instance_id: &str,
    new_version: &str,
    reconciled_vars: Option<std::collections::HashMap<String, String>>,
    custom_ports: Option<std::collections::HashMap<String, String>>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), String> {
    update_instance_reconciled_full_with_progress(
        instance_id,
        new_version,
        reconciled_vars,
        None,
        false,
        custom_ports,
        progress,
    )
}

pub fn update_instance_reconciled_full_with_progress(
    instance_id: &str,
    new_version: &str,
    reconciled_vars: Option<std::collections::HashMap<String, String>>,
    remove_variables: Option<Vec<String>>,
    prune_obsolete: bool,
    custom_ports: Option<std::collections::HashMap<String, String>>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    let resolved_version = resolve_instance_target_version(instance_id, new_version)?;
    let new_version = resolved_version.as_str();

    let report = |stage: &str, msg: &str, pct: Option<u8>| {
        log_aether_event(instance_id, msg);
        if let Some(cb) = progress {
            cb(stage, msg, pct);
        }
    };

    report(
        "Starting",
        &format!(
            "[UPDATE] Updating instance to version {} with configuration reconciliation...",
            new_version
        ),
        Some(10),
    );

    let registry = load_instance_registry();
    let (
        package,
        old_version,
        _command,
        instance_name,
        old_ports_snapshot,
        old_static_config,
        old_replicas,
        old_replica_sandboxes,
        old_health_check,
        old_sandbox_id,
    ) = match registry.get(instance_id) {
        Some(e) => (
            e.package.clone(),
            e.version.clone(),
            e.sandbox
                .as_ref()
                .map(|s| s.command.clone())
                .unwrap_or_else(|| vec!["bash".to_string()]),
            e.name.clone(),
            e.sandbox
                .as_ref()
                .map(|s| s.ports.clone())
                .unwrap_or_default(),
            e.sandbox.as_ref().and_then(|s| s.static_config.clone()),
            e.sandbox.as_ref().and_then(|s| s.replicas.clone()),
            e.sandbox
                .as_ref()
                .and_then(|s| s.replica_sandboxes.clone()),
            e.sandbox.as_ref().and_then(|s| s.health_check.clone()),
            e.sandbox.as_ref().map(|s| s.id).unwrap_or(1),
        ),
        None => return Err(format!("Instance {} not found in registry", instance_id)),
    };

    let instances_path = get_instances_path();
    let instance_dir = instances_path.join(instance_id);
    let old_config_path = instance_dir.join("config.json");
    let old_env_path = instance_dir.join(".env.enc");

    // Current active variables from .env.enc
    let current_vars = crate::system::crypto::load_instance_env(instance_id).unwrap_or_default();

    // 1. Fully snapshot old version (config without secrets, .env.enc, manifests) into .history/<old_version>
    let history_dir = instance_dir.join(".history").join(&old_version);
    let _ = fs::create_dir_all(&history_dir);
    let _ = crate::system::crypto::save_env_to_dir(&history_dir, &current_vars);
    if old_config_path.exists()
        && let Ok(content) = fs::read_to_string(&old_config_path)
        && let Ok(mut json_val) = webergency_stack_core::codec::json::from_str::<
            webergency_stack_core::codec::ConfigValue,
        >(&content)
    {
        if let Some(obj) = json_val.as_object_mut() {
            obj.remove("variables");
        }
        let _ = fs::write(
            history_dir.join("config.json"),
            webergency_stack_core::codec::json::to_string_pretty(&json_val),
        );
    }
    if instance_dir.join(".env.example").exists() {
        let _ = fs::copy(
            instance_dir.join(".env.example"),
            history_dir.join(".env.example"),
        );
    }
    if instance_dir.join("aether.yaml").exists() {
        let _ = fs::copy(
            instance_dir.join("aether.yaml"),
            history_dir.join("aether.yaml"),
        );
    } else if instance_dir.join("aether.yml").exists() {
        let _ = fs::copy(
            instance_dir.join("aether.yml"),
            history_dir.join("aether.yml"),
        );
    }
    if instance_dir.join("package.json").exists() {
        let _ = fs::copy(
            instance_dir.join("package.json"),
            history_dir.join("package.json"),
        );
    }

    // 2. Resolve variables and ports through reconciliation
    let mut resolved_ports_override = custom_ports;

    let final_variables = {
        let preview = crate::system::reconcile::compute_migration_preview(instance_id, new_version)?;
        if resolved_ports_override.is_none()
            && preview.port_diff.auto_migrated
            && !preview.port_diff.auto_migrated_ports.is_empty()
        {
            resolved_ports_override = Some(preview.port_diff.auto_migrated_ports.clone());
        }

        let overrides = reconciled_vars.unwrap_or_default();
        let removes = remove_variables.unwrap_or_default();
        match crate::system::reconcile::reconcile_variables_with_options(
            &preview,
            &current_vars,
            &overrides,
            &removes,
            prune_obsolete,
        ) {
            Ok(vars) => vars,
            Err(missing) => {
                return Err(format!(
                    "Cannot update instance '{}' non-interactively: missing required configuration variables without defaults: [{}]. Please supply them via --env or run interactively.",
                    instance_id,
                    missing.join(", ")
                ));
            }
        }
    };

    let image_name = format!("aether-{}:{}", sanitize_image_name(&package), new_version);
    let mut sys = System::new_all();
    sys.refresh_all();
    let processes = get_process_list(&mut sys);
    let running_proc = processes
        .iter()
        .find(|p| matches_instance_process(&p.command, instance_id, None));
    let was_running = running_proc.is_some();

    let has_image = container_image_exists(&image_name);

    // 3. Run bundler to get the new package and build the image
    report(
        "Building",
        &format!(
            "Downloading package '{}@{}' and building container image...",
            package, new_version
        ),
        Some(20),
    );
    run_bundler_cmd(
        &package,
        new_version,
        &instance_name,
        instance_id,
        &image_name,
        has_image,
    )?;

    // 4. Update the registry with new version
    let mut registry = load_instance_registry();
    if let Some(entry) = registry.get_mut(instance_id) {
        entry.version = new_version.to_string();
        entry.events.updated = get_current_iso_time();
    }
    save_instance_registry(&registry);

    // 5. Write reconciled variables exclusively to encrypted .env.enc and strip any variables from config.json
    let mut config_obj = if let Ok(content) = fs::read_to_string(&old_config_path) {
        webergency_stack_core::codec::json::from_str::<webergency_stack_core::codec::ConfigValue>(
            &content,
        )
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
    } else {
        std::collections::BTreeMap::new()
    };
    config_obj.remove("variables");
    let _ = fs::write(
        &old_config_path,
        webergency_stack_core::codec::json::to_string_pretty(
            &webergency_stack_core::codec::ConfigValue::Object(config_obj),
        ),
    );

    crate::system::crypto::save_instance_env(instance_id, &final_variables)?;

    // 6. Re-resolve configuration and check certs
    let _ = resolve_instance_sandbox_config(instance_id);

    // If port override/auto-migration occurred, resolve against final_variables and update ports in registry
    if let Some(ports_override) = resolved_ports_override {
        let mut resolved_override = std::collections::HashMap::new();
        for (k, v) in ports_override {
            let mut rk = k;
            let mut rv = v;
            for (vk, vv) in &final_variables {
                let pat = format!("${}", vk);
                let pat_b = format!("${{{}}}", vk);
                rk = rk.replace(&pat_b, vv).replace(&pat, vv);
                rv = rv.replace(&pat_b, vv).replace(&pat, vv);
            }
            if rk.starts_with('$') {
                if let Some(port_val) = final_variables.get("PORT") {
                    rk = port_val.clone();
                } else {
                    rk = "8080".to_string();
                }
            }
            resolved_override.insert(rk, rv);
        }

        let mut reg_ports = load_instance_registry();
        if let Some(entry) = reg_ports.get_mut(instance_id) {
            if let Some(ref mut sb) = entry.sandbox {
                sb.ports = resolved_override;
            }
            save_instance_registry(&reg_ports);
        }
    }

    // Re-read post-bundle/post-resolve static mode (supports dynamic <-> hybrid <-> pure-static transitions)
    let (new_is_pure_static, new_has_static_assets) = {
        let reg_now = load_instance_registry();
        match reg_now.get(instance_id).and_then(|e| e.sandbox.as_ref()) {
            Some(sb) => (sb.is_pure_static(), sb.has_static_assets()),
            None => (false, false),
        }
    };

    // 9. Rollout (pure static symlink flip OR container blue-green rollout)
    if new_is_pure_static {
        let activate_res =
            crate::system::static_assets::activate_static_release(instance_id, new_version);

        if activate_res.is_ok() {
            let mut reg_ok = load_instance_registry();
            let ready_entry = if let Some(e) = reg_ok.get_mut(instance_id) {
                let now_iso = get_current_iso_time();
                e.enabled = true;
                e.events.started = Some(now_iso.clone());
                e.events.stopped = None;
                e.events.updated = now_iso;
                e.health_status = Some("HEALTHY".to_string());
                e.replica_health = None;
                if let Some(ref mut sb) = e.sandbox {
                    sb.replica_sandboxes = None;
                    sb.replicas = None;
                    sb.health_check = None;
                }
                let cloned = e.clone();
                save_instance_registry(&reg_ok);
                Some(cloned)
            } else {
                None
            };
            if let Some(ref e) = ready_entry {
                crate::system::ingress_ipc::notify_instance_service_state(
                    instance_id,
                    e,
                    crate::system::ingress_ipc::IngressServiceState::Ready,
                );
            } else {
                crate::system::ingress::notify_ingress_reload();
            }

            // Transitioned from running container(s) -> pure static: drain and tear down old pods/netns/nftables
            if was_running {
                report(
                    "Draining",
                    "Static release live; draining and removing previous container runtime...",
                    Some(85),
                );
                std::thread::sleep(std::time::Duration::from_secs(1));

                let mut sys_old = System::new_all();
                sys_old.refresh_all();
                let old_procs: Vec<_> = get_process_list(&mut sys_old)
                    .into_iter()
                    .filter(|p| matches_instance_process(&p.command, instance_id, None))
                    .collect();

                for p in &old_procs {
                    if p.command.contains("aether-sandbox")
                        && crate::system::metrics::is_process_alive(p.pid)
                    {
                        let _ = webergency_stack_core::sys::process::send_signal(
                            p.pid,
                            webergency_stack_core::sys::process::ProcessSignal::Term,
                        );
                    }
                }
                for _ in 0..10 {
                    let any_alive = old_procs.iter().any(|p| {
                        p.command.contains("aether-sandbox")
                            && crate::system::metrics::is_process_alive(p.pid)
                    });
                    if !any_alive {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                for p in &old_procs {
                    if crate::system::metrics::is_process_alive(p.pid) {
                        let _ = webergency_stack_core::sys::process::send_signal(
                            p.pid,
                            webergency_stack_core::sys::process::ProcessSignal::Kill,
                        );
                    }
                }

                let config = load_daemon_config();
                let container_tool = if config.runtime == "docker" {
                    "docker"
                } else {
                    "podman"
                };
                let mut remove_containers = vec![
                    format!("aether-{}", instance_id),
                    format!("aether-{}_next", instance_id),
                ];
                for w in 0..32 {
                    remove_containers.push(format!("aether-{}-{}", instance_id, w));
                    remove_containers.push(format!("aether-{}_next-{}", instance_id, w));
                    remove_containers.push(format!("aether-{}_{}", instance_id, w));
                    remove_containers.push(format!("aether-{}_next_{}", instance_id, w));
                }
                let mut rm_args = vec!["rm", "-f"];
                let rm_refs: Vec<&str> = remove_containers.iter().map(|s| s.as_str()).collect();
                rm_args.extend(rm_refs);
                let _ = Command::new(container_tool).args(&rm_args).status();

                for base_eff in [instance_id.to_string(), format!("{}_next", instance_id)] {
                    let _ = crate::system::nftables::teardown_nftables_pod(&base_eff);
                    let _ = crate::system::netlink::teardown_sandbox_network(
                        &base_eff,
                        old_sandbox_id,
                    );
                    if let Some(ref rep_sids) = old_replica_sandboxes {
                        for (idx, &sid) in rep_sids.iter().enumerate() {
                            let rep_eff = format!("{}_{}", base_eff, idx);
                            let _ = crate::system::nftables::teardown_nftables_pod(&rep_eff);
                            let _ = crate::system::netlink::teardown_sandbox_network(&rep_eff, sid);
                        }
                    }
                }
                let ns = format!("aether_ns_{}", instance_id);
                let _ = Command::new("ip").args(["netns", "delete", &ns]).status();
                let ns_next = format!("aether_ns_{}_next", instance_id);
                let _ = Command::new("ip")
                    .args(["netns", "delete", &ns_next])
                    .status();
                let (veth, _) = get_veth_names(instance_id, old_sandbox_id);
                let _ = Command::new("ip").args(["link", "delete", &veth]).status();
            }

            let _ = crate::system::static_assets::prune_static_releases(instance_id, 3);
            report(
                "Completed",
                &format!(
                    "Static site updated atomically to version {} (Zero Downtime).",
                    new_version
                ),
                Some(100),
            );
        } else {
            let reason = activate_res
                .err()
                .unwrap_or_else(|| "Failed to activate static release".to_string());
            if old_static_config.is_some() {
                let _ =
                    crate::system::static_assets::rollback_static_release(instance_id, &old_version);
            } else {
                let link = crate::system::static_assets::static_link_path(instance_id);
                if link.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&link);
                }
            }
            crate::system::static_assets::cleanup_staged_static_release(instance_id, new_version);

            let mut reg_revert = load_instance_registry();
            if let Some(e) = reg_revert.get_mut(instance_id) {
                e.version = old_version.clone();
                if let Some(ref mut sb) = e.sandbox {
                    sb.ports = old_ports_snapshot.clone();
                    sb.static_config = old_static_config.clone();
                    sb.replicas = old_replicas.clone();
                    sb.replica_sandboxes = old_replica_sandboxes.clone();
                    sb.health_check = old_health_check.clone();
                }
                e.events.updated = get_current_iso_time();
                save_instance_registry(&reg_revert);
            }
            if history_dir.join("config.json").exists() {
                let _ = fs::copy(history_dir.join("config.json"), &old_config_path);
            }
            if history_dir.join(".env.enc").exists() {
                let _ = fs::copy(history_dir.join(".env.enc"), &old_env_path);
            }
            log_aether_event(
                instance_id,
                &format!(
                    "[ROLLBACK] Static update to v{} failed ({}); rolled back to v{}.",
                    new_version, reason, old_version
                ),
            );
            return Err(format!(
                "Static update aborted: {}. Previous version {} remains active.",
                reason, old_version
            ));
        }
    } else if was_running {
        match rollout_pod_blue_green(instance_id, &image_name, progress) {
            Ok(()) => {
                report(
                    "Completed",
                    &format!(
                        "[UPDATE] Rollout completed successfully (Zero Downtime)! Version {} is now live.",
                        new_version
                    ),
                    Some(100),
                );
            }
            Err(e) => {
                report(
                    "Failed",
                    &format!(
                        "[ROLLBACK] Update to v{} failed ({}); safely rolling back to v{}...",
                        new_version, e, old_version
                    ),
                    None,
                );

                if new_has_static_assets {
                    crate::system::static_assets::cleanup_staged_static_release(
                        instance_id,
                        new_version,
                    );
                    if old_static_config.is_none() {
                        let link = crate::system::static_assets::static_link_path(instance_id);
                        if link.symlink_metadata().is_ok() {
                            let _ = fs::remove_file(&link);
                        }
                    }
                }

                // Revert registry version, ports, static config, replicas, and health check back to old_version
                let mut reg_revert = load_instance_registry();
                if let Some(e) = reg_revert.get_mut(instance_id) {
                    e.version = old_version.clone();
                    if let Some(ref mut sb) = e.sandbox {
                        sb.ports = old_ports_snapshot.clone();
                        sb.static_config = old_static_config.clone();
                        sb.replicas = old_replicas.clone();
                        sb.replica_sandboxes = old_replica_sandboxes.clone();
                        sb.health_check = old_health_check.clone();
                    }
                    e.events.updated = get_current_iso_time();
                    save_instance_registry(&reg_revert);
                }
                crate::system::ingress::notify_ingress_reload();

                // Restore previous config.json and .env.enc
                if history_dir.join("config.json").exists() {
                    let _ = fs::copy(history_dir.join("config.json"), &old_config_path);
                }
                if history_dir.join(".env.enc").exists() {
                    let _ = fs::copy(history_dir.join(".env.enc"), &old_env_path);
                }

                return Err(format!(
                    "Update aborted: {}. Previous version {} remains active.",
                    e, old_version
                ));
            }
        }
    } else {
        if new_has_static_assets {
            let _ = crate::system::static_assets::activate_static_release(instance_id, new_version);
            let _ = crate::system::static_assets::prune_static_releases(instance_id, 3);
        }
        let registry_final = load_instance_registry();
        let (command, image) = match registry_final.get(instance_id) {
            Some(e) => (
                e.sandbox
                    .as_ref()
                    .map(|s| {
                        if s.command.is_empty() {
                            vec!["bash".to_string()]
                        } else {
                            s.command.clone()
                        }
                    })
                    .unwrap_or_else(|| vec!["bash".to_string()]),
                format!("aether-{}:{}", sanitize_image_name(&package), new_version),
            ),
            None => return Err(format!("Instance {} not found in registry", instance_id)),
        };
        start_pod(instance_id, &image, &command);
        report(
            "Completed",
            &format!(
                "[UPDATE] Updated configuration and image for instance '{}' to version {}.",
                instance_id, new_version
            ),
            Some(100),
        );
    }

    Ok(())
}
