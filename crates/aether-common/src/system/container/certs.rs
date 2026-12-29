use super::spawn::log_aether_event;
use crate::system::config::get_instances_path;
use crate::system::registry::{
    SandboxRegistryConfig, load_instance_registry, save_instance_registry,
};
use crate::system::utils::allocate_sandbox_id;
use std::fs;
use webergency_stack_core::codec::ConfigValue;

pub fn resolve_instance_sandbox_config(instance_id: &str) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    let mut registry = load_instance_registry();
    if !registry.contains_key(instance_id) {
        return Err(format!("Instance {} not found in registry", instance_id));
    }

    let existing_sandbox = registry.get(instance_id).and_then(|e| e.sandbox.clone());

    let mut command: Vec<String> = Vec::new();
    let mut allowed_ips = Vec::new();
    let mut allowed_domains = Vec::new();
    let mut vpn = None;

    if let Some(ref sb) = existing_sandbox {
        command = sb.command.clone();
        allowed_ips = sb.allowed_ips.clone();
        allowed_domains = sb.allowed_domains.clone();
        vpn = sb.vpn.clone();
    }

    // Load variables exclusively from encrypted .env.enc
    let variables = crate::system::crypto::load_instance_env(instance_id).unwrap_or_default();
    // Load allowedDomains and allowedIPs from config.json
    let mut config_domains_override: Option<Vec<String>> = None;
    let mut config_ips_override: Option<Vec<String>> = None;
    let instances_path = get_instances_path();
    let config_path = instances_path.join(instance_id).join("config.json");
    if config_path.exists()
        && let Ok(content) = fs::read_to_string(&config_path)
        && let Ok(config_json) =
            webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
    {
        if let Some(doms) = config_json
            .get("allowedDomains")
            .or_else(|| config_json.get("domains"))
            .and_then(|v| v.as_array())
        {
            config_domains_override = Some(
                doms.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
            );
        }

        if let Some(ips) = config_json
            .get("allowedIPs")
            .or_else(|| config_json.get("ips"))
            .and_then(|v| v.as_array())
        {
            config_ips_override = Some(
                ips.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
            );
        }
    }

    if let Some(ips) = config_ips_override {
        allowed_ips = ips;
    }

    // Load templates from aether.yaml (or aether.yml), with fallback to package.json
    let inst_dir = instances_path.join(instance_id);
    let yaml_yaml = inst_dir.join("aether.yaml");
    let yaml_yml = inst_dir.join("aether.yml");
    let pkg_path = inst_dir.join("package.json");

    let mut raw_ports = std::collections::HashMap::new();
    let mut raw_domains = Vec::new();

    let yaml_file = if yaml_yaml.exists() {
        Some(yaml_yaml)
    } else if yaml_yml.exists() {
        Some(yaml_yml)
    } else {
        None
    };

    if let Some(ref ypath) = yaml_file {
        if let Ok(content) = fs::read_to_string(ypath)
            && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
        {
            let container = crate::system::manifest::container_section(&yaml_val);
            raw_ports = crate::system::manifest::extract_ports_map(&container);
            raw_domains = crate::system::manifest::extract_domains_list(&container);
        }
    } else if pkg_path.exists()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container")
    {
        raw_ports = crate::system::manifest::extract_ports_map(container);
        raw_domains = crate::system::manifest::extract_domains_list(container);
    }

    // Prefer config.json domain override if explicitly specified
    if let Some(c_doms) = config_domains_override {
        raw_domains = c_doms;
    } else if raw_domains.is_empty() {
        raw_domains = allowed_domains.clone();
    }

    // Resolve domains using variables
    let mut resolved_domains = Vec::new();
    for raw_domain in &raw_domains {
        let mut resolved_domain = raw_domain.clone();
        for (k, v) in &variables {
            let pattern = format!("${}", k);
            resolved_domain = resolved_domain.replace(&pattern, v);
        }
        resolved_domains.push(resolved_domain);
    }
    allowed_domains = resolved_domains;

    // Resolve ports using variables (both $VAR and ${VAR}), preserving operator-bound domains
    // for exposed ports whose manifest target is empty (e.g. array syntax `ports: [3002, 3012]`).
    let existing_ports = existing_sandbox
        .as_ref()
        .map(|s| s.ports.clone())
        .unwrap_or_default();
    let expand_vars = |raw: &str| -> String {
        let mut out = raw.to_string();
        for (k, v) in &variables {
            out = out
                .replace(&format!("${{{}}}", k), v)
                .replace(&format!("${}", k), v);
        }
        out
    };
    let mut resolved_ports = std::collections::HashMap::new();
    for (raw_key, raw_val) in &raw_ports {
        let resolved_key = expand_vars(raw_key);
        let mut resolved_val = expand_vars(raw_val);
        if resolved_val.trim().is_empty()
            && let Some(prev) = existing_ports.get(&resolved_key)
            && !prev.trim().is_empty()
        {
            resolved_val = prev.clone();
        }
        resolved_ports.insert(resolved_key, resolved_val);
    }

    let existing_sandbox_id = existing_sandbox.as_ref().map(|s| s.id).unwrap_or(0);
    let sandbox_id = if existing_sandbox_id > 0 {
        existing_sandbox_id
    } else {
        // Allocate a new unique sandbox ID between 1 and 10000
        let mut assigned_ids = std::collections::HashSet::new();
        for other in registry.values() {
            if let Some(ref sb) = other.sandbox {
                assigned_ids.insert(sb.id);
            }
        }
        allocate_sandbox_id(&assigned_ids, None).unwrap_or(1)
    };

    // Extract limits from config.json, aether.yaml, or package.json
    let mut resolved_limits = existing_sandbox.as_ref().and_then(|s| s.limits.clone());

    if config_path.exists()
        && let Ok(content) = fs::read_to_string(&config_path)
        && let Ok(config_json) =
            webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(limits_obj) = config_json
            .get("limits")
            .or_else(|| config_json.get("resources"))
    {
        let cpu = limits_obj.get("cpu").and_then(|v| v.as_f64());
        let memory = limits_obj
            .get("memory")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if cpu.is_some() || memory.is_some() {
            resolved_limits = Some(crate::system::registry::PodLimits { cpu, memory });
        }
    }

    if let Some(ref ypath) = yaml_file
        && resolved_limits.is_none()
        && let Ok(content) = fs::read_to_string(ypath)
        && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
    {
        let container = yaml_val.get("container").cloned().unwrap_or(yaml_val);
        if let Some(limits_obj) = container
            .get("limits")
            .or_else(|| container.get("resources"))
        {
            let cpu = limits_obj.get("cpu").and_then(|v| v.as_f64());
            let memory = limits_obj
                .get("memory")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if cpu.is_some() || memory.is_some() {
                resolved_limits = Some(crate::system::registry::PodLimits { cpu, memory });
            }
        }
    }

    if pkg_path.exists()
        && resolved_limits.is_none()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container").and_then(|c| c.as_object())
        && let Some(limits_obj) = container
            .get("limits")
            .or_else(|| container.get("resources"))
    {
        let cpu = limits_obj.get("cpu").and_then(|v| v.as_f64());
        let memory = limits_obj
            .get("memory")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if cpu.is_some() || memory.is_some() {
            resolved_limits = Some(crate::system::registry::PodLimits { cpu, memory });
        }
    }

    // Extract health check and restart policy (config.json override > fresh manifest > existing sandbox)
    let mut cfg_health_check = None;
    let mut resolved_restart_policy = registry
        .get(instance_id)
        .and_then(|e| e.restart_policy.clone());

    if config_path.exists()
        && let Ok(content) = fs::read_to_string(&config_path)
        && let Ok(config_json) =
            webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
    {
        cfg_health_check = crate::system::manifest::extract_health_check(&config_json);
        if let Some(rp) = crate::system::manifest::extract_restart_policy(&config_json) {
            resolved_restart_policy = Some(rp);
        }
    }

    let mut manifest_health_check = None;
    if let Some(ref ypath) = yaml_file
        && let Ok(content) = fs::read_to_string(ypath)
        && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
    {
        let container = yaml_val.get("container").cloned().unwrap_or(yaml_val);
        manifest_health_check = crate::system::manifest::extract_health_check(&container);
        if resolved_restart_policy.is_none() {
            resolved_restart_policy = crate::system::manifest::extract_restart_policy(&container);
        }
    }

    if pkg_path.exists()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container")
    {
        if manifest_health_check.is_none() {
            manifest_health_check = crate::system::manifest::extract_health_check(container);
        }
        if resolved_restart_policy.is_none() {
            resolved_restart_policy = crate::system::manifest::extract_restart_policy(container);
        }
    }

    let mut resolved_health_check = cfg_health_check
        .or(manifest_health_check)
        .or_else(|| existing_sandbox.as_ref().and_then(|s| s.health_check.clone()));

    // Extract ingress config
    let mut resolved_ingress = existing_sandbox.as_ref().and_then(|s| s.ingress.clone());
    if config_path.exists()
        && let Ok(content) = fs::read_to_string(&config_path)
        && let Ok(config_json) =
            webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(ing) = crate::system::manifest::extract_ingress_config(&config_json)
    {
        resolved_ingress = Some(ing);
    }
    if let Some(ref ypath) = yaml_file
        && let Ok(content) = fs::read_to_string(ypath)
        && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
    {
        let container = yaml_val.get("container").cloned().unwrap_or(yaml_val);
        if resolved_ingress.is_none() {
            resolved_ingress = crate::system::manifest::extract_ingress_config(&container);
        }
    }
    if pkg_path.exists()
        && resolved_ingress.is_none()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container")
    {
        resolved_ingress = crate::system::manifest::extract_ingress_config(container);
    }

    // Extract replicas config
    let mut resolved_replicas = existing_sandbox.as_ref().and_then(|s| s.replicas.clone());
    if resolved_replicas.is_none()
        && config_path.exists()
        && let Ok(content) = fs::read_to_string(&config_path)
        && let Ok(config_json) =
            webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(rep) = crate::system::manifest::extract_replicas_config(&config_json)
    {
        resolved_replicas = Some(rep);
    }
    if let Some(ref ypath) = yaml_file
        && let Ok(content) = fs::read_to_string(ypath)
        && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
    {
        let container = yaml_val.get("container").cloned().unwrap_or(yaml_val);
        if resolved_replicas.is_none() {
            resolved_replicas = crate::system::manifest::extract_replicas_config(&container);
        }
    }
    if pkg_path.exists()
        && resolved_replicas.is_none()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container")
    {
        resolved_replicas = crate::system::manifest::extract_replicas_config(container);
    }

    let mut existing_replica_sandboxes = existing_sandbox
        .as_ref()
        .and_then(|s| s.replica_sandboxes.clone());
    let existing_image = existing_sandbox.as_ref().and_then(|s| s.image.clone());
    let existing_mounts = existing_sandbox
        .as_ref()
        .map(|s| s.mounts.clone())
        .unwrap_or_default();
    let existing_workdir = existing_sandbox.as_ref().and_then(|s| s.workdir.clone());

    // Extract static config (config.json override > fresh manifest > existing sandbox)
    let mut cfg_static_config = None;
    if config_path.exists()
        && let Ok(content) = fs::read_to_string(&config_path)
        && let Ok(config_json) =
            webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
    {
        cfg_static_config = crate::system::manifest::extract_static_config(&config_json);
    }
    let mut manifest_static_config = None;
    if let Some(ref ypath) = yaml_file
        && let Ok(content) = fs::read_to_string(ypath)
        && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
    {
        let container = crate::system::manifest::container_section(&yaml_val);
        manifest_static_config = crate::system::manifest::extract_static_config(&container);
    }
    if manifest_static_config.is_none()
        && pkg_path.exists()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container")
    {
        manifest_static_config = crate::system::manifest::extract_static_config(container);
    }
    let mut resolved_static_config = cfg_static_config
        .or(manifest_static_config)
        .or_else(|| existing_sandbox.as_ref().and_then(|s| s.static_config.clone()));
    if let Some(ref mut sc) = resolved_static_config
        && let Some(ref d) = sc.domain
    {
        sc.domain = Some(crate::system::utils::resolve_variables(d, &variables));
    }
    if resolved_static_config
        .as_ref()
        .is_some_and(|sc| sc.mode == "static")
    {
        resolved_health_check = None;
        resolved_replicas = None;
        existing_replica_sandboxes = None;
    }

    let mut resolved_isolation = existing_sandbox.as_ref().and_then(|s| s.isolation.clone());
    if config_path.exists()
        && let Ok(content) = fs::read_to_string(&config_path)
        && let Ok(config_json) =
            webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(iso) = config_json
            .get("isolation")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    {
        resolved_isolation = Some(iso);
    }
    if resolved_isolation.is_none()
        && let Some(ref ypath) = yaml_file
        && let Ok(content) = fs::read_to_string(ypath)
        && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
    {
        let container = crate::system::manifest::container_section(&yaml_val);
        if let Some(iso) = container
            .get("isolation")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            resolved_isolation = Some(iso);
        }
    }
    if resolved_isolation.is_none()
        && pkg_path.exists()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container")
        && let Some(iso) = container
            .get("isolation")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    {
        resolved_isolation = Some(iso);
    }

    if let Some(entry) = registry.get_mut(instance_id) {
        if resolved_restart_policy.is_some() {
            entry.restart_policy = resolved_restart_policy;
        } else if entry.restart_policy.is_none() {
            entry.restart_policy = Some("on-failure".to_string());
        }

        entry.sandbox = Some(SandboxRegistryConfig {
            id: sandbox_id,
            image: existing_image,
            command,
            allowed_ips,
            allowed_domains,
            ports: resolved_ports,
            mounts: existing_mounts,
            workdir: existing_workdir,
            vpn,
            limits: resolved_limits,
            health_check: resolved_health_check,
            ingress: resolved_ingress,
            replicas: resolved_replicas,
            replica_sandboxes: existing_replica_sandboxes,
            static_config: resolved_static_config,
            isolation: resolved_isolation,
        });
    }

    save_instance_registry(&registry);

    Ok(())
}

/// Validate HTTPS domains for an instance and notify `aether-ingress` to reload and manage TLS certs.
/// Returns true if all valid domains are recognized and ingress reload was signaled.
pub fn generate_instance_certs(instance_id: &str) -> bool {
    // Re-resolve ports from package.json + config.json
    let _ = resolve_instance_sandbox_config(instance_id);

    let https_domains = crate::system::utils::get_instance_https_domains(instance_id);
    let cert_dir = crate::system::config::load_daemon_config()
        .ingress
        .cert_storage_dir;
    let existing = crate::system::ingress::list_ingress_certs_in_dir(std::path::Path::new(&cert_dir));
    let mut all_ok = true;

    for domain in &https_domains {
        // Skip empty or invalid domains
        if domain.is_empty()
            || domain.contains('$')
            || domain.contains(' ')
            || crate::system::ingress::validate_ingress_server_name(domain).is_err()
            || domain.contains('*')
        {
            log_aether_event(
                instance_id,
                &format!("Skipping cert check for invalid domain: '{}'", domain),
            );
            all_ok = false;
            continue;
        }

        let has_cert = existing.iter().any(|c| {
            crate::system::ingress::ingress_host_matches(&c.domain, domain)
                || crate::system::utils::match_domain_pattern(domain, &c.domain)
        });
        if has_cert {
            log_aether_event(
                instance_id,
                &format!(
                    "Certificate already present in {} for domain '{}'",
                    cert_dir, domain
                ),
            );
        } else {
            log_aether_event(
                instance_id,
                &format!(
                    "Certificate for domain '{}' is managed natively by aether-ingress; signaling reload",
                    domain
                ),
            );
        }
    }

    if !https_domains.is_empty() {
        crate::system::ingress_ipc::notify_ingress_certs_changed(&https_domains);
    }

    all_ok
}
