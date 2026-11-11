use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::system::config::get_instances_path;
use crate::system::daemon_ext::{delete_certificate, list_certificates};
use crate::system::registry::load_instance_registry;
use crate::system::utils::match_domain_pattern;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

#[derive(Debug, Clone)]
pub struct PruneOptions {
    pub dry_run: bool,
    pub prune_instances: bool,
    pub prune_nginx: bool,
    pub prune_certs: bool,
    pub prune_containers: bool,
    pub prune_images: bool,
    pub prune_netns: bool,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            prune_instances: true,
            prune_nginx: true,
            prune_certs: true,
            prune_containers: true,
            prune_images: false,
            prune_netns: true,
        }
    }
}

impl ToJson for PruneOptions {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "dryRun": self.dry_run,
            "pruneInstances": self.prune_instances,
            "pruneNginx": self.prune_nginx,
            "pruneCerts": self.prune_certs,
            "pruneContainers": self.prune_containers,
            "pruneImages": self.prune_images,
            "pruneNetns": self.prune_netns
        })
    }
}

impl FromJson for PruneOptions {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let def = Self::default();
        Ok(Self {
            dry_run: val.get_as_or("dryRun", def.dry_run),
            prune_instances: val.get_as_or("pruneInstances", def.prune_instances),
            prune_nginx: val.get_as_or("pruneNginx", def.prune_nginx),
            prune_certs: val.get_as_or("pruneCerts", def.prune_certs),
            prune_containers: val.get_as_or("pruneContainers", def.prune_containers),
            prune_images: val.get_as_or("pruneImages", def.prune_images),
            prune_netns: val.get_as_or("pruneNetns", def.prune_netns),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct PruneResult {
    pub dry_run: bool,
    pub removed_instances: Vec<String>,
    pub removed_nginx_configs: Vec<String>,
    pub removed_certs: Vec<String>,
    pub removed_containers: Vec<String>,
    pub removed_images: Vec<String>,
    pub removed_netns: Vec<String>,
    pub errors: Vec<String>,
    pub reclaimed_bytes: u64,
}

impl ToJson for PruneResult {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "dryRun": self.dry_run,
            "removedInstances": self.removed_instances,
            "removedNginxConfigs": self.removed_nginx_configs,
            "removedCerts": self.removed_certs,
            "removedContainers": self.removed_containers,
            "removedImages": self.removed_images,
            "removedNetns": self.removed_netns,
            "errors": self.errors,
            "reclaimedBytes": self.reclaimed_bytes
        })
    }
}

impl FromJson for PruneResult {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            dry_run: val.get_or_default("dryRun"),
            removed_instances: val.get_as_or("removedInstances", Vec::new()),
            removed_nginx_configs: val.get_as_or("removedNginxConfigs", Vec::new()),
            removed_certs: val.get_as_or("removedCerts", Vec::new()),
            removed_containers: val.get_as_or("removedContainers", Vec::new()),
            removed_images: val.get_as_or("removedImages", Vec::new()),
            removed_netns: val.get_as_or("removedNetns", Vec::new()),
            errors: val.get_as_or("errors", Vec::new()),
            reclaimed_bytes: val.get_or_default("reclaimedBytes"),
        })
    }
}

pub fn get_dir_size(path: &Path) -> u64 {
    let mut total: u64 = 0;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_dir() {
                    total += get_dir_size(&entry.path());
                } else {
                    total += meta.len();
                }
            }
        }
    }
    total
}

/// Collect all active instance IDs from the registry.
pub fn get_active_instance_ids() -> HashSet<String> {
    let registry = load_instance_registry();
    registry.keys().cloned().collect()
}

/// Collect all domains in use by any registered instance (active, enabled, or disabled).
pub fn get_all_registered_domains() -> HashSet<String> {
    let registry = load_instance_registry();
    let mut domains = HashSet::new();

    for (id, entry) in &registry {
        let https_domains = crate::system::utils::get_instance_https_domains(id);
        for d in https_domains {
            domains.insert(d.to_lowercase());
        }

        if let Some(ref sb) = entry.sandbox {
            for url in sb.ports.values() {
                let without_proto = if let Some(pos) = url.find("://") {
                    &url[pos + 3..]
                } else {
                    url.as_str()
                };
                let host = without_proto
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("");
                if !host.is_empty() {
                    domains.insert(host.to_lowercase());
                }
            }
        }
    }

    domains
}

/// Prune orphaned instance directories in `/var/lib/aether/instances/`
pub fn prune_orphaned_instances(options: &PruneOptions, result: &mut PruneResult) {
    let instances_path = get_instances_path();
    let active_ids = get_active_instance_ids();

    if let Ok(entries) = fs::read_dir(&instances_path) {
        for entry in entries.flatten() {
            if let Ok(ft) = entry.file_type()
                && ft.is_dir()
                && let Some(dir_name) = entry.file_name().to_str()
                && !active_ids.contains(dir_name)
            {
                let dir_path = entry.path();
                let dir_size = get_dir_size(&dir_path);
                result.reclaimed_bytes += dir_size;
                result.removed_instances.push(dir_name.to_string());

                if !options.dry_run
                    && let Err(e) = fs::remove_dir_all(&dir_path)
                {
                    result.errors.push(format!(
                        "Failed to remove orphaned instance dir '{}': {}",
                        dir_name, e
                    ));
                }
            }
        }
    }
}

/// Prune orphaned Nginx configurations from `/etc/nginx/sites-available` and `/etc/nginx/sites-enabled`
pub fn prune_orphaned_nginx_configs(options: &PruneOptions, result: &mut PruneResult) {
    let active_ids = get_active_instance_ids();
    let mut nginx_changed = false;

    let available_dir = Path::new("/etc/nginx/sites-available");
    let enabled_dir = Path::new("/etc/nginx/sites-enabled");

    if !available_dir.exists() {
        return;
    }

    if let Ok(entries) = fs::read_dir(available_dir) {
        for entry in entries.flatten() {
            if let Some(fname) = entry.file_name().to_str() {
                let should_remove = if fname.starts_with("aether-temp-") && fname.ends_with(".conf")
                {
                    // Stale temporary config from past provisioning/ACME challenge
                    true
                } else if fname.starts_with("aether-") && fname.ends_with(".conf") {
                    let id_part = &fname["aether-".len()..fname.len() - ".conf".len()];
                    !active_ids.contains(id_part)
                } else {
                    false
                };

                if should_remove {
                    result.removed_nginx_configs.push(fname.to_string());
                    if !options.dry_run {
                        let enabled_path = enabled_dir.join(fname);
                        let available_path = entry.path();

                        if enabled_path.exists() || fs::symlink_metadata(&enabled_path).is_ok() {
                            let _ = fs::remove_file(&enabled_path);
                            nginx_changed = true;
                        }
                        if available_path.exists() || fs::symlink_metadata(&available_path).is_ok()
                        {
                            let _ = fs::remove_file(&available_path);
                            nginx_changed = true;
                        }
                    }
                }
            }
        }
    }

    // Also check for broken or orphaned symlinks in sites-enabled
    if enabled_dir.exists()
        && let Ok(entries) = fs::read_dir(enabled_dir)
    {
        for entry in entries.flatten() {
            if let Some(fname) = entry.file_name().to_str()
                && (fname.starts_with("aether-") || fname.starts_with("aether-temp-"))
                && fname.ends_with(".conf")
                && !result.removed_nginx_configs.contains(&fname.to_string())
            {
                let id_part = if fname.starts_with("aether-temp-") {
                    ""
                } else {
                    &fname["aether-".len()..fname.len() - ".conf".len()]
                };
                if id_part.is_empty() || !active_ids.contains(id_part) {
                    result.removed_nginx_configs.push(fname.to_string());
                    if !options.dry_run {
                        let _ = fs::remove_file(entry.path());
                        nginx_changed = true;
                    }
                }
            }
        }
    }

    if nginx_changed && !options.dry_run {
        let test_status = Command::new("nginx").args(["-t"]).status();
        if let Ok(status) = test_status {
            if status.success() {
                let _ = Command::new("nginx").args(["-s", "reload"]).status();
            } else {
                result
                    .errors
                    .push("Nginx config test failed after pruning; skipped reload".to_string());
            }
        }
    }
}

pub fn is_protected_certificate(cert_name: &str, configured_domain: Option<&str>) -> bool {
    match configured_domain.map(str::trim).filter(|d| !d.is_empty()) {
        Some(domain) => cert_name.eq_ignore_ascii_case(domain),
        None => false,
    }
}

/// Prune SSL certificates from Certbot that are not used by any registered instance.
pub fn prune_orphaned_certificates(options: &PruneOptions, result: &mut PruneResult) {
    let active_domains = get_all_registered_domains();
    let certs = list_certificates();
    let configured_domain = crate::system::config::load_daemon_config().domain;

    for cert in certs {
        // Safety check: protect configured apex / system base domain
        if is_protected_certificate(&cert.name, configured_domain.as_deref()) {
            continue;
        }

        let mut in_use = false;
        for cert_domain in &cert.domains {
            let cd_lower = cert_domain.to_lowercase();
            for active_d in &active_domains {
                if match_domain_pattern(active_d, &cd_lower)
                    || match_domain_pattern(&cd_lower, active_d)
                {
                    in_use = true;
                    break;
                }
            }
            if in_use {
                break;
            }
        }

        if !in_use {
            result.removed_certs.push(cert.name.clone());
            if !options.dry_run
                && let Err(e) = delete_certificate(&cert.name)
            {
                result.errors.push(format!(
                    "Failed to delete certificate '{}': {}",
                    cert.name, e
                ));
            }
        }
    }
}

/// Prune stopped/exited `aether-*` containers and unused `aether-*` images.
pub fn prune_orphaned_containers_and_images(options: &PruneOptions, result: &mut PruneResult) {
    let active_ids = get_active_instance_ids();
    let config = crate::system::load_daemon_config();
    let container_tool = if config.runtime == "docker" {
        "docker"
    } else {
        "podman"
    };

    // 1. Containers
    if options.prune_containers
        && let Ok(output) = Command::new(container_tool)
            .args(["ps", "-a", "--format", "{{.ID}}|{{.Names}}|{{.Status}}"])
            .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() >= 3 {
                let _c_id = parts[0].trim();
                let c_name = parts[1].trim();
                let c_status = parts[2].trim();

                if let Some(id_part) = c_name.strip_prefix("aether-") {
                    let base_id = id_part.split('_').next().unwrap_or(id_part);

                    // If not active, or if exited/stopped
                    let is_orphaned = !active_ids.contains(base_id);
                    let is_exited =
                        c_status.starts_with("Exited") || c_status.starts_with("Created");

                    if is_orphaned || is_exited {
                        result.removed_containers.push(c_name.to_string());
                        if !options.dry_run {
                            let _ = Command::new(container_tool)
                                .args(["rm", "-f", c_name])
                                .status();
                        }
                    }
                }
            }
        }
    }

    // 2. Images
    if options.prune_images {
        let registry = load_instance_registry();
        let mut active_images = HashSet::new();

        // 2a. Gather images currently in use by running containers
        if let Ok(output) = Command::new(container_tool)
            .args(["ps", "--format", "{{.Image}}"])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let img = line.trim();
                if !img.is_empty() {
                    active_images.insert(img.to_string());
                    if !img.starts_with("localhost/") {
                        active_images.insert(format!("localhost/{}", img));
                    }
                }
            }
        }

        // 2b. Gather images configured in registered instances
        for entry in registry.values() {
            let clean_pkg = entry.package.trim_start_matches('@');
            let safe_pkg: String = clean_pkg
                .chars()
                .map(|c| if c.is_alphanumeric() { c } else { '-' })
                .collect();
            active_images.insert(format!("aether-{}:{}", safe_pkg, entry.version));
            active_images.insert(format!("localhost/aether-{}:{}", safe_pkg, entry.version));
            active_images.insert(format!("aether-{}:latest", safe_pkg));
            active_images.insert(format!("localhost/aether-{}:latest", safe_pkg));
        }

        if let Ok(output) = Command::new(container_tool)
            .args(["images", "--format", "{{.ID}}|{{.Repository}}:{{.Tag}}"])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split('|').collect();
                if parts.len() >= 2 {
                    let img_id = parts[0].trim();
                    let repo_tag = parts[1].trim();

                    if repo_tag.contains("aether-") {
                        let is_active = active_images.contains(repo_tag);
                        if !is_active {
                            result.removed_images.push(repo_tag.to_string());
                            if !options.dry_run {
                                let _ = Command::new(container_tool).args(["rmi", img_id]).status();
                            }
                        }
                    }
                }
            }
        }

        // Also prune dangling images
        if !options.dry_run {
            let _ = Command::new(container_tool)
                .args(["image", "prune", "-f"])
                .status();
        }
    }
}

/// Prune leftover network namespaces
pub fn prune_orphaned_netns(options: &PruneOptions, result: &mut PruneResult) {
    if !options.prune_netns {
        return;
    }
    let active_ids = get_active_instance_ids();

    if let Ok(output) = Command::new("ip").args(["netns", "list"]).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let ns_name = line.split_whitespace().next().unwrap_or("");
            if let Some(id_part) = ns_name.strip_prefix("aether_ns_") {
                let base_id = id_part.split('_').next().unwrap_or(id_part);
                if !active_ids.contains(base_id) {
                    result.removed_netns.push(ns_name.to_string());
                    if !options.dry_run {
                        let _ = Command::new("ip")
                            .args(["netns", "delete", ns_name])
                            .status();
                        let veth_name = format!("veth_h_{}", id_part);
                        let _ = Command::new("ip")
                            .args(["link", "delete", &veth_name])
                            .status();
                    }
                }
            }
        }
    }
}

/// Execute a full system prune across all resource categories
pub fn prune_system(options: &PruneOptions) -> PruneResult {
    let mut result = PruneResult {
        dry_run: options.dry_run,
        ..Default::default()
    };

    if options.prune_instances {
        prune_orphaned_instances(options, &mut result);
    }
    if options.prune_nginx {
        prune_orphaned_nginx_configs(options, &mut result);
    }
    if options.prune_certs {
        prune_orphaned_certificates(options, &mut result);
    }
    if options.prune_containers || options.prune_images {
        prune_orphaned_containers_and_images(options, &mut result);
    }
    if options.prune_netns {
        prune_orphaned_netns(options, &mut result);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prune_options_default() {
        let opts = PruneOptions::default();
        assert!(!opts.dry_run);
        assert!(opts.prune_instances);
        assert!(opts.prune_nginx);
        assert!(opts.prune_certs);
        assert!(opts.prune_containers);
        assert!(!opts.prune_images);
        assert!(opts.prune_netns);
    }

    #[test]
    fn test_prune_result_serialization() {
        let mut res = PruneResult::default();
        res.removed_instances.push("inst1".to_string());
        res.removed_nginx_configs
            .push("aether-inst1.conf".to_string());
        res.reclaimed_bytes = 1048576;

        let json = webergency_stack_core::codec::json::to_string(&res);
        assert!(json.contains("removedInstances"));
        assert!(json.contains("removedNginxConfigs"));
        assert!(json.contains("reclaimedBytes"));
    }

    #[test]
    fn test_dir_size_calculation() {
        let tmp = std::env::temp_dir().join(format!("aether_prune_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let file1 = tmp.join("f1.txt");
        let _ = fs::write(&file1, b"hello world"); // 11 bytes
        let sub = tmp.join("sub");
        let _ = fs::create_dir_all(&sub);
        let file2 = sub.join("f2.txt");
        let _ = fs::write(&file2, b"12345"); // 5 bytes

        let size = get_dir_size(&tmp);
        assert_eq!(size, 16);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_protected_certificate_uses_configured_domain() {
        assert!(is_protected_certificate(
            "apps.example.com",
            Some("apps.example.com")
        ));
        assert!(is_protected_certificate(
            "APPS.EXAMPLE.COM",
            Some("apps.example.com")
        ));
        assert!(!is_protected_certificate(
            "demo.ramp.global",
            Some("apps.example.com")
        ));
        assert!(!is_protected_certificate("demo.ramp.global", None));
    }
}
