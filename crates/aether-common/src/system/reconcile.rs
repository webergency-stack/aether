use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use webergency_stack_core::config::{ConfigValue, ToJson, FromJson};
use crate::system::config::get_instances_path;
use crate::system::crypto::load_instance_env;
use crate::system::registry::load_instance_registry;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VariableChangeType {
    New,       // Exists in target, absent in current running environment
    Obsolete,  // Exists in current running environment, absent in target
    Modified,  // Exists in current and target/historical snapshot, but value differs
}

impl ToJson for VariableChangeType {
    fn to_json(&self) -> ConfigValue {
        ConfigValue::String(match self {
            VariableChangeType::New => "new".to_string(),
            VariableChangeType::Obsolete => "obsolete".to_string(),
            VariableChangeType::Modified => "modified".to_string(),
        })
    }
}

impl FromJson for VariableChangeType {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        match val.as_str() {
            Some("new") => Ok(VariableChangeType::New),
            Some("obsolete") => Ok(VariableChangeType::Obsolete),
            Some("modified") => Ok(VariableChangeType::Modified),
            other => Err(format!("Unknown VariableChangeType: {:?}", other)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VariableDiff {
    pub key: String,
    pub change_type: VariableChangeType,
    pub current_value: Option<String>,
    pub default_value: Option<String>,
    pub historical_value: Option<String>,
    pub is_required: bool,
}

impl ToJson for VariableDiff {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "key": self.key,
            "changeType": self.change_type,
            "currentValue": self.current_value,
            "defaultValue": self.default_value,
            "historicalValue": self.historical_value,
            "isRequired": self.is_required
        })
    }
}

impl FromJson for VariableDiff {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(Self {
            key: val.get_as("key")?,
            change_type: val.get_as("changeType")?,
            current_value: val.get_as_opt("currentValue")?,
            default_value: val.get_as_opt("defaultValue")?,
            historical_value: val.get_as_opt("historicalValue")?,
            is_required: val.get_or_default("isRequired"),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct PortDiff {
    pub old_ports: HashMap<String, String>,
    pub new_ports: HashMap<String, String>,
    pub auto_migrated: bool,
    pub auto_migrated_ports: HashMap<String, String>,
}

impl ToJson for PortDiff {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "oldPorts": self.old_ports,
            "newPorts": self.new_ports,
            "autoMigrated": self.auto_migrated,
            "autoMigratedPorts": self.auto_migrated_ports
        })
    }
}

impl FromJson for PortDiff {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(Self {
            old_ports: val.get_as_or("oldPorts", HashMap::new()),
            new_ports: val.get_as_or("newPorts", HashMap::new()),
            auto_migrated: val.get_or_default("autoMigrated"),
            auto_migrated_ports: val.get_as_or("autoMigratedPorts", HashMap::new()),
        })
    }
}

#[derive(Debug, Clone)]
pub struct MigrationPreview {
    pub instance_id: String,
    pub current_version: String,
    pub target_version: String,
    pub is_downgrade: bool,
    pub has_history: bool,
    pub variable_diffs: Vec<VariableDiff>,
    pub port_diff: PortDiff,
}

impl ToJson for MigrationPreview {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "instanceId": self.instance_id,
            "currentVersion": self.current_version,
            "targetVersion": self.target_version,
            "isDowngrade": self.is_downgrade,
            "hasHistory": self.has_history,
            "variableDiffs": self.variable_diffs,
            "portDiff": self.port_diff
        })
    }
}

impl FromJson for MigrationPreview {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(Self {
            instance_id: val.get_as("instanceId")?,
            current_version: val.get_as("currentVersion")?,
            target_version: val.get_as("targetVersion")?,
            is_downgrade: val.get_or_default("isDowngrade"),
            has_history: val.get_or_default("hasHistory"),
            variable_diffs: val.get_as_or("variableDiffs", Vec::new()),
            port_diff: val.get_as_or("portDiff", PortDiff::default()),
        })
    }
}

/// Parse key=default lines from a .env.example file
pub fn parse_env_example_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(pos) = trimmed.find('=') {
                let key = trimmed[..pos].trim().to_string();
                let val = trimmed[pos + 1..].trim().to_string();
                if !key.is_empty() {
                    map.insert(key, val);
                }
            } else if !trimmed.is_empty() {
                // Key declared with no equals sign
                map.insert(trimmed.to_string(), String::new());
            }
        }
    }
    map
}

/// Parse template variable references like `$SUBDOMAIN` or `${PORT}` from a string
pub fn extract_template_vars_from_str(s: &str, vars: &mut HashSet<String>) {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{' {
                // Braced variable: ${VAR}
                if let Some(close) = chars[i + 2..].iter().position(|&c| c == '}') {
                    let var_name: String = chars[i + 2..i + 2 + close].iter().collect();
                    if !var_name.is_empty() {
                        vars.insert(var_name);
                    }
                    i = i + 2 + close + 1;
                    continue;
                }
            } else if chars[i + 1].is_alphabetic() || chars[i + 1] == '_' {
                // Simple variable: $VAR
                let mut end = i + 1;
                while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
                    end += 1;
                }
                let var_name: String = chars[i + 1..end].iter().collect();
                vars.insert(var_name);
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

/// Extract template variables and raw ports map from a target directory's manifest
pub fn extract_manifest_template_vars(dir: &Path) -> (HashSet<String>, HashMap<String, String>) {
    let mut detected_vars = HashSet::new();
    let mut raw_ports = HashMap::new();

    let yaml_yaml = dir.join("aether.yaml");
    let yaml_yml = dir.join("aether.yml");
    let pkg_path = dir.join("package.json");

    let yaml_file = if yaml_yaml.exists() {
        Some(yaml_yaml)
    } else if yaml_yml.exists() {
        Some(yaml_yml)
    } else {
        None
    };

    if let Some(ypath) = yaml_file {
        if let Ok(content) = fs::read_to_string(ypath) {
            if let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content) {
                let container = crate::system::manifest::container_section(&yaml_val);
                raw_ports = crate::system::manifest::extract_ports_map(&container);
                let domains = crate::system::manifest::extract_domains_list(&container);

                for d in domains {
                    extract_template_vars_from_str(&d, &mut detected_vars);
                }
                for (k, v) in &raw_ports {
                    extract_template_vars_from_str(k, &mut detected_vars);
                    extract_template_vars_from_str(v, &mut detected_vars);
                }
            }
        }
    } else if pkg_path.exists() {
        if let Ok(content) = fs::read_to_string(&pkg_path) {
            if let Ok(pkg_json) = webergency_stack_core::config::json::from_str::<ConfigValue>(&content) {
                if let Some(container) = pkg_json.get("container") {
                    raw_ports = crate::system::manifest::extract_ports_map(container);
                    let domains = crate::system::manifest::extract_domains_list(container);

                    for d in domains {
                        extract_template_vars_from_str(&d, &mut detected_vars);
                    }
                    for (k, v) in &raw_ports {
                        extract_template_vars_from_str(k, &mut detected_vars);
                        extract_template_vars_from_str(v, &mut detected_vars);
                    }
                }
            }
        }
    }

    (detected_vars, raw_ports)
}

/// Compute preview diff between active variables, historical snapshot, and target manifest.
/// Pure calculation decoupled from network/downloading for unit testing.
pub fn compute_preview_diff(
    instance_id: &str,
    current_version: &str,
    target_version: &str,
    current_vars: &HashMap<String, String>,
    historical_vars: Option<&HashMap<String, String>>,
    target_env_example: &HashMap<String, String>,
    target_template_vars: &HashSet<String>,
    old_ports: &HashMap<String, String>,
    new_raw_ports: &HashMap<String, String>,
) -> MigrationPreview {
    let is_downgrade = is_downgrade_version(current_version, target_version);
    let has_history = historical_vars.is_some();

    // Collect all keys known to the target version
    let mut target_all_keys = HashSet::new();
    for k in target_env_example.keys() {
        target_all_keys.insert(k.clone());
    }
    for k in target_template_vars {
        target_all_keys.insert(k.clone());
    }
    if let Some(hist) = historical_vars {
        for k in hist.keys() {
            target_all_keys.insert(k.clone());
        }
    }

    let mut variable_diffs = Vec::new();

    // 1. Check for New and Modified variables
    for target_key in &target_all_keys {
        let default_val = target_env_example.get(target_key).cloned();
        let hist_val = historical_vars.and_then(|h| h.get(target_key).cloned());
        let is_required = target_template_vars.contains(target_key)
            || default_val.as_deref().map(|s| s.is_empty()).unwrap_or(true);

        if let Some(curr_val) = current_vars.get(target_key) {
            // Key is in current running instance.
            // If historical value exists and differs from current value, mark as Modified.
            if let Some(ref h_val) = hist_val {
                if h_val != curr_val {
                    variable_diffs.push(VariableDiff {
                        key: target_key.clone(),
                        change_type: VariableChangeType::Modified,
                        current_value: Some(curr_val.clone()),
                        default_value: default_val,
                        historical_value: Some(h_val.clone()),
                        is_required,
                    });
                }
            }
        } else {
            // Key is absent in current running instance -> New variable
            variable_diffs.push(VariableDiff {
                key: target_key.clone(),
                change_type: VariableChangeType::New,
                current_value: None,
                default_value: default_val,
                historical_value: hist_val,
                is_required,
            });
        }
    }

    // 2. Check for Obsolete variables (present in current, but absent in target version)
    for (curr_key, curr_val) in current_vars {
        if !target_all_keys.contains(curr_key) {
            variable_diffs.push(VariableDiff {
                key: curr_key.clone(),
                change_type: VariableChangeType::Obsolete,
                current_value: Some(curr_val.clone()),
                default_value: None,
                historical_value: None,
                is_required: false,
            });
        }
    }

    // Sort variable diffs deterministically by key
    variable_diffs.sort_by(|a, b| a.key.cmp(&b.key));

    // 3. Port Diff and Single-Port Auto-Migration
    let mut auto_migrated = false;
    let mut auto_migrated_ports = HashMap::new();

    if old_ports.len() == 1 && new_raw_ports.len() == 1 {
        let (old_port, old_domain_url) = old_ports.iter().next().unwrap();
        let (new_port_key, _) = new_raw_ports.iter().next().unwrap();

        let mut resolved_port_key = new_port_key.clone();
        for (vk, vv) in current_vars {
            let pat = format!("${}", vk);
            let pat_b = format!("${{{}}}", vk);
            resolved_port_key = resolved_port_key.replace(&pat_b, vv).replace(&pat, vv);
        }
        for (vk, vv) in target_env_example {
            let pat = format!("${}", vk);
            let pat_b = format!("${{{}}}", vk);
            resolved_port_key = resolved_port_key.replace(&pat_b, vv).replace(&pat, vv);
        }
        if resolved_port_key.starts_with('$') {
            if let Some(port_val) = current_vars.get("PORT").or_else(|| target_env_example.get("PORT")) {
                if !port_val.is_empty() {
                    resolved_port_key = port_val.clone();
                } else {
                    resolved_port_key = old_port.clone();
                }
            } else {
                resolved_port_key = old_port.clone();
            }
        }

        let mut resolved_domain_val = old_domain_url.clone();
        for (vk, vv) in current_vars {
            let pat = format!("${}", vk);
            let pat_b = format!("${{{}}}", vk);
            resolved_domain_val = resolved_domain_val.replace(&pat_b, vv).replace(&pat, vv);
        }
        for (vk, vv) in target_env_example {
            let pat = format!("${}", vk);
            let pat_b = format!("${{{}}}", vk);
            resolved_domain_val = resolved_domain_val.replace(&pat_b, vv).replace(&pat, vv);
        }

        auto_migrated = true;
        auto_migrated_ports.insert(resolved_port_key, resolved_domain_val);
    }

    MigrationPreview {
        instance_id: instance_id.to_string(),
        current_version: current_version.to_string(),
        target_version: target_version.to_string(),
        is_downgrade,
        has_history,
        variable_diffs,
        port_diff: PortDiff {
            old_ports: old_ports.clone(),
            new_ports: new_raw_ports.clone(),
            auto_migrated,
            auto_migrated_ports,
        },
    }
}

/// Check if target_version is a downgrade compared to current_version
pub fn is_downgrade_version(current: &str, target: &str) -> bool {
    let parse_semver = |v: &str| -> Option<(u32, u32, u32)> {
        let clean = v.trim_start_matches('v');
        let parts: Vec<&str> = clean.split('.').collect();
        if parts.len() >= 3 {
            let major = parts[0].parse().ok()?;
            let minor = parts[1].parse().ok()?;
            let patch = parts[2].split('-').next()?.parse().ok()?;
            Some((major, minor, patch))
        } else if parts.len() == 2 {
            let major = parts[0].parse().ok()?;
            let minor = parts[1].parse().ok()?;
            Some((major, minor, 0))
        } else {
            None
        }
    };

    if let (Some(cur_v), Some(tar_v)) = (parse_semver(current), parse_semver(target)) {
        tar_v < cur_v
    } else {
        false
    }
}

/// Compute preview for an actual instance on the system
pub fn compute_migration_preview(instance_id: &str, target_version: &str) -> Result<MigrationPreview, String> {
    let registry = load_instance_registry();
    let entry = registry.get(instance_id)
        .or_else(|| registry.values().find(|e| e.name == instance_id))
        .ok_or_else(|| format!("Instance {} not found in registry", instance_id))?;

    let resolved_target_version = crate::system::container::resolve_instance_target_version(instance_id, target_version)?;
    let target_version = resolved_target_version.as_str();

    let current_version = entry.version.clone();
    let package = entry.package.clone();
    let old_ports = entry.sandbox.as_ref().map(|s| s.ports.clone()).unwrap_or_default();

    let instances_path = get_instances_path();
    let inst_dir = instances_path.join(instance_id);

    // Current active variables
    let current_vars = load_instance_env(instance_id).unwrap_or_default();

    // Check historical snapshot
    let history_dir = inst_dir.join(".history").join(target_version);
    let historical_vars = if history_dir.join(".env.enc").exists() {
        Some(crate::system::crypto::load_env_from_dir(&history_dir)?)
    } else {
        None
    };

    // Extract target manifest and .env.example
    // If target history exists, read from historical snapshot
    let (target_env_example, target_template_vars, new_raw_ports) = if history_dir.exists() {
        let env_example = parse_env_example_file(&history_dir.join(".env.example"));
        let (vars, ports) = extract_manifest_template_vars(&history_dir);
        (env_example, vars, ports)
    } else {
        // Fetch/unpack package to a temporary directory using bundler --no-build
        let temp_dir = std::env::temp_dir().join(format!("aether_preview_{}_{}", instance_id, std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);

        let mut exe_dir = std::env::current_exe().unwrap_or_default();
        exe_dir.pop();
        let bundler_bin = exe_dir.join("aether-bundler");
        let bundler_path = if bundler_bin.exists() {
            bundler_bin
        } else {
            PathBuf::from("aether-bundler")
        };

        let target_pkg = if !target_version.is_empty() {
            format!("{}@{}", package, target_version)
        } else {
            package.clone()
        };

        let _output = Command::new(bundler_path)
            .args([
                &target_pkg,
                "--instances-path", &temp_dir.to_string_lossy(),
                "--id", "inspect",
                "--name", &entry.name,
                "--no-build",
            ])
            .output();

        let inspect_dir = temp_dir.join("inspect");
        let (env_example, vars, ports) = if inspect_dir.exists() {
            let env_ex = parse_env_example_file(&inspect_dir.join(".env.example"));
            let (v, p) = extract_manifest_template_vars(&inspect_dir);
            (env_ex, v, p)
        } else {
            (HashMap::new(), HashSet::new(), old_ports.clone())
        };

        let _ = fs::remove_dir_all(&temp_dir);
        (env_example, vars, ports)
    };

    Ok(compute_preview_diff(
        instance_id,
        &current_version,
        target_version,
        &current_vars,
        historical_vars.as_ref(),
        &target_env_example,
        &target_template_vars,
        &old_ports,
        &new_raw_ports,
    ))
}

/// Reconcile variables non-interactively (headless / CI/CD).
/// Returns Ok(merged_variables) or Err(missing_required_variables).
pub fn reconcile_variables_headless(
    preview: &MigrationPreview,
    current_vars: &HashMap<String, String>,
    explicit_overrides: &HashMap<String, String>,
) -> Result<HashMap<String, String>, Vec<String>> {
    let mut reconciled = current_vars.clone();
    let mut missing_keys = Vec::new();

    for diff in &preview.variable_diffs {
        match diff.change_type {
            VariableChangeType::New => {
                // If supplied in explicit overrides, use it
                if let Some(val) = explicit_overrides.get(&diff.key) {
                    reconciled.insert(diff.key.clone(), val.clone());
                } else if let Some(ref default_val) = diff.default_value {
                    if !default_val.is_empty() {
                        reconciled.insert(diff.key.clone(), default_val.clone());
                    } else if diff.is_required {
                        missing_keys.push(diff.key.clone());
                    } else {
                        reconciled.insert(diff.key.clone(), String::new());
                    }
                } else if diff.is_required {
                    missing_keys.push(diff.key.clone());
                } else {
                    reconciled.insert(diff.key.clone(), String::new());
                }
            }
            VariableChangeType::Modified => {
                // In headless mode, keep current running value unless explicitly overridden
                if let Some(val) = explicit_overrides.get(&diff.key) {
                    reconciled.insert(diff.key.clone(), val.clone());
                }
            }
            VariableChangeType::Obsolete => {
                // In headless mode, keep obsolete variables unless explicit override purges it
                if let Some(val) = explicit_overrides.get(&diff.key) {
                    if val.is_empty() {
                        reconciled.remove(&diff.key);
                    }
                }
            }
        }
    }

    // Apply any additional explicit overrides
    for (k, v) in explicit_overrides {
        reconciled.insert(k.clone(), v.clone());
    }

    if !missing_keys.is_empty() {
        missing_keys.sort();
        return Err(missing_keys);
    }

    Ok(reconciled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_template_vars() {
        let mut vars = HashSet::new();
        extract_template_vars_from_str("https://${SUBDOMAIN}.demo.ramp.global:$PORT", &mut vars);
        assert!(vars.contains("SUBDOMAIN"));
        assert!(vars.contains("PORT"));
        assert_eq!(vars.len(), 2);
    }

    #[test]
    fn test_is_downgrade_version() {
        assert!(is_downgrade_version("1.1.0", "1.0.0"));
        assert!(is_downgrade_version("2.0.0", "1.9.9"));
        assert!(!is_downgrade_version("1.0.0", "1.1.0"));
        assert!(!is_downgrade_version("1.0.0", "1.0.0"));
    }

    #[test]
    fn test_compute_preview_diff_detects_new_and_obsolete() {
        let mut current_vars = HashMap::new();
        current_vars.insert("OLD_TOKEN".to_string(), "abc".to_string());
        current_vars.insert("SHARED".to_string(), "same".to_string());

        let mut target_env_example = HashMap::new();
        target_env_example.insert("SHARED".to_string(), "same".to_string());
        target_env_example.insert("NEW_VAR".to_string(), "def_val".to_string());

        let target_template_vars = HashSet::new();
        let old_ports = HashMap::from([("3000".to_string(), "https://app.demo".to_string())]);
        let new_raw_ports = HashMap::from([("8080".to_string(), "https://app.demo".to_string())]);

        let preview = compute_preview_diff(
            "inst1",
            "1.0.0",
            "1.1.0",
            &current_vars,
            None,
            &target_env_example,
            &target_template_vars,
            &old_ports,
            &new_raw_ports,
        );

        assert_eq!(preview.variable_diffs.len(), 2);

        let new_diff = preview.variable_diffs.iter().find(|d| d.key == "NEW_VAR").unwrap();
        assert_eq!(new_diff.change_type, VariableChangeType::New);
        assert_eq!(new_diff.default_value.as_deref(), Some("def_val"));

        let obs_diff = preview.variable_diffs.iter().find(|d| d.key == "OLD_TOKEN").unwrap();
        assert_eq!(obs_diff.change_type, VariableChangeType::Obsolete);

        assert!(preview.port_diff.auto_migrated);
        assert_eq!(preview.port_diff.auto_migrated_ports.get("8080").unwrap(), "https://app.demo");
    }

    #[test]
    fn test_headless_reconciliation_fail_fast_on_missing_required() {
        let mut current_vars = HashMap::new();
        current_vars.insert("PORT".to_string(), "3000".to_string());

        let mut target_env_example = HashMap::new();
        target_env_example.insert("PORT".to_string(), "3000".to_string());
        target_env_example.insert("SECRET_KEY".to_string(), "".to_string()); // empty default, required

        let target_template_vars = HashSet::new();
        let old_ports = HashMap::new();
        let new_raw_ports = HashMap::new();

        let preview = compute_preview_diff(
            "inst1",
            "1.0.0",
            "2.0.0",
            &current_vars,
            None,
            &target_env_example,
            &target_template_vars,
            &old_ports,
            &new_raw_ports,
        );

        // Headless without overrides should fail fast
        let empty_overrides = HashMap::new();
        let res = reconcile_variables_headless(&preview, &current_vars, &empty_overrides);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err(), vec!["SECRET_KEY".to_string()]);

        // Headless WITH override should succeed
        let mut overrides = HashMap::new();
        overrides.insert("SECRET_KEY".to_string(), "my-super-secret".to_string());
        let res_ok = reconcile_variables_headless(&preview, &current_vars, &overrides);
        assert!(res_ok.is_ok());
        let merged = res_ok.unwrap();
        assert_eq!(merged.get("SECRET_KEY").unwrap(), "my-super-secret");
    }

    #[test]
    fn test_historical_env_enc_snapshot_diff() {
        let hist_dir = std::env::temp_dir().join(format!(
            "aether_hist_env_test_{}_{}",
            std::process::id(),
            crate::system::utils::generate_instance_id()
        ));
        let mut hist_vars = HashMap::new();
        hist_vars.insert("API_URL".to_string(), "https://v1.example.com".to_string());
        crate::system::crypto::save_env_to_dir(&hist_dir, &hist_vars).unwrap();

        let loaded_hist = crate::system::crypto::load_env_from_dir(&hist_dir).unwrap();
        let mut current_vars = HashMap::new();
        current_vars.insert("API_URL".to_string(), "https://v2.example.com".to_string());

        let preview = compute_preview_diff(
            "inst1",
            "2.0.0",
            "1.0.0",
            &current_vars,
            Some(&loaded_hist),
            &HashMap::new(),
            &HashSet::new(),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert!(preview.has_history);
        assert!(preview.is_downgrade);
        assert_eq!(preview.variable_diffs.len(), 1);
        assert_eq!(preview.variable_diffs[0].change_type, VariableChangeType::Modified);
        assert_eq!(
            preview.variable_diffs[0].historical_value.as_deref(),
            Some("https://v1.example.com")
        );

        let _ = fs::remove_dir_all(&hist_dir);
    }
}
