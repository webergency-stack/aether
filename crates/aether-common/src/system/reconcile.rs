use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::system::config::get_instances_path;
use crate::system::crypto::load_instance_env;
use crate::system::registry::load_instance_registry;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
pub use webergency_stack_core::storage::migration::{VariableChangeType, VariableDiff};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortChange {
    pub port: String,
    pub target: String,
}

impl ToJson for PortChange {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "port": self.port,
            "target": self.target
        })
    }
}

impl FromJson for PortChange {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            port: val.get_as("port")?,
            target: val.get_as_or("target", String::new()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRename {
    pub old_port: String,
    pub new_port: String,
    pub target: String,
    pub explicit: bool,
}

impl ToJson for PortRename {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "oldPort": self.old_port,
            "newPort": self.new_port,
            "target": self.target,
            "explicit": self.explicit
        })
    }
}

impl FromJson for PortRename {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            old_port: val.get_as("oldPort")?,
            new_port: val.get_as("newPort")?,
            target: val.get_as_or("target", String::new()),
            explicit: val.get_or_default("explicit"),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct PortDiff {
    pub old_ports: HashMap<String, String>,
    pub new_ports: HashMap<String, String>,
    pub auto_migrated: bool,
    pub auto_migrated_ports: HashMap<String, String>,
    pub added: Vec<PortChange>,
    pub removed: Vec<PortChange>,
    pub renamed: Vec<PortRename>,
    pub kept: HashMap<String, String>,
}

impl ToJson for PortDiff {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "oldPorts": self.old_ports,
            "newPorts": self.new_ports,
            "autoMigrated": self.auto_migrated,
            "autoMigratedPorts": self.auto_migrated_ports,
            "added": self.added,
            "removed": self.removed,
            "renamed": self.renamed,
            "kept": self.kept
        })
    }
}

impl FromJson for PortDiff {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            old_ports: val.get_as_or("oldPorts", HashMap::new()),
            new_ports: val.get_as_or("newPorts", HashMap::new()),
            auto_migrated: val.get_or_default("autoMigrated"),
            auto_migrated_ports: val.get_as_or("autoMigratedPorts", HashMap::new()),
            added: val.get_as_or("added", Vec::new()),
            removed: val.get_as_or("removed", Vec::new()),
            renamed: val.get_as_or("renamed", Vec::new()),
            kept: val.get_as_or("kept", HashMap::new()),
        })
    }
}

/// Returns true if an environment variable name likely holds sensitive material.
pub fn is_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("API_KEY")
        || upper.contains("SIGNING_KEY")
        || upper.contains("AUTH")
        || upper.contains("CREDENTIAL")
        || upper.ends_with("_KEY")
}

/// Masks sensitive environment variable values for safe terminal/UI display.
pub fn mask_secret_value(key: &str, value: &str) -> String {
    if !is_secret_env_key(key) || value.is_empty() {
        return value.to_string();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 6 {
        return "••••••".to_string();
    }
    let prefix: String = chars[..2].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{}••••{}", prefix, suffix)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableRename {
    pub old_key: String,
    pub new_key: String,
    pub current_value: Option<String>,
    pub explicit: bool,
}

impl ToJson for VariableRename {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "oldKey": self.old_key,
            "newKey": self.new_key,
            "currentValue": self.current_value,
            "explicit": self.explicit
        })
    }
}

impl FromJson for VariableRename {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            old_key: val.get_as("oldKey")?,
            new_key: val.get_as("newKey")?,
            current_value: val.get_as_opt("currentValue")?,
            explicit: val.get_or_default("explicit"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultValueChange {
    pub key: String,
    pub old_default: String,
    pub new_default: String,
    pub current_value: Option<String>,
    pub is_custom: bool,
}

impl ToJson for DefaultValueChange {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "key": self.key,
            "oldDefault": self.old_default,
            "newDefault": self.new_default,
            "currentValue": self.current_value,
            "isCustom": self.is_custom
        })
    }
}

impl FromJson for DefaultValueChange {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            key: val.get_as("key")?,
            old_default: val.get_as("oldDefault")?,
            new_default: val.get_as("newDefault")?,
            current_value: val.get_as_opt("currentValue")?,
            is_custom: val.get_or_default("isCustom"),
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
    pub renames: Vec<VariableRename>,
    pub default_changes: Vec<DefaultValueChange>,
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
            "renames": self.renames,
            "defaultChanges": self.default_changes,
            "portDiff": self.port_diff
        })
    }
}

impl FromJson for MigrationPreview {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            instance_id: val.get_as("instanceId")?,
            current_version: val.get_as("currentVersion")?,
            target_version: val.get_as("targetVersion")?,
            is_downgrade: val.get_or_default("isDowngrade"),
            has_history: val.get_or_default("hasHistory"),
            variable_diffs: val.get_as_or("variableDiffs", Vec::new()),
            renames: val.get_as_or("renames", Vec::new()),
            default_changes: val.get_as_or("defaultChanges", Vec::new()),
            port_diff: val.get_as_or("portDiff", PortDiff::default()),
        })
    }
}

/// Parse key=default lines and optional `# @renamed-from OLD_KEY` directives from a `.env.example` file.
pub fn parse_env_example_with_renames(path: &Path) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut defaults = HashMap::new();
    let mut renames = HashMap::new();
    let mut pending_renamed_from: Option<String> = None;

    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(comment) = trimmed.strip_prefix('#') {
                let ctrim = comment.trim();
                let lower = ctrim.to_ascii_lowercase();
                if let Some(pos) = lower.find("@renamed-from") {
                    let rest = ctrim[pos + "@renamed-from".len()..]
                        .trim()
                        .trim_start_matches([':', '='])
                        .trim();
                    if let Some(old_key) = rest.split_whitespace().next()
                        && !old_key.is_empty()
                    {
                        pending_renamed_from = Some(old_key.to_string());
                    }
                }
                continue;
            }
            let key = if let Some(pos) = trimmed.find('=') {
                let k = trimmed[..pos].trim().to_string();
                let val = trimmed[pos + 1..].trim().to_string();
                if !k.is_empty() {
                    defaults.insert(k.clone(), val);
                }
                k
            } else {
                defaults.insert(trimmed.to_string(), String::new());
                trimmed.to_string()
            };
            if let Some(old_key) = pending_renamed_from.take()
                && !key.is_empty()
                && old_key != key
            {
                renames.insert(key, old_key);
            }
        }
    }
    (defaults, renames)
}

/// Parse key=default lines from a .env.example file
pub fn parse_env_example_file(path: &Path) -> HashMap<String, String> {
    parse_env_example_with_renames(path).0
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
        if let Ok(content) = fs::read_to_string(ypath)
            && let Ok(yaml_val) = crate::system::yaml::from_yaml_str::<ConfigValue>(&content)
        {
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
    } else if pkg_path.exists()
        && let Ok(content) = fs::read_to_string(&pkg_path)
        && let Ok(pkg_json) = webergency_stack_core::codec::json::from_str::<ConfigValue>(&content)
        && let Some(container) = pkg_json.get("container")
    {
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

    (detected_vars, raw_ports)
}

fn meaningful_key_tokens(key: &str) -> HashSet<String> {
    const STOP: &[&str] = &["APP", "MY", "THE", "VAR", "ENV", "NEW", "OLD", "LEGACY", "CONFIG"];
    key.split('_')
        .map(|s| s.to_ascii_uppercase())
        .filter(|s| s.len() >= 2 && !STOP.contains(&s.as_str()))
        .collect()
}

fn suggest_heuristic_renames(
    new_keys: &[String],
    obsolete_keys: &[String],
    current_vars: &HashMap<String, String>,
) -> Vec<VariableRename> {
    let mut scored: Vec<(usize, String, String)> = Vec::new();
    for nk in new_keys {
        let nt = meaningful_key_tokens(nk);
        if nt.is_empty() {
            continue;
        }
        for ok in obsolete_keys {
            let ot = meaningful_key_tokens(ok);
            let overlap = nt.intersection(&ot).count();
            if overlap > 0 {
                let mut score = overlap * 10;
                let nk_u = nk.to_ascii_uppercase();
                let ok_u = ok.to_ascii_uppercase();
                if (nk_u.contains("URL") || nk_u.contains("ENDPOINT"))
                    && (ok_u.contains("URL") || ok_u.contains("ENDPOINT"))
                {
                    score += 5;
                }
                if is_secret_env_key(nk) && is_secret_env_key(ok) {
                    score += 5;
                }
                scored.push((score, nk.clone(), ok.clone()));
            }
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));

    let mut used_new = HashSet::new();
    let mut used_old = HashSet::new();
    let mut suggestions = Vec::new();
    for (_score, nk, ok) in scored {
        if used_new.contains(&nk) || used_old.contains(&ok) {
            continue;
        }
        used_new.insert(nk.clone());
        used_old.insert(ok.clone());
        suggestions.push(VariableRename {
            current_value: current_vars.get(&ok).cloned(),
            old_key: ok,
            new_key: nk,
            explicit: false,
        });
    }
    suggestions
}

/// Read `# @renamed-from <OLD_PORT>` port directives from `aether.yaml` / `aether.yml` in `dir`.
pub fn extract_manifest_port_renames(dir: &Path) -> HashMap<String, String> {
    let yaml_yaml = dir.join("aether.yaml");
    let yaml_yml = dir.join("aether.yml");
    let ypath = if yaml_yaml.exists() {
        yaml_yaml
    } else if yaml_yml.exists() {
        yaml_yml
    } else {
        return HashMap::new();
    };
    fs::read_to_string(ypath)
        .map(|content| crate::system::manifest::extract_port_renames_from_yaml(&content))
        .unwrap_or_default()
}

fn expand_port_template(
    raw: &str,
    current_vars: &HashMap<String, String>,
    target_env_example: &HashMap<String, String>,
) -> String {
    let mut out = raw.to_string();
    for (vk, vv) in current_vars {
        out = out
            .replace(&format!("${{{}}}", vk), vv)
            .replace(&format!("${}", vk), vv);
    }
    for (vk, vv) in target_env_example {
        out = out
            .replace(&format!("${{{}}}", vk), vv)
            .replace(&format!("${}", vk), vv);
    }
    out
}

pub fn compute_port_diff(
    old_ports: &HashMap<String, String>,
    new_raw_ports: &HashMap<String, String>,
    target_port_renames: &HashMap<String, String>,
    current_vars: &HashMap<String, String>,
    target_env_example: &HashMap<String, String>,
) -> PortDiff {
    // 1. Expand variable templates in manifest ports
    let mut resolved_new = HashMap::new();
    for (raw_p, raw_t) in new_raw_ports {
        let mut rp = expand_port_template(raw_p, current_vars, target_env_example);
        if rp.starts_with('$')
            && let Some(port_val) = current_vars
                .get("PORT")
                .or_else(|| target_env_example.get("PORT"))
            && !port_val.is_empty()
        {
            rp = port_val.clone();
        }
        let rt = expand_port_template(raw_t, current_vars, target_env_example);
        resolved_new.insert(rp, rt);
    }

    let mut kept = HashMap::new();
    let mut matched_old = HashSet::new();
    let mut matched_new = HashSet::new();

    // 2. Kept ports (present in both old and new)
    for (port, new_target) in &resolved_new {
        if let Some(old_target) = old_ports.get(port) {
            let effective = if !old_target.trim().is_empty() {
                old_target.clone()
            } else {
                new_target.clone()
            };
            kept.insert(port.clone(), effective);
            matched_old.insert(port.clone());
            matched_new.insert(port.clone());
        }
    }

    // 3. Explicit renames (`# @renamed-from OLD_PORT`)
    let mut renamed = Vec::new();
    let mut sorted_renames: Vec<(&String, &String)> = target_port_renames.iter().collect();
    sorted_renames.sort_by(|a, b| a.0.cmp(b.0));
    for (new_p, old_p) in sorted_renames {
        if !matched_old.contains(old_p)
            && !matched_new.contains(new_p)
            && let Some(old_target) = old_ports.get(old_p)
            && let Some(new_target) = resolved_new.get(new_p)
        {
            let carried = if !old_target.trim().is_empty() {
                old_target.clone()
            } else {
                new_target.clone()
            };
            renamed.push(PortRename {
                old_port: old_p.clone(),
                new_port: new_p.clone(),
                target: carried,
                explicit: true,
            });
            matched_old.insert(old_p.clone());
            matched_new.insert(new_p.clone());
        }
    }

    // 3b. Single-port fallback (1 -> 1 port change carries existing binding automatically)
    if old_ports.len() == 1
        && resolved_new.len() == 1
        && matched_old.is_empty()
        && matched_new.is_empty()
    {
        let (old_p, old_t) = old_ports.iter().next().unwrap();
        let (new_p, new_t) = resolved_new.iter().next().unwrap();
        if old_p != new_p {
            let carried = if !old_t.trim().is_empty() {
                old_t.clone()
            } else {
                new_t.clone()
            };
            renamed.push(PortRename {
                old_port: old_p.clone(),
                new_port: new_p.clone(),
                target: carried,
                explicit: true,
            });
            matched_old.insert(old_p.clone());
            matched_new.insert(new_p.clone());
        }
    }

    // 4. Remaining added and removed ports
    let mut added: Vec<PortChange> = resolved_new
        .iter()
        .filter(|(p, _)| !matched_new.contains(*p))
        .map(|(p, t)| PortChange {
            port: p.clone(),
            target: t.clone(),
        })
        .collect();
    added.sort_by(|a, b| a.port.cmp(&b.port));

    let mut removed: Vec<PortChange> = old_ports
        .iter()
        .filter(|(p, _)| !matched_old.contains(*p))
        .map(|(p, t)| PortChange {
            port: p.clone(),
            target: t.clone(),
        })
        .collect();
    removed.sort_by(|a, b| a.port.cmp(&b.port));

    // 5. Heuristic rename hint (non-explicit; interactive UI only) when exactly 1 removed + 1 added
    if removed.len() == 1 && added.len() == 1 {
        let rem = &removed[0];
        let add = &added[0];
        renamed.push(PortRename {
            old_port: rem.port.clone(),
            new_port: add.port.clone(),
            target: rem.target.clone(),
            explicit: false,
        });
    }
    renamed.sort_by(|a, b| a.new_port.cmp(&b.new_port));

    // 6. Auto-migrated ports map (kept + explicit renames + added; drops removed)
    let mut auto_migrated_ports = kept.clone();
    for r in &renamed {
        if r.explicit {
            auto_migrated_ports.insert(r.new_port.clone(), r.target.clone());
        }
    }
    for a in &added {
        auto_migrated_ports.insert(a.port.clone(), a.target.clone());
    }
    let auto_migrated = !auto_migrated_ports.is_empty() || !removed.is_empty();

    PortDiff {
        old_ports: old_ports.clone(),
        new_ports: new_raw_ports.clone(),
        auto_migrated,
        auto_migrated_ports,
        added,
        removed,
        renamed,
        kept,
    }
}

/// Compute preview diff between active variables, historical snapshot, and target manifest.
/// Pure calculation decoupled from network/downloading for unit testing.
#[allow(clippy::too_many_arguments)]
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
    compute_preview_diff_with_ports(
        instance_id,
        current_version,
        target_version,
        current_vars,
        historical_vars,
        &HashMap::new(),
        target_env_example,
        &HashMap::new(),
        target_template_vars,
        old_ports,
        new_raw_ports,
        &HashMap::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn compute_preview_diff_full(
    instance_id: &str,
    current_version: &str,
    target_version: &str,
    current_vars: &HashMap<String, String>,
    historical_vars: Option<&HashMap<String, String>>,
    current_env_example: &HashMap<String, String>,
    target_env_example: &HashMap<String, String>,
    target_renames: &HashMap<String, String>,
    target_template_vars: &HashSet<String>,
    old_ports: &HashMap<String, String>,
    new_raw_ports: &HashMap<String, String>,
) -> MigrationPreview {
    compute_preview_diff_with_ports(
        instance_id,
        current_version,
        target_version,
        current_vars,
        historical_vars,
        current_env_example,
        target_env_example,
        target_renames,
        target_template_vars,
        old_ports,
        new_raw_ports,
        &HashMap::new(),
    )
}

/// Full preview diff supporting explicit `# @renamed-from` directives for both env vars and ports,
/// heuristic rename hints, and `.env.example` default-value drift detection.
#[allow(clippy::too_many_arguments)]
pub fn compute_preview_diff_with_ports(
    instance_id: &str,
    current_version: &str,
    target_version: &str,
    current_vars: &HashMap<String, String>,
    historical_vars: Option<&HashMap<String, String>>,
    current_env_example: &HashMap<String, String>,
    target_env_example: &HashMap<String, String>,
    target_renames: &HashMap<String, String>,
    target_template_vars: &HashSet<String>,
    old_ports: &HashMap<String, String>,
    new_raw_ports: &HashMap<String, String>,
    target_port_renames: &HashMap<String, String>,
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

    // 0. Explicit `# @renamed-from OLD_KEY` directives
    let mut renames = Vec::new();
    let mut handled_new = HashSet::new();
    let mut handled_old = HashSet::new();
    let mut sorted_renames: Vec<(&String, &String)> = target_renames.iter().collect();
    sorted_renames.sort_by(|a, b| a.0.cmp(b.0));
    for (new_key, old_key) in sorted_renames {
        if !current_vars.contains_key(new_key)
            && current_vars.contains_key(old_key)
            && !target_all_keys.contains(old_key)
            && !handled_old.contains(old_key)
        {
            renames.push(VariableRename {
                old_key: old_key.clone(),
                new_key: new_key.clone(),
                current_value: current_vars.get(old_key).cloned(),
                explicit: true,
            });
            handled_new.insert(new_key.clone());
            handled_old.insert(old_key.clone());
        }
    }

    let mut variable_diffs = Vec::new();
    let mut default_changes = Vec::new();
    let mut unmatched_new = Vec::new();
    let mut unmatched_obsolete = Vec::new();

    // 1. Check for New, Modified, and Default-Value Drift variables
    for target_key in &target_all_keys {
        if handled_new.contains(target_key) {
            continue;
        }
        let default_val = target_env_example.get(target_key).cloned();
        let hist_val = historical_vars.and_then(|h| h.get(target_key).cloned());
        let is_required = target_template_vars.contains(target_key)
            || default_val.as_deref().map(|s| s.is_empty()).unwrap_or(true);

        if let Some(curr_val) = current_vars.get(target_key) {
            if let Some(ref h_val) = hist_val
                && h_val != curr_val
            {
                variable_diffs.push(VariableDiff {
                    key: target_key.clone(),
                    change_type: VariableChangeType::Modified,
                    current_value: Some(curr_val.clone()),
                    default_value: default_val.clone(),
                    historical_value: Some(h_val.clone()),
                    is_required,
                });
            }

            if let (Some(old_def), Some(new_def)) =
                (current_env_example.get(target_key), default_val.as_ref())
                && old_def != new_def
                && !new_def.is_empty()
            {
                default_changes.push(DefaultValueChange {
                    key: target_key.clone(),
                    old_default: old_def.clone(),
                    new_default: new_def.clone(),
                    current_value: Some(curr_val.clone()),
                    is_custom: curr_val != old_def,
                });
            }
        } else {
            unmatched_new.push(target_key.clone());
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
        if !target_all_keys.contains(curr_key) && !handled_old.contains(curr_key) {
            unmatched_obsolete.push(curr_key.clone());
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

    // 2b. Heuristic rename suggestions (non-explicit; interactive UI only)
    unmatched_new.sort();
    unmatched_obsolete.sort();
    renames.extend(suggest_heuristic_renames(
        &unmatched_new,
        &unmatched_obsolete,
        current_vars,
    ));

    // Sort deterministically
    variable_diffs.sort_by(|a, b| a.key.cmp(&b.key));
    renames.sort_by(|a, b| a.new_key.cmp(&b.new_key));
    default_changes.sort_by(|a, b| a.key.cmp(&b.key));

    // 3. Structured Port Diff (kept, added, removed, explicit/heuristic renames)
    let port_diff = compute_port_diff(
        old_ports,
        new_raw_ports,
        target_port_renames,
        current_vars,
        target_env_example,
    );

    MigrationPreview {
        instance_id: instance_id.to_string(),
        current_version: current_version.to_string(),
        target_version: target_version.to_string(),
        is_downgrade,
        has_history,
        variable_diffs,
        renames,
        default_changes,
        port_diff,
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
pub fn compute_migration_preview(
    instance_id: &str,
    target_version: &str,
) -> Result<MigrationPreview, String> {
    let registry = load_instance_registry();
    let entry = registry
        .get(instance_id)
        .or_else(|| registry.values().find(|e| e.name == instance_id))
        .ok_or_else(|| format!("Instance {} not found in registry", instance_id))?;

    let resolved_target_version =
        crate::system::container::resolve_instance_target_version(instance_id, target_version)?;
    let target_version = resolved_target_version.as_str();

    let current_version = entry.version.clone();
    let package = entry.package.clone();
    let old_ports = entry
        .sandbox
        .as_ref()
        .map(|s| s.ports.clone())
        .unwrap_or_default();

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

    // Current installed .env.example (for default-value drift detection)
    let current_env_example = parse_env_example_file(&inst_dir.join(".env.example"));

    // Extract target manifest and .env.example (with `# @renamed-from` directives for env & ports)
    // If target history exists, read from historical snapshot
    let (target_env_example, target_renames, target_template_vars, new_raw_ports, target_port_renames) =
        if history_dir.exists() {
            let (env_example, renames) =
                parse_env_example_with_renames(&history_dir.join(".env.example"));
            let (vars, ports) = extract_manifest_template_vars(&history_dir);
            let port_renames = extract_manifest_port_renames(&history_dir);
            (env_example, renames, vars, ports, port_renames)
        } else {
            // Fetch/unpack package to a temporary directory using bundler --no-build
            let temp_dir = std::env::temp_dir().join(format!(
                "aether_preview_{}_{}",
                instance_id,
                std::process::id()
            ));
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
                    "--instances-path",
                    &temp_dir.to_string_lossy(),
                    "--id",
                    "inspect",
                    "--name",
                    &entry.name,
                    "--no-build",
                ])
                .output();

            let inspect_dir = temp_dir.join("inspect");
            let (env_example, renames, vars, ports, port_renames) = if inspect_dir.exists() {
                let (env_ex, rn) =
                    parse_env_example_with_renames(&inspect_dir.join(".env.example"));
                let (v, p) = extract_manifest_template_vars(&inspect_dir);
                let pr = extract_manifest_port_renames(&inspect_dir);
                (env_ex, rn, v, p, pr)
            } else {
                (
                    HashMap::new(),
                    HashMap::new(),
                    HashSet::new(),
                    old_ports.clone(),
                    HashMap::new(),
                )
            };

            let _ = fs::remove_dir_all(&temp_dir);
            (env_example, renames, vars, ports, port_renames)
        };

    Ok(compute_preview_diff_with_ports(
        instance_id,
        &current_version,
        target_version,
        &current_vars,
        historical_vars.as_ref(),
        &current_env_example,
        &target_env_example,
        &target_renames,
        &target_template_vars,
        &old_ports,
        &new_raw_ports,
        &target_port_renames,
    ))
}

/// Reconcile variables with explicit removals, obsolete pruning, and `# @renamed-from` carry-over.
/// Returns Ok(merged_variables) or Err(missing_required_variables).
pub fn reconcile_variables_with_options(
    preview: &MigrationPreview,
    current_vars: &HashMap<String, String>,
    explicit_overrides: &HashMap<String, String>,
    remove_variables: &[String],
    prune_obsolete: bool,
) -> Result<HashMap<String, String>, Vec<String>> {
    let mut reconciled = current_vars.clone();
    let mut removed_set: HashSet<String> = remove_variables.iter().cloned().collect();
    let mut missing_keys = Vec::new();

    // 1. Apply explicit renames (annotated with `# @renamed-from`)
    for ren in &preview.renames {
        if ren.explicit {
            if let Some(val) = explicit_overrides.get(&ren.new_key) {
                reconciled.insert(ren.new_key.clone(), val.clone());
            } else if let Some(val) = ren
                .current_value
                .as_ref()
                .or_else(|| current_vars.get(&ren.old_key))
            {
                reconciled.insert(ren.new_key.clone(), val.clone());
            }
            reconciled.remove(&ren.old_key);
            removed_set.insert(ren.old_key.clone());
        }
    }

    // 2. Apply diff rules
    for diff in &preview.variable_diffs {
        match diff.change_type {
            VariableChangeType::New => {
                if let Some(val) = explicit_overrides.get(&diff.key) {
                    if !val.is_empty() || !diff.is_required {
                        reconciled.insert(diff.key.clone(), val.clone());
                    } else {
                        missing_keys.push(diff.key.clone());
                    }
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
                if let Some(val) = explicit_overrides.get(&diff.key) {
                    reconciled.insert(diff.key.clone(), val.clone());
                }
            }
            VariableChangeType::Obsolete => {
                let explicit_empty = explicit_overrides
                    .get(&diff.key)
                    .is_some_and(|v| v.is_empty());
                if prune_obsolete || removed_set.contains(&diff.key) || explicit_empty {
                    reconciled.remove(&diff.key);
                    removed_set.insert(diff.key.clone());
                }
            }
        }
    }

    // 3. Remove any explicitly requested keys
    for key in &removed_set {
        reconciled.remove(key);
    }

    // 4. Apply explicit overrides ONLY for keys not marked removed
    for (k, v) in explicit_overrides {
        if !removed_set.contains(k) {
            reconciled.insert(k.clone(), v.clone());
        }
    }

    if !missing_keys.is_empty() {
        missing_keys.sort();
        return Err(missing_keys);
    }

    Ok(reconciled)
}

/// Reconcile variables non-interactively (headless / CI/CD).
/// Returns Ok(merged_variables) or Err(missing_required_variables).
pub fn reconcile_variables_headless(
    preview: &MigrationPreview,
    current_vars: &HashMap<String, String>,
    explicit_overrides: &HashMap<String, String>,
) -> Result<HashMap<String, String>, Vec<String>> {
    reconcile_variables_with_options(preview, current_vars, explicit_overrides, &[], false)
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

        let new_diff = preview
            .variable_diffs
            .iter()
            .find(|d| d.key == "NEW_VAR")
            .unwrap();
        assert_eq!(new_diff.change_type, VariableChangeType::New);
        assert_eq!(new_diff.default_value.as_deref(), Some("def_val"));

        let obs_diff = preview
            .variable_diffs
            .iter()
            .find(|d| d.key == "OLD_TOKEN")
            .unwrap();
        assert_eq!(obs_diff.change_type, VariableChangeType::Obsolete);

        assert!(preview.port_diff.auto_migrated);
        assert_eq!(
            preview.port_diff.auto_migrated_ports.get("8080").unwrap(),
            "https://app.demo"
        );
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
        assert_eq!(
            preview.variable_diffs[0].change_type,
            VariableChangeType::Modified
        );
        assert_eq!(
            preview.variable_diffs[0].historical_value.as_deref(),
            Some("https://v1.example.com")
        );

        let _ = fs::remove_dir_all(&hist_dir);
    }

    #[test]
    fn test_explicit_rename_default_drift_and_pruning() {
        let dir = std::env::temp_dir().join(format!(
            "aether_env_rename_test_{}_{}",
            std::process::id(),
            crate::system::utils::generate_instance_id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let ex_path = dir.join(".env.example");
        fs::write(
            &ex_path,
            "# @renamed-from API_ENDPOINT\nSERVICE_API_URL=\nAPP_GREETING=hello-v2\nNEW_DEFAULT=99\n",
        )
        .unwrap();
        let (target_ex, target_renames) = parse_env_example_with_renames(&ex_path);
        assert_eq!(
            target_renames.get("SERVICE_API_URL").map(String::as_str),
            Some("API_ENDPOINT")
        );

        let current_ex = HashMap::from([
            ("APP_GREETING".to_string(), "hello-v1".to_string()),
            ("API_ENDPOINT".to_string(), "https://old.example".to_string()),
        ]);
        let current_vars = HashMap::from([
            ("APP_GREETING".to_string(), "custom-hi".to_string()),
            ("API_ENDPOINT".to_string(), "https://live.example".to_string()),
            ("OBSOLETE_A".to_string(), "drop-me".to_string()),
            ("OBSOLETE_B".to_string(), "drop-me-too".to_string()),
        ]);

        let preview = compute_preview_diff_full(
            "inst1",
            "1.0.0",
            "2.0.0",
            &current_vars,
            None,
            &current_ex,
            &target_ex,
            &target_renames,
            &HashSet::new(),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(preview.renames.len(), 1);
        assert!(preview.renames[0].explicit);
        assert_eq!(preview.renames[0].old_key, "API_ENDPOINT");
        assert_eq!(preview.renames[0].new_key, "SERVICE_API_URL");
        assert_eq!(preview.default_changes.len(), 1);
        assert_eq!(preview.default_changes[0].key, "APP_GREETING");
        assert!(preview.default_changes[0].is_custom);

        // Headless auto-applies explicit rename + prunes obsolete when requested
        let mut overrides = HashMap::new();
        overrides.insert("OBSOLETE_B".to_string(), String::new()); // empty override removes instead of re-inserting!
        let merged = reconcile_variables_with_options(
            &preview,
            &current_vars,
            &overrides,
            &["OBSOLETE_A".to_string()],
            false,
        )
        .unwrap();
        assert_eq!(
            merged.get("SERVICE_API_URL").map(String::as_str),
            Some("https://live.example")
        );
        assert!(!merged.contains_key("API_ENDPOINT"));
        assert!(!merged.contains_key("OBSOLETE_A"));
        assert!(!merged.contains_key("OBSOLETE_B"));
        assert_eq!(merged.get("NEW_DEFAULT").map(String::as_str), Some("99"));

        // prune_obsolete = true drops remaining obsolete keys
        let pruned =
            reconcile_variables_with_options(&preview, &current_vars, &HashMap::new(), &[], true)
                .unwrap();
        assert!(!pruned.contains_key("OBSOLETE_A"));
        assert!(!pruned.contains_key("OBSOLETE_B"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_heuristic_rename_not_auto_applied_and_secret_masking() {
        let current_vars = HashMap::from([
            ("API_ENDPOINT".to_string(), "https://live.example".to_string()),
        ]);
        let target_ex = HashMap::from([("SERVICE_API_URL".to_string(), String::new())]);
        let preview = compute_preview_diff(
            "inst1",
            "1.0.0",
            "2.0.0",
            &current_vars,
            None,
            &target_ex,
            &HashSet::new(),
            &HashMap::new(),
            &HashMap::new(),
        );
        assert_eq!(preview.renames.len(), 1);
        assert!(!preview.renames[0].explicit);
        // Headless MUST fail fast because rename is only heuristic
        assert!(reconcile_variables_headless(&preview, &current_vars, &HashMap::new()).is_err());

        assert!(is_secret_env_key("REQUIRED_SECRET"));
        assert!(is_secret_env_key("NEW_SIGNING_KEY"));
        assert!(!is_secret_env_key("APP_GREETING"));
        assert_eq!(mask_secret_value("REQUIRED_SECRET", "supersecret99"), "su••••99");
        assert_eq!(mask_secret_value("REQUIRED_SECRET", "abc"), "••••••");
        assert_eq!(mask_secret_value("APP_GREETING", "hello"), "hello");
    }

    #[test]
    fn test_multi_port_diff_add_remove_rename_and_heuristic() {
        let empty = HashMap::new();

        // 1. Add exposed port preserving existing domain
        let old = HashMap::from([("3002".to_string(), "app2.staging.ramp.global".to_string())]);
        let new_add = HashMap::from([("3002".to_string(), String::new()), ("3012".to_string(), String::new())]);
        let d_add = compute_port_diff(&old, &new_add, &empty, &empty, &empty);
        assert_eq!(d_add.kept.get("3002").map(String::as_str), Some("app2.staging.ramp.global"));
        assert_eq!(d_add.added, vec![PortChange { port: "3012".to_string(), target: String::new() }]);
        assert!(d_add.removed.is_empty());
        assert_eq!(d_add.auto_migrated_ports.get("3002").map(String::as_str), Some("app2.staging.ramp.global"));
        assert_eq!(d_add.auto_migrated_ports.get("3012").map(String::as_str), Some(""));

        // 2. Explicit multi-port rename + add unbound port
        let old2 = HashMap::from([
            ("3002".to_string(), "app2.staging.ramp.global".to_string()),
            ("3012".to_string(), "admin2.staging.ramp.global".to_string()),
        ]);
        let new_ren = HashMap::from([
            ("3002".to_string(), String::new()),
            ("3022".to_string(), String::new()),
            ("3032".to_string(), String::new()),
        ]);
        let renames = HashMap::from([("3022".to_string(), "3012".to_string())]);
        let d_ren = compute_port_diff(&old2, &new_ren, &renames, &empty, &empty);
        assert_eq!(d_ren.renamed.len(), 1);
        assert!(d_ren.renamed[0].explicit);
        assert_eq!(d_ren.renamed[0].old_port, "3012");
        assert_eq!(d_ren.renamed[0].new_port, "3022");
        assert_eq!(d_ren.renamed[0].target, "admin2.staging.ramp.global");
        assert_eq!(d_ren.added, vec![PortChange { port: "3032".to_string(), target: String::new() }]);
        assert!(d_ren.removed.is_empty());
        assert!(!d_ren.auto_migrated_ports.contains_key("3012"));
        assert_eq!(d_ren.auto_migrated_ports.get("3022").map(String::as_str), Some("admin2.staging.ramp.global"));

        // 3. Heuristic hint when 1 removed + 1 added without annotation
        let new_heur = HashMap::from([
            ("3002".to_string(), String::new()),
            ("3022".to_string(), String::new()),
        ]);
        let d_heur = compute_port_diff(&old2, &new_heur, &empty, &empty, &empty);
        assert_eq!(d_heur.renamed.len(), 1);
        assert!(!d_heur.renamed[0].explicit);
        assert_eq!(d_heur.removed.len(), 1);
        assert_eq!(d_heur.added.len(), 1);
        assert!(!d_heur.auto_migrated_ports.contains_key("3012"));
        assert_eq!(d_heur.auto_migrated_ports.get("3022").map(String::as_str), Some(""));

        // 4. Remove extra ports
        let old3 = HashMap::from([
            ("3002".to_string(), "app2.staging.ramp.global".to_string()),
            ("3022".to_string(), "admin2.staging.ramp.global".to_string()),
            ("3032".to_string(), "metrics2.staging.ramp.global".to_string()),
        ]);
        let new_rem = HashMap::from([("3002".to_string(), String::new())]);
        let d_rem = compute_port_diff(&old3, &new_rem, &empty, &empty, &empty);
        assert_eq!(d_rem.removed.len(), 2);
        assert_eq!(d_rem.auto_migrated_ports.len(), 1);
        assert_eq!(d_rem.auto_migrated_ports.get("3002").map(String::as_str), Some("app2.staging.ramp.global"));
    }
}
