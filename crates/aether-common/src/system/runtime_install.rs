use crate::system::tasks::TaskIsolation;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use webergency_stack_core::codec::{ConfigValue, ToJson};
#[cfg(any(target_os = "linux", test))]
use webergency_stack_core::security::crypto::sha512::Sha512;
use webergency_stack_core::sys::process::which_executable;

pub const PODMAN_CONTAINERS_CONF_PATH: &str = "/etc/containers/containers.conf";
#[cfg(target_os = "linux")]
const GVISOR_INSTALL_PATH: &str = "/usr/local/bin/runsc";
const GVISOR_EXTRA_PATHS: &[&str] = &["/usr/local/bin/runsc", "/usr/bin/runsc"];
const KRUN_EXTRA_PATHS: &[&str] = &[
    "/usr/bin/crun-krun",
    "/usr/local/bin/crun-krun",
    "/usr/bin/krun",
    "/usr/local/bin/krun",
];
const OCI_EXTRA_PATHS: &[&str] = &["/usr/bin/crun", "/usr/bin/runc", "/usr/local/bin/crun", "/usr/local/bin/runc"];

static INSTALL_LOCK: Mutex<()> = Mutex::new(());
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationRuntimeStatus {
    pub isolation: String,
    pub installed: bool,
    pub binary_path: Option<String>,
    pub registered_in_conf: bool,
    pub kvm_available: bool,
    pub auto_install_supported: bool,
    pub notes: Option<String>,
}

impl ToJson for IsolationRuntimeStatus {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("isolation".to_string(), self.isolation.to_json());
        map.insert("installed".to_string(), self.installed.to_json());
        map.insert("binaryPath".to_string(), self.binary_path.to_json());
        map.insert(
            "registeredInConf".to_string(),
            self.registered_in_conf.to_json(),
        );
        map.insert("kvmAvailable".to_string(), self.kvm_available.to_json());
        map.insert(
            "autoInstallSupported".to_string(),
            self.auto_install_supported.to_json(),
        );
        map.insert("notes".to_string(), self.notes.to_json());
        ConfigValue::Object(map)
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn locate_binary(names: &[&str], extra_paths: &[&str]) -> Option<String> {
    for name in names {
        if let Some(p) = which_executable(name) {
            return Some(p.to_string_lossy().to_string());
        }
    }
    for raw in extra_paths {
        let p = Path::new(raw);
        if is_executable_file(p) {
            return Some(raw.to_string());
        }
    }
    None
}

fn parse_section_header(trimmed: &str) -> Option<&str> {
    if !trimmed.starts_with('[') {
        return None;
    }
    let end = trimmed.find(']')?;
    let rest = trimmed[end + 1..].trim();
    if !rest.is_empty() && !rest.starts_with('#') {
        return None;
    }
    let section = trimmed[1..end].trim();
    if section.is_empty() {
        return None;
    }
    Some(section)
}

fn parse_assignment_parts(trimmed: &str) -> Option<(&str, &str)> {
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once('=')?;
    let key = lhs.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, rhs.trim()))
}

fn split_toml_key_path(raw_key: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for ch in raw_key.chars() {
        if in_double {
            if escape {
                cur.push(ch);
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '.' => {
                    parts.push(cur.trim().to_string());
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

fn unquote_toml_key(raw: &str) -> String {
    let parts = split_toml_key_path(raw);
    if parts.len() == 1 {
        parts[0].clone()
    } else {
        raw.trim().trim_matches('"').trim_matches('\'').to_string()
    }
}

fn is_engine_runtimes_dotted_key(section: &str, raw_key: &str, target_name: &str) -> bool {
    let parts = split_toml_key_path(raw_key);
    match section {
        "" => {
            parts.len() == 3
                && parts[0] == "engine"
                && parts[1] == "runtimes"
                && parts[2] == target_name
        }
        "engine" => parts.len() == 2 && parts[0] == "runtimes" && parts[1] == target_name,
        "engine.runtimes" => parts.len() == 1 && parts[0] == target_name,
        _ => false,
    }
}

fn is_engine_runtimes_inline_table_key(section: &str, raw_key: &str) -> bool {
    let parts = split_toml_key_path(raw_key);
    match section {
        "" => parts.len() == 2 && parts[0] == "engine" && parts[1] == "runtimes",
        "engine" => parts.len() == 1 && parts[0] == "runtimes",
        _ => false,
    }
}

/// Tracks bracket (`[`/`]`) and brace (`{`/`}`) nesting depth across lines, ignoring
/// characters inside quoted TOML strings and `#` comments.
fn update_toml_delim_depth(text: &str, bracket_depth: &mut i32, brace_depth: &mut i32) {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for ch in text.chars() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '#' => break,
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => *bracket_depth += 1,
                ']' => *bracket_depth -= 1,
                '{' => *brace_depth += 1,
                '}' => *brace_depth -= 1,
                _ => {}
            }
        }
    }
}

/// Finds the byte offset of the matching closing `}` for a `{` starting at byte 0 of `s`.
fn find_matching_brace(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    let mut in_comment = false;
    for (idx, ch) in s.char_indices() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '#' => in_comment = true,
                '"' => in_double = true,
                '\'' => in_single = true,
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(idx);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Splits top-level comma-separated entries inside a TOML inline table body (without outer `{}`),
/// respecting nested arrays, inline tables, strings, and comments.
fn split_inline_table_entries(body: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut bracket_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    let mut in_comment = false;

    for (idx, ch) in body.char_indices() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '#' => in_comment = true,
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => bracket_depth += 1,
                ']' => bracket_depth -= 1,
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                ',' if bracket_depth == 0 && brace_depth == 0 => {
                    let seg = body[start..idx].trim();
                    if !seg.is_empty() {
                        entries.push(seg);
                    }
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    let tail = body[start..].trim();
    if !tail.is_empty() {
        entries.push(tail);
    }
    entries
}

fn upsert_inline_runtimes_table(raw_table: &str, name: &str, binary_path: &str) -> String {
    let Some(close_idx) = find_matching_brace(raw_table) else {
        return raw_table.to_string();
    };
    let inner = &raw_table[1..close_idx];
    let after = &raw_table[close_idx + 1..];
    let replacement = format!("{} = [\"{}\"]", name, escape_toml_basic_string(binary_path));

    let mut out_entries = Vec::new();
    let mut replaced = false;
    for entry in split_inline_table_entries(inner) {
        if let Some((k, _)) = parse_assignment_parts(entry)
            && unquote_toml_key(k) == name
        {
            if !replaced {
                out_entries.push(replacement.clone());
                replaced = true;
            }
            continue;
        }
        out_entries.push(entry.to_string());
    }
    if !replaced {
        out_entries.push(replacement);
    }

    format!("{{ {} }}{}", out_entries.join(", "), after)
}

pub fn is_runtime_registered_in_conf(conf_path: &Path, name: &str) -> bool {
    let Ok(content) = fs::read_to_string(conf_path) else {
        return false;
    };
    is_runtime_registered_in_toml(&content, name)
}

fn is_runtime_registered_in_toml(content: &str, name: &str) -> bool {
    let lines: Vec<&str> = content.lines().collect();
    let mut section = String::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if let Some(sec) = parse_section_header(trimmed) {
            section = sec.to_string();
            idx += 1;
            continue;
        }
        if let Some((raw_key, rhs)) = parse_assignment_parts(trimmed) {
            if is_engine_runtimes_dotted_key(&section, raw_key, name) {
                return true;
            }
            if is_engine_runtimes_inline_table_key(&section, raw_key) && rhs.starts_with('{') {
                let mut combined = rhs.to_string();
                let mut bd = 0i32;
                let mut br = 0i32;
                update_toml_delim_depth(rhs, &mut bd, &mut br);
                while (bd > 0 || br > 0) && idx + 1 < lines.len() {
                    idx += 1;
                    combined.push('\n');
                    combined.push_str(lines[idx]);
                    update_toml_delim_depth(lines[idx], &mut bd, &mut br);
                }
                if let Some(close_idx) = find_matching_brace(&combined) {
                    for entry in split_inline_table_entries(&combined[1..close_idx]) {
                        if let Some((k, _)) = parse_assignment_parts(entry)
                            && unquote_toml_key(k) == name
                        {
                            return true;
                        }
                    }
                }
                idx += 1;
                continue;
            }
            // Skip any multi-line array/table continuation lines so we don't misparse them as assignments
            let mut bd = 0i32;
            let mut br = 0i32;
            update_toml_delim_depth(rhs, &mut bd, &mut br);
            while (bd > 0 || br > 0) && idx + 1 < lines.len() {
                idx += 1;
                update_toml_delim_depth(lines[idx], &mut bd, &mut br);
            }
        }
        idx += 1;
    }
    false
}

fn escape_toml_basic_string(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn upsert_podman_runtime_toml(existing: &str, name: &str, binary_path: &str) -> String {
    let entry_line = format!("{} = [\"{}\"]", name, escape_toml_basic_string(binary_path));
    let lines: Vec<&str> = existing.lines().collect();

    let mut out_lines: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut found_section = false;
    let mut updated_key = false;
    let mut updated_inline_table = false;
    let mut idx = 0usize;

    while idx < lines.len() {
        let raw_line = lines[idx];
        let trimmed = raw_line.trim();

        if let Some(sec) = parse_section_header(trimmed) {
            if section == "engine.runtimes" && !updated_key && !updated_inline_table {
                let mut trailing_blanks = 0usize;
                while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
                    out_lines.pop();
                    trailing_blanks += 1;
                }
                out_lines.push(entry_line.clone());
                for _ in 0..trailing_blanks {
                    out_lines.push(String::new());
                }
                updated_key = true;
            }
            section = sec.to_string();
            if section == "engine.runtimes" {
                found_section = true;
            }
            out_lines.push(raw_line.to_string());
            idx += 1;
            continue;
        }

        if let Some((raw_key, rhs)) = parse_assignment_parts(trimmed) {
            // Collect full multi-line value span if brackets/braces stay open
            let mut bd = 0i32;
            let mut br = 0i32;
            update_toml_delim_depth(rhs, &mut bd, &mut br);
            let mut end_idx = idx;
            while (bd > 0 || br > 0) && end_idx + 1 < lines.len() {
                end_idx += 1;
                update_toml_delim_depth(lines[end_idx], &mut bd, &mut br);
            }

            if is_engine_runtimes_inline_table_key(&section, raw_key) && rhs.starts_with('{') {
                let mut combined = rhs.to_string();
                for line in &lines[idx + 1..=end_idx] {
                    combined.push('\n');
                    combined.push_str(line);
                }
                let leading_ws: String = raw_line
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .collect();
                let new_table = upsert_inline_runtimes_table(&combined, name, binary_path);
                out_lines.push(format!("{}{} = {}", leading_ws, raw_key, new_table));
                updated_inline_table = true;
                updated_key = true;
                idx = end_idx + 1;
                continue;
            }

            if is_engine_runtimes_dotted_key(&section, raw_key, name) {
                if !updated_key {
                    let leading_ws: String = raw_line
                        .chars()
                        .take_while(|c| c.is_whitespace())
                        .collect();
                    let replacement = match section.as_str() {
                        "" => format!("{}engine.runtimes.{}", leading_ws, entry_line),
                        "engine" => format!("{}runtimes.{}", leading_ws, entry_line),
                        _ => format!("{}{}", leading_ws, entry_line),
                    };
                    out_lines.push(replacement);
                    updated_key = true;
                }
                // Drop entire multi-line span and any duplicates
                idx = end_idx + 1;
                continue;
            }

            for line in &lines[idx..=end_idx] {
                out_lines.push((*line).to_string());
            }
            idx = end_idx + 1;
            continue;
        }

        out_lines.push(raw_line.to_string());
        idx += 1;
    }

    if section == "engine.runtimes" && !updated_key && !updated_inline_table {
        let mut trailing_blanks = 0usize;
        while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.pop();
            trailing_blanks += 1;
        }
        out_lines.push(entry_line);
        for _ in 0..trailing_blanks {
            out_lines.push(String::new());
        }
    } else if !found_section && !updated_key && !updated_inline_table {
        if !out_lines.is_empty() && !out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.push(String::new());
        }
        out_lines.push("[engine.runtimes]".to_string());
        out_lines.push(entry_line);
    }

    let mut result = out_lines.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    result
}

fn validate_runtime_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "Invalid runtime name '{}': expected ASCII alphanumeric, '-', or '_'",
            name
        ));
    }
    Ok(())
}

fn validate_binary_path(binary_path: &str) -> Result<(), String> {
    if binary_path.trim().is_empty()
        || binary_path
            .bytes()
            .any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        return Err(format!("Invalid runtime binary path '{}'", binary_path));
    }
    Ok(())
}

fn atomic_write_file(path: &Path, content: &[u8], mode: Option<u32>) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create directory {:?}: {}", parent, e))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("runtime.tmp");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", file_name, std::process::id(), seq));

    let write_res = (|| -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create temp file {:?}: {}", tmp_path, e))?;
        f.write_all(content)
            .map_err(|e| format!("Failed to write temp file {:?}: {}", tmp_path, e))?;
        f.sync_all()
            .map_err(|e| format!("Failed to sync temp file {:?}: {}", tmp_path, e))?;
        drop(f);

        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))
                .map_err(|e| format!("Failed to set permissions on {:?}: {}", tmp_path, e))?;
        }
        #[cfg(not(unix))]
        let _ = mode;

        fs::rename(&tmp_path, path)
            .map_err(|e| format!("Failed to rename {:?} to {:?}: {}", tmp_path, path, e))?;

        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn register_podman_runtime_in_conf(
    conf_path: &Path,
    name: &str,
    binary_path: &str,
) -> Result<(), String> {
    validate_runtime_name(name)?;
    validate_binary_path(binary_path)?;

    let existing = match fs::read_to_string(conf_path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(format!("Failed to read {:?}: {}", conf_path, e));
        }
    };

    let updated = upsert_podman_runtime_toml(&existing, name, binary_path);
    if conf_path.exists() && updated == existing {
        return Ok(());
    }

    atomic_write_file(conf_path, updated.as_bytes(), Some(0o644))
}

fn register_krun_runtime_in_conf(conf_path: &Path, binary_path: &str) -> Result<(), String> {
    register_podman_runtime_in_conf(conf_path, "krun", binary_path)?;
    register_podman_runtime_in_conf(conf_path, "crun-krun", binary_path)
}

fn krun_status_notes(
    is_linux: bool,
    kvm_available: bool,
    installed: bool,
    registered: bool,
) -> String {
    if !is_linux {
        format!(
            "libkrun (crun-krun) auto-install is only supported on Linux (current OS: {})",
            std::env::consts::OS
        )
    } else if !kvm_available {
        "/dev/kvm is not available; libkrun requires KVM hardware virtualization. On stock Ubuntu 26.04 or non-KVM hosts, use 'gvisor' instead.".to_string()
    } else if installed && !registered {
        format!(
            "Binary found but 'krun' is not registered in {}. Run 'sudo aether runtime install krun' to register it (aether-daemon uses ProtectSystem=full).",
            PODMAN_CONTAINERS_CONF_PATH
        )
    } else if installed {
        "Ready".to_string()
    } else {
        "Not installed; note that stock Ubuntu 26.04 apt repositories do not ship crun-krun/libkrun and aether-daemon runs under ProtectSystem=full. Prefer 'gvisor' on stock Ubuntu/non-KVM hosts, or install crun-krun/libkrun manually (PPA/source) then run 'sudo aether runtime install krun'.".to_string()
    }
}

fn is_gvisor_sidecar_missing(binary_path: &str) -> bool {
    let p = Path::new(binary_path);
    if binary_path == "/usr/local/bin/runsc"
        && let Some(parent) = p.parent()
    {
        return !is_executable_file(&parent.join("gvisor-bin").join("gvisor_sentry"));
    }
    false
}

pub fn status_for_isolation(iso: TaskIsolation) -> IsolationRuntimeStatus {
    let kvm_available = Path::new("/dev/kvm").exists();
    let conf_path = Path::new(PODMAN_CONTAINERS_CONF_PATH);
    let is_linux = cfg!(target_os = "linux");

    match iso {
        TaskIsolation::Oci => {
            let binary_path = locate_binary(&["crun", "runc"], OCI_EXTRA_PATHS);
            IsolationRuntimeStatus {
                isolation: "oci".to_string(),
                installed: true,
                binary_path,
                registered_in_conf: true,
                kvm_available,
                auto_install_supported: false,
                notes: Some("Built-in default OCI container runtime".to_string()),
            }
        }
        TaskIsolation::Gvisor => {
            let binary_path = locate_binary(&["runsc"], GVISOR_EXTRA_PATHS);
            let missing_sidecar = binary_path
                .as_deref()
                .is_some_and(is_gvisor_sidecar_missing);
            let installed = binary_path.is_some() && !missing_sidecar;
            let registered = is_runtime_registered_in_conf(conf_path, "runsc");
            let arch_supported = matches!(std::env::consts::ARCH, "x86_64" | "aarch64");
            let auto_install_supported = is_linux && arch_supported;
            let notes = if !is_linux {
                Some(format!(
                    "gVisor (runsc) auto-install is only supported on Linux (current OS: {})",
                    std::env::consts::OS
                ))
            } else if !arch_supported {
                Some(format!(
                    "gVisor (runsc) auto-install is unsupported on architecture '{}'",
                    std::env::consts::ARCH
                ))
            } else if missing_sidecar {
                Some(
                    "gVisor sidecar 'gvisor-bin/gvisor_sentry' is missing next to /usr/local/bin/runsc; run 'aether runtime install gvisor' to reinstall"
                        .to_string(),
                )
            } else if installed && !registered {
                Some(format!(
                    "Binary found but 'runsc' is not registered in {}",
                    PODMAN_CONTAINERS_CONF_PATH
                ))
            } else if installed {
                Some("Ready".to_string())
            } else {
                Some("Not installed; run 'aether runtime install gvisor'".to_string())
            };
            IsolationRuntimeStatus {
                isolation: "gvisor".to_string(),
                installed,
                binary_path,
                registered_in_conf: registered,
                kvm_available,
                auto_install_supported,
                notes,
            }
        }
        TaskIsolation::Krun => {
            let binary_path = locate_binary(&["crun-krun", "krun"], KRUN_EXTRA_PATHS);
            let installed = binary_path.is_some();
            let registered = is_runtime_registered_in_conf(conf_path, "krun");
            let auto_install_supported = is_linux && kvm_available;
            let notes = Some(krun_status_notes(
                is_linux,
                kvm_available,
                installed,
                registered,
            ));
            IsolationRuntimeStatus {
                isolation: "krun".to_string(),
                installed,
                binary_path,
                registered_in_conf: registered,
                kvm_available,
                auto_install_supported,
                notes,
            }
        }
    }
}

pub fn get_isolation_runtime_statuses() -> Vec<IsolationRuntimeStatus> {
    vec![
        status_for_isolation(TaskIsolation::Oci),
        status_for_isolation(TaskIsolation::Gvisor),
        status_for_isolation(TaskIsolation::Krun),
    ]
}

#[cfg(any(target_os = "linux", test))]
fn parse_sha512_manifest(manifest: &str) -> Result<String, String> {
    let expected = manifest
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if expected.len() != 128 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid SHA-512 checksum file format (expected 128 hex characters)".to_string());
    }
    Ok(expected)
}

#[cfg(test)]
fn sha512_hex(data: &[u8]) -> String {
    let digest = Sha512::digest(data);
    let mut hex = String::with_capacity(128);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

#[cfg(any(target_os = "linux", test))]
fn sha512_file_hex(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut file = fs::File::open(path)
        .map_err(|e| format!("Failed to open {:?} for SHA-512 verification: {}", path, e))?;
    let mut hasher = Sha512::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed to read {:?} during SHA-512 verification: {}", path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(128);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    Ok(hex)
}

#[cfg(test)]
fn verify_sha512_manifest(data: &[u8], manifest: &str) -> Result<(), String> {
    let expected = parse_sha512_manifest(manifest)?;
    let actual = sha512_hex(data);
    if actual != expected {
        return Err(format!(
            "SHA-512 checksum mismatch for downloaded binary (expected {}, got {})",
            expected, actual
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn verify_sha512_file_manifest(path: &Path, manifest: &str) -> Result<(), String> {
    let expected = parse_sha512_manifest(manifest)?;
    let actual = sha512_file_hex(path)?;
    if actual != expected {
        return Err(format!(
            "SHA-512 checksum mismatch for downloaded binary (expected {}, got {})",
            expected, actual
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn atomic_copy_file(src: &Path, dst: &Path, mode: Option<u32>) -> Result<(), String> {
    let parent = match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create directory {:?}: {}", parent, e))?;

    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("runtime.tmp");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", file_name, std::process::id(), seq));

    let copy_res = (|| -> Result<(), String> {
        let mut reader = fs::File::open(src)
            .map_err(|e| format!("Failed to open source file {:?}: {}", src, e))?;
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create temp file {:?}: {}", tmp_path, e))?;
        std::io::copy(&mut reader, &mut writer)
            .map_err(|e| format!("Failed to copy {:?} to {:?}: {}", src, tmp_path, e))?;
        writer
            .sync_all()
            .map_err(|e| format!("Failed to sync temp file {:?}: {}", tmp_path, e))?;
        drop(writer);

        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))
                .map_err(|e| format!("Failed to set permissions on {:?}: {}", tmp_path, e))?;
        }
        #[cfg(not(unix))]
        let _ = mode;

        fs::rename(&tmp_path, dst)
            .map_err(|e| format!("Failed to rename {:?} to {:?}: {}", tmp_path, dst, e))?;

        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if copy_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    copy_res
}

#[cfg(any(target_os = "linux", test))]
fn build_curl_download_args(url: &str, dest: &Path) -> Vec<String> {
    vec![
        "-fsSL".to_string(),
        "--connect-timeout".to_string(),
        "15".to_string(),
        "--max-time".to_string(),
        "300".to_string(),
        "--max-filesize".to_string(),
        "268435456".to_string(),
        "--proto".to_string(),
        "=https".to_string(),
        "--tlsv1.2".to_string(),
        url.to_string(),
        "-o".to_string(),
        dest.to_string_lossy().to_string(),
    ]
}

#[cfg(target_os = "linux")]
struct TempFileGuard(PathBuf);
#[cfg(target_os = "linux")]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn download_with_curl(url: &str, dest: &Path) -> Result<(), String> {
    if which_executable("curl").is_none() {
        return Err("Cannot auto-install gVisor: 'curl' is not installed in PATH".to_string());
    }
    let mut cmd = Command::new("curl");
    cmd.args(build_curl_download_args(url, dest));
    let (exit_code, timed_out, _dur, _stdout, stderr, _trunc) =
        crate::system::tasks::run_command_with_timeout_and_capture(
            cmd,
            std::time::Duration::from_secs(315),
            64 * 1024,
            None,
            None,
            || {},
        )?;
    if timed_out {
        return Err(format!("Download timed out after 315s for {}", url));
    }
    if exit_code != 0 {
        return Err(format!(
            "Failed to download {}: {}",
            url,
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GvisorArchiveFormat {
    Zstd,
    Bzip2,
}

#[cfg(any(target_os = "linux", test))]
fn select_gvisor_archive_format(
    has_zstd: bool,
    has_bzip2: bool,
) -> Result<GvisorArchiveFormat, String> {
    if has_zstd {
        Ok(GvisorArchiveFormat::Zstd)
    } else if has_bzip2 {
        Ok(GvisorArchiveFormat::Bzip2)
    } else {
        Err("Cannot auto-install gVisor: neither 'zstd' nor 'bzip2' is installed in PATH (required to extract gvisor.tar.zstd or gvisor.tar.bz2)".to_string())
    }
}

#[cfg(any(target_os = "linux", test))]
fn gvisor_archive_urls(arch: &str, format: GvisorArchiveFormat) -> (String, String, &'static str) {
    let archive_name = match format {
        GvisorArchiveFormat::Zstd => "gvisor.tar.zstd",
        GvisorArchiveFormat::Bzip2 => "gvisor.tar.bz2",
    };
    let base_url = format!(
        "https://storage.googleapis.com/gvisor/releases/release/latest/{}",
        arch
    );
    (
        format!("{}/{}", base_url, archive_name),
        format!("{}/{}.sha512", base_url, archive_name),
        archive_name,
    )
}

#[cfg(any(target_os = "linux", test))]
fn build_tar_list_args(archive: &Path, format: GvisorArchiveFormat) -> Vec<String> {
    let mut args = Vec::new();
    match format {
        GvisorArchiveFormat::Zstd => args.push("--zstd".to_string()),
        GvisorArchiveFormat::Bzip2 => args.push("-j".to_string()),
    }
    args.extend(["-tf".to_string(), archive.to_string_lossy().to_string()]);
    args
}

#[cfg(any(target_os = "linux", test))]
fn build_tar_extract_all_args(
    archive: &Path,
    dest_dir: &Path,
    format: GvisorArchiveFormat,
) -> Vec<String> {
    let mut args = Vec::new();
    match format {
        GvisorArchiveFormat::Zstd => args.push("--zstd".to_string()),
        GvisorArchiveFormat::Bzip2 => args.push("-j".to_string()),
    }
    args.extend([
        "--no-same-owner".to_string(),
        "--no-same-permissions".to_string(),
        "-xf".to_string(),
        archive.to_string_lossy().to_string(),
        "-C".to_string(),
        dest_dir.to_string_lossy().to_string(),
    ]);
    args
}

#[cfg(any(target_os = "linux", test))]
fn validate_tar_member_name(entry: &str) -> Result<(), String> {
    if entry.is_empty() || entry.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(format!("Unsafe tar member path '{}'", entry));
    }
    let path = Path::new(entry);
    if path.is_absolute() {
        return Err(format!("Refusing absolute tar member path '{}'", entry));
    }
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(format!("Refusing traversal tar member path '{}'", entry));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_extracted_tree_inner(canon_root: &Path, dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("Failed reading extracted dir {:?}: {}", dir, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed reading dir entry: {}", e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed inspecting extracted entry {:?}: {}", path, e))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "Refusing symlink in extracted gVisor archive: {:?}",
                path
            ));
        }
        if !ft.is_file() && !ft.is_dir() {
            return Err(format!(
                "Refusing non-regular entry in extracted gVisor archive: {:?}",
                path
            ));
        }
        let canon = fs::canonicalize(&path)
            .map_err(|e| format!("Failed canonicalizing extracted entry {:?}: {}", path, e))?;
        if !canon.starts_with(canon_root) {
            return Err(format!(
                "Refusing extracted entry escaping temp dir: {:?}",
                path
            ));
        }
        if ft.is_dir() {
            validate_extracted_tree_inner(canon_root, &path)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_extracted_tree(root: &Path) -> Result<(), String> {
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("Failed canonicalizing extract root {:?}: {}", root, e))?;
    validate_extracted_tree_inner(&canon_root, &canon_root)
}

#[cfg(any(target_os = "linux", test))]
fn copy_dir_executable(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst)
        .map_err(|e| format!("Failed creating staging dir {:?}: {}", dst, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Failed setting mode 0755 on {:?}: {}", dst, e))?;
    }

    for entry in
        fs::read_dir(src).map_err(|e| format!("Failed reading {:?}: {}", src, e))?
    {
        let entry = entry.map_err(|e| format!("Failed reading dir entry: {}", e))?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("Failed inspecting {:?}: {}", src_path, e))?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlink {:?} in gvisor-bin", src_path));
        }
        if meta.is_dir() {
            copy_dir_executable(&src_path, &dst_path)?;
        } else if meta.is_file() {
            let mut reader = fs::File::open(&src_path)
                .map_err(|e| format!("Failed opening {:?}: {}", src_path, e))?;
            let mut writer = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst_path)
                .map_err(|e| format!("Failed creating {:?}: {}", dst_path, e))?;
            std::io::copy(&mut reader, &mut writer)
                .map_err(|e| format!("Failed copying {:?} -> {:?}: {}", src_path, dst_path, e))?;
            writer
                .sync_all()
                .map_err(|e| format!("Failed syncing {:?}: {}", dst_path, e))?;
            drop(writer);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("Failed setting mode 0755 on {:?}: {}", dst_path, e))?;
            }
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn atomic_replace_dir_executable(src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
    let parent = dst_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed creating parent dir {:?}: {}", parent, e))?;

    let dir_name = dst_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("gvisor-bin");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let new_dir = parent.join(format!(".{}.new.{}.{}", dir_name, std::process::id(), seq));
    let old_dir = parent.join(format!(".{}.old.{}.{}", dir_name, std::process::id(), seq));

    if new_dir.exists() {
        let _ = fs::remove_dir_all(&new_dir);
    }
    if old_dir.exists() {
        let _ = fs::remove_dir_all(&old_dir);
    }

    if let Err(err) = copy_dir_executable(src_dir, &new_dir) {
        let _ = fs::remove_dir_all(&new_dir);
        return Err(err);
    }

    let had_existing = dst_dir.exists();
    if had_existing
        && let Err(e) = fs::rename(dst_dir, &old_dir)
    {
        let _ = fs::remove_dir_all(&new_dir);
        return Err(format!(
            "Failed moving previous {:?} aside: {}",
            dst_dir, e
        ));
    }

    if let Err(e) = fs::rename(&new_dir, dst_dir) {
        if had_existing {
            let _ = fs::rename(&old_dir, dst_dir);
        }
        let _ = fs::remove_dir_all(&new_dir);
        return Err(format!(
            "Failed swapping {:?} into {:?}: {}",
            new_dir, dst_dir, e
        ));
    }

    if had_existing {
        let _ = fs::remove_dir_all(&old_dir);
    }

    #[cfg(unix)]
    if let Ok(d) = fs::File::open(parent) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn install_gvisor_from_extracted(extract_dir: &Path, install_dir: &Path) -> Result<PathBuf, String> {
    let runsc_src = extract_dir.join("runsc");
    if !runsc_src.is_file() {
        return Err("Extracted gVisor archive does not contain 'runsc'".to_string());
    }
    let runsc_dst = install_dir.join("runsc");
    atomic_copy_file(&runsc_src, &runsc_dst, Some(0o755))?;

    let shim_src = extract_dir.join("containerd-shim-runsc-v1");
    if shim_src.is_file() {
        atomic_copy_file(
            &shim_src,
            &install_dir.join("containerd-shim-runsc-v1"),
            Some(0o755),
        )?;
    }

    let sidecar_src = extract_dir.join("gvisor-bin");
    if sidecar_src.is_dir() {
        atomic_replace_dir_executable(&sidecar_src, &install_dir.join("gvisor-bin"))?;
    }

    Ok(runsc_dst)
}

#[cfg(target_os = "linux")]
struct TempDirGuard(PathBuf);
#[cfg(target_os = "linux")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn extract_gvisor_archive_safe(
    archive_path: &Path,
    dest_dir: &Path,
    format: GvisorArchiveFormat,
) -> Result<(), String> {
    if which_executable("tar").is_none() {
        return Err("Cannot auto-install gVisor: 'tar' is not installed in PATH".to_string());
    }

    // Validate archive entries before extracting anything
    let mut list_cmd = Command::new("tar");
    list_cmd.args(build_tar_list_args(archive_path, format));
    let (list_exit, list_timed_out, _dur, list_stdout, list_stderr, _trunc) =
        crate::system::tasks::run_command_with_timeout_and_capture(
            list_cmd,
            std::time::Duration::from_secs(60),
            256 * 1024,
            None,
            None,
            || {},
        )?;
    if list_timed_out {
        return Err("Timed out after 60s listing gVisor archive entries".to_string());
    }
    if list_exit != 0 {
        return Err(format!(
            "Failed to list gVisor archive entries: {}",
            list_stderr.trim()
        ));
    }
    for line in list_stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            validate_tar_member_name(trimmed)?;
        }
    }

    // Extract full archive into isolated temp dir
    let mut extract_cmd = Command::new("tar");
    extract_cmd.args(build_tar_extract_all_args(archive_path, dest_dir, format));
    let (exit_code, timed_out, _dur, _stdout, stderr, _trunc) =
        crate::system::tasks::run_command_with_timeout_and_capture(
            extract_cmd,
            std::time::Duration::from_secs(120),
            128 * 1024,
            None,
            None,
            || {},
        )?;
    if timed_out {
        return Err("Timed out after 120s extracting gVisor archive".to_string());
    }
    if exit_code != 0 {
        return Err(format!(
            "Failed to extract gVisor archive: {}",
            stderr.trim()
        ));
    }

    // Reject symlinks/devices/escaping paths before copying anything into /usr/local/bin
    validate_extracted_tree(dest_dir)
}

#[cfg(target_os = "linux")]
fn install_gvisor_linux() -> Result<IsolationRuntimeStatus, String> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => {
            return Err(format!(
                "gVisor (runsc) auto-install is not supported on architecture '{}' (expected x86_64 or aarch64)",
                other
            ));
        }
    };
    let format = select_gvisor_archive_format(
        which_executable("zstd").is_some(),
        which_executable("bzip2").is_some(),
    )?;
    let (archive_url, sha_url, archive_name) = gvisor_archive_urls(arch, format);

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_archive = std::env::temp_dir().join(format!(
        "aether-{}-{}-{}",
        std::process::id(),
        seq,
        archive_name
    ));
    let tmp_sha = std::env::temp_dir().join(format!(
        "aether-{}-{}-{}.sha512",
        std::process::id(),
        seq,
        archive_name
    ));
    let extract_dir = std::env::temp_dir().join(format!(
        "aether-gvisor-extract-{}-{}",
        std::process::id(),
        seq
    ));
    let _archive_guard = TempFileGuard(tmp_archive.clone());
    let _sha_guard = TempFileGuard(tmp_sha.clone());
    let _dir_guard = TempDirGuard(extract_dir.clone());

    fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("Failed to create temp extract dir {:?}: {}", extract_dir, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&extract_dir, fs::Permissions::from_mode(0o700));
    }

    download_with_curl(&archive_url, &tmp_archive)?;
    download_with_curl(&sha_url, &tmp_sha)?;

    let sha_text = fs::read_to_string(&tmp_sha)
        .map_err(|e| format!("Failed to read downloaded {}.sha512: {}", archive_name, e))?;

    verify_sha512_file_manifest(&tmp_archive, &sha_text)?;

    extract_gvisor_archive_safe(&tmp_archive, &extract_dir, format)?;
    let install_dir = Path::new(GVISOR_INSTALL_PATH)
        .parent()
        .unwrap_or_else(|| Path::new("/usr/local/bin"));
    let installed_runsc = install_gvisor_from_extracted(&extract_dir, install_dir)?;
    register_podman_runtime_in_conf(
        Path::new(PODMAN_CONTAINERS_CONF_PATH),
        "runsc",
        &installed_runsc.to_string_lossy(),
    )?;
    Ok(status_for_isolation(TaskIsolation::Gvisor))
}

#[cfg(target_os = "linux")]
fn run_apt_get(args: &[&str], timeout_secs: u64) -> Result<(), String> {
    let mut cmd = Command::new("apt-get");
    cmd.env("DEBIAN_FRONTEND", "noninteractive").args(args);
    let (exit_code, timed_out, _dur, _stdout, stderr, _trunc) =
        crate::system::tasks::run_command_with_timeout_and_capture(
            cmd,
            std::time::Duration::from_secs(timeout_secs),
            128 * 1024,
            None,
            None,
            || {},
        )?;
    if timed_out {
        return Err(format!(
            "apt-get {} timed out after {}s",
            args.join(" "),
            timeout_secs
        ));
    }
    if exit_code != 0 {
        return Err(stderr.trim().to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_krun_linux() -> Result<IsolationRuntimeStatus, String> {
    if !Path::new("/dev/kvm").exists() {
        return Err(
            "Cannot install libkrun (crun-krun): /dev/kvm is missing. Enable KVM hardware virtualization (or nested virt) first, or use 'gvisor' instead."
                .to_string(),
        );
    }

    if which_executable("dnf").is_some() {
        let out = Command::new("dnf")
            .args(["install", "-y", "crun-krun", "libkrun"])
            .output()
            .map_err(|e| format!("Failed to invoke dnf: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "dnf failed to install crun-krun/libkrun: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    } else if which_executable("apt-get").is_some() {
        if let Err(err) = run_apt_get(&["update"], 120) {
            return Err(format!(
                "apt-get update failed (note: aether-daemon runs under ProtectSystem=full so /usr and /var/lib/dpkg are read-only; run 'sudo aether runtime install krun' from a root shell): {}",
                err
            ));
        }
        if let Err(install_err) = run_apt_get(&["install", "-y", "crun-krun", "libkrun1"], 300) {
            if let Err(_fallback_err) = run_apt_get(&["install", "-y", "crun-krun", "libkrun"], 300)
            {
                return Err(format!(
                    "apt-get could not install crun-krun/libkrun ({}). On stock Ubuntu 26.04, crun-krun and libkrun are not in default apt repositories, and aether-daemon runs under ProtectSystem=full. Recommend using 'gvisor' on stock Ubuntu/non-KVM hosts, or install crun-krun/libkrun manually from a PPA/source and then run 'sudo aether runtime install krun'.",
                    install_err
                ));
            }
        }
    } else if which_executable("pacman").is_some() {
        let out = Command::new("pacman")
            .args(["-S", "--noconfirm", "crun-krun", "libkrun"])
            .output()
            .map_err(|e| format!("Failed to invoke pacman: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "pacman failed to install crun-krun/libkrun: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    } else {
        return Err(
            "Cannot auto-install crun-krun/libkrun: no supported package manager found (expected dnf, apt-get, or pacman)."
                .to_string(),
        );
    }

    let binary_path = locate_binary(&["crun-krun", "krun"], KRUN_EXTRA_PATHS).ok_or_else(|| {
        "Installed packages but could not locate 'crun-krun' or 'krun' binary on disk".to_string()
    })?;
    register_krun_runtime_in_conf(Path::new(PODMAN_CONTAINERS_CONF_PATH), &binary_path)?;
    Ok(status_for_isolation(TaskIsolation::Krun))
}

pub fn install_isolation_runtime(iso: TaskIsolation) -> Result<IsolationRuntimeStatus, String> {
    let _guard = INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match iso {
        TaskIsolation::Oci => Ok(status_for_isolation(TaskIsolation::Oci)),
        TaskIsolation::Gvisor => {
            #[cfg(target_os = "linux")]
            {
                install_gvisor_linux()
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(format!(
                    "Auto-install for gVisor (runsc) is only supported on Linux (current OS: {})",
                    std::env::consts::OS
                ))
            }
        }
        TaskIsolation::Krun => {
            #[cfg(target_os = "linux")]
            {
                install_krun_linux()
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(format!(
                    "Auto-install for libkrun (crun-krun) is only supported on Linux (current OS: {})",
                    std::env::consts::OS
                ))
            }
        }
    }
}

fn ensure_isolation_ready_with_status(
    iso: TaskIsolation,
    status: &IsolationRuntimeStatus,
    conf_path: &Path,
    auto_install: bool,
) -> Result<(), String> {
    if iso == TaskIsolation::Oci {
        return Ok(());
    }

    if status.installed && status.registered_in_conf {
        return Ok(());
    }

    if !auto_install {
        return if status.installed && !status.registered_in_conf {
            Err(format!(
                "Requested isolation '{}' is installed but not registered in {} and auto_install_isolation is disabled. Run 'aether runtime install {}' to register it.",
                iso.as_str(),
                conf_path.display(),
                iso.as_str()
            ))
        } else {
            Err(format!(
                "Requested isolation '{}' is not installed and auto_install_isolation is disabled. Run 'aether runtime install {}' to install it.",
                iso.as_str(),
                iso.as_str()
            ))
        };
    }

    if status.installed && !status.registered_in_conf {
        let bin = status.binary_path.as_deref().ok_or_else(|| {
            format!(
                "Isolation '{}' reported installed without a binary path",
                iso.as_str()
            )
        })?;
        match iso {
            TaskIsolation::Gvisor => {
                register_podman_runtime_in_conf(conf_path, "runsc", bin)?;
            }
            TaskIsolation::Krun => {
                register_krun_runtime_in_conf(conf_path, bin)?;
            }
            TaskIsolation::Oci => unreachable!(),
        }
        return Ok(());
    }

    install_isolation_runtime(iso)?;
    Ok(())
}

pub fn ensure_isolation_ready(iso: TaskIsolation, auto_install: bool) -> Result<(), String> {
    if iso == TaskIsolation::Oci {
        return Ok(());
    }

    let status = status_for_isolation(iso);
    ensure_isolation_ready_with_status(
        iso,
        &status,
        Path::new(PODMAN_CONTAINERS_CONF_PATH),
        auto_install,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_conf_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aether-runtime-install-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir.join("containers/containers.conf")
    }

    #[test]
    fn register_podman_runtime_empty_file() {
        let conf = temp_conf_path("empty");
        register_podman_runtime_in_conf(&conf, "runsc", "/usr/local/bin/runsc").unwrap();
        let content = fs::read_to_string(&conf).unwrap();
        assert_eq!(
            content,
            "[engine.runtimes]\nrunsc = [\"/usr/local/bin/runsc\"]\n"
        );
        assert!(is_runtime_registered_in_conf(&conf, "runsc"));
        assert!(!is_runtime_registered_in_conf(&conf, "crun-krun"));
        let _ = fs::remove_dir_all(conf.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn register_podman_runtime_missing_section_preserves_existing() {
        let conf = temp_conf_path("missing-section");
        fs::create_dir_all(conf.parent().unwrap()).unwrap();
        let initial = "[containers]\nnetns = \"private\"\n\n[engine]\ncgroup_manager = \"systemd\"\n";
        fs::write(&conf, initial).unwrap();

        register_podman_runtime_in_conf(&conf, "runsc", "/usr/local/bin/runsc").unwrap();
        let content = fs::read_to_string(&conf).unwrap();
        assert!(content.contains("[containers]\nnetns = \"private\""));
        assert!(content.contains("[engine]\ncgroup_manager = \"systemd\""));
        assert!(content.contains("[engine.runtimes]\nrunsc = [\"/usr/local/bin/runsc\"]\n"));
        assert!(is_runtime_registered_in_conf(&conf, "runsc"));
        let _ = fs::remove_dir_all(conf.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn register_podman_runtime_existing_section_with_other_runtimes() {
        let conf = temp_conf_path("existing-section");
        fs::create_dir_all(conf.parent().unwrap()).unwrap();
        let initial = "\
[containers]
log_driver = \"journald\"

[engine.runtimes]
crun = [\"/usr/bin/crun\"]

[network]
network_backend = \"netavark\"
";
        fs::write(&conf, initial).unwrap();

        register_podman_runtime_in_conf(&conf, "crun-krun", "/usr/bin/crun-krun").unwrap();
        let content = fs::read_to_string(&conf).unwrap();
        assert!(content.contains("crun = [\"/usr/bin/crun\"]"));
        assert!(content.contains("crun-krun = [\"/usr/bin/crun-krun\"]"));
        assert!(content.contains("[network]\nnetwork_backend = \"netavark\""));
        assert_eq!(content.matches("[engine.runtimes]").count(), 1);
        assert!(is_runtime_registered_in_conf(&conf, "crun"));
        assert!(is_runtime_registered_in_conf(&conf, "crun-krun"));
        // Make sure crun-krun was placed before [network]
        let rt_pos = content.find("crun-krun =").unwrap();
        let net_pos = content.find("[network]").unwrap();
        assert!(rt_pos < net_pos);
        let _ = fs::remove_dir_all(conf.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn register_podman_runtime_idempotent_and_updates_path() {
        let conf = temp_conf_path("idempotent");
        register_podman_runtime_in_conf(&conf, "runsc", "/usr/local/bin/runsc").unwrap();
        let first = fs::read_to_string(&conf).unwrap();

        // Re-run with same path is byte-for-byte identical
        register_podman_runtime_in_conf(&conf, "runsc", "/usr/local/bin/runsc").unwrap();
        let second = fs::read_to_string(&conf).unwrap();
        assert_eq!(first, second);

        // Updating path replaces existing entry without duplicating
        register_podman_runtime_in_conf(&conf, "runsc", "/opt/gvisor/runsc").unwrap();
        let third = fs::read_to_string(&conf).unwrap();
        assert_eq!(third.matches("runsc =").count(), 1);
        assert!(third.contains("runsc = [\"/opt/gvisor/runsc\"]"));
        assert!(!third.contains("/usr/local/bin/runsc"));

        // Duplicate entries already in file are collapsed to one
        let dup_toml = "[engine.runtimes]\nrunsc = [\"/a\"]\nrunsc = [\"/b\"]\n";
        let deduped = upsert_podman_runtime_toml(dup_toml, "runsc", "/c");
        assert_eq!(deduped.matches("runsc =").count(), 1);
        assert!(deduped.contains("runsc = [\"/c\"]"));

        // Invalid name / path rejected
        assert!(register_podman_runtime_in_conf(&conf, "bad name", "/bin/x").is_err());
        assert!(register_podman_runtime_in_conf(&conf, "ok", "/bin/x\ninjected=1").is_err());

        let _ = fs::remove_dir_all(conf.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn register_krun_runtime_registers_both_krun_and_crun_krun() {
        let conf = temp_conf_path("krun-both");
        register_krun_runtime_in_conf(&conf, "/usr/bin/crun-krun").unwrap();
        let content = fs::read_to_string(&conf).unwrap();
        assert!(content.contains("krun = [\"/usr/bin/crun-krun\"]"));
        assert!(content.contains("crun-krun = [\"/usr/bin/crun-krun\"]"));
        assert!(is_runtime_registered_in_conf(&conf, "krun"));
        assert!(is_runtime_registered_in_conf(&conf, "crun-krun"));
        assert_eq!(content.matches("[engine.runtimes]").count(), 1);

        // Idempotent re-run
        register_krun_runtime_in_conf(&conf, "/usr/bin/crun-krun").unwrap();
        let content2 = fs::read_to_string(&conf).unwrap();
        assert_eq!(content, content2);
        let _ = fs::remove_dir_all(conf.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn isolation_runtime_status_serializes_camel_case_json() {
        let statuses = get_isolation_runtime_statuses();
        assert_eq!(statuses.len(), 3);
        assert_eq!(statuses[0].isolation, "oci");
        assert_eq!(statuses[1].isolation, "gvisor");
        assert_eq!(statuses[2].isolation, "krun");

        let sample = IsolationRuntimeStatus {
            isolation: "gvisor".to_string(),
            installed: true,
            binary_path: Some("/usr/local/bin/runsc".to_string()),
            registered_in_conf: false,
            kvm_available: true,
            auto_install_supported: true,
            notes: Some("Ready to register".to_string()),
        };
        let json = sample.to_json();
        assert_eq!(json.get("isolation").and_then(|v| v.as_str()), Some("gvisor"));
        assert_eq!(json.get("installed").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            json.get("binaryPath").and_then(|v| v.as_str()),
            Some("/usr/local/bin/runsc")
        );
        assert_eq!(
            json.get("registeredInConf").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(
            json.get("kvmAvailable").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            json.get("autoInstallSupported").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            json.get("notes").and_then(|v| v.as_str()),
            Some("Ready to register")
        );
        assert!(json.get("binary_path").is_none());
        assert!(json.get("registered_in_conf").is_none());
    }

    #[test]
    fn verify_sha512_manifest_checks_digest() {
        let data = b"aether-test-payload";
        let good_hex = sha512_hex(data);
        let manifest = format!("{}  runsc\n", good_hex);
        assert!(verify_sha512_manifest(data, &manifest).is_ok());

        let bad_manifest = format!("{}  runsc\n", "0".repeat(128));
        assert!(verify_sha512_manifest(data, &bad_manifest).is_err());
        assert!(verify_sha512_manifest(data, "not-a-hash  runsc\n").is_err());
    }

    #[test]
    fn ensure_isolation_ready_handles_oci_and_disabled_auto_install() {
        assert!(ensure_isolation_ready(TaskIsolation::Oci, false).is_ok());
        assert!(ensure_isolation_ready(TaskIsolation::Oci, true).is_ok());

        let gvisor_status = status_for_isolation(TaskIsolation::Gvisor);
        if !gvisor_status.installed {
            let err = ensure_isolation_ready(TaskIsolation::Gvisor, false).unwrap_err();
            assert!(err.contains("aether runtime install gvisor"));
            #[cfg(not(target_os = "linux"))]
            {
                let install_err = install_isolation_runtime(TaskIsolation::Gvisor).unwrap_err();
                assert!(install_err.contains("Linux"));
            }
        }

        let krun_status = status_for_isolation(TaskIsolation::Krun);
        if !krun_status.installed {
            let err = ensure_isolation_ready(TaskIsolation::Krun, false).unwrap_err();
            assert!(err.contains("aether runtime install krun"));
            #[cfg(not(target_os = "linux"))]
            {
                let install_err = install_isolation_runtime(TaskIsolation::Krun).unwrap_err();
                assert!(install_err.contains("Linux"));
            }
        }
    }

    #[test]
    fn upsert_handles_multiline_arrays_dotted_keys_and_inline_tables() {
        // 1. Multi-line array inside [engine.runtimes] leaves no orphaned lines
        let multiline = "\
[engine.runtimes]
crun = [\"/usr/bin/crun\"]
runsc = [
    \"/old/runsc\",
    \"--debug\", # bracket ] inside comment
]
[network]
network_backend = \"netavark\"
";
        let updated = upsert_podman_runtime_toml(multiline, "runsc", "/usr/local/bin/runsc");
        assert!(updated.contains("runsc = [\"/usr/local/bin/runsc\"]"));
        assert!(!updated.contains("/old/runsc"));
        assert!(!updated.contains("--debug"));
        assert!(!updated.lines().any(|l| l.trim() == "]"));
        assert!(updated.contains("crun = [\"/usr/bin/crun\"]"));
        assert!(updated.contains("[network]\nnetwork_backend = \"netavark\""));
        assert!(is_runtime_registered_in_toml(&updated, "runsc"));

        // 2. Top-level dotted key (multi-line) replaced cleanly without duplicating [engine.runtimes]
        let dotted_top = "\
engine.runtimes.runsc = [
    \"/old/runsc\",
]
";
        let updated_top = upsert_podman_runtime_toml(dotted_top, "runsc", "/new/runsc");
        assert!(updated_top.contains("engine.runtimes.runsc = [\"/new/runsc\"]"));
        assert!(!updated_top.contains("/old/runsc"));
        assert!(!updated_top.contains("[engine.runtimes]"));
        assert!(is_runtime_registered_in_toml(&updated_top, "runsc"));

        // 3. Dotted key inside [engine] section
        let dotted_engine = "\
[engine]
cgroup_manager = \"systemd\"
runtimes.runsc = [\"/old/runsc\"]
";
        let updated_eng = upsert_podman_runtime_toml(dotted_engine, "runsc", "/new/runsc");
        assert!(updated_eng.contains("runtimes.runsc = [\"/new/runsc\"]"));
        assert!(!updated_eng.contains("/old/runsc"));
        assert!(!updated_eng.contains("[engine.runtimes]"));
        assert!(is_runtime_registered_in_toml(&updated_eng, "runsc"));

        // 4. Inline table under [engine]: update existing and insert new without reopening table
        let inline_eng = "\
[engine]
runtimes = { crun = [\"/usr/bin/crun\"], runsc = [\"/old/runsc\"] }
";
        let updated_inline = upsert_podman_runtime_toml(inline_eng, "runsc", "/opt/runsc");
        assert!(updated_inline.contains("runtimes = { crun = [\"/usr/bin/crun\"], runsc = [\"/opt/runsc\"] }"));
        assert!(!updated_inline.contains("[engine.runtimes]"));
        assert!(is_runtime_registered_in_toml(&updated_inline, "runsc"));
        assert!(is_runtime_registered_in_toml(&updated_inline, "crun"));

        let inserted_inline = upsert_podman_runtime_toml(inline_eng, "krun", "/usr/bin/crun-krun");
        assert!(inserted_inline.contains("krun = [\"/usr/bin/crun-krun\"]"));
        assert!(!inserted_inline.contains("[engine.runtimes]"));
        assert!(is_runtime_registered_in_toml(&inserted_inline, "krun"));

        // 5. Top-level multi-line inline table
        let inline_top = "\
engine.runtimes = {
    crun = [\"/usr/bin/crun\"],
}
";
        let updated_inline_top = upsert_podman_runtime_toml(inline_top, "runsc", "/usr/local/bin/runsc");
        assert!(updated_inline_top.contains("engine.runtimes = { crun = [\"/usr/bin/crun\"], runsc = [\"/usr/local/bin/runsc\"] }"));
        assert!(!updated_inline_top.contains("[engine.runtimes]"));
        assert!(is_runtime_registered_in_toml(&updated_inline_top, "runsc"));
    }

    #[test]
    fn ensure_isolation_ready_auto_install_false_does_not_mutate_conf() {
        let conf = temp_conf_path("no-mutate");
        let status = IsolationRuntimeStatus {
            isolation: "gvisor".to_string(),
            installed: true,
            binary_path: Some("/usr/local/bin/runsc".to_string()),
            registered_in_conf: false,
            kvm_available: false,
            auto_install_supported: true,
            notes: None,
        };
        let err = ensure_isolation_ready_with_status(
            TaskIsolation::Gvisor,
            &status,
            &conf,
            false,
        )
        .unwrap_err();
        assert!(err.contains("aether runtime install gvisor"));
        assert!(!conf.exists(), "auto_install=false must not create or mutate containers.conf");

        // When auto_install=true, registration succeeds
        ensure_isolation_ready_with_status(TaskIsolation::Gvisor, &status, &conf, true).unwrap();
        assert!(is_runtime_registered_in_conf(&conf, "runsc"));
        let _ = fs::remove_dir_all(conf.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn verify_sha512_file_streams_multiple_chunks_and_curl_flags_hardened() {
        let dir = std::env::temp_dir().join(format!(
            "aether-runtime-sha-stream-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin_path = dir.join("runsc.bin");
        // 150 KiB spans multiple 64 KiB read chunks
        let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&bin_path, &payload).unwrap();

        let good_manifest = format!("{}  runsc\n", sha512_hex(&payload));
        assert!(verify_sha512_file_manifest(&bin_path, &good_manifest).is_ok());
        let bad_manifest = format!("{}  runsc\n", "a".repeat(128));
        assert!(verify_sha512_file_manifest(&bin_path, &bad_manifest).is_err());

        let args = build_curl_download_args("https://example.com/runsc", &bin_path);
        for required in [
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "--max-filesize",
            "268435456",
            "--proto",
            "=https",
            "--tlsv1.2",
        ] {
            assert!(args.iter().any(|a| a == required), "Missing curl arg: {}", required);
        }

        let krun_linux_missing = krun_status_notes(true, true, false, false);
        assert!(krun_linux_missing.contains("Ubuntu 26.04"));
        assert!(krun_linux_missing.contains("ProtectSystem=full"));
        assert!(krun_linux_missing.contains("gvisor"));
        assert!(krun_linux_missing.contains("sudo aether runtime install krun"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gvisor_archive_selection_urls_and_tar_args() {
        assert_eq!(
            select_gvisor_archive_format(true, true).unwrap(),
            GvisorArchiveFormat::Zstd
        );
        assert_eq!(
            select_gvisor_archive_format(true, false).unwrap(),
            GvisorArchiveFormat::Zstd
        );
        assert_eq!(
            select_gvisor_archive_format(false, true).unwrap(),
            GvisorArchiveFormat::Bzip2
        );
        assert!(select_gvisor_archive_format(false, false).is_err());

        let (zurl, zsha, zname) = gvisor_archive_urls("x86_64", GvisorArchiveFormat::Zstd);
        assert_eq!(zname, "gvisor.tar.zstd");
        assert_eq!(
            zurl,
            "https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/gvisor.tar.zstd"
        );
        assert_eq!(
            zsha,
            "https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/gvisor.tar.zstd.sha512"
        );

        let (burl, bsha, bname) = gvisor_archive_urls("aarch64", GvisorArchiveFormat::Bzip2);
        assert_eq!(bname, "gvisor.tar.bz2");
        assert_eq!(
            burl,
            "https://storage.googleapis.com/gvisor/releases/release/latest/aarch64/gvisor.tar.bz2"
        );
        assert_eq!(
            bsha,
            "https://storage.googleapis.com/gvisor/releases/release/latest/aarch64/gvisor.tar.bz2.sha512"
        );

        let zargs = build_tar_extract_all_args(
            Path::new("/tmp/gvisor.tar.zstd"),
            Path::new("/tmp/out"),
            GvisorArchiveFormat::Zstd,
        );
        assert_eq!(
            zargs,
            vec![
                "--zstd",
                "--no-same-owner",
                "--no-same-permissions",
                "-xf",
                "/tmp/gvisor.tar.zstd",
                "-C",
                "/tmp/out",
            ]
        );

        let bargs = build_tar_list_args(Path::new("/tmp/gvisor.tar.bz2"), GvisorArchiveFormat::Bzip2);
        assert_eq!(bargs, vec!["-j", "-tf", "/tmp/gvisor.tar.bz2"]);

        // Member validation rejects traversal and absolute paths
        assert!(validate_tar_member_name("runsc").is_ok());
        assert!(validate_tar_member_name("gvisor-bin/gvisor_sentry").is_ok());
        assert!(validate_tar_member_name("./gvisor-bin/gvisor_sentry").is_ok());
        assert!(validate_tar_member_name("../evil").is_err());
        assert!(validate_tar_member_name("/etc/passwd").is_err());
        assert!(validate_tar_member_name("gvisor-bin/../../evil").is_err());
    }

    #[test]
    fn gvisor_install_from_extracted_installs_sidecars_atomically_and_rejects_symlinks() {
        let root = std::env::temp_dir().join(format!(
            "aether-gvisor-sidecars-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let extract = root.join("extract");
        let install = root.join("bin");
        fs::create_dir_all(extract.join("gvisor-bin")).unwrap();
        fs::create_dir_all(&install).unwrap();

        fs::write(extract.join("runsc"), b"runsc-v1").unwrap();
        fs::write(extract.join("containerd-shim-runsc-v1"), b"shim-v1").unwrap();
        fs::write(extract.join("gvisor-bin/gvisor_sentry"), b"sentry-v1").unwrap();
        fs::write(extract.join("gvisor-bin/runsc-netgofer"), b"netgofer-v1").unwrap();

        validate_extracted_tree(&extract).unwrap();
        install_gvisor_from_extracted(&extract, &install).unwrap();

        assert_eq!(fs::read(install.join("runsc")).unwrap(), b"runsc-v1");
        assert_eq!(
            fs::read(install.join("containerd-shim-runsc-v1")).unwrap(),
            b"shim-v1"
        );
        assert_eq!(
            fs::read(install.join("gvisor-bin/gvisor_sentry")).unwrap(),
            b"sentry-v1"
        );
        assert_eq!(
            fs::read(install.join("gvisor-bin/runsc-netgofer")).unwrap(),
            b"netgofer-v1"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(install.join("runsc")).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(install.join("gvisor-bin/gvisor_sentry"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }

        // Reinstall atomically replaces gvisor-bin with zero leftover .new/.old dirs
        fs::write(extract.join("gvisor-bin/gvisor_sentry"), b"sentry-v2").unwrap();
        install_gvisor_from_extracted(&extract, &install).unwrap();
        assert_eq!(
            fs::read(install.join("gvisor-bin/gvisor_sentry")).unwrap(),
            b"sentry-v2"
        );
        let leftovers: Vec<_> = fs::read_dir(&install)
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.contains(".new.") || n.contains(".old.")
            })
            .collect();
        assert!(leftovers.is_empty());

        // Symlink inside extracted tree must be rejected
        #[cfg(unix)]
        {
            let bad = root.join("bad-extract");
            fs::create_dir_all(&bad).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", bad.join("evil-link")).unwrap();
            assert!(validate_extracted_tree(&bad).is_err());
        }

        let _ = fs::remove_dir_all(&root);
    }
}
