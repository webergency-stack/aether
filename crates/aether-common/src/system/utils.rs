use std::fs;

pub fn get_sandbox_ips( sandbox_id: u32 ) -> (String, String)
{
    let id = if sandbox_id == 0 { 1 } else { sandbox_id };
    let octet_2 = 200 + ( (id - 1) / 254 );
    let octet_3 = ( (id - 1) % 254 ) + 1;
    ( format!( "10.{}.{}.1", octet_2, octet_3 ), format!( "10.{}.{}.2", octet_2, octet_3 ) )
}
pub const MAX_SANDBOX_ID: u32 = 10_000;

pub fn allocate_sandbox_id(assigned_ids: &std::collections::HashSet<u32>, excluded_id: Option<u32>) -> Result<u32, String> {
    for id in 1..=MAX_SANDBOX_ID {
        if !assigned_ids.contains(&id) && Some(id) != excluded_id {
            return Ok(id);
        }
    }
    Err("Exhausted all available sandbox IDs (1..10000)".to_string())
}

/// Returns the host-side and sandbox-side virtual ethernet interface names for a pod.
/// Guaranteed to never exceed 15 characters (Linux IFNAMSIZ - 1 is 15 bytes + null terminator).
/// Formats: `veth_h<sandbox_id>_<tag>` and `veth_s<sandbox_id>_<tag>`.
pub fn get_veth_names( instance_id: &str, sandbox_id: u32 ) -> (String, String)
{
    let clean_id = instance_id.strip_suffix("_next").unwrap_or(instance_id);
    let prefix_h = format!("veth_h{}_", sandbox_id);
    let prefix_s = format!("veth_s{}_", sandbox_id);
    let max_tag_len = 15usize.saturating_sub(prefix_h.len());
    let tag = if clean_id.len() > max_tag_len {
        &clean_id[..max_tag_len]
    } else {
        clean_id
    };
    (format!("{}{}", prefix_h, tag), format!("{}{}", prefix_s, tag))
}

pub fn get_current_iso_time() -> String {
    webergency_stack_core::time::UtcDateTime::now().to_rfc3339()
}

/// Computes the elapsed duration in seconds from an ISO-8601 (RFC3339) or Unix timestamp string to now.
pub fn calculate_uptime_secs(started_at: Option<&str>) -> u64 {
    let Some(s) = started_at else { return 0; };
    let trimmed = s.trim();
    if trimmed.is_empty() { return 0; }

    if let Ok(dt) = webergency_stack_core::time::UtcDateTime::parse_rfc3339(trimmed) {
        let now = webergency_stack_core::time::UtcDateTime::now();
        return now.to_unix_secs().saturating_sub(dt.to_unix_secs());
    }

    if let Ok(ts) = trimmed.parse::<u64>() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let ts_secs = if ts > 1_000_000_000_000 { ts / 1000 } else { ts };
        return now.saturating_sub(ts_secs);
    }

    0
}

/// Formats a seconds duration into a human-readable string (e.g. 5s, 3m 12s, 4h 10m, 2d 5h).
pub fn format_uptime(secs: u64) -> String {
    if secs == 0 {
        return "-".to_string();
    }
    let days = secs / (3600 * 24);
    let hours = (secs % (3600 * 24)) / 3600;
    let mins = (secs % 3600) / 60;
    let seconds = secs % 60;

    if days > 0 {
        format!("{}d{}h", days, hours)
    } else if hours > 0 {
        format!("{}h{}m", hours, mins)
    } else if mins > 0 {
        format!("{}m{}s", mins, seconds)
    } else {
        format!("{}s", seconds)
    }
}

pub fn format_duration_from_timestamp(started_at: Option<&str>) -> String {
    let Some(s) = started_at else { return "-".to_string(); };
    if s.trim().is_empty() {
        return "-".to_string();
    }
    let secs = calculate_uptime_secs(Some(s));
    if secs == 0 {
        "0s".to_string()
    } else {
        format_uptime(secs)
    }
}

pub const MANAGED_BACKUPS_DIR: &str = "/var/lib/aether/backups";

#[cfg(test)]
thread_local! {
    static TEST_MANAGED_BACKUPS_DIR: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn set_test_managed_backups_dir(dir: Option<std::path::PathBuf>) {
    TEST_MANAGED_BACKUPS_DIR.with(|cell| {
        *cell.borrow_mut() = dir;
    });
}

pub fn get_managed_backups_dir() -> std::path::PathBuf {
    #[cfg(test)]
    {
        if let Some(custom) = TEST_MANAGED_BACKUPS_DIR.with(|cell| cell.borrow().clone()) {
            return custom;
        }
        let prod = std::path::PathBuf::from(MANAGED_BACKUPS_DIR);
        if prod.exists() || fs::create_dir_all(&prod).is_ok() {
            return prod;
        }
        let fallback = std::env::temp_dir().join("aether_managed_backups");
        let _ = fs::create_dir_all(&fallback);
        return fallback;
    }
    #[cfg(not(test))]
    {
        std::path::PathBuf::from(MANAGED_BACKUPS_DIR)
    }
}

/// Validates that an identifier (instance ID, instance name, certificate name, etc.)
/// contains only safe ASCII characters (`[a-zA-Z0-9_.-]`), does not start with `.` or `-`,
/// and does not contain `..`.
pub fn validate_safe_identifier(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("Identifier cannot be empty".to_string());
    }
    if value.len() > 128 {
        return Err("Identifier exceeds maximum length of 128 characters".to_string());
    }
    if value.starts_with('.') || value.starts_with('-') {
        return Err(format!("Identifier '{}' cannot start with '.' or '-'", value));
    }
    if value.contains("..") {
        return Err(format!("Identifier '{}' cannot contain '..'", value));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
    {
        return Err(format!("Identifier '{}' contains invalid characters", value));
    }
    Ok(())
}

/// Resolves an instance ID or name strictly against a provided registry map,
/// validating both the input and the resolved ID with `validate_safe_identifier`.
pub fn resolve_registered_instance_id_from_registry(
    reg: &std::collections::HashMap<String, crate::system::registry::InstanceEntry>,
    id_or_name: &str,
) -> Result<String, String> {
    crate::system::registry::resolve_instance_id_from_registry(reg, id_or_name)
}

/// Resolves an instance ID or name strictly against the active `instances.json` registry.
/// Never falls back to raw user input when the instance is absent.
pub fn resolve_registered_instance_id(id_or_name: &str) -> Result<String, String> {
    crate::system::registry::resolve_instance_id(id_or_name)
}

/// Confines a backup output or restore input path strictly to `/var/lib/aether/backups/`.
/// Accepts either a safe `.tar.gz` basename or a path directly inside the managed backup directory.
pub fn resolve_managed_backup_path(path: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let raw = path.to_str().ok_or_else(|| "Backup path is not valid UTF-8".to_string())?;
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return Err("Invalid backup path".to_string());
    }

    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir | std::path::Component::CurDir) {
            return Err(format!("Path traversal component not allowed in backup path '{}'", raw));
        }
    }

    let managed_dir = get_managed_backups_dir();
    let canonical_prod_dir = std::path::Path::new(MANAGED_BACKUPS_DIR);

    let relative = if path.is_absolute() {
        if let Ok(stripped) = path.strip_prefix(&managed_dir) {
            stripped
        } else if let Ok(stripped) = path.strip_prefix(canonical_prod_dir) {
            stripped
        } else {
            return Err(format!(
                "Backup path '{}' must reside inside {}",
                raw, MANAGED_BACKUPS_DIR
            ));
        }
    } else {
        path
    };

    let mut comps = relative.components();
    let file_comp = match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(name)), None) => name,
        _ => {
            return Err(format!(
                "Backup path '{}' must be a direct filename inside {}",
                raw, MANAGED_BACKUPS_DIR
            ));
        }
    };

    let file_name = file_comp
        .to_str()
        .ok_or_else(|| "Backup filename is not valid UTF-8".to_string())?;
    validate_safe_identifier(file_name)?;
    if !file_name.ends_with(".tar.gz") {
        return Err(format!(
            "Backup filename '{}' must end with '.tar.gz'",
            file_name
        ));
    }

    let resolved = managed_dir.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&resolved) {
        if meta.file_type().is_symlink() {
            return Err(format!("Backup path '{}' cannot be a symlink", raw));
        }
    }

    Ok(resolved)
}

pub fn generate_instance_id() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let bytes = webergency_stack_core::crypto::random_bytes(6).unwrap_or_else(|_| vec![1, 2, 3, 4, 5, 6]);
    bytes.iter().map(|&b| CHARS[(b as usize) % CHARS.len()] as char).collect()
}



pub fn match_domain_pattern(domain: &str, pattern: &str) -> bool {
    if pattern == domain {
        return true;
    }
    if pattern.starts_with("*.") {
        let suffix = &pattern[1..];
        if domain.ends_with(suffix) {
            let domain_prefix = &domain[..domain.len() - suffix.len()];
            if !domain_prefix.contains('.') {
                return true;
            }
        }
    }
    false
}

pub fn cert_covers_domain(cert_path: &str, target_domain: &str) -> bool {
    let output = std::process::Command::new("openssl")
        .args(&["x509", "-in", cert_path, "-text", "-noout"])
        .output();
    if let Ok(out) = output {
        let text = String::from_utf8_lossy(&out.stdout);
        let target_lower = target_domain.to_lowercase();
        for line in text.lines() {
            let line_trimmed = line.trim();
            let line_lower = line_trimmed.to_lowercase();
            if line_lower.contains("dns:") {
                let parts = line_trimmed.split(',');
                for part in parts {
                    let p_trimmed = part.trim();
                    if p_trimmed.to_lowercase().starts_with("dns:") {
                        let p = p_trimmed[4..].trim().to_lowercase();
                        if match_domain_pattern(&target_lower, &p) {
                            return true;
                        }
                    }
                }
            }
            if line_trimmed.starts_with("Subject:") {
                let subject_lower = line_trimmed.to_lowercase();
                if let Some(pos) = subject_lower.find("cn =") {
                    let cn = line_trimmed[pos + 4..].split(',').next().unwrap_or("").trim().to_lowercase();
                    if match_domain_pattern(&target_lower, &cn) {
                        return true;
                    }
                } else if let Some(pos) = subject_lower.find("cn=") {
                    let cn = line_trimmed[pos + 3..].split(',').next().unwrap_or("").trim().to_lowercase();
                    if match_domain_pattern(&target_lower, &cn) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn find_cert_dir_for_domain(domain: &str) -> Option<String> {
    let direct_path = format!("/etc/letsencrypt/live/{}/fullchain.pem", domain);
    if std::path::Path::new(&direct_path).exists() {
        return Some(domain.to_string());
    }

    if let Ok(entries) = std::fs::read_dir("/etc/letsencrypt/live") {
        for entry in entries.flatten() {
            if let Ok(file_type) = entry.file_type() {
                if file_type.is_dir() {
                    if let Some(dir_name) = entry.file_name().to_str() {
                        if dir_name == "README" {
                            continue;
                        }
                        let cert_path = format!("/etc/letsencrypt/live/{}/cert.pem", dir_name);
                        let fullchain_path = format!("/etc/letsencrypt/live/{}/fullchain.pem", dir_name);
                        if std::path::Path::new(&cert_path).exists() && std::path::Path::new(&fullchain_path).exists() {
                            if cert_covers_domain(&cert_path, domain) {
                                return Some(dir_name.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn resolve_variables(s: &str, variables: &std::collections::HashMap<String, String>) -> String {
    let mut resolved = s.to_string();
    for (k, v) in variables {
        let pattern_braced = format!("${{{}}}", k);
        let pattern = format!("${}", k);
        resolved = resolved.replace(&pattern_braced, v).replace(&pattern, v);
    }
    resolved
}

pub fn get_instance_https_domains(name: &str) -> Vec<String> {
    use crate::system::registry::load_instance_registry;
    let registry = load_instance_registry();
    let found = registry.iter().find(|(id, e)| e.name == name || *id == name);
    let mut domains = Vec::new();

    if let Some((instance_id, entry)) = found {
        let variables = crate::system::crypto::load_instance_env(instance_id).unwrap_or_default();

        if let Some(ref sb) = entry.sandbox {
            for d in &sb.allowed_domains {
                let resolved_d = resolve_variables(d, &variables);
                if resolved_d.starts_with("https://") {
                    let clean = resolved_d.trim_start_matches("https://").trim_end_matches('/').to_string();
                    if !clean.contains('$') && !domains.contains(&clean) && !clean.is_empty() {
                        domains.push(clean);
                    }
                }
            }
            for v in sb.ports.values() {
                let resolved_v = resolve_variables(v, &variables);
                if resolved_v.starts_with("https://") {
                    let clean = resolved_v.trim_start_matches("https://").trim_end_matches('/').to_string();
                    if !clean.contains('$') && !domains.contains(&clean) && !clean.is_empty() {
                        domains.push(clean);
                    }
                }
            }
        }
    }
    domains
}

pub fn rotate_log_if_needed(log_path: &std::path::Path, max_bytes: u64, max_backups: usize) -> bool {
    if !log_path.exists() {
        return false;
    }

    let metadata = match fs::metadata(log_path) {
        Ok(m) => m,
        Err(_) => return false,
    };

    if metadata.len() < max_bytes {
        return false;
    }

    let parent = match log_path.parent() {
        Some(p) => p,
        None => return false,
    };

    let file_stem = match log_path.file_name().and_then(|n| n.to_str()) {
        Some(s) => s,
        None => return false,
    };

    // 1. Shift existing backup files: .5.gz removed, .4.gz -> .5.gz, etc.
    for i in (1..max_backups).rev() {
        let old_backup = parent.join(format!("{}.{}.gz", file_stem, i));
        let next_backup = parent.join(format!("{}.{}.gz", file_stem, i + 1));
        if old_backup.exists() {
            if i + 1 > max_backups {
                let _ = fs::remove_file(&old_backup);
            } else {
                let _ = fs::rename(&old_backup, &next_backup);
            }
        }
    }

    // 2. Compress current file to .1.gz
    let first_backup = parent.join(format!("{}.1.gz", file_stem));
    let temp_uncompressed = parent.join(format!("{}.tmp.rotate", file_stem));

    if fs::rename(log_path, &temp_uncompressed).is_err() {
        return false;
    }

    // Recreate empty log file
    let _ = fs::File::create(log_path);

    // Compress temp file to .1.gz
    if let Ok(src_data) = fs::read(&temp_uncompressed) {
        let compressed = webergency_stack_core::storage::gzip_compress(&src_data);
        let _ = fs::write(&first_backup, &compressed);
    }
    let _ = fs::remove_file(&temp_uncompressed);

    true
}

/// Checks whether a string begins with a bracketed datetime `[YYYY-MM-DD HH:MM:SS]`.
pub fn has_bracketed_timestamp(s: &str) -> bool {
    if s.len() < 21 {
        return false;
    }
    let b = s.as_bytes();
    b[0] == b'['
        && b[1..5].iter().all(|c| c.is_ascii_digit())
        && b[5] == b'-'
        && b[6..8].iter().all(|c| c.is_ascii_digit())
        && b[8] == b'-'
        && b[9..11].iter().all(|c| c.is_ascii_digit())
        && b[11] == b' '
        && b[12..14].iter().all(|c| c.is_ascii_digit())
        && b[14] == b':'
        && b[15..17].iter().all(|c| c.is_ascii_digit())
        && b[17] == b':'
        && b[18..20].iter().all(|c| c.is_ascii_digit())
        && b[20] == b']'
}

fn is_error_content(s: &str) -> bool {
    let lower = s.to_lowercase();
    lower.contains("[error]")
        || lower.contains("error:")
        || lower.contains("fatal:")
        || lower.contains("panic:")
        || lower.contains("unhandledrejection")
        || lower.contains("uncaughtexception")
}

fn is_warning_content(s: &str) -> bool {
    let lower = s.to_lowercase();
    lower.contains("[warn]") || lower.contains("[warning]") || lower.contains("warn:") || lower.contains("warning:")
}

/// Formats a log line for terminal display.
///
/// If `colorize` is true:
/// - The `[YYYY-MM-DD HH:MM:SS]` timestamp is dimmed in gray (`\x1b[90m`).
/// - Lines containing `[stderr]` are highlighted with a bold red tag and red text (`\x1b[31m`).
/// - Boundary markers like "Instance started" are highlighted in green, "Instance stopped" in yellow.
/// - Unhandled errors/exceptions are colored in red.
///
/// If `colorize` is false, the original line is returned unmodified.
pub fn format_log_line(line: &str, colorize: bool) -> String {
    if !colorize {
        return line.to_string();
    }

    if has_bracketed_timestamp(line) {
        let ts = &line[0..21];
        let rest = line[21..].trim_start();

        if rest.starts_with("[stderr] ") {
            let msg = &rest[9..];
            format!("\x1b[90m{}\x1b[0m \x1b[1m\x1b[31m[stderr]\x1b[0m \x1b[31m{}\x1b[0m", ts, msg)
        } else if rest == "[stderr]" {
            format!("\x1b[90m{}\x1b[0m \x1b[1m\x1b[31m[stderr]\x1b[0m", ts)
        } else if rest == "Instance started" {
            format!("\x1b[90m{}\x1b[0m \x1b[1m\x1b[32mInstance started\x1b[0m", ts)
        } else if rest == "Instance stopped" {
            format!("\x1b[90m{}\x1b[0m \x1b[1m\x1b[33mInstance stopped\x1b[0m", ts)
        } else if rest.starts_with("---") {
            format!("\x1b[90m{}\x1b[0m \x1b[90m{}\x1b[0m", ts, rest)
        } else if is_error_content(rest) {
            format!("\x1b[90m{}\x1b[0m \x1b[31m{}\x1b[0m", ts, rest)
        } else if is_warning_content(rest) {
            format!("\x1b[90m{}\x1b[0m \x1b[33m{}\x1b[0m", ts, rest)
        } else {
            format!("\x1b[90m{}\x1b[0m {}", ts, rest)
        }
    } else {
        if line.starts_with("----------------") {
            format!("\x1b[90m{}\x1b[0m", line)
        } else if line.contains("[stderr]") || is_error_content(line) {
            format!("\x1b[31m{}\x1b[0m", line)
        } else if is_warning_content(line) {
            format!("\x1b[33m{}\x1b[0m", line)
        } else {
            line.to_string()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEntry {
    pub timestamp: String,
    pub event_type: String, // "DNS" or "IP"
    pub status: String,     // "ALLOWED" or "BLOCKED"
    pub target: String,     // domain or dst IP:port
    pub details: String,    // resolved IPs, reason, or proto
    pub client: String,     // client IP:port
    pub raw: String,
}

impl webergency_stack_core::config::ToJson for EgressEntry {
    fn to_json(&self) -> webergency_stack_core::config::ConfigValue {
        webergency_stack_core::json!({
            "timestamp": self.timestamp,
            "eventType": self.event_type,
            "status": self.status,
            "target": self.target,
            "details": self.details,
            "client": self.client,
            "raw": self.raw
        })
    }
}

impl webergency_stack_core::config::FromJson for EgressEntry {
    fn from_json(val: &webergency_stack_core::config::ConfigValue) -> Result<Self, String> {
        Ok(Self {
            timestamp: val.get_as("timestamp")?,
            event_type: val.get_as_or("eventType", val.get_as_or("event_type", String::new())),
            status: val.get_as("status")?,
            target: val.get_as("target")?,
            details: val.get_as("details")?,
            client: val.get_as("client")?,
            raw: val.get_as("raw")?,
        })
    }
}

pub fn parse_egress_line(line: &str) -> Option<EgressEntry> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let ts_end = trimmed.find(']')?;
    let timestamp = trimmed[1..ts_end].to_string();
    let rem = trimmed[ts_end + 1..].trim_start();

    if !rem.starts_with('[') {
        return None;
    }
    let type_end = rem.find(']')?;
    let event_type = rem[1..type_end].trim().to_string();
    let rem2 = rem[type_end + 1..].trim_start();

    let mut parts = rem2.split_whitespace();
    let status = parts.next()?.to_string();

    let extract_val = |key: &str| -> Option<String> {
        let pattern = format!("{}=\"", key);
        let idx = rem2.find(&pattern)?;
        let start = idx + pattern.len();
        let end = rem2[start..].find('"')?;
        Some(rem2[start..start + end].to_string())
    };

    let target = extract_val("domain").or_else(|| extract_val("dst")).unwrap_or_default();
    let client = extract_val("client").unwrap_or_default();

    let mut details_parts = Vec::new();
    if let Some(ips) = extract_val("ips") {
        details_parts.push(format!("ips=\"{}\"", ips));
    }
    if let Some(reason) = extract_val("reason") {
        details_parts.push(format!("reason=\"{}\"", reason));
    }
    if let Some(proto) = extract_val("proto") {
        details_parts.push(format!("proto=\"{}\"", proto));
    }
    let details = details_parts.join(" ");

    Some(EgressEntry {
        timestamp,
        event_type,
        status,
        target,
        details,
        client,
        raw: trimmed.to_string(),
    })
}

/// Formats an egress log line with ANSI colors and columnar spacing for terminal display.
pub fn format_egress_line(line: &str, colorize: bool) -> String {
    if !colorize {
        return line.to_string();
    }
    if let Some(entry) = parse_egress_line(line) {
        let status_color = if entry.status == "ALLOWED" {
            "\x1b[1m\x1b[32mALLOWED\x1b[0m"
        } else {
            "\x1b[1m\x1b[31mBLOCKED\x1b[0m"
        };
        let type_color = if entry.event_type == "DNS" {
            "\x1b[36m[DNS]\x1b[0m"
        } else {
            "\x1b[33m[IP ]\x1b[0m"
        };
        let ts_color = format!("\x1b[90m[{}]\x1b[0m", entry.timestamp);
        let target_color = format!("\x1b[1m{}\x1b[0m", entry.target);
        let details_color = if entry.details.contains("ips=") {
            format!("\x1b[32m{}\x1b[0m", entry.details)
        } else if entry.details.contains("reason=") {
            format!("\x1b[31m{}\x1b[0m", entry.details)
        } else {
            format!("\x1b[90m{}\x1b[0m", entry.details)
        };
        let client_color = if !entry.client.is_empty() {
            format!("\x1b[90mclient=\"{}\"\x1b[0m", entry.client)
        } else {
            String::new()
        };

        format!(
            "{} {} {:15} {:<30} {:<35} {}",
            ts_color, type_color, status_color, target_color, details_color, client_color
        )
    } else {
        line.to_string()
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rotate_log_if_needed() {
        let tmp_dir = std::env::temp_dir().join(format!("aether_test_log_rot_{}", generate_instance_id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let log_file = tmp_dir.join("test.log");

        // Write 1KB of content
        let content = "A".repeat(1024);
        fs::write(&log_file, &content).expect("write log");

        // Max 500 bytes -> should trigger rotation
        let rotated = rotate_log_if_needed(&log_file, 500, 3);
        assert!(rotated);

        // Active log file should now exist and be 0 bytes
        assert!(log_file.exists());
        assert_eq!(fs::metadata(&log_file).unwrap().len(), 0);

        // Backup .1.gz should exist
        let backup1 = tmp_dir.join("test.log.1.gz");
        assert!(backup1.exists());
        assert!(fs::metadata(&backup1).unwrap().len() > 0);

        // Cleanup
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_get_veth_names() {
        // Normal 6-character instance ID with slot 1
        let (vh1, vs1) = get_veth_names("sbkfkv", 1);
        assert_eq!(vh1, "veth_h1_sbkfkv");
        assert_eq!(vs1, "veth_s1_sbkfkv");
        assert!(vh1.len() <= 15);
        assert!(vs1.len() <= 15);

        // Candidate pod with _next suffix and slot 2
        let (vh2, vs2) = get_veth_names("sbkfkv_next", 2);
        assert_eq!(vh2, "veth_h2_sbkfkv");
        assert_eq!(vs2, "veth_s2_sbkfkv");
        assert!(vh2.len() <= 15);
        assert!(vs2.len() <= 15);

        // High slot number 255
        let (vh255, vs255) = get_veth_names("sbkfkv", 255);
        assert_eq!(vh255, "veth_h255_sbkfk");
        assert_eq!(vs255, "veth_s255_sbkfk");
        assert!(vh255.len() <= 15);
        assert!(vs255.len() <= 15);

        // Very high 5-digit slot number 10000
        let (vh10000, vs10000) = get_veth_names("sbkfkv", 10000);
        assert_eq!(vh10000, "veth_h10000_sbk");
        assert_eq!(vs10000, "veth_s10000_sbk");
        assert!(vh10000.len() <= 15);
        assert!(vs10000.len() <= 15);

        // Very long instance ID
        let (vh_long, vs_long) = get_veth_names("this_is_a_very_long_instance_id", 1);
        assert!(vh_long.len() <= 15);
        assert!(vs_long.len() <= 15);
        assert!(vh_long.starts_with("veth_h1_"));
        assert!(vs_long.starts_with("veth_s1_"));
    }

    #[test]
    fn test_get_sandbox_ips_rollover() {
        // First slot
        let (gw1, cl1) = get_sandbox_ips(1);
        assert_eq!(gw1, "10.200.1.1");
        assert_eq!(cl1, "10.200.1.2");

        // Edge of first /24 class
        let (gw254, cl254) = get_sandbox_ips(254);
        assert_eq!(gw254, "10.200.254.1");
        assert_eq!(cl254, "10.200.254.2");

        // Rollover to second class 10.201.X.X
        let (gw255, cl255) = get_sandbox_ips(255);
        assert_eq!(gw255, "10.201.1.1");
        assert_eq!(cl255, "10.201.1.2");

        let (gw256, cl256) = get_sandbox_ips(256);
        assert_eq!(gw256, "10.201.2.1");
        assert_eq!(cl256, "10.201.2.2");

        // 10,000th slot
        let (gw10k, cl10k) = get_sandbox_ips(10000);
        assert_eq!(gw10k, "10.239.94.1");
        assert_eq!(cl10k, "10.239.94.2");
    }

    #[test]
    fn test_allocate_sandbox_id() {
        let mut assigned = std::collections::HashSet::new();
        // Lowest available is 1
        assert_eq!(allocate_sandbox_id(&assigned, None).unwrap(), 1);

        // Assign 1 and 2
        assigned.insert(1);
        assigned.insert(2);
        assert_eq!(allocate_sandbox_id(&assigned, None).unwrap(), 3);

        // Excluding 3 skips to 4
        assert_eq!(allocate_sandbox_id(&assigned, Some(3)).unwrap(), 4);

        // Hole recycling: free 1, should allocate 1
        assigned.remove(&1);
        assert_eq!(allocate_sandbox_id(&assigned, None).unwrap(), 1);
    }


    #[test]
    fn test_has_bracketed_timestamp() {
        assert!(has_bracketed_timestamp("[2026-09-04 11:09:16] message"));
        assert!(has_bracketed_timestamp("[2026-09-04 11:09:16]"));
        assert!(!has_bracketed_timestamp("[2026-09-04] short"));
        assert!(!has_bracketed_timestamp("2026-09-04 11:09:16 no brackets"));
        assert!(!has_bracketed_timestamp("[2026/09/04 11:09:16] wrong delimiter"));
        assert!(!has_bracketed_timestamp(""));
    }

    #[test]
    fn test_format_log_line() {
        // Uncolorized returns exact line
        let raw = "[2026-09-04 11:09:16] hello world";
        assert_eq!(format_log_line(raw, false), raw);

        // Standard stdout line with dim timestamp
        let formatted = format_log_line("[2026-09-04 11:09:16] listening on :8080", true);
        assert!(formatted.contains("\x1b[90m[2026-09-04 11:09:16]\x1b[0m"));
        assert!(formatted.contains("listening on :8080"));

        // Stderr line with bold red [stderr] badge and red text
        let stderr_line = format_log_line("[2026-09-04 11:09:16] [stderr] connection failed", true);
        assert!(stderr_line.contains("\x1b[1m\x1b[31m[stderr]\x1b[0m"));
        assert!(stderr_line.contains("\x1b[31mconnection failed\x1b[0m"));

        // Instance started marker
        let started = format_log_line("[2026-09-04 11:09:16] Instance started", true);
        assert!(started.contains("\x1b[32mInstance started\x1b[0m"));

        // Instance stopped marker
        let stopped = format_log_line("[2026-09-04 11:09:16] Instance stopped", true);
        assert!(stopped.contains("\x1b[33mInstance stopped\x1b[0m"));

        // In-line error message gets red color
        let error_msg = format_log_line("[2026-09-04 11:09:16] Error: database is down", true);
        assert!(error_msg.contains("\x1b[31mError: database is down\x1b[0m"));
    }

    #[test]
    fn test_calculate_uptime_secs() {
        assert_eq!(calculate_uptime_secs(None), 0);
        assert_eq!(calculate_uptime_secs(Some("")), 0);

        // 30 seconds ago
        let past = webergency_stack_core::time::UtcDateTime::now() - std::time::Duration::from_secs(30);
        let past_iso = past.to_rfc3339();
        let secs = calculate_uptime_secs(Some(&past_iso));
        assert!(secs >= 29 && secs <= 32);

        // Numeric timestamp (seconds)
        let now_epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let past_epoch = (now_epoch - 45).to_string();
        let secs_epoch = calculate_uptime_secs(Some(&past_epoch));
        assert!(secs_epoch >= 44 && secs_epoch <= 47);
    }

    #[test]
    fn test_format_uptime() {
        assert_eq!(format_uptime(0), "-");
        assert_eq!(format_uptime(45), "45s");
        assert_eq!(format_uptime(125), "2m5s");
        assert_eq!(format_uptime(3665), "1h1m");
        assert_eq!(format_uptime(90000), "1d1h");
    }

    #[test]
    fn test_parse_egress_line() {
        let line_dns = "[2026-09-10 14:30:15] [DNS] ALLOWED domain=\"google.com\" ips=\"142.250.180.206\" client=\"10.200.1.2:53412\"";
        let entry = parse_egress_line(line_dns).expect("parse dns entry");
        assert_eq!(entry.timestamp, "2026-09-10 14:30:15");
        assert_eq!(entry.event_type, "DNS");
        assert_eq!(entry.status, "ALLOWED");
        assert_eq!(entry.target, "google.com");
        assert_eq!(entry.details, "ips=\"142.250.180.206\"");
        assert_eq!(entry.client, "10.200.1.2:53412");

        let line_dns_blocked = "[2026-09-10 14:30:18] [DNS] BLOCKED domain=\"evil.com\" reason=\"not in allowlist\" client=\"10.200.1.2:53414\"";
        let entry_blocked = parse_egress_line(line_dns_blocked).expect("parse dns blocked");
        assert_eq!(entry_blocked.status, "BLOCKED");
        assert_eq!(entry_blocked.target, "evil.com");
        assert_eq!(entry_blocked.details, "reason=\"not in allowlist\"");

        let line_ip = "[2026-09-10 14:30:20] [IP]  ALLOWED dst=\"142.250.180.206:443\" proto=\"TCP\" client=\"10.200.1.2:48120\"";
        let entry_ip = parse_egress_line(line_ip).expect("parse ip entry");
        assert_eq!(entry_ip.event_type, "IP");
        assert_eq!(entry_ip.status, "ALLOWED");
        assert_eq!(entry_ip.target, "142.250.180.206:443");
        assert_eq!(entry_ip.details, "proto=\"TCP\"");

        assert!(parse_egress_line("not a valid line").is_none());
    }

    #[test]
    fn test_format_egress_line() {
        let line = "[2026-09-10 14:30:15] [DNS] ALLOWED domain=\"google.com\" ips=\"142.250.180.206\" client=\"10.200.1.2:53412\"";
        assert_eq!(format_egress_line(line, false), line);

        let colored = format_egress_line(line, true);
        assert!(colored.contains("\x1b[1m\x1b[32mALLOWED\x1b[0m"));
        assert!(colored.contains("\x1b[36m[DNS]\x1b[0m"));
        assert!(colored.contains("google.com"));

        let blocked_line = "[2026-09-10 14:30:18] [DNS] BLOCKED domain=\"evil.com\" reason=\"not in allowlist\" client=\"10.200.1.2:53414\"";
        let colored_blocked = format_egress_line(blocked_line, true);
        assert!(colored_blocked.contains("\x1b[1m\x1b[31mBLOCKED\x1b[0m"));
        assert!(colored_blocked.contains("evil.com"));
    }

    #[test]
    fn test_validate_safe_identifier_and_csprng_ids() {
        assert!(validate_safe_identifier("sbkfkv").is_ok());
        assert!(validate_safe_identifier("my-app_01").is_ok());
        assert!(validate_safe_identifier("demo.example.com").is_ok());

        // Reject invalid and traversal identifiers (Covers AE1)
        assert!(validate_safe_identifier("").is_err());
        assert!(validate_safe_identifier("..").is_err());
        assert!(validate_safe_identifier("../../etc/nginx").is_err());
        assert!(validate_safe_identifier("foo/bar").is_err());
        assert!(validate_safe_identifier("foo\\bar").is_err());
        assert!(validate_safe_identifier("-leading-dash").is_err());
        assert!(validate_safe_identifier(".leading-dot").is_err());
        assert!(validate_safe_identifier("null\0byte").is_err());
        assert!(validate_safe_identifier("space inside").is_err());

        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let id = generate_instance_id();
            assert_eq!(id.len(), 6);
            assert!(id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
            seen.insert(id);
        }
        assert!(seen.len() > 60, "CSPRNG IDs should not collide across rapid calls");
    }

    #[test]
    fn test_resolve_registered_instance_id_and_managed_backup_path() {
        let mut reg = std::collections::HashMap::new();
        reg.insert(
            "sbkfkv".to_string(),
            crate::system::registry::InstanceEntry {
                name: "my-app".to_string(),
                package: "@test/app".to_string(),
                version: "1.0.0".to_string(),
                enabled: true,
                events: crate::system::registry::InstanceEvents {
                    created: "2026-10-13T00:00:00Z".to_string(),
                    updated: "2026-10-13T00:00:00Z".to_string(),
                    started: None,
                    stopped: None,
                },
                sandbox: None,
                restart_count: None,
                last_restart_secs: None,
                restart_policy: None,
                consecutive_failures: None,
                backoff_until: None,
                health_status: None,
                replica_health: None,
            },
        );

        assert_eq!(
            resolve_registered_instance_id_from_registry(&reg, "sbkfkv").unwrap(),
            "sbkfkv"
        );
        assert_eq!(
            resolve_registered_instance_id_from_registry(&reg, "my-app").unwrap(),
            "sbkfkv"
        );
        assert!(resolve_registered_instance_id_from_registry(&reg, "unregistered").is_err());
        assert!(resolve_registered_instance_id_from_registry(&reg, "../../etc/nginx").is_err());

        // Managed backup path containment (Covers AE2)
        let ok_basename = resolve_managed_backup_path(std::path::Path::new("sbkfkv_backup_2026.tar.gz")).unwrap();
        assert!(ok_basename.ends_with("sbkfkv_backup_2026.tar.gz"));
        let ok_full = resolve_managed_backup_path(std::path::Path::new("/var/lib/aether/backups/sbkfkv_backup_2026.tar.gz")).unwrap();
        assert!(ok_full.ends_with("sbkfkv_backup_2026.tar.gz"));

        assert!(resolve_managed_backup_path(std::path::Path::new("/etc/cron.d/pwn")).is_err());
        assert!(resolve_managed_backup_path(std::path::Path::new("/root/.ssh/id_rsa")).is_err());
        assert!(resolve_managed_backup_path(std::path::Path::new("../outside.tar.gz")).is_err());
        assert!(resolve_managed_backup_path(std::path::Path::new("/var/lib/aether/backups/../outside.tar.gz")).is_err());
        assert!(resolve_managed_backup_path(std::path::Path::new("sub/nested.tar.gz")).is_err());
        assert!(resolve_managed_backup_path(std::path::Path::new("-flag.tar.gz")).is_err());
        assert!(resolve_managed_backup_path(std::path::Path::new("not_tar_gz.txt")).is_err());
    }
}

