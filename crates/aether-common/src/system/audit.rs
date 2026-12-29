use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::rt::time::UtcDateTime;

const AUDIT_TAIL_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct AuditEntry {
    pub timestamp: String,
    pub event: String,
    pub actor: String,
    pub target: Option<String>,
    pub status: String,
    pub error: Option<String>,
    pub details: Option<ConfigValue>,
}

impl ToJson for AuditEntry {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "timestamp": self.timestamp,
            "event": self.event,
            "actor": self.actor,
            "target": self.target,
            "status": self.status,
            "error": self.error,
            "details": self.details
        })
    }
}

impl FromJson for AuditEntry {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            timestamp: val.get_as("timestamp")?,
            event: val.get_as("event")?,
            actor: val.get_as("actor")?,
            target: val.get_as_opt("target")?,
            status: val.get_as("status")?,
            error: val.get_as_opt("error")?,
            details: val.get_as_opt("details")?,
        })
    }
}

fn get_audit_log_path() -> PathBuf {
    let standard_dir = Path::new("/var/log/aether");
    if standard_dir.exists() || std::fs::create_dir_all(standard_dir).is_ok() {
        return standard_dir.join("audit.log");
    }

    let inst_path = crate::system::get_instances_path();
    if let Some(parent) = inst_path.parent()
        && (parent.exists() || std::fs::create_dir_all(parent).is_ok())
    {
        return parent.join("audit.log");
    }

    let fallback_dir = std::env::temp_dir().join("aether");
    let _ = std::fs::create_dir_all(&fallback_dir);
    fallback_dir.join("audit.log")
}

fn open_audit_log_append(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata()
            && meta.permissions().mode() & 0o077 != 0
        {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(file)
}

pub fn log_audit(
    event: &str,
    actor: &str,
    target: Option<&str>,
    status: &str,
    error: Option<&str>,
    details: Option<ConfigValue>,
) {
    let entry = AuditEntry {
        timestamp: UtcDateTime::now().to_rfc3339(),
        event: event.to_string(),
        actor: actor.to_string(),
        target: target.map(|s| s.to_string()),
        status: status.to_string(),
        error: error.map(|s| s.to_string()),
        details,
    };

    let line = webergency_stack_core::codec::json::to_string(&entry);
    let path = get_audit_log_path();
    if let Ok(mut file) = open_audit_log_append(&path) {
        let _ = writeln!(file, "{}", line);
    }
}

fn parse_audit_line(bytes: &[u8]) -> Option<AuditEntry> {
    let trimmed = bytes
        .strip_suffix(b"\r")
        .unwrap_or(bytes);
    if trimmed.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(trimmed).ok()?;
    webergency_stack_core::codec::json::from_str::<AuditEntry>(s).ok()
}

/// Reads up to `limit` newest entries from `path` using reverse-chunk tail scanning
/// so small limits never load the entire audit log into RAM.
pub fn read_audit_logs_from_path(path: &Path, limit: usize) -> Vec<AuditEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let mut pos = meta.len();
    if pos == 0 {
        return Vec::new();
    }

    let mut entries = Vec::with_capacity(limit.min(1024));
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; AUDIT_TAIL_CHUNK_BYTES];

    while pos > 0 && entries.len() < limit {
        let to_read = (pos as usize).min(AUDIT_TAIL_CHUNK_BYTES);
        pos -= to_read as u64;
        if file.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        if file.read_exact(&mut buf[..to_read]).is_err() {
            break;
        }
        let chunk = &buf[..to_read];

        // Combine any carried-over partial line from the chunk immediately after this one.
        let mut carried_line: Option<Vec<u8>> = None;
        if let Some(nl_pos) = chunk.iter().rposition(|&b| b == b'\n') {
            if !pending.is_empty() {
                let mut line = Vec::with_capacity(chunk.len() - nl_pos - 1 + pending.len());
                line.extend_from_slice(&chunk[nl_pos + 1..]);
                line.extend_from_slice(&pending);
                pending.clear();
                carried_line = Some(line);
            } else {
                let tail = &chunk[nl_pos + 1..];
                if !tail.is_empty() {
                    carried_line = Some(tail.to_vec());
                }
            }
            if let Some(line) = carried_line {
                if let Some(entry) = parse_audit_line(&line) {
                    entries.push(entry);
                    if entries.len() >= limit {
                        return entries;
                    }
                }
            }
            let mut combined_end = &chunk[..nl_pos];
            // Walk remaining complete lines inside this chunk in reverse order.
            while let Some(prev_nl) = combined_end.iter().rposition(|&b| b == b'\n') {
                let line = &combined_end[prev_nl + 1..];
                if let Some(entry) = parse_audit_line(line) {
                    entries.push(entry);
                    if entries.len() >= limit {
                        return entries;
                    }
                }
                combined_end = &combined_end[..prev_nl];
            }
            pending = combined_end.to_vec();
        } else {
            // No newline in this chunk; prepend to pending.
            let mut next_pending = Vec::with_capacity(chunk.len() + pending.len());
            next_pending.extend_from_slice(chunk);
            next_pending.extend_from_slice(&pending);
            pending = next_pending;
        }
    }

    if entries.len() < limit && !pending.is_empty() {
        if let Some(entry) = parse_audit_line(&pending) {
            entries.push(entry);
        }
    }

    entries
}

pub fn read_audit_logs(limit: usize) -> Vec<AuditEntry> {
    let path = get_audit_log_path();
    read_audit_logs_from_path(&path, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_entry_serialization() {
        let entry = AuditEntry {
            timestamp: "2026-09-03T09:30:00Z".to_string(),
            event: "INSTANCE_START".to_string(),
            actor: "127.0.0.1".to_string(),
            target: Some("sbkfkv".to_string()),
            status: "SUCCESS".to_string(),
            error: None,
            details: Some(webergency_stack_core::json!({"image": "aether-node:latest"})),
        };

        let json = webergency_stack_core::codec::json::to_string(&entry);
        assert!(json.contains("\"event\":\"INSTANCE_START\""));
        assert!(json.contains("\"target\":\"sbkfkv\""));

        let deserialized: AuditEntry = webergency_stack_core::codec::json::from_str(&json).unwrap();
        assert_eq!(deserialized.event, "INSTANCE_START");
        assert_eq!(deserialized.target.as_deref(), Some("sbkfkv"));
    }

    #[test]
    fn test_read_audit_logs_reverse_tail_across_chunks() {
        let path = std::env::temp_dir().join(format!(
            "aether_audit_tail_test_{}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let mut file = open_audit_log_append(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Write > 150 KiB so reverse reader must cross multiple 64 KiB chunk boundaries.
        let pad = "x".repeat(400);
        let total = 450usize;
        for i in 0..total {
            let entry = AuditEntry {
                timestamp: format!("2026-09-03T09:{:02}:{:02}Z", (i / 60) % 60, i % 60),
                event: format!("EV_{i}"),
                actor: "tester".to_string(),
                target: Some(pad.clone()),
                status: "SUCCESS".to_string(),
                error: None,
                details: None,
            };
            writeln!(file, "{}", webergency_stack_core::codec::json::to_string(&entry)).unwrap();
        }
        // Also write a malformed trailing line that should be skipped gracefully.
        writeln!(file, "not-json").unwrap();
        drop(file);

        let tail = read_audit_logs_from_path(&path, 5);
        assert_eq!(tail.len(), 5);
        assert_eq!(tail[0].event, format!("EV_{}", total - 1));
        assert_eq!(tail[4].event, format!("EV_{}", total - 5));

        let all = read_audit_logs_from_path(&path, total + 10);
        assert_eq!(all.len(), total);
        assert_eq!(all.first().unwrap().event, format!("EV_{}", total - 1));
        assert_eq!(all.last().unwrap().event, "EV_0");

        assert!(read_audit_logs_from_path(&path, 0).is_empty());

        let _ = std::fs::remove_file(&path);
    }
}
