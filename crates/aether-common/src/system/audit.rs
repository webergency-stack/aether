use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use webergency_stack_core::time::UtcDateTime;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub timestamp: String,
    pub event: String,
    pub actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

fn get_audit_log_path() -> PathBuf {
    let standard_dir = Path::new("/var/log/aether");
    if standard_dir.exists() || std::fs::create_dir_all(standard_dir).is_ok() {
        return standard_dir.join("audit.log");
    }

    let inst_path = crate::system::get_instances_path();
    if let Some(parent) = inst_path.parent() {
        if parent.exists() || std::fs::create_dir_all(parent).is_ok() {
            return parent.join("audit.log");
        }
    }

    let fallback_dir = std::env::temp_dir().join("aether");
    let _ = std::fs::create_dir_all(&fallback_dir);
    fallback_dir.join("audit.log")
}

pub fn log_audit(
    event: &str,
    actor: &str,
    target: Option<&str>,
    status: &str,
    error: Option<&str>,
    details: Option<serde_json::Value>,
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

    if let Ok(line) = serde_json::to_string(&entry) {
        let path = get_audit_log_path();
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{}", line);
        }
    }
}

pub fn read_audit_logs(limit: usize) -> Vec<AuditEntry> {
    let path = get_audit_log_path();
    let mut entries = Vec::new();

    if let Ok(file) = std::fs::File::open(path) {
        let reader = BufReader::new(file);
        for line in reader.lines().flatten() {
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                entries.push(entry);
            }
        }
    }

    if entries.len() > limit {
        let start = entries.len() - limit;
        entries = entries[start..].to_vec();
    }
    entries.reverse();
    entries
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
            details: Some(serde_json::json!({"image": "aether-node:latest"})),
        };

        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"event\":\"INSTANCE_START\""));
        assert!(json.contains("\"target\":\"sbkfkv\""));

        let deserialized: AuditEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.event, "INSTANCE_START");
        assert_eq!(deserialized.target.as_deref(), Some("sbkfkv"));
    }
}
