use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use webergency_stack_core::rt::time::UtcDateTime;
use webergency_stack_core::codec::{ConfigValue, ToJson, FromJson};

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
        && (parent.exists() || std::fs::create_dir_all(parent).is_ok()) {
            return parent.join("audit.log");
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
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{}", line);
    }
}

pub fn read_audit_logs(limit: usize) -> Vec<AuditEntry> {
    let path = get_audit_log_path();
    let mut entries = Vec::new();

    if let Ok(file) = std::fs::File::open(path) {
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(entry) = webergency_stack_core::codec::json::from_str::<AuditEntry>(&line) {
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
            details: Some(webergency_stack_core::json!({"image": "aether-node:latest"})),
        };

        let json = webergency_stack_core::codec::json::to_string(&entry);
        assert!(json.contains("\"event\":\"INSTANCE_START\""));
        assert!(json.contains("\"target\":\"sbkfkv\""));

        let deserialized: AuditEntry = webergency_stack_core::codec::json::from_str(&json).unwrap();
        assert_eq!(deserialized.event, "INSTANCE_START");
        assert_eq!(deserialized.target.as_deref(), Some("sbkfkv"));
    }
}
