use crate::system::identity::unix_now;
use crate::system::identity::constant_time_eq;
use std::collections::HashMap;
use std::sync::Mutex;
use webergency_stack_core::codec::{ConfigValue, ToJson};
use webergency_stack_core::security::crypto::hmac::hmac_sha256;
use webergency_stack_core::security::crypto::random::random_bytes;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskPreviewLease {
    pub token: String,
    pub task_id: String,
    pub tenant_id: String,
    pub port: u16,
    pub upstream_addr: String,
    pub created_at_secs: u64,
    pub expires_at_secs: u64,
}

impl ToJson for TaskPreviewLease {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "token": self.token,
            "taskId": self.task_id,
            "tenantId": self.tenant_id,
            "port": self.port,
            "url": format!("/preview/{}/", self.token),
            "createdAtSecs": self.created_at_secs,
            "expiresAtSecs": self.expires_at_secs
        })
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub struct TaskPreviewStore {
    signing_secret: Vec<u8>,
    leases: Mutex<HashMap<String, TaskPreviewLease>>,
}

impl Default for TaskPreviewStore {
    fn default() -> Self {
        Self::new()
    }
}

pub const MAX_PREVIEW_LEASES_PER_TASK: usize = 8;
pub const MAX_PREVIEW_LEASES_GLOBAL: usize = 128;

impl TaskPreviewStore {
    pub fn new() -> Self {
        let secret = random_bytes(32).expect(
            "OS CSPRNG unavailable: refusing to initialize TaskPreviewStore with predictable secret",
        );
        Self {
            signing_secret: secret,
            leases: Mutex::new(HashMap::new()),
        }
    }

    pub fn create_preview(
        &self,
        task_id: &str,
        tenant_id: &str,
        port: u16,
        upstream_addr: &str,
        ttl_secs: u64,
    ) -> Result<TaskPreviewLease, String> {
        let now = unix_now();
        let clamped_ttl = ttl_secs.clamp(30, 86400);
        let expires = now.saturating_add(clamped_ttl);
        let nonce = random_bytes(8)
            .map(|b| to_hex(&b))
            .map_err(|e| format!("OS CSPRNG unavailable for preview token nonce: {}", e))?;
        let msg = format!("{}:{}:{}:{}", task_id, port, expires, nonce);
        let mac = hmac_sha256(&self.signing_secret, msg.as_bytes());
        let token = format!("pv_{}", to_hex(&mac[..16]));
        let lease = TaskPreviewLease {
            token: token.clone(),
            task_id: task_id.to_string(),
            tenant_id: tenant_id.to_string(),
            port,
            upstream_addr: upstream_addr.to_string(),
            created_at_secs: now,
            expires_at_secs: expires,
        };
        let mut guard = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, l| l.expires_at_secs > now);
        if guard.len() >= MAX_PREVIEW_LEASES_GLOBAL {
            return Err(format!(
                "Global preview lease limit reached ({})",
                MAX_PREVIEW_LEASES_GLOBAL
            ));
        }
        let task_count = guard.values().filter(|l| l.task_id == task_id).count();
        if task_count >= MAX_PREVIEW_LEASES_PER_TASK {
            return Err(format!(
                "Per-task preview lease limit reached ({}) for task '{}'",
                MAX_PREVIEW_LEASES_PER_TASK, task_id
            ));
        }
        guard.insert(token, lease.clone());
        Ok(lease)
    }

    pub fn lookup_valid(&self, token: &str, now_secs: u64) -> Option<TaskPreviewLease> {
        let mut guard = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, l| l.expires_at_secs > now_secs);
        for (k, v) in guard.iter() {
            if constant_time_eq(k, token) {
                return Some(v.clone());
            }
        }
        None
    }

    pub fn revoke_for_task(&self, task_id: &str) -> usize {
        let mut guard = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|_, l| l.task_id != task_id);
        before.saturating_sub(guard.len())
    }

    pub fn list_for_task(&self, task_id: &str, now_secs: u64) -> Vec<TaskPreviewLease> {
        let guard = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|l| l.task_id == task_id && l.expires_at_secs > now_secs)
            .cloned()
            .collect()
    }

    pub fn reap_expired(&self, now_secs: u64) -> usize {
        let mut guard = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|_, l| l.expires_at_secs > now_secs);
        before.saturating_sub(guard.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_store_create_lookup_revoke_and_expire() {
        let store = TaskPreviewStore::new();
        let lease = store
            .create_preview("task_1", "acme", 3000, "127.0.0.1:41234", 60)
            .unwrap();
        assert!(lease.token.starts_with("pv_"));
        assert!(store.lookup_valid(&lease.token, lease.created_at_secs).is_some());
        assert!(store.lookup_valid(&lease.token, lease.expires_at_secs + 1).is_none());

        let lease2 = store
            .create_preview("task_1", "acme", 8080, "127.0.0.1:41235", 600)
            .unwrap();
        assert_eq!(store.revoke_for_task("task_1"), 1);
        assert!(store.lookup_valid(&lease2.token, lease2.created_at_secs).is_none());
    }

    #[test]
    fn preview_store_enforces_per_task_and_global_lease_caps() {
        let store = TaskPreviewStore::new();

        // Fill per-task cap (8)
        for i in 0..MAX_PREVIEW_LEASES_PER_TASK {
            let res = store.create_preview(
                "task_cap",
                "acme",
                3000 + i as u16,
                "127.0.0.1:40000",
                600,
            );
            assert!(res.is_ok(), "lease {} for task_cap should succeed", i);
        }
        assert!(
            store
                .create_preview("task_cap", "acme", 4000, "127.0.0.1:40000", 600)
                .is_err(),
            "9th lease for same task must be rejected"
        );

        // Fill remaining global cap (128 total across tasks)
        let remaining = MAX_PREVIEW_LEASES_GLOBAL - MAX_PREVIEW_LEASES_PER_TASK;
        for i in 0..remaining {
            let task = format!("task_global_{}", i / MAX_PREVIEW_LEASES_PER_TASK);
            let res = store.create_preview(&task, "acme", 5000, "127.0.0.1:40000", 600);
            assert!(res.is_ok(), "global lease {} should succeed", i);
        }
        assert!(
            store
                .create_preview("task_overflow", "acme", 5000, "127.0.0.1:40000", 600)
                .is_err(),
            "129th global lease must be rejected"
        );

        // Revoking a task frees slots
        assert_eq!(store.revoke_for_task("task_cap"), MAX_PREVIEW_LEASES_PER_TASK);
        assert!(
            store
                .create_preview("task_after_revoke", "acme", 5000, "127.0.0.1:40000", 600)
                .is_ok()
        );
    }

    #[test]
    fn preview_store_reaps_expired_before_enforcing_caps() {
        let store = TaskPreviewStore::new();
        {
            let mut guard = store.leases.lock().unwrap();
            for i in 0..MAX_PREVIEW_LEASES_PER_TASK {
                let tok = format!("pv_expired_{}", i);
                guard.insert(
                    tok.clone(),
                    TaskPreviewLease {
                        token: tok,
                        task_id: "task_exp".to_string(),
                        tenant_id: "acme".to_string(),
                        port: 3000 + i as u16,
                        upstream_addr: "127.0.0.1:40000".to_string(),
                        created_at_secs: 1,
                        expires_at_secs: 2,
                    },
                );
            }
        }
        assert!(
            store
                .create_preview("task_exp", "acme", 8000, "127.0.0.1:40000", 60)
                .is_ok(),
            "expired leases must be reaped before counting against cap"
        );
    }
}
