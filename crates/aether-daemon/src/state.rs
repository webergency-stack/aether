use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};
use aether_common::system;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type", content = "data")]
pub enum DaemonEvent {
    Connected { version: String, timestamp: u64 },
    InstanceStatusChanged {
        id: String,
        status: String,
        pid: Option<u32>,
        #[serde(rename = "startedAt", alias = "started_at", skip_serializing_if = "Option::is_none")]
        started_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uptime: Option<u64>,
    },
    InstanceHealthChanged { id: String, health_status: String, message: Option<String> },
    InstanceRegistryUpdated { count: usize },
    RollingUpdateProgress { id: String, stage: String, message: String, percent: Option<u8> },
    ProcessExited { pid: u32, instance_id: Option<String>, exit_code: Option<i32> },
    SystemMetricsTick { cpu_percentages: Vec<f64>, ram_used: u64, ram_total: u64 },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UsageSample {
    pub timestamp: u64,
    pub cpu: f64,
    pub rss: u64,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PackageInstanceInfo {
    pub name: String,
    pub version: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PackageInfo {
    pub name: String,
    pub source: String,
    pub instance_count: usize,
    pub instances: Vec<PackageInstanceInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartInstanceResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_check_failed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_domains: Option<Vec<String>>,
}

pub const SIGN_IN_WINDOW_SECS: u64 = 60;
pub const SIGN_IN_MAX_FAILURES: usize = 10;
const SIGN_IN_MAX_TRACKED_KEYS: usize = 1024;

pub struct SignInRateLimiter {
    failures: Mutex<HashMap<String, Vec<u64>>>,
}

impl SignInRateLimiter {
    pub fn new() -> Self {
        Self {
            failures: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_allowed(&self, key: &str, now_secs: u64) -> bool {
        let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now_secs.saturating_sub(SIGN_IN_WINDOW_SECS);
        if let Some(entries) = guard.get_mut(key) {
            entries.retain(|&ts| ts > cutoff);
            let allowed = entries.len() < SIGN_IN_MAX_FAILURES;
            if entries.is_empty() {
                guard.remove(key);
            }
            allowed
        } else {
            true
        }
    }

    pub fn record_failure(&self, key: &str, now_secs: u64) -> bool {
        let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now_secs.saturating_sub(SIGN_IN_WINDOW_SECS);
        if guard.len() >= SIGN_IN_MAX_TRACKED_KEYS && !guard.contains_key(key) {
            guard.retain(|_, v| {
                v.retain(|&ts| ts > cutoff);
                !v.is_empty()
            });
            if guard.len() >= SIGN_IN_MAX_TRACKED_KEYS {
                if let Some(victim) = guard.keys().next().cloned() {
                    guard.remove(&victim);
                }
            }
        }
        let entries = guard.entry(key.to_string()).or_default();
        entries.retain(|&ts| ts > cutoff);
        entries.push(now_secs);
        entries.len() <= SIGN_IN_MAX_FAILURES
    }

    pub fn clear(&self, key: &str) {
        let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(key);
    }
}

pub struct DaemonState {
    pub instance_history: HashMap<String, Vec<UsageSample>>,
    pub instance_network_history: HashMap<String, Vec<String>>,
    pub previous_connections: HashMap<String, Vec<system::ConnectionInfo>>,
    pub instances: Arc<Vec<system::InstanceInfo>>,
    pub cached_snapshot: Arc<serde_json::Map<String, serde_json::Value>>,
    pub last_client_active: std::sync::atomic::AtomicU64,
    pub updating_instances: Arc<Mutex<HashSet<String>>>,
    pub client_wants_services: std::sync::atomic::AtomicBool,
    pub client_wants_processes: std::sync::atomic::AtomicBool,
    pub last_crash_restart: HashMap<String, Instant>,
    pub restarting_instances: HashSet<String>,
    pub event_tx: tokio::sync::broadcast::Sender<DaemonEvent>,
    pub identity: Arc<system::IdentityStore>,
    pub machine_token: Option<String>,
    pub sign_in_limiter: Arc<SignInRateLimiter>,
    pub argon2_semaphore: Arc<tokio::sync::Semaphore>,
}

pub fn read_state(state: &Arc<RwLock<DaemonState>>) -> std::sync::RwLockReadGuard<'_, DaemonState> {
    state.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn write_state(state: &Arc<RwLock<DaemonState>>) -> std::sync::RwLockWriteGuard<'_, DaemonState> {
    state.write().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn broadcast_event(state: &Arc<RwLock<DaemonState>>, event: DaemonEvent) {
    let s = read_state(state);
    let _ = s.event_tx.send(event);
}

pub fn is_instance_updating(state: &Arc<RwLock<DaemonState>>, instance_id: &str) -> bool {
    let updating_arc = {
        let s = read_state(state);
        s.updating_instances.clone()
    };
    let guard = updating_arc.lock().unwrap_or_else(|e| e.into_inner());
    guard.contains(instance_id)
}

pub fn any_instance_updating(state: &Arc<RwLock<DaemonState>>) -> bool {
    let updating_arc = {
        let s = read_state(state);
        s.updating_instances.clone()
    };
    let guard = updating_arc.lock().unwrap_or_else(|e| e.into_inner());
    !guard.is_empty()
}

pub fn mark_instance_updating(state: &Arc<RwLock<DaemonState>>, instance_id: &str) {
    let updating_arc = {
        let s = read_state(state);
        s.updating_instances.clone()
    };
    let mut guard = updating_arc.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(instance_id.to_string());
}

pub fn unmark_instance_updating(state: &Arc<RwLock<DaemonState>>, instance_id: &str) {
    let updating_arc = {
        let s = read_state(state);
        s.updating_instances.clone()
    };
    let mut guard = updating_arc.lock().unwrap_or_else(|e| e.into_inner());
    guard.remove(instance_id);
}

pub fn compute_packages_from_instances(instances: &[system::InstanceInfo]) -> Vec<PackageInfo> {
    let mut package_map: HashMap<String, Vec<PackageInstanceInfo>> = HashMap::new();
    for inst in instances {
        if let Some(ref pkg_name) = inst.package {
            package_map
                .entry(pkg_name.clone())
                .or_default()
                .push(PackageInstanceInfo {
                    name: inst.id.clone(),
                    version: inst.version.clone(),
                });
        }
    }
    package_map
        .into_iter()
        .map(|(name, inst_infos)| PackageInfo {
            name,
            source: "npm".to_string(),
            instance_count: inst_infos.len(),
            instances: inst_infos,
        })
        .collect()
}

pub async fn sync_instance_state(state: &Arc<RwLock<DaemonState>>) {
    let instances = system::list_instances(&[]).await;
    let packages = compute_packages_from_instances(&instances);

    let mut state_write = write_state(state);
    state_write.instances = Arc::new(instances.clone());

    let mut new_snapshot = (*state_write.cached_snapshot).clone();
    new_snapshot.insert(
        "instances".into(),
        serde_json::to_value(&instances).unwrap_or_default(),
    );
    new_snapshot.insert(
        "packages".into(),
        serde_json::to_value(&packages).unwrap_or_default(),
    );
    state_write.cached_snapshot = Arc::new(new_snapshot);
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
