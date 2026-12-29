use aether_common::system;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

#[derive(Debug, Clone)]
pub enum DaemonEvent {
    Connected {
        version: String,
        timestamp: u64,
    },
    InstanceStatusChanged {
        id: String,
        status: String,
        pid: Option<u32>,
        started_at: Option<String>,
        uptime: Option<u64>,
    },
    InstanceHealthChanged {
        id: String,
        health_status: String,
        message: Option<String>,
    },
    InstanceRegistryUpdated {
        count: usize,
    },
    RollingUpdateProgress {
        id: String,
        stage: String,
        message: String,
        percent: Option<u8>,
    },
    ProcessExited {
        pid: u32,
        instance_id: Option<String>,
        exit_code: Option<i32>,
    },
    SystemMetricsTick {
        cpu_percentages: Vec<f64>,
        ram_used: u64,
        ram_total: u64,
    },
}

impl ToJson for DaemonEvent {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        match self {
            DaemonEvent::Connected { version, timestamp } => {
                map.insert("type".to_string(), "Connected".to_json());
                let mut data = BTreeMap::new();
                data.insert("version".to_string(), version.to_json());
                data.insert("timestamp".to_string(), timestamp.to_json());
                map.insert("data".to_string(), ConfigValue::Object(data));
            }
            DaemonEvent::InstanceStatusChanged {
                id,
                status,
                pid,
                started_at,
                uptime,
            } => {
                map.insert("type".to_string(), "InstanceStatusChanged".to_json());
                let mut data = BTreeMap::new();
                data.insert("id".to_string(), id.to_json());
                data.insert("status".to_string(), status.to_json());
                if let Some(v) = pid {
                    data.insert("pid".to_string(), v.to_json());
                }
                if let Some(v) = started_at {
                    data.insert("startedAt".to_string(), v.to_json());
                }
                if let Some(v) = uptime {
                    data.insert("uptime".to_string(), v.to_json());
                }
                map.insert("data".to_string(), ConfigValue::Object(data));
            }
            DaemonEvent::InstanceHealthChanged {
                id,
                health_status,
                message,
            } => {
                map.insert("type".to_string(), "InstanceHealthChanged".to_json());
                let mut data = BTreeMap::new();
                data.insert("id".to_string(), id.to_json());
                data.insert("healthStatus".to_string(), health_status.to_json());
                if let Some(v) = message {
                    data.insert("message".to_string(), v.to_json());
                }
                map.insert("data".to_string(), ConfigValue::Object(data));
            }
            DaemonEvent::InstanceRegistryUpdated { count } => {
                map.insert("type".to_string(), "InstanceRegistryUpdated".to_json());
                let mut data = BTreeMap::new();
                data.insert("count".to_string(), count.to_json());
                map.insert("data".to_string(), ConfigValue::Object(data));
            }
            DaemonEvent::RollingUpdateProgress {
                id,
                stage,
                message,
                percent,
            } => {
                map.insert("type".to_string(), "RollingUpdateProgress".to_json());
                let mut data = BTreeMap::new();
                data.insert("id".to_string(), id.to_json());
                data.insert("stage".to_string(), stage.to_json());
                data.insert("message".to_string(), message.to_json());
                if let Some(v) = percent {
                    data.insert("percent".to_string(), v.to_json());
                }
                map.insert("data".to_string(), ConfigValue::Object(data));
            }
            DaemonEvent::ProcessExited {
                pid,
                instance_id,
                exit_code,
            } => {
                map.insert("type".to_string(), "ProcessExited".to_json());
                let mut data = BTreeMap::new();
                data.insert("pid".to_string(), pid.to_json());
                if let Some(v) = instance_id {
                    data.insert("instanceId".to_string(), v.to_json());
                }
                if let Some(v) = exit_code {
                    data.insert("exitCode".to_string(), v.to_json());
                }
                map.insert("data".to_string(), ConfigValue::Object(data));
            }
            DaemonEvent::SystemMetricsTick {
                cpu_percentages,
                ram_used,
                ram_total,
            } => {
                map.insert("type".to_string(), "SystemMetricsTick".to_json());
                let mut data = BTreeMap::new();
                data.insert("cpuPercentages".to_string(), cpu_percentages.to_json());
                data.insert("ramUsed".to_string(), ram_used.to_json());
                data.insert("ramTotal".to_string(), ram_total.to_json());
                map.insert("data".to_string(), ConfigValue::Object(data));
            }
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for DaemonEvent {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let event_type: String = val.get_as("type")?;
        let data = val
            .get_flexible("data")
            .cloned()
            .unwrap_or(ConfigValue::Null);
        match event_type.as_str() {
            "Connected" => Ok(DaemonEvent::Connected {
                version: data.get_as("version")?,
                timestamp: data.get_or_default("timestamp"),
            }),
            "InstanceStatusChanged" => Ok(DaemonEvent::InstanceStatusChanged {
                id: data.get_as("id")?,
                status: data.get_as("status")?,
                pid: data.get_as_opt("pid")?,
                started_at: data.get_as_opt("startedAt")?,
                uptime: data.get_as_opt("uptime")?,
            }),
            "InstanceHealthChanged" => Ok(DaemonEvent::InstanceHealthChanged {
                id: data.get_as("id")?,
                health_status: data
                    .get_flexible("healthStatus")
                    .or_else(|| data.get_flexible("health_status"))
                    .and_then(|v| v.as_str().map(|s| s.to_string()))
                    .ok_or_else(|| "missing healthStatus".to_string())?,
                message: data.get_as_opt("message")?,
            }),
            "InstanceRegistryUpdated" => Ok(DaemonEvent::InstanceRegistryUpdated {
                count: data.get_or_default("count"),
            }),
            "RollingUpdateProgress" => Ok(DaemonEvent::RollingUpdateProgress {
                id: data.get_as("id")?,
                stage: data.get_as("stage")?,
                message: data.get_as("message")?,
                percent: data.get_as_opt("percent")?,
            }),
            "ProcessExited" => Ok(DaemonEvent::ProcessExited {
                pid: data.get_as("pid")?,
                instance_id: data.get_as_opt("instanceId")?,
                exit_code: data.get_as_opt("exitCode")?,
            }),
            "SystemMetricsTick" => Ok(DaemonEvent::SystemMetricsTick {
                cpu_percentages: data.get_or_default("cpuPercentages"),
                ram_used: data.get_or_default("ramUsed"),
                ram_total: data.get_or_default("ramTotal"),
            }),
            other => Err(format!("unknown daemon event type: {}", other).into()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UsageSample {
    pub timestamp: u64,
    pub cpu: f64,
    pub rss: u64,
}

impl ToJson for UsageSample {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("timestamp".to_string(), self.timestamp.to_json());
        map.insert("cpu".to_string(), self.cpu.to_json());
        map.insert("rss".to_string(), self.rss.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for UsageSample {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(UsageSample {
            timestamp: val.get_or_default("timestamp"),
            cpu: val.get_or_default("cpu"),
            rss: val.get_or_default("rss"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct PackageInstanceInfo {
    pub name: String,
    pub version: String,
}

impl ToJson for PackageInstanceInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("name".to_string(), self.name.to_json());
        map.insert("version".to_string(), self.version.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for PackageInstanceInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(PackageInstanceInfo {
            name: val.get_or_default("name"),
            version: val.get_or_default("version"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct PackageInfo {
    pub name: String,
    pub source: String,
    pub instance_count: usize,
    pub instances: Vec<PackageInstanceInfo>,
}

impl ToJson for PackageInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("name".to_string(), self.name.to_json());
        map.insert("source".to_string(), self.source.to_json());
        map.insert("instanceCount".to_string(), self.instance_count.to_json());
        map.insert("instances".to_string(), self.instances.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for PackageInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(PackageInfo {
            name: val.get_or_default("name"),
            source: val.get_or_default("source"),
            instance_count: val
                .get_flexible("instanceCount")
                .or_else(|| val.get_flexible("instance_count"))
                .and_then(|v| v.as_usize())
                .unwrap_or(0),
            instances: val.get_or_default("instances"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ActionResponse {
    pub success: bool,
    pub error: Option<String>,
}

impl ToJson for ActionResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(v) = &self.error {
            map.insert("error".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for ActionResponse {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ActionResponse {
            success: val.get_or_default("success"),
            error: val.get_as_opt("error")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct StartInstanceResponse {
    pub success: bool,
    pub error: Option<String>,
    pub cert_check_failed: Option<bool>,
    pub missing_domains: Option<Vec<String>>,
}

impl ToJson for StartInstanceResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(v) = &self.error {
            map.insert("error".to_string(), v.to_json());
        }
        if let Some(v) = &self.cert_check_failed {
            map.insert("certCheckFailed".to_string(), v.to_json());
        }
        if let Some(v) = &self.missing_domains {
            map.insert("missingDomains".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for StartInstanceResponse {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(StartInstanceResponse {
            success: val.get_or_default("success"),
            error: val.get_as_opt("error")?,
            cert_check_failed: val
                .get_flexible("certCheckFailed")
                .or_else(|| val.get_flexible("cert_check_failed"))
                .and_then(|v| v.as_bool()),
            missing_domains: val
                .get_flexible("missingDomains")
                .or_else(|| val.get_flexible("missing_domains"))
                .and_then(|v| Vec::<String>::from_json(v).ok()),
        })
    }
}

pub const SIGN_IN_WINDOW_SECS: u64 = 60;
pub const SIGN_IN_MAX_FAILURES: usize = 10;
const SIGN_IN_MAX_TRACKED_KEYS: usize = 1024;

pub struct SignInRateLimiter {
    failures: Mutex<HashMap<String, Vec<u64>>>,
}

impl Default for SignInRateLimiter {
    fn default() -> Self {
        Self::new()
    }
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
            if guard.len() >= SIGN_IN_MAX_TRACKED_KEYS
                && let Some(victim) = guard
                    .iter()
                    .min_by_key(|(_, v)| {
                        (
                            v.iter().copied().max().unwrap_or(0),
                            v.iter().copied().min().unwrap_or(0),
                        )
                    })
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&victim);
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
    pub cached_snapshot: Arc<BTreeMap<String, ConfigValue>>,
    pub last_client_active: std::sync::atomic::AtomicU64,
    pub updating_instances: Arc<Mutex<HashSet<String>>>,
    pub registry_lock: Arc<Mutex<()>>,
    pub client_wants_services: std::sync::atomic::AtomicBool,
    pub client_wants_processes: std::sync::atomic::AtomicBool,
    pub last_crash_restart: HashMap<String, Instant>,
    pub replica_crash_state: HashMap<String, (u32, u64)>,
    pub restarting_instances: HashSet<String>,
    pub event_tx: webergency_stack_core::rt::sync::broadcast::Sender<DaemonEvent>,
    pub identity: Arc<system::IdentityStore>,
    pub machine_token: Option<String>,
    pub sign_in_limiter: Arc<SignInRateLimiter>,
    pub argon2_semaphore: Arc<webergency_stack_core::rt::sync::Semaphore>,
    pub cancel_token: webergency_stack_core::rt::sync::CancellationToken,
    pub task_sessions: Arc<Mutex<HashMap<String, Arc<system::TaskSessionHandle>>>>,
    pub task_quota: Arc<system::TaskQuotaTracker>,
    pub job_store: Arc<system::JobStore>,
    pub schedule_store: Arc<system::ScheduleStore>,
    pub metering: Arc<system::MeteringStore>,
    pub task_previews: Arc<system::TaskPreviewStore>,
    pub job_log_channels:
        Arc<Mutex<HashMap<String, webergency_stack_core::rt::sync::broadcast::Sender<String>>>>,
}

pub fn read_state(state: &Arc<RwLock<DaemonState>>) -> std::sync::RwLockReadGuard<'_, DaemonState> {
    state
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn write_state(
    state: &Arc<RwLock<DaemonState>>,
) -> std::sync::RwLockWriteGuard<'_, DaemonState> {
    state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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

pub fn try_mark_instance_updating(state: &Arc<RwLock<DaemonState>>, instance_id: &str) -> bool {
    let updating_arc = {
        let s = read_state(state);
        s.updating_instances.clone()
    };
    let mut guard = updating_arc.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(instance_id.to_string())
}

pub fn mark_instance_updating(state: &Arc<RwLock<DaemonState>>, instance_id: &str) {
    let _ = try_mark_instance_updating(state, instance_id);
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
    new_snapshot.insert("instances".into(), instances.to_json());
    new_snapshot.insert("packages".into(), packages.to_json());
    state_write.cached_snapshot = Arc::new(new_snapshot);
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
