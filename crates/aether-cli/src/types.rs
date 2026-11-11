use std::collections::{BTreeMap, HashMap};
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
pub struct MemoryStats {
    pub total: u64,
    pub free: u64,
    pub used: u64,
    pub active: u64,
    pub reclaimable: u64,
    pub percentage: f64,
}

impl ToJson for MemoryStats {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("total".to_string(), self.total.to_json());
        map.insert("free".to_string(), self.free.to_json());
        map.insert("used".to_string(), self.used.to_json());
        map.insert("active".to_string(), self.active.to_json());
        map.insert("reclaimable".to_string(), self.reclaimable.to_json());
        map.insert("percentage".to_string(), self.percentage.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for MemoryStats {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(MemoryStats {
            total: val.get_or_default("total"),
            free: val.get_or_default("free"),
            used: val.get_or_default("used"),
            active: val.get_or_default("active"),
            reclaimable: val.get_or_default("reclaimable"),
            percentage: val.get_or_default("percentage"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub cpu: f64,
    pub mem: f64,
    pub rss: u64,
    pub state: String,
    pub command: String,
    pub name: String,
    pub started_at: Option<String>,
    pub uptime: Option<u64>,
}

impl ToJson for ProcessInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("pid".to_string(), self.pid.to_json());
        map.insert("ppid".to_string(), self.ppid.to_json());
        map.insert("cpu".to_string(), self.cpu.to_json());
        map.insert("mem".to_string(), self.mem.to_json());
        map.insert("rss".to_string(), self.rss.to_json());
        map.insert("state".to_string(), self.state.to_json());
        map.insert("command".to_string(), self.command.to_json());
        map.insert("name".to_string(), self.name.to_json());
        if let Some(v) = &self.started_at {
            map.insert("startedAt".to_string(), v.to_json());
        }
        if let Some(v) = &self.uptime {
            map.insert("uptime".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for ProcessInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ProcessInfo {
            pid: val.get_or_default("pid"),
            ppid: val.get_or_default("ppid"),
            cpu: val.get_or_default("cpu"),
            mem: val.get_or_default("mem"),
            rss: val.get_or_default("rss"),
            state: val.get_or_default("state"),
            command: val.get_or_default("command"),
            name: val.get_or_default("name"),
            started_at: val.get_as_opt("startedAt")?,
            uptime: val.get_as_opt("uptime")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub r#type: String,
    pub local: String,
    pub remote: String,
    pub state: String,
}

impl ToJson for ConnectionInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("protocol".to_string(), self.protocol.to_json());
        map.insert("type".to_string(), self.r#type.to_json());
        map.insert("local".to_string(), self.local.to_json());
        map.insert("remote".to_string(), self.remote.to_json());
        map.insert("state".to_string(), self.state.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for ConnectionInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ConnectionInfo {
            protocol: val.get_or_default("protocol"),
            r#type: val.get_or_default("type"),
            local: val.get_or_default("local"),
            remote: val.get_or_default("remote"),
            state: val.get_or_default("state"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct InstanceInfo {
    pub id: String,
    pub name: Option<String>,
    pub package: Option<String>,
    pub version: String,
    pub status: String,
    pub pid: Option<u32>,
    pub image: String,
    pub command: Vec<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub log_path: String,
    pub sandbox_id: Option<u32>,
    pub cpu: f64,
    pub mem: f64,
    pub rss: u64,
    pub ports: Option<HashMap<String, String>>,
    pub started_at: Option<String>,
    pub uptime: Option<u64>,
    pub health_status: Option<String>,
    pub replicas: Option<aether_common::system::ReplicasConfig>,
    pub replica_sandboxes: Option<Vec<u32>>,
    pub replica_details: Option<Vec<ReplicaInfo>>,
    pub last_exit_code: Option<i32>,
    pub crash_diagnosis: Option<String>,
}

impl ToJson for InstanceInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), self.id.to_json());
        if let Some(v) = &self.name {
            map.insert("name".to_string(), v.to_json());
        }
        if let Some(v) = &self.package {
            map.insert("package".to_string(), v.to_json());
        }
        map.insert("version".to_string(), self.version.to_json());
        map.insert("status".to_string(), self.status.to_json());
        if let Some(v) = &self.pid {
            map.insert("pid".to_string(), v.to_json());
        }
        map.insert("image".to_string(), self.image.to_json());
        map.insert("command".to_string(), self.command.to_json());
        map.insert("domains".to_string(), self.domains.to_json());
        map.insert("ips".to_string(), self.ips.to_json());
        map.insert("logPath".to_string(), self.log_path.to_json());
        if let Some(v) = &self.sandbox_id {
            map.insert("sandboxId".to_string(), v.to_json());
        }
        map.insert("cpu".to_string(), self.cpu.to_json());
        map.insert("mem".to_string(), self.mem.to_json());
        map.insert("rss".to_string(), self.rss.to_json());
        if let Some(v) = &self.ports {
            map.insert("ports".to_string(), v.to_json());
        }
        if let Some(v) = &self.started_at {
            map.insert("startedAt".to_string(), v.to_json());
        }
        if let Some(v) = &self.uptime {
            map.insert("uptime".to_string(), v.to_json());
        }
        if let Some(v) = &self.health_status {
            map.insert("healthStatus".to_string(), v.to_json());
        }
        if let Some(v) = &self.replicas {
            map.insert("replicas".to_string(), v.to_json());
        }
        if let Some(v) = &self.replica_sandboxes {
            map.insert("replicaSandboxes".to_string(), v.to_json());
        }
        if let Some(v) = &self.replica_details {
            map.insert("replicaDetails".to_string(), v.to_json());
        }
        if let Some(v) = &self.last_exit_code {
            map.insert("lastExitCode".to_string(), v.to_json());
        }
        if let Some(v) = &self.crash_diagnosis {
            map.insert("crashDiagnosis".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for InstanceInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(InstanceInfo {
            id: val.get_as("id")?,
            name: val.get_as_opt("name")?,
            package: val.get_as_opt("package")?,
            version: val.get_or_default("version"),
            status: val.get_or_default("status"),
            pid: val.get_as_opt("pid")?,
            image: val.get_or_default("image"),
            command: val.get_or_default("command"),
            domains: val.get_or_default("domains"),
            ips: val.get_or_default("ips"),
            log_path: val
                .get_flexible("logPath")
                .or_else(|| val.get_flexible("log_path"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            sandbox_id: val.get_as_opt("sandboxId")?,
            cpu: val.get_or_default("cpu"),
            mem: val.get_or_default("mem"),
            rss: val.get_or_default("rss"),
            ports: val.get_as_opt("ports")?,
            started_at: val.get_as_opt("startedAt")?,
            uptime: val.get_as_opt("uptime")?,
            health_status: val
                .get_flexible("healthStatus")
                .or_else(|| val.get_flexible("health_status"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
            replicas: val.get_as_opt("replicas")?,
            replica_sandboxes: val
                .get_flexible("replicaSandboxes")
                .or_else(|| val.get_flexible("replica_sandboxes"))
                .and_then(|v| Vec::<u32>::from_json(v).ok()),
            replica_details: val
                .get_flexible("replicaDetails")
                .or_else(|| val.get_flexible("replica_details"))
                .and_then(|v| Vec::<ReplicaInfo>::from_json(v).ok()),
            last_exit_code: val
                .get_flexible("lastExitCode")
                .or_else(|| val.get_flexible("last_exit_code"))
                .and_then(|v| i32::from_json(v).ok()),
            crash_diagnosis: val
                .get_flexible("crashDiagnosis")
                .or_else(|| val.get_flexible("crash_diagnosis"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
        })
    }
}

pub use aether_common::system::ReplicaInfo;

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
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub total: u64,
    pub available: u64,
    pub used: u64,
    pub percentage: f64,
}

impl ToJson for DiskInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("name".to_string(), self.name.to_json());
        map.insert("mountPoint".to_string(), self.mount_point.to_json());
        map.insert("total".to_string(), self.total.to_json());
        map.insert("available".to_string(), self.available.to_json());
        map.insert("used".to_string(), self.used.to_json());
        map.insert("percentage".to_string(), self.percentage.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for DiskInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(DiskInfo {
            name: val.get_or_default("name"),
            mount_point: val
                .get_flexible("mountPoint")
                .or_else(|| val.get_flexible("mount_point"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            total: val.get_or_default("total"),
            available: val.get_or_default("available"),
            used: val.get_or_default("used"),
            percentage: val.get_or_default("percentage"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub name: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
    pub started_at: Option<String>,
    pub uptime: Option<u64>,
}

impl ToJson for ServiceInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("name".to_string(), self.name.to_json());
        map.insert("load".to_string(), self.load.to_json());
        map.insert("active".to_string(), self.active.to_json());
        map.insert("sub".to_string(), self.sub.to_json());
        map.insert("description".to_string(), self.description.to_json());
        if let Some(v) = &self.started_at {
            map.insert("startedAt".to_string(), v.to_json());
        }
        if let Some(v) = &self.uptime {
            map.insert("uptime".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for ServiceInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ServiceInfo {
            name: val.get_or_default("name"),
            load: val.get_or_default("load"),
            active: val.get_or_default("active"),
            sub: val.get_or_default("sub"),
            description: val.get_or_default("description"),
            started_at: val.get_as_opt("startedAt")?,
            uptime: val.get_as_opt("uptime")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct NpmConfig {
    pub registries: HashMap<String, NpmRegistryConfig>,
    pub organizations: HashMap<String, String>,
}

impl ToJson for NpmConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("registries".to_string(), self.registries.to_json());
        map.insert("organizations".to_string(), self.organizations.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for NpmConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(NpmConfig {
            registries: val.get_or_default("registries"),
            organizations: val.get_or_default("organizations"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct NpmRegistryConfig {
    pub url: String,
    pub token: Option<String>,
}

impl ToJson for NpmRegistryConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("url".to_string(), self.url.to_json());
        if let Some(v) = &self.token {
            map.insert("token".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for NpmRegistryConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(NpmRegistryConfig {
            url: val.get_as("url")?,
            token: val.get_as_opt("token")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct StateResponse {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub cpu_percentages: Vec<f64>,
    pub memory_stats: MemoryStats,
    pub processes: Vec<ProcessInfo>,
    pub instances: Vec<InstanceInfo>,
    pub services: Vec<ServiceInfo>,
    pub selected_connections: Vec<ConnectionInfo>,
    pub instance_log_lines: Vec<String>,
    pub aether_log_lines: Vec<String>,
    pub instance_history: Vec<UsageSample>,
    pub instance_network_history: Vec<String>,
    pub load_average: Vec<f64>,
    pub started_at: Option<String>,
    pub uptime: Option<u64>,
    pub disks: Vec<DiskInfo>,
    pub configured_runtime: String,
    pub api_bind: String,
    pub instances_path: String,
    pub cpu_limit: Option<f64>,
    pub memory_limit: Option<String>,
    pub has_podman: bool,
    pub has_docker: bool,
    pub npm: NpmConfig,
    pub packages: Vec<PackageInfo>,
    pub certificates: Option<Vec<CertificateInfo>>,
}

impl ToJson for StateResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("hostname".to_string(), self.hostname.to_json());
        map.insert("osName".to_string(), self.os_name.to_json());
        map.insert("osVersion".to_string(), self.os_version.to_json());
        map.insert("cpuPercentages".to_string(), self.cpu_percentages.to_json());
        map.insert("memoryStats".to_string(), self.memory_stats.to_json());
        map.insert("processes".to_string(), self.processes.to_json());
        map.insert("instances".to_string(), self.instances.to_json());
        map.insert("services".to_string(), self.services.to_json());
        map.insert(
            "selectedConnections".to_string(),
            self.selected_connections.to_json(),
        );
        map.insert(
            "instanceLogLines".to_string(),
            self.instance_log_lines.to_json(),
        );
        map.insert(
            "aetherLogLines".to_string(),
            self.aether_log_lines.to_json(),
        );
        map.insert(
            "instanceHistory".to_string(),
            self.instance_history.to_json(),
        );
        map.insert(
            "instanceNetworkHistory".to_string(),
            self.instance_network_history.to_json(),
        );
        map.insert("loadAverage".to_string(), self.load_average.to_json());
        if let Some(v) = &self.started_at {
            map.insert("startedAt".to_string(), v.to_json());
        }
        if let Some(v) = &self.uptime {
            map.insert("uptime".to_string(), v.to_json());
        }
        map.insert("disks".to_string(), self.disks.to_json());
        map.insert(
            "configuredRuntime".to_string(),
            self.configured_runtime.to_json(),
        );
        map.insert("apiBind".to_string(), self.api_bind.to_json());
        map.insert("instancesPath".to_string(), self.instances_path.to_json());
        if let Some(v) = &self.cpu_limit {
            map.insert("cpuLimit".to_string(), v.to_json());
        }
        if let Some(v) = &self.memory_limit {
            map.insert("memoryLimit".to_string(), v.to_json());
        }
        map.insert("hasPodman".to_string(), self.has_podman.to_json());
        map.insert("hasDocker".to_string(), self.has_docker.to_json());
        map.insert("npm".to_string(), self.npm.to_json());
        map.insert("packages".to_string(), self.packages.to_json());
        if let Some(v) = &self.certificates {
            map.insert("certificates".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for StateResponse {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(StateResponse {
            hostname: val.get_or_default("hostname"),
            os_name: val
                .get_flexible("osName")
                .or_else(|| val.get_flexible("os_name"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            os_version: val
                .get_flexible("osVersion")
                .or_else(|| val.get_flexible("os_version"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            cpu_percentages: val.get_or_default("cpuPercentages"),
            memory_stats: val.get_as("memoryStats")?,
            processes: val.get_or_default("processes"),
            instances: val.get_or_default("instances"),
            services: val.get_or_default("services"),
            selected_connections: val
                .get_flexible("selectedConnections")
                .or_else(|| val.get_flexible("selected_connections"))
                .and_then(|v| Vec::<ConnectionInfo>::from_json(v).ok())
                .unwrap_or_default(),
            instance_log_lines: val
                .get_flexible("instanceLogLines")
                .or_else(|| val.get_flexible("instance_log_lines"))
                .and_then(|v| Vec::<String>::from_json(v).ok())
                .unwrap_or_default(),
            aether_log_lines: val
                .get_flexible("aetherLogLines")
                .or_else(|| val.get_flexible("aether_log_lines"))
                .and_then(|v| Vec::<String>::from_json(v).ok())
                .unwrap_or_default(),
            instance_history: val
                .get_flexible("instanceHistory")
                .or_else(|| val.get_flexible("instance_history"))
                .and_then(|v| Vec::<UsageSample>::from_json(v).ok())
                .unwrap_or_default(),
            instance_network_history: val
                .get_flexible("instanceNetworkHistory")
                .or_else(|| val.get_flexible("instance_network_history"))
                .and_then(|v| Vec::<String>::from_json(v).ok())
                .unwrap_or_default(),
            load_average: val
                .get_flexible("loadAverage")
                .or_else(|| val.get_flexible("load_average"))
                .and_then(|v| Vec::<f64>::from_json(v).ok())
                .unwrap_or_default(),
            started_at: val.get_as_opt("startedAt")?,
            uptime: val.get_as_opt("uptime")?,
            disks: val.get_or_default("disks"),
            configured_runtime: val
                .get_flexible("configuredRuntime")
                .or_else(|| val.get_flexible("configured_runtime"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            api_bind: val
                .get_flexible("apiBind")
                .or_else(|| val.get_flexible("api_bind"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            instances_path: val
                .get_flexible("instancesPath")
                .or_else(|| val.get_flexible("instances_path"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            cpu_limit: val.get_as_opt("cpuLimit")?,
            memory_limit: val.get_as_opt("memoryLimit")?,
            has_podman: val
                .get_flexible("hasPodman")
                .or_else(|| val.get_flexible("has_podman"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            has_docker: val
                .get_flexible("hasDocker")
                .or_else(|| val.get_flexible("has_docker"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            npm: val.get_as_opt("npm")?.unwrap_or_default(),
            packages: val.get_or_default("packages"),
            certificates: val.get_as_opt("certificates")?,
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
pub struct NpmViewResponse {
    pub success: bool,
    pub error: Option<String>,
    pub data: Option<ConfigValue>,
}

impl ToJson for NpmViewResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(v) = &self.error {
            map.insert("error".to_string(), v.to_json());
        }
        if let Some(v) = &self.data {
            map.insert("data".to_string(), v.clone());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for NpmViewResponse {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(NpmViewResponse {
            success: val.get_or_default("success"),
            error: val.get_as_opt("error")?,
            data: val.get("data").cloned(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct CertificateInfo {
    pub name: String,
    pub expiration: String,
    pub domains: Vec<String>,
}

impl ToJson for CertificateInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = BTreeMap::new();
        map.insert("name".to_string(), self.name.to_json());
        map.insert("expiration".to_string(), self.expiration.to_json());
        map.insert("domains".to_string(), self.domains.to_json());
        ConfigValue::Object(map)
    }
}

impl FromJson for CertificateInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(CertificateInfo {
            name: val.get_or_default("name"),
            expiration: val.get_or_default("expiration"),
            domains: val.get_or_default("domains"),
        })
    }
}
