use serde::{Serialize, Deserialize};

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
#[serde(rename_all = "camelCase")]
pub struct MemoryStats
{
    pub total       : u64,
    pub free        : u64,
    pub used        : u64,
    pub active      : u64,
    pub reclaimable : u64,
    pub percentage  : f64
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo
{
    pub pid     : u32,
    pub ppid    : u32,
    pub cpu     : f64,
    pub mem     : f64,
    pub rss     : u64,
    pub state   : String,
    pub command : String,
    pub name    : String,
    #[serde(rename = "startedAt", alias = "started_at", skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime  : Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionInfo
{
    pub protocol    : String,
    pub r#type      : String,
    pub local       : String,
    pub remote      : String,
    pub state       : String
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct InstanceInfo
{
    pub id          : String,
    pub name        : Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package     : Option<String>,
    pub version     : String,
    pub status      : String,
    pub pid         : Option<u32>,
    pub image       : String,
    pub command     : Vec<String>,
    pub domains     : Vec<String>,
    pub ips         : Vec<String>,
    pub log_path    : String,
    pub sandbox_id  : Option<u32>,
    pub cpu         : f64,
    pub mem         : f64,
    pub rss         : u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ports       : Option<std::collections::HashMap<String, String>>,
    #[serde(rename = "startedAt", alias = "started_at", skip_serializing_if = "Option::is_none")]
    pub started_at  : Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime      : Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replicas    : Option<aether_common::system::ReplicasConfig>,
    #[serde(rename = "replicaSandboxes", alias = "replica_sandboxes", skip_serializing_if = "Option::is_none")]
    pub replica_sandboxes: Option<Vec<u32>>,
    #[serde(rename = "replicaDetails", alias = "replica_details", skip_serializing_if = "Option::is_none")]
    pub replica_details: Option<Vec<ReplicaInfo>>,
}

pub use aether_common::system::ReplicaInfo;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UsageSample
{
    pub timestamp   : u64,
    pub cpu         : f64,
    pub rss         : u64
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo
{
    pub name        : String,
    pub mount_point : String,
    pub total       : u64,
    pub available   : u64,
    pub used        : u64,
    pub percentage  : f64
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInfo
{
    pub name        : String,
    pub load        : String,
    pub active      : String,
    pub sub         : String,
    pub description : String,
    #[serde(rename = "startedAt", alias = "started_at", skip_serializing_if = "Option::is_none")]
    pub started_at  : Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime      : Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct NpmConfig
{
    pub registries: std::collections::HashMap<String, NpmRegistryConfig>,
    pub organizations: std::collections::HashMap<String, String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NpmRegistryConfig
{
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StateResponse
{
    pub hostname            : String,
    pub os_name             : String,
    pub os_version          : String,
    pub cpu_percentages     : Vec<f64>,
    pub memory_stats        : MemoryStats,
    pub processes           : Vec<ProcessInfo>,
    pub instances           : Vec<InstanceInfo>,
    pub services            : Vec<ServiceInfo>,
    pub selected_connections: Vec<ConnectionInfo>,
    pub instance_log_lines  : Vec<String>,
    pub aether_log_lines    : Vec<String>,
    pub instance_history    : Vec<UsageSample>,
    pub instance_network_history : Vec<String>,
    pub load_average        : Vec<f64>,
    #[serde(rename = "startedAt", alias = "started_at", skip_serializing_if = "Option::is_none")]
    pub started_at          : Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime              : Option<u64>,
    pub disks               : Vec<DiskInfo>,
    pub configured_runtime  : String,
    pub api_bind            : String,
    pub instances_path      : String,
    pub cpu_limit           : Option<f64>,
    pub memory_limit        : Option<String>,
    pub has_podman          : bool,
    pub has_docker          : bool,
    pub npm                 : NpmConfig,
    pub packages            : Vec<PackageInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificates        : Option<Vec<CertificateInfo>>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PackageInstanceInfo {
    pub name: String,
    pub version: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PackageInfo {
    pub name: String,
    pub source: String,
    pub instance_count: usize,
    pub instances: Vec<PackageInstanceInfo>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct NpmViewResponse
{
    pub success : bool,
    pub error   : Option<String>,
    pub data    : Option<serde_json::Value>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub name: String,
    pub expiration: String,
    pub domains: Vec<String>,
}
