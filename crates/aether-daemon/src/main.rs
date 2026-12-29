#![allow(unused_parens)]

use crate::web::routing::{delete, get, post};
use crate::web::{Any, CorsLayer, Router, middleware};
use aether_common::system::System;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use webergency_stack_core::codec::ToJson;

use aether_common::system;

pub mod auth;
pub mod monitor;
pub mod procfs;
pub mod routes;
pub mod state;
pub mod web;

use crate::auth::auth_middleware;
use crate::monitor::{
    start_background_monitor, start_container_event_monitor, start_kmsg_egress_listener,
};
use crate::routes::certs::{handle_clear_certificate, handle_generate_certs};
use crate::routes::instances::{
    handle_create_instance, handle_disable_instance, handle_enable_instance,
    handle_get_instance_config_raw, handle_get_instance_env_example_raw,
    handle_get_instance_env_raw, handle_get_instance_ports, handle_instance_backup,
    handle_instance_logs, handle_instance_logs_stream, handle_instance_restore, handle_kill,
    handle_list_backups, handle_post_instance_config_raw, handle_post_instance_env_raw,
    handle_remove_instance, handle_resolve_version, handle_restart_instance, handle_scale_instance,
    handle_start, handle_stop, handle_update_instance, handle_update_instance_ports,
    handle_update_preview,
};
use crate::routes::network::{
    handle_get_allowlist, handle_instance_egress_get, handle_instance_egress_stream,
    handle_update_allowlist,
};
use crate::routes::system::{
    handle_audit_logs, handle_configure_runtime, handle_daemon_logs_stream,
    handle_delete_organization, handle_delete_registry, handle_doctor, handle_events_sse,
    handle_gc, handle_get_daemon_config_raw, handle_ingress_ca, handle_ingress_route_delete,
    handle_ingress_route_upsert, handle_ingress_status, handle_install_container_tool,
    handle_metrics, handle_npm_view, handle_post_daemon_config_raw, handle_runtime_install,
    handle_runtime_status, handle_save_config, handle_save_organization, handle_save_registry,
    handle_service_restart, handle_service_start, handle_service_stop, handle_state,
    handle_system_prune,
};
use crate::routes::jobs::{
    handle_job_cancel, handle_job_delete, handle_job_get, handle_job_list, handle_job_logs,
    handle_job_submit, spawn_job_worker_loop,
};
use crate::routes::schedules::{
    handle_schedule_create, handle_schedule_delete, handle_schedule_get, handle_schedule_list,
    handle_schedule_pause, handle_schedule_resume, handle_schedule_trigger,
    spawn_schedule_ticker_loop,
};
use crate::routes::tasks::{
    handle_task_create, handle_task_destroy, handle_task_download_archive,
    handle_task_download_file, handle_task_exec, handle_task_fork, handle_task_get,
    handle_task_list, handle_task_preview_create, handle_task_preview_delete,
    handle_task_read_files, handle_task_run, handle_task_templates, handle_task_upload_archive,
    handle_task_upload_file, handle_task_write_files, preview_dispatch_middleware,
};
use crate::routes::usage::{handle_usage_receipts, handle_usage_summary};
use crate::routes::users::{
    handle_create_api_key, handle_create_user, handle_list_api_keys, handle_list_users,
    handle_remove_user, handle_revoke_api_key, handle_set_role, handle_sign_in, handle_sign_out,
};
use crate::state::{DaemonState, SignInRateLimiter, read_state};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|a| a == "-v" || a == "--version" || a == "version") {
        println!("aether-daemon {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if std::env::args().any(|a| a == "-h" || a == "--help" || a == "help") {
        println!(
            "aether-daemon {} - Container Micro-PaaS & Pod Manager Daemon",
            env!("CARGO_PKG_VERSION")
        );
        println!("Usage: aether-daemon [--version] [--help]");
        return Ok(());
    }

    let _ = webergency_stack_core::sys::raise_fd_limit(65_536);

    let runtime = webergency_stack_core::rt::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(32)
        .enable_all()
        .thread_name("aether-worker")
        .build()?;

    runtime.block_on(async_main())?;
    Ok(())
}

pub fn default_web_server_config() -> crate::web::WebServerConfig {
    crate::web::WebServerConfig::new()
        .with_max_header_bytes(64 * 1024)
        .with_max_body_bytes(64 * 1024 * 1024)
        .with_keep_alive_idle_timeout(std::time::Duration::from_secs(60))
        .with_drain_timeout(std::time::Duration::from_secs(10))
}

pub fn acquire_daemon_pid_lock(
    config_dir: &std::path::Path,
) -> Result<webergency_stack_core::sys::daemon::PidFileLock, webergency_stack_core::error::SysError>
{
    use webergency_stack_core::error::SysError;
    use webergency_stack_core::sys::daemon::PidFileLock;

    if let Ok(custom) = std::env::var("AETHER_PID_FILE") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PidFileLock::acquire(std::path::Path::new(trimmed));
        }
    }

    let primary_path = config_dir.join("aether-daemon.pid");
    match PidFileLock::acquire(&primary_path) {
        Ok(lock) => Ok(lock),
        Err(SysError::Io {
            kind: std::io::ErrorKind::PermissionDenied,
            ..
        }) if config_dir == std::path::Path::new("/etc/aether") => {
            PidFileLock::acquire_for_app("aether", "aether-daemon")
        }
        Err(err) => Err(err),
    }
}

pub fn load_daemon_tls_acceptor(
    config: &system::AetherConfig,
) -> Result<Option<crate::web::TlsAcceptor>, String> {
    use webergency_stack_core::security::crypto::x509::{X509Certificate, parse_pkcs8_p384_pem};

    let cert_path = std::env::var("AETHER_TLS_CERT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| config.tls_cert.clone().filter(|s| !s.trim().is_empty()));
    let key_path = std::env::var("AETHER_TLS_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| config.tls_key.clone().filter(|s| !s.trim().is_empty()));

    let (cert_path, key_path) = match (cert_path, key_path) {
        (None, None) => return Ok(None),
        (Some(c), Some(k)) => (c, k),
        _ => {
            return Err(
                "Both tls_cert (AETHER_TLS_CERT) and tls_key (AETHER_TLS_KEY) must be configured together"
                    .to_string(),
            );
        }
    };

    let cert_pem = std::fs::read_to_string(&cert_path)
        .map_err(|e| format!("Failed to read TLS certificate {:?}: {}", cert_path, e))?;
    let key_pem = std::fs::read_to_string(&key_path)
        .map_err(|e| format!("Failed to read TLS private key {:?}: {}", key_path, e))?;

    let certs = X509Certificate::from_pem_bundle(&cert_pem).map_err(|e| {
        format!(
            "Failed to parse TLS certificate bundle {:?}: {}",
            cert_path, e
        )
    })?;
    if certs.is_empty() {
        return Err(format!(
            "No X.509 certificates found in PEM bundle {:?}",
            cert_path
        ));
    }
    let cert_chain_der: Vec<Vec<u8>> = certs.into_iter().map(|c| c.raw_der).collect();
    let keypair = parse_pkcs8_p384_pem(&key_pem).map_err(|e| {
        format!(
            "Failed to parse PKCS#8 P-384 private key {:?}: {} (Note: direct daemon TLS in core currently supports PKCS#8 P-384 keys only, not RSA/P-256; terminate TLS with aether-ingress in front of aether-daemon on loopback.)",
            key_path, e
        )
    })?;

    let server_cfg = crate::web::TlsServerConfig::new(cert_chain_der, keypair)
        .with_alpn_protocols(vec![b"http/1.1".to_vec()]);
    Ok(Some(crate::web::TlsAcceptor::new(server_cfg)))
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    let config_file = system::get_config_path();
    let config_dir = config_file
        .parent()
        .unwrap_or_else(|| std::path::Path::new("/etc/aether"));
    if !config_dir.exists() {
        let _ = std::fs::create_dir_all(config_dir);
    }

    let _pid_lock = acquire_daemon_pid_lock(config_dir)?;

    let shutdown = webergency_stack_core::sys::daemon::ShutdownCoordinator::new();
    shutdown.install_signal_handlers();
    let cancel_token = shutdown.cancellation_token();

    if !config_file.exists() {
        let _ = system::save_daemon_config(&system::AetherConfig::default());
    }

    let example_file = config_dir.join("aether.example.yml");
    if !example_file.exists() {
        let _ = std::fs::write(&example_file, include_str!("../../../aether.example.yml"));
    }

    let daemon_config = system::load_daemon_config();
    if daemon_config.cpu_limit.is_none() {
        println!(
            "Aether Daemon: CPU limit is unlimited. Set cpu_limit in /etc/aether/aether.yml to cap instances."
        );
    }
    if daemon_config.memory_limit.is_none() {
        println!(
            "Aether Daemon: Memory limit is unlimited. Set memory_limit in /etc/aether/aether.yml to cap instances."
        );
    }
    let instances_dir = std::path::Path::new(&daemon_config.instances_path);
    if !instances_dir.exists() {
        let _ = std::fs::create_dir_all(instances_dir);
    }

    system::startup_cleanup();
    system::setup_system_logrotate();
    system::ensure_host_firewall_rules();
    system::start_enabled_instances();

    let hostname = System::host_name().unwrap_or_else(|| "unknown".to_string());
    let os_name = System::name().unwrap_or_else(|| "Unknown".to_string());
    let os_version = System::os_version().unwrap_or_else(|| "Unknown".to_string());

    let has_podman = webergency_stack_core::sys::process::which_executable("podman").is_some();
    let has_docker = webergency_stack_core::sys::process::which_executable("docker").is_some();

    let mut init_snapshot = std::collections::BTreeMap::new();
    init_snapshot.insert(
        "hostname".into(),
        webergency_stack_core::codec::ConfigValue::String(hostname.clone()),
    );
    init_snapshot.insert(
        "osName".into(),
        webergency_stack_core::codec::ConfigValue::String(os_name.clone()),
    );
    init_snapshot.insert(
        "osVersion".into(),
        webergency_stack_core::codec::ConfigValue::String(os_version.clone()),
    );
    init_snapshot.insert(
        "hasPodman".into(),
        webergency_stack_core::codec::ConfigValue::Bool(has_podman),
    );
    init_snapshot.insert(
        "hasDocker".into(),
        webergency_stack_core::codec::ConfigValue::Bool(has_docker),
    );
    init_snapshot.insert("configuredRuntime".into(), daemon_config.runtime.to_json());
    init_snapshot.insert("apiBind".into(), daemon_config.api_bind.to_json());
    init_snapshot.insert(
        "instancesPath".into(),
        daemon_config.instances_path.to_json(),
    );
    init_snapshot.insert("cpuLimit".into(), daemon_config.cpu_limit.to_json());
    init_snapshot.insert("memoryLimit".into(), daemon_config.memory_limit.to_json());
    init_snapshot.insert("npm".into(), daemon_config.npm.to_json());
    init_snapshot.insert(
        "cpuPercentages".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "memoryStats".into(),
        system::MemoryStats {
            total: 0,
            free: 0,
            used: 0,
            active: 0,
            reclaimable: 0,
            percentage: 0.0,
        }
        .to_json(),
    );
    init_snapshot.insert(
        "processes".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "instances".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "services".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "disks".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "loadAverage".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "startedAt".into(),
        webergency_stack_core::codec::ConfigValue::Null,
    );
    init_snapshot.insert(
        "packages".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "selectedConnections".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "instanceLogLines".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "aetherLogLines".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "instanceHistory".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );
    init_snapshot.insert(
        "instanceNetworkHistory".into(),
        webergency_stack_core::codec::ConfigValue::Array(vec![]),
    );

    let (event_tx, _) = webergency_stack_core::rt::sync::broadcast::channel(1024);

    let state = Arc::new(RwLock::new(DaemonState {
        instance_history: HashMap::new(),
        instance_network_history: HashMap::new(),
        previous_connections: HashMap::new(),
        instances: Arc::new(Vec::new()),
        cached_snapshot: Arc::new(init_snapshot),
        last_client_active: std::sync::atomic::AtomicU64::new(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        ),
        updating_instances: Arc::new(Mutex::new(HashSet::new())),
        registry_lock: Arc::new(Mutex::new(())),
        client_wants_services: std::sync::atomic::AtomicBool::new(false),
        client_wants_processes: std::sync::atomic::AtomicBool::new(false),
        last_crash_restart: HashMap::new(),
        replica_crash_state: HashMap::new(),
        restarting_instances: HashSet::new(),
        event_tx,
        identity: Arc::new(system::IdentityStore::open(system::default_identity_dir())),
        machine_token: system::get_api_token(),
        sign_in_limiter: Arc::new(SignInRateLimiter::new()),
        argon2_semaphore: Arc::new(webergency_stack_core::rt::sync::Semaphore::new(4)),
        cancel_token: cancel_token.clone(),
        task_sessions: Arc::new(Mutex::new(HashMap::new())),
        task_quota: Arc::new(system::TaskQuotaTracker::new()),
        job_store: Arc::new(system::JobStore::open(system::JobStore::default_path())),
        schedule_store: Arc::new(system::ScheduleStore::open(system::ScheduleStore::default_path())),
        metering: Arc::new(system::MeteringStore::open(system::MeteringStore::default_path())),
        task_previews: Arc::new(system::TaskPreviewStore::new()),
        job_log_channels: Arc::new(Mutex::new(HashMap::new())),
    }));

    match system::crypto::ensure_encryption_initialized() {
        Ok(key_path) => {
            println!(
                "Aether Daemon: Encryption subsystem active ({:?}, AES-256-GCM)",
                key_path
            );
        }
        Err(e) => {
            eprintln!(
                "Aether Daemon: WARNING: Failed to initialize encryption key: {}",
                e
            );
        }
    }

    let daemon_config = system::load_daemon_config();
    let tls_acceptor = load_daemon_tls_acceptor(&daemon_config)?;
    let listener = webergency_stack_core::net::TcpListener::bind(&daemon_config.api_bind)?;
    let web_cfg = default_web_server_config();

    let event_monitor_handle = start_container_event_monitor(state.clone(), cancel_token.clone());

    let instances_path_for_kmsg = std::path::PathBuf::from(&daemon_config.instances_path);
    let kmsg_monitor_handle =
        start_kmsg_egress_listener(instances_path_for_kmsg, cancel_token.clone());

    let bg_monitor_handle = start_background_monitor(
        state.clone(),
        hostname,
        os_name,
        os_version,
        has_podman,
        has_docker,
        cancel_token.clone(),
    );
    let job_worker_handle = spawn_job_worker_loop(state.clone());
    let schedule_ticker_handle = spawn_schedule_ticker_loop(state.clone());

    let app = build_app(state.clone());

    let serve_result = if let Some(acceptor) = tls_acceptor {
        println!(
            "Aether Daemon (Rust) running at https://{}",
            daemon_config.api_bind
        );
        crate::web::serve_tls_with_shutdown(listener, acceptor, app, web_cfg, cancel_token.clone())
            .await
    } else {
        println!(
            "Aether Daemon (Rust) running at http://{}",
            daemon_config.api_bind
        );
        crate::web::serve_with_shutdown(listener, app, web_cfg, cancel_token.clone()).await
    };

    cancel_token.cancel();
    let _ = event_monitor_handle.await;
    let _ = kmsg_monitor_handle.await;
    let _ = bg_monitor_handle.await;
    let _ = job_worker_handle.await;
    let _ = schedule_ticker_handle.await;

    // Tear down any remaining ephemeral agentic task sessions on graceful shutdown
    let leftover_tasks: Vec<Arc<system::TaskSessionHandle>> = {
        let sessions_arc = {
            let s = read_state(&state);
            s.task_sessions.clone()
        };
        let mut guard = sessions_arc.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain().map(|(_, h)| h).collect()
    };
    for h in leftover_tasks {
        let _ = webergency_stack_core::rt::task::spawn_blocking(move || h.teardown()).await;
    }

    serve_result?;
    Ok(())
}

pub async fn handle_daemon_root() -> crate::web::Json<webergency_stack_core::codec::ConfigValue> {
    crate::web::Json(webergency_stack_core::json!({
        "name": "aether-daemon",
        "version": env!("CARGO_PKG_VERSION"),
        "status": "ok"
    }))
}

pub fn build_app(state: Arc<RwLock<DaemonState>>) -> Router {
    let mut allowed_origins: Vec<crate::web::HeaderValue> = vec![
        "http://localhost:8585".parse().unwrap(),
        "https://localhost:8585".parse().unwrap(),
        "http://127.0.0.1:8585".parse().unwrap(),
        "https://127.0.0.1:8585".parse().unwrap(),
        "http://localhost:5173".parse().unwrap(),
        "http://127.0.0.1:5173".parse().unwrap(),
    ];
    if let Some(domain) = system::load_daemon_config()
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        allowed_origins.push(crate::web::HeaderValue::from(format!("https://{}", domain)));
    }

    let cors = CorsLayer::new()
        .allow_origin(allowed_origins)
        .allow_methods(Any)
        .allow_headers(Any);

    let protected_routes = Router::new()
        .route("/api/start", post(handle_start))
        .route("/api/stop", post(handle_stop))
        .route("/api/kill", post(handle_kill))
        .route(
            "/api/install-container-tool",
            post(handle_install_container_tool),
        )
        .route("/api/configure-runtime", post(handle_configure_runtime))
        .route("/api/runtime/status", get(handle_runtime_status))
        .route("/api/runtime/install", post(handle_runtime_install))
        .route("/api/doctor", get(handle_doctor))
        .route("/api/gc", post(handle_gc))
        .route("/api/ingress/status", get(handle_ingress_status))
        .route("/api/ingress/routes", post(handle_ingress_route_upsert))
        .route(
            "/api/ingress/routes/:host",
            delete(handle_ingress_route_delete),
        )
        .route("/api/ingress/ca", get(handle_ingress_ca))
        .route("/api/config", post(handle_save_config))
        .route(
            "/api/config/daemon/raw",
            post(handle_post_daemon_config_raw),
        )
        .route(
            "/api/config/instance/:id/raw",
            post(handle_post_instance_config_raw),
        )
        .route(
            "/api/config/instance/:id/env",
            post(handle_post_instance_env_raw),
        )
        .route("/api/npm/registry", post(handle_save_registry))
        .route("/api/npm/registry/delete", post(handle_delete_registry))
        .route("/api/npm/organization", post(handle_save_organization))
        .route(
            "/api/npm/organization/delete",
            post(handle_delete_organization),
        )
        .route("/api/instance/create", post(handle_create_instance))
        .route("/api/instance/update", post(handle_update_instance))
        .route("/api/instance/update/preview", post(handle_update_preview))
        .route(
            "/api/instance/resolve-version",
            post(handle_resolve_version),
        )
        .route("/api/instance/remove", post(handle_remove_instance))
        .route("/api/instance/enable", post(handle_enable_instance))
        .route("/api/instance/disable", post(handle_disable_instance))
        .route("/api/instance/restart", post(handle_restart_instance))
        .route("/api/instance/scale", post(handle_scale_instance))
        .route("/api/instance/allowlist", post(handle_update_allowlist))
        .route("/api/instance/ports", post(handle_update_instance_ports))
        .route("/api/instance/start", post(handle_start))
        .route("/api/instance/stop", post(handle_stop))
        .route("/api/instance/generate-certs", post(handle_generate_certs))
        .route("/api/instance/backup", post(handle_instance_backup))
        .route("/api/instance/restore", post(handle_instance_restore))
        .route("/api/backups", get(handle_list_backups))
        .route("/api/certificates/clear", post(handle_clear_certificate))
        .route("/api/service/start", post(handle_service_start))
        .route("/api/service/stop", post(handle_service_stop))
        .route("/api/service/restart", post(handle_service_restart))
        .route("/api/system/prune", post(handle_system_prune))
        .route("/api/events", get(handle_events_sse))
        .route("/api/state", get(handle_state))
        .route("/api/config/daemon/raw", get(handle_get_daemon_config_raw))
        .route(
            "/api/config/instance/:id/raw",
            get(handle_get_instance_config_raw),
        )
        .route(
            "/api/config/instance/:id/env",
            get(handle_get_instance_env_raw),
        )
        .route(
            "/api/config/instance/:id/env-example",
            get(handle_get_instance_env_example_raw),
        )
        .route("/api/instance/:id/allowlist", get(handle_get_allowlist))
        .route("/api/instance/:id/ports", get(handle_get_instance_ports))
        .route("/api/npm/view", post(handle_npm_view))
        .route("/api/instance/logs", post(handle_instance_logs))
        .route(
            "/api/instance/:id/logs/stream",
            get(handle_instance_logs_stream),
        )
        .route("/api/instance/:id/egress", get(handle_instance_egress_get))
        .route(
            "/api/instance/:id/egress/stream",
            get(handle_instance_egress_stream),
        )
        .route("/api/daemon/logs/stream", get(handle_daemon_logs_stream))
        .route("/api/audit/logs", get(handle_audit_logs))
        .route("/api/session/sign-out", post(handle_sign_out))
        .route("/metrics", get(handle_metrics))
        .route("/api/metrics", get(handle_metrics))
        .route(
            "/api/users",
            get(handle_list_users).post(handle_create_user),
        )
        .route("/api/users/role", post(handle_set_role))
        .route("/api/users/remove", post(handle_remove_user))
        .route(
            "/api/apikeys",
            get(handle_list_api_keys).post(handle_create_api_key),
        )
        .route("/api/apikeys/revoke", post(handle_revoke_api_key))
        .route("/api/tasks/run", post(handle_task_run))
        .route("/api/tasks/templates", get(handle_task_templates))
        .route(
            "/api/tasks",
            get(handle_task_list).post(handle_task_create),
        )
        .route(
            "/api/tasks/:id",
            get(handle_task_get).delete(handle_task_destroy),
        )
        .route("/api/tasks/:id/exec", post(handle_task_exec))
        .route(
            "/api/tasks/:id/files",
            get(handle_task_read_files).post(handle_task_write_files),
        )
        .route(
            "/api/tasks/:id/file",
            get(handle_task_download_file).put(handle_task_upload_file),
        )
        .route(
            "/api/tasks/:id/archive",
            get(handle_task_download_archive).put(handle_task_upload_archive),
        )
        .route("/api/tasks/:id/fork", post(handle_task_fork))
        .route(
            "/api/tasks/:id/preview",
            post(handle_task_preview_create).delete(handle_task_preview_delete),
        )
        .route(
            "/api/jobs",
            get(handle_job_list).post(handle_job_submit),
        )
        .route(
            "/api/jobs/:id",
            get(handle_job_get).delete(handle_job_delete),
        )
        .route("/api/jobs/:id/logs", get(handle_job_logs))
        .route("/api/jobs/:id/cancel", post(handle_job_cancel))
        .route(
            "/api/schedules",
            get(handle_schedule_list).post(handle_schedule_create),
        )
        .route(
            "/api/schedules/:id",
            get(handle_schedule_get).delete(handle_schedule_delete),
        )
        .route("/api/schedules/:id/pause", post(handle_schedule_pause))
        .route("/api/schedules/:id/resume", post(handle_schedule_resume))
        .route("/api/schedules/:id/trigger", post(handle_schedule_trigger))
        .route("/api/usage", get(handle_usage_summary))
        .route("/api/receipts", get(handle_usage_receipts))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .merge(protected_routes)
        .route("/api/session/sign-in", post(handle_sign_in))
        .route("/", get(handle_daemon_root))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            preview_dispatch_middleware,
        ))
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::verify_origin_matches_host;
    use crate::procfs::{is_aether_managed_pid_with_proc_root, validate_allowed_service};
    use crate::state::{
        DaemonEvent, is_instance_updating, mark_instance_updating, unmark_instance_updating,
    };

    #[test]
    fn test_daemon_event_serialization() {
        let event = DaemonEvent::InstanceStatusChanged {
            id: "app-test".to_string(),
            status: "RUNNING".to_string(),
            pid: Some(12345),
            started_at: Some("2026-09-04T11:25:11Z".to_string()),
            uptime: None,
        };

        let json = webergency_stack_core::codec::json::to_string(&event);
        assert!(json.contains("\"type\":\"InstanceStatusChanged\""));
        assert!(json.contains("\"id\":\"app-test\""));
        assert!(json.contains("\"status\":\"RUNNING\""));
        assert!(json.contains("\"pid\":12345"));
        assert!(json.contains("\"startedAt\":\"2026-09-04T11:25:11Z\""));
        assert!(!json.contains("\"uptime\""));

        let deserialized: DaemonEvent =
            webergency_stack_core::codec::json::from_str(&json).expect("deserialize event");
        match deserialized {
            DaemonEvent::InstanceStatusChanged {
                id,
                status,
                pid,
                started_at,
                ..
            } => {
                assert_eq!(id, "app-test");
                assert_eq!(status, "RUNNING");
                assert_eq!(pid, Some(12345));
                assert_eq!(started_at, Some("2026-09-04T11:25:11Z".to_string()));
            }
            _ => panic!("Expected InstanceStatusChanged event"),
        }
    }

    #[test]
    fn test_event_bus_broadcast() {
        webergency_stack_core::rt::block_on(async {
            let (tx, mut rx) = webergency_stack_core::rt::sync::broadcast::channel(16);

            let event = DaemonEvent::InstanceHealthChanged {
                id: "svc-1".to_string(),
                health_status: "HEALTHY".to_string(),
                message: None,
            };

            tx.send(event).expect("send event");
            let received = rx.recv().await.expect("receive event");

            match received {
                DaemonEvent::InstanceHealthChanged {
                    id,
                    health_status,
                    message: _,
                } => {
                    assert_eq!(id, "svc-1");
                    assert_eq!(health_status, "HEALTHY");
                }
                _ => panic!("Expected InstanceHealthChanged"),
            }
        });
    }

    #[test]
    fn test_audit_log_recording() {
        system::audit::log_audit(
            "TEST_ACTION",
            "unit-test",
            Some("inst-xyz"),
            "SUCCESS",
            None,
            Some(webergency_stack_core::json!({"foo": "bar"})),
        );

        let logs = system::audit::read_audit_logs(100);
        let found = logs
            .iter()
            .any(|e| e.event == "TEST_ACTION" && e.target.as_deref() == Some("inst-xyz"));
        assert!(found, "Expected audit log entry for TEST_ACTION");
    }

    fn access_state(token: Option<&str>) -> Arc<RwLock<DaemonState>> {
        static TEST_COUNTER: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let seq = TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aether-access-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            seq
        ));
        let mut snapshot = std::collections::BTreeMap::new();
        snapshot.insert("instances".into(), webergency_stack_core::json!([]));
        snapshot.insert(
            "npm".into(),
            webergency_stack_core::json!({"registries":[{"token":"secret-token"}]}),
        );
        snapshot.insert(
            "env".into(),
            webergency_stack_core::json!({"DB_PASSWORD":"secret-env"}),
        );
        let (event_tx, _) = webergency_stack_core::rt::sync::broadcast::channel(8);
        Arc::new(RwLock::new(DaemonState {
            instance_history: HashMap::new(),
            instance_network_history: HashMap::new(),
            previous_connections: HashMap::new(),
            instances: Arc::new(Vec::new()),
            cached_snapshot: Arc::new(snapshot),
            last_client_active: std::sync::atomic::AtomicU64::new(0),
            updating_instances: Arc::new(Mutex::new(HashSet::new())),
            registry_lock: Arc::new(Mutex::new(())),
            client_wants_services: std::sync::atomic::AtomicBool::new(false),
            client_wants_processes: std::sync::atomic::AtomicBool::new(false),
            last_crash_restart: HashMap::new(),
        replica_crash_state: HashMap::new(),
            restarting_instances: HashSet::new(),
            event_tx,
            identity: Arc::new(system::IdentityStore::open(&dir)),
            machine_token: token.map(|t| t.to_string()),
            sign_in_limiter: Arc::new(SignInRateLimiter::new()),
            argon2_semaphore: Arc::new(webergency_stack_core::rt::sync::Semaphore::new(4)),
            cancel_token: crate::web::CancellationToken::new(),
            task_sessions: Arc::new(Mutex::new(HashMap::new())),
            task_quota: Arc::new(system::TaskQuotaTracker::new()),
            job_store: Arc::new(system::JobStore::open(dir.join("jobs.json"))),
            schedule_store: Arc::new(system::ScheduleStore::open(dir.join("schedules.json"))),
            metering: Arc::new(system::MeteringStore::open(dir.join("usage_receipts.jsonl"))),
            task_previews: Arc::new(system::TaskPreviewStore::new()),
            job_log_channels: Arc::new(Mutex::new(HashMap::new())),
        }))
    }

    async fn call(
        app: Router,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        origin: bool,
        bearer: Option<&str>,
        body: Option<&str>,
    ) -> crate::web::Response {
        let mut builder = crate::web::Request::builder().method(method).uri(uri);
        if let Some(cookie) = cookie {
            builder = builder.header("cookie", format!("aether_session={cookie}"));
        }
        if origin {
            builder = builder
                .header("origin", "http://127.0.0.1:8585")
                .header("host", "127.0.0.1:8585");
        }
        if let Some(bearer) = bearer {
            builder = builder.header("authorization", format!("Bearer {bearer}"));
        }
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let req = builder
            .body(body.unwrap_or("").as_bytes().to_vec())
            .unwrap();
        app.oneshot(req).await.unwrap()
    }

    fn cookie_of(res: &crate::web::Response) -> String {
        let raw = res
            .headers()
            .get(crate::web::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        raw.split(';')
            .next()
            .unwrap()
            .trim_start_matches("aether_session=")
            .to_string()
    }

    #[test]
    fn task_routes_enforce_rbac_and_tenant_isolation() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(None);
            {
                let id_store = state.read().unwrap().identity.clone();
                id_store
                    .create_user("reader", "correct-horse", system::Role::Readonly)
                    .unwrap();
                id_store
                    .create_user_scoped(
                        "tenant-a-op",
                        "correct-horse",
                        system::Role::Edit,
                        "tenant-a",
                        Vec::new(),
                    )
                    .unwrap();
                id_store
                    .create_user_scoped(
                        "tenant-b-op",
                        "correct-horse",
                        system::Role::Edit,
                        "tenant-b",
                        Vec::new(),
                    )
                    .unwrap();
            }

            // Seed a synthetic task session owned by tenant-a (no real container)
            let tmp_ws = std::env::temp_dir()
                .join(format!("aether-daemon-task-rbac-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_ws);
            std::fs::create_dir_all(&tmp_ws).unwrap();
            let now = system::unix_now();
            let handle = Arc::new(system::TaskSessionHandle {
                id: "task_tenanta".to_string(),
                tenant_id: "tenant-a".to_string(),
                image: "alpine:latest".to_string(),
                container_name: "aether-task-task_tenanta".to_string(),
                template: None,
                capabilities: Vec::new(),
                isolation: "oci".to_string(),
                network_mode: "none".to_string(),
                allowed_domains: Vec::new(),
                allowed_ips: Vec::new(),
                workdir: "/workspace".to_string(),
                workspace_dir: tmp_ws.clone(),
                created_at_secs: now,
                last_activity_secs: std::sync::atomic::AtomicU64::new(now),
                ttl_seconds: 600,
                idle_timeout_seconds: 300,
                exec_count: std::sync::atomic::AtomicU64::new(0),
                cpu_limit: 1.0,
                memory_mb_limit: 512,
                user: None,
                expose_ports: Vec::new(),
                sensitive_values: Vec::new(),
                resources: Mutex::new(None),
            });
            state
                .read()
                .unwrap()
                .task_sessions
                .lock()
                .unwrap()
                .insert("task_tenanta".to_string(), handle);

            // Sign in reader
            let r_res = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"reader","password":"correct-horse"}"#),
            )
            .await;
            let r_cookie = cookie_of(&r_res);

            // Readonly can list tasks and templates, cannot run/create/exec/destroy
            let list_r = call(
                build_app(state.clone()),
                "GET",
                "/api/tasks",
                Some(&r_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(list_r.status(), crate::web::StatusCode::OK);
            let tmpl_r = call(
                build_app(state.clone()),
                "GET",
                "/api/tasks/templates",
                Some(&r_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(tmpl_r.status(), crate::web::StatusCode::OK);
            let tmpl_bytes = crate::web::body::to_bytes(tmpl_r.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let tmpl_text = String::from_utf8(tmpl_bytes.to_vec()).unwrap();
            for expected in ["\"minimal\"", "\"python\"", "\"node\"", "\"browser\""] {
                assert!(tmpl_text.contains(expected), "missing template {}", expected);
            }
            let run_r = call(
                build_app(state.clone()),
                "POST",
                "/api/tasks/run",
                Some(&r_cookie),
                true,
                None,
                Some(r#"{"image":"alpine","command":["echo","hi"]}"#),
            )
            .await;
            assert_eq!(run_r.status(), crate::web::StatusCode::FORBIDDEN);
            let del_r = call(
                build_app(state.clone()),
                "DELETE",
                "/api/tasks/task_tenanta",
                Some(&r_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(del_r.status(), crate::web::StatusCode::FORBIDDEN);

            // Sign in tenant-b operator -> must be blocked from tenant-a task
            let b_res = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"tenant-b-op","password":"correct-horse"}"#),
            )
            .await;
            let b_cookie = cookie_of(&b_res);
            let get_b = call(
                build_app(state.clone()),
                "GET",
                "/api/tasks/task_tenanta",
                Some(&b_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(get_b.status(), crate::web::StatusCode::FORBIDDEN);
            let exec_b = call(
                build_app(state.clone()),
                "POST",
                "/api/tasks/task_tenanta/exec",
                Some(&b_cookie),
                true,
                None,
                Some(r#"{"command":["echo","x"]}"#),
            )
            .await;
            assert_eq!(exec_b.status(), crate::web::StatusCode::FORBIDDEN);
            let del_b = call(
                build_app(state.clone()),
                "DELETE",
                "/api/tasks/task_tenanta",
                Some(&b_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(del_b.status(), crate::web::StatusCode::FORBIDDEN);

            // Sign in tenant-a operator -> can get and delete its own task
            let a_res = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"tenant-a-op","password":"correct-horse"}"#),
            )
            .await;
            let a_cookie = cookie_of(&a_res);
            let get_a = call(
                build_app(state.clone()),
                "GET",
                "/api/tasks/task_tenanta",
                Some(&a_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(get_a.status(), crate::web::StatusCode::OK);

            // Binary file upload/download + archive upload/download round-trip & RBAC
            let put_file_ro = call(
                build_app(state.clone()),
                "PUT",
                "/api/tasks/task_tenanta/file?path=sub%2Fbin.dat",
                Some(&r_cookie),
                true,
                None,
                Some("data"),
            )
            .await;
            assert_eq!(put_file_ro.status(), crate::web::StatusCode::FORBIDDEN);

            let put_file_b = call(
                build_app(state.clone()),
                "PUT",
                "/api/tasks/task_tenanta/file?path=sub%2Fbin.dat",
                Some(&b_cookie),
                true,
                None,
                Some("evil"),
            )
            .await;
            assert_eq!(put_file_b.status(), crate::web::StatusCode::FORBIDDEN);

            let put_file_a = call(
                build_app(state.clone()),
                "PUT",
                "/api/tasks/task_tenanta/file?path=sub%2Fbin.dat",
                Some(&a_cookie),
                true,
                None,
                Some("hello-binary"),
            )
            .await;
            assert_eq!(put_file_a.status(), crate::web::StatusCode::OK);

            let get_file_a = call(
                build_app(state.clone()),
                "GET",
                "/api/tasks/task_tenanta/file?path=sub%2Fbin.dat",
                Some(&a_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(get_file_a.status(), crate::web::StatusCode::OK);
            let fbytes = crate::web::body::to_bytes(get_file_a.into_body(), 1024 * 1024)
                .await
                .unwrap();
            assert_eq!(&fbytes[..], b"hello-binary");

            let get_arch_a = call(
                build_app(state.clone()),
                "GET",
                "/api/tasks/task_tenanta/archive",
                Some(&a_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(get_arch_a.status(), crate::web::StatusCode::OK);
            let arch_bytes = crate::web::body::to_bytes(get_arch_a.into_body(), 1024 * 1024)
                .await
                .unwrap();
            assert!(arch_bytes.len() > 2 && arch_bytes[0] == 0x1f && arch_bytes[1] == 0x8b);

            let del_a = call(
                build_app(state.clone()),
                "DELETE",
                "/api/tasks/task_tenanta",
                Some(&a_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(del_a.status(), crate::web::StatusCode::OK);
            assert!(state.read().unwrap().task_sessions.lock().unwrap().is_empty());

            let _ = std::fs::remove_dir_all(&tmp_ws);
        });
    }

    #[test]
    fn enterprise_routes_enforce_policy_rbac_jobs_schedules_usage_and_preview() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("root-tok"));
            {
                let id_store = state.read().unwrap().identity.clone();
                id_store
                    .create_user_scoped(
                        "acme-op",
                        "correct-horse",
                        system::Role::Edit,
                        "acme",
                        Vec::new(),
                    )
                    .unwrap();
                id_store
                    .create_user_scoped(
                        "globex-op",
                        "correct-horse",
                        system::Role::Edit,
                        "globex",
                        Vec::new(),
                    )
                    .unwrap();
            }

            let acme_res = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"acme-op","password":"correct-horse"}"#),
            )
            .await;
            let acme_cookie = cookie_of(&acme_res);
            let globex_res = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"globex-op","password":"correct-horse"}"#),
            )
            .await;
            let globex_cookie = cookie_of(&globex_res);

            // 1. Non-root tenant cannot mount host /etc
            let bad_mount = call(
                build_app(state.clone()),
                "POST",
                "/api/tasks/run",
                Some(&acme_cookie),
                true,
                None,
                Some(r#"{"template":"minimal","command":["ls"],"mounts":["/etc:/host-etc:ro"]}"#),
            )
            .await;
            assert_eq!(bad_mount.status(), crate::web::StatusCode::FORBIDDEN);

            // 2. Non-root tenant cannot exceed memory ceiling
            let bad_mem = call(
                build_app(state.clone()),
                "POST",
                "/api/jobs",
                Some(&acme_cookie),
                true,
                None,
                Some(r#"{"template":"minimal","command":["echo","hi"],"limits":{"memory":"64g"}}"#),
            )
            .await;
            assert_eq!(bad_mem.status(), crate::web::StatusCode::BAD_REQUEST);

            // 3. Submit job with SSRF webhook URL rejected
            let ssrf_wh = call(
                build_app(state.clone()),
                "POST",
                "/api/jobs",
                Some(&acme_cookie),
                true,
                None,
                Some(r#"{"template":"minimal","command":["echo","hi"],"webhookUrl":"http://169.254.169.254/latest/meta-data"}"#),
            )
            .await;
            assert_eq!(ssrf_wh.status(), crate::web::StatusCode::BAD_REQUEST);

            // 4. Submit valid async job + idempotency + tenant isolation
            let j_sub = call(
                build_app(state.clone()),
                "POST",
                "/api/jobs",
                Some(&acme_cookie),
                true,
                None,
                Some(r#"{"template":"minimal","command":["echo","hi"],"idempotencyKey":"k-1","maxRetries":2}"#),
            )
            .await;
            assert_eq!(j_sub.status(), crate::web::StatusCode::ACCEPTED);
            let j_val: webergency_stack_core::codec::ConfigValue =
                webergency_stack_core::codec::json::from_slice(&j_sub.into_body().into_bytes().await.unwrap()).unwrap();
            let job_id = j_val["job"]["id"].as_str().unwrap().to_string();

            // Duplicate idempotency key returns 200 OK with same ID
            let j_dup = call(
                build_app(state.clone()),
                "POST",
                "/api/jobs",
                Some(&acme_cookie),
                true,
                None,
                Some(r#"{"template":"minimal","command":["echo","hi"],"idempotencyKey":"k-1"}"#),
            )
            .await;
            assert_eq!(j_dup.status(), crate::web::StatusCode::OK);

            // Cross-tenant GET/CANCEL denied
            let j_cross = call(
                build_app(state.clone()),
                "GET",
                &format!("/api/jobs/{}", job_id),
                Some(&globex_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(j_cross.status(), crate::web::StatusCode::FORBIDDEN);

            // Cancel + delete own job
            let j_cancel = call(
                build_app(state.clone()),
                "POST",
                &format!("/api/jobs/{}/cancel", job_id),
                Some(&acme_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(j_cancel.status(), crate::web::StatusCode::OK);

            // 5. Cron schedule create/list/pause/resume/trigger/delete
            let s_create = call(
                build_app(state.clone()),
                "POST",
                "/api/schedules",
                Some(&acme_cookie),
                true,
                None,
                Some(r#"{"name":"hourly-check","cron":"@hourly","template":"minimal","command":["echo","tick"]}"#),
            )
            .await;
            assert_eq!(s_create.status(), crate::web::StatusCode::CREATED);
            let s_val: webergency_stack_core::codec::ConfigValue =
                webergency_stack_core::codec::json::from_slice(&s_create.into_body().into_bytes().await.unwrap()).unwrap();
            let sched_id = s_val["schedule"]["id"].as_str().unwrap().to_string();

            let s_pause = call(
                build_app(state.clone()),
                "POST",
                &format!("/api/schedules/{}/pause", sched_id),
                Some(&acme_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(s_pause.status(), crate::web::StatusCode::OK);

            let s_cross = call(
                build_app(state.clone()),
                "DELETE",
                &format!("/api/schedules/{}", sched_id),
                Some(&globex_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(s_cross.status(), crate::web::StatusCode::FORBIDDEN);

            // 6. Usage & receipts tenant isolation
            let u_cross = call(
                build_app(state.clone()),
                "GET",
                "/api/usage?tenant=acme",
                Some(&globex_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(u_cross.status(), crate::web::StatusCode::FORBIDDEN);

            let u_own = call(
                build_app(state.clone()),
                "GET",
                "/api/usage",
                Some(&acme_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(u_own.status(), crate::web::StatusCode::OK);

            // 7. Ephemeral preview URL reverse proxy + security headers + revoke/404
            let mock = TcpListener::bind("127.0.0.1:0").unwrap();
            let mock_port = mock.local_addr().unwrap().port();
            let mock_thread = std::thread::spawn(move || {
                if let Ok((mut s, _)) = mock.accept() {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf);
                    let body = "hello-from-sandbox-preview";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            });

            let now = system::unix_now();
            let ws_tmp = std::env::temp_dir().join(format!("aether-pv-test-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&ws_tmp);
            let pv_handle = Arc::new(system::TaskSessionHandle {
                id: "task_pv".to_string(),
                tenant_id: "acme".to_string(),
                image: "node:22-alpine".to_string(),
                container_name: "aether-task-task_pv".to_string(),
                template: Some("node".to_string()),
                capabilities: Vec::new(),
                isolation: "oci".to_string(),
                network_mode: "none".to_string(),
                allowed_domains: Vec::new(),
                allowed_ips: Vec::new(),
                workdir: "/workspace".to_string(),
                workspace_dir: ws_tmp.clone(),
                created_at_secs: now,
                last_activity_secs: std::sync::atomic::AtomicU64::new(now),
                ttl_seconds: 600,
                idle_timeout_seconds: 300,
                exec_count: std::sync::atomic::AtomicU64::new(0),
                cpu_limit: 1.0,
                memory_mb_limit: 512,
                user: None,
                expose_ports: vec![3000],
                sensitive_values: Vec::new(),
                resources: Mutex::new(None),
            });
            state
                .read()
                .unwrap()
                .task_sessions
                .lock()
                .unwrap()
                .insert("task_pv".to_string(), pv_handle);

            let pv_create = call(
                build_app(state.clone()),
                "POST",
                "/api/tasks/task_pv/preview",
                None,
                false,
                Some("root-tok"),
                Some(&format!(r#"{{"port":3000,"ttlSeconds":300,"upstreamOverride":"127.0.0.1:{}"}}"#, mock_port)),
            )
            .await;
            assert_eq!(pv_create.status(), crate::web::StatusCode::CREATED);
            let pv_val: webergency_stack_core::codec::ConfigValue =
                webergency_stack_core::codec::json::from_slice(&pv_create.into_body().into_bytes().await.unwrap()).unwrap();
            let pv_url = pv_val["preview"]["url"].as_str().unwrap().to_string();

            // Public unauthenticated preview fetch succeeds with security headers
            let pv_fetch = call(
                build_app(state.clone()),
                "GET",
                &format!("{}index.html", pv_url),
                None,
                false,
                None,
                None,
            )
            .await;
            assert_eq!(pv_fetch.status(), crate::web::StatusCode::OK);
            assert!(pv_fetch.headers().get("x-robots-tag").is_some());
            assert_eq!(
                String::from_utf8_lossy(&pv_fetch.into_body().into_bytes().await.unwrap()),
                "hello-from-sandbox-preview"
            );

            // Revoke -> 404
            let pv_del = call(
                build_app(state.clone()),
                "DELETE",
                "/api/tasks/task_pv/preview",
                Some(&acme_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(pv_del.status(), crate::web::StatusCode::OK);
            let pv_gone = call(
                build_app(state.clone()),
                "GET",
                &pv_url,
                None,
                false,
                None,
                None,
            )
            .await;
            assert_eq!(pv_gone.status(), crate::web::StatusCode::NOT_FOUND);

            let _ = mock_thread.join();
            let _ = std::fs::remove_dir_all(&ws_tmp);
        });
    }

    #[test]
    fn no_identity_refuses_status_and_start() {
        webergency_stack_core::rt::block_on(async {
            let app = build_app(access_state(None));
            let status = call(app, "GET", "/api/state", None, false, None, None).await;
            assert_eq!(status.status(), crate::web::StatusCode::UNAUTHORIZED);
            let app = build_app(access_state(None));
            let start = call(app, "POST", "/api/start", None, false, None, Some("{}")).await;
            assert_eq!(start.status(), crate::web::StatusCode::UNAUTHORIZED);
            let app = build_app(access_state(None));
            let root = call(app, "GET", "/", None, false, None, None).await;
            assert_eq!(root.status(), crate::web::StatusCode::OK);
            let root_body = crate::web::body::to_bytes(root.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let root_json: webergency_stack_core::codec::ConfigValue =
                webergency_stack_core::codec::json::from_slice(&root_body).unwrap();
            assert_eq!(root_json["name"].as_str(), Some("aether-daemon"));
            assert_eq!(root_json["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
            assert_eq!(root_json["status"].as_str(), Some("ok"));
        });
    }

    #[test]
    fn readonly_sees_state_without_secrets_and_cannot_stop() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(None);
            state
                .read()
                .unwrap()
                .identity
                .create_user("look", "correct-horse", system::Role::Readonly)
                .unwrap();
            let app = build_app(state.clone());
            let signed = call(
                app,
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"look","password":"correct-horse"}"#),
            )
            .await;
            let cookie = cookie_of(&signed);
            let app = build_app(state.clone());
            let health = call(app, "GET", "/api/state", Some(&cookie), false, None, None).await;
            assert_eq!(health.status(), crate::web::StatusCode::OK);
            let bytes = crate::web::body::to_bytes(health.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(text.contains("instances"));
            assert!(!text.contains("secret-token"));
            assert!(!text.contains("secret-env"));
            let app = build_app(state.clone());
            let backups_res =
                call(app, "GET", "/api/backups", Some(&cookie), false, None, None).await;
            assert_eq!(backups_res.status(), crate::web::StatusCode::OK);
            let backups_bytes = crate::web::body::to_bytes(backups_res.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let backups_text = String::from_utf8(backups_bytes.to_vec()).unwrap();
            assert!(backups_text.contains("\"success\":true"));
            assert!(backups_text.contains("\"backups\":"));
            let app = build_app(state.clone());
            let secret = call(
                app,
                "GET",
                "/api/config/daemon/raw",
                Some(&cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(secret.status(), crate::web::StatusCode::FORBIDDEN);
            let app = build_app(state.clone());
            let stop = call(
                app,
                "POST",
                "/api/stop",
                Some(&cookie),
                true,
                None,
                Some("{}"),
            )
            .await;
            assert_eq!(stop.status(), crate::web::StatusCode::FORBIDDEN);

            // Readonly is also blocked from log and SSE streams (R8)
            for blocked_uri in [
                "/api/events",
                "/api/instance/app1/logs/stream",
                "/api/daemon/logs/stream",
            ] {
                let app = build_app(state.clone());
                let res = call(app, "GET", blocked_uri, Some(&cookie), false, None, None).await;
                assert_eq!(
                    res.status(),
                    crate::web::StatusCode::FORBIDDEN,
                    "Expected 403 for Readonly on {}",
                    blocked_uri
                );
            }
            let app = build_app(state.clone());
            let post_logs = call(
                app,
                "POST",
                "/api/instance/logs",
                Some(&cookie),
                true,
                None,
                Some(r#"{"id":"app1"}"#),
            )
            .await;
            assert_eq!(post_logs.status(), crate::web::StatusCode::FORBIDDEN);

            let app = build_app(state);
            let sign_out = call(
                app,
                "POST",
                "/api/session/sign-out",
                Some(&cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(sign_out.status(), crate::web::StatusCode::OK);
        });
    }

    #[test]
    fn edit_session_creates_user_and_cookie_mutation_needs_csrf() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(None);
            state
                .read()
                .unwrap()
                .identity
                .create_user("ada", "correct-horse", system::Role::Edit)
                .unwrap();
            let app = build_app(state.clone());
            let signed = call(
                app,
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"ada","password":"correct-horse"}"#),
            )
            .await;
            let cookie = cookie_of(&signed);
            let app = build_app(state.clone());
            let missing_csrf = call(
                app,
                "POST",
                "/api/users",
                Some(&cookie),
                false,
                None,
                Some(r#"{"name":"look","password":"correct-horse","role":"readonly"}"#),
            )
            .await;
            assert_eq!(missing_csrf.status(), crate::web::StatusCode::FORBIDDEN);
            let app = build_app(state.clone());
            let created = call(
                app,
                "POST",
                "/api/users",
                Some(&cookie),
                true,
                None,
                Some(r#"{"name":"look","password":"correct-horse","role":"readonly"}"#),
            )
            .await;
            assert_eq!(created.status(), crate::web::StatusCode::OK);
            let app = build_app(state);
            let stop = call(
                app,
                "POST",
                "/api/stop",
                Some(&cookie),
                true,
                None,
                Some("{}"),
            )
            .await;
            assert_ne!(stop.status(), crate::web::StatusCode::UNAUTHORIZED);
            assert_ne!(stop.status(), crate::web::StatusCode::FORBIDDEN);
        });
    }

    #[test]
    fn machine_token_wins_over_readonly_session() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("machine-token"));
            state
                .read()
                .unwrap()
                .identity
                .create_user("look", "correct-horse", system::Role::Readonly)
                .unwrap();
            let id = state
                .read()
                .unwrap()
                .identity
                .sign_in("look", "correct-horse", system::unix_now())
                .unwrap();
            let app = build_app(state);
            let created = call(
                app,
                "POST",
                "/api/users",
                Some(&id),
                false,
                Some("machine-token"),
                Some(r#"{"name":"ada","password":"correct-horse","role":"edit"}"#),
            )
            .await;
            assert_eq!(created.status(), crate::web::StatusCode::OK);
        });
    }

    #[test]
    fn expired_session_is_refused() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(None);
            state
                .read()
                .unwrap()
                .identity
                .create_user("ada", "correct-horse", system::Role::Edit)
                .unwrap();
            let id = state
                .read()
                .unwrap()
                .identity
                .sign_in("ada", "correct-horse", 1)
                .unwrap();
            let app = build_app(state);
            let status = call(app, "GET", "/api/state", Some(&id), false, None, None).await;
            assert_eq!(status.status(), crate::web::StatusCode::UNAUTHORIZED);
        });
    }

    #[test]
    fn bearer_session_can_change_without_csrf() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(None);
            state
                .read()
                .unwrap()
                .identity
                .create_user("ada", "correct-horse", system::Role::Edit)
                .unwrap();
            let id = state
                .read()
                .unwrap()
                .identity
                .sign_in("ada", "correct-horse", system::unix_now())
                .unwrap();
            let app = build_app(state);
            let created = call(
                app,
                "POST",
                "/api/users",
                None,
                false,
                Some(&id),
                Some(r#"{"name":"look","password":"correct-horse","role":"readonly"}"#),
            )
            .await;
            assert_eq!(created.status(), crate::web::StatusCode::OK);
        });
    }

    #[test]
    fn test_verify_origin_matches_host_rejects_suffix_and_path_spoofing() {
        assert!(verify_origin_matches_host(
            "http://localhost:8585",
            "localhost:8585"
        ));
        assert!(verify_origin_matches_host(
            "https://localhost:8585/dashboard/pods",
            "localhost:8585"
        ));
        assert!(!verify_origin_matches_host(
            "https://evil-localhost:8585",
            "localhost:8585"
        ));
        assert!(!verify_origin_matches_host(
            "http://evil.com/http://localhost:8585/",
            "localhost:8585"
        ));
        assert!(!verify_origin_matches_host(
            "http://localhost:9999",
            "localhost:8585"
        ));
    }

    #[test]
    fn test_sign_in_rate_limiter_blocks_after_ten_failures() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(None);
            state
                .read()
                .unwrap()
                .identity
                .create_user("ada", "correct-horse", system::Role::Edit)
                .unwrap();

            for _ in 0..10 {
                let app = build_app(state.clone());
                let res = call(
                    app,
                    "POST",
                    "/api/session/sign-in",
                    None,
                    true,
                    None,
                    Some(r#"{"name":"ada","password":"wrong-password"}"#),
                )
                .await;
                assert_eq!(res.status(), crate::web::StatusCode::UNAUTHORIZED);
            }

            let app = build_app(state);
            let eleventh = call(
                app,
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"ada","password":"correct-horse"}"#),
            )
            .await;
            assert_eq!(eleventh.status(), crate::web::StatusCode::TOO_MANY_REQUESTS);
        });
    }

    #[test]
    fn test_service_allowlist_accepts_aether_and_rejects_sshd_or_flags() {
        webergency_stack_core::rt::block_on(async {
            assert!(validate_allowed_service("aether-ingress").is_ok());
            assert!(validate_allowed_service("nginx").is_err());
            assert!(validate_allowed_service("certbot").is_err());
            assert!(validate_allowed_service("podman.service").is_ok());
            assert!(validate_allowed_service("aether-worker").is_ok());
            assert!(validate_allowed_service("sshd").is_err());
            assert!(validate_allowed_service("--version").is_err());

            let state = access_state(Some("machine-token"));
            let app = build_app(state.clone());
            let sshd_res = call(
                app,
                "POST",
                "/api/service/stop",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"name":"sshd"}"#),
            )
            .await;
            assert_eq!(sshd_res.status(), crate::web::StatusCode::FORBIDDEN);

            let app = build_app(state);
            let flag_res = call(
                app,
                "POST",
                "/api/service/restart",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"name":"--help"}"#),
            )
            .await;
            assert_eq!(flag_res.status(), crate::web::StatusCode::BAD_REQUEST);
        });
    }

    #[test]
    fn test_kill_endpoint_rejects_pid_1_and_unrelated_pids() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("machine-token"));
            let app = build_app(state.clone());
            let res_pid1 = call(
                app,
                "POST",
                "/api/kill",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"pid":1}"#),
            )
            .await;
            assert_eq!(res_pid1.status(), crate::web::StatusCode::FORBIDDEN);

            let app = build_app(state);
            let res_unrelated = call(
                app,
                "POST",
                "/api/kill",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"pid":999999}"#),
            )
            .await;
            assert_eq!(res_unrelated.status(), crate::web::StatusCode::FORBIDDEN);
        });
    }

    #[test]
    fn test_is_aether_managed_pid_cgroup_and_parent_chain() {
        let fake_proc = std::env::temp_dir().join(format!(
            "aether-fake-proc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(fake_proc.join("4000"));
        let _ = std::fs::create_dir_all(fake_proc.join("4001"));
        let _ = std::fs::create_dir_all(fake_proc.join("5000"));
        let _ = std::fs::create_dir_all(fake_proc.join("6000"));

        std::fs::write(
            fake_proc.join("4000/stat"),
            "4000 (aether-sandbox) S 1 4000 4000",
        )
        .unwrap();
        std::fs::write(fake_proc.join("4001/stat"), "4001 (node) S 4000 4000 4000").unwrap();
        std::fs::write(
            fake_proc.join("5000/cgroup"),
            "0::/machine.slice/libpod-aether-sbkfkv.scope\n",
        )
        .unwrap();
        std::fs::write(fake_proc.join("5000/stat"), "5000 (worker) S 2 5000 5000").unwrap();
        std::fs::write(
            fake_proc.join("6000/cgroup"),
            "0::/system.slice/aether-daemon.service\n",
        )
        .unwrap();
        std::fs::write(fake_proc.join("6000/stat"), "6000 (podman) S 2 6000 6000").unwrap();

        let mut registry_pids = HashSet::new();
        registry_pids.insert(4000);

        assert!(is_aether_managed_pid_with_proc_root(
            4000,
            &registry_pids,
            &fake_proc
        ));
        assert!(is_aether_managed_pid_with_proc_root(
            4001,
            &registry_pids,
            &fake_proc
        ));
        assert!(is_aether_managed_pid_with_proc_root(
            5000,
            &registry_pids,
            &fake_proc
        ));
        assert!(!is_aether_managed_pid_with_proc_root(
            6000,
            &registry_pids,
            &fake_proc
        ));
        assert!(!is_aether_managed_pid_with_proc_root(
            1,
            &registry_pids,
            &fake_proc
        ));
        assert!(!is_aether_managed_pid_with_proc_root(
            2222,
            &registry_pids,
            &fake_proc
        ));

        let _ = std::fs::remove_dir_all(&fake_proc);
    }

    #[test]
    fn test_instance_routes_reject_path_traversal_and_unknown_ids() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("machine-token"));

            let app = build_app(state.clone());
            let remove_traversal = call(
                app,
                "POST",
                "/api/instance/remove",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"id":"../../etc/passwd"}"#),
            )
            .await;
            assert_eq!(
                remove_traversal.status(),
                crate::web::StatusCode::BAD_REQUEST
            );

            let app = build_app(state.clone());
            let unknown_raw = call(
                app,
                "GET",
                "/api/config/instance/nonexistent_id_123/raw",
                None,
                false,
                Some("machine-token"),
                None,
            )
            .await;
            assert_eq!(unknown_raw.status(), crate::web::StatusCode::NOT_FOUND);

            let app = build_app(state);
            let override_start = call(
                app,
                "POST",
                "/api/start",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"id":"my-app","image":"evil:latest","command":["sh","-c","id"]}"#),
            )
            .await;
            assert_eq!(override_start.status(), crate::web::StatusCode::BAD_REQUEST);
        });
    }

    #[test]
    fn test_backup_and_restore_routes_reject_outside_paths() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("machine-token"));
            let app = build_app(state.clone());
            let backup_outside = call(
                app,
                "POST",
                "/api/instance/backup",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"id":"app","outputPath":"/etc/cron.d/pwn"}"#),
            )
            .await;
            assert_eq!(backup_outside.status(), crate::web::StatusCode::BAD_REQUEST);

            let app = build_app(state);
            let restore_outside = call(
                app,
                "POST",
                "/api/instance/restore",
                None,
                false,
                Some("machine-token"),
                Some(r#"{"backupPath":"/root/.ssh/id_rsa"}"#),
            )
            .await;
            assert_eq!(
                restore_outside.status(),
                crate::web::StatusCode::BAD_REQUEST
            );
        });
    }

    #[test]
    fn test_per_instance_updating_lock_isolates_concurrent_instances() {
        let state = access_state(None);
        mark_instance_updating(&state, "app-a");
        assert!(is_instance_updating(&state, "app-a"));
        assert!(!is_instance_updating(&state, "app-b"));

        mark_instance_updating(&state, "app-b");
        unmark_instance_updating(&state, "app-b");
        assert!(is_instance_updating(&state, "app-a"));
        assert!(!is_instance_updating(&state, "app-b"));
    }

    #[test]
    fn test_multi_tenant_api_keys_and_super_user_permissions() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("root-token"));
            {
                let mut guard = state.write().unwrap();
                let mut snap = (*guard.cached_snapshot).clone();
                snap.insert(
                    "instances".into(),
                    webergency_stack_core::json!([
                        { "id": "pod-acme", "name": "acme-web", "status": "RUNNING" },
                        { "id": "pod-globex", "name": "globex-api", "status": "RUNNING" }
                    ]),
                );
                guard.cached_snapshot = Arc::new(snap);
            }
            system::set_instance_tenant("pod-acme", "acme");
            system::set_instance_tenant("pod-globex", "globex");

            let (
                metrics_key,
                pod_update_key,
                pod_delete_key,
                tenant_admin_key,
                super_read_key,
                super_admin_key,
            ) = {
                let store = state.read().unwrap().identity.clone();
                let (mk, _) = store
                    .create_api_key(
                        "acme-metrics",
                        "acme",
                        system::Role::MetricsViewer,
                        vec![system::Capability::MetricsRead],
                        "root",
                        1000,
                        None,
                    )
                    .unwrap();
                let (uk, _) = store
                    .create_api_key(
                        "acme-updater",
                        "acme",
                        system::Role::PodOperator,
                        vec![system::Capability::StateRead, system::Capability::PodUpdate],
                        "root",
                        1000,
                        None,
                    )
                    .unwrap();
                let (dk, _) = store
                    .create_api_key(
                        "acme-deleter",
                        "acme",
                        system::Role::PodDeleter,
                        vec![system::Capability::StateRead, system::Capability::PodDelete],
                        "root",
                        1000,
                        None,
                    )
                    .unwrap();
                let (tak, _) = store
                    .create_api_key(
                        "acme-admin",
                        "acme",
                        system::Role::TenantAdmin,
                        vec![],
                        "root",
                        1000,
                        None,
                    )
                    .unwrap();
                let (srk, _) = store
                    .create_api_key(
                        "global-reader",
                        "*",
                        system::Role::SuperReader,
                        vec![],
                        "root",
                        1000,
                        None,
                    )
                    .unwrap();
                let (sak, _) = store
                    .create_api_key(
                        "global-admin",
                        "*",
                        system::Role::SuperAdmin,
                        vec![],
                        "root",
                        1000,
                        None,
                    )
                    .unwrap();
                (mk, uk, dk, tak, srk, sak)
            };

            // 1. Metrics-only API key can read /metrics & /api/metrics, but cannot read /api/state or mutate pods
            let m_resp = call(
                build_app(state.clone()),
                "GET",
                "/api/metrics",
                None,
                false,
                Some(&metrics_key),
                None,
            )
            .await;
            assert_eq!(m_resp.status(), crate::web::StatusCode::OK);

            let m_state_resp = call(
                build_app(state.clone()),
                "GET",
                "/api/state",
                None,
                false,
                Some(&metrics_key),
                None,
            )
            .await;
            assert_eq!(m_state_resp.status(), crate::web::StatusCode::FORBIDDEN);

            // 2. Pod-updater API key can read acme state (and only sees acme pods), can update acme pods,
            //    cannot delete acme pods, and cannot touch globex pods
            let u_state_resp = call(
                build_app(state.clone()),
                "GET",
                "/api/state",
                None,
                false,
                Some(&pod_update_key),
                None,
            )
            .await;
            assert_eq!(u_state_resp.status(), crate::web::StatusCode::OK);
            let body_bytes = u_state_resp.into_body().into_bytes().await.unwrap();
            let parsed: webergency_stack_core::codec::ConfigValue =
                webergency_stack_core::codec::json::from_slice(&body_bytes).unwrap();
            let insts = parsed["instances"].as_array().unwrap();
            assert_eq!(insts.len(), 1);
            assert_eq!(insts[0]["id"].as_str(), Some("pod-acme"));

            let u_remove_resp = call(
                build_app(state.clone()),
                "POST",
                "/api/instance/remove",
                None,
                false,
                Some(&pod_update_key),
                Some(r#"{"id":"pod-acme"}"#),
            )
            .await;
            assert_eq!(u_remove_resp.status(), crate::web::StatusCode::FORBIDDEN);

            let u_cross_tenant = call(
                build_app(state.clone()),
                "POST",
                "/api/start",
                None,
                false,
                Some(&pod_update_key),
                Some(r#"{"id":"pod-globex"}"#),
            )
            .await;
            assert_eq!(u_cross_tenant.status(), crate::web::StatusCode::FORBIDDEN);

            // 3. Pod-deleter key can call remove on acme (passes auth guard -> 404 since not in disk registry),
            //    but is forbidden on globex
            let d_acme = call(
                build_app(state.clone()),
                "POST",
                "/api/instance/remove",
                None,
                false,
                Some(&pod_delete_key),
                Some(r#"{"id":"pod-acme"}"#),
            )
            .await;
            assert_eq!(d_acme.status(), crate::web::StatusCode::NOT_FOUND);

            let d_globex = call(
                build_app(state.clone()),
                "POST",
                "/api/instance/remove",
                None,
                false,
                Some(&pod_delete_key),
                Some(r#"{"id":"pod-globex"}"#),
            )
            .await;
            assert_eq!(d_globex.status(), crate::web::StatusCode::FORBIDDEN);

            // 4. Tenant admin can manage users/keys in own tenant ("acme"), blocked from other tenants ("globex")
            //    and blocked from creating super_admin
            let ta_create_own = call(
                build_app(state.clone()),
                "POST",
                "/api/apikeys",
                None,
                false,
                Some(&tenant_admin_key),
                Some(r#"{"name":"acme-sub-key","role":"metrics_viewer","tenantId":"acme"}"#),
            )
            .await;
            assert_eq!(ta_create_own.status(), crate::web::StatusCode::OK);

            let ta_create_other = call(
                build_app(state.clone()),
                "POST",
                "/api/apikeys",
                None,
                false,
                Some(&tenant_admin_key),
                Some(r#"{"name":"globex-sub-key","role":"metrics_viewer","tenantId":"globex"}"#),
            )
            .await;
            assert_eq!(ta_create_other.status(), crate::web::StatusCode::FORBIDDEN);

            let ta_escalate = call(
                build_app(state.clone()),
                "POST",
                "/api/apikeys",
                None,
                false,
                Some(&tenant_admin_key),
                Some(r#"{"name":"pwn-super","role":"super_admin"}"#),
            )
            .await;
            assert_eq!(ta_escalate.status(), crate::web::StatusCode::FORBIDDEN);

            // 5. Super reader can read all tenants' state and metrics, but cannot mutate pods or create users
            let sr_state = call(
                build_app(state.clone()),
                "GET",
                "/api/state",
                None,
                false,
                Some(&super_read_key),
                None,
            )
            .await;
            assert_eq!(sr_state.status(), crate::web::StatusCode::OK);
            let sr_bytes = sr_state.into_body().into_bytes().await.unwrap();
            let sr_parsed: webergency_stack_core::codec::ConfigValue =
                webergency_stack_core::codec::json::from_slice(&sr_bytes).unwrap();
            assert_eq!(sr_parsed["instances"].as_array().unwrap().len(), 2);

            let sr_mutate = call(
                build_app(state.clone()),
                "POST",
                "/api/start",
                None,
                false,
                Some(&super_read_key),
                Some(r#"{"id":"pod-acme"}"#),
            )
            .await;
            assert_eq!(sr_mutate.status(), crate::web::StatusCode::FORBIDDEN);

            // 6. Super admin can manage keys across any tenant and create global users
            let sa_create_globex = call(
                build_app(state.clone()),
                "POST",
                "/api/apikeys",
                None,
                false,
                Some(&super_admin_key),
                Some(r#"{"name":"globex-op","role":"pod_operator","tenantId":"globex"}"#),
            )
            .await;
            assert_eq!(sa_create_globex.status(), crate::web::StatusCode::OK);

            system::remove_instance_tenant("pod-acme");
            system::remove_instance_tenant("pod-globex");
        });
    }

    #[test]
    fn test_pid_lock_rejects_duplicate_startup_and_recovers_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "aether-pid-lock-{}-{}",
            std::process::id(),
            system::unix_now()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let first_lock = acquire_daemon_pid_lock(&dir).expect("first PID lock must succeed");
        assert!(dir.join("aether-daemon.pid").is_file());

        let second_attempt = acquire_daemon_pid_lock(&dir);
        assert!(
            second_attempt.is_err(),
            "duplicate daemon startup must fail fast while PidFileLock is held"
        );

        drop(first_lock);
        let recovered_lock = acquire_daemon_pid_lock(&dir)
            .expect("PID lock must succeed after previous guard drops");
        drop(recovered_lock);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_web_server_enforces_413_origin_restricted_cors_sse_heartbeats_and_clean_drain() {
        struct ResetKeepalive;
        impl Drop for ResetKeepalive {
            fn drop(&mut self) {
                crate::routes::system::set_test_sse_keepalive_ms(15_000);
            }
        }

        crate::routes::system::set_test_sse_keepalive_ms(40);
        let _reset_guard = ResetKeepalive;

        let state = access_state(Some("root-secret-token"));
        let cancel_token = state.read().unwrap().cancel_token.clone();

        let listener = webergency_stack_core::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let state_for_srv = state.clone();
        let cancel_for_srv = cancel_token.clone();
        let srv_thread = std::thread::spawn(move || {
            let rt = webergency_stack_core::rt::Runtime::new().unwrap();
            rt.block_on(async move {
                let app = build_app(state_for_srv);
                let cfg = default_web_server_config()
                    .with_max_body_bytes(2048)
                    .with_drain_timeout(std::time::Duration::from_secs(2));
                crate::web::serve_with_shutdown(listener, app, cfg, cancel_for_srv)
                    .await
                    .unwrap();
            });
        });

        use std::io::{Read as _, Write as _};

        // 1. Oversized Content-Length (> 2048 bytes) immediately returns 413 Payload Too Large!
        {
            let mut sock = std::net::TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let req = concat!(
                "POST /api/config/daemon/raw HTTP/1.1\r\n",
                "Host: 127.0.0.1\r\n",
                "Authorization: Bearer root-secret-token\r\n",
                "Content-Type: application/json\r\n",
                "Content-Length: 10485760\r\n\r\n",
            );
            sock.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 413 "), "got: {}", resp);
            assert!(resp.to_ascii_lowercase().contains("connection: close"));
        }

        // 2. CORS preflight OPTIONS on protected route passes without auth failure for allowed origin
        {
            let mut sock = std::net::TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let req = concat!(
                "OPTIONS /api/start HTTP/1.1\r\n",
                "Host: localhost:8585\r\n",
                "Origin: http://localhost:8585\r\n",
                "Access-Control-Request-Method: POST\r\n",
                "Connection: close\r\n\r\n",
            );
            sock.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).unwrap();
            let lower = resp.to_ascii_lowercase();
            assert!(
                resp.starts_with("HTTP/1.1 200 ") || resp.starts_with("HTTP/1.1 204 "),
                "got: {}",
                resp
            );
            assert!(
                lower.contains("access-control-allow-origin: http://localhost:8585\r\n"),
                "got: {}",
                resp
            );
        }

        // 3. REST endpoint: allowed origin echoed, untrusted origin omitted (never wildcard `*`)
        {
            let mut ok_sock = std::net::TcpStream::connect(addr).unwrap();
            ok_sock
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            ok_sock
                .write_all(
                    concat!(
                        "GET /api/state HTTP/1.1\r\n",
                        "Host: localhost:8585\r\n",
                        "Origin: http://localhost:8585\r\n",
                        "Authorization: Bearer root-secret-token\r\n",
                        "Connection: close\r\n\r\n",
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut ok_resp = String::new();
            ok_sock.read_to_string(&mut ok_resp).unwrap();
            assert!(
                ok_resp
                    .to_ascii_lowercase()
                    .contains("access-control-allow-origin: http://localhost:8585\r\n"),
                "got: {}",
                ok_resp
            );

            let mut evil_sock = std::net::TcpStream::connect(addr).unwrap();
            evil_sock
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            evil_sock
                .write_all(
                    concat!(
                        "GET /api/state HTTP/1.1\r\n",
                        "Host: localhost:8585\r\n",
                        "Origin: https://evil.example\r\n",
                        "Authorization: Bearer root-secret-token\r\n",
                        "Connection: close\r\n\r\n",
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut evil_resp = String::new();
            evil_sock.read_to_string(&mut evil_resp).unwrap();
            assert!(
                !evil_resp
                    .to_ascii_lowercase()
                    .contains("access-control-allow-origin"),
                "got: {}",
                evil_resp
            );
        }

        // 4. SSE endpoint with untrusted origin: NO Access-Control-Allow-Origin and NEVER `*`!
        {
            let mut evil_sse = std::net::TcpStream::connect(addr).unwrap();
            evil_sse
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            evil_sse
                .write_all(
                    concat!(
                        "GET /api/events HTTP/1.1\r\n",
                        "Host: localhost:8585\r\n",
                        "Origin: https://evil.example\r\n",
                        "Authorization: Bearer root-secret-token\r\n\r\n",
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut buf = [0u8; 2048];
            let mut head = String::new();
            while !head.contains("\r\n\r\n") {
                let n = evil_sse.read(&mut buf).unwrap();
                assert!(n > 0);
                head.push_str(std::str::from_utf8(&buf[..n]).unwrap());
            }
            let head_part = head.split("\r\n\r\n").next().unwrap().to_ascii_lowercase();
            assert!(
                !head_part.contains("access-control-allow-origin"),
                "SSE leaked CORS header to untrusted origin: {}",
                head_part
            );
        }

        // 5. SSE endpoint with allowed origin: origin-restricted CORS, initial Connected event,
        //    Sse::keep_alive heartbeat, and prompt clean drain when CancellationToken fires!
        let mut sse_sock = std::net::TcpStream::connect(addr).unwrap();
        sse_sock
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        sse_sock
            .write_all(
                concat!(
                    "GET /api/events HTTP/1.1\r\n",
                    "Host: localhost:8585\r\n",
                    "Origin: http://localhost:8585\r\n",
                    "Authorization: Bearer root-secret-token\r\n\r\n",
                )
                .as_bytes(),
            )
            .unwrap();

        let mut accum = String::new();
        let mut buf = [0u8; 1024];
        while !(accum.contains("\"Connected\"") && accum.contains(": keepalive\n\n")) {
            let n = sse_sock.read(&mut buf).unwrap();
            assert!(n > 0, "SSE closed before heartbeat; got: {}", accum);
            accum.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
        let lower_accum = accum.to_ascii_lowercase();
        assert!(
            lower_accum.contains("access-control-allow-origin: http://localhost:8585\r\n"),
            "got: {}",
            accum
        );
        assert!(
            !lower_accum.contains("access-control-allow-origin: *"),
            "got: {}",
            accum
        );

        let drain_started = std::time::Instant::now();
        cancel_token.cancel();
        loop {
            let n = sse_sock.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
        }
        srv_thread.join().unwrap();
        assert!(
            drain_started.elapsed() < std::time::Duration::from_secs(2),
            "daemon server did not drain promptly on CancellationToken::cancel()"
        );
    }

    #[test]
    fn test_control_plane_client_https_session_csrf_bearer_crud_and_sse_against_daemon() {
        use webergency_stack_core::net::http::ControlPlaneClient;
        use webergency_stack_core::net::tls::TlsClientConfig;
        use webergency_stack_core::security::crypto::p384::P384Keypair;
        use webergency_stack_core::security::crypto::x509::{
            RootCertStore, generate_ca_signed_p384_cert, p384_keypair_to_pkcs8_pem,
        };

        let cert_dir = std::env::temp_dir().join(format!(
            "aether-daemon-tls-e2e-{}-{}",
            std::process::id(),
            system::unix_now()
        ));
        std::fs::create_dir_all(&cert_dir).unwrap();

        let kp = P384Keypair::from_secret_bytes(&[0x77u8; 48]).unwrap();
        let (_cert_der, cert_pem) = generate_ca_signed_p384_cert(
            "localhost",
            &["localhost", "127.0.0.1"],
            true,
            "localhost",
            &kp,
            &kp,
        );
        let key_pem = p384_keypair_to_pkcs8_pem(&kp);

        let cert_path = cert_dir.join("daemon.crt");
        let key_path = cert_dir.join("daemon.key");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();

        let daemon_cfg = system::AetherConfig {
            tls_cert: Some(cert_path.to_string_lossy().to_string()),
            tls_key: Some(key_path.to_string_lossy().to_string()),
            ..system::AetherConfig::default()
        };
        let acceptor = load_daemon_tls_acceptor(&daemon_cfg)
            .expect("TLS acceptor must load")
            .expect("TLS acceptor must be Some");

        let mut roots = RootCertStore::new();
        roots.add_pem_bundle(&cert_pem).unwrap();
        let cli_tls =
            TlsClientConfig::with_root_store(roots).with_alpn_protocols(vec![b"http/1.1".to_vec()]);

        let state = access_state(Some("machine-bearer-e2e"));
        state
            .read()
            .unwrap()
            .identity
            .create_user("operator", "correct-horse", system::Role::Edit)
            .unwrap();
        let cancel_token = state.read().unwrap().cancel_token.clone();

        let listener = webergency_stack_core::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("https://127.0.0.1:{}", addr.port());

        let state_for_srv = state.clone();
        let cancel_for_srv = cancel_token.clone();
        let srv_thread = std::thread::spawn(move || {
            let rt = webergency_stack_core::rt::Runtime::new().unwrap();
            rt.block_on(async move {
                let app = build_app(state_for_srv);
                crate::web::serve_tls_with_shutdown(
                    listener,
                    acceptor,
                    app,
                    default_web_server_config(),
                    cancel_for_srv,
                )
                .await
                .unwrap();
            });
        });

        // 1. Username/password session sign-in via ControlPlaneClient (passes CSRF Origin + Secure cookie)
        let mut session_cp = ControlPlaneClient::new(&base_url, None)
            .with_app_name("aether")
            .with_tls_config(cli_tls.clone());
        let sess_tok = session_cp
            .sign_in_session("/api/session/sign-in", "operator", "correct-horse")
            .expect("sign_in_session must succeed against aether-daemon");
        assert!(!sess_tok.is_empty());

        let create_resp: webergency_stack_core::codec::ConfigValue = session_cp
            .post_json(
                "/api/users",
                &webergency_stack_core::json!({
                    "name": "bob",
                    "password": "bob-password-99",
                    "role": "readonly"
                }),
            )
            .expect("CSRF-protected POST /api/users must succeed with session cookie");
        assert_eq!(create_resp["success"].as_bool(), Some(true));

        let users_resp: webergency_stack_core::codec::ConfigValue = session_cp
            .get_json("/api/users")
            .expect("GET /api/users must succeed");
        let user_names: Vec<&str> = users_resp["users"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|u| u["name"].as_str())
            .collect();
        assert!(user_names.contains(&"operator"));
        assert!(user_names.contains(&"bob"));

        // 2. Bearer token client: JSON state read + real-time HTTPS SSE event streaming
        let bearer_cp = ControlPlaneClient::new(&base_url, Some("machine-bearer-e2e"))
            .with_app_name("aether")
            .with_tls_config(cli_tls);
        let state_resp: webergency_stack_core::codec::ConfigValue = bearer_cp
            .get_json("/api/state")
            .expect("Bearer GET /api/state must succeed");
        assert!(state_resp["instances"].is_array());

        let mut saw_connected = false;
        bearer_cp
            .stream_sse("/api/events", |data| {
                if data.contains("\"Connected\"") {
                    saw_connected = true;
                    return false;
                }
                true
            })
            .expect("HTTPS SSE stream must deliver initial Connected event");
        assert!(saw_connected);

        cancel_token.cancel();
        srv_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&cert_dir);
    }

    #[test]
    fn runtime_routes_enforce_auth_rbac_and_validate_isolation() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("root-runtime-tok"));
            {
                let id_store = state.read().unwrap().identity.clone();
                id_store
                    .create_user("metrics-only", "correct-horse", system::Role::MetricsViewer)
                    .unwrap();
                id_store
                    .create_user_scoped(
                        "tenant-a-admin",
                        "correct-horse",
                        system::Role::TenantAdmin,
                        "tenant-a",
                        Vec::new(),
                    )
                    .unwrap();
                id_store
                    .create_user("super-reader", "correct-horse", system::Role::SuperReader)
                    .unwrap();
                id_store
                    .create_user("super-admin", "correct-horse", system::Role::SuperAdmin)
                    .unwrap();
            }

            // Unauthenticated -> 401
            let res = call(build_app(state.clone()), "GET", "/api/runtime/status", None, false, None, None).await;
            assert_eq!(res.status(), crate::web::StatusCode::UNAUTHORIZED);
            let res = call(
                build_app(state.clone()),
                "POST",
                "/api/runtime/install",
                None,
                false,
                None,
                Some(r#"{"isolation":"gvisor"}"#),
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::UNAUTHORIZED);

            // Sign in test users
            let sign_in = |u: &str| {
                let state_c = state.clone();
                let body = format!(r#"{{"username":"{}","password":"correct-horse"}}"#, u);
                async move {
                    let r = call(
                        build_app(state_c),
                        "POST",
                        "/api/session/sign-in",
                        None,
                        true,
                        None,
                        Some(&body),
                    )
                    .await;
                    assert_eq!(r.status(), crate::web::StatusCode::OK);
                    cookie_of(&r)
                }
            };
            let metrics_cookie = sign_in("metrics-only").await;
            let tenant_admin_cookie = sign_in("tenant-a-admin").await;
            let super_reader_cookie = sign_in("super-reader").await;
            let super_admin_cookie = sign_in("super-admin").await;

            // Missing StateRead -> 403
            let res = call(
                build_app(state.clone()),
                "GET",
                "/api/runtime/status",
                Some(&metrics_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::FORBIDDEN);

            // Tenant-scoped TenantAdmin (non-global) -> 403 on both
            let res = call(
                build_app(state.clone()),
                "GET",
                "/api/runtime/status",
                Some(&tenant_admin_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::FORBIDDEN);
            let res = call(
                build_app(state.clone()),
                "POST",
                "/api/runtime/install",
                Some(&tenant_admin_cookie),
                true,
                None,
                Some(r#"{"isolation":"gvisor"}"#),
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::FORBIDDEN);

            // Global SuperReader -> 200 on status, 403 on install
            let res = call(
                build_app(state.clone()),
                "GET",
                "/api/runtime/status",
                Some(&super_reader_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::OK);
            let res = call(
                build_app(state.clone()),
                "POST",
                "/api/runtime/install",
                Some(&super_reader_cookie),
                true,
                None,
                Some(r#"{"isolation":"gvisor"}"#),
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::FORBIDDEN);

            // Root bearer -> 200 on status with camelCase keys & 3 runtimes (oci, gvisor, krun)
            let res = call(
                build_app(state.clone()),
                "GET",
                "/api/runtime/status",
                None,
                false,
                Some("root-runtime-tok"),
                None,
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::OK);
            let body_bytes = res.into_body().into_bytes().await.unwrap();
            let body: webergency_stack_core::codec::ConfigValue =
                webergency_stack_core::codec::json::from_slice(&body_bytes).unwrap();
            assert!(body.get("autoInstallIsolation").and_then(|v| v.as_bool()).is_some());
            let runtimes = body.get("runtimes").and_then(|v| v.as_array()).unwrap();
            let names: Vec<&str> = runtimes
                .iter()
                .filter_map(|r| r.get("isolation").and_then(|v| v.as_str()))
                .collect();
            assert_eq!(names, vec!["oci", "gvisor", "krun"]);

            // Invalid isolations rejected with 400 for global admin / root
            for (bad, label) in [
                (r#"{"isolation":"oci"}"#, "oci"),
                (r#"{"isolation":"kata"}"#, "kata"),
                (r#"{"isolation":"unknown"}"#, "unknown"),
            ] {
                let r = call(
                    build_app(state.clone()),
                    "POST",
                    "/api/runtime/install",
                    Some(&super_admin_cookie),
                    true,
                    None,
                    Some(bad),
                )
                .await;
                assert_eq!(
                    r.status(),
                    crate::web::StatusCode::BAD_REQUEST,
                    "expected 400 for {}",
                    label
                );
            }
        });
    }

    #[test]
    fn conflicting_target_instance_ids_return_400() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("root-conflict-tok"));
            state
                .read()
                .unwrap()
                .identity
                .create_user_scoped(
                    "acme-op",
                    "correct-horse",
                    system::Role::Edit,
                    "acme",
                    Vec::new(),
                )
                .unwrap();

            let signed = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"acme-op","password":"correct-horse"}"#),
            )
            .await;
            let cookie = cookie_of(&signed);

            // Body conflict: instanceId vs id -> 400 BEFORE tenant auth
            let res = call(
                build_app(state.clone()),
                "POST",
                "/api/start",
                Some(&cookie),
                true,
                None,
                Some(r#"{"instanceId":"acme-pod","id":"globex-pod"}"#),
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::BAD_REQUEST);

            // Body conflict with root bearer -> 400 as well
            let res_root = call(
                build_app(state.clone()),
                "POST",
                "/api/instance/update",
                None,
                false,
                Some("root-conflict-tok"),
                Some(r#"{"instance_id":"acme-pod","id":"globex-pod","version":"1.0.0"}"#),
            )
            .await;
            assert_eq!(res_root.status(), crate::web::StatusCode::BAD_REQUEST);
        });
    }

    #[test]
    fn kill_denies_cross_tenant_or_unowned_pid_for_scoped_caller() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("root-kill-tok"));
            state
                .read()
                .unwrap()
                .identity
                .create_user_scoped(
                    "acme-op",
                    "correct-horse",
                    system::Role::Edit,
                    "acme",
                    Vec::new(),
                )
                .unwrap();

            let signed = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"acme-op","password":"correct-horse"}"#),
            )
            .await;
            let cookie = cookie_of(&signed);

            // Scoped caller supplying an arbitrary PID without an owned instance -> 403
            let res = call(
                build_app(state.clone()),
                "POST",
                "/api/kill",
                Some(&cookie),
                true,
                None,
                Some(r#"{"pid":999999}"#),
            )
            .await;
            assert_eq!(res.status(), crate::web::StatusCode::FORBIDDEN);
        });
    }

    #[test]
    fn list_backups_filters_by_tenant_and_requires_caller() {
        webergency_stack_core::rt::block_on(async {
            let tmp_dir = std::env::temp_dir().join(format!(
                "aether-backup-filter-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&tmp_dir);
            std::fs::create_dir_all(&tmp_dir).unwrap();

            let state = access_state(Some("root-bk-tok"));
            {
                let id_store = state.read().unwrap().identity.clone();
                id_store
                    .create_user_scoped(
                        "acme-reader",
                        "correct-horse",
                        system::Role::Readonly,
                        "acme",
                        Vec::new(),
                    )
                    .unwrap();
            }

            // Unauthenticated -> 401
            let unauth = call(
                build_app(state.clone()),
                "GET",
                "/api/backups",
                None,
                false,
                None,
                None,
            )
            .await;
            assert_eq!(unauth.status(), crate::web::StatusCode::UNAUTHORIZED);

            // Direct handler call without Caller extension -> 401
            let mut req = crate::web::Request::new(crate::web::Method::get(), "/api/backups".into());
            let caller_res =
                <crate::auth::Caller as crate::web::FromRequest<()>>::from_request(&mut req, &())
                    .await;
            assert_eq!(
                caller_res.unwrap_err().status(),
                crate::web::StatusCode::UNAUTHORIZED
            );

            // Create fake managed backup archives in a test dir
            let acme_meta = system::BackupMetadata {
                instance_id: "acme-app-test-bk".to_string(),
                created_at: "2026-12-29T00:00:00Z".to_string(),
                aether_version: "0.1.0".to_string(),
                instance_info: None,
                has_portable_secrets: false,
            };
            let globex_meta = system::BackupMetadata {
                instance_id: "globex-app-test-bk".to_string(),
                created_at: "2026-12-29T00:00:00Z".to_string(),
                aether_version: "0.1.0".to_string(),
                instance_info: None,
                has_portable_secrets: false,
            };
            for (name, meta) in [
                ("acme-app-test-bk_backup_1.tar.gz", &acme_meta),
                ("globex-app-test-bk_backup_1.tar.gz", &globex_meta),
            ] {
                let mut f = std::fs::File::create(tmp_dir.join(name)).unwrap();
                let gz = webergency_stack_core::storage::GzipEncoder::new(&mut f).unwrap();
                let mut tar = webergency_stack_core::storage::archive::TarStreamWriter::new(gz);
                let json = webergency_stack_core::codec::json::to_vec_pretty(meta);
                tar.append_file("meta.json", &json, 0o644).unwrap();
                let gz = tar.finish().unwrap();
                let _ = gz.finish().unwrap();
            }

            let signed = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"acme-reader","password":"correct-horse"}"#),
            )
            .await;
            let acme_cookie = cookie_of(&signed);

            let res_acme = call(
                build_app(state.clone()),
                "GET",
                "/api/backups",
                Some(&acme_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(res_acme.status(), crate::web::StatusCode::OK);
            let body_bytes = res_acme.into_body().into_bytes().await.unwrap();
            let text = String::from_utf8_lossy(&body_bytes);
            assert!(text.contains("\"success\":true"));
            assert!(!text.contains("globex-app-test-bk"));

            let _ = std::fs::remove_dir_all(&tmp_dir);
        });
    }

    #[test]
    fn is_tls_request_never_trusts_origin_referer_and_requires_loopback_peer() {
        use crate::auth::{extract_client_ip_with_peer, is_tls_request, is_tls_request_with_peer};
        use crate::web::{HeaderMap, HeaderValue, header};

        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, HeaderValue::from("https://evil.example"));
        headers.insert(header::REFERER, HeaderValue::from("https://evil.example/page"));
        let loopback_v4: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let loopback_v6: std::net::SocketAddr = "[::1]:40000".parse().unwrap();
        let remote: std::net::SocketAddr = "203.0.113.10:40000".parse().unwrap();

        // Origin / Referer alone must NEVER enable Secure cookie flag
        assert!(!is_tls_request(&headers));
        assert!(!is_tls_request_with_peer(&headers, Some(loopback_v4)));
        assert!(!is_tls_request_with_peer(&headers, Some(loopback_v6)));
        assert!(!is_tls_request_with_peer(&headers, Some(remote)));

        // X-Forwarded-Proto: https trusted ONLY from explicit loopback peer
        headers.insert("x-forwarded-proto", HeaderValue::from("https"));
        assert!(!is_tls_request(&headers));
        assert!(!is_tls_request_with_peer(&headers, None));
        assert!(!is_tls_request_with_peer(&headers, Some(remote)));
        assert!(is_tls_request_with_peer(&headers, Some(loopback_v4)));
        assert!(is_tls_request_with_peer(&headers, Some(loopback_v6)));

        // X-Forwarded-For / X-Real-IP trusted ONLY from explicit loopback peer
        let mut ip_headers = HeaderMap::new();
        ip_headers.insert("x-forwarded-for", HeaderValue::from("198.51.100.7"));
        ip_headers.insert("x-real-ip", HeaderValue::from("198.51.100.8"));
        assert_eq!(extract_client_ip_with_peer(&ip_headers, None), "local");
        assert_eq!(
            extract_client_ip_with_peer(&ip_headers, Some(remote)),
            "203.0.113.10"
        );
        assert_eq!(
            extract_client_ip_with_peer(&ip_headers, Some(loopback_v4)),
            "198.51.100.7"
        );
        assert_eq!(
            extract_client_ip_with_peer(&ip_headers, Some(loopback_v6)),
            "198.51.100.7"
        );
    }

    #[test]
    fn try_mark_instance_updating_is_atomic() {
        let state = access_state(None);
        assert!(crate::state::try_mark_instance_updating(&state, "app-atomic"));
        assert!(!crate::state::try_mark_instance_updating(&state, "app-atomic"));
        unmark_instance_updating(&state, "app-atomic");
        assert!(crate::state::try_mark_instance_updating(&state, "app-atomic"));
    }

    #[test]
    fn prom_label_escaping_handles_quotes_backslashes_and_newlines() {
        let escaped = crate::routes::system::escape_prom_label("a\\b\"c\nd");
        assert_eq!(escaped, "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn sign_in_rate_limiter_evicts_oldest_not_arbitrary() {
        let limiter = SignInRateLimiter::new();
        let base = 1_000_000u64;
        // Fill 1024 active keys within the window; key-0 is oldest
        for i in 0..1024 {
            limiter.record_failure(&format!("ip-{}", i), base + (i / 100));
        }
        // Recording a 1025th key must evict an oldest-timestamp key (timestamp == base)
        limiter.record_failure("ip-new", base + 20);
        // Key ip-1023 (newest timestamp base + 10) must still be tracked
        for _ in 0..9 {
            assert!(limiter.record_failure("ip-1023", base + 20));
        }
        assert!(!limiter.record_failure("ip-1023", base + 20));
    }

    #[test]
    fn doctor_and_gc_enforce_auth_rbac_and_return_camel_case_reports() {
        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("root-doc-tok"));
            {
                let id_store = state.read().unwrap().identity.clone();
                id_store
                    .create_user_scoped(
                        "acme-admin",
                        "correct-horse",
                        system::Role::TenantAdmin,
                        "acme",
                        Vec::new(),
                    )
                    .unwrap();
                id_store
                    .create_user(
                        "super-reader",
                        "correct-horse",
                        system::Role::SuperReader,
                    )
                    .unwrap();
                id_store
                    .create_user(
                        "metrics-only",
                        "correct-horse",
                        system::Role::MetricsViewer,
                    )
                    .unwrap();
            }

            // Unauthenticated -> 401
            let unauth_doc = call(
                build_app(state.clone()),
                "GET",
                "/api/doctor",
                None,
                false,
                None,
                None,
            )
            .await;
            assert_eq!(unauth_doc.status(), crate::web::StatusCode::UNAUTHORIZED);

            let unauth_gc = call(
                build_app(state.clone()),
                "POST",
                "/api/gc",
                None,
                false,
                None,
                Some(r#"{"dryRun":true}"#),
            )
            .await;
            assert_eq!(unauth_gc.status(), crate::web::StatusCode::UNAUTHORIZED);

            let acme_login = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"acme-admin","password":"correct-horse"}"#),
            )
            .await;
            let acme_cookie = cookie_of(&acme_login);

            let reader_login = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"super-reader","password":"correct-horse"}"#),
            )
            .await;
            let reader_cookie = cookie_of(&reader_login);

            let metrics_login = call(
                build_app(state.clone()),
                "POST",
                "/api/session/sign-in",
                None,
                true,
                None,
                Some(r#"{"name":"metrics-only","password":"correct-horse"}"#),
            )
            .await;
            let metrics_cookie = cookie_of(&metrics_login);

            // Global user missing StateRead -> 403 on /api/doctor
            let metrics_doc = call(
                build_app(state.clone()),
                "GET",
                "/api/doctor",
                Some(&metrics_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(metrics_doc.status(), crate::web::StatusCode::FORBIDDEN);

            // Non-global tenant admin -> 403 on both /api/doctor and /api/gc
            let acme_doc = call(
                build_app(state.clone()),
                "GET",
                "/api/doctor",
                Some(&acme_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(acme_doc.status(), crate::web::StatusCode::FORBIDDEN);

            let acme_gc = call(
                build_app(state.clone()),
                "POST",
                "/api/gc",
                Some(&acme_cookie),
                true,
                None,
                Some(r#"{"dryRun":true}"#),
            )
            .await;
            assert_eq!(acme_gc.status(), crate::web::StatusCode::FORBIDDEN);

            // Global non-admin -> 200 on /api/doctor, 403 on /api/gc
            let edit_doc = call(
                build_app(state.clone()),
                "GET",
                "/api/doctor",
                Some(&reader_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(edit_doc.status(), crate::web::StatusCode::OK);
            let doc_bytes = edit_doc.into_body().into_bytes().await.unwrap();
            let doc_text = String::from_utf8_lossy(&doc_bytes);
            assert!(doc_text.contains("\"overall\""), "doctor response: {}", doc_text);
            assert!(doc_text.contains("\"checks\""), "doctor response: {}", doc_text);

            let edit_gc = call(
                build_app(state.clone()),
                "POST",
                "/api/gc",
                Some(&reader_cookie),
                true,
                None,
                Some(r#"{"dryRun":true}"#),
            )
            .await;
            assert_eq!(edit_gc.status(), crate::web::StatusCode::FORBIDDEN);

            // Root bearer -> 200 on POST /api/gc with dryRun:true returns camelCase GcReport
            let gc_res = call(
                build_app(state.clone()),
                "POST",
                "/api/gc",
                None,
                false,
                Some("root-doc-tok"),
                Some(r#"{"dryRun":true}"#),
            )
            .await;
            assert_eq!(gc_res.status(), crate::web::StatusCode::OK);
            let gc_bytes = gc_res.into_body().into_bytes().await.unwrap();
            let gc_text = String::from_utf8_lossy(&gc_bytes);
            assert!(gc_text.contains("\"dryRun\":true"), "gc response: {}", gc_text);
            assert!(gc_text.contains("\"removedStaticTempDirs\""), "gc response: {}", gc_text);
            assert!(gc_text.contains("\"removedContainers\""), "gc response: {}", gc_text);
            assert!(gc_text.contains("\"removedNetns\""), "gc response: {}", gc_text);
            assert!(gc_text.contains("\"removedNftTables\""), "gc response: {}", gc_text);
            assert!(gc_text.contains("\"removedJobLogFiles\""), "gc response: {}", gc_text);
            assert!(gc_text.contains("\"freedBytes\""), "gc response: {}", gc_text);
            assert!(gc_text.contains("\"errors\""), "gc response: {}", gc_text);
        });
    }

    #[test]
    fn ingress_routes_enforce_rbac_redact_secrets_and_crud() {
        static CFG_ENV_LOCK: Mutex<()> = Mutex::new(());
        let _env_guard = CFG_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());

        struct EnvRestore {
            prev: Option<std::ffi::OsString>,
            temp_dir: std::path::PathBuf,
        }
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                unsafe {
                    match &self.prev {
                        Some(v) => std::env::set_var("AETHER_CONFIG", v),
                        None => std::env::remove_var("AETHER_CONFIG"),
                    }
                }
                let _ = std::fs::remove_dir_all(&self.temp_dir);
            }
        }

        let temp_dir = std::env::temp_dir().join(format!(
            "aether-ingress-api-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cert_dir = temp_dir.join("certs");
        std::fs::create_dir_all(&cert_dir).unwrap();
        let cfg_path = temp_dir.join("aether.yml");

        let _restore = EnvRestore {
            prev: std::env::var_os("AETHER_CONFIG"),
            temp_dir: temp_dir.clone(),
        };
        unsafe {
            std::env::set_var("AETHER_CONFIG", &cfg_path);
        }

        let mut cfg = system::AetherConfig::default();
        cfg.ingress.cert_storage_dir = cert_dir.display().to_string();
        cfg.ingress.acme_challenge = "dns-01".to_string();
        cfg.ingress.acme_dns_provider = Some("cloudflare".to_string());
        cfg.ingress.acme_dns_api_token = Some("super-secret-cf-token-xyz".to_string());
        assert!(system::save_daemon_config(&cfg));

        webergency_stack_core::rt::block_on(async {
            let state = access_state(Some("root-ing-tok"));
            {
                let id_store = state.read().unwrap().identity.clone();
                id_store
                    .create_user_scoped(
                        "acme-admin",
                        "correct-horse",
                        system::Role::TenantAdmin,
                        "acme",
                        Vec::new(),
                    )
                    .unwrap();
                id_store
                    .create_user("super-reader", "correct-horse", system::Role::SuperReader)
                    .unwrap();
                id_store
                    .create_user(
                        "metrics-only",
                        "correct-horse",
                        system::Role::MetricsViewer,
                    )
                    .unwrap();
            }

            // 1. Unauthenticated -> 401 on all 4 endpoints
            for (method, uri, body) in [
                ("GET", "/api/ingress/status", None),
                (
                    "POST",
                    "/api/ingress/routes",
                    Some(r#"{"host":"atlas.example.com","upstream":"http://127.0.0.1:7443"}"#),
                ),
                ("DELETE", "/api/ingress/routes/atlas.example.com", None),
                ("GET", "/api/ingress/ca", None),
            ] {
                let res = call(build_app(state.clone()), method, uri, None, false, None, body).await;
                assert_eq!(
                    res.status(),
                    crate::web::StatusCode::UNAUTHORIZED,
                    "expected 401 for {} {}",
                    method,
                    uri
                );
            }

            let login = |name: &'static str| {
                let st = state.clone();
                async move {
                    let resp = call(
                        build_app(st),
                        "POST",
                        "/api/session/sign-in",
                        None,
                        true,
                        None,
                        Some(&format!(r#"{{"name":"{}","password":"correct-horse"}}"#, name)),
                    )
                    .await;
                    cookie_of(&resp)
                }
            };
            let acme_cookie = login("acme-admin").await;
            let reader_cookie = login("super-reader").await;
            let metrics_cookie = login("metrics-only").await;

            // 2. Non-global tenant admin -> 403 on all 4 endpoints
            for (method, uri, origin, body) in [
                ("GET", "/api/ingress/status", false, None),
                (
                    "POST",
                    "/api/ingress/routes",
                    true,
                    Some(r#"{"host":"atlas.example.com","upstream":"http://127.0.0.1:7443"}"#),
                ),
                ("DELETE", "/api/ingress/routes/atlas.example.com", true, None),
                ("GET", "/api/ingress/ca", false, None),
            ] {
                let res = call(
                    build_app(state.clone()),
                    method,
                    uri,
                    Some(&acme_cookie),
                    origin,
                    None,
                    body,
                )
                .await;
                assert_eq!(
                    res.status(),
                    crate::web::StatusCode::FORBIDDEN,
                    "expected 403 for acme-admin {} {}",
                    method,
                    uri
                );
            }

            // 3. Global MetricsViewer missing StateRead -> 403 on GET status & ca
            for uri in ["/api/ingress/status", "/api/ingress/ca"] {
                let res = call(
                    build_app(state.clone()),
                    "GET",
                    uri,
                    Some(&metrics_cookie),
                    false,
                    None,
                    None,
                )
                .await;
                assert_eq!(res.status(), crate::web::StatusCode::FORBIDDEN);
            }

            // 4. Global SuperReader -> 200 on GET /api/ingress/status (redacted), 404 on missing CA, 403 on POST/DELETE
            let status_res = call(
                build_app(state.clone()),
                "GET",
                "/api/ingress/status",
                Some(&reader_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(status_res.status(), crate::web::StatusCode::OK);
            let status_bytes = status_res.into_body().into_bytes().await.unwrap();
            let status_text = String::from_utf8_lossy(&status_bytes);
            assert!(
                !status_text.contains("super-secret-cf-token-xyz"),
                "token leaked in status response: {}",
                status_text
            );
            assert!(
                status_text.contains("\"acmeDnsApiToken\":\"***\""),
                "expected redacted token in status response: {}",
                status_text
            );
            assert!(status_text.contains("\"routes\""));
            assert!(status_text.contains("\"certs\""));

            let ca_missing = call(
                build_app(state.clone()),
                "GET",
                "/api/ingress/ca",
                Some(&reader_cookie),
                false,
                None,
                None,
            )
            .await;
            assert_eq!(ca_missing.status(), crate::web::StatusCode::NOT_FOUND);

            let reader_post = call(
                build_app(state.clone()),
                "POST",
                "/api/ingress/routes",
                Some(&reader_cookie),
                true,
                None,
                Some(r#"{"host":"atlas.example.com","upstream":"http://127.0.0.1:7443"}"#),
            )
            .await;
            assert_eq!(reader_post.status(), crate::web::StatusCode::FORBIDDEN);

            let reader_del = call(
                build_app(state.clone()),
                "DELETE",
                "/api/ingress/routes/atlas.example.com",
                Some(&reader_cookie),
                true,
                None,
                None,
            )
            .await;
            assert_eq!(reader_del.status(), crate::web::StatusCode::FORBIDDEN);

            // 5. Root bearer CRUD: POST create Atlas route, upsert update, GET verifies, invalid 400, DELETE removes, DELETE again 404
            let bad_post = call(
                build_app(state.clone()),
                "POST",
                "/api/ingress/routes",
                None,
                false,
                Some("root-ing-tok"),
                Some(r#"{"host":"bad.example.com","upstream":"ftp://127.0.0.1:21"}"#),
            )
            .await;
            assert_eq!(bad_post.status(), crate::web::StatusCode::BAD_REQUEST);

            let create_res = call(
                build_app(state.clone()),
                "POST",
                "/api/ingress/routes",
                None,
                false,
                Some("root-ing-tok"),
                Some(r#"{"host":"Atlas.Example.COM.","upstream":"http://127.0.0.1:7443"}"#),
            )
            .await;
            assert_eq!(create_res.status(), crate::web::StatusCode::OK);
            let create_text = String::from_utf8_lossy(
                &create_res.into_body().into_bytes().await.unwrap(),
            )
            .into_owned();
            assert!(create_text.contains("\"action\":\"created\""));
            assert!(create_text.contains("\"host\":\"atlas.example.com\""));

            let update_res = call(
                build_app(state.clone()),
                "POST",
                "/api/ingress/routes",
                None,
                false,
                Some("root-ing-tok"),
                Some(r#"{"host":"atlas.example.com","upstream":"tcp://127.0.0.1:7443","tlsPassthrough":true}"#),
            )
            .await;
            assert_eq!(update_res.status(), crate::web::StatusCode::OK);
            let update_text = String::from_utf8_lossy(
                &update_res.into_body().into_bytes().await.unwrap(),
            )
            .into_owned();
            assert!(update_text.contains("\"action\":\"updated\""));
            assert!(update_text.contains("\"tlsPassthrough\":true"));

            let after_status = call(
                build_app(state.clone()),
                "GET",
                "/api/ingress/status",
                None,
                false,
                Some("root-ing-tok"),
                None,
            )
            .await;
            assert_eq!(after_status.status(), crate::web::StatusCode::OK);
            let after_text = String::from_utf8_lossy(
                &after_status.into_body().into_bytes().await.unwrap(),
            )
            .into_owned();
            assert!(after_text.contains("tcp://127.0.0.1:7443"));
            assert!(!after_text.contains("super-secret-cf-token-xyz"));

            let del_res = call(
                build_app(state.clone()),
                "DELETE",
                "/api/ingress/routes/ATLAS.example.com.",
                None,
                false,
                Some("root-ing-tok"),
                None,
            )
            .await;
            assert_eq!(del_res.status(), crate::web::StatusCode::OK);

            let del_missing = call(
                build_app(state.clone()),
                "DELETE",
                "/api/ingress/routes/atlas.example.com",
                None,
                false,
                Some("root-ing-tok"),
                None,
            )
            .await;
            assert_eq!(del_missing.status(), crate::web::StatusCode::NOT_FOUND);
        });
    }
}
