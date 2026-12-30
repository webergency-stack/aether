use crate::auth::{Caller, authorize_pid_for_caller, forbidden};
use crate::procfs::{collect_managed_pids, is_aether_managed_pid};
use crate::routes::system::{
    GetRawConfigResponse, SaveRawConfigPayload, create_log_stream_filtered,
    read_last_lines_filtered,
};
use crate::state::{
    ActionResponse, DaemonEvent, DaemonState, StartInstanceResponse, broadcast_event, read_state,
    sync_instance_state, try_mark_instance_updating, unmark_instance_updating, write_state,
};
use crate::web::{IntoResponse, Json, Path as AxumPath, Query, Response, State, StatusCode};
use aether_common::system;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use webergency_stack_core::codec::json as json_engine;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::json;
use webergency_stack_core::rt::sync::mpsc;
use webergency_stack_core::rt::task::{spawn, spawn_blocking};

pub(crate) fn resolve_valid_instance_id(raw_id: &str) -> Result<String, (StatusCode, String)> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Instance ID cannot be empty".to_string(),
        ));
    }
    if let Err(err) = system::validate_safe_identifier(trimmed) {
        return Err((StatusCode::BAD_REQUEST, err));
    }
    system::resolve_registered_instance_id(trimmed).map_err(|err| (StatusCode::NOT_FOUND, err))
}

#[derive(Debug, Clone)]
pub struct StartPayload {
    pub id: String,
    pub image: Option<String>,
    pub command: Option<Vec<String>>,
}

impl FromJson for StartPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(StartPayload {
            id: val
                .get_flexible("id")
                .or_else(|| val.get_flexible("name"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            image: val.get_as_opt("image")?,
            command: val.get_as_opt("command")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PidPayload {
    pub pid: u32,
    pub instance_id: Option<String>,
    pub id: Option<String>,
}

impl FromJson for PidPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(PidPayload {
            pid: val.get_or_default("pid"),
            instance_id: val
                .get_flexible("instanceId")
                .or_else(|| val.get_flexible("instance_id"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
            id: val.get_as_opt("id")?,
        })
    }
}

pub async fn handle_start(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<StartPayload>,
) -> Response {
    if payload.id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(StartInstanceResponse {
                success: false,
                error: Some("Instance ID cannot be empty".to_string()),
                cert_check_failed: None,
                missing_domains: None,
            }),
        )
            .into_response();
    }

    // R11: Reject caller-supplied image or command overrides
    let has_image_override = payload
        .image
        .as_ref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_command_override = payload
        .command
        .as_ref()
        .map(|c| !c.is_empty())
        .unwrap_or(false);
    if has_image_override || has_command_override {
        return (
            StatusCode::BAD_REQUEST,
            Json(StartInstanceResponse {
                success: false,
                error: Some(
                    "Runtime image or command overrides are not permitted; instances must launch using their registered configuration"
                        .to_string(),
                ),
                cert_check_failed: None,
                missing_domains: None,
            }),
        )
            .into_response();
    }

    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(StartInstanceResponse {
                    success: false,
                    error: Some(err),
                    cert_check_failed: None,
                    missing_domains: None,
                }),
            )
                .into_response();
        }
    };

    let (image, command) = {
        let registry = system::load_instance_registry();
        if let Some(entry) = registry.get(&id) {
            let img = entry.resolved_image();
            let cmd = entry
                .sandbox
                .as_ref()
                .map(|s| {
                    if s.command.is_empty() {
                        vec!["bash".to_string()]
                    } else {
                        s.command.clone()
                    }
                })
                .unwrap_or_else(|| vec!["bash".to_string()]);
            (img, cmd)
        } else {
            return (
                StatusCode::NOT_FOUND,
                Json(StartInstanceResponse {
                    success: false,
                    error: Some(format!("Instance '{}' not found in registry", payload.id)),
                    cert_check_failed: None,
                    missing_domains: None,
                }),
            )
                .into_response();
        }
    };

    broadcast_event(
        &state,
        DaemonEvent::InstanceStatusChanged {
            id: id.clone(),
            status: "STARTING".to_string(),
            pid: None,
            started_at: Some(system::utils::get_current_iso_time()),
            uptime: None,
        },
    );

    let id_for_task = id.clone();
    let img_for_task = image.clone();
    let cmd_for_task = command.clone();
    system::log_aether_event(&id, "[START] Start requested via API.");
    let success =
        spawn_blocking(move || system::start_pod(&id_for_task, &img_for_task, &cmd_for_task))
            .await
            .unwrap_or(false);

    if !success {
        system::log_aether_event(&id, "[START] Start failed.");
    }

    system::log_audit(
        "INSTANCE_START",
        "client",
        Some(&id),
        if success { "SUCCESS" } else { "FAILURE" },
        None,
        Some(json!({ "image": image, "command": command })),
    );

    if success {
        system::notify_ingress_reload();
        let id_for_info = id.clone();
        let (started_at, pid, reg_count) = spawn_blocking(move || {
            let reg = system::load_instance_registry();
            let started_at = reg
                .get(&id_for_info)
                .and_then(|e| e.events.started.clone())
                .or_else(|| Some(system::utils::get_current_iso_time()));
            let fast_procs = system::metrics::find_instance_processes_fast();
            let mut matching: Vec<_> = fast_procs
                .into_iter()
                .filter(|p| {
                    system::container::matches_instance_process(&p.command, &id_for_info, None)
                })
                .collect();
            matching.sort_by_key(|p| {
                if p.command.contains("aether-sandbox") {
                    0
                } else {
                    1
                }
            });
            let pid = matching.first().map(|p| p.pid);
            (started_at, pid, reg.len())
        })
        .await
        .unwrap_or_else(|_| (Some(system::utils::get_current_iso_time()), None, 0));

        broadcast_event(
            &state,
            DaemonEvent::InstanceStatusChanged {
                id: id.clone(),
                status: "RUNNING".to_string(),
                pid,
                started_at,
                uptime: None,
            },
        );
        broadcast_event(
            &state,
            DaemonEvent::InstanceRegistryUpdated { count: reg_count },
        );
        sync_instance_state(&state).await;
    }

    Json(StartInstanceResponse {
        success,
        error: if success {
            None
        } else {
            Some("Failed to start container pod".to_string())
        },
        cert_check_failed: None,
        missing_domains: None,
    })
    .into_response()
}

pub async fn handle_stop(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json(payload): Json<PidPayload>,
) -> Response {
    let raw_id = payload
        .instance_id
        .clone()
        .or(payload.id.clone())
        .unwrap_or_default();

    if payload.pid == 0 && raw_id.trim().is_empty() {
        return Json(ActionResponse {
            success: false,
            error: Some("Invalid pid or instance_id".to_string()),
        })
        .into_response();
    }

    let instance_id = if raw_id.trim().is_empty() {
        String::new()
    } else {
        match resolve_valid_instance_id(&raw_id) {
            Ok(id) => id,
            Err((status, err)) => {
                return (
                    status,
                    Json(ActionResponse {
                        success: false,
                        error: Some(err),
                    }),
                )
                    .into_response();
            }
        }
    };

    if !instance_id.is_empty()
        && !caller.can_access_tenant(&system::get_instance_tenant(&instance_id))
    {
        return forbidden();
    }

    let (task_sessions, reg_lock) = {
        let s = read_state(&state);
        (s.task_sessions.clone(), s.registry_lock.clone())
    };

    if payload.pid != 0 {
        let check_pid = payload.pid;
        let expected_opt = if instance_id.is_empty() {
            None
        } else {
            Some(instance_id.clone())
        };
        let caller_check = caller.clone();
        let sessions_check = task_sessions.clone();
        let check_res = spawn_blocking(move || {
            let managed_pids = collect_managed_pids();
            if !is_aether_managed_pid(check_pid, &managed_pids) {
                return Err(format!(
                    "PID {} does not belong to an Aether-managed sandbox or container instance",
                    check_pid
                ));
            }
            if !authorize_pid_for_caller(
                &caller_check,
                check_pid,
                expected_opt.as_deref(),
                &sessions_check,
            ) {
                return Err(format!(
                    "Forbidden: PID {} is not owned by caller tenant",
                    check_pid
                ));
            }
            Ok(())
        })
        .await;

        match check_res {
            Ok(Ok(())) => {}
            Ok(Err(err_msg)) => {
                system::log_audit(
                    "INSTANCE_STOP",
                    "client",
                    if instance_id.is_empty() {
                        None
                    } else {
                        Some(&instance_id)
                    },
                    "FAILURE",
                    Some(&err_msg),
                    Some(json!({ "pid": payload.pid })),
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(ActionResponse {
                        success: false,
                        error: Some(err_msg),
                    }),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ActionResponse {
                        success: false,
                        error: Some(format!("Join error: {}", e)),
                    }),
                )
                    .into_response();
            }
        }
    }

    let pid = if payload.pid == 0 {
        let inst_id_lookup = instance_id.clone();
        let found_pid = spawn_blocking(move || {
            let fast_procs = system::metrics::find_instance_processes_fast();
            let mut matching_procs: Vec<_> = fast_procs
                .into_iter()
                .filter(|p| {
                    system::container::matches_instance_process(&p.command, &inst_id_lookup, None)
                })
                .collect();
            matching_procs.sort_by_key(|p| {
                if p.command.contains("aether-sandbox") {
                    0
                } else {
                    1
                }
            });
            matching_procs.first().map(|rp| rp.pid)
        })
        .await
        .ok()
        .flatten();

        match found_pid {
            Some(found) => found,
            None => {
                if !instance_id.is_empty() {
                    let inst_id_task = instance_id.clone();
                    let reg_lock_task = reg_lock.clone();
                    let reg_count = spawn_blocking(move || {
                        let (is_pure_static, count) = {
                            let _g = reg_lock_task.lock().unwrap_or_else(|e| e.into_inner());
                            let mut reg = system::load_instance_registry();
                            let is_pure_static = reg
                                .get(&inst_id_task)
                                .and_then(|e| e.sandbox.as_ref())
                                .map(|s| s.is_pure_static())
                                .unwrap_or(false);
                            if let Some(entry) = reg.get_mut(&inst_id_task) {
                                entry.enabled = false;
                                entry.events.stopped = Some(system::utils::get_current_iso_time());
                                entry.events.started = None;
                                entry.health_status = None;
                                entry.replica_health = None;
                                system::save_instance_registry(&reg);
                            }
                            (is_pure_static, reg.len())
                        };
                        if is_pure_static {
                            system::notify_ingress_reload();
                            system::log_aether_event(
                                &inst_id_task,
                                "[STOP] Pure static site stopped (aether-ingress reload signaled).",
                            );
                        }
                        count
                    })
                    .await
                    .unwrap_or(0);
                    broadcast_event(
                        &state,
                        DaemonEvent::InstanceRegistryUpdated { count: reg_count },
                    );
                    broadcast_event(
                        &state,
                        DaemonEvent::InstanceStatusChanged {
                            id: instance_id,
                            status: "STOPPED".to_string(),
                            pid: None,
                            started_at: None,
                            uptime: None,
                        },
                    );
                    sync_instance_state(&state).await;
                }
                return Json(ActionResponse {
                    success: true,
                    error: None,
                })
                .into_response();
            }
        }
    } else {
        payload.pid
    };

    if !instance_id.is_empty() {
        system::log_aether_event(&instance_id, "[STOP] Stop requested via API.");
        let inst_id_task = instance_id.clone();
        let reg_lock_task = reg_lock.clone();
        let _ = spawn_blocking(move || {
            let _g = reg_lock_task.lock().unwrap_or_else(|e| e.into_inner());
            let mut reg = system::load_instance_registry();
            if let Some(entry) = reg.get_mut(&inst_id_task) {
                entry.enabled = false;
                entry.events.stopped = Some(system::utils::get_current_iso_time());
                entry.events.started = None;
                entry.health_status = None;
                entry.replica_health = None;
                system::save_instance_registry(&reg);
            }
        })
        .await;
        broadcast_event(
            &state,
            DaemonEvent::InstanceStatusChanged {
                id: instance_id.clone(),
                status: "STOPPING".to_string(),
                pid: None,
                started_at: None,
                uptime: None,
            },
        );
    }

    let inst_id_for_stop = instance_id.clone();
    let success = spawn_blocking(move || system::stop_pod(pid, &inst_id_for_stop))
        .await
        .unwrap_or(false);

    system::log_audit(
        "INSTANCE_STOP",
        "client",
        if instance_id.is_empty() {
            None
        } else {
            Some(&instance_id)
        },
        if success { "SUCCESS" } else { "FAILURE" },
        None,
        Some(json!({ "pid": pid })),
    );

    if success && !instance_id.is_empty() {
        system::notify_ingress_reload();
        broadcast_event(
            &state,
            DaemonEvent::InstanceStatusChanged {
                id: instance_id,
                status: "STOPPED".to_string(),
                pid: None,
                started_at: None,
                uptime: None,
            },
        );
        broadcast_event(
            &state,
            DaemonEvent::InstanceRegistryUpdated {
                count: system::load_instance_registry().len(),
            },
        );
        sync_instance_state(&state).await;
    }

    Json(ActionResponse {
        success,
        error: if success {
            None
        } else {
            Some("Failed to stop container pod".to_string())
        },
    })
    .into_response()
}

pub async fn handle_kill(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json(payload): Json<PidPayload>,
) -> Response {
    if payload.pid == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("Invalid pid".to_string()),
            }),
        )
            .into_response();
    }

    let expected_raw = payload
        .instance_id
        .as_deref()
        .or(payload.id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expected_resolved = match expected_raw {
        Some(raw) => match resolve_valid_instance_id(raw) {
            Ok(id) => {
                if !caller.can_access_tenant(&system::get_instance_tenant(&id)) {
                    return forbidden();
                }
                Some(id)
            }
            Err((status, err)) => {
                return (
                    status,
                    Json(ActionResponse {
                        success: false,
                        error: Some(err),
                    }),
                )
                    .into_response();
            }
        },
        None => None,
    };

    let task_sessions = read_state(&state).task_sessions.clone();
    let pid = payload.pid;
    let instance_id_audit = expected_resolved.clone().or_else(|| payload.instance_id.clone());
    let caller_check = caller.clone();
    let check_and_kill = spawn_blocking(move || {
        let managed_pids = collect_managed_pids();
        if !is_aether_managed_pid(pid, &managed_pids) {
            return Err(format!(
                "PID {} does not belong to an Aether-managed sandbox or container instance",
                pid
            ));
        }
        if !authorize_pid_for_caller(
            &caller_check,
            pid,
            expected_resolved.as_deref(),
            &task_sessions,
        ) {
            return Err(format!(
                "Forbidden: PID {} is not owned by caller tenant",
                pid
            ));
        }
        Ok(system::kill_process(pid))
    })
    .await;

    match check_and_kill {
        Ok(Ok(success)) => {
            if let Some(ref inst_id) = instance_id_audit
                && !inst_id.is_empty()
            {
                system::log_aether_event(
                    inst_id,
                    &format!("[KILL] Force kill requested (pid={}, success={})", pid, success),
                );
            }
            system::log_audit(
                "PROCESS_KILL",
                "client",
                instance_id_audit.as_deref(),
                if success { "SUCCESS" } else { "FAILURE" },
                None,
                Some(json!({ "pid": pid })),
            );
            Json(ActionResponse {
                success,
                error: None,
            })
            .into_response()
        }
        Ok(Err(err_msg)) => {
            system::log_audit(
                "PROCESS_KILL",
                "client",
                instance_id_audit.as_deref(),
                "FAILURE",
                Some(&err_msg),
                Some(json!({ "pid": pid })),
            );
            (
                StatusCode::FORBIDDEN,
                Json(ActionResponse {
                    success: false,
                    error: Some(err_msg),
                }),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_get_instance_config_raw(AxumPath(id): AxumPath<String>) -> Response {
    let id = match resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(GetRawConfigResponse {
                    success: false,
                    content: None,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let res = spawn_blocking(move || {
        let instances_path = system::get_instances_path();
        let path = instances_path.join(&id).join("config.json");
        if !path.exists() {
            return GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Config for instance '{}' does not exist", id)),
            };
        }
        match std::fs::read_to_string(path) {
            Ok(content) => GetRawConfigResponse {
                success: true,
                content: Some(content),
                error: None,
            },
            Err(e) => GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Error reading config: {}", e)),
            },
        }
    })
    .await;

    match res {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_post_instance_config_raw(
    caller: Caller,
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<SaveRawConfigPayload>,
) -> Response {
    let id = match resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let inst_tenant = system::get_instance_tenant(&id);
    if !caller.can_access_tenant(&inst_tenant) {
        return forbidden();
    }

    let mut parsed_val = match json_engine::from_str::<ConfigValue>(&payload.content) {
        Ok(val) => val,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Invalid JSON syntax: {}", e)),
                }),
            )
                .into_response();
        }
    };

    // R6: Never write plaintext variables into config.json
    let is_root = matches!(caller, Caller::Root);
    let policy = system::load_daemon_config().task_policy;
    let eff = policy.effective_for_tenant(&inst_tenant);

    if let ConfigValue::Object(ref mut obj) = parsed_val {
        obj.remove("variables");

        let requested_iso = match obj.get("isolation").and_then(|v| v.as_str()) {
            Some(iso_str) if !iso_str.trim().is_empty() => {
                match system::parse_task_isolation(iso_str) {
                    Ok(iso) => Some(iso),
                    Err(e) => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(ActionResponse {
                                success: false,
                                error: Some(e),
                            }),
                        )
                            .into_response();
                    }
                }
            }
            _ => None,
        };

        if let Some(ref min_raw) = eff.min_isolation
            && !min_raw.trim().is_empty()
        {
            let min_iso = match system::parse_task_isolation(min_raw) {
                Ok(i) => i,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(ActionResponse {
                            success: false,
                            error: Some(format!("Invalid policy min_isolation: {}", e)),
                        }),
                    )
                        .into_response();
                }
            };
            if !is_root {
                let effective_iso = requested_iso.unwrap_or(system::TaskIsolation::Oci);
                if system::isolation_rank(effective_iso) < system::isolation_rank(min_iso) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(ActionResponse {
                            success: false,
                            error: Some(format!(
                                "Isolation '{}' is weaker than required minimum '{}'",
                                effective_iso.as_str(),
                                min_iso.as_str()
                            )),
                        }),
                    )
                        .into_response();
                }
            }
        }

        // Validate allowedIPs / vpn.interface / ports / ingress BEFORE writing config.json
        if let Some(ips_val) = obj.get("allowedIPs").or_else(|| obj.get("ips")) {
            let Some(ips_arr) = ips_val.as_array() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ActionResponse {
                        success: false,
                        error: Some("allowedIPs must be an array of IP/CIDR strings".to_string()),
                    }),
                )
                    .into_response();
            };
            let mut ips = Vec::with_capacity(ips_arr.len());
            for item in ips_arr {
                let Some(s) = item.as_str() else {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(ActionResponse {
                            success: false,
                            error: Some("allowedIPs entries must be strings".to_string()),
                        }),
                    )
                        .into_response();
                };
                ips.push(s.to_string());
            }
            if let Err(e) = system::generate_nftables_rules(&id, 1, 1053, &ips, None, &[]) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ActionResponse {
                        success: false,
                        error: Some(format!("Invalid allowedIPs configuration: {}", e)),
                    }),
                )
                    .into_response();
            }
        }

        if let Some(vpn_val) = obj.get("vpn")
            && let Some(iface) = vpn_val.get("interface").and_then(|v| v.as_str())
            && let Err(e) = system::validate_network_interface(iface)
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Invalid VPN interface: {}", e)),
                }),
            )
                .into_response();
        }
    }

    let sanitized_content = json_engine::to_string_pretty(&parsed_val);

    let res = spawn_blocking(move || {
        let instances_path = system::get_instances_path();
        let path = instances_path.join(&id).join("config.json");
        if !path.exists() {
            return (
                StatusCode::NOT_FOUND,
                ActionResponse {
                    success: false,
                    error: Some(format!("Config path for instance '{}' does not exist", id)),
                },
            );
        }
        let previous = std::fs::read_to_string(&path).ok();
        match system::write_file_atomic_with_mode(&path, &sanitized_content, 0o600) {
            Ok(_) => match system::resolve_instance_sandbox_config(&id) {
                Ok(_) => {
                    system::log_aether_event(&id, "[CONFIG] Updated instance config.json");
                    (
                        StatusCode::OK,
                        ActionResponse {
                            success: true,
                            error: None,
                        },
                    )
                }
                Err(e) => {
                    if let Some(prev) = previous {
                        let _ = system::write_file_atomic_with_mode(&path, &prev, 0o600);
                    }
                    (
                        StatusCode::BAD_REQUEST,
                        ActionResponse {
                            success: false,
                            error: Some(e),
                        },
                    )
                }
            },
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ActionResponse {
                    success: false,
                    error: Some(format!("Failed to write config: {}", e)),
                },
            ),
        }
    })
    .await;

    match res {
        Ok((status, resp)) => (status, Json(resp)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_get_instance_env_raw(AxumPath(id): AxumPath<String>) -> Response {
    let id = match resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(GetRawConfigResponse {
                    success: false,
                    content: None,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let res = spawn_blocking(move || match system::crypto::load_instance_env(&id) {
        Ok(variables) => {
            let env_content = system::crypto::serialize_env_str(&variables);
            GetRawConfigResponse {
                success: true,
                content: Some(env_content),
                error: None,
            }
        }
        Err(e) => GetRawConfigResponse {
            success: false,
            content: None,
            error: Some(format!("Error reading encrypted env: {}", e)),
        },
    })
    .await;

    match res {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_post_instance_env_raw(
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<SaveRawConfigPayload>,
) -> Response {
    let id = match resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let res = spawn_blocking(move || {
        let mut variables = system::crypto::load_instance_env(&id).unwrap_or_default();
        variables.extend(system::crypto::parse_env_str(&payload.content));

        if let Err(e) = system::crypto::save_instance_env(&id, &variables) {
            return ActionResponse {
                success: false,
                error: Some(format!("Failed to save encrypted env: {}", e)),
            };
        }

        let _ = system::resolve_instance_sandbox_config(&id);

        system::log_aether_event(
            &id,
            &format!("[ENV] Updated environment variables ({} keys)", variables.len()),
        );

        system::log_audit(
            "INSTANCE_ENV_UPDATE",
            "client",
            Some(&id),
            "SUCCESS",
            None,
            None,
        );
        ActionResponse {
            success: true,
            error: None,
        }
    })
    .await;

    match res {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_get_instance_env_example_raw(AxumPath(id): AxumPath<String>) -> Response {
    let id = match resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(GetRawConfigResponse {
                    success: false,
                    content: None,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let res = spawn_blocking(move || {
        let instances_path = system::get_instances_path();
        let path = instances_path.join(&id).join(".env.example");
        if !path.exists() {
            return GetRawConfigResponse {
                success: false,
                content: None,
                error: Some("No example env found".to_string()),
            };
        }
        match std::fs::read_to_string(path) {
            Ok(content) => GetRawConfigResponse {
                success: true,
                content: Some(content),
                error: None,
            },
            Err(e) => GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Error reading env example: {}", e)),
            },
        }
    })
    .await;

    match res {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct CreateInstancePayload {
    pub package: String,
    pub id: String,
    pub version: Option<String>,
    pub start: Option<bool>,
    pub tenant_id: Option<String>,
    pub image: Option<String>,
    pub command: Vec<String>,
    pub mounts: Vec<String>,
    pub workdir: Option<String>,
    pub ports: std::collections::HashMap<String, String>,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub limits: Option<system::PodLimits>,
    pub isolation: Option<String>,
}

impl FromJson for CreateInstancePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let tenant_id = val
            .get_flexible("tenantId")
            .or_else(|| val.get_flexible("tenant_id"))
            .or_else(|| val.get_flexible("tenant"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok(CreateInstancePayload {
            package: val.get_or_default("package"),
            id: val.get_or_default("id"),
            version: val.get_as_opt("version")?,
            start: val.get_as_opt("start")?,
            tenant_id,
            image: val.get_as_opt("image")?,
            command: val.get_as_or("command", Vec::new()),
            mounts: val.get_as_or("mounts", val.get_as_or("volumes", Vec::new())),
            workdir: val.get_as_opt("workdir")?,
            ports: system::manifest::extract_ports_map(val),
            allowed_domains: val.get_as_or(
                "allowedDomains",
                val.get_as_or("allowed_domains", Vec::new()),
            ),
            allowed_ips: val.get_as_or("allowedIPs", val.get_as_or("allowed_ips", Vec::new())),
            limits: val.get_as_opt("limits")?,
            isolation: val.get_as_opt("isolation")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CreateInstanceResponse {
    pub success: bool,
    pub id: Option<String>,
    pub error: Option<String>,
}

impl ToJson for CreateInstanceResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(ref v) = self.id {
            map.insert("id".to_string(), v.to_json());
        }
        if let Some(ref v) = self.error {
            map.insert("error".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

pub async fn handle_create_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json(payload): Json<CreateInstancePayload>,
) -> Response {
    let custom_image = payload
        .image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if (payload.package.is_empty() && custom_image.is_none()) || payload.id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some("Either 'package' or 'image', plus instance 'id', must be provided".to_string()),
            }),
        )
            .into_response();
    }

    if let Err(err) = system::validate_safe_identifier(&payload.id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some(err),
            }),
        )
            .into_response();
    }

    let effective_tenant = payload
        .tenant_id
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| {
            if caller.is_global_scope() {
                "default".to_string()
            } else {
                caller.tenant_id().to_string()
            }
        });

    if !caller.can_access_tenant(&effective_tenant) {
        return forbidden();
    }

    let package = payload.package.clone();
    let instance_id = payload.id.clone();
    let version = payload.version.clone();
    let start = payload.start.unwrap_or(true);
    let tenant_for_task = effective_tenant.clone();

    let pkg_for_task = package.clone();
    let id_for_task = instance_id.clone();
    let ver_for_task = version.clone();
    let image_for_task = custom_image.clone();
    let cmd_for_task = payload.command.clone();
    let mounts_for_task = payload.mounts.clone();
    let workdir_for_task = payload.workdir.clone();
    let ports_for_task = payload.ports.clone();
    let domains_for_task = payload.allowed_domains.clone();
    let ips_for_task = payload.allowed_ips.clone();
    let limits_for_task = payload.limits.clone();
    let isolation_for_task = payload.isolation.clone();
    if let Some(ref raw_iso) = isolation_for_task
        && !raw_iso.trim().is_empty()
        && let Err(e) = system::parse_task_isolation(raw_iso)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some(e),
            }),
        )
            .into_response();
    }
    let res = spawn_blocking(move || -> Result<String, String> {
        let created_id = if let Some(img) = image_for_task {
            system::create_custom_instance(system::CustomInstanceSpec {
                name: id_for_task,
                image: img,
                command: cmd_for_task,
                mounts: mounts_for_task,
                workdir: workdir_for_task,
                ports: ports_for_task,
                allowed_domains: domains_for_task,
                allowed_ips: ips_for_task,
                limits: limits_for_task,
                isolation: isolation_for_task,
                start,
            })?
        } else {
            system::create_instance(&pkg_for_task, &id_for_task, ver_for_task.as_deref(), start)?
        };
        system::set_instance_tenant(&created_id, &tenant_for_task);
        Ok(created_id)
    })
    .await;

    match res {
        Ok(Ok(instance_id)) => {
            broadcast_event(
                &state,
                DaemonEvent::InstanceRegistryUpdated {
                    count: system::load_instance_registry().len(),
                },
            );
            if start {
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: instance_id.clone(),
                        status: "STARTING".to_string(),
                        pid: None,
                        started_at: Some(system::utils::get_current_iso_time()),
                        uptime: None,
                    },
                );
            }
            system::log_audit(
                "INSTANCE_CREATE",
                "client",
                Some(&instance_id),
                "SUCCESS",
                None,
                Some(json!({ "package": package, "version": version, "start": start })),
            );
            sync_instance_state(&state).await;
            Json(CreateInstanceResponse {
                success: true,
                id: Some(instance_id),
                error: None,
            })
            .into_response()
        }
        Ok(Err(e)) => {
            system::log_audit(
                "INSTANCE_CREATE",
                "client",
                Some(&instance_id),
                "FAILURE",
                Some(&e),
                Some(json!({ "package": package, "version": version, "start": start })),
            );
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some(e),
            })
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct UpdatePreviewPayload {
    pub id: String,
    pub version: String,
}

impl FromJson for UpdatePreviewPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(UpdatePreviewPayload {
            id: val.get_or_default("id"),
            version: val.get_or_default("version"),
        })
    }
}

pub async fn handle_update_preview(
    Json(payload): Json<UpdatePreviewPayload>,
) -> (StatusCode, Json<ConfigValue>) {
    if payload.id.is_empty() || payload.version.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "success": false,
                "error": "Instance ID and version cannot be empty"
            })),
        );
    }

    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(json!({
                    "success": false,
                    "error": err
                })),
            );
        }
    };
    let version = payload.version;

    let res = spawn_blocking(move || system::compute_migration_preview(&id, &version)).await;

    match res {
        Ok(Ok(preview)) => (StatusCode::OK, Json(preview.to_json())),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "success": false,
                "error": e
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Join error: {}", e)
            })),
        ),
    }
}

#[derive(Debug, Clone)]
pub struct ResolveVersionPayload {
    pub id: Option<String>,
    pub package: Option<String>,
    pub version: Option<String>,
}

impl FromJson for ResolveVersionPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ResolveVersionPayload {
            id: val.get_as_opt("id")?,
            package: val.get_as_opt("package")?,
            version: val.get_as_opt("version")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ResolveVersionResponse {
    pub success: bool,
    pub version: Option<String>,
    pub package: Option<String>,
    pub error: Option<String>,
}

impl ToJson for ResolveVersionResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(ref v) = self.version {
            map.insert("version".to_string(), v.to_json());
        }
        if let Some(ref v) = self.package {
            map.insert("package".to_string(), v.to_json());
        }
        if let Some(ref v) = self.error {
            map.insert("error".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

pub async fn handle_resolve_version(
    Json(payload): Json<ResolveVersionPayload>,
) -> (StatusCode, Json<ResolveVersionResponse>) {
    if let Some(ref raw_id) = payload.id
        && let Err(err) = system::validate_safe_identifier(raw_id)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(ResolveVersionResponse {
                success: false,
                version: None,
                package: None,
                error: Some(err),
            }),
        );
    }

    let req_version = payload.version.unwrap_or_else(|| "latest".to_string());
    let res = spawn_blocking(move || {
        if let Some(ref id) = payload.id {
            let registry = system::load_instance_registry();
            let real_id = system::resolve_instance_id_from_registry(&registry, id)
                .map_err(|_| format!("Instance '{}' not found", id))?;
            let entry = registry
                .get(&real_id)
                .ok_or_else(|| format!("Instance '{}' not found", id))?;
            let pkg = entry.package.clone();
            let v = system::resolve_instance_target_version(&real_id, &req_version)?;
            Ok((pkg, v))
        } else if let Some(ref pkg) = payload.package {
            let v_trimmed = req_version.trim();
            let v_clean = v_trimmed.strip_prefix('v').unwrap_or(v_trimmed);
            if !v_clean.is_empty() && v_clean != "latest" {
                Ok((pkg.clone(), v_clean.to_string()))
            } else {
                let v = system::resolve_package_latest_version(pkg)?;
                Ok((pkg.clone(), v))
            }
        } else {
            Err("Either 'id' or 'package' must be provided".to_string())
        }
    })
    .await;

    match res {
        Ok(Ok((pkg, v))) => (
            StatusCode::OK,
            Json(ResolveVersionResponse {
                success: true,
                version: Some(v),
                package: Some(pkg),
                error: None,
            }),
        ),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(ResolveVersionResponse {
                success: false,
                version: None,
                package: None,
                error: Some(e),
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ResolveVersionResponse {
                success: false,
                version: None,
                package: None,
                error: Some(format!("Join error: {}", e)),
            }),
        ),
    }
}

#[derive(Debug, Clone)]
pub struct UpdateInstancePayload {
    pub id: String,
    pub version: String,
    pub variables: Option<std::collections::HashMap<String, String>>,
    pub remove_variables: Option<Vec<String>>,
    pub prune_obsolete: Option<bool>,
    pub ports: Option<std::collections::HashMap<String, String>>,
}

impl FromJson for UpdateInstancePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let remove_variables = val
            .get_as_opt("removeVariables")?
            .or(val.get_as_opt("remove_variables")?);
        let prune_obsolete = val
            .get_as_opt("pruneObsolete")?
            .or(val.get_as_opt("prune_obsolete")?);
        Ok(UpdateInstancePayload {
            id: val.get_or_default("id"),
            version: val.get_or_default("version"),
            variables: val.get_as_opt("variables")?,
            remove_variables,
            prune_obsolete,
            ports: val.get_as_opt("ports")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpdateQuery {
    pub stream: Option<bool>,
}

impl FromJson for UpdateQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let stream = match val.get("stream") {
            Some(ConfigValue::Bool(b)) => Some(*b),
            Some(ConfigValue::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            },
            Some(ConfigValue::Null) | None => None,
            _ => None,
        };
        Ok(UpdateQuery { stream })
    }
}

pub async fn handle_update_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Query(query): Query<UpdateQuery>,
    Json(payload): Json<UpdateInstancePayload>,
) -> Response {
    if payload.id.is_empty() || payload.version.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("Instance ID and version cannot be empty".to_string()),
            }),
        )
            .into_response();
    }

    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    if let Err(err) = system::validate_safe_identifier(&payload.version) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Invalid version identifier: {}", err)),
            }),
        )
            .into_response();
    }

    let id_for_ver = id.clone();
    let req_ver = payload.version.clone();
    let version = match spawn_blocking(move || {
        system::resolve_instance_target_version(&id_for_ver, &req_ver)
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Failed to resolve version: {}", e)),
                }),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Join error: {}", e)),
                }),
            )
                .into_response();
        }
    };

    // Per-instance atomic update lock (R20)
    if !try_mark_instance_updating(&state, &id) {
        return (
            StatusCode::CONFLICT,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Instance '{}' is already being updated", id)),
            }),
        )
            .into_response();
    }

    let variables = payload.variables.clone();
    let remove_variables = payload.remove_variables.clone();
    let prune_obsolete = payload.prune_obsolete.unwrap_or(false);
    let ports = payload.ports.clone();

    broadcast_event(
        &state,
        DaemonEvent::InstanceStatusChanged {
            id: id.clone(),
            status: "UPDATING".to_string(),
            pid: None,
            started_at: None,
            uptime: None,
        },
    );
    broadcast_event(
        &state,
        DaemonEvent::RollingUpdateProgress {
            id: id.clone(),
            stage: "Starting".to_string(),
            message: format!("Rolling update to v{}...", version),
            percent: Some(10),
        },
    );

    let event_tx = {
        let guard = read_state(&state);
        guard.event_tx.clone()
    };

    let is_streaming = query.stream.unwrap_or(false);

    if is_streaming {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        let id_task = id.clone();
        let ver_task = version.clone();
        let state_task = state.clone();

        let tx_progress = tx.clone();
        let id_progress = id.clone();
        let ev_tx = event_tx.clone();

        let _ = tx.send(
            json!({
                "stage": "Starting",
                "message": format!("Rolling update to v{}...", version),
                "percent": 10
            })
            .to_string(),
        );

        spawn(async move {
            let id_inner = id_task.clone();
            let ver_inner = ver_task.clone();
            let res = spawn_blocking(move || {
                let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                    let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                        id: id_progress.clone(),
                        stage: stage.to_string(),
                        message: msg.to_string(),
                        percent: pct,
                    });
                    let line = json!({
                        "stage": stage,
                        "message": msg,
                        "percent": pct,
                    });
                    let _ = tx_progress.send(line.to_string());
                };

                system::update_instance_reconciled_full_with_progress(
                    &id_inner,
                    &ver_inner,
                    variables,
                    remove_variables,
                    prune_obsolete,
                    ports,
                    Some(&progress_cb),
                )
            })
            .await;

            unmark_instance_updating(&state_task, &id_task);

            match res {
                Ok(Ok(())) => {
                    system::notify_ingress_reload();
                    broadcast_event(
                        &state_task,
                        DaemonEvent::RollingUpdateProgress {
                            id: id_task.clone(),
                            stage: "Completed".to_string(),
                            message: format!("Updated to v{} (Zero Downtime)", ver_task),
                            percent: Some(100),
                        },
                    );
                    broadcast_event(
                        &state_task,
                        DaemonEvent::InstanceStatusChanged {
                            id: id_task.clone(),
                            status: "RUNNING".to_string(),
                            pid: None,
                            started_at: Some(system::utils::get_current_iso_time()),
                            uptime: None,
                        },
                    );
                    sync_instance_state(&state_task).await;
                    system::log_audit(
                        "INSTANCE_UPDATE",
                        "client",
                        Some(&id_task),
                        "SUCCESS",
                        None,
                        Some(json!({ "version": ver_task })),
                    );
                    let _ = tx.send(json!({ "success": true }).to_string());
                }
                Ok(Err(e)) => {
                    broadcast_event(
                        &state_task,
                        DaemonEvent::RollingUpdateProgress {
                            id: id_task.clone(),
                            stage: "Failed".to_string(),
                            message: format!("Update failed: {}", e),
                            percent: None,
                        },
                    );
                    system::log_audit(
                        "INSTANCE_UPDATE",
                        "client",
                        Some(&id_task),
                        "FAILURE",
                        Some(&e),
                        Some(json!({ "version": ver_task })),
                    );
                    let _ = tx.send(json!({ "success": false, "error": e }).to_string());
                }
                Err(e) => {
                    let err_msg = format!("Task execution error: {}", e);
                    broadcast_event(
                        &state_task,
                        DaemonEvent::RollingUpdateProgress {
                            id: id_task.clone(),
                            stage: "Failed".to_string(),
                            message: err_msg.clone(),
                            percent: None,
                        },
                    );
                    let _ = tx.send(json!({ "success": false, "error": err_msg }).to_string());
                }
            }
        });

        Response::ndjson_lines(rx)
    } else {
        let id_task = id.clone();
        let ver_task = version.clone();
        let ev_tx = event_tx.clone();
        let id_ev = id.clone();

        let res = spawn_blocking(move || {
            let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                    id: id_ev.clone(),
                    stage: stage.to_string(),
                    message: msg.to_string(),
                    percent: pct,
                });
            };

            system::update_instance_reconciled_full_with_progress(
                &id_task,
                &ver_task,
                variables,
                remove_variables,
                prune_obsolete,
                ports,
                Some(&progress_cb),
            )
        })
        .await;

        unmark_instance_updating(&state, &id);

        match res {
            Ok(Ok(())) => {
                broadcast_event(
                    &state,
                    DaemonEvent::RollingUpdateProgress {
                        id: id.clone(),
                        stage: "Completed".to_string(),
                        message: format!("Updated to v{} (Zero Downtime)", version),
                        percent: Some(100),
                    },
                );
                let started_at = {
                    let reg = system::load_instance_registry();
                    reg.get(&id)
                        .and_then(|e| e.events.started.clone())
                        .or_else(|| Some(system::utils::get_current_iso_time()))
                };
                let pid = {
                    let fast_procs = system::metrics::find_instance_processes_fast();
                    let mut matching: Vec<_> = fast_procs
                        .into_iter()
                        .filter(|p| {
                            system::container::matches_instance_process(&p.command, &id, None)
                        })
                        .collect();
                    matching.sort_by_key(|p| {
                        if p.command.contains("aether-sandbox") {
                            0
                        } else {
                            1
                        }
                    });
                    matching.first().map(|p| p.pid)
                };
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "RUNNING".to_string(),
                        pid,
                        started_at,
                        uptime: None,
                    },
                );
                sync_instance_state(&state).await;
                system::notify_ingress_reload();
                system::log_audit(
                    "INSTANCE_UPDATE",
                    "client",
                    Some(&id),
                    "SUCCESS",
                    None,
                    Some(json!({ "version": version })),
                );
                Json(ActionResponse {
                    success: true,
                    error: None,
                })
                .into_response()
            }
            Ok(Err(e)) => {
                broadcast_event(
                    &state,
                    DaemonEvent::RollingUpdateProgress {
                        id: id.clone(),
                        stage: "Failed".to_string(),
                        message: format!("Update failed: {}", e),
                        percent: None,
                    },
                );
                system::log_audit(
                    "INSTANCE_UPDATE",
                    "client",
                    Some(&id),
                    "FAILURE",
                    Some(&e),
                    Some(json!({ "version": version })),
                );
                Json(ActionResponse {
                    success: false,
                    error: Some(e),
                })
                .into_response()
            }
            Err(e) => {
                let err_msg = format!("Join error: {}", e);
                broadcast_event(
                    &state,
                    DaemonEvent::RollingUpdateProgress {
                        id: id.clone(),
                        stage: "Failed".to_string(),
                        message: err_msg.clone(),
                        percent: None,
                    },
                );
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ActionResponse {
                        success: false,
                        error: Some(err_msg),
                    }),
                )
                    .into_response()
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemoveInstancePayload {
    pub id: String,
}

impl FromJson for RemoveInstancePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(RemoveInstancePayload {
            id: val.get_as("id")?,
        })
    }
}

pub async fn handle_remove_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<RemoveInstancePayload>,
) -> Response {
    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let id_for_task = id.clone();
    let res = spawn_blocking(move || {
        system::remove_instance(&id_for_task)?;
        system::remove_instance_tenant(&id_for_task);
        Ok::<(), String>(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            system::notify_ingress_reload();
            broadcast_event(
                &state,
                DaemonEvent::InstanceRegistryUpdated {
                    count: system::load_instance_registry().len(),
                },
            );
            broadcast_event(
                &state,
                DaemonEvent::InstanceStatusChanged {
                    id: id.clone(),
                    status: "STOPPED".to_string(),
                    pid: None,
                    started_at: None,
                    uptime: None,
                },
            );
            system::log_audit(
                "INSTANCE_REMOVE",
                "client",
                Some(&id),
                "SUCCESS",
                None,
                None,
            );
            sync_instance_state(&state).await;
            Json(ActionResponse {
                success: true,
                error: None,
            })
            .into_response()
        }
        Ok(Err(e)) => {
            system::log_audit(
                "INSTANCE_REMOVE",
                "client",
                Some(&id),
                "FAILURE",
                Some(&e),
                None,
            );
            Json(ActionResponse {
                success: false,
                error: Some(e),
            })
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct InstanceActionPayload {
    pub id: String,
}

impl FromJson for InstanceActionPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(InstanceActionPayload {
            id: val.get_as("id")?,
        })
    }
}

async fn set_instance_enabled(
    state: Arc<RwLock<DaemonState>>,
    raw_id: &str,
    enabled: bool,
) -> Response {
    let id = match resolve_valid_instance_id(raw_id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let id_for_task = id.clone();
    let reg_lock = read_state(&state).registry_lock.clone();
    let res = spawn_blocking(move || {
        let _g = reg_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut registry = system::load_instance_registry();
        if let Some(entry) = registry.get_mut(&id_for_task) {
            entry.enabled = enabled;
            let count = registry.len();
            system::save_instance_registry(&registry);
            system::log_aether_event(
                &id_for_task,
                if enabled {
                    "[ENABLE] Instance enabled."
                } else {
                    "[DISABLE] Instance disabled."
                },
            );
            Ok(count)
        } else {
            Err(format!("Instance {} not found", id_for_task))
        }
    })
    .await;

    match res {
        Ok(Ok(count)) => {
            broadcast_event(&state, DaemonEvent::InstanceRegistryUpdated { count });
            sync_instance_state(&state).await;
            Json(ActionResponse {
                success: true,
                error: None,
            })
            .into_response()
        }
        Ok(Err(e)) => Json(ActionResponse {
            success: false,
            error: Some(e),
        })
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_enable_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<InstanceActionPayload>,
) -> Response {
    set_instance_enabled(state, &payload.id, true).await
}

pub async fn handle_disable_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<InstanceActionPayload>,
) -> Response {
    set_instance_enabled(state, &payload.id, false).await
}

#[derive(Debug, Clone)]
pub struct RestartInstancePayload {
    pub id: String,
    pub mode: Option<String>,
    pub blue_green: Option<bool>,
    pub hard: Option<bool>,
}

impl FromJson for RestartInstancePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(RestartInstancePayload {
            id: val.get_as("id")?,
            mode: val.get_as_opt("mode")?,
            blue_green: val
                .get_flexible("blueGreen")
                .or_else(|| val.get_flexible("blue_green"))
                .and_then(|v| v.as_bool()),
            hard: val.get_as_opt("hard")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct RestartQuery {
    pub stream: Option<bool>,
}

impl FromJson for RestartQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let stream = match val.get("stream") {
            Some(ConfigValue::Bool(b)) => Some(*b),
            Some(ConfigValue::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            },
            Some(ConfigValue::Null) | None => None,
            _ => None,
        };
        Ok(RestartQuery { stream })
    }
}

pub async fn handle_restart_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Query(query): Query<RestartQuery>,
    Json(payload): Json<RestartInstancePayload>,
) -> Response {
    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let registry = system::load_instance_registry();
    let entry = match registry.get(&id) {
        Some(e) => e.clone(),
        None => {
            return (
                StatusCode::NOT_FOUND,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Instance '{}' not found in registry", id)),
                }),
            )
                .into_response();
        }
    };

    let image = entry.resolved_image();
    let command = entry
        .sandbox
        .as_ref()
        .map(|s| {
            if s.command.is_empty() {
                vec!["bash".to_string()]
            } else {
                s.command.clone()
            }
        })
        .unwrap_or_else(|| vec!["bash".to_string()]);

    let fast_procs = system::metrics::find_instance_processes_fast();
    let running_proc = fast_procs
        .iter()
        .find(|p| system::container::matches_instance_process(&p.command, &id, None));
    let is_running = running_proc.is_some();

    let is_recent_crash = {
        let s = read_state(&state);
        s.last_crash_restart
            .get(&id)
            .map(|last| {
                let now = std::time::Instant::now();
                *last > now || now.duration_since(*last) < Duration::from_secs(15)
            })
            .unwrap_or(false)
    };

    let is_uninterrupted = is_running
        && entry.enabled
        && entry.health_status.as_deref() != Some("CRASH_LOOP")
        && entry.health_status.as_deref() != Some("UNHEALTHY")
        && !is_recent_crash;

    let use_blue_green = if payload.hard == Some(true)
        || payload.mode.as_deref() == Some("hard")
        || payload.mode.as_deref() == Some("in-place")
        || payload.blue_green == Some(false)
    {
        false
    } else if payload.blue_green == Some(true)
        || payload.mode.as_deref() == Some("blue-green")
        || payload.mode.as_deref() == Some("bg")
    {
        is_running
    } else {
        is_uninterrupted
    };

    broadcast_event(
        &state,
        DaemonEvent::InstanceStatusChanged {
            id: id.clone(),
            status: "RESTARTING".to_string(),
            pid: None,
            started_at: None,
            uptime: None,
        },
    );

    {
        let mut s = write_state(&state);
        s.restarting_instances.insert(id.clone());
        s.last_crash_restart.insert(
            id.clone(),
            std::time::Instant::now() + Duration::from_secs(60),
        );
    }

    let event_tx = {
        let guard = read_state(&state);
        guard.event_tx.clone()
    };

    let restart_strategy = if use_blue_green { "blue-green" } else { "hard" };
    system::log_aether_event(
        &id,
        &format!("[RESTART] Restart requested (strategy={})", restart_strategy),
    );

    if use_blue_green {
        println!(
            "[RESTART] Executing Zero-Downtime Blue-Green restart for '{}'...",
            id
        );

        if query.stream.unwrap_or(false) {
            let (tx, rx) = mpsc::unbounded_channel::<String>();
            let id_task = id.clone();
            let image_task = image.clone();
            let state_task = state.clone();
            let tx_progress = tx.clone();
            let id_progress = id.clone();
            let ev_tx = event_tx.clone();

            let _ = tx.send(
                json!({
                    "stage": "Starting",
                    "message": format!("Restarting '{}' (Zero-Downtime Blue-Green)...", id),
                    "percent": 10
                })
                .to_string(),
            );

            spawn(async move {
                let res = spawn_blocking(move || {
                    let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                        let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                            id: id_progress.clone(),
                            stage: stage.to_string(),
                            message: msg.to_string(),
                            percent: pct,
                        });
                        let line = json!({
                            "stage": stage,
                            "message": msg,
                            "percent": pct,
                        });
                        let _ = tx_progress.send(line.to_string());
                    };
                    system::rollout_pod_blue_green(&id_task, &image_task, Some(&progress_cb))
                })
                .await;

                {
                    let mut s = write_state(&state_task);
                    s.restarting_instances.remove(&id);
                    s.last_crash_restart.insert(
                        id.clone(),
                        std::time::Instant::now() + Duration::from_secs(5),
                    );
                }

                match res {
                    Ok(Ok(())) => {
                        let started_at = {
                            let reg = system::load_instance_registry();
                            reg.get(&id)
                                .and_then(|e| e.events.started.clone())
                                .or_else(|| Some(system::utils::get_current_iso_time()))
                        };
                        let pid = {
                            let fast_procs = system::metrics::find_instance_processes_fast();
                            let mut matching: Vec<_> = fast_procs
                                .into_iter()
                                .filter(|p| {
                                    system::container::matches_instance_process(
                                        &p.command, &id, None,
                                    )
                                })
                                .collect();
                            matching.sort_by_key(|p| {
                                if p.command.contains("aether-sandbox") {
                                    0
                                } else {
                                    1
                                }
                            });
                            matching.first().map(|p| p.pid)
                        };
                        broadcast_event(
                            &state_task,
                            DaemonEvent::InstanceStatusChanged {
                                id: id.clone(),
                                status: "RUNNING".to_string(),
                                pid,
                                started_at,
                                uptime: None,
                            },
                        );
                        sync_instance_state(&state_task).await;
                        system::log_audit(
                            "INSTANCE_RESTART",
                            "client",
                            Some(&id),
                            "SUCCESS",
                            None,
                            Some(json!({ "mode": "blue-green" })),
                        );
                        let _ = tx.send(
                            json!({
                                "stage": "Completed",
                                "message": "Restart completed successfully (Zero Downtime)".to_string(),
                                "percent": 100
                            })
                            .to_string(),
                        );
                        let _ = tx.send(json!({ "success": true }).to_string());
                    }
                    Ok(Err(e)) => {
                        broadcast_event(
                            &state_task,
                            DaemonEvent::InstanceStatusChanged {
                                id: id.clone(),
                                status: "RUNNING".to_string(),
                                pid: None,
                                started_at: None,
                                uptime: None,
                            },
                        );
                        system::log_audit(
                            "INSTANCE_RESTART",
                            "client",
                            Some(&id),
                            "FAILURE",
                            Some(&e),
                            Some(json!({ "mode": "blue-green" })),
                        );
                        let _ = tx.send(
                            json!({
                                "stage": "Failed",
                                "message": format!("Restart failed: {}", e),
                                "percent": ConfigValue::Null
                            })
                            .to_string(),
                        );
                        let _ = tx.send(json!({ "success": false, "error": e }).to_string());
                    }
                    Err(e) => {
                        let err_msg = format!("Task join error: {}", e);
                        let _ = tx.send(
                            json!({
                                "stage": "Failed",
                                "message": err_msg.clone(),
                                "percent": ConfigValue::Null
                            })
                            .to_string(),
                        );
                        let _ = tx.send(json!({ "success": false, "error": err_msg }).to_string());
                    }
                }
            });

            return Response::ndjson_lines(rx);
        }

        let id_for_task = id.clone();
        let image_for_task = image.clone();

        let res = spawn_blocking(move || {
            system::rollout_pod_blue_green(&id_for_task, &image_for_task, None)
        })
        .await;

        {
            let mut s = write_state(&state);
            s.restarting_instances.remove(&id);
            s.last_crash_restart.insert(
                id.clone(),
                std::time::Instant::now() + Duration::from_secs(5),
            );
        }

        match res {
            Ok(Ok(())) => {
                system::notify_ingress_reload();
                let started_at = {
                    let reg = system::load_instance_registry();
                    reg.get(&id)
                        .and_then(|e| e.events.started.clone())
                        .or_else(|| Some(system::utils::get_current_iso_time()))
                };
                let pid = {
                    let fast_procs = system::metrics::find_instance_processes_fast();
                    let mut matching: Vec<_> = fast_procs
                        .into_iter()
                        .filter(|p| {
                            system::container::matches_instance_process(&p.command, &id, None)
                        })
                        .collect();
                    matching.sort_by_key(|p| {
                        if p.command.contains("aether-sandbox") {
                            0
                        } else {
                            1
                        }
                    });
                    matching.first().map(|p| p.pid)
                };
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "RUNNING".to_string(),
                        pid,
                        started_at,
                        uptime: None,
                    },
                );
                sync_instance_state(&state).await;
                system::log_audit(
                    "INSTANCE_RESTART",
                    "client",
                    Some(&id),
                    "SUCCESS",
                    None,
                    Some(json!({ "mode": "blue-green" })),
                );
                Json(ActionResponse {
                    success: true,
                    error: None,
                })
                .into_response()
            }
            Ok(Err(e)) => {
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "RUNNING".to_string(),
                        pid: None,
                        started_at: None,
                        uptime: None,
                    },
                );
                system::log_audit(
                    "INSTANCE_RESTART",
                    "client",
                    Some(&id),
                    "FAILURE",
                    Some(&e),
                    Some(json!({ "mode": "blue-green" })),
                );
                Json(ActionResponse {
                    success: false,
                    error: Some(format!(
                        "Blue-green restart failed: {}. Running container remains online.",
                        e
                    )),
                })
                .into_response()
            }
            Err(e) => Json(ActionResponse {
                success: false,
                error: Some(format!("Task join error: {}", e)),
            })
            .into_response(),
        }
    } else {
        println!("[RESTART] Executing In-Place restart for '{}'...", id);

        let id_for_task = id.clone();
        let res = spawn_blocking(move || {
            let is_pure_static = system::load_instance_registry()
                .get(&id_for_task)
                .and_then(|e| e.sandbox.as_ref())
                .map(|s| s.is_pure_static())
                .unwrap_or(false);
            if is_pure_static {
                return system::start_pod(&id_for_task, "", &[]);
            }
            let fast_procs = system::metrics::find_instance_processes_fast();
            let mut matching_procs: Vec<_> = fast_procs
                .iter()
                .filter(|p| {
                    system::container::matches_instance_process(&p.command, &id_for_task, None)
                })
                .collect();

            matching_procs.sort_by_key(|p| {
                if p.command.contains("aether-sandbox") {
                    0
                } else {
                    1
                }
            });

            if let Some(rp) = matching_procs.first() {
                let _ = system::stop_pod(rp.pid, &id_for_task);
                for _ in 0..20 {
                    let check = system::metrics::find_instance_processes_fast();
                    if !check.iter().any(|p| {
                        system::container::matches_instance_process(&p.command, &id_for_task, None)
                    }) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }

            system::start_pod(&id_for_task, &image, &command)
        })
        .await;

        {
            let mut s = write_state(&state);
            s.restarting_instances.remove(&id);
            s.last_crash_restart.insert(
                id.clone(),
                std::time::Instant::now() + Duration::from_secs(3),
            );
        }

        match res {
            Ok(true) => {
                let started_at = {
                    let reg = system::load_instance_registry();
                    reg.get(&id)
                        .and_then(|e| e.events.started.clone())
                        .or_else(|| Some(system::utils::get_current_iso_time()))
                };
                let pid = {
                    let fast_procs = system::metrics::find_instance_processes_fast();
                    let mut matching: Vec<_> = fast_procs
                        .into_iter()
                        .filter(|p| {
                            system::container::matches_instance_process(&p.command, &id, None)
                        })
                        .collect();
                    matching.sort_by_key(|p| {
                        if p.command.contains("aether-sandbox") {
                            0
                        } else {
                            1
                        }
                    });
                    matching.first().map(|p| p.pid)
                };
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "RUNNING".to_string(),
                        pid,
                        started_at,
                        uptime: None,
                    },
                );
                sync_instance_state(&state).await;
                system::log_audit(
                    "INSTANCE_RESTART",
                    "client",
                    Some(&id),
                    "SUCCESS",
                    None,
                    Some(json!({ "mode": "in-place" })),
                );
                Json(ActionResponse {
                    success: true,
                    error: None,
                })
                .into_response()
            }
            Ok(false) => {
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "STOPPED".to_string(),
                        pid: None,
                        started_at: None,
                        uptime: None,
                    },
                );
                sync_instance_state(&state).await;
                Json(ActionResponse {
                    success: false,
                    error: Some("Failed to restart instance pod".to_string()),
                })
                .into_response()
            }
            Err(e) => Json(ActionResponse {
                success: false,
                error: Some(format!("Task join error: {}", e)),
            })
            .into_response(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScaleInstancePayload {
    pub id: String,
    pub count: u32,
    pub mode: Option<String>,
    pub port_step: Option<u16>,
    /// `None` = keep existing, `Some(None)` = clear, `Some(Some(canonical))` = set.
    pub hash: Option<Option<String>>,
    pub hash_error: Option<String>,
    pub strategy: Option<String>,
    pub max_surge: Option<u32>,
}

impl FromJson for ScaleInstancePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let port_step = val
            .get_as_opt::<u16>("portStep")?
            .or(val.get_as_opt::<u16>("port_step")?);
        let max_surge = val
            .get_as_opt::<u32>("maxSurge")?
            .or(val.get_as_opt::<u32>("max_surge")?);
        let strategy = val.get_as_opt::<String>("strategy")?;

        let raw_hash = if let Some(h) = val
            .get_as_opt::<String>("stickyHeader")?
            .or(val.get_as_opt::<String>("sticky_header")?)
        {
            Some(if h.trim().is_empty() {
                "none".to_string()
            } else {
                format!("header:{}", h.trim())
            })
        } else if let Some(c) = val
            .get_as_opt::<String>("stickyCookie")?
            .or(val.get_as_opt::<String>("sticky_cookie")?)
        {
            Some(if c.trim().is_empty() {
                "none".to_string()
            } else {
                format!("cookie:{}", c.trim())
            })
        } else {
            val.get_as_opt::<String>("hash")?
        };

        let (hash, hash_error) = match raw_hash {
            None => (None, None),
            Some(r) => match system::normalize_replica_hash_spec(&r) {
                Ok(norm) => (Some(norm), None),
                Err(err) => (None, Some(err)),
            },
        };

        Ok(ScaleInstancePayload {
            id: val.get_as("id")?,
            count: val.get_or_default("count"),
            mode: val.get_as_opt("mode")?,
            port_step,
            hash,
            hash_error,
            strategy,
            max_surge,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScaleQuery {
    pub stream: Option<bool>,
}

impl FromJson for ScaleQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let stream = match val.get("stream") {
            Some(ConfigValue::Bool(b)) => Some(*b),
            Some(ConfigValue::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            },
            Some(ConfigValue::Null) | None => None,
            _ => None,
        };
        Ok(ScaleQuery { stream })
    }
}

fn restore_scale_snapshot(
    reg_lock: &Arc<std::sync::Mutex<()>>,
    id: &str,
    prev_replicas: Option<system::ReplicasConfig>,
    prev_config_json: Option<String>,
) {
    let _g = reg_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut registry = system::load_instance_registry();
    if let Some(entry) = registry.get_mut(id)
        && let Some(ref mut sb) = entry.sandbox
    {
        sb.replicas = prev_replicas;
        system::save_instance_registry(&registry);
    }
    let config_path = system::get_instances_path().join(id).join("config.json");
    if let Some(prev_cfg) = prev_config_json {
        let _ = std::fs::write(&config_path, prev_cfg);
    }
    system::notify_ingress_reload();
}

pub async fn handle_scale_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Query(query): Query<ScaleQuery>,
    Json(payload): Json<ScaleInstancePayload>,
) -> Response {
    if payload.count < 1 || payload.count > 32 {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("Replica count must be between 1 and 32".to_string()),
            }),
        )
            .into_response();
    }
    if let Some(step) = payload.port_step
        && !(1..=100).contains(&step)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("Port step must be between 1 and 100".to_string()),
            }),
        )
            .into_response();
    }
    if let Some(ref err) = payload.hash_error {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some(err.clone()),
            }),
        )
            .into_response();
    }
    if let Some(ms) = payload.max_surge
        && !(1..=32).contains(&ms)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("maxSurge must be between 1 and 32".to_string()),
            }),
        )
            .into_response();
    }
    let normalized_strategy = match payload.strategy.as_deref() {
        None => None,
        Some(raw) => {
            let lower = raw.trim().to_ascii_lowercase();
            if lower != "blue-green" && lower != "rolling" {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ActionResponse {
                        success: false,
                        error: Some(format!(
                            "Invalid strategy '{}'. Expected 'blue-green' or 'rolling'.",
                            raw
                        )),
                    }),
                )
                    .into_response();
            }
            Some(lower)
        }
    };

    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    if !try_mark_instance_updating(&state, &id) {
        return (
            StatusCode::CONFLICT,
            Json(ActionResponse {
                success: false,
                error: Some(format!(
                    "An update or scale operation is already in progress for '{}'",
                    id
                )),
            }),
        )
            .into_response();
    }

    system::log_aether_event(
        &id,
        &format!(
            "[SCALE] Scaling requested (count={}, mode={}, strategy={})",
            payload.count,
            payload.mode.as_deref().unwrap_or("keep"),
            payload.strategy.as_deref().unwrap_or("keep")
        ),
    );

    let reg_lock = read_state(&state).registry_lock.clone();
    let reg_lock_prep = reg_lock.clone();
    let id_for_scale = id.clone();
    let mode_req = payload.mode.clone();
    let count_for_scale = payload.count;
    let step_req = payload.port_step;
    let hash_req = payload.hash.clone();
    let strategy_req = normalized_strategy.clone();
    let max_surge_req = payload.max_surge;
    let scale_prep = spawn_blocking(move || {
        let _g = reg_lock_prep.lock().unwrap_or_else(|e| e.into_inner());
        let mut registry = system::load_instance_registry();
        let entry = match registry.get_mut(&id_for_scale) {
            Some(e) => e,
            None => {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("Instance '{}' not found in registry", id_for_scale),
                ));
            }
        };

        let sb = match entry.sandbox.as_mut() {
            Some(s) => s,
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("Instance '{}' has no sandbox configuration", id_for_scale),
                ));
            }
        };

        let mode = match mode_req.as_deref() {
            Some(m) => {
                let lower = m.to_lowercase();
                if lower != "process" && lower != "pod" {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("Invalid mode '{}'. Expected 'process' or 'pod'.", m),
                    ));
                }
                lower
            }
            None => sb
                .replicas
                .as_ref()
                .map(|r| r.mode.clone())
                .unwrap_or_else(|| "process".to_string()),
        };

        let prev_replicas = sb.replicas.clone();
        let port_step = step_req
            .or_else(|| sb.replicas.as_ref().map(|r| r.port_step))
            .filter(|&s| s > 0)
            .unwrap_or(1);

        if mode == "process" && count_for_scale > 1
            && let Err(port_err) = system::validate_process_mode_ports(&sb.ports, count_for_scale, port_step)
        {
            return Err((StatusCode::BAD_REQUEST, port_err));
        }

        let hash = match hash_req {
            Some(explicit) => explicit,
            None => sb.replicas.as_ref().and_then(|r| r.hash.clone()),
        };
        let strategy = strategy_req.or_else(|| sb.replicas.as_ref().and_then(|r| r.strategy.clone()));
        let max_surge = max_surge_req.or_else(|| sb.replicas.as_ref().and_then(|r| r.max_surge));

        let needs_restart = match prev_replicas.as_ref() {
            Some(prev) => {
                prev.count != count_for_scale
                    || prev.mode != mode
                    || prev.port_step != port_step
            }
            None => count_for_scale > 1,
        };

        let new_cfg = system::ReplicasConfig {
            count: count_for_scale,
            mode: mode.clone(),
            port_step,
            hash: hash.clone(),
            strategy: strategy.clone(),
            max_surge,
        };
        sb.replicas = Some(new_cfg.clone());

        let image = entry.resolved_image();
        let instances_path = system::get_instances_path();
        let config_path = instances_path.join(&id_for_scale).join("config.json");
        let prev_config_json = if config_path.exists() {
            std::fs::read_to_string(&config_path).ok()
        } else {
            None
        };
        if config_path.exists()
            && let Some(ref content) = prev_config_json
            && let Ok(mut config_val) = json_engine::from_str::<ConfigValue>(content)
            && let ConfigValue::Object(ref mut obj) = config_val
        {
            obj.remove("variables");
            obj.insert("replicas".to_string(), new_cfg.to_json());
            let _ = std::fs::write(&config_path, json_engine::to_string_pretty(&config_val));
        }
        system::save_instance_registry(&registry);
        Ok((mode, image, prev_replicas, prev_config_json, needs_restart, hash, strategy, max_surge))
    })
    .await;

    let (mode, image, prev_replicas, prev_config_json, needs_restart, eff_hash, eff_strategy, eff_max_surge) = match scale_prep {
        Ok(Ok(tuple)) => tuple,
        Ok(Err((status, err))) => {
            unmark_instance_updating(&state, &id);
            return (
                status,
                Json(ActionResponse {
                    success: false,
                    error: Some(err),
                }),
            )
                .into_response();
        }
        Err(e) => {
            unmark_instance_updating(&state, &id);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Join error: {}", e)),
                }),
            )
                .into_response();
        }
    };

    let fast_procs = system::metrics::find_instance_processes_fast();
    let is_running = fast_procs
        .iter()
        .any(|p| system::container::matches_instance_process(&p.command, &id, None));

    // Zero-restart live update when only routing/strategy metadata changed on a running instance.
    if is_running && !needs_restart {
        unmark_instance_updating(&state, &id);
        let reg = system::load_instance_registry();
        if let Some(e) = reg.get(&id) {
            system::notify_instance_service_state(&id, e, system::IngressServiceState::Ready);
        } else {
            system::notify_ingress_reload();
        }
        system::log_audit(
            "INSTANCE_SCALE",
            "client",
            Some(&id),
            "SUCCESS",
            None,
            Some(json!({
                "count": payload.count,
                "mode": mode,
                "hash": eff_hash,
                "strategy": eff_strategy,
                "maxSurge": eff_max_surge,
                "zeroRestart": true
            })),
        );
        sync_instance_state(&state).await;
        if query.stream.unwrap_or(false) {
            let (tx, rx) = mpsc::unbounded_channel();
            let line1 = json!({
                "stage": "Completed",
                "message": format!(
                    "Updated replica routing/policy live for '{}' (zero restart, hash: {})",
                    id,
                    eff_hash.as_deref().unwrap_or("none")
                ),
                "percent": 100
            })
            .to_string();
            let line2 = json!({ "success": true }).to_string();
            let _ = tx.send(line1);
            let _ = tx.send(line2);
            return Response::ndjson_lines(rx);
        } else {
            return Json(ActionResponse {
                success: true,
                error: None,
            })
            .into_response();
        }
    }

    if !is_running {
        unmark_instance_updating(&state, &id);
        system::notify_ingress_reload();
        system::log_audit(
            "INSTANCE_SCALE",
            "client",
            Some(&id),
            "SUCCESS",
            None,
            Some(json!({ "count": payload.count, "mode": mode, "state": "stopped" })),
        );
        sync_instance_state(&state).await;
        if query.stream.unwrap_or(false) {
            let (tx, rx) = mpsc::unbounded_channel();
            let line1 = json!({
                "stage": "Completed",
                "message": format!("Scaled stopped instance '{}' to {} replicas (mode: {})", id, payload.count, mode),
                "percent": 100
            }).to_string();
            let line2 = json!({ "success": true }).to_string();
            let _ = tx.send(line1);
            let _ = tx.send(line2);
            return Response::ndjson_lines(rx);
        } else {
            return Json(ActionResponse {
                success: true,
                error: None,
            })
            .into_response();
        }
    }

    println!(
        "[SCALE] Executing Zero-Downtime Blue-Green scaling for '{}' ({}x {})...",
        id, payload.count, mode
    );

    broadcast_event(
        &state,
        DaemonEvent::InstanceStatusChanged {
            id: id.clone(),
            status: "RESTARTING".to_string(),
            pid: None,
            started_at: None,
            uptime: None,
        },
    );

    {
        let mut s = write_state(&state);
        s.restarting_instances.insert(id.clone());
    }

    let event_tx = {
        let guard = read_state(&state);
        guard.event_tx.clone()
    };
    let is_streaming = query.stream.unwrap_or(false);

    if is_streaming {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        let id_task = id.clone();
        let image_task = image.clone();
        let state_task = state.clone();
        let target_count = payload.count;
        let mode_task = mode.clone();
        let tx_progress = tx.clone();
        let id_progress = id.clone();
        let ev_tx = event_tx.clone();

        let _ = tx.send(
            json!({
                "stage": "Starting",
                "message": format!("Scaling '{}' to {} replicas (mode: {})...", id, target_count, mode_task),
                "percent": 10
            })
            .to_string(),
        );

        spawn(async move {
            let res = spawn_blocking(move || {
                let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                    let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                        id: id_progress.clone(),
                        stage: stage.to_string(),
                        message: msg.to_string(),
                        percent: pct,
                    });
                    let line = json!({
                        "stage": stage,
                        "message": msg,
                        "percent": pct,
                    });
                    let _ = tx_progress.send(line.to_string());
                };
                system::rollout_pod_blue_green(&id_task, &image_task, Some(&progress_cb))
            })
            .await;

            {
                let mut s = write_state(&state_task);
                s.restarting_instances.remove(&id);
            }
            unmark_instance_updating(&state_task, &id);

            match res {
                Ok(Ok(())) => {
                    system::notify_ingress_reload();
                    let started_at = {
                        let reg = system::load_instance_registry();
                        reg.get(&id)
                            .and_then(|e| e.events.started.clone())
                            .or_else(|| Some(system::utils::get_current_iso_time()))
                    };
                    let pid = {
                        let fast_procs = system::metrics::find_instance_processes_fast();
                        let mut matching: Vec<_> = fast_procs
                            .into_iter()
                            .filter(|p| {
                                system::container::matches_instance_process(&p.command, &id, None)
                            })
                            .collect();
                        matching.sort_by_key(|p| {
                            if p.command.contains("aether-sandbox") {
                                0
                            } else {
                                1
                            }
                        });
                        matching.first().map(|p| p.pid)
                    };
                    broadcast_event(
                        &state_task,
                        DaemonEvent::InstanceStatusChanged {
                            id: id.clone(),
                            status: "RUNNING".to_string(),
                            pid,
                            started_at,
                            uptime: None,
                        },
                    );
                    sync_instance_state(&state_task).await;
                    system::log_audit(
                        "INSTANCE_SCALE",
                        "client",
                        Some(&id),
                        "SUCCESS",
                        None,
                        Some(
                            json!({ "count": target_count, "mode": mode_task, "state": "running" }),
                        ),
                    );
                    let _ = tx.send(
                        json!({
                            "stage": "Completed",
                            "message": format!("Scaled to {} replicas successfully (Zero Downtime)", target_count),
                            "percent": 100
                        })
                        .to_string(),
                    );
                    let _ = tx.send(json!({ "success": true }).to_string());
                }
                Ok(Err(e)) => {
                    restore_scale_snapshot(&reg_lock, &id, prev_replicas, prev_config_json);
                    broadcast_event(
                        &state_task,
                        DaemonEvent::InstanceStatusChanged {
                            id: id.clone(),
                            status: "RUNNING".to_string(),
                            pid: None,
                            started_at: None,
                            uptime: None,
                        },
                    );
                    sync_instance_state(&state_task).await;
                    system::log_audit(
                        "INSTANCE_SCALE",
                        "client",
                        Some(&id),
                        "FAILED",
                        Some(&e),
                        Some(json!({ "count": target_count, "mode": mode_task })),
                    );
                    let _ = tx.send(
                        json!({
                            "stage": "Failed",
                            "message": format!("Scale failed: {}", e),
                            "percent": ConfigValue::Null
                        })
                        .to_string(),
                    );
                    let _ = tx.send(json!({ "success": false, "error": e }).to_string());
                }
                Err(e) => {
                    restore_scale_snapshot(&reg_lock, &id, prev_replicas, prev_config_json);
                    broadcast_event(
                        &state_task,
                        DaemonEvent::InstanceStatusChanged {
                            id: id.clone(),
                            status: "RUNNING".to_string(),
                            pid: None,
                            started_at: None,
                            uptime: None,
                        },
                    );
                    sync_instance_state(&state_task).await;
                    let err_msg = format!("Scale task join error: {}", e);
                    let _ = tx.send(
                        json!({
                            "stage": "Failed",
                            "message": err_msg.clone(),
                            "percent": ConfigValue::Null
                        })
                        .to_string(),
                    );
                    let _ = tx.send(json!({ "success": false, "error": err_msg }).to_string());
                }
            }
        });

        Response::ndjson_lines(rx)
    } else {
        let id_for_task = id.clone();
        let image_for_task = image.clone();

        let res = spawn_blocking(move || {
            system::rollout_pod_blue_green(&id_for_task, &image_for_task, None)
        })
        .await;

        {
            let mut s = write_state(&state);
            s.restarting_instances.remove(&id);
        }
        unmark_instance_updating(&state, &id);

        match res {
            Ok(Ok(())) => {
                system::notify_ingress_reload();
                let started_at = {
                    let reg = system::load_instance_registry();
                    reg.get(&id)
                        .and_then(|e| e.events.started.clone())
                        .or_else(|| Some(system::utils::get_current_iso_time()))
                };
                let pid = {
                    let fast_procs = system::metrics::find_instance_processes_fast();
                    let mut matching: Vec<_> = fast_procs
                        .into_iter()
                        .filter(|p| {
                            system::container::matches_instance_process(&p.command, &id, None)
                        })
                        .collect();
                    matching.sort_by_key(|p| {
                        if p.command.contains("aether-sandbox") {
                            0
                        } else {
                            1
                        }
                    });
                    matching.first().map(|p| p.pid)
                };
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "RUNNING".to_string(),
                        pid,
                        started_at,
                        uptime: None,
                    },
                );
                sync_instance_state(&state).await;
                system::log_audit(
                    "INSTANCE_SCALE",
                    "client",
                    Some(&id),
                    "SUCCESS",
                    None,
                    Some(json!({ "count": payload.count, "mode": mode, "state": "running" })),
                );
                Json(ActionResponse {
                    success: true,
                    error: None,
                })
                .into_response()
            }
            Ok(Err(e)) => {
                restore_scale_snapshot(&reg_lock, &id, prev_replicas, prev_config_json);
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "RUNNING".to_string(),
                        pid: None,
                        started_at: None,
                        uptime: None,
                    },
                );
                sync_instance_state(&state).await;
                system::log_audit(
                    "INSTANCE_SCALE",
                    "client",
                    Some(&id),
                    "FAILED",
                    Some(&e),
                    Some(json!({ "count": payload.count, "mode": mode })),
                );
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Dynamic scaling rollout failed: {}", e)),
                })
                .into_response()
            }
            Err(e) => {
                restore_scale_snapshot(&reg_lock, &id, prev_replicas, prev_config_json);
                broadcast_event(
                    &state,
                    DaemonEvent::InstanceStatusChanged {
                        id: id.clone(),
                        status: "RUNNING".to_string(),
                        pid: None,
                        started_at: None,
                        uptime: None,
                    },
                );
                sync_instance_state(&state).await;
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Scale task join error: {}", e)),
                })
                .into_response()
            }
        }
    }
}

fn resolve_log_filename(source: Option<&str>) -> Result<(&'static str, bool), String> {
    match source.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("instance") | Some("process") => Ok(("instance.log", false)),
        Some("aether") | Some("management") => Ok(("aether.log", true)),
        Some(other) => Err(format!(
            "Invalid log source '{}'; expected 'instance' or 'aether'",
            other
        )),
    }
}

#[derive(Debug, Clone)]
pub struct InstanceLogsPayload {
    pub id: String,
    pub limit: Option<usize>,
    pub replica: Option<usize>,
    pub source: Option<String>,
}

impl FromJson for InstanceLogsPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let source = val
            .get_flexible("source")
            .or_else(|| val.get_flexible("logType"))
            .or_else(|| val.get_flexible("log_type"))
            .or_else(|| val.get_flexible("type"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok(InstanceLogsPayload {
            id: val.get_as("id")?,
            limit: val.get_as_opt("limit")?,
            replica: val.get_as_opt("replica")?,
            source,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ActionResponseWithLogs {
    pub success: bool,
    pub error: Option<String>,
    pub logs: Option<Vec<String>>,
}

impl ToJson for ActionResponseWithLogs {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(ref v) = self.error {
            map.insert("error".to_string(), v.to_json());
        }
        if let Some(ref v) = self.logs {
            map.insert("logs".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

pub async fn handle_instance_logs(Json(payload): Json<InstanceLogsPayload>) -> Response {
    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(ActionResponseWithLogs {
                    success: false,
                    error: Some(err),
                    logs: None,
                }),
            )
                .into_response();
        }
    };

    let (filename, is_aether) = match resolve_log_filename(payload.source.as_deref()) {
        Ok(pair) => pair,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ActionResponseWithLogs {
                    success: false,
                    error: Some(err),
                    logs: None,
                }),
            )
                .into_response();
        }
    };

    let limit = payload.limit.unwrap_or(20000);
    let replica = if is_aether { None } else { payload.replica };

    let res = spawn_blocking(move || {
        let config = system::load_daemon_config();
        let instances_path = std::path::Path::new(&config.instances_path);
        let log_path = instances_path.join(&id).join(filename);

        if !log_path.exists() {
            return Err("Log file does not exist".to_string());
        }

        read_last_lines_filtered(&log_path, limit, replica)
            .map_err(|e| format!("Failed to read logs: {}", e))
    })
    .await;

    match res {
        Ok(Ok(lines)) => Json(ActionResponseWithLogs {
            success: true,
            error: None,
            logs: Some(lines),
        })
        .into_response(),
        Ok(Err(e)) => Json(ActionResponseWithLogs {
            success: false,
            error: Some(e),
            logs: None,
        })
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponseWithLogs {
                success: false,
                error: Some(format!("Join error: {}", e)),
                logs: None,
            }),
        )
            .into_response(),
    }
}

pub struct LogsStreamQuery {
    pub replica: Option<usize>,
    pub source: Option<String>,
}

impl FromJson for LogsStreamQuery {
    fn from_json(value: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let source = value
            .get_flexible("source")
            .or_else(|| value.get_flexible("type"))
            .or_else(|| value.get_flexible("log_type"))
            .or_else(|| value.get_flexible("logType"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok(Self {
            replica: value.get_as_opt("replica")?,
            source,
        })
    }
}

pub async fn handle_instance_logs_stream(
    State(state): State<Arc<RwLock<DaemonState>>>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<LogsStreamQuery>,
) -> Response {
    let resolved_id = match resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (status, Json(json!({ "success": false, "error": err }))).into_response();
        }
    };

    let (filename, is_aether) = match resolve_log_filename(query.source.as_deref()) {
        Ok(pair) => pair,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "error": err })),
            )
                .into_response();
        }
    };

    let cancel_token = read_state(&state).cancel_token.clone();
    let config = system::load_daemon_config();
    let instances_path = std::path::Path::new(&config.instances_path);
    let log_path = instances_path.join(&resolved_id).join(filename);
    let replica = if is_aether { None } else { query.replica };
    create_log_stream_filtered(log_path, replica, cancel_token)
        .await
        .into_response()
}

#[derive(Debug, Clone)]
pub struct BackupPayload {
    pub id: String,
    pub output_path: Option<String>,
    pub passphrase: Option<String>,
}

impl FromJson for BackupPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(BackupPayload {
            id: val.get_as("id")?,
            output_path: val
                .get_flexible("outputPath")
                .or_else(|| val.get_flexible("output_path"))
                .and_then(|v| v.as_str().map(|s| s.to_string())),
            passphrase: val.get_as_opt("passphrase")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct BackupResponse {
    pub success: bool,
    pub path: Option<String>,
    pub secrets_omitted: Option<bool>,
    pub error: Option<String>,
}

impl ToJson for BackupResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(ref v) = self.path {
            map.insert("path".to_string(), v.to_json());
        }
        if let Some(ref v) = self.secrets_omitted {
            map.insert("secretsOmitted".to_string(), v.to_json());
        }
        if let Some(ref v) = self.error {
            map.insert("error".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

pub async fn handle_instance_backup(Json(payload): Json<BackupPayload>) -> Response {
    if let Some(ref out_p) = payload.output_path
        && !out_p.trim().is_empty()
        && let Err(err) = system::resolve_managed_backup_path(Path::new(out_p))
    {
        system::log_audit(
            "BACKUP_CREATE",
            "client",
            Some(payload.id.trim()),
            "FAILURE",
            Some(&err),
            Some(json!({ "outputPath": out_p })),
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(BackupResponse {
                success: false,
                path: None,
                secrets_omitted: None,
                error: Some(err),
            }),
        )
            .into_response();
    }

    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(BackupResponse {
                    success: false,
                    path: None,
                    secrets_omitted: None,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let out_opt = payload.output_path.clone();
    let pass_opt = payload.passphrase.clone();
    let id_for_task = id.clone();
    let res = spawn_blocking(move || {
        let out_path = out_opt
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::Path::new);
        system::create_instance_backup(&id_for_task, out_path, pass_opt.as_deref())
    })
    .await;

    match res {
        Ok(Ok(created)) => {
            let path_str = created.path.to_string_lossy().to_string();
            system::log_audit(
                "BACKUP_CREATE",
                "client",
                Some(&id),
                "SUCCESS",
                None,
                Some(json!({ "path": path_str, "secretsOmitted": created.secrets_omitted })),
            );
            Json(BackupResponse {
                success: true,
                path: Some(path_str),
                secrets_omitted: Some(created.secrets_omitted),
                error: None,
            })
            .into_response()
        }
        Ok(Err(e)) => {
            system::log_audit(
                "BACKUP_CREATE",
                "client",
                Some(&id),
                "FAILURE",
                Some(&e),
                None,
            );
            (
                StatusCode::BAD_REQUEST,
                Json(BackupResponse {
                    success: false,
                    path: None,
                    secrets_omitted: None,
                    error: Some(e),
                }),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(BackupResponse {
                success: false,
                path: None,
                secrets_omitted: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct RestorePayload {
    pub backup_path: String,
    pub passphrase: Option<String>,
    pub target_instance_id: Option<String>,
}

impl FromJson for RestorePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(RestorePayload {
            backup_path: val
                .get_flexible("backupPath")
                .or_else(|| val.get_flexible("backup_path"))
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            passphrase: val.get_as_opt("passphrase")?,
            target_instance_id: val
                .get_flexible("instanceId")
                .or_else(|| val.get_flexible("instance_id"))
                .or_else(|| val.get_flexible("id"))
                .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty()),
        })
    }
}

fn read_backup_archive_meta(archive_path: &Path) -> Result<system::BackupMetadata, String> {
    let file = std::fs::File::open(archive_path)
        .map_err(|e| format!("Failed to open backup archive {:?}: {}", archive_path, e))?;
    let reader = std::io::BufReader::new(file);
    let gz = webergency_stack_core::storage::GzipDecoder::new(reader);
    let meta_bytes = webergency_stack_core::storage::archive::read_tar_file(gz, "meta.json")
        .map_err(|e| format!("Failed to read backup archive metadata: {}", e))?
        .ok_or_else(|| "Backup archive missing meta.json".to_string())?;
    json_engine::from_slice::<system::BackupMetadata>(&meta_bytes)
        .map_err(|e| format!("Invalid meta.json in backup archive: {}", e))
}

#[derive(Debug, Clone)]
pub struct RestoreResponse {
    pub success: bool,
    pub instance_id: Option<String>,
    pub error: Option<String>,
}

impl ToJson for RestoreResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(ref v) = self.instance_id {
            map.insert("instanceId".to_string(), v.to_json());
        }
        if let Some(ref v) = self.error {
            map.insert("error".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

pub async fn handle_instance_restore(
    caller: Caller,
    Json(payload): Json<RestorePayload>,
) -> Response {
    if payload.backup_path.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(RestoreResponse {
                success: false,
                instance_id: None,
                error: Some("Backup path cannot be empty".to_string()),
            }),
        )
            .into_response();
    }

    let resolved_backup = match system::resolve_managed_backup_path(Path::new(&payload.backup_path))
    {
        Ok(p) => p,
        Err(err) => {
            system::log_audit(
                "BACKUP_RESTORE",
                "client",
                None,
                "FAILURE",
                Some(&err),
                Some(json!({ "backupPath": payload.backup_path })),
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(RestoreResponse {
                    success: false,
                    instance_id: None,
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    if let Some(ref target_id) = payload.target_instance_id {
        let resolved_target =
            system::resolve_instance_id(target_id).unwrap_or_else(|_| target_id.clone());
        if !caller.can_access_tenant(&system::get_instance_tenant(&resolved_target)) {
            return forbidden();
        }
    }

    let meta_check_path = resolved_backup.clone();
    let meta = match spawn_blocking(move || read_backup_archive_meta(&meta_check_path)).await {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            system::log_audit(
                "BACKUP_RESTORE",
                "client",
                None,
                "FAILURE",
                Some(&e),
                Some(json!({ "backupPath": payload.backup_path })),
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(RestoreResponse {
                    success: false,
                    instance_id: None,
                    error: Some(e),
                }),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(RestoreResponse {
                    success: false,
                    instance_id: None,
                    error: Some(format!("Join error: {}", e)),
                }),
            )
                .into_response();
        }
    };

    if !caller.can_access_tenant(&system::get_instance_tenant(&meta.instance_id)) {
        system::log_audit(
            "BACKUP_RESTORE",
            "client",
            Some(&meta.instance_id),
            "FAILURE",
            Some("Forbidden: caller does not own backup instance"),
            Some(json!({ "backupPath": payload.backup_path })),
        );
        return forbidden();
    }

    if let Some(ref target_id) = payload.target_instance_id
        && target_id != &meta.instance_id
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(RestoreResponse {
                success: false,
                instance_id: None,
                error: Some(format!(
                    "Target instance '{}' does not match backup archive instance '{}'",
                    target_id, meta.instance_id
                )),
            }),
        )
            .into_response();
    }

    let b_path = payload.backup_path.clone();
    let pass_opt = payload.passphrase.clone();
    let res = spawn_blocking(move || {
        system::restore_instance_backup(&resolved_backup, pass_opt.as_deref())
    })
    .await;

    match res {
        Ok(Ok(id)) => {
            system::log_audit(
                "BACKUP_RESTORE",
                "client",
                Some(&id),
                "SUCCESS",
                None,
                Some(json!({ "backupPath": b_path })),
            );
            Json(RestoreResponse {
                success: true,
                instance_id: Some(id),
                error: None,
            })
            .into_response()
        }
        Ok(Err(e)) => {
            system::log_audit(
                "BACKUP_RESTORE",
                "client",
                None,
                "FAILURE",
                Some(&e),
                Some(json!({ "backupPath": b_path })),
            );
            (
                StatusCode::BAD_REQUEST,
                Json(RestoreResponse {
                    success: false,
                    instance_id: None,
                    error: Some(e),
                }),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(RestoreResponse {
                success: false,
                instance_id: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct ListBackupsResponse {
    pub success: bool,
    pub backups: Vec<system::BackupArchiveInfo>,
    pub error: Option<String>,
}

impl ToJson for ListBackupsResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        map.insert("backups".to_string(), self.backups.to_json());
        if let Some(ref v) = self.error {
            map.insert("error".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

pub async fn handle_list_backups(caller: Caller) -> Response {
    let res = spawn_blocking(system::list_managed_backups).await;

    match res {
        Ok(Ok(backups)) => {
            let filtered = if caller.is_global_scope() {
                backups
            } else {
                let tenant_map = system::load_instance_tenants();
                backups
                    .into_iter()
                    .filter(|b| {
                        let Some(ref inst_id) = b.instance_id else {
                            return false;
                        };
                        let tenant = tenant_map
                            .get(inst_id)
                            .cloned()
                            .filter(|t| !t.trim().is_empty())
                            .unwrap_or_else(|| "default".to_string());
                        caller.can_access_tenant(&tenant)
                    })
                    .collect()
            };
            Json(ListBackupsResponse {
                success: true,
                backups: filtered,
                error: None,
            })
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ListBackupsResponse {
                success: false,
                backups: Vec::new(),
                error: Some(e),
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ListBackupsResponse {
                success: false,
                backups: Vec::new(),
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

fn validate_port_bindings(
    raw: &std::collections::HashMap<String, String>,
) -> Result<std::collections::HashMap<String, String>, String> {
    let mut clean = std::collections::HashMap::with_capacity(raw.len());
    for (k, v) in raw {
        let port_str = k.trim();
        let parsed = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port number '{}': must be 1..=65535", port_str))?;
        if parsed == 0 {
            return Err("Invalid port number '0': must be 1..=65535".to_string());
        }
        clean.insert(parsed.to_string(), v.trim().to_string());
    }
    Ok(clean)
}

#[derive(Debug, Clone)]
pub struct UpdateInstancePortsPayload {
    pub id: String,
    pub ports: std::collections::HashMap<String, String>,
}

impl FromJson for UpdateInstancePortsPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(UpdateInstancePortsPayload {
            id: val.get_or_default("id"),
            ports: val.get_as_or("ports", std::collections::HashMap::new()),
        })
    }
}

pub async fn handle_get_instance_ports(
    AxumPath(raw_id): AxumPath<String>,
) -> Response {
    let id = match resolve_valid_instance_id(&raw_id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(json!({ "success": false, "error": err })),
            )
                .into_response();
        }
    };

    let res = spawn_blocking(move || -> Result<ConfigValue, String> {
        let registry = system::load_instance_registry();
        let entry = registry
            .get(&id)
            .ok_or_else(|| format!("Instance '{}' not found", id))?;
        let active_ports = entry
            .sandbox
            .as_ref()
            .map(|s| s.ports.clone())
            .unwrap_or_default();
        let inst_dir = system::get_instances_path().join(&id);
        let (_, exposed_ports) = system::reconcile::extract_manifest_template_vars(&inst_dir);
        Ok(json!({
            "success": true,
            "instanceId": id,
            "ports": active_ports,
            "exposedPorts": exposed_ports,
        }))
    })
    .await;

    match res {
        Ok(Ok(val)) => Json(val).into_response(),
        Ok(Err(e)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "success": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Join error: {}", e) })),
        )
            .into_response(),
    }
}

pub async fn handle_update_instance_ports(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<UpdateInstancePortsPayload>,
) -> Response {
    if payload.id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Instance ID cannot be empty" })),
        )
            .into_response();
    }
    let id = match resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (status, Json(json!({ "success": false, "error": err }))).into_response();
        }
    };

    let validated = match validate_port_bindings(&payload.ports) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "error": err })),
            )
                .into_response();
        }
    };

    let id_task = id.clone();
    let ports_task = validated.clone();
    let res = spawn_blocking(move || -> Result<std::collections::HashMap<String, String>, String> {
        let mut registry = system::load_instance_registry();
        let entry = registry
            .get_mut(&id_task)
            .ok_or_else(|| format!("Instance '{}' not found", id_task))?;
        if let Some(ref mut sb) = entry.sandbox {
            if let Some(ref rep) = sb.replicas
                && (rep.mode == "process" || rep.mode == "shared")
                && rep.count > 1
            {
                system::validate_process_mode_ports(&ports_task, rep.count, rep.port_step)?;
            }
            sb.ports = ports_task.clone();
        } else {
            return Err(format!("Instance '{}' has no sandbox configuration", id_task));
        }
        entry.events.updated = system::utils::get_current_iso_time();
        let updated_entry = entry.clone();
        system::save_instance_registry(&registry);

        system::ingress_ipc::notify_instance_service_state(
            &id_task,
            &updated_entry,
            system::ingress_ipc::IngressServiceState::Ready,
        );
        system::log_audit(
            "INSTANCE_PORTS_UPDATE",
            "client",
            Some(&id_task),
            "SUCCESS",
            None,
            Some(json!({ "ports": ports_task })),
        );
        Ok(ports_task)
    })
    .await;

    match res {
        Ok(Ok(saved_ports)) => {
            let mut port_summary: Vec<String> = saved_ports
                .iter()
                .map(|(k, v)| {
                    if v.is_empty() {
                        k.clone()
                    } else {
                        format!("{}={}", k, v)
                    }
                })
                .collect();
            port_summary.sort();
            system::log_aether_event(
                &id,
                &format!("[PORTS] Updated port bindings: {}", port_summary.join(", ")),
            );
            sync_instance_state(&state).await;
            Json(json!({
                "success": true,
                "instanceId": id,
                "ports": saved_ports,
            }))
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "success": false, "error": format!("Join error: {}", e) })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod port_validation_tests {
    use super::validate_port_bindings;
    use std::collections::HashMap;

    #[test]
    fn validates_port_bindings_range_and_trimming() {
        let ok = validate_port_bindings(&HashMap::from([
            ("3002".to_string(), " app2.staging.ramp.global ".to_string()),
            ("3032".to_string(), "   ".to_string()),
        ]))
        .unwrap();
        assert_eq!(ok.get("3002").map(String::as_str), Some("app2.staging.ramp.global"));
        assert_eq!(ok.get("3032").map(String::as_str), Some(""));

        assert!(validate_port_bindings(&HashMap::from([("0".to_string(), "a.b".to_string())])).is_err());
        assert!(validate_port_bindings(&HashMap::from([("70000".to_string(), "a.b".to_string())])).is_err());
        assert!(validate_port_bindings(&HashMap::from([("abc".to_string(), "a.b".to_string())])).is_err());
    }

    #[test]
    fn scale_query_and_payload_parse_string_bool_and_port_step() {
        use super::{ScaleInstancePayload, ScaleQuery};
        use webergency_stack_core::codec::FromJson;
        use webergency_stack_core::json;

        let q1 = ScaleQuery::from_json(&json!({ "stream": "true" })).unwrap();
        assert_eq!(q1.stream, Some(true));
        let q2 = ScaleQuery::from_json(&json!({ "stream": "false" })).unwrap();
        assert_eq!(q2.stream, Some(false));
        let q3 = ScaleQuery::from_json(&json!({ "stream": true })).unwrap();
        assert_eq!(q3.stream, Some(true));

        let p1 = ScaleInstancePayload::from_json(&json!({
            "id": "app3",
            "count": 3,
            "mode": "process",
            "portStep": 2
        }))
        .unwrap();
        assert_eq!(p1.port_step, Some(2));
        let p2 = ScaleInstancePayload::from_json(&json!({
            "id": "app3",
            "count": 3,
            "port_step": 5
        }))
        .unwrap();
        assert_eq!(p2.port_step, Some(5));

        let p3 = ScaleInstancePayload::from_json(&json!({
            "id": "app3",
            "count": 3,
            "stickyHeader": "X-Tenant-Id",
            "strategy": "rolling",
            "maxSurge": 2
        }))
        .unwrap();
        assert_eq!(p3.hash, Some(Some("header:X-Tenant-Id".to_string())));
        assert_eq!(p3.hash_error, None);
        assert_eq!(p3.strategy.as_deref(), Some("rolling"));
        assert_eq!(p3.max_surge, Some(2));

        let p4 = ScaleInstancePayload::from_json(&json!({
            "id": "app3",
            "count": 3,
            "stickyCookie": "aether_sticky"
        }))
        .unwrap();
        assert_eq!(p4.hash, Some(Some("cookie:aether_sticky".to_string())));

        let p5 = ScaleInstancePayload::from_json(&json!({
            "id": "app3",
            "count": 3,
            "hash": "none"
        }))
        .unwrap();
        assert_eq!(p5.hash, Some(None));
    }

    #[test]
    fn resolve_log_filename_accepts_instance_and_aether_and_rejects_invalid() {
        use super::resolve_log_filename;
        assert_eq!(resolve_log_filename(None).unwrap(), ("instance.log", false));
        assert_eq!(resolve_log_filename(Some("")).unwrap(), ("instance.log", false));
        assert_eq!(resolve_log_filename(Some("instance")).unwrap(), ("instance.log", false));
        assert_eq!(resolve_log_filename(Some("process")).unwrap(), ("instance.log", false));
        assert_eq!(resolve_log_filename(Some("aether")).unwrap(), ("aether.log", true));
        assert_eq!(resolve_log_filename(Some("management")).unwrap(), ("aether.log", true));
        assert!(resolve_log_filename(Some("bogus")).is_err());
    }
}
