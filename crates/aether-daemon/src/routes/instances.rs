use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use axum::extract::{Path as AxumPath, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use aether_common::system;
use crate::procfs::{collect_managed_pids, is_aether_managed_pid};
use crate::routes::system::{
    GetRawConfigResponse, SaveRawConfigPayload, create_log_stream_filtered,
    read_last_lines_filtered,
};
use crate::state::{
    ActionResponse, DaemonEvent, DaemonState, StartInstanceResponse, broadcast_event,
    mark_instance_updating, read_state, sync_instance_state, unmark_instance_updating,
    write_state,
};

pub(crate) fn resolve_valid_instance_id(
    raw_id: &str,
) -> Result<String, (axum::http::StatusCode, String)> {
    let trimmed = raw_id.trim();
    if trimmed.is_empty() {
        return Err((
            axum::http::StatusCode::BAD_REQUEST,
            "Instance ID cannot be empty".to_string(),
        ));
    }
    if let Err(err) = system::validate_safe_identifier(trimmed) {
        return Err((axum::http::StatusCode::BAD_REQUEST, err));
    }
    system::resolve_registered_instance_id(trimmed)
        .map_err(|err| (axum::http::StatusCode::NOT_FOUND, err))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartPayload {
    #[serde(default, alias = "name")]
    pub id: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub command: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PidPayload {
    #[serde(default)]
    pub pid: u32,
    #[serde(default, alias = "instance_id")]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
}

pub async fn handle_start(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<StartPayload>,
) -> axum::response::Response {
    if payload.id.trim().is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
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
            axum::http::StatusCode::BAD_REQUEST,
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
            let img = format!(
                "aether-{}:{}",
                system::sanitize_image_name(&entry.package),
                entry.version
            );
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
                axum::http::StatusCode::NOT_FOUND,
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
    let success = tokio::task::spawn_blocking(move || {
        system::start_pod(&id_for_task, &img_for_task, &cmd_for_task)
    })
    .await
    .unwrap_or(false);

    system::log_audit(
        "INSTANCE_START",
        "client",
        Some(&id),
        if success { "SUCCESS" } else { "FAILURE" },
        None,
        Some(serde_json::json!({ "image": image, "command": command })),
    );

    if success {
        let id_for_info = id.clone();
        let (started_at, pid, reg_count) = tokio::task::spawn_blocking(move || {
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
            matching.sort_by_key(|p| if p.command.contains("aether-sandbox") { 0 } else { 1 });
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
    Json(payload): Json<PidPayload>,
) -> axum::response::Response {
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

    if payload.pid != 0 {
        let check_pid = payload.pid;
        let is_managed = tokio::task::spawn_blocking(move || {
            let managed_pids = collect_managed_pids();
            is_aether_managed_pid(check_pid, &managed_pids)
        })
        .await
        .unwrap_or(false);

        if !is_managed {
            let err_msg = format!(
                "PID {} does not belong to an Aether-managed sandbox or container instance",
                payload.pid
            );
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
                Some(serde_json::json!({ "pid": payload.pid })),
            );
            return (
                axum::http::StatusCode::FORBIDDEN,
                Json(ActionResponse {
                    success: false,
                    error: Some(err_msg),
                }),
            )
                .into_response();
        }
    }

    let pid = if payload.pid == 0 {
        let inst_id_lookup = instance_id.clone();
        let found_pid = tokio::task::spawn_blocking(move || {
            let fast_procs = system::metrics::find_instance_processes_fast();
            let mut matching_procs: Vec<_> = fast_procs
                .into_iter()
                .filter(|p| {
                    system::container::matches_instance_process(&p.command, &inst_id_lookup, None)
                })
                .collect();
            matching_procs
                .sort_by_key(|p| if p.command.contains("aether-sandbox") { 0 } else { 1 });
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
                    let reg_count = tokio::task::spawn_blocking(move || {
                        let mut reg = system::load_instance_registry();
                        if let Some(entry) = reg.get_mut(&inst_id_task) {
                            entry.enabled = false;
                            entry.events.stopped = Some(system::utils::get_current_iso_time());
                            entry.events.started = None;
                            entry.health_status = None;
                            entry.replica_health = None;
                            system::save_instance_registry(&reg);
                        }
                        reg.len()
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
        let inst_id_task = instance_id.clone();
        let _ = tokio::task::spawn_blocking(move || {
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
    let success = tokio::task::spawn_blocking(move || system::stop_pod(pid, &inst_id_for_stop))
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
        Some(serde_json::json!({ "pid": pid })),
    );

    if success && !instance_id.is_empty() {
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
    State(_state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<PidPayload>,
) -> axum::response::Response {
    if payload.pid == 0 {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("Invalid pid".to_string()),
            }),
        )
            .into_response();
    }

    let pid = payload.pid;
    let instance_id_audit = payload.instance_id.clone();
    let check_and_kill = tokio::task::spawn_blocking(move || {
        let managed_pids = collect_managed_pids();
        if !is_aether_managed_pid(pid, &managed_pids) {
            return Err(format!(
                "PID {} does not belong to an Aether-managed sandbox or container instance",
                pid
            ));
        }
        Ok(system::kill_process(pid))
    })
    .await;

    match check_and_kill {
        Ok(Ok(success)) => {
            system::log_audit(
                "PROCESS_KILL",
                "client",
                instance_id_audit.as_deref(),
                if success { "SUCCESS" } else { "FAILURE" },
                None,
                Some(serde_json::json!({ "pid": pid })),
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
                Some(serde_json::json!({ "pid": pid })),
            );
            (
                axum::http::StatusCode::FORBIDDEN,
                Json(ActionResponse {
                    success: false,
                    error: Some(err_msg),
                }),
            )
                .into_response()
        }
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_get_instance_config_raw(
    AxumPath(id): AxumPath<String>,
) -> axum::response::Response {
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

    let res = tokio::task::spawn_blocking(move || {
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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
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
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<SaveRawConfigPayload>,
) -> axum::response::Response {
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

    let mut parsed_val = match serde_json::from_str::<serde_json::Value>(&payload.content) {
        Ok(val) => val,
        Err(e) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Invalid JSON syntax: {}", e)),
                }),
            )
                .into_response();
        }
    };

    // R6: Never write plaintext variables into config.json
    if let Some(obj) = parsed_val.as_object_mut() {
        obj.remove("variables");
    }

    let sanitized_content =
        serde_json::to_string_pretty(&parsed_val).unwrap_or_else(|_| payload.content.clone());

    let res = tokio::task::spawn_blocking(move || {
        let instances_path = system::get_instances_path();
        let path = instances_path.join(&id).join("config.json");
        if !path.exists() {
            return (
                axum::http::StatusCode::NOT_FOUND,
                ActionResponse {
                    success: false,
                    error: Some(format!("Config path for instance '{}' does not exist", id)),
                },
            );
        }
        match std::fs::write(&path, &sanitized_content) {
            Ok(_) => match system::resolve_instance_sandbox_config(&id) {
                Ok(_) => (
                    axum::http::StatusCode::OK,
                    ActionResponse {
                        success: true,
                        error: None,
                    },
                ),
                Err(e) => (
                    axum::http::StatusCode::BAD_REQUEST,
                    ActionResponse {
                        success: false,
                        error: Some(e),
                    },
                ),
            },
            Err(e) => (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_get_instance_env_raw(
    AxumPath(id): AxumPath<String>,
) -> axum::response::Response {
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

    let res = tokio::task::spawn_blocking(move || match system::crypto::load_instance_env(&id) {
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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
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
) -> axum::response::Response {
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

    let res = tokio::task::spawn_blocking(move || {
        let mut variables = system::crypto::load_instance_env(&id).unwrap_or_default();
        variables.extend(system::crypto::parse_env_str(&payload.content));

        if let Err(e) = system::crypto::save_instance_env(&id, &variables) {
            return ActionResponse {
                success: false,
                error: Some(format!("Failed to save encrypted env: {}", e)),
            };
        }

        let _ = system::resolve_instance_sandbox_config(&id);

        system::log_audit("INSTANCE_ENV_UPDATE", "client", Some(&id), "SUCCESS", None, None);
        ActionResponse {
            success: true,
            error: None,
        }
    })
    .await;

    match res {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_get_instance_env_example_raw(
    AxumPath(id): AxumPath<String>,
) -> axum::response::Response {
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

    let res = tokio::task::spawn_blocking(move || {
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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(GetRawConfigResponse {
                success: false,
                content: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInstancePayload {
    pub package: String,
    pub id: String,
    pub version: Option<String>,
    pub start: Option<bool>,
}

#[derive(Serialize)]
pub struct CreateInstanceResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn handle_create_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<CreateInstancePayload>,
) -> axum::response::Response {
    if payload.package.is_empty() || payload.id.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some("Package name and instance ID cannot be empty".to_string()),
            }),
        )
            .into_response();
    }

    if let Err(err) = system::validate_safe_identifier(&payload.id) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some(err),
            }),
        )
            .into_response();
    }

    let package = payload.package.clone();
    let instance_id = payload.id.clone();
    let version = payload.version.clone();
    let start = payload.start.unwrap_or(true);

    let pkg_for_task = package.clone();
    let id_for_task = instance_id.clone();
    let ver_for_task = version.clone();
    let res = tokio::task::spawn_blocking(move || {
        system::create_instance(&pkg_for_task, &id_for_task, ver_for_task.as_deref(), start)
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
                Some(serde_json::json!({ "package": package, "version": version, "start": start })),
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
                Some(serde_json::json!({ "package": package, "version": version, "start": start })),
            );
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some(e),
            })
            .into_response()
        }
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(CreateInstanceResponse {
                success: false,
                id: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePreviewPayload {
    pub id: String,
    pub version: String,
}

pub async fn handle_update_preview(
    Json(payload): Json<UpdatePreviewPayload>,
) -> (axum::http::StatusCode, Json<serde_json::Value>) {
    if payload.id.is_empty() || payload.version.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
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
                Json(serde_json::json!({
                    "success": false,
                    "error": err
                })),
            );
        }
    };
    let version = payload.version;

    let res = tokio::task::spawn_blocking(move || system::compute_migration_preview(&id, &version))
        .await;

    match res {
        Ok(Ok(preview)) => (
            axum::http::StatusCode::OK,
            Json(serde_json::to_value(preview).unwrap_or(serde_json::json!({}))),
        ),
        Ok(Err(e)) => (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "success": false,
                "error": e
            })),
        ),
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "success": false,
                "error": format!("Join error: {}", e)
            })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveVersionPayload {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveVersionResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn handle_resolve_version(
    Json(payload): Json<ResolveVersionPayload>,
) -> (axum::http::StatusCode, Json<ResolveVersionResponse>) {
    if let Some(ref raw_id) = payload.id {
        if let Err(err) = system::validate_safe_identifier(raw_id) {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(ResolveVersionResponse {
                    success: false,
                    version: None,
                    package: None,
                    error: Some(err),
                }),
            );
        }
    }

    let req_version = payload.version.unwrap_or_else(|| "latest".to_string());
    let res = tokio::task::spawn_blocking(move || {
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
            axum::http::StatusCode::OK,
            Json(ResolveVersionResponse {
                success: true,
                version: Some(v),
                package: Some(pkg),
                error: None,
            }),
        ),
        Ok(Err(e)) => (
            axum::http::StatusCode::BAD_REQUEST,
            Json(ResolveVersionResponse {
                success: false,
                version: None,
                package: None,
                error: Some(e),
            }),
        ),
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(ResolveVersionResponse {
                success: false,
                version: None,
                package: None,
                error: Some(format!("Join error: {}", e)),
            }),
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInstancePayload {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub variables: Option<std::collections::HashMap<String, String>>,
    #[serde(default)]
    pub ports: Option<std::collections::HashMap<String, String>>,
}

#[derive(Deserialize, Debug, Default)]
pub struct UpdateQuery {
    pub stream: Option<bool>,
}

pub async fn handle_update_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Query(query): Query<UpdateQuery>,
    Json(payload): Json<UpdateInstancePayload>,
) -> axum::response::Response {
    if payload.id.is_empty() || payload.version.is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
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
            axum::http::StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Invalid version identifier: {}", err)),
            }),
        )
            .into_response();
    }

    let id_for_ver = id.clone();
    let req_ver = payload.version.clone();
    let version = match tokio::task::spawn_blocking(move || {
        system::resolve_instance_target_version(&id_for_ver, &req_ver)
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Failed to resolve version: {}", e)),
                }),
            )
                .into_response();
        }
        Err(e) => {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Join error: {}", e)),
                }),
            )
                .into_response();
        }
    };

    let variables = payload.variables.clone();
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

    // Per-instance update lock (R20)
    mark_instance_updating(&state, &id);

    let event_tx = {
        let guard = read_state(&state);
        guard.event_tx.clone()
    };

    let is_streaming = query.stream.unwrap_or(false);

    if is_streaming {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let id_task = id.clone();
        let ver_task = version.clone();
        let state_task = state.clone();

        let tx_progress = tx.clone();
        let id_progress = id.clone();
        let ev_tx = event_tx.clone();

        let _ = tx.send(
            serde_json::json!({
                "stage": "Starting",
                "message": format!("Rolling update to v{}...", version),
                "percent": 10
            })
            .to_string(),
        );

        tokio::spawn(async move {
            let id_inner = id_task.clone();
            let ver_inner = ver_task.clone();
            let res = tokio::task::spawn_blocking(move || {
                let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                    let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                        id: id_progress.clone(),
                        stage: stage.to_string(),
                        message: msg.to_string(),
                        percent: pct,
                    });
                    let line = serde_json::json!({
                        "stage": stage,
                        "message": msg,
                        "percent": pct,
                    });
                    let _ = tx_progress.send(line.to_string());
                };

                system::update_instance_reconciled_with_progress(
                    &id_inner,
                    &ver_inner,
                    variables,
                    ports,
                    Some(&progress_cb),
                )
            })
            .await;

            unmark_instance_updating(&state_task, &id_task);

            match res {
                Ok(Ok(())) => {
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
                        Some(serde_json::json!({ "version": ver_task })),
                    );
                    let _ = tx.send(serde_json::json!({ "success": true }).to_string());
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
                        Some(serde_json::json!({ "version": ver_task })),
                    );
                    let _ = tx.send(serde_json::json!({ "success": false, "error": e }).to_string());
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
                    let _ = tx.send(
                        serde_json::json!({ "success": false, "error": err_msg }).to_string(),
                    );
                }
            }
        });

        let stream = async_stream::stream! {
            while let Some(line) = rx.recv().await {
                yield Ok::<_, std::io::Error>(format!("{}\n", line));
            }
        };

        let body = axum::body::Body::from_stream(stream);
        axum::response::Response::builder()
            .status(axum::http::StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "application/x-ndjson")
            .header(axum::http::header::CACHE_CONTROL, "no-cache")
            .body(body)
            .unwrap()
    } else {
        let id_task = id.clone();
        let ver_task = version.clone();
        let ev_tx = event_tx.clone();
        let id_ev = id.clone();

        let res = tokio::task::spawn_blocking(move || {
            let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                    id: id_ev.clone(),
                    stage: stage.to_string(),
                    message: msg.to_string(),
                    percent: pct,
                });
            };

            system::update_instance_reconciled_with_progress(
                &id_task,
                &ver_task,
                variables,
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
                    matching
                        .sort_by_key(|p| if p.command.contains("aether-sandbox") { 0 } else { 1 });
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
                    "INSTANCE_UPDATE",
                    "client",
                    Some(&id),
                    "SUCCESS",
                    None,
                    Some(serde_json::json!({ "version": version })),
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
                    Some(serde_json::json!({ "version": version })),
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
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoveInstancePayload {
    pub id: String,
}

pub async fn handle_remove_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<RemoveInstancePayload>,
) -> axum::response::Response {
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
    let res = tokio::task::spawn_blocking(move || system::remove_instance(&id_for_task)).await;

    match res {
        Ok(Ok(())) => {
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
            system::log_audit("INSTANCE_REMOVE", "client", Some(&id), "SUCCESS", None, None);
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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceActionPayload {
    pub id: String,
}

async fn set_instance_enabled(
    state: Arc<RwLock<DaemonState>>,
    raw_id: &str,
    enabled: bool,
) -> axum::response::Response {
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
    let res = tokio::task::spawn_blocking(move || {
        let mut registry = system::load_instance_registry();
        if let Some(entry) = registry.get_mut(&id_for_task) {
            entry.enabled = enabled;
            let count = registry.len();
            system::save_instance_registry(&registry);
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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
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
) -> axum::response::Response {
    set_instance_enabled(state, &payload.id, true).await
}

pub async fn handle_disable_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(payload): Json<InstanceActionPayload>,
) -> axum::response::Response {
    set_instance_enabled(state, &payload.id, false).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartInstancePayload {
    pub id: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub blue_green: Option<bool>,
    #[serde(default)]
    pub hard: Option<bool>,
}

#[derive(Deserialize, Debug, Default)]
pub struct RestartQuery {
    pub stream: Option<bool>,
}

pub async fn handle_restart_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Query(query): Query<RestartQuery>,
    Json(payload): Json<RestartInstancePayload>,
) -> axum::response::Response {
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
                axum::http::StatusCode::NOT_FOUND,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Instance '{}' not found in registry", id)),
                }),
            )
                .into_response();
        }
    };

    let image = format!(
        "aether-{}:{}",
        system::sanitize_image_name(&entry.package),
        entry.version
    );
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

    if use_blue_green {
        println!(
            "[RESTART] Executing Zero-Downtime Blue-Green restart for '{}'...",
            id
        );

        if query.stream.unwrap_or(false) {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
            let id_task = id.clone();
            let image_task = image.clone();
            let state_task = state.clone();
            let tx_progress = tx.clone();
            let id_progress = id.clone();
            let ev_tx = event_tx.clone();

            let _ = tx.send(
                serde_json::json!({
                    "stage": "Starting",
                    "message": format!("Restarting '{}' (Zero-Downtime Blue-Green)...", id),
                    "percent": 10
                })
                .to_string(),
            );

            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                        let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                            id: id_progress.clone(),
                            stage: stage.to_string(),
                            message: msg.to_string(),
                            percent: pct,
                        });
                        let line = serde_json::json!({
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
                            Some(serde_json::json!({ "mode": "blue-green" })),
                        );
                        let _ = tx.send(
                            serde_json::json!({
                                "stage": "Completed",
                                "message": "Restart completed successfully (Zero Downtime)".to_string(),
                                "percent": 100
                            })
                            .to_string(),
                        );
                        let _ = tx.send(serde_json::json!({ "success": true }).to_string());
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
                            Some(serde_json::json!({ "mode": "blue-green" })),
                        );
                        let _ = tx.send(
                            serde_json::json!({
                                "stage": "Failed",
                                "message": format!("Restart failed: {}", e),
                                "percent": serde_json::Value::Null
                            })
                            .to_string(),
                        );
                        let _ = tx.send(
                            serde_json::json!({ "success": false, "error": e }).to_string(),
                        );
                    }
                    Err(e) => {
                        let err_msg = format!("Task join error: {}", e);
                        let _ = tx.send(
                            serde_json::json!({
                                "stage": "Failed",
                                "message": err_msg.clone(),
                                "percent": serde_json::Value::Null
                            })
                            .to_string(),
                        );
                        let _ = tx.send(
                            serde_json::json!({ "success": false, "error": err_msg }).to_string(),
                        );
                    }
                }
            });

            let stream = async_stream::stream! {
                while let Some(line) = rx.recv().await {
                    yield Ok::<_, std::io::Error>(format!("{}\n", line));
                }
            };

            let body = axum::body::Body::from_stream(stream);
            return axum::response::Response::builder()
                .status(axum::http::StatusCode::OK)
                .header(axum::http::header::CONTENT_TYPE, "application/x-ndjson")
                .header(axum::http::header::CACHE_CONTROL, "no-cache")
                .body(body)
                .unwrap();
        }

        let id_for_task = id.clone();
        let image_for_task = image.clone();

        let res = tokio::task::spawn_blocking(move || {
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
                    matching
                        .sort_by_key(|p| if p.command.contains("aether-sandbox") { 0 } else { 1 });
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
                    Some(serde_json::json!({ "mode": "blue-green" })),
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
                    Some(serde_json::json!({ "mode": "blue-green" })),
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
        let res = tokio::task::spawn_blocking(move || {
            let fast_procs = system::metrics::find_instance_processes_fast();
            let mut matching_procs: Vec<_> = fast_procs
                .iter()
                .filter(|p| {
                    system::container::matches_instance_process(&p.command, &id_for_task, None)
                })
                .collect();

            matching_procs
                .sort_by_key(|p| if p.command.contains("aether-sandbox") { 0 } else { 1 });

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
                    matching
                        .sort_by_key(|p| if p.command.contains("aether-sandbox") { 0 } else { 1 });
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
                    Some(serde_json::json!({ "mode": "in-place" })),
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaleInstancePayload {
    pub id: String,
    pub count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
pub struct ScaleQuery {
    pub stream: Option<bool>,
}

pub async fn handle_scale_instance(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Query(query): Query<ScaleQuery>,
    Json(payload): Json<ScaleInstancePayload>,
) -> axum::response::Response {
    if payload.count < 1 || payload.count > 32 {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("Replica count must be between 1 and 32".to_string()),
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

    let mut registry = system::load_instance_registry();
    let entry = match registry.get_mut(&id) {
        Some(e) => e,
        None => {
            return (
                axum::http::StatusCode::NOT_FOUND,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Instance '{}' not found in registry", id)),
                }),
            )
                .into_response();
        }
    };

    let sb = match entry.sandbox.as_mut() {
        Some(s) => s,
        None => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Instance '{}' has no sandbox configuration", id)),
                }),
            )
                .into_response();
        }
    };

    let mode = match payload.mode.as_deref() {
        Some(m) => {
            let lower = m.to_lowercase();
            if lower != "process" && lower != "pod" {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(ActionResponse {
                        success: false,
                        error: Some(format!(
                            "Invalid mode '{}'. Expected 'process' or 'pod'.",
                            m
                        )),
                    }),
                )
                    .into_response();
            }
            lower
        }
        None => sb
            .replicas
            .as_ref()
            .map(|r| r.mode.clone())
            .unwrap_or_else(|| "process".to_string()),
    };

    let port_step = sb.replicas.as_ref().map(|r| r.port_step).unwrap_or(1);
    let hash = sb.replicas.as_ref().and_then(|r| r.hash.clone());

    sb.replicas = Some(system::ReplicasConfig {
        count: payload.count,
        mode: mode.clone(),
        port_step,
        hash,
    });

    let package_name = entry.package.clone();
    let package_version = entry.version.clone();
    let image = format!(
        "aether-{}:{}",
        system::sanitize_image_name(&package_name),
        package_version
    );

    let id_for_cfg = id.clone();
    let mode_for_cfg = mode.clone();
    let count_for_cfg = payload.count;
    let _ = tokio::task::spawn_blocking(move || {
        let instances_path = system::get_instances_path();
        let config_path = instances_path.join(&id_for_cfg).join("config.json");
        if config_path.exists() {
            if let Ok(content) = std::fs::read_to_string(&config_path) {
                if let Ok(mut config_val) = serde_json::from_str::<serde_json::Value>(&content) {
                    if let Some(obj) = config_val.as_object_mut() {
                        obj.remove("variables");
                        obj.insert(
                            "replicas".to_string(),
                            serde_json::json!({
                                "count": count_for_cfg,
                                "mode": mode_for_cfg,
                                "portStep": port_step,
                            }),
                        );
                        let _ = std::fs::write(
                            &config_path,
                            serde_json::to_string_pretty(&config_val).unwrap_or_default(),
                        );
                    }
                }
            }
        }
        system::save_instance_registry(&registry);
    })
    .await;

    let fast_procs = system::metrics::find_instance_processes_fast();
    let is_running = fast_procs
        .iter()
        .any(|p| system::container::matches_instance_process(&p.command, &id, None));

    if !is_running {
        system::log_audit(
            "INSTANCE_SCALE",
            "client",
            Some(&id),
            "SUCCESS",
            None,
            Some(serde_json::json!({ "count": payload.count, "mode": mode, "state": "stopped" })),
        );
        sync_instance_state(&state).await;
        if query.stream.unwrap_or(false) {
            let stream = async_stream::stream! {
                yield Ok::<_, std::io::Error>(format!("{}\n", serde_json::json!({
                    "stage": "Completed",
                    "message": format!("Scaled stopped instance '{}' to {} replicas (mode: {})", id, payload.count, mode),
                    "percent": 100
                })));
                yield Ok::<_, std::io::Error>(format!("{}\n", serde_json::json!({ "success": true })));
            };
            return axum::response::Response::builder()
                .status(axum::http::StatusCode::OK)
                .header(axum::http::header::CONTENT_TYPE, "application/x-ndjson")
                .header(axum::http::header::CACHE_CONTROL, "no-cache")
                .body(axum::body::Body::from_stream(stream))
                .unwrap();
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
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let id_task = id.clone();
        let image_task = image.clone();
        let state_task = state.clone();
        let target_count = payload.count;
        let mode_task = mode.clone();
        let tx_progress = tx.clone();
        let id_progress = id.clone();
        let ev_tx = event_tx.clone();

        let _ = tx.send(
            serde_json::json!({
                "stage": "Starting",
                "message": format!("Scaling '{}' to {} replicas (mode: {})...", id, target_count, mode_task),
                "percent": 10
            })
            .to_string(),
        );

        tokio::spawn(async move {
            let res = tokio::task::spawn_blocking(move || {
                let progress_cb = move |stage: &str, msg: &str, pct: Option<u8>| {
                    let _ = ev_tx.send(DaemonEvent::RollingUpdateProgress {
                        id: id_progress.clone(),
                        stage: stage.to_string(),
                        message: msg.to_string(),
                        percent: pct,
                    });
                    let line = serde_json::json!({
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
                        Some(serde_json::json!({ "count": target_count, "mode": mode_task, "state": "running" })),
                    );
                    let _ = tx.send(
                        serde_json::json!({
                            "stage": "Completed",
                            "message": format!("Scaled to {} replicas successfully (Zero Downtime)", target_count),
                            "percent": 100
                        })
                        .to_string(),
                    );
                    let _ = tx.send(serde_json::json!({ "success": true }).to_string());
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
                    sync_instance_state(&state_task).await;
                    system::log_audit(
                        "INSTANCE_SCALE",
                        "client",
                        Some(&id),
                        "FAILED",
                        Some(&e),
                        Some(serde_json::json!({ "count": target_count, "mode": mode_task })),
                    );
                    let _ = tx.send(
                        serde_json::json!({
                            "stage": "Failed",
                            "message": format!("Scale failed: {}", e),
                            "percent": serde_json::Value::Null
                        })
                        .to_string(),
                    );
                    let _ = tx.send(serde_json::json!({ "success": false, "error": e }).to_string());
                }
                Err(e) => {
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
                        serde_json::json!({
                            "stage": "Failed",
                            "message": err_msg.clone(),
                            "percent": serde_json::Value::Null
                        })
                        .to_string(),
                    );
                    let _ = tx.send(
                        serde_json::json!({ "success": false, "error": err_msg }).to_string(),
                    );
                }
            }
        });

        let stream = async_stream::stream! {
            while let Some(line) = rx.recv().await {
                yield Ok::<_, std::io::Error>(format!("{}\n", line));
            }
        };

        let body = axum::body::Body::from_stream(stream);
        axum::response::Response::builder()
            .status(axum::http::StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "application/x-ndjson")
            .header(axum::http::header::CACHE_CONTROL, "no-cache")
            .body(body)
            .unwrap()
    } else {
        let id_for_task = id.clone();
        let image_for_task = image.clone();

        let res = tokio::task::spawn_blocking(move || {
            system::rollout_pod_blue_green(&id_for_task, &image_for_task, None)
        })
        .await;

        {
            let mut s = write_state(&state);
            s.restarting_instances.remove(&id);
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
                            system::container::matches_instance_process(&p.command, &id, None)
                        })
                        .collect();
                    matching
                        .sort_by_key(|p| if p.command.contains("aether-sandbox") { 0 } else { 1 });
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
                    Some(serde_json::json!({ "count": payload.count, "mode": mode, "state": "running" })),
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
                sync_instance_state(&state).await;
                system::log_audit(
                    "INSTANCE_SCALE",
                    "client",
                    Some(&id),
                    "FAILED",
                    Some(&e),
                    Some(serde_json::json!({ "count": payload.count, "mode": mode })),
                );
                Json(ActionResponse {
                    success: false,
                    error: Some(format!("Dynamic scaling rollout failed: {}", e)),
                })
                .into_response()
            }
            Err(e) => {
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceLogsPayload {
    pub id: String,
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replica: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResponseWithLogs {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<Vec<String>>,
}

pub async fn handle_instance_logs(
    Json(payload): Json<InstanceLogsPayload>,
) -> axum::response::Response {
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

    let limit = payload.limit.unwrap_or(20000);
    let replica = payload.replica;

    let res = tokio::task::spawn_blocking(move || {
        let config = system::load_daemon_config();
        let instances_path = std::path::Path::new(&config.instances_path);
        let log_path = instances_path.join(&id).join("instance.log");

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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(ActionResponseWithLogs {
                success: false,
                error: Some(format!("Join error: {}", e)),
                logs: None,
            }),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct LogsStreamQuery {
    pub replica: Option<usize>,
}

pub async fn handle_instance_logs_stream(
    AxumPath(id): AxumPath<String>,
    Query(query): Query<LogsStreamQuery>,
) -> axum::response::Response {
    let resolved_id = match resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(serde_json::json!({ "success": false, "error": err })),
            )
                .into_response();
        }
    };

    let config = system::load_daemon_config();
    let instances_path = std::path::Path::new(&config.instances_path);
    let log_path = instances_path.join(&resolved_id).join("instance.log");
    create_log_stream_filtered(log_path, query.replica)
        .await
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupPayload {
    pub id: String,
    #[serde(alias = "output_path")]
    pub output_path: Option<String>,
    pub passphrase: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secrets_omitted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn handle_instance_backup(
    Json(payload): Json<BackupPayload>,
) -> axum::response::Response {
    if let Some(ref out_p) = payload.output_path {
        if !out_p.trim().is_empty() {
            if let Err(err) = system::resolve_managed_backup_path(Path::new(out_p)) {
                system::log_audit(
                    "BACKUP_CREATE",
                    "client",
                    Some(payload.id.trim()),
                    "FAILURE",
                    Some(&err),
                    Some(serde_json::json!({ "outputPath": out_p })),
                );
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(BackupResponse {
                        success: false,
                        path: None,
                        secrets_omitted: None,
                        error: Some(err),
                    }),
                )
                    .into_response();
            }
        }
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
    let res = tokio::task::spawn_blocking(move || {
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
                Some(serde_json::json!({ "path": path_str, "secretsOmitted": created.secrets_omitted })),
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
                axum::http::StatusCode::BAD_REQUEST,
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
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestorePayload {
    #[serde(alias = "backup_path")]
    pub backup_path: String,
    pub passphrase: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn handle_instance_restore(
    Json(payload): Json<RestorePayload>,
) -> axum::response::Response {
    if payload.backup_path.trim().is_empty() {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(RestoreResponse {
                success: false,
                instance_id: None,
                error: Some("Backup path cannot be empty".to_string()),
            }),
        )
            .into_response();
    }

    if let Err(err) = system::resolve_managed_backup_path(Path::new(&payload.backup_path)) {
        system::log_audit(
            "BACKUP_RESTORE",
            "client",
            None,
            "FAILURE",
            Some(&err),
            Some(serde_json::json!({ "backupPath": payload.backup_path })),
        );
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(RestoreResponse {
                success: false,
                instance_id: None,
                error: Some(err),
            }),
        )
            .into_response();
    }

    let b_path = payload.backup_path.clone();
    let pass_opt = payload.passphrase.clone();
    let b_path_for_task = b_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        system::restore_instance_backup(std::path::Path::new(&b_path_for_task), pass_opt.as_deref())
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
                Some(serde_json::json!({ "backupPath": b_path })),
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
                Some(serde_json::json!({ "backupPath": b_path })),
            );
            (
                axum::http::StatusCode::BAD_REQUEST,
                Json(RestoreResponse {
                    success: false,
                    instance_id: None,
                    error: Some(e),
                }),
            )
                .into_response()
        }
        Err(e) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json(RestoreResponse {
                success: false,
                instance_id: None,
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBackupsResponse
{
    pub success: bool,
    pub backups: Vec<system::BackupArchiveInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub async fn handle_list_backups() -> axum::response::Response
{
    let res = tokio::task::spawn_blocking( system::list_managed_backups ).await;

    match res
    {
        Ok( Ok( backups ) ) => Json( ListBackupsResponse {
            success: true,
            backups,
            error: None,
        } )
        .into_response(),
        Ok( Err( e ) ) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json( ListBackupsResponse {
                success: false,
                backups: Vec::new(),
                error: Some( e ),
            } ),
        )
            .into_response(),
        Err( e ) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Json( ListBackupsResponse {
                success: false,
                backups: Vec::new(),
                error: Some( format!( "Join error: {}", e ) ),
            } ),
        )
            .into_response(),
    }
}

