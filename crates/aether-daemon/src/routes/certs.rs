#![allow(unused_parens)]

use crate::state::ActionResponse;
use crate::web::{IntoResponse, Json, Response, StatusCode};
use aether_common::system;
use webergency_stack_core::codec::{ConfigValue, FromJson};
use webergency_stack_core::rt::task::spawn_blocking;

#[derive(Debug, Clone)]
pub struct CertInstancePayload {
    pub id: String,
}

impl FromJson for CertInstancePayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(CertInstancePayload {
            id: val.get_as("id")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ClearCertPayload {
    pub name: String,
}

impl FromJson for ClearCertPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(ClearCertPayload {
            name: val.get_as("name")?,
        })
    }
}

pub async fn handle_generate_certs(Json(payload): Json<CertInstancePayload>) -> Response {
    let id = match crate::routes::instances::resolve_valid_instance_id(&payload.id) {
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

    let res = spawn_blocking(move || system::generate_instance_certs(&id)).await;

    match res {
        Ok(true) => Json(ActionResponse {
            success: true,
            error: None,
        })
        .into_response(),
        Ok(false) => Json(ActionResponse {
            success: false,
            error: Some("Some certificates failed to generate".to_string()),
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

pub async fn handle_clear_certificate(Json(payload): Json<ClearCertPayload>) -> Response {
    if (payload.name.is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some("Certificate name cannot be empty".to_string()),
            }),
        )
            .into_response();
    }

    if let Err(err) = system::validate_safe_identifier(&payload.name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionResponse {
                success: false,
                error: Some(err),
            }),
        )
            .into_response();
    }

    let name = payload.name.clone();
    let name_for_task = name.clone();
    let res = spawn_blocking(move || {
        let cert_storage_dir = system::load_daemon_config().ingress.cert_storage_dir;
        let cert_root = std::path::Path::new(&cert_storage_dir);
        let matches: Vec<_> = system::list_ingress_certs_in_dir(cert_root)
            .into_iter()
            .filter(|summary| {
                if summary.domain.eq_ignore_ascii_case(&name_for_task) {
                    return true;
                }
                if let Some(ref p) = summary.path {
                    let path = std::path::Path::new(p);
                    if path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .is_some_and(|stem| stem == name_for_task)
                    {
                        return true;
                    }
                    if let Some(parent) = path.parent()
                        && parent != cert_root
                        && parent.parent() != Some(cert_root)
                        && parent
                            .file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(|dir_name| dir_name == name_for_task)
                    {
                        return true;
                    }
                }
                false
            })
            .collect();

        if matches.is_empty() {
            return Err(format!(
                "Certificate '{}' does not exist in {}",
                name_for_task, cert_storage_dir
            ));
        }

        let mut domains = Vec::new();
        for summary in &matches {
            if let Some(ref cert_path) = summary.path
                && let Some(parsed) = system::parse_cert_domains(cert_path)
            {
                for d in parsed {
                    if !domains.contains(&d) {
                        domains.push(d);
                    }
                }
            } else if !domains.contains(&summary.domain) {
                domains.push(summary.domain.clone());
            }
        }
        if domains.is_empty() {
            domains.push(name_for_task.clone());
        }

        if let Some((inst_name, matched_domain)) =
            system::check_cert_in_use_by_enabled_instance(&domains)
        {
            return Err(format!(
                "Cannot delete certificate: domain '{}' is currently in use by enabled instance '{}'.",
                matched_domain, inst_name
            ));
        }

        system::delete_certificate(&name_for_task)?;
        system::notify_ingress_reload();
        Ok(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            system::log_audit(
                "CERTIFICATE_CLEAR",
                "client",
                Some(&name),
                "SUCCESS",
                None,
                None,
            );
            Json(ActionResponse {
                success: true,
                error: None,
            })
            .into_response()
        }
        Ok(Err(e)) => {
            system::log_audit(
                "CERTIFICATE_CLEAR",
                "client",
                Some(&name),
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
