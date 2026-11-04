use std::sync::{Arc, RwLock};
use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use aether_common::system;
use crate::auth::{
    extract_client_ip, is_tls_request, presented_token, session_cookie, session_cookie_header,
};
use crate::state::{DaemonState, read_state};

#[derive(Deserialize)]
pub struct SignInBody {
    pub name: String,
    pub password: String,
}

pub async fn handle_sign_in(
    State(state): State<Arc<RwLock<DaemonState>>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<SignInBody>,
) -> axum::response::Response {
    let (store, limiter, semaphore) = {
        let guard = read_state(&state);
        (
            guard.identity.clone(),
            guard.sign_in_limiter.clone(),
            guard.argon2_semaphore.clone(),
        )
    };

    let client_ip = extract_client_ip(&headers);
    let now_secs = system::unix_now();

    if !limiter.check_allowed(&client_ip, now_secs) {
        return (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            axum::Json(serde_json::json!({
                "success": false,
                "error": "Too many failed sign-in attempts. Please try again later."
            })),
        )
            .into_response();
    }

    let _permit = match semaphore.acquire().await {
        Ok(p) => p,
        Err(_) => {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({ "success": false, "error": "Service busy" })),
            )
                .into_response();
        }
    };

    let name = body.name.clone();
    let password = body.password.clone();
    let store_for_task = store.clone();
    let sign_in_res = tokio::task::spawn_blocking(move || {
        store_for_task.sign_in(&name, &password, now_secs)
    })
    .await;

    match sign_in_res {
        Ok(Ok(id)) => {
            limiter.clear(&client_ip);
            let role = store
                .validate_session(&id, now_secs)
                .ok()
                .flatten()
                .map(|principal| match principal.role {
                    system::Role::Readonly => "readonly",
                    system::Role::Edit => "edit",
                })
                .unwrap_or("readonly");
            let secure = is_tls_request(&headers);
            (
                [(
                    axum::http::header::SET_COOKIE,
                    session_cookie_header(&id, false, secure),
                )],
                axum::Json(serde_json::json!({ "success": true, "role": role })),
            )
                .into_response()
        }
        _ => {
            limiter.record_failure(&client_ip, now_secs);
            (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({ "success": false, "error": "invalid credentials" })),
            )
                .into_response()
        }
    }
}

pub async fn handle_sign_out(
    State(state): State<Arc<RwLock<DaemonState>>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    let store = read_state(&state).identity.clone();
    let secure = is_tls_request(req.headers());
    if let Some(id) = session_cookie(&req).or_else(|| presented_token(&req)) {
        let _ = tokio::task::spawn_blocking(move || store.sign_out(&id)).await;
    }
    (
        [(
            axum::http::header::SET_COOKIE,
            session_cookie_header("", true, secure),
        )],
        axum::Json(serde_json::json!({ "success": true })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct CreateUserBody {
    pub name: String,
    pub password: String,
    pub role: system::Role,
}

pub async fn handle_create_user(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(body): Json<CreateUserBody>,
) -> axum::response::Response {
    let (store, semaphore) = {
        let guard = read_state(&state);
        (guard.identity.clone(), guard.argon2_semaphore.clone())
    };
    let _permit = semaphore.acquire().await.ok();
    let res = tokio::task::spawn_blocking(move || {
        store.create_user(&body.name, &body.password, body.role)
    })
    .await;
    match res {
        Ok(Ok(())) => axum::Json(serde_json::json!({ "success": true })).into_response(),
        Ok(Err(err)) => (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({ "success": false, "error": err })),
        )
            .into_response(),
        Err(err) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({ "success": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct SetRoleBody {
    pub name: String,
    pub role: system::Role,
}

pub async fn handle_set_role(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(body): Json<SetRoleBody>,
) -> axum::response::Response {
    let store = read_state(&state).identity.clone();
    let res = tokio::task::spawn_blocking(move || store.set_role(&body.name, body.role)).await;
    match res {
        Ok(Ok(())) => axum::Json(serde_json::json!({ "success": true })).into_response(),
        Ok(Err(err)) => (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({ "success": false, "error": err })),
        )
            .into_response(),
        Err(err) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({ "success": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct RemoveUserBody {
    pub name: String,
}

pub async fn handle_remove_user(
    State(state): State<Arc<RwLock<DaemonState>>>,
    Json(body): Json<RemoveUserBody>,
) -> axum::response::Response {
    let store = read_state(&state).identity.clone();
    let res = tokio::task::spawn_blocking(move || store.remove_user(&body.name)).await;
    match res {
        Ok(Ok(())) => axum::Json(serde_json::json!({ "success": true })).into_response(),
        Ok(Err(err)) => (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({ "success": false, "error": err })),
        )
            .into_response(),
        Err(err) => (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({ "success": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}
