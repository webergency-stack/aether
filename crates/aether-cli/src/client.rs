#![allow(unused_parens)]

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use crate::types;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson, json};
use webergency_stack_core::error::NetError;
use webergency_stack_core::json;
#[cfg(test)]
use webergency_stack_core::net::http::control_plane::parse_session_cookie;
use webergency_stack_core::net::http::control_plane::{
    extract_error_message, resolve_app_api_token,
};
use webergency_stack_core::net::http::{ClientResponse, ControlPlaneClient};
#[cfg(test)]
use webergency_stack_core::net::tls::TlsClientConfig;

const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8585";
const DEPLOYMENT_STREAM_TIMEOUT: Duration = Duration::from_secs(300);
const RUNTIME_INSTALL_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone, Debug)]
pub struct DaemonClient {
    inner: ControlPlaneClient,
}

#[cfg(test)]
pub fn credential_header(token: &Option<String>, session: &Option<String>) -> Option<String> {
    token
        .as_ref()
        .or(session.as_ref())
        .map(|value| format!("Bearer {value}"))
}

#[cfg(test)]
pub fn session_from_set_cookie(header: &str) -> Option<String> {
    parse_session_cookie(header, "aether_session")
}

pub fn build_start_instance_payload(
    id: &str,
    approve_certs: Option<HashMap<String, bool>>,
) -> ConfigValue {
    json!({
        "id": id,
        "approveCerts": approve_certs,
    })
}

#[cfg(test)]
pub fn parse_cert_check_failure(json: &ConfigValue) -> Option<Vec<String>> {
    let cert_check_failed = json
        .get("certCheckFailed")
        .or_else(|| json.get("cert_check_failed"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if (!cert_check_failed) {
        return None;
    }

    let arr = json
        .get("missingDomains")
        .or_else(|| json.get("missing_domains"))
        .and_then(|v| v.as_array())?;

    let domains: Vec<String> = arr
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();

    Some(domains)
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn net_err_to_string(err: NetError) -> String {
    match err {
        NetError::Http(msg) => msg,
        other => other.to_string(),
    }
}

fn normalize_bind_authority(bind: &str) -> String {
    let trimmed = bind.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("0.0.0.0:") {
        return format!("127.0.0.1:{}", rest);
    }
    if let Some(rest) = trimmed.strip_prefix("[::]:") {
        return format!("[::1]:{}", rest);
    }
    if let Some(rest) = trimmed.strip_prefix(":::") {
        return format!("[::1]:{}", rest);
    }
    trimmed.to_string()
}

fn resolve_default_base_url() -> String {
    if let Ok(env_url) = std::env::var("AETHER_API_URL") {
        let trimmed = env_url.trim().trim_end_matches('/');
        if (!trimmed.is_empty()) {
            return trimmed.to_string();
        }
    }

    let cfg = aether_common::system::load_daemon_config();
    let bind = cfg.api_bind.trim();
    if (bind.is_empty()) {
        return DEFAULT_BASE_URL.to_string();
    }
    if (bind.starts_with("http://") || bind.starts_with("https://")) {
        return bind.trim_end_matches('/').to_string();
    }

    let has_tls = cfg
        .tls_cert
        .as_deref()
        .is_some_and(|c| !c.trim().is_empty())
        && cfg.tls_key.as_deref().is_some_and(|k| !k.trim().is_empty());
    let scheme = if (has_tls) { "https" } else { "http" };
    format!("{}://{}", scheme, normalize_bind_authority(bind))
}

pub fn read_token_file(path: &Path) -> Option<String> {
    if (!path.is_file()) {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if (trimmed.is_empty()) {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn resolve_daemon_api_token(explicit_token: Option<&str>) -> Option<String> {
    if let Some(tok) = explicit_token {
        let trimmed = tok.trim();
        if (!trimmed.is_empty()) {
            return Some(trimmed.to_string());
        }
    }

    for env_key in ["AETHER_API_TOKEN", "AETHER_TOKEN"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if (!trimmed.is_empty()) {
                return Some(trimmed.to_string());
            }
        }
    }

    if let Ok(tok_file) = std::env::var("AETHER_TOKEN_FILE") {
        let trimmed = tok_file.trim();
        if (!trimmed.is_empty())
            && let Some(tok) = read_token_file(Path::new(trimmed))
        {
            return Some(tok);
        }
    }

    let cfg_path = aether_common::system::get_config_path();
    if let Some(cfg_dir) = cfg_path.parent()
        && let Some(tok) = read_token_file(&cfg_dir.join("auth.token"))
    {
        return Some(tok);
    }

    resolve_app_api_token("aether", None).or_else(aether_common::system::get_api_token)
}

fn env_flag_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn apply_env_tls_config(cp: ControlPlaneClient) -> ControlPlaneClient {
    if (env_flag_truthy("AETHER_INSECURE_TLS")) {
        return cp.with_insecure_tls(true);
    }

    if let Ok(Some(tls_cfg)) = aether_common::npm::load_tls_config_from_ca_bundle_env() {
        return cp.with_tls_config(tls_cfg);
    }

    cp
}

fn check_success_json(json: &ConfigValue, default_err: &str) -> Result<(), String> {
    if (json
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false))
    {
        Ok(())
    } else {
        Err(json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or(default_err)
            .to_string())
    }
}

impl Default for DaemonClient {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonClient {
    pub fn new() -> Self {
        Self::with_token(None)
    }

    pub fn with_token(token: Option<String>) -> Self {
        let base_url = resolve_default_base_url();
        let resolved_token = resolve_daemon_api_token(token.as_deref());
        let cp = apply_env_tls_config(
            ControlPlaneClient::new(&base_url, resolved_token.as_deref()).with_app_name("aether"),
        );
        let mut client = Self { inner: cp };
        client.sign_in_from_env();
        client
    }

    pub fn with_base_url_and_token(base_url: &str, token: Option<String>) -> Self {
        let cp = apply_env_tls_config(
            ControlPlaneClient::new(base_url, token.as_deref()).with_app_name("aether"),
        );
        Self { inner: cp }
    }

    #[cfg(test)]
    pub fn with_base_url_and_token_file(base_url: &str, token_file: &Path) -> Self {
        Self::with_base_url_and_token(base_url, read_token_file(token_file))
    }

    #[cfg(test)]
    pub fn with_tls_config(mut self, tls_config: TlsClientConfig) -> Self {
        self.inner = self.inner.with_tls_config(tls_config);
        self
    }

    #[cfg(test)]
    pub fn with_insecure_tls(mut self, insecure: bool) -> Self {
        self.inner = self.inner.with_insecure_tls(insecure);
        self
    }

    #[cfg(test)]
    pub fn token(&self) -> Option<&str> {
        self.inner.token()
    }

    #[cfg(test)]
    pub fn session(&self) -> Option<&str> {
        self.inner.session()
    }

    pub fn get_json<R: FromJson>(&self, path: &str) -> Result<R, String> {
        self.inner.get_json(path).map_err(net_err_to_string)
    }

    pub fn post_json<B: ToJson, R: FromJson>(&self, path: &str, body: &B) -> Result<R, String> {
        self.inner.post_json(path, body).map_err(net_err_to_string)
    }

    pub fn request_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<ClientResponse, String> {
        self.inner
            .request_raw(method, path, body)
            .map_err(net_err_to_string)
    }

    pub fn stream_sse<F>(&self, path: &str, on_data: F) -> Result<(), String>
    where
        F: FnMut(&str) -> bool,
    {
        self.inner
            .stream_sse(path, on_data)
            .map_err(net_err_to_string)
    }

    pub fn post_stream_lines<B, F>(
        &self,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
        on_line: F,
    ) -> Result<(), String>
    where
        B: ToJson,
        F: FnMut(&str) -> bool,
    {
        self.inner
            .clone()
            .with_timeout(timeout)
            .post_stream_lines(path, body, on_line)
            .map_err(net_err_to_string)
    }

    fn sign_in_from_env(&mut self) {
        if (self.inner.token().is_some()) {
            return;
        }

        let user = std::env::var("AETHER_USERNAME").ok();
        let pass = std::env::var("AETHER_PASSWORD").ok();
        if let (Some(u), Some(p)) = (user, pass)
            && !u.trim().is_empty()
        {
            let _ = self.sign_in(u.trim(), &p);
        }
    }

    pub fn sign_in(&mut self, name: &str, password: &str) -> Result<(), String> {
        self.inner
            .sign_in_session("/api/session/sign-in", name, password)
            .map(|_| ())
            .map_err(net_err_to_string)
    }

    fn fetch_raw_content(&self, path: &str) -> Result<String, String> {
        let res: ConfigValue = self.get_json(path)?;
        check_success_json(&res, "Unknown error")?;
        Ok(res["content"].as_str().unwrap_or("").to_string())
    }

    fn save_raw_content(&self, path: &str, text: &str) -> Result<bool, String> {
        let res: ConfigValue = self.post_json(path, &json!({ "content": text }))?;
        check_success_json(&res, "Unknown error")?;
        Ok(true)
    }

    fn post_ndjson_progress<F>(
        &self,
        path: &str,
        payload: &ConfigValue,
        default_err: &str,
        eof_err: &str,
        mut on_progress: F,
    ) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        let mut last_error = None;
        let mut succeeded = false;

        self.post_stream_lines(path, Some(payload), DEPLOYMENT_STREAM_TIMEOUT, |line| {
            if let Ok(v) = json::from_str::<ConfigValue>(line) {
                if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                    on_progress(msg);
                }
                if let Some(success) = v.get("success").and_then(|s| s.as_bool()) {
                    if (success) {
                        succeeded = true;
                    } else {
                        let err = v
                            .get("error")
                            .and_then(|e| e.as_str())
                            .unwrap_or(default_err);
                        last_error = Some(err.to_string());
                    }
                }
            }
            true
        })?;

        if (succeeded) {
            Ok(())
        } else {
            Err(last_error.unwrap_or_else(|| eof_err.to_string()))
        }
    }

    pub fn create_user_scoped(
        &self,
        name: &str,
        password: &str,
        role: &str,
        tenant_id: Option<&str>,
        permissions: Option<Vec<String>>,
    ) -> Result<(), String> {
        let payload = json!({
            "name": name,
            "password": password,
            "role": role,
            "tenantId": tenant_id,
            "permissions": permissions
        });
        let res: ConfigValue = self.post_json("/api/users", &payload)?;
        check_success_json(&res, "create user failed")
    }

    pub fn list_users(&self, tenant: Option<&str>) -> Result<Vec<ConfigValue>, String> {
        let path = match tenant.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => format!("/api/users?tenant={}", percent_encode_query(t)),
            None => "/api/users".to_string(),
        };
        let res: ConfigValue = self.get_json(&path)?;
        Ok(res["users"].as_array().cloned().unwrap_or_default())
    }

    pub fn remove_user(&self, name: &str) -> Result<(), String> {
        let res: ConfigValue = self.post_json("/api/users/remove", &json!({ "name": name }))?;
        check_success_json(&res, "remove user failed")
    }

    pub fn create_api_key(
        &self,
        name: &str,
        role: Option<&str>,
        tenant_id: Option<&str>,
        permissions: Option<Vec<String>>,
    ) -> Result<ConfigValue, String> {
        let payload = json!({
            "name": name,
            "role": role,
            "tenantId": tenant_id,
            "permissions": permissions
        });
        self.post_json("/api/apikeys", &payload)
    }

    pub fn list_api_keys(&self, tenant: Option<&str>) -> Result<Vec<ConfigValue>, String> {
        let path = match tenant.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => format!("/api/apikeys?tenant={}", percent_encode_query(t)),
            None => "/api/apikeys".to_string(),
        };
        let res: ConfigValue = self.get_json(&path)?;
        Ok(res["keys"].as_array().cloned().unwrap_or_default())
    }

    pub fn revoke_api_key(&self, id_or_name: &str) -> Result<(), String> {
        let res: ConfigValue = self.post_json("/api/apikeys/revoke", &json!({ "id": id_or_name }))?;
        check_success_json(&res, "revoke API key failed")
    }

    pub fn fetch_metrics(&self) -> Result<ConfigValue, String> {
        self.get_json("/api/metrics")
    }

    pub fn get_runtime_status(&self) -> Result<ConfigValue, String> {
        self.get_json("/api/runtime/status")
    }

    pub fn install_runtime(&self, isolation: &str) -> Result<ConfigValue, String> {
        self.inner
            .clone()
            .with_timeout(RUNTIME_INSTALL_TIMEOUT)
            .post_json("/api/runtime/install", &json!({ "isolation": isolation }))
            .map_err(net_err_to_string)
    }

    pub fn run_doctor(&self) -> Result<ConfigValue, String> {
        self.get_json("/api/doctor")
    }

    pub fn run_gc(&self, dry_run: bool) -> Result<ConfigValue, String> {
        self.post_json("/api/gc", &json!({ "dryRun": dry_run }))
    }

    pub fn get_ingress_status(&self) -> Result<ConfigValue, String> {
        self.get_json("/api/ingress/status")
    }

    pub fn upsert_ingress_route(
        &self,
        route: &aether_common::system::ingress::IngressRoute,
    ) -> Result<ConfigValue, String> {
        self.post_json("/api/ingress/routes", route)
    }

    pub fn delete_ingress_route(&self, host: &str) -> Result<ConfigValue, String> {
        let path = format!("/api/ingress/routes/{}", percent_encode_query(host));
        let resp = self.request_raw("DELETE", &path, None)?;
        if !resp.is_success() {
            return Err(extract_error_message(&resp));
        }
        json::from_slice::<ConfigValue>(&resp.body)
            .map_err(|e| format!("Invalid daemon response: {}", e))
    }

    pub fn get_ingress_ca_cert(&self) -> Result<String, String> {
        let resp = self.request_raw("GET", "/api/ingress/ca", None)?;
        if !resp.is_success() {
            return Err(extract_error_message(&resp));
        }
        Ok(String::from_utf8_lossy(&resp.body).into_owned())
    }

    pub fn fetch_daemon_config_raw(&self) -> Result<String, String> {
        self.fetch_raw_content("/api/config/daemon/raw")
    }

    pub fn save_daemon_config_raw(&self, text: &str) -> Result<bool, String> {
        self.save_raw_content("/api/config/daemon/raw", text)
    }

    pub fn fetch_instance_config_raw(&self, id: &str) -> Result<String, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        self.fetch_raw_content(&format!("/api/config/instance/{}/raw", real_id))
    }

    pub fn save_instance_config_raw(&self, id: &str, text: &str) -> Result<bool, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        self.save_raw_content(&format!("/api/config/instance/{}/raw", real_id), text)
    }

    pub fn fetch_instance_env_raw(&self, id: &str) -> Result<String, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        self.fetch_raw_content(&format!("/api/config/instance/{}/env", real_id))
    }

    pub fn fetch_instance_env_example_raw(&self, id: &str) -> Result<String, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        self.fetch_raw_content(&format!("/api/config/instance/{}/env-example", real_id))
    }

    pub fn save_instance_env_raw(&self, id: &str, text: &str) -> Result<bool, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        self.save_raw_content(&format!("/api/config/instance/{}/env", real_id), text)
    }

    pub fn fetch_instance_ports(
        &self,
        id: &str,
    ) -> Result<(HashMap<String, String>, HashMap<String, String>), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: ConfigValue = self.get_json(&format!("/api/instance/{}/ports", real_id))?;
        if res.get("success").and_then(|v| v.as_bool()) != Some(true) {
            return Err(res
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Failed to fetch instance ports")
                .to_string());
        }
        let active: HashMap<String, String> = res
            .get("ports")
            .and_then(|v| HashMap::from_json(v).ok())
            .unwrap_or_default();
        let exposed: HashMap<String, String> = res
            .get("exposedPorts")
            .and_then(|v| HashMap::from_json(v).ok())
            .unwrap_or_default();
        Ok((active, exposed))
    }

    pub fn save_instance_ports(
        &self,
        id: &str,
        ports: &HashMap<String, String>,
    ) -> Result<HashMap<String, String>, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let payload = json!({
            "id": real_id,
            "ports": ports.to_json(),
        });
        let res: ConfigValue = self.post_json("/api/instance/ports", &payload)?;
        if res.get("success").and_then(|v| v.as_bool()) != Some(true) {
            return Err(res
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Failed to update instance ports")
                .to_string());
        }
        let saved: HashMap<String, String> = res
            .get("ports")
            .and_then(|v| HashMap::from_json(v).ok())
            .unwrap_or_else(|| ports.clone());
        Ok(saved)
    }

    pub fn fetch_state(
        &self,
        view_mode: &str,
        selected_instance: &str,
        selected_pid: u32,
        selected_service: &str,
        log_lines_count: usize,
    ) -> Result<types::StateResponse, Box<dyn std::error::Error>> {
        let path = format!(
            "/api/state?viewMode={}&selectedInstance={}&selectedPid={}&selectedService={}&logLinesCount={}",
            percent_encode_query(view_mode),
            percent_encode_query(selected_instance),
            selected_pid,
            percent_encode_query(selected_service),
            log_lines_count
        );
        self.get_json(&path)
            .map_err(Box::<dyn std::error::Error>::from)
    }

    pub fn send_command(&self, endpoint: &str, body: ConfigValue) -> bool {
        let bytes = json::to_vec(&body);
        if let Ok(resp) = self.request_raw("POST", endpoint, Some(&bytes))
            && let Ok(val) = json::from_slice::<ConfigValue>(&resp.body)
        {
            return val
                .get("success")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        }
        false
    }

    pub fn start_instance(
        &self,
        id: &str,
        approve_certs: Option<HashMap<String, bool>>,
    ) -> Result<ConfigValue, String> {
        let payload = build_start_instance_payload(id, approve_certs);
        let bytes = json::to_vec(&payload);
        let resp = self.request_raw("POST", "/api/start", Some(&bytes))?;

        if let Ok(val) = json::from_slice::<ConfigValue>(&resp.body) {
            if (resp.is_success()) {
                return Ok(val);
            }
            if (val
                .get("certCheckFailed")
                .or_else(|| val.get("cert_check_failed"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false))
            {
                return Ok(val);
            }
            return Err(val
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Start failed")
                .to_string());
        }

        if (!resp.is_success()) {
            return Err(extract_error_message(&resp));
        }

        Err("Failed to parse daemon response".to_string())
    }

    pub fn create_instance(
        &self,
        package: &str,
        id: &str,
        version: Option<&str>,
        start: bool,
    ) -> Result<String, String> {
        let payload = json!({
            "package": package,
            "id": id,
            "version": version,
            "start": start
        });
        let res: ConfigValue = self.post_json("/api/instance/create", &payload)?;
        check_success_json(&res, "Unknown daemon error")?;
        Ok(res
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_custom_instance(
        &self,
        id: &str,
        image: &str,
        command: &[String],
        mounts: &[String],
        workdir: Option<&str>,
        ports: &std::collections::HashMap<String, String>,
        allowed_domains: &[String],
        allowed_ips: &[String],
        isolation: Option<&str>,
        start: bool,
    ) -> Result<String, String> {
        let payload = json!({
            "id": id,
            "image": image,
            "command": command,
            "mounts": mounts,
            "workdir": workdir,
            "ports": ports,
            "allowedDomains": allowed_domains,
            "allowedIPs": allowed_ips,
            "isolation": isolation,
            "start": start
        });
        let res: ConfigValue = self.post_json("/api/instance/create", &payload)?;
        check_success_json(&res, "Unknown daemon error")?;
        Ok(res
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string())
    }

    pub fn resolve_instance_id(&self, name_or_id: &str) -> Result<String, String> {
        let instances = self.list_instances()?;
        if let Some(inst) = instances.iter().find(|i| i.id == name_or_id) {
            return Ok(inst.id.clone());
        }
        if let Some(inst) = instances
            .iter()
            .find(|i| i.name.as_deref() == Some(name_or_id))
        {
            return Ok(inst.id.clone());
        }
        Ok(name_or_id.to_string())
    }

    pub fn resolve_version(&self, id: &str, version: &str) -> Result<String, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: ConfigValue = self.post_json(
            "/api/instance/resolve-version",
            &json!({ "id": real_id, "version": version }),
        )?;
        check_success_json(&res, "Failed to resolve version")?;
        res["version"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "Missing version in response".to_string())
    }

    pub fn get_migration_preview(
        &self,
        id: &str,
        version: &str,
    ) -> Result<aether_common::system::MigrationPreview, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        self.post_json(
            "/api/instance/update/preview",
            &json!({ "id": real_id, "version": version }),
        )
    }

    pub fn update_instance_reconciled(
        &self,
        id: &str,
        version: &str,
        variables: Option<HashMap<String, String>>,
        ports: Option<HashMap<String, String>>,
    ) -> Result<(), String> {
        self.update_instance_reconciled_with_progress(id, version, variables, ports, |_| {})
    }

    pub fn update_instance_reconciled_with_progress<F>(
        &self,
        id: &str,
        version: &str,
        variables: Option<HashMap<String, String>>,
        ports: Option<HashMap<String, String>>,
        on_progress: F,
    ) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        self.update_instance_with_env_options(
            id,
            version,
            variables,
            None,
            false,
            ports,
            on_progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_instance_with_env_options<F>(
        &self,
        id: &str,
        version: &str,
        variables: Option<HashMap<String, String>>,
        remove_variables: Option<Vec<String>>,
        prune_obsolete: bool,
        ports: Option<HashMap<String, String>>,
        on_progress: F,
    ) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut payload = json!({
            "id": real_id,
            "version": version
        });
        if let Some(vars) = variables {
            payload["variables"] = vars.to_json();
        }
        if let Some(rem) = remove_variables
            && !rem.is_empty()
        {
            payload["removeVariables"] = rem.to_json();
        }
        if prune_obsolete {
            payload["pruneObsolete"] = ConfigValue::Bool(true);
        }
        if let Some(p) = ports {
            payload["ports"] = p.to_json();
        }

        self.post_ndjson_progress(
            "/api/instance/update?stream=true",
            &payload,
            "Update failed",
            "Update stream closed unexpectedly without success confirmation",
            on_progress,
        )
    }

    pub fn update_instance(&self, id: &str, version: &str) -> Result<(), String> {
        let resolved = self.resolve_version(id, version)?;
        self.update_instance_reconciled(id, &resolved, None, None)
    }

    pub fn remove_instance(&self, id: &str) -> Result<(), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: ConfigValue = self.post_json("/api/instance/remove", &json!({ "id": real_id }))?;
        check_success_json(&res, "Unknown daemon error")
    }

    pub fn run_task(
        &self,
        req: &aether_common::system::TaskRunRequest,
    ) -> Result<aether_common::system::TaskExecResult, String> {
        let timeout = Duration::from_secs(
            aether_common::system::clamp_timeout_secs(req.timeout_seconds).saturating_add(30),
        );
        let body = webergency_stack_core::codec::json::to_string(&req.to_json());
        let resp = self
            .inner
            .clone()
            .with_timeout(timeout)
            .request_raw("POST", "/api/tasks/run", Some(body.as_bytes()))
            .map_err(net_err_to_string)?;
        let val: ConfigValue = webergency_stack_core::codec::json::from_slice(&resp.body)
            .map_err(|e| format!("Invalid daemon response: {}", e))?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        aether_common::system::TaskExecResult::from_json(&val)
            .map_err(|e| format!("Failed to parse task result: {}", e))
    }

    pub fn run_task_stream<F>(
        &self,
        req: &aether_common::system::TaskRunRequest,
        mut on_event: F,
    ) -> Result<aether_common::system::TaskExecResult, String>
    where
        F: FnMut(&str, &str),
    {
        let timeout = Duration::from_secs(
            aether_common::system::clamp_timeout_secs(req.timeout_seconds).saturating_add(30),
        );
        let mut final_result: Option<aether_common::system::TaskExecResult> = None;
        let mut stream_err: Option<String> = None;
        self.post_stream_lines("/api/tasks/run?stream=true", Some(req), timeout, |line| {
            if let Ok(val) = webergency_stack_core::codec::json::from_str::<ConfigValue>(line) {
                let kind = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                match kind {
                    "stdout" | "stderr" => {
                        if let Some(data) = val.get("data").and_then(|v| v.as_str()) {
                            on_event(kind, data);
                        }
                    }
                    "done" => {
                        if let Some(res_val) = val.get("result")
                            && let Ok(res) = aether_common::system::TaskExecResult::from_json(res_val)
                        {
                            final_result = Some(res);
                        }
                        return false;
                    }
                    "error" => {
                        stream_err = val
                            .get("error")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string);
                        return false;
                    }
                    _ => {}
                }
            }
            true
        })?;
        if let Some(err) = stream_err {
            return Err(err);
        }
        final_result.ok_or_else(|| "Task stream ended without result".to_string())
    }

    pub fn create_task(
        &self,
        req: &aether_common::system::TaskCreateRequest,
    ) -> Result<aether_common::system::TaskSessionInfo, String> {
        let res: ConfigValue = self.post_json("/api/tasks", req)?;
        check_success_json(&res, "Failed to create task session")?;
        let task_val = res
            .get("task")
            .ok_or_else(|| "Daemon response missing 'task' field".to_string())?;
        aether_common::system::TaskSessionInfo::from_json(task_val)
            .map_err(|e| format!("Failed to parse task session info: {}", e))
    }

    pub fn list_task_templates(&self) -> Result<Vec<aether_common::system::TaskTemplate>, String> {
        let res: ConfigValue = self.get_json("/api/tasks/templates")?;
        check_success_json(&res, "Failed to list task templates")?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("templates").and_then(|v| v.as_array()) {
            for item in arr {
                if let Ok(t) = aether_common::system::TaskTemplate::from_json(item) {
                    out.push(t);
                }
            }
        }
        Ok(out)
    }

    pub fn list_tasks(&self) -> Result<Vec<aether_common::system::TaskSessionInfo>, String> {
        let res: ConfigValue = self.get_json("/api/tasks")?;
        check_success_json(&res, "Failed to list task sessions")?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("tasks").and_then(|v| v.as_array()) {
            for item in arr {
                if let Ok(info) = aether_common::system::TaskSessionInfo::from_json(item) {
                    out.push(info);
                }
            }
        }
        Ok(out)
    }

    pub fn exec_task(
        &self,
        task_id: &str,
        req: &aether_common::system::TaskExecRequest,
    ) -> Result<aether_common::system::TaskExecResult, String> {
        let timeout = Duration::from_secs(
            aether_common::system::clamp_timeout_secs(req.timeout_seconds).saturating_add(30),
        );
        let path = format!("/api/tasks/{}/exec", task_id);
        let body = webergency_stack_core::codec::json::to_string(&req.to_json());
        let resp = self
            .inner
            .clone()
            .with_timeout(timeout)
            .request_raw("POST", &path, Some(body.as_bytes()))
            .map_err(net_err_to_string)?;
        let val: ConfigValue = webergency_stack_core::codec::json::from_slice(&resp.body)
            .map_err(|e| format!("Invalid daemon response: {}", e))?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        aether_common::system::TaskExecResult::from_json(&val)
            .map_err(|e| format!("Failed to parse task exec result: {}", e))
    }

    pub fn exec_task_stream<F>(
        &self,
        task_id: &str,
        req: &aether_common::system::TaskExecRequest,
        mut on_event: F,
    ) -> Result<aether_common::system::TaskExecResult, String>
    where
        F: FnMut(&str, &str),
    {
        let timeout = Duration::from_secs(
            aether_common::system::clamp_timeout_secs(req.timeout_seconds).saturating_add(30),
        );
        let path = format!("/api/tasks/{}/exec?stream=true", task_id);
        let mut final_result: Option<aether_common::system::TaskExecResult> = None;
        let mut stream_err: Option<String> = None;
        self.post_stream_lines(&path, Some(req), timeout, |line| {
            if let Ok(val) = webergency_stack_core::codec::json::from_str::<ConfigValue>(line) {
                let kind = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                match kind {
                    "stdout" | "stderr" => {
                        if let Some(data) = val.get("data").and_then(|v| v.as_str()) {
                            on_event(kind, data);
                        }
                    }
                    "done" => {
                        if let Some(res_val) = val.get("result")
                            && let Ok(res) = aether_common::system::TaskExecResult::from_json(res_val)
                        {
                            final_result = Some(res);
                        }
                        return false;
                    }
                    "error" => {
                        stream_err = val
                            .get("error")
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string);
                        return false;
                    }
                    _ => {}
                }
            }
            true
        })?;
        if let Some(err) = stream_err {
            return Err(err);
        }
        final_result.ok_or_else(|| "Task exec stream ended without result".to_string())
    }

    pub fn destroy_task(&self, task_id: &str) -> Result<(), String> {
        let path = format!("/api/tasks/{}", task_id);
        let resp = self.request_raw("DELETE", &path, None)?;
        let val: ConfigValue = webergency_stack_core::codec::json::from_slice(&resp.body)
            .unwrap_or_else(|_| json!({ "success": resp.status() < 400 }));
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        check_success_json(&val, "Failed to destroy task session")
    }

    pub fn get_task(
        &self,
        task_id: &str,
    ) -> Result<aether_common::system::TaskSessionInfo, String> {
        let path = format!("/api/tasks/{}", task_id);
        let res: ConfigValue = self.get_json(&path)?;
        check_success_json(&res, "Failed to fetch task session")?;
        let task_val = res
            .get("task")
            .ok_or_else(|| "Daemon response missing 'task' field".to_string())?;
        aether_common::system::TaskSessionInfo::from_json(task_val)
            .map_err(|e| format!("Failed to parse task session info: {}", e))
    }

    pub fn write_task_files(
        &self,
        task_id: &str,
        files: &HashMap<String, String>,
    ) -> Result<usize, String> {
        let path = format!("/api/tasks/{}/files", task_id);
        let res: ConfigValue = self.post_json(&path, &json!({ "files": files }))?;
        check_success_json(&res, "Failed to write task files")?;
        Ok(res.get("written").and_then(|v| v.as_u64()).unwrap_or(0) as usize)
    }

    pub fn read_task_file(&self, task_id: &str, rel_path: &str) -> Result<String, String> {
        let path = format!(
            "/api/tasks/{}/files?path={}",
            task_id,
            percent_encode_query(rel_path)
        );
        let res: ConfigValue = self.get_json(&path)?;
        check_success_json(&res, "Failed to read task file")?;
        Ok(res
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string())
    }

    pub fn list_task_files(&self, task_id: &str) -> Result<Vec<String>, String> {
        let path = format!("/api/tasks/{}/files", task_id);
        let res: ConfigValue = self.get_json(&path)?;
        check_success_json(&res, "Failed to list task files")?;
        Ok(res
            .get("files")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    pub fn upload_task_file_bytes(
        &self,
        task_id: &str,
        rel_path: &str,
        data: &[u8],
    ) -> Result<usize, String> {
        let path = format!(
            "/api/tasks/{}/file?path={}",
            task_id,
            percent_encode_query(rel_path)
        );
        let resp = self
            .inner
            .clone()
            .with_timeout(Duration::from_secs(120))
            .request_raw("PUT", &path, Some(data))
            .map_err(net_err_to_string)?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        let val: ConfigValue = webergency_stack_core::codec::json::from_slice(&resp.body)
            .unwrap_or_else(|_| json!({ "bytes": data.len() }));
        Ok(val
            .get("bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(data.len() as u64) as usize)
    }

    pub fn download_task_file_bytes(
        &self,
        task_id: &str,
        rel_path: &str,
    ) -> Result<Vec<u8>, String> {
        let path = format!(
            "/api/tasks/{}/file?path={}",
            task_id,
            percent_encode_query(rel_path)
        );
        let resp = self
            .inner
            .clone()
            .with_timeout(Duration::from_secs(120))
            .request_raw("GET", &path, None)
            .map_err(net_err_to_string)?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        Ok(resp.body)
    }

    pub fn upload_task_archive(
        &self,
        task_id: &str,
        sub_path: Option<&str>,
        tar_gz: &[u8],
    ) -> Result<usize, String> {
        let path = match sub_path.map(str::trim).filter(|s| !s.is_empty() && *s != ".") {
            Some(sub) => format!(
                "/api/tasks/{}/archive?path={}",
                task_id,
                percent_encode_query(sub)
            ),
            None => format!("/api/tasks/{}/archive", task_id),
        };
        let resp = self
            .inner
            .clone()
            .with_timeout(Duration::from_secs(180))
            .request_raw("PUT", &path, Some(tar_gz))
            .map_err(net_err_to_string)?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        let val: ConfigValue = webergency_stack_core::codec::json::from_slice(&resp.body)
            .unwrap_or_else(|_| json!({ "extracted": 0 }));
        Ok(val.get("extracted").and_then(|v| v.as_u64()).unwrap_or(0) as usize)
    }

    pub fn download_task_archive(
        &self,
        task_id: &str,
        sub_path: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let path = match sub_path.map(str::trim).filter(|s| !s.is_empty() && *s != ".") {
            Some(sub) => format!(
                "/api/tasks/{}/archive?path={}",
                task_id,
                percent_encode_query(sub)
            ),
            None => format!("/api/tasks/{}/archive", task_id),
        };
        let resp = self
            .inner
            .clone()
            .with_timeout(Duration::from_secs(180))
            .request_raw("GET", &path, None)
            .map_err(net_err_to_string)?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        Ok(resp.body)
    }

    pub fn fork_task_session(
        &self,
        task_id: &str,
        payload: &ConfigValue,
    ) -> Result<ConfigValue, String> {
        self.post_json(&format!("/api/tasks/{}/fork", task_id), payload)
    }

    pub fn create_task_preview(
        &self,
        task_id: &str,
        port: u16,
        ttl_seconds: u64,
    ) -> Result<ConfigValue, String> {
        self.post_json(
            &format!("/api/tasks/{}/preview", task_id),
            &json!({ "port": port, "ttlSeconds": ttl_seconds }),
        )
    }

    pub fn delete_task_preview(&self, task_id: &str) -> Result<ConfigValue, String> {
        let resp = self
            .inner
            .clone()
            .with_timeout(Duration::from_secs(30))
            .request_raw("DELETE", &format!("/api/tasks/{}/preview", task_id), None)
            .map_err(net_err_to_string)?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        webergency_stack_core::codec::json::from_slice(&resp.body)
            .map_err(|e| format!("Invalid JSON response: {}", e))
    }

    pub fn submit_job(&self, payload: &ConfigValue) -> Result<ConfigValue, String> {
        self.post_json("/api/jobs", payload)
    }

    pub fn list_jobs(&self, status: Option<&str>) -> Result<ConfigValue, String> {
        let path = match status.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => format!("/api/jobs?status={}", percent_encode_query(s)),
            None => "/api/jobs".to_string(),
        };
        self.get_json(&path)
    }

    pub fn get_job(&self, id: &str) -> Result<ConfigValue, String> {
        self.get_json(&format!("/api/jobs/{}", id))
    }

    pub fn get_job_logs(&self, id: &str) -> Result<ConfigValue, String> {
        self.get_json(&format!("/api/jobs/{}/logs", id))
    }

    pub fn cancel_job(&self, id: &str) -> Result<ConfigValue, String> {
        self.post_json(&format!("/api/jobs/{}/cancel", id), &json!({}))
    }

    pub fn delete_job(&self, id: &str) -> Result<ConfigValue, String> {
        let resp = self
            .inner
            .clone()
            .with_timeout(Duration::from_secs(30))
            .request_raw("DELETE", &format!("/api/jobs/{}", id), None)
            .map_err(net_err_to_string)?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        webergency_stack_core::codec::json::from_slice(&resp.body)
            .map_err(|e| format!("Invalid JSON response: {}", e))
    }

    pub fn create_schedule(&self, payload: &ConfigValue) -> Result<ConfigValue, String> {
        self.post_json("/api/schedules", payload)
    }

    pub fn list_schedules(&self) -> Result<ConfigValue, String> {
        self.get_json("/api/schedules")
    }

    pub fn get_schedule(&self, id: &str) -> Result<ConfigValue, String> {
        self.get_json(&format!("/api/schedules/{}", id))
    }

    pub fn pause_schedule(&self, id: &str) -> Result<ConfigValue, String> {
        self.post_json(&format!("/api/schedules/{}/pause", id), &json!({}))
    }

    pub fn resume_schedule(&self, id: &str) -> Result<ConfigValue, String> {
        self.post_json(&format!("/api/schedules/{}/resume", id), &json!({}))
    }

    pub fn trigger_schedule(&self, id: &str) -> Result<ConfigValue, String> {
        self.post_json(&format!("/api/schedules/{}/trigger", id), &json!({}))
    }

    pub fn delete_schedule(&self, id: &str) -> Result<ConfigValue, String> {
        let resp = self
            .inner
            .clone()
            .with_timeout(Duration::from_secs(30))
            .request_raw("DELETE", &format!("/api/schedules/{}", id), None)
            .map_err(net_err_to_string)?;
        if resp.status() >= 400 {
            return Err(extract_error_message(&resp));
        }
        webergency_stack_core::codec::json::from_slice(&resp.body)
            .map_err(|e| format!("Invalid JSON response: {}", e))
    }

    pub fn get_usage(&self, tenant: Option<&str>) -> Result<ConfigValue, String> {
        let path = match tenant.map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) => format!("/api/usage?tenant={}", percent_encode_query(t)),
            None => "/api/usage".to_string(),
        };
        self.get_json(&path)
    }

    pub fn get_receipts(
        &self,
        tenant: Option<&str>,
        limit: Option<usize>,
    ) -> Result<ConfigValue, String> {
        let mut params = Vec::new();
        if let Some(t) = tenant.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("tenant={}", percent_encode_query(t)));
        }
        if let Some(l) = limit {
            params.push(format!("limit={}", l));
        }
        let path = if params.is_empty() {
            "/api/receipts".to_string()
        } else {
            format!("/api/receipts?{}", params.join("&"))
        };
        self.get_json(&path)
    }

    pub fn npm_view(&self, package: &str) -> Result<ConfigValue, String> {
        let res: types::NpmViewResponse =
            self.post_json("/api/npm/view", &json!({ "package": package }))?;
        if (res.success) {
            res.data
                .ok_or_else(|| "Daemon returned success but no data".to_string())
        } else {
            Err(res
                .error
                .unwrap_or_else(|| "Unknown registry error".to_string()))
        }
    }

    pub fn clear_certificate(&self, name: &str) -> Result<(), String> {
        let res: ConfigValue =
            self.post_json("/api/certificates/clear", &json!({ "name": name }))?;
        check_success_json(&res, "Unknown error")
    }

    pub fn fetch_instance_logs(
        &self,
        id: &str,
        limit: usize,
        replica: Option<usize>,
    ) -> Result<Vec<String>, String> {
        self.fetch_instance_logs_with_source(id, limit, replica, "instance")
    }

    pub fn fetch_instance_logs_with_source(
        &self,
        id: &str,
        limit: usize,
        replica: Option<usize>,
        source: &str,
    ) -> Result<Vec<String>, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut payload = json!({
            "id": real_id,
            "limit": limit,
            "source": source
        });
        if let Some(rep) = replica {
            payload["replica"] = rep.to_json();
        }
        let res: ConfigValue = self.post_json("/api/instance/logs", &payload)?;
        check_success_json(&res, "Unknown error")?;
        Ok(res
            .get("logs")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|v| v.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default())
    }

    #[allow(dead_code)]
    pub fn subscribe_events(
        &self,
        tx: std::sync::mpsc::Sender<crate::terminal::TaskResult>,
    ) -> std::thread::JoinHandle<()> {
        self.subscribe_events_with_stop(
            tx,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
    }

    pub fn subscribe_events_with_stop(
        &self,
        tx: std::sync::mpsc::Sender<crate::terminal::TaskResult>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        let client = self.clone();
        std::thread::spawn(move || {
            let mut backoff = Duration::from_millis(100);
            loop {
                if stop.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let mut channel_closed = false;
                let res = client.stream_sse("/api/events", |data| {
                    if stop.load(std::sync::atomic::Ordering::Acquire) {
                        channel_closed = true;
                        return false;
                    }
                    let json_str = data.trim();
                    if (!json_str.is_empty())
                        && let Ok(event) = json::from_str::<types::DaemonEvent>(json_str)
                        && tx
                            .send(crate::terminal::TaskResult::DaemonEvent(event))
                            .is_err()
                    {
                        channel_closed = true;
                        return false;
                    }
                    true
                });
                if channel_closed || stop.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                if res.is_ok() {
                    backoff = Duration::from_millis(100);
                }
                let mut remaining = backoff;
                let step = Duration::from_millis(50);
                while !remaining.is_zero() {
                    if stop.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    let sleep_for = remaining.min(step);
                    std::thread::sleep(sleep_for);
                    remaining = remaining.saturating_sub(sleep_for);
                }
                backoff = std::cmp::min(backoff * 2, Duration::from_secs(2));
            }
        })
    }

    pub fn create_backup(
        &self,
        id: &str,
        passphrase: Option<&str>,
    ) -> Result<(String, bool), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut payload = json!({ "id": real_id });
        if let Some(pass) = passphrase {
            payload["passphrase"] = pass.to_json();
        }
        let res: ConfigValue = self.post_json("/api/instance/backup", &payload)?;
        check_success_json(&res, "Backup failed")?;
        let path = res
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let secrets_omitted = res
            .get("secretsOmitted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok((path, secrets_omitted))
    }

    pub fn restore_backup(
        &self,
        backup_path: &str,
        passphrase: Option<&str>,
    ) -> Result<String, String> {
        let mut payload = json!({ "backupPath": backup_path });
        if let Some(pass) = passphrase {
            payload["passphrase"] = pass.to_json();
        }
        let res: ConfigValue = self.post_json("/api/instance/restore", &payload)?;
        check_success_json(&res, "Restore failed")?;
        Ok(res
            .get("instanceId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string())
    }

    pub fn list_backups(&self) -> Result<Vec<aether_common::system::BackupArchiveInfo>, String> {
        let res: ConfigValue = self.get_json("/api/backups")?;
        check_success_json(&res, "Failed to list backups")?;
        let backups_val = res.get("backups").cloned().unwrap_or_else(|| json!([]));
        Vec::<aether_common::system::BackupArchiveInfo>::from_json(&backups_val)
            .map_err(|e| e.to_string())
    }

    pub fn prune_system(
        &self,
        options: &aether_common::system::PruneOptions,
    ) -> Result<aether_common::system::PruneResult, String> {
        self.post_json("/api/system/prune", options)
    }

    pub fn list_instances(&self) -> Result<Vec<types::InstanceInfo>, String> {
        let state = self
            .fetch_state("instances", "", 0, "", 0)
            .map_err(|e| format!("Failed to connect to Aether daemon: {}", e))?;
        Ok(state.instances)
    }

    pub fn start_instance_by_id(&self, id: &str) -> Result<(), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: ConfigValue = self.post_json("/api/instance/start", &json!({ "id": real_id }))?;
        check_success_json(&res, "Failed to start instance")
    }

    pub fn stop_instance_by_id(&self, id: &str) -> Result<(), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: ConfigValue = self.post_json(
            "/api/instance/stop",
            &json!({ "id": real_id, "instanceId": real_id, "pid": 0 }),
        )?;
        check_success_json(&res, "Failed to stop instance")
    }

    pub fn restart_instance(&self, id: &str, mode: Option<&str>) -> Result<(), String> {
        self.restart_instance_with_progress(id, mode, |_| {})
    }

    pub fn restart_instance_with_progress<F>(
        &self,
        id: &str,
        mode: Option<&str>,
        on_progress: F,
    ) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut body = json!({ "id": real_id });
        if let Some(m) = mode {
            body["mode"] = m.to_json();
        }
        self.post_ndjson_progress(
            "/api/instance/restart?stream=true",
            &body,
            "Restart failed",
            "Restart failed",
            on_progress,
        )
    }

    pub fn enable_instance(&self, id: &str) -> Result<(), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: ConfigValue = self.post_json("/api/instance/enable", &json!({ "id": real_id }))?;
        check_success_json(&res, "Failed to enable instance")
    }

    pub fn disable_instance(&self, id: &str) -> Result<(), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: ConfigValue =
            self.post_json("/api/instance/disable", &json!({ "id": real_id }))?;
        check_success_json(&res, "Failed to disable instance")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn scale_instance_with_progress<F>(
        &self,
        id: &str,
        count: u32,
        mode: Option<&str>,
        port_step: Option<u16>,
        hash: Option<&str>,
        strategy: Option<&str>,
        max_surge: Option<u32>,
        on_progress: F,
    ) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut body = json!({
            "id": real_id,
            "count": count
        });
        if let Some(m) = mode {
            body["mode"] = m.to_json();
        }
        if let Some(step) = port_step {
            body["portStep"] = step.to_json();
        }
        if let Some(h) = hash {
            body["hash"] = h.to_json();
        }
        if let Some(s) = strategy {
            body["strategy"] = s.to_json();
        }
        if let Some(ms) = max_surge {
            body["maxSurge"] = ms.to_json();
        }
        self.post_ndjson_progress(
            "/api/instance/scale?stream=true",
            &body,
            "Scale failed",
            "Scale failed",
            on_progress,
        )
    }

    pub fn stream_instance_logs_filtered(
        &self,
        id: &str,
        use_color: bool,
        replica: Option<usize>,
        grep: Option<&str>,
    ) -> Result<(), String> {
        self.stream_instance_logs_with_source(id, use_color, replica, grep, "instance")
    }

    pub fn stream_instance_logs_with_source(
        &self,
        id: &str,
        use_color: bool,
        replica: Option<usize>,
        grep: Option<&str>,
        source: &str,
    ) -> Result<(), String> {
        self.stream_instance_logs_with_options(id, use_color, replica, grep, 0, 0, source)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stream_instance_logs_with_options(
        &self,
        id: &str,
        use_color: bool,
        replica: Option<usize>,
        search: Option<&str>,
        before: usize,
        after: usize,
        source: &str,
    ) -> Result<(), String> {
        use std::collections::VecDeque;

        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut path = format!("/api/instance/{}/logs/stream", real_id);
        let mut qparts = Vec::new();
        if let Some(rep) = replica {
            qparts.push(format!("replica={}", rep));
        }
        if !source.is_empty() && source != "instance" {
            qparts.push(format!("source={}", source));
        }
        if !qparts.is_empty() {
            path.push('?');
            path.push_str(&qparts.join("&"));
        }
        let matcher = search
            .filter(|g| !g.is_empty())
            .map(webergency_stack_core::cli::tui::RegexMatcher::new);
        let mut before_buf: VecDeque<String> = VecDeque::with_capacity(before);
        let mut after_remaining: usize = 0;
        let mut emitted_any = false;
        let mut saw_gap = false;

        self.stream_sse(&path, |data| {
            let data_str = data.trim();
            let raw_text = if let Ok(val) = json::from_str::<ConfigValue>(data_str) {
                val.get("line")
                    .and_then(|l| l.as_str())
                    .map(|s| s.to_string())
            } else if (!data_str.is_empty()) {
                Some(data_str.to_string())
            } else {
                None
            };

            if let Some(text) = raw_text {
                if let Some(ref m) = matcher {
                    let is_match = m.is_match(&webergency_stack_core::cli::tui::strip_ansi(&text));
                    if is_match {
                        if emitted_any && saw_gap && (before > 0 || after > 0) {
                            if use_color {
                                println!("\x1b[90m--\x1b[0m");
                            } else {
                                println!("--");
                            }
                        }
                        while let Some(ctx_line) = before_buf.pop_front() {
                            println!(
                                "{}",
                                aether_common::system::utils::format_log_line(&ctx_line, use_color)
                            );
                        }
                        println!(
                            "{}",
                            aether_common::system::utils::format_log_line(&text, use_color)
                        );
                        after_remaining = after;
                        emitted_any = true;
                        saw_gap = false;
                    } else if after_remaining > 0 {
                        println!(
                            "{}",
                            aether_common::system::utils::format_log_line(&text, use_color)
                        );
                        after_remaining -= 1;
                    } else {
                        if emitted_any {
                            saw_gap = true;
                        }
                        if before > 0 {
                            if before_buf.len() >= before {
                                before_buf.pop_front();
                            }
                            before_buf.push_back(text);
                        }
                    }
                    return true;
                }
                println!(
                    "{}",
                    aether_common::system::utils::format_log_line(&text, use_color)
                );
            }
            true
        })
        .map_err(|e| format!("Failed to connect to log stream: {}", e))
    }

    pub fn get_instance_allowlist(&self, id: &str) -> Result<AllowlistInfo, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let res: AllowlistInfo = self.get_json(&format!("/api/instance/{}/allowlist", real_id))?;
        if (res.success) {
            Ok(res)
        } else {
            Err(res
                .error
                .unwrap_or_else(|| "Failed to fetch allowlist".to_string()))
        }
    }

    pub fn update_instance_allowlist(
        &self,
        id: &str,
        allow: Option<Vec<String>>,
        disallow: Option<Vec<String>>,
    ) -> Result<AllowlistInfo, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let payload = json!({
            "id": real_id,
            "allow": allow,
            "disallow": disallow,
        });
        let res: AllowlistInfo = self.post_json("/api/instance/allowlist", &payload)?;
        if (res.success) {
            Ok(res)
        } else {
            Err(res
                .error
                .unwrap_or_else(|| "Failed to update allowlist".to_string()))
        }
    }

    pub fn fetch_instance_egress_logs(
        &self,
        id: &str,
        limit: usize,
        filter: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut path = format!(
            "/api/instance/{}/egress?limit={}",
            percent_encode_query(&real_id),
            limit
        );
        if let Some(f) = filter {
            path.push_str(&format!("&filter={}", percent_encode_query(f)));
        }
        let res: ConfigValue = self.get_json(&path)?;
        check_success_json(&res, "Unknown error")?;
        Ok(res
            .get("lines")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|v| v.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default())
    }

    pub fn stream_instance_egress_logs(
        &self,
        id: &str,
        use_color: bool,
        filter: Option<&str>,
    ) -> Result<(), String> {
        let real_id = self
            .resolve_instance_id(id)
            .unwrap_or_else(|_| id.to_string());
        let mut path = format!(
            "/api/instance/{}/egress/stream",
            percent_encode_query(&real_id)
        );
        if let Some(f) = filter {
            path.push_str(&format!("?filter={}", percent_encode_query(f)));
        }
        self.stream_sse(&path, |data| {
            let data_str = data.trim();
            if let Ok(val) = json::from_str::<ConfigValue>(data_str) {
                if let Some(text) = val.get("line").and_then(|l| l.as_str()) {
                    println!(
                        "{}",
                        aether_common::system::utils::format_egress_line(text, use_color)
                    );
                }
            } else if (!data_str.is_empty()) {
                println!(
                    "{}",
                    aether_common::system::utils::format_egress_line(data_str, use_color)
                );
            }
            true
        })
        .map_err(|e| format!("Failed to connect to egress stream: {}", e))
    }
}

#[derive(Debug, Clone)]
pub struct AllowlistInfo {
    pub success: bool,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub error: Option<String>,
}

impl ToJson for AllowlistInfo {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        map.insert("allowedDomains".to_string(), self.allowed_domains.to_json());
        map.insert("allowedIPs".to_string(), self.allowed_ips.to_json());
        if let Some(v) = &self.error {
            map.insert("error".to_string(), v.to_json());
        }
        ConfigValue::Object(map)
    }
}

impl FromJson for AllowlistInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(AllowlistInfo {
            success: val.get_or_default("success"),
            allowed_domains: val
                .get_flexible("allowedDomains")
                .or_else(|| val.get_flexible("allowed_domains"))
                .and_then(|v| Vec::<String>::from_json(v).ok())
                .unwrap_or_default(),
            allowed_ips: val
                .get_flexible("allowedIPs")
                .or_else(|| val.get_flexible("allowed_ips"))
                .and_then(|v| Vec::<String>::from_json(v).ok())
                .unwrap_or_default(),
            error: val.get_as_opt("error")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use webergency_stack_core::net::TcpListener;
    use webergency_stack_core::net::http::web::{
        HeaderMap, IntoResponse, Json, KeepAlive, Request, Response, Router, Sse, StatusCode,
        WebServerConfig, header, routing, serve_tls_with_shutdown, serve_with_shutdown,
    };
    use webergency_stack_core::net::tls::{TlsAcceptor, TlsServerConfig};
    use webergency_stack_core::rt::sync::{CancellationToken, mpsc};
    use webergency_stack_core::security::crypto::p384::P384Keypair;
    use webergency_stack_core::security::crypto::x509::{
        RootCertStore, generate_ca_signed_p384_cert,
    };

    #[test]
    fn machine_token_wins_over_session() {
        let header = credential_header(&Some("machine".into()), &Some("session".into()));
        assert_eq!(header.as_deref(), Some("Bearer machine"));
    }

    #[test]
    fn named_user_sends_session_and_anonymous_sends_nothing() {
        let header = credential_header(&None, &Some("session".into()));
        assert_eq!(header.as_deref(), Some("Bearer session"));
        assert!(credential_header(&None, &None).is_none());
    }

    #[test]
    fn session_cookie_is_parsed() {
        let id =
            session_from_set_cookie("aether_session=abc123; HttpOnly; SameSite=Strict; Path=/");
        assert_eq!(id.as_deref(), Some("abc123"));
        let tls_id = session_from_set_cookie(
            "aether_session=tls456; HttpOnly; SameSite=Strict; Path=/; Secure",
        );
        assert_eq!(tls_id.as_deref(), Some("tls456"));
        assert!(session_from_set_cookie("other=abc").is_none());
    }

    #[test]
    fn start_instance_payload_omits_image_and_command_overrides() {
        let payload = build_start_instance_payload("inst-1", None);
        assert_eq!(payload["id"].as_str(), Some("inst-1"));
        assert!(payload.get("image").is_none());
        assert!(payload.get("command").is_none());
    }

    #[test]
    fn cert_check_failure_extracts_camel_case_and_snake_case() {
        let camel_payload = json!({
            "success": false,
            "certCheckFailed": true,
            "missingDomains": ["app.local", "api.local"]
        });
        assert_eq!(
            parse_cert_check_failure(&camel_payload),
            Some(vec!["app.local".to_string(), "api.local".to_string()])
        );

        let snake_payload = json!({
            "success": false,
            "cert_check_failed": true,
            "missing_domains": ["legacy.local"]
        });
        assert_eq!(
            parse_cert_check_failure(&snake_payload),
            Some(vec!["legacy.local".to_string()])
        );

        let ok_payload = json!({
            "success": true
        });
        assert_eq!(parse_cert_check_failure(&ok_payload), None);
    }

    #[test]
    fn daemon_client_bearer_and_token_file_crud_sse_and_ndjson_progress() {
        let temp_dir = std::env::temp_dir().join(format!(
            "aether-cli-client-test-{}-{}",
            std::process::id(),
            aether_common::system::unix_now()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let token_file = temp_dir.join("auth.token");
        std::fs::write(&token_file, "  file-bearer-token-777 \n").unwrap();

        let saved_cfg = Arc::new(Mutex::new("runtime: podman\n".to_string()));
        let saved_cfg_get = saved_cfg.clone();
        let saved_cfg_post = saved_cfg.clone();

        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let cancel_sse = cancel.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", addr.port());

        let srv_thread = std::thread::spawn(move || {
            let rt = webergency_stack_core::rt::Runtime::new().unwrap();
            rt.block_on(async move {
                let check_bearer = |headers: &HeaderMap| -> bool {
                    matches!(
                        headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok()),
                        Some("Bearer explicit-bearer-123" | "Bearer file-bearer-token-777")
                    )
                };

                let router = Router::<()>::new()
                    .route(
                        "/api/state",
                        routing::get(move |headers: HeaderMap| async move {
                            if (!check_bearer(&headers)) {
                                return Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .body(r#"{"error":"Unauthorized"}"#)
                                    .unwrap();
                            }
                            Json(json!({
                                "hostname": "node-1",
                                "osName": "Linux",
                                "osVersion": "6.8",
                                "instances": [
                                    {
                                        "id": "pod-alpha",
                                        "name": "alpha",
                                        "status": "running"
                                    }
                                ]
                            }))
                            .into_response()
                        }),
                    )
                    .route(
                        "/api/config/daemon/raw",
                        routing::get(move |headers: HeaderMap| {
                            let cfg = saved_cfg_get.clone();
                            async move {
                                if (!check_bearer(&headers)) {
                                    return Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(r#"{"error":"Unauthorized"}"#)
                                        .unwrap();
                                }
                                let content = cfg.lock().unwrap().clone();
                                Json(json!({ "success": true, "content": content })).into_response()
                            }
                        })
                        .post(
                            move |headers: HeaderMap, Json(body): Json<ConfigValue>| {
                                let cfg = saved_cfg_post.clone();
                                async move {
                                    if (!check_bearer(&headers)) {
                                        return Response::builder()
                                            .status(StatusCode::UNAUTHORIZED)
                                            .body(r#"{"error":"Unauthorized"}"#)
                                            .unwrap();
                                    }
                                    *cfg.lock().unwrap() =
                                        body["content"].as_str().unwrap_or("").to_string();
                                    Json(json!({ "success": true })).into_response()
                                }
                            },
                        ),
                    )
                    .route(
                        "/api/events",
                        routing::get(move |headers: HeaderMap| {
                            let tok = cancel_sse.clone();
                            async move {
                                if (!check_bearer(&headers)) {
                                    return Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(r#"{"error":"Unauthorized"}"#)
                                        .unwrap();
                                }
                                let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
                                let tok_for_task = tok.clone();
                                webergency_stack_core::rt::task::spawn(async move {
                                    let ev1 = types::DaemonEvent::Connected {
                                        version: "0.2.0".to_string(),
                                        timestamp: 1,
                                    };
                                    let _ = tx
                                        .send(
                                            format!(
                                                "data: {}\n\n",
                                                json::to_string(&ev1.to_json())
                                            )
                                            .into_bytes(),
                                        )
                                        .await;
                                    webergency_stack_core::rt::time::sleep(Duration::from_millis(
                                        60,
                                    ))
                                    .await;
                                    let ev2 = types::DaemonEvent::InstanceStatusChanged {
                                        id: "pod-alpha".to_string(),
                                        status: "running".to_string(),
                                        pid: Some(4242),
                                        started_at: None,
                                        uptime: Some(10),
                                    };
                                    while (!tok_for_task.is_cancelled()) {
                                        if (tx
                                            .send(
                                                format!(
                                                    "data: {}\n\n",
                                                    json::to_string(&ev2.to_json())
                                                )
                                                .into_bytes(),
                                            )
                                            .await
                                            .is_err())
                                        {
                                            break;
                                        }
                                        webergency_stack_core::rt::time::sleep(
                                            Duration::from_millis(25),
                                        )
                                        .await;
                                    }
                                });
                                Sse::new(Response::sse(rx))
                                    .keep_alive(
                                        KeepAlive::new().interval(Duration::from_millis(25)),
                                    )
                                    .with_cancel_token(tok)
                                    .into_response()
                            }
                        }),
                    )
                    .route(
                        "/api/instance/restart",
                        routing::post(move |req: Request| async move {
                            if (!check_bearer(req.headers())) {
                                return Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .body(r#"{"error":"Unauthorized"}"#)
                                    .unwrap();
                            }
                            assert_eq!(req.uri().query(), Some("stream=true"));
                            let (tx, rx) = mpsc::channel::<Vec<u8>>(8);
                            webergency_stack_core::rt::task::spawn(async move {
                                for frame in [
                                    r#"{"message":"Stopping pod-alpha..."}"#,
                                    r#"{"message":"Starting pod-alpha..."}"#,
                                    r#"{"success":true,"message":"Restart complete"}"#,
                                ] {
                                    let _ = tx.send(format!("{}\n", frame).into_bytes()).await;
                                }
                            });
                            Response::ndjson(rx)
                        }),
                    )
                    .route(
                        "/api/instance/update",
                        routing::post(move |req: Request| async move {
                            if (!check_bearer(req.headers())) {
                                return Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .body(r#"{"error":"Unauthorized"}"#)
                                    .unwrap();
                            }
                            assert_eq!(req.uri().query(), Some("stream=true"));
                            let (tx, rx) = mpsc::channel::<Vec<u8>>(8);
                            webergency_stack_core::rt::task::spawn(async move {
                                for frame in [
                                    r#"{"message":"Downloading bundle 1.2.0"}"#,
                                    r#"{"message":"Applying containers"}"#,
                                    r#"{"success":true,"message":"Updated to 1.2.0"}"#,
                                ] {
                                    let _ = tx.send(format!("{}\n", frame).into_bytes()).await;
                                }
                            });
                            Response::ndjson(rx)
                        }),
                    );

                serve_with_shutdown(listener, router, WebServerConfig::default(), cancel_srv)
                    .await
                    .unwrap();
            });
        });

        // 1. Explicit Bearer token client: CRUD + NDJSON progress streaming
        let bearer_client =
            DaemonClient::with_base_url_and_token(&base_url, Some("explicit-bearer-123".into()));
        let instances = bearer_client.list_instances().unwrap();
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0].id, "pod-alpha");

        assert_eq!(
            bearer_client.fetch_daemon_config_raw().unwrap(),
            "runtime: podman\n"
        );
        assert!(
            bearer_client
                .save_daemon_config_raw("runtime: docker\n")
                .unwrap()
        );

        let mut restart_msgs = Vec::new();
        bearer_client
            .restart_instance_with_progress("alpha", Some("rolling"), |m| {
                restart_msgs.push(m.to_string());
            })
            .unwrap();
        assert_eq!(
            restart_msgs,
            vec![
                "Stopping pod-alpha...",
                "Starting pod-alpha...",
                "Restart complete"
            ]
        );

        // 2. auth.token file client: config read + NDJSON update progress + SSE streaming with heartbeats
        let file_client = DaemonClient::with_base_url_and_token_file(&base_url, &token_file);
        assert_eq!(file_client.token(), Some("file-bearer-token-777"));
        assert_eq!(
            file_client.fetch_daemon_config_raw().unwrap(),
            "runtime: docker\n"
        );

        let mut update_msgs = Vec::new();
        file_client
            .update_instance_reconciled_with_progress("pod-alpha", "1.2.0", None, None, |m| {
                update_msgs.push(m.to_string());
            })
            .unwrap();
        assert_eq!(
            update_msgs,
            vec![
                "Downloading bundle 1.2.0",
                "Applying containers",
                "Updated to 1.2.0"
            ]
        );

        let (ev_tx, ev_rx) = std::sync::mpsc::channel();
        let sub_handle = file_client.subscribe_events(ev_tx);
        let first = ev_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let second = ev_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        drop(ev_rx);
        sub_handle.join().unwrap();
        assert!(matches!(
            first,
            crate::terminal::TaskResult::DaemonEvent(types::DaemonEvent::Connected { .. })
        ));
        assert!(matches!(
            second,
            crate::terminal::TaskResult::DaemonEvent(
                types::DaemonEvent::InstanceStatusChanged { ref id, .. }
            ) if id == "pod-alpha"
        ));

        cancel.cancel();
        srv_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn daemon_client_session_sign_in_csrf_and_self_signed_tls() {
        let kp = P384Keypair::from_secret_bytes(&[0x61u8; 48]).unwrap();
        let (cert_der, cert_pem) = generate_ca_signed_p384_cert(
            "localhost",
            &["localhost", "127.0.0.1"],
            true,
            "localhost",
            &kp,
            &kp,
        );
        let srv_tls = TlsServerConfig::new(vec![cert_der], kp)
            .with_alpn_protocols(vec![b"http/1.1".to_vec()]);
        let acceptor = TlsAcceptor::new(srv_tls);

        let mut roots = RootCertStore::new();
        roots.add_pem_bundle(&cert_pem).unwrap();
        let cli_tls =
            TlsClientConfig::with_root_store(roots).with_alpn_protocols(vec![b"http/1.1".to_vec()]);

        let users = Arc::new(Mutex::new(Vec::<ConfigValue>::new()));
        let users_post = users.clone();
        let users_get = users.clone();

        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_origin = format!("https://127.0.0.1:{}", addr.port());
        let expected_origin_login = expected_origin.clone();
        let expected_origin_mutate = expected_origin.clone();

        let srv_thread = std::thread::spawn(move || {
            let rt = webergency_stack_core::rt::Runtime::new().unwrap();
            rt.block_on( async move {
                let router = Router::<()>::new()
                    .route(
                        "/api/session/sign-in",
                        routing::post(
                            move |headers: HeaderMap, Json( body ): Json<ConfigValue>| {
                                let exp_origin = expected_origin_login.clone();
                                async move {
                                    let origin = headers
                                        .get( header::ORIGIN )
                                        .and_then( |v| v.to_str().ok() )
                                        .unwrap_or( "" );
                                    if( origin != exp_origin )
                                    {
                                        return Response::builder()
                                            .status( StatusCode::FORBIDDEN )
                                            .body( r#"{"error":"CSRF Origin mismatch"}"# )
                                            .unwrap();
                                    }
                                    let user = body
                                        .get( "username" )
                                        .or_else( || body.get( "name" ) )
                                        .and_then( |v| v.as_str() )
                                        .unwrap_or( "" );
                                    let pass =
                                        body.get( "password" ).and_then( |v| v.as_str() ).unwrap_or( "" );
                                    if( user != "alice" || pass != "s3cret-pass" )
                                    {
                                        return Response::builder()
                                            .status( StatusCode::UNAUTHORIZED )
                                            .body( r#"{"error":"Invalid credentials"}"# )
                                            .unwrap();
                                    }
                                    Response::builder()
                                        .status( StatusCode::OK )
                                        .header(
                                            header::SET_COOKIE,
                                            "aether_session=sess-cookie-99; HttpOnly; SameSite=Strict; Path=/; Secure",
                                        )
                                        .body( r#"{"success":true}"# )
                                        .unwrap()
                                }
                            },
                        ),
                    )
                    .route(
                        "/api/users",
                        routing::get( move |headers: HeaderMap| {
                            let list = users_get.clone();
                            async move {
                                let cookie = headers
                                    .get( header::COOKIE )
                                    .and_then( |v| v.to_str().ok() )
                                    .unwrap_or( "" );
                                if( !cookie.contains( "aether_session=sess-cookie-99" ) )
                                {
                                    return Response::builder()
                                        .status( StatusCode::UNAUTHORIZED )
                                        .body( r#"{"error":"Missing session cookie"}"# )
                                        .unwrap();
                                }
                                let items = list.lock().unwrap().clone();
                                Json( json!({ "users": items }) ).into_response()
                            }
                        } )
                        .post( move |headers: HeaderMap, Json( body ): Json<ConfigValue>| {
                            let list = users_post.clone();
                            let exp_origin = expected_origin_mutate.clone();
                            async move {
                                let cookie = headers
                                    .get( header::COOKIE )
                                    .and_then( |v| v.to_str().ok() )
                                    .unwrap_or( "" );
                                let origin = headers
                                    .get( header::ORIGIN )
                                    .and_then( |v| v.to_str().ok() )
                                    .unwrap_or( "" );
                                if( !cookie.contains( "aether_session=sess-cookie-99" ) )
                                {
                                    return Response::builder()
                                        .status( StatusCode::UNAUTHORIZED )
                                        .body( r#"{"error":"Missing session cookie"}"# )
                                        .unwrap();
                                }
                                if( origin != exp_origin )
                                {
                                    return Response::builder()
                                        .status( StatusCode::FORBIDDEN )
                                        .body( r#"{"error":"Forbidden: missing CSRF Origin"}"# )
                                        .unwrap();
                                }
                                list.lock().unwrap().push( json!({
                                    "name": body["name"],
                                    "role": body["role"],
                                }) );
                                Json( json!({ "success": true }) ).into_response()
                            }
                        } ),
                    );

                serve_tls_with_shutdown(
                    listener,
                    acceptor,
                    router,
                    WebServerConfig::default(),
                    cancel_srv,
                )
                .await
                .unwrap();
            } );
        });

        // 1. Verified custom CA TLS + session sign-in + CSRF-protected mutation
        let mut client =
            DaemonClient::with_base_url_and_token(&expected_origin, None).with_tls_config(cli_tls);
        client.sign_in("alice", "s3cret-pass").unwrap();
        assert_eq!(client.session(), Some("sess-cookie-99"));

        client
            .create_user_scoped("bob", "hunter2", "pod_operator", Some("acme"), None)
            .unwrap();
        let listed = client.list_users(None).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"].as_str(), Some("bob"));

        // 2. Self-signed insecure TLS opt-in (`with_insecure_tls(true)`)
        let mut insecure_client =
            DaemonClient::with_base_url_and_token(&expected_origin, None).with_insecure_tls(true);
        insecure_client.sign_in("alice", "s3cret-pass").unwrap();
        assert_eq!(insecure_client.list_users(None).unwrap().len(), 1);

        cancel.cancel();
        srv_thread.join().unwrap();
    }

    #[test]
    fn runtime_install_timeout_check_success_and_query_encoding() {
        assert_eq!(RUNTIME_INSTALL_TIMEOUT, Duration::from_secs(300));

        let seen_uris: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_srv = seen_uris.clone();
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();

        let srv = std::thread::spawn(move || {
            let rt = webergency_stack_core::rt::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                addr_tx.send(addr).unwrap();

                let router = Router::new()
                    .route(
                        "/api/users/remove",
                        routing::post(|| async {
                            Json(json!({ "success": false, "error": "user protected" }))
                        }),
                    )
                    .route(
                        "/api/apikeys/revoke",
                        routing::post(|| async {
                            Json(json!({ "success": false, "error": "key not found" }))
                        }),
                    )
                    .route(
                        "/api/users",
                        routing::get({
                            let seen = seen_srv.clone();
                            move |req: Request| {
                                let seen = seen.clone();
                                async move {
                                    seen.lock().unwrap().push(req.uri().to_string());
                                    Json(json!({ "users": [] }))
                                }
                            }
                        }),
                    )
                    .route(
                        "/api/apikeys",
                        routing::get({
                            let seen = seen_srv.clone();
                            move |req: Request| {
                                let seen = seen.clone();
                                async move {
                                    seen.lock().unwrap().push(req.uri().to_string());
                                    Json(json!({ "keys": [] }))
                                }
                            }
                        }),
                    )
                    .route(
                        "/api/state",
                        routing::get({
                            let seen = seen_srv.clone();
                            move |req: Request| {
                                let seen = seen.clone();
                                async move {
                                    seen.lock().unwrap().push(req.uri().to_string());
                                    Json(json!({ "instances": [] }))
                                }
                            }
                        }),
                    )
                    .route(
                        "/api/instance/:id/egress",
                        routing::get({
                            let seen = seen_srv.clone();
                            move |req: Request| {
                                let seen = seen.clone();
                                async move {
                                    seen.lock().unwrap().push(req.uri().to_string());
                                    Json(json!({ "success": true, "lines": [] }))
                                }
                            }
                        }),
                    );

                serve_with_shutdown(listener, router, WebServerConfig::default(), cancel_srv)
                    .await
                    .unwrap();
            });
        });

        let addr = addr_rx.recv().unwrap();
        let client = DaemonClient::with_base_url_and_token(&format!("http://{}", addr), None);

        let rm_err = client.remove_user("admin").unwrap_err();
        assert_eq!(rm_err, "user protected");

        let rev_err = client.revoke_api_key("ak_missing").unwrap_err();
        assert_eq!(rev_err, "key not found");

        let _ = client.list_users(Some("acme&admin=1")).unwrap();
        let _ = client.list_api_keys(Some("a b/c")).unwrap();
        let _ = client
            .fetch_instance_egress_logs("inst-1", 10, Some("a&b=c"))
            .unwrap();
        let _ = client.fetch_state("instances", "id&1", 0, "svc/2", 20);

        let uris = seen_uris.lock().unwrap().clone();
        assert!(uris.iter().any(|u| u == "/api/users?tenant=acme%26admin%3D1"));
        assert!(uris.iter().any(|u| u == "/api/apikeys?tenant=a%20b%2Fc"));
        assert!(
            uris.iter()
                .any(|u| u == "/api/instance/inst-1/egress?limit=10&filter=a%26b%3Dc")
        );
        assert!(
            uris.iter()
                .any(|u| u.contains("selectedInstance=id%261") && u.contains("selectedService=svc%2F2"))
        );

        cancel.cancel();
        srv.join().unwrap();
    }
}
