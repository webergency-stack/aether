use crate::types;

#[derive(Clone)]
pub struct DaemonClient
{
    base_url: String,
    token: Option<String>,
    session: Option<String>,
}

pub fn credential_header(token: &Option<String>, session: &Option<String>) -> Option<String> {
    token.as_ref().or(session.as_ref()).map(|value| format!("Bearer {value}"))
}

pub fn session_from_set_cookie(header: &str) -> Option<String> {
    let pair = header.split(';').next()?.trim();
    let (name, value) = pair.split_once('=')?;
    if name == "aether_session" && !value.is_empty() {
        Some(value.to_string())
    } else {
        None
    }
}

pub fn build_start_instance_payload(
    id: &str,
    approve_certs: Option<std::collections::HashMap<String, bool>>,
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "approveCerts": approve_certs,
    })
}

#[cfg(test)]
pub fn parse_cert_check_failure(json: &serde_json::Value) -> Option<Vec<String>> {
    let cert_check_failed = json
        .get("certCheckFailed")
        .or_else(|| json.get("cert_check_failed"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !cert_check_failed {
        return None;
    }
    let missing_domains = json
        .get("missingDomains")
        .or_else(|| json.get("missing_domains"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|d| d.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    Some(missing_domains)
}

fn extract_ureq_error(err: ureq::Error) -> String {
    match err {
        ureq::Error::Status(code, resp) => resp
            .into_json::<serde_json::Value>()
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(|e| e.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| format!("HTTP error {}", code)),
        other => format!("HTTP Request failed: {}", other),
    }
}

impl DaemonClient
{
    pub fn new() -> Self
    {
        Self::with_token(None)
    }

    pub fn with_token(token: Option<String>) -> Self
    {
        let mut client = Self {
            base_url: "http://127.0.0.1:8585".to_string(),
            token: token.or_else(aether_common::system::get_api_token),
            session: None,
        };
        client.sign_in_from_env();
        client
    }

    fn apply_auth(&self, req: ureq::Request) -> ureq::Request {
        if let Some(header) = credential_header(&self.token, &self.session) {
            req.set("Authorization", &header)
        } else {
            req
        }
    }

    pub fn get(&self, url: &str) -> ureq::Request {
        self.apply_auth(ureq::get(url))
    }

    pub fn post(&self, url: &str) -> ureq::Request {
        self.apply_auth(ureq::post(url))
    }

    fn sign_in_from_env(&mut self) {
        if self.token.is_some() {
            return;
        }
        let Ok(name) = std::env::var("AETHER_USER") else { return };
        let Ok(password) = std::env::var("AETHER_PASSWORD") else { return };
        let _ = self.sign_in(&name, &password);
    }

    pub fn sign_in(&mut self, name: &str, password: &str) -> Result<(), String> {
        let url = format!("{}/api/session/sign-in", self.base_url);
        let resp = ureq::post(&url)
            .send_json(serde_json::json!({ "name": name, "password": password }))
            .map_err(extract_ureq_error)?;
        let cookie = resp.header("set-cookie").unwrap_or("");
        self.session = session_from_set_cookie(cookie);
        if self.session.is_none() {
            return Err("sign-in did not return a session".to_string());
        }
        Ok(())
    }

    pub fn create_user(&self, name: &str, password: &str, role: &str) -> Result<(), String> {
        let url = format!("{}/api/users", self.base_url);
        let resp = self.post(&url)
            .send_json(serde_json::json!({ "name": name, "password": password, "role": role }))
            .map_err(extract_ureq_error)?;
        let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
        if json["success"].as_bool().unwrap_or(false) {
            Ok(())
        } else {
            Err(json["error"].as_str().unwrap_or("create user failed").to_string())
        }
    }

    pub fn fetch_daemon_config_raw(&self) -> Result<String, String> {
        let url = format!("{}/api/config/daemon/raw", self.base_url);
        match self.get(&url).call() {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(json["content"].as_str().unwrap_or("").to_string())
                } else {
                    Err(json["error"].as_str().unwrap_or("Unknown error").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn save_daemon_config_raw(&self, text: &str) -> Result<bool, String> {
        let url = format!("{}/api/config/daemon/raw", self.base_url);
        match self.post(&url)
            .send_json(serde_json::json!({ "content": text }))
        {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(true)
                } else {
                    Err(json["error"].as_str().unwrap_or("Unknown error").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn fetch_instance_config_raw(&self, id: &str) -> Result<String, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/config/instance/{}/raw", self.base_url, real_id);
        match self.get(&url).call() {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(json["content"].as_str().unwrap_or("").to_string())
                } else {
                    Err(json["error"].as_str().unwrap_or("Unknown error").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn save_instance_config_raw(&self, id: &str, text: &str) -> Result<bool, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/config/instance/{}/raw", self.base_url, real_id);
        match self.post(&url)
            .send_json(serde_json::json!({ "content": text }))
        {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(true)
                } else {
                    Err(json["error"].as_str().unwrap_or("Unknown error").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn fetch_instance_env_raw(&self, id: &str) -> Result<String, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/config/instance/{}/env", self.base_url, real_id);
        match self.get(&url).call() {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(json["content"].as_str().unwrap_or("").to_string())
                } else {
                    Err(json["error"].as_str().unwrap_or("Unknown error").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn fetch_instance_env_example_raw(&self, id: &str) -> Result<String, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/config/instance/{}/env-example", self.base_url, real_id);
        match self.get(&url).call() {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(json["content"].as_str().unwrap_or("").to_string())
                } else {
                    Err(json["error"].as_str().unwrap_or("Unknown error").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn save_instance_env_raw(&self, id: &str, text: &str) -> Result<bool, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/config/instance/{}/env", self.base_url, real_id);
        match self.post(&url)
            .send_json(serde_json::json!({ "content": text }))
        {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(true)
                } else {
                    Err(json["error"].as_str().unwrap_or("Unknown error").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn fetch_state(
        &self,
        view_mode: &str,
        selected_instance: &str,
        selected_pid: u32,
        selected_service: &str,
        log_lines_count: usize,
    ) -> Result<types::StateResponse, Box<dyn std::error::Error>>
    {
        let url = format!( "{}/api/state", self.base_url );
        let resp = self.get( &url )
            .query( "viewMode", view_mode )
            .query( "selectedInstance", selected_instance )
            .query( "selectedPid", &selected_pid.to_string() )
            .query( "selectedService", selected_service )
            .query( "logLinesCount", &log_lines_count.to_string() )
            .call()?
            .into_json()?;
        Ok( resp )
    }

    pub fn send_command( &self, endpoint: &str, body: serde_json::Value ) -> bool
    {
        let url = format!( "{}{}", self.base_url, endpoint );
        match self.post( &url ).send_json( body )
        {
            Ok( resp ) => {
                if let Ok( json ) = resp.into_json::<serde_json::Value>()
                {
                    json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false )
                }
                else
                {
                    false
                }
            }
            Err(_) => false
        }
    }

    pub fn start_instance(
        &self,
        id: &str,
        approve_certs: Option<std::collections::HashMap<String, bool>>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/start", self.base_url);
        let payload = build_start_instance_payload(id, approve_certs);
        match self.post(&url).send_json(payload) {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                Ok(json)
            }
            Err(ureq::Error::Status(code, resp)) => {
                if let Ok(json) = resp.into_json::<serde_json::Value>() {
                    if json
                        .get("certCheckFailed")
                        .or_else(|| json.get("cert_check_failed"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        let _missing_domains = json
                            .get("missingDomains")
                            .or_else(|| json.get("missing_domains"));
                        return Ok(json);
                    }
                    if let Some(err) = json.get("error").and_then(|e| e.as_str()) {
                        return Err(err.to_string());
                    }
                }
                Err(format!("HTTP error {}", code))
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn create_instance( &self, package: &str, id: &str, version: Option<&str>, start: bool ) -> Result<String, String>
    {
        let url = format!( "{}/api/instance/create", self.base_url );
        let payload = serde_json::json!({
            "package": package,
            "id": id,
            "version": version,
            "start": start
        });
        match self.post( &url ).send_json( payload )
        {
            Ok( resp ) => {
                if let Ok( json ) = resp.into_json::<serde_json::Value>()
                {
                    let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
                    if success {
                        let returned_id = json.get( "id" )
                            .and_then( |v| v.as_str() )
                            .unwrap_or( "" )
                            .to_string();
                        Ok( returned_id )
                    } else {
                        let err = json.get( "error" )
                            .and_then( |v| v.as_str() )
                            .unwrap_or( "Unknown daemon error" )
                            .to_string();
                        Err( err )
                    }
                }
                else
                {
                    Err( "Failed to parse daemon response".to_string() )
                }
            }
            Err(e) => Err( extract_ureq_error(e) )
        }
    }

    pub fn resolve_instance_id(&self, name_or_id: &str) -> Result<String, String> {
        let instances = self.list_instances()?;
        if let Some(inst) = instances.iter().find(|i| i.id == name_or_id) {
            return Ok(inst.id.clone());
        }
        if let Some(inst) = instances.iter().find(|i| i.name.as_deref() == Some(name_or_id)) {
            return Ok(inst.id.clone());
        }
        Ok(name_or_id.to_string())
    }

    pub fn resolve_version( &self, id: &str, version: &str ) -> Result<String, String>
    {
        let v_trimmed = version.trim();
        let v_clean = v_trimmed.strip_prefix('v').unwrap_or(v_trimmed);
        if !v_clean.is_empty() && v_clean != "latest" {
            return Ok( v_clean.to_string() );
        }

        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!( "{}/api/instance/resolve-version", self.base_url );
        let payload = serde_json::json!({
            "id": real_id,
            "version": version
        });

        match self.post( &url ).send_json( payload )
        {
            Ok( resp ) => {
                let json: serde_json::Value = resp.into_json().map_err( |e| e.to_string() )?;
                if json["success"].as_bool().unwrap_or(false) {
                    json["version"].as_str().map( |s| s.to_string() ).ok_or_else( || "Missing version in response".to_string() )
                } else {
                    Err( json["error"].as_str().unwrap_or( "Failed to resolve version" ).to_string() )
                }
            }
            Err( e ) => Err( extract_ureq_error(e) )
        }
    }

    pub fn get_migration_preview( &self, id: &str, version: &str ) -> Result<aether_common::system::MigrationPreview, String>
    {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!( "{}/api/instance/update/preview", self.base_url );
        let payload = serde_json::json!({
            "id": real_id,
            "version": version
        });
        match self.post( &url ).send_json( payload )
        {
            Ok( resp ) => {
                resp.into_json::<aether_common::system::MigrationPreview>()
                    .map_err( |e| format!( "Failed to parse preview response: {}", e ) )
            }
            Err( e ) => Err( extract_ureq_error(e) )
        }
    }

    pub fn update_instance_reconciled(
        &self,
        id: &str,
        version: &str,
        variables: Option<std::collections::HashMap<String, String>>,
        ports: Option<std::collections::HashMap<String, String>>,
    ) -> Result<(), String> {
        self.update_instance_reconciled_with_progress(id, version, variables, ports, |_| {})
    }

    pub fn update_instance_reconciled_with_progress<F>(
        &self,
        id: &str,
        version: &str,
        variables: Option<std::collections::HashMap<String, String>>,
        ports: Option<std::collections::HashMap<String, String>>,
        mut on_progress: F,
    ) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/update?stream=true", self.base_url);
        let mut payload = serde_json::json!({
            "id": real_id,
            "version": version
        });
        if let Some(vars) = variables {
            payload["variables"] = serde_json::to_value(vars).unwrap_or(serde_json::Value::Null);
        }
        if let Some(p) = ports {
            payload["ports"] = serde_json::to_value(p).unwrap_or(serde_json::Value::Null);
        }

        let resp = self.post(&url)
            .timeout(std::time::Duration::from_secs(300))
            .send_json(payload)
            .map_err(extract_ureq_error)?;

        use std::io::BufRead;
        let reader = std::io::BufReader::new(resp.into_reader());
        let mut last_error = None;
        let mut succeeded = false;

        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(e) => return Err(format!("Stream read error: {}", e)),
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                    on_progress(msg);
                }
                if let Some(success) = v.get("success").and_then(|s| s.as_bool()) {
                    if success {
                        succeeded = true;
                    } else {
                        let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("Update failed");
                        last_error = Some(err.to_string());
                    }
                }
            }
        }

        if succeeded {
            Ok(())
        } else {
            Err(last_error.unwrap_or_else(|| "Update stream closed unexpectedly without success confirmation".to_string()))
        }
    }

    pub fn update_instance( &self, id: &str, version: &str ) -> Result<(), String>
    {
        let resolved = self.resolve_version( id, version )?;
        self.update_instance_reconciled( id, &resolved, None, None )
    }

    pub fn remove_instance( &self, id: &str ) -> Result<(), String>
    {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!( "{}/api/instance/remove", self.base_url );
        let payload = serde_json::json!({
            "id": real_id
        });
        match self.post( &url ).send_json( payload )
        {
            Ok( resp ) => {
                if let Ok( json ) = resp.into_json::<serde_json::Value>()
                {
                    let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
                    if success {
                        Ok(())
                    } else {
                        let err = json.get( "error" )
                            .and_then( |v| v.as_str() )
                            .unwrap_or( "Unknown daemon error" )
                            .to_string();
                        Err( err )
                    }
                }
                else
                {
                    Err( "Failed to parse daemon response".to_string() )
                }
            }
            Err(e) => Err( extract_ureq_error(e) )
        }
    }

    pub fn npm_view( &self, package: &str ) -> Result<serde_json::Value, String>
    {
        let url = format!( "{}/api/npm/view", self.base_url );
        let payload = serde_json::json!({
            "package": package
        });
        match self.post( &url ).send_json( payload )
        {
            Ok( resp ) => {
                match resp.into_json::<types::NpmViewResponse>()
                {
                    Ok( res ) => {
                        if res.success {
                            if let Some( data ) = res.data {
                                Ok( data )
                            } else {
                                Err( "Daemon returned success but no data".to_string() )
                            }
                        } else {
                            Err( res.error.unwrap_or_else( || "Unknown registry error".to_string() ) )
                        }
                    }
                    Err( e ) => Err( format!( "Failed to parse registry payload: {}", e ) )
                }
            }
            Err( e ) => Err( extract_ureq_error(e) )
        }
    }

    pub fn clear_certificate( &self, name: &str ) -> Result<(), String>
    {
        let url = format!( "{}/api/certificates/clear", self.base_url );
        let payload = serde_json::json!({
            "name": name
        });
        match self.post( &url ).send_json( payload )
        {
            Ok( resp ) => {
                if let Ok( json ) = resp.into_json::<serde_json::Value>()
                {
                    let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
                    if success {
                        Ok(())
                    } else {
                        let err = json.get( "error" )
                            .and_then( |v| v.as_str() )
                            .unwrap_or( "Unknown error" );
                        Err( err.to_string() )
                    }
                }
                else
                {
                    Err( "Failed to parse JSON response".to_string() )
                }
            }
            Err(e) => Err( extract_ureq_error(e) )
        }
    }

    pub fn fetch_instance_logs(&self, id: &str, limit: usize, replica: Option<usize>) -> Result<Vec<String>, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/logs", self.base_url);
        let mut payload = serde_json::json!({
            "id": real_id,
            "limit": limit
        });
        if let Some(rep) = replica {
            payload["replica"] = serde_json::Value::from(rep);
        }
        match self.post(&url).send_json(payload) {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                let success = json.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                if success {
                    if let Some(arr) = json.get("logs").and_then(|v| v.as_array()) {
                        let lines = arr.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect();
                        Ok(lines)
                    } else {
                        Ok(Vec::new())
                    }
                } else {
                    let err = json.get("error").and_then(|v| v.as_str()).unwrap_or("Unknown error");
                    Err(err.to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn subscribe_events(
        &self,
        tx: std::sync::mpsc::Sender<crate::terminal::TaskResult>,
    ) -> std::thread::JoinHandle<()> {
        let base_url = self.base_url.clone();
        let header = credential_header(&self.token, &self.session);
        std::thread::spawn(move || {
            let mut backoff = std::time::Duration::from_millis(100);
            loop {
                let url = format!("{}/api/events", base_url);
                let agent = ureq::AgentBuilder::new()
                    .timeout_connect(std::time::Duration::from_secs(5))
                    .timeout_read(std::time::Duration::from_secs(30))
                    .build();

                let mut req = agent.get(&url);
                if let Some(ref header) = header {
                    req = req.set("Authorization", header);
                }

                match req.call() {
                    Ok(response) => {
                        backoff = std::time::Duration::from_millis(100);
                        let reader = std::io::BufReader::new(response.into_reader());
                        use std::io::BufRead;
                        for line_res in reader.lines() {
                            match line_res {
                                Ok(line) => {
                                    let trimmed = line.trim();
                                    if let Some(data) = trimmed.strip_prefix("data:") {
                                        let json_str = data.trim();
                                        if !json_str.is_empty() {
                                            if let Ok(event) = serde_json::from_str::<types::DaemonEvent>(json_str) {
                                                if tx.send(crate::terminal::TaskResult::DaemonEvent(event)).is_err() {
                                                    return; // Main receiver dropped, exit thread
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(_) => break, // Socket error/timeout, reconnect
                            }
                        }
                    }
                    Err(_) => {
                        // Daemon offline or restarting
                    }
                }

                std::thread::sleep(backoff);
                backoff = std::cmp::min(backoff * 2, std::time::Duration::from_secs(2));
            }
        })
    }

    pub fn create_backup(&self, id: &str, passphrase: Option<&str>) -> Result<(String, bool), String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/backup", self.base_url);
        let mut payload = serde_json::json!({
            "id": real_id,
        });
        if let Some(pass) = passphrase {
            payload["passphrase"] = serde_json::Value::String(pass.to_string());
        }
        match self.post(&url).send_json(payload) {
            Ok(resp) => {
                if let Ok(json) = resp.into_json::<serde_json::Value>() {
                    let success = json.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                    if success {
                        let path = json.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let secrets_omitted = json.get("secretsOmitted").and_then(|v| v.as_bool()).unwrap_or(false);
                        Ok((path, secrets_omitted))
                    } else {
                        let err = json.get("error").and_then(|v| v.as_str()).unwrap_or("Backup failed").to_string();
                        Err(err)
                    }
                } else {
                    Err("Failed to parse response".to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn restore_backup(&self, backup_path: &str, passphrase: Option<&str>) -> Result<String, String> {
        let url = format!("{}/api/instance/restore", self.base_url);
        let mut payload = serde_json::json!({
            "backupPath": backup_path,
        });
        if let Some(pass) = passphrase {
            payload["passphrase"] = serde_json::Value::String(pass.to_string());
        }
        match self.post(&url).send_json(payload) {
            Ok(resp) => {
                if let Ok(json) = resp.into_json::<serde_json::Value>() {
                    let success = json.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                    if success {
                        let inst_id = json.get("instanceId").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        Ok(inst_id)
                    } else {
                        let err = json.get("error").and_then(|v| v.as_str()).unwrap_or("Restore failed").to_string();
                        Err(err)
                    }
                } else {
                    Err("Failed to parse response".to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn list_backups( &self ) -> Result<Vec<aether_common::system::BackupArchiveInfo>, String>
    {
        let url = format!( "{}/api/backups", self.base_url );
        match self.get( &url ).call()
        {
            Ok( resp ) =>
            {
                let json: serde_json::Value = resp.into_json().map_err( |e| e.to_string() )?;
                let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
                if success
                {
                    let backups_val = json.get( "backups" ).cloned().unwrap_or_else( || serde_json::json!( [] ) );
                    serde_json::from_value( backups_val ).map_err( |e| e.to_string() )
                }
                else
                {
                    let err = json.get( "error" ).and_then( |v| v.as_str() ).unwrap_or( "Failed to list backups" ).to_string();
                    Err( err )
                }
            }
            Err( e ) => Err( extract_ureq_error( e ) ),
        }
    }

    pub fn prune_system(&self, options: &aether_common::system::PruneOptions) -> Result<aether_common::system::PruneResult, String> {
        let url = format!("{}/api/system/prune", self.base_url);
        match self.post(&url).send_json(options) {
            Ok(resp) => {
                resp.into_json::<aether_common::system::PruneResult>()
                    .map_err(|e| format!("Failed to parse prune response: {}", e))
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn list_instances(&self) -> Result<Vec<types::InstanceInfo>, String> {
        let state = self.fetch_state("instances", "", 0, "", 0)
            .map_err(|e| format!("Failed to connect to Aether daemon: {}", e))?;
        Ok(state.instances)
    }

    pub fn start_instance_by_id(&self, id: &str) -> Result<(), String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/start", self.base_url);
        match self.post(&url).send_json(serde_json::json!({ "id": real_id })) {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(())
                } else {
                    Err(json["error"].as_str().unwrap_or("Failed to start instance").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn stop_instance_by_id(&self, id: &str) -> Result<(), String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/stop", self.base_url);
        match self.post(&url).send_json(serde_json::json!({ "id": real_id, "instanceId": real_id, "pid": 0 })) {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(())
                } else {
                    Err(json["error"].as_str().unwrap_or("Failed to stop instance").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn restart_instance(&self, id: &str, mode: Option<&str>) -> Result<(), String> {
        self.restart_instance_with_progress(id, mode, |_| {})
    }

    pub fn restart_instance_with_progress<F>(&self, id: &str, mode: Option<&str>, mut on_progress: F) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        use std::io::BufRead;
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/restart?stream=true", self.base_url);
        let mut body = serde_json::json!({ "id": real_id });
        if let Some(m) = mode {
            body["mode"] = serde_json::Value::String(m.to_string());
        }

        let resp = match self.post(&url).timeout(std::time::Duration::from_secs(300)).send_json(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let err_msg = r.into_json::<serde_json::Value>()
                    .ok()
                    .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(|s| s.to_string()))
                    .unwrap_or_else(|| format!("HTTP error {}", code));
                return Err(err_msg);
            }
            Err(e) => return Err(format!("HTTP request failed: {}", e)),
        };

        let content_type = resp.header("content-type").unwrap_or("").to_string();
        if content_type.contains("application/x-ndjson") {
            let reader = std::io::BufReader::new(resp.into_reader());
            let mut last_error = None;
            let mut succeeded = false;

            for line in reader.lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(e) => return Err(format!("Stream read error: {}", e)),
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                        on_progress(msg);
                    }
                    if let Some(success) = v.get("success").and_then(|s| s.as_bool()) {
                        if success {
                            succeeded = true;
                        } else {
                            let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("Restart failed");
                            last_error = Some(err.to_string());
                        }
                    }
                }
            }

            if succeeded {
                Ok(())
            } else {
                Err(last_error.unwrap_or_else(|| "Restart failed".to_string()))
            }
        } else {
            let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
            if json["success"].as_bool().unwrap_or(false) {
                Ok(())
            } else {
                Err(json["error"].as_str().unwrap_or("Failed to restart instance").to_string())
            }
        }
    }

    pub fn enable_instance(&self, id: &str) -> Result<(), String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/enable", self.base_url);
        match self.post(&url).send_json(serde_json::json!({ "id": real_id })) {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(())
                } else {
                    Err(json["error"].as_str().unwrap_or("Failed to enable instance").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn disable_instance(&self, id: &str) -> Result<(), String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/disable", self.base_url);
        match self.post(&url).send_json(serde_json::json!({ "id": real_id })) {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                if json["success"].as_bool().unwrap_or(false) {
                    Ok(())
                } else {
                    Err(json["error"].as_str().unwrap_or("Failed to disable instance").to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    #[allow(dead_code)]
    pub fn scale_instance(&self, id: &str, count: u32, mode: Option<&str>) -> Result<(), String> {
        self.scale_instance_with_progress(id, count, mode, |_| {})
    }

    pub fn scale_instance_with_progress<F>(&self, id: &str, count: u32, mode: Option<&str>, mut on_progress: F) -> Result<(), String>
    where
        F: FnMut(&str),
    {
        use std::io::BufRead;
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/scale?stream=true", self.base_url);
        let mut body = serde_json::json!({
            "id": real_id,
            "count": count
        });
        if let Some(m) = mode {
            body["mode"] = serde_json::Value::String(m.to_string());
        }

        let resp = match self.post(&url).timeout(std::time::Duration::from_secs(300)).send_json(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let err_msg = r.into_json::<serde_json::Value>()
                    .ok()
                    .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(|s| s.to_string()))
                    .unwrap_or_else(|| format!("HTTP error {}", code));
                return Err(err_msg);
            }
            Err(e) => return Err(format!("HTTP request failed: {}", e)),
        };

        let content_type = resp.header("content-type").unwrap_or("").to_string();
        if content_type.contains("application/x-ndjson") {
            let reader = std::io::BufReader::new(resp.into_reader());
            let mut last_error = None;
            let mut succeeded = false;

            for line in reader.lines() {
                let line = match line {
                    Ok(l) => l,
                    Err(e) => return Err(format!("Stream read error: {}", e)),
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                        on_progress(msg);
                    }
                    if let Some(success) = v.get("success").and_then(|s| s.as_bool()) {
                        if success {
                            succeeded = true;
                        } else {
                            let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("Scale failed");
                            last_error = Some(err.to_string());
                        }
                    }
                }
            }

            if succeeded {
                Ok(())
            } else {
                Err(last_error.unwrap_or_else(|| "Scale failed".to_string()))
            }
        } else {
            let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
            if json["success"].as_bool().unwrap_or(false) {
                Ok(())
            } else {
                Err(json["error"].as_str().unwrap_or("Failed to scale instance").to_string())
            }
        }
    }

    pub fn stream_instance_logs(&self, id: &str, use_color: bool, replica: Option<usize>) -> Result<(), String> {
        use std::io::BufRead;
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let mut url = format!("{}/api/instance/{}/logs/stream", self.base_url, real_id);
        if let Some(rep) = replica {
            url.push_str(&format!("?replica={}", rep));
        }
        let resp = self.get(&url).call()
            .map_err(|e| format!("Failed to connect to log stream: {}", e))?;

        let reader = std::io::BufReader::new(resp.into_reader());
        for line_res in reader.lines() {
            match line_res {
                Ok(line) => {
                    let trimmed = line.trim();
                    if let Some(data) = trimmed.strip_prefix("data:") {
                        let data_str = data.trim();
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(data_str) {
                            if let Some(text) = val.get("line").and_then(|l| l.as_str()) {
                                println!("{}", aether_common::system::utils::format_log_line(text, use_color));
                            }
                        } else if !data_str.is_empty() {
                            println!("{}", aether_common::system::utils::format_log_line(data_str, use_color));
                        }
                    }
                }
                Err(e) => {
                    return Err(format!("Error reading log stream: {}", e));
                }
            }
        }
        Ok(())
    }

    pub fn get_instance_allowlist(&self, id: &str) -> Result<AllowlistInfo, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/{}/allowlist", self.base_url, real_id);
        match self.get(&url).call() {
            Ok(resp) => {
                let json: AllowlistInfo = resp.into_json().map_err(|e| e.to_string())?;
                if json.success {
                    Ok(json)
                } else {
                    Err(json.error.unwrap_or_else(|| "Failed to fetch allowlist".to_string()))
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn update_instance_allowlist(
        &self,
        id: &str,
        allow: Option<Vec<String>>,
        disallow: Option<Vec<String>>,
    ) -> Result<AllowlistInfo, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let url = format!("{}/api/instance/allowlist", self.base_url);
        let payload = serde_json::json!({
            "id": real_id,
            "allow": allow,
            "disallow": disallow,
        });

        match self.post(&url).send_json(payload) {
            Ok(resp) => {
                let json: AllowlistInfo = resp.into_json().map_err(|e| e.to_string())?;
                if json.success {
                    Ok(json)
                } else {
                    Err(json.error.unwrap_or_else(|| "Failed to update allowlist".to_string()))
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn fetch_instance_egress_logs(
        &self,
        id: &str,
        limit: usize,
        filter: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let mut url = format!("{}/api/instance/{}/egress?limit={}", self.base_url, real_id, limit);
        if let Some(f) = filter {
            url.push_str(&format!("&filter={}", f));
        }
        match self.get(&url).call() {
            Ok(resp) => {
                let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
                let success = json.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                if success {
                    if let Some(arr) = json.get("lines").and_then(|v| v.as_array()) {
                        let lines = arr.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect();
                        Ok(lines)
                    } else {
                        Ok(Vec::new())
                    }
                } else {
                    let err = json.get("error").and_then(|v| v.as_str()).unwrap_or("Unknown error");
                    Err(err.to_string())
                }
            }
            Err(e) => Err(extract_ureq_error(e)),
        }
    }

    pub fn stream_instance_egress_logs(
        &self,
        id: &str,
        use_color: bool,
        filter: Option<&str>,
    ) -> Result<(), String> {
        use std::io::BufRead;
        let real_id = self.resolve_instance_id(id).unwrap_or_else(|_| id.to_string());
        let mut url = format!("{}/api/instance/{}/egress/stream", self.base_url, real_id);
        if let Some(f) = filter {
            url.push_str(&format!("?filter={}", f));
        }
        let resp = self.get(&url).call()
            .map_err(|e| format!("Failed to connect to egress stream: {}", e))?;

        let reader = std::io::BufReader::new(resp.into_reader());
        for line_res in reader.lines() {
            match line_res {
                Ok(line) => {
                    let trimmed = line.trim();
                    if let Some(data) = trimmed.strip_prefix("data:") {
                        let data_str = data.trim();
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(data_str) {
                            if let Some(text) = val.get("line").and_then(|l| l.as_str()) {
                                println!("{}", aether_common::system::utils::format_egress_line(text, use_color));
                            }
                        } else if !data_str.is_empty() {
                            println!("{}", aether_common::system::utils::format_egress_line(data_str, use_color));
                        }
                    }
                }
                Err(e) => {
                    return Err(format!("Error reading egress stream: {}", e));
                }
            }
        }
        Ok(())
    }
}

#[derive(serde::Deserialize, serde::Serialize, Debug, Clone)]
pub struct AllowlistInfo {
    pub success: bool,
    #[serde(rename = "allowedDomains", default)]
    pub allowed_domains: Vec<String>,
    #[serde(rename = "allowedIPs", default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let id = session_from_set_cookie("aether_session=abc123; HttpOnly; SameSite=Strict; Path=/");
        assert_eq!(id.as_deref(), Some("abc123"));
        let tls_id = session_from_set_cookie("aether_session=tls456; HttpOnly; SameSite=Strict; Path=/; Secure");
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
        let camel_payload = serde_json::json!({
            "success": false,
            "certCheckFailed": true,
            "missingDomains": ["app.local", "api.local"]
        });
        assert_eq!(
            parse_cert_check_failure(&camel_payload),
            Some(vec!["app.local".to_string(), "api.local".to_string()])
        );

        let snake_payload = serde_json::json!({
            "success": false,
            "cert_check_failed": true,
            "missing_domains": ["legacy.local"]
        });
        assert_eq!(
            parse_cert_check_failure(&snake_payload),
            Some(vec!["legacy.local".to_string()])
        );

        let ok_payload = serde_json::json!({
            "success": true
        });
        assert_eq!(parse_cert_check_failure(&ok_payload), None);
    }
}

