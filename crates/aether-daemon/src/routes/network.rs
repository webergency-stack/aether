use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;
use aether_common::system;
use webergency_stack_core::config::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::config::json as json_engine;
use webergency_stack_core::json;
use crate::web::{IntoResponse, Json, Path as AxumPath, Query, Response, StatusCode};

#[derive(Debug, Clone)]
pub struct UpdateAllowlistPayload {
    pub id: String,
    pub allow: Option<Vec<String>>,
    pub disallow: Option<Vec<String>>,
}

impl FromJson for UpdateAllowlistPayload {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(UpdateAllowlistPayload {
            id: val.get_as("id")?,
            allow: val.get_as_opt("allow")?,
            disallow: val.get_as_opt("disallow")?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AllowlistResponse {
    pub success: bool,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub error: Option<String>,
}

impl ToJson for AllowlistResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        map.insert("allowedDomains".to_string(), self.allowed_domains.to_json());
        map.insert("allowedIPs".to_string(), self.allowed_ips.to_json());
        if let Some(ref v) = self.error { map.insert("error".to_string(), v.to_json()); }
        ConfigValue::Object(map)
    }
}

pub async fn handle_get_allowlist(
    AxumPath(id): AxumPath<String>,
) -> Response {
    let id = match crate::routes::instances::resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(AllowlistResponse {
                    success: false,
                    allowed_domains: Vec::new(),
                    allowed_ips: Vec::new(),
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let res = tokio::task::spawn_blocking(move || {
        let instances_path = system::get_instances_path();
        let config_path = instances_path.join(&id).join("config.json");

        let mut allowed_domains = Vec::new();
        let mut allowed_ips = Vec::new();

        if config_path.exists() {
            if let Ok(content) = std::fs::read_to_string(&config_path) {
                if let Ok(val) = json_engine::from_str::<ConfigValue>(&content) {
                    if let Some(doms) = val
                        .get("allowedDomains")
                        .or_else(|| val.get("domains"))
                        .and_then(|v| v.as_array())
                    {
                        allowed_domains = doms
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect();
                    }
                    if let Some(ips) = val
                        .get("allowedIPs")
                        .or_else(|| val.get("ips"))
                        .and_then(|v| v.as_array())
                    {
                        allowed_ips = ips
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect();
                    }
                }
            }
        }

        if allowed_domains.is_empty() && allowed_ips.is_empty() {
            let registry = system::load_instance_registry();
            if let Some(entry) = registry.get(&id) {
                if let Some(ref sb) = entry.sandbox {
                    allowed_domains = sb.allowed_domains.clone();
                    allowed_ips = sb.allowed_ips.clone();
                }
            }
        }

        AllowlistResponse {
            success: true,
            allowed_domains,
            allowed_ips,
            error: None,
        }
    })
    .await;

    match res {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AllowlistResponse {
                success: false,
                allowed_domains: Vec::new(),
                allowed_ips: Vec::new(),
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub async fn handle_update_allowlist(
    Json(payload): Json<UpdateAllowlistPayload>,
) -> Response {
    let id = match crate::routes::instances::resolve_valid_instance_id(&payload.id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(AllowlistResponse {
                    success: false,
                    allowed_domains: Vec::new(),
                    allowed_ips: Vec::new(),
                    error: Some(err),
                }),
            )
                .into_response();
        }
    };

    let res = tokio::task::spawn_blocking(move || {
        let instances_path = system::get_instances_path();
        let inst_dir = instances_path.join(&id);
        if !inst_dir.exists() {
            return (
                StatusCode::NOT_FOUND,
                AllowlistResponse {
                    success: false,
                    allowed_domains: Vec::new(),
                    allowed_ips: Vec::new(),
                    error: Some(format!("Instance directory for '{}' not found", id)),
                },
            );
        }

        let config_path = inst_dir.join("config.json");
        let mut config_json: ConfigValue = if config_path.exists() {
            let content = std::fs::read_to_string(&config_path).unwrap_or_else(|_| "{}".to_string());
            json_engine::from_str(&content).unwrap_or_else(|_| json!({}))
        } else {
            json!({})
        };

        let mut current_domains: Vec<String> = config_json
            .get("allowedDomains")
            .or_else(|| config_json.get("domains"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_else(|| {
                let reg = system::load_instance_registry();
                reg.get(&id)
                    .and_then(|e| e.sandbox.as_ref())
                    .map(|s| s.allowed_domains.clone())
                    .unwrap_or_default()
            });

        let mut current_ips: Vec<String> = config_json
            .get("allowedIPs")
            .or_else(|| config_json.get("ips"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_else(|| {
                let reg = system::load_instance_registry();
                reg.get(&id)
                    .and_then(|e| e.sandbox.as_ref())
                    .map(|s| s.allowed_ips.clone())
                    .unwrap_or_default()
            });

        let mut added_ips = Vec::new();
        let mut removed_ips = Vec::new();

        if let Some(items) = payload.allow {
            for item in items {
                let trimmed = item.trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }
                if let Err(err) = system::parse_destination_target(&trimmed) {
                    return (
                        StatusCode::BAD_REQUEST,
                        AllowlistResponse {
                            success: false,
                            allowed_domains: current_domains,
                            allowed_ips: current_ips,
                            error: Some(err),
                        },
                    );
                }
                if system::is_ip_or_cidr_entry(&trimmed) {
                    if !current_ips.contains(&trimmed) {
                        current_ips.push(trimmed.clone());
                        added_ips.push(trimmed);
                    }
                } else {
                    let dom = trimmed.to_lowercase();
                    if !current_domains.iter().any(|d| d.to_lowercase() == dom) {
                        current_domains.push(trimmed);
                    }
                }
            }
        }

        if let Some(items) = payload.disallow {
            for item in items {
                let trimmed = item.trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }
                if system::is_ip_or_cidr_entry(&trimmed) {
                    if current_ips.contains(&trimmed) {
                        current_ips.retain(|x| x != &trimmed);
                        removed_ips.push(trimmed);
                    }
                } else {
                    let dom = trimmed.to_lowercase();
                    current_domains.retain(|d| d.to_lowercase() != dom);
                }
            }
        }

        config_json["allowedDomains"] = current_domains.to_json();
        config_json["allowedIPs"] = current_ips.to_json();
        if let ConfigValue::Object(ref mut obj) = config_json {
            obj.remove("variables");
        }

        let pretty = json_engine::to_string_pretty(&config_json);
        if let Err(e) = std::fs::write(&config_path, &pretty) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                AllowlistResponse {
                    success: false,
                    allowed_domains: current_domains,
                    allowed_ips: current_ips,
                    error: Some(format!("Failed to write config.json: {}", e)),
                },
            );
        }

        let _ = system::resolve_instance_sandbox_config(&id);

        let procs = system::metrics::find_instance_processes_fast();
        let is_running = procs
            .iter()
            .any(|p| system::container::matches_instance_process(&p.command, &id, None));
        if is_running {
            let registry = system::load_instance_registry();
            let mut target_ids = vec![id.clone()];
            if let Some(entry) = registry.get(&id) {
                if let Some(ref sb) = entry.sandbox {
                    if let Some(ref reps) = sb.replica_sandboxes {
                        for rid in reps {
                            if *rid != sb.id {
                                target_ids.push(format!("{}_{}", id, rid));
                            }
                        }
                    }
                }
            }

            for target_id in &target_ids {
                for ip in &added_ips {
                    let _ = system::add_whitelisted_ip_to_nft_set(target_id, ip);
                }
                for ip in &removed_ips {
                    let _ = system::delete_whitelisted_ip_from_nft_set(target_id, ip);
                }
            }
        }

        system::log_audit(
            "INSTANCE_ALLOWLIST_UPDATE",
            "client",
            Some(&id),
            "SUCCESS",
            None,
            Some(json!({
                "allowedDomains": current_domains,
                "allowedIPs": current_ips,
                "addedIPs": added_ips,
                "removedIPs": removed_ips
            })),
        );

        (
            StatusCode::OK,
            AllowlistResponse {
                success: true,
                allowed_domains: current_domains,
                allowed_ips: current_ips,
                error: None,
            },
        )
    })
    .await;

    match res {
        Ok((status, resp)) => (status, Json(resp)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AllowlistResponse {
                success: false,
                allowed_domains: Vec::new(),
                allowed_ips: Vec::new(),
                error: Some(format!("Join error: {}", e)),
            }),
        )
            .into_response(),
    }
}

pub struct EgressQuery
{
    pub limit: Option<usize>,
    pub filter: Option<String>,
}

impl FromJson for EgressQuery
{
    fn from_json( value: &ConfigValue ) -> Result<Self, String>
    {
        Ok( Self {
            limit: value.get_as_opt( "limit" )?,
            filter: value.get_as_opt( "filter" )?,
        } )
    }
}

#[derive(Debug, Clone)]
pub struct EgressResponse {
    pub success: bool,
    pub error: Option<String>,
    pub lines: Option<Vec<String>>,
    pub events: Option<Vec<system::EgressEntry>>,
}

impl ToJson for EgressResponse {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("success".to_string(), self.success.to_json());
        if let Some(ref v) = self.error { map.insert("error".to_string(), v.to_json()); }
        if let Some(ref v) = self.lines { map.insert("lines".to_string(), v.to_json()); }
        if let Some(ref v) = self.events { map.insert("events".to_string(), v.to_json()); }
        ConfigValue::Object(map)
    }
}

#[derive(Debug, Clone, Default)]
pub struct EgressStreamQuery {
    pub filter: Option<String>,
}

impl FromJson for EgressStreamQuery {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(EgressStreamQuery {
            filter: val.get_as_opt("filter")?,
        })
    }
}

fn matches_egress_filter(line: &str, filter: Option<&str>) -> bool {
    match filter {
        None => true,
        Some(f) => {
            let fl = f.to_lowercase();
            if fl.is_empty() || fl == "all" {
                true
            } else if fl == "blocked" {
                line.contains("BLOCKED")
            } else if fl == "allowed" {
                line.contains("ALLOWED")
            } else if fl == "dns" {
                line.contains("[DNS]")
            } else if fl == "ip" {
                line.contains("[IP]")
            } else {
                line.to_lowercase().contains(&fl)
            }
        }
    }
}

fn read_last_egress_lines(
    path: &Path,
    num_lines: usize,
    filter: Option<&str>,
) -> std::io::Result<Vec<String>> {
    let mut file = fs::File::open(path)?;
    let file_size = file.metadata()?.len();
    if file_size == 0 {
        return Ok(Vec::new());
    }

    let mut buffer = Vec::new();
    let mut pos = file_size;
    let chunk_size = 4096;
    let mut current_chunk = vec![0; chunk_size];

    let max_buffer = if filter.is_some() {
        2 * 1024 * 1024
    } else {
        512 * 1024
    };

    loop {
        let read_size = if pos < chunk_size as u64 {
            pos as usize
        } else {
            chunk_size
        };

        pos -= read_size as u64;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut current_chunk[..read_size])?;

        for i in (0..read_size).rev() {
            let b = current_chunk[i];
            buffer.push(b);
        }

        let temp_str = String::from_utf8_lossy(&buffer);
        let mut count = 0;
        for line in temp_str.lines() {
            if matches_egress_filter(line, filter) {
                count += 1;
            }
        }

        if count >= num_lines || pos == 0 || buffer.len() >= max_buffer {
            break;
        }
    }

    buffer.reverse();
    let content = String::from_utf8_lossy(&buffer);
    let mut matching_lines: Vec<String> = content
        .lines()
        .filter(|line| !line.is_empty() && matches_egress_filter(line, filter))
        .map(|s| s.to_string())
        .collect();

    if matching_lines.len() > num_lines {
        matching_lines = matching_lines.split_off(matching_lines.len() - num_lines);
    }

    Ok(matching_lines)
}

pub async fn handle_instance_egress_get(
    AxumPath(id): AxumPath<String>,
    Query(query): Query<EgressQuery>,
) -> Response {
    let resolved_id = match crate::routes::instances::resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(EgressResponse {
                    success: false,
                    error: Some(err),
                    lines: None,
                    events: None,
                }),
            )
                .into_response();
        }
    };

    let limit = query.limit.unwrap_or(50);
    let filter = query.filter.clone();

    let res = tokio::task::spawn_blocking(move || {
        let config = system::load_daemon_config();
        let instances_path = std::path::Path::new(&config.instances_path);
        let log_path = instances_path.join(&resolved_id).join("egress.log");

        if !log_path.exists() {
            return Ok((Vec::new(), Vec::new()));
        }

        match read_last_egress_lines(&log_path, limit, filter.as_deref()) {
            Ok(lines) => {
                let events: Vec<system::EgressEntry> = lines
                    .iter()
                    .filter_map(|l| system::parse_egress_line(l))
                    .collect();
                Ok((lines, events))
            }
            Err(e) => Err(format!("Failed to read egress log: {}", e)),
        }
    })
    .await;

    match res {
        Ok(Ok((lines, events))) => Json(EgressResponse {
            success: true,
            error: None,
            lines: Some(lines),
            events: Some(events),
        })
        .into_response(),
        Ok(Err(e)) => Json(EgressResponse {
            success: false,
            error: Some(e),
            lines: None,
            events: None,
        })
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(EgressResponse {
                success: false,
                error: Some(format!("Join error: {}", e)),
                lines: None,
                events: None,
            }),
        )
            .into_response(),
    }
}

pub async fn handle_instance_egress_stream(
    AxumPath(id): AxumPath<String>,
    Query(query): Query<EgressStreamQuery>,
) -> Response {
    let resolved_id = match crate::routes::instances::resolve_valid_instance_id(&id) {
        Ok(id) => id,
        Err((status, err)) => {
            return (
                status,
                Json(json!({ "success": false, "error": err })),
            )
                .into_response();
        }
    };

    let config = system::load_daemon_config();
    let instances_path = std::path::Path::new(&config.instances_path);
    let log_path = instances_path.join(&resolved_id).join("egress.log");
    create_egress_stream_filtered(log_path, query.filter)
        .await
        .into_response()
}

async fn create_egress_stream_filtered(
    log_path: std::path::PathBuf,
    filter: Option<String>,
) -> Response
{
    use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};

    let ( tx, rx ) = tokio::sync::mpsc::channel::<Vec<u8>>( 64 );

    tokio::spawn( async move {
        let mut last_offset = 0u64;
        let mut current_file: Option<tokio::fs::File> = tokio::fs::File::open( &log_path ).await.ok();

        if let Some( ref mut file ) = current_file
        {
            if let Ok( metadata ) = file.metadata().await
            {
                let file_len = metadata.len();
                let seek_start = if( file_len > 16384 ){ file_len - 16384 } else { 0 };
                let _ = file.seek( SeekFrom::Start( seek_start ) ).await;
                let mut buf = vec![0u8; ( file_len - seek_start ) as usize];

                if( file.read_exact( &mut buf ).await.is_ok() )
                {
                    let content = String::from_utf8_lossy( &buf );

                    for line in content.lines()
                    {
                        if( !matches_egress_filter( line, filter.as_deref() ) )
                        {
                            continue;
                        }

                        let data = json!( { "line": line } ).to_string();

                        if( tx.send( format!( "data: {}\n\n", data ).into_bytes() ).await.is_err() )
                        {
                            return;
                        }
                    }
                }

                last_offset = file_len;
            }
        }

        let mut interval = tokio::time::interval( Duration::from_millis( 250 ) );
        interval.set_missed_tick_behavior( tokio::time::MissedTickBehavior::Skip );
        let mut keepalive_timer = tokio::time::interval( Duration::from_secs( 15 ) );
        keepalive_timer.set_missed_tick_behavior( tokio::time::MissedTickBehavior::Skip );

        loop
        {
            tokio::select! {
                _ = keepalive_timer.tick() => {
                    if( tx.send( b": keepalive\n\n".to_vec() ).await.is_err() )
                    {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if( current_file.is_none() )
                    {
                        current_file = tokio::fs::File::open( &log_path ).await.ok();
                    }

                    if let Some( ref mut file ) = current_file
                    {
                        if let Ok( meta ) = file.metadata().await
                        {
                            let cur_len = meta.len();

                            if( cur_len < last_offset )
                            {
                                last_offset = 0;
                                let _ = file.seek( SeekFrom::Start( 0 ) ).await;
                            }

                            if( cur_len > last_offset )
                            {
                                let _ = file.seek( SeekFrom::Start( last_offset ) ).await;
                                let to_read = std::cmp::min( cur_len - last_offset, 65536 ) as usize;
                                let mut buf = vec![0u8; to_read];

                                if let Ok( read_bytes ) = file.read( &mut buf ).await
                                {
                                    if( read_bytes > 0 )
                                    {
                                        last_offset += read_bytes as u64;
                                        let text = String::from_utf8_lossy( &buf[..read_bytes] );

                                        for line in text.lines()
                                        {
                                            if( !line.is_empty() )
                                            {
                                                if( !matches_egress_filter( line, filter.as_deref() ) )
                                                {
                                                    continue;
                                                }

                                                let data = json!( { "line": line } ).to_string();

                                                if( tx.send( format!( "data: {}\n\n", data ).into_bytes() ).await.is_err() )
                                                {
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        else
                        {
                            current_file = None;
                        }
                    }
                }
            }
        }
    } );

    Response::sse( rx )
}
