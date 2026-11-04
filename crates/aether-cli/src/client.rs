#![allow(unused_parens)]

use crate::types;
use webergency_stack_core::http::{HttpClient, ClientResponse};
use webergency_stack_core::config::{json, ConfigValue, FromJson, ToJson};
use webergency_stack_core::json;

#[derive(Clone)]
pub struct DaemonClient
{
    base_url: String,
    token: Option<String>,
    session: Option<String>,
}

pub fn credential_header( token: &Option<String>, session: &Option<String> ) -> Option<String>
{
    token.as_ref().or( session.as_ref() ).map( |value| format!( "Bearer {value}" ) )
}

pub fn session_from_set_cookie( header: &str ) -> Option<String>
{
    let pair = header.split( ';' ).next()?.trim();
    let ( name, value ) = pair.split_once( '=' )?;
    if( name == "aether_session" && !value.is_empty() )
    {
        Some( value.to_string() )
    }
    else
    {
        None
    }
}

pub fn build_start_instance_payload(
    id: &str,
    approve_certs: Option<std::collections::HashMap<String, bool>>,
) -> ConfigValue
{
    json!({
        "id": id,
        "approveCerts": approve_certs,
    })
}

#[cfg(test)]
pub fn parse_cert_check_failure( json: &ConfigValue ) -> Option<Vec<String>>
{
    let cert_check_failed = json
        .get( "certCheckFailed" )
        .or_else( || json.get( "cert_check_failed" ) )
        .and_then( |v| v.as_bool() )
        .unwrap_or( false );

    if( !cert_check_failed )
    {
        return None;
    }

    let arr = json
        .get( "missingDomains" )
        .or_else( || json.get( "missing_domains" ) )
        .and_then( |v| v.as_array() )?;

    let domains: Vec<String> = arr
        .iter()
        .filter_map( |v| v.as_str().map( |s| s.to_string() ) )
        .collect();

    Some( domains )
}

fn extract_response_error( resp: &ClientResponse ) -> String
{
    if let Ok( val ) = json::from_slice::<ConfigValue>( &resp.body )
    {
        if let Some( err ) = val.get( "error" ).and_then( |e| e.as_str() )
        {
            return err.to_string();
        }
    }
    format!( "HTTP error {}", resp.status_code )
}

impl DaemonClient
{
    pub fn new() -> Self
    {
        Self::with_token( None )
    }

    pub fn with_token( token: Option<String> ) -> Self
    {
        let mut client = Self {
            base_url: "http://127.0.0.1:8585".to_string(),
            token: token.or_else( aether_common::system::get_api_token ),
            session: None,
        };
        client.sign_in_from_env();
        client
    }

    fn execute(
        &self,
        method: &str,
        path_or_url: &str,
        body: Option<Vec<u8>>,
        timeout: Option<std::time::Duration>,
    ) -> Result<ClientResponse, String>
    {
        let url = if( path_or_url.starts_with( "http://" ) || path_or_url.starts_with( "https://" ) )
        {
            path_or_url.to_string()
        }
        else
        {
            format!( "{}{}", self.base_url, path_or_url )
        };

        let mut client = HttpClient::new();
        if let Some( t ) = timeout
        {
            client = client.timeout( t );
        }
        if let Some( ref header ) = credential_header( &self.token, &self.session )
        {
            client = client.header( "Authorization", header );
        }
        if( body.is_some() )
        {
            client = client.header( "Content-Type", "application/json" );
        }
        client.request( method, &url, body.as_deref().unwrap_or( &[] ) )
            .map_err( |e| format!( "HTTP Request failed: {}", e ) )
    }

    fn http_get( &self, path_or_url: &str ) -> Result<ClientResponse, String>
    {
        self.execute( "GET", path_or_url, None, None )
    }

    fn http_post_json( &self, path_or_url: &str, payload: &ConfigValue ) -> Result<ClientResponse, String>
    {
        let body = json::to_vec( payload );
        self.execute( "POST", path_or_url, Some( body ), None )
    }

    #[allow(dead_code)]
    fn http_post_json_timeout(
        &self,
        path_or_url: &str,
        payload: &ConfigValue,
        timeout: std::time::Duration,
    ) -> Result<ClientResponse, String>
    {
        let body = json::to_vec( payload );
        self.execute( "POST", path_or_url, Some( body ), Some( timeout ) )
    }

    fn open_sse_stream(
        &self,
        path_and_query: &str,
    ) -> Result<std::io::BufReader<std::net::TcpStream>, String>
    {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpStream;

        let host = self.base_url
            .strip_prefix( "http://" )
            .unwrap_or( &self.base_url );
        let host = host.strip_prefix( "https://" ).unwrap_or( host );

        let mut stream = TcpStream::connect( host )
            .map_err( |e| format!( "Failed to connect to {}: {}", host, e ) )?;

        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nConnection: close\r\n",
            path_and_query, host
        );
        if let Some( ref header ) = credential_header( &self.token, &self.session )
        {
            req.push_str( &format!( "Authorization: {}\r\n", header ) );
        }
        req.push_str( "\r\n" );

        stream.write_all( req.as_bytes() )
            .map_err( |e| format!( "Failed to write request: {}", e ) )?;

        let mut reader = BufReader::new( stream );

        // Verify status code line (must be 200)
        let mut status_line = String::new();
        reader.read_line( &mut status_line )
            .map_err( |e| format!( "Failed to read response status: {}", e ) )?;
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        if( parts.len() < 2 || parts[1] != "200" )
        {
            return Err( format!( "Server returned error: {}", status_line.trim() ) );
        }

        // Consume headers until empty line
        loop
        {
            let mut header_line = String::new();
            if( reader.read_line( &mut header_line ).map_err( |e| e.to_string() )? == 0 )
            {
                break;
            }
            if( header_line.trim().is_empty() )
            {
                break;
            }
        }

        Ok( reader )
    }

    fn execute_post_stream<F>(
        &self,
        path_and_query: &str,
        payload: &ConfigValue,
        timeout: std::time::Duration,
        mut on_line: F,
    ) -> Result<(), String>
    where
        F: FnMut( &str ),
    {
        use std::io::{BufRead, Read, Write};
        use std::net::TcpStream;

        let host = self.base_url
            .strip_prefix( "http://" )
            .unwrap_or( &self.base_url );
        let host = host.strip_prefix( "https://" ).unwrap_or( host );

        let body = json::to_vec( payload );

        let stream = TcpStream::connect( host )
            .map_err( |e| format!( "Failed to connect to {}: {}", host, e ) )?;
        stream.set_read_timeout( Some( timeout ) ).ok();
        stream.set_write_timeout( Some( timeout ) ).ok();

        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            path_and_query, host, body.len()
        );
        if let Some( ref header ) = credential_header( &self.token, &self.session )
        {
            req.push_str( &format!( "Authorization: {}\r\n", header ) );
        }
        req.push_str( "\r\n" );

        let mut writer = stream.try_clone().map_err( |e| e.to_string() )?;
        writer.write_all( req.as_bytes() )
            .map_err( |e| format!( "Failed to write request: {}", e ) )?;
        writer.write_all( &body )
            .map_err( |e| format!( "Failed to write body: {}", e ) )?;

        let mut reader = std::io::BufReader::new( stream );

        // Read status line
        let mut status_line = String::new();
        reader.read_line( &mut status_line )
            .map_err( |e| format!( "Failed to read response status: {}", e ) )?;
        let status_code: u16 = status_line
            .split_whitespace()
            .nth( 1 )
            .and_then( |s| s.parse().ok() )
            .unwrap_or( 500 );

        // Read headers to determine chunked encoding
        let mut is_chunked = false;
        loop
        {
            let mut header_line = String::new();
            if( reader.read_line( &mut header_line ).map_err( |e| e.to_string() )? == 0 )
            {
                break;
            }
            let trimmed = header_line.trim();
            if( trimmed.is_empty() )
            {
                break;
            }
            if( trimmed.to_ascii_lowercase().starts_with( "transfer-encoding:" ) && trimmed.to_ascii_lowercase().contains( "chunked" ) )
            {
                is_chunked = true;
            }
        }

        if( status_code >= 400 )
        {
            let mut err_body = String::new();
            reader.read_to_string( &mut err_body ).ok();
            if let Ok( v ) = json::from_str::<ConfigValue>( &err_body )
            {
                if let Some( err ) = v.get( "error" ).and_then( |e| e.as_str() )
                {
                    return Err( err.to_string() );
                }
            }
            return Err( format!( "HTTP error {}", status_code ) );
        }

        if( is_chunked )
        {
            loop
            {
                let mut size_line = String::new();
                if( reader.read_line( &mut size_line ).map_err( |e| e.to_string() )? == 0 )
                {
                    break;
                }
                let trimmed_size = size_line.trim();
                if( trimmed_size.is_empty() )
                {
                    continue;
                }
                let chunk_size = usize::from_str_radix( trimmed_size, 16 )
                    .map_err( |e| format!( "Invalid chunk size {}: {}", trimmed_size, e ) )?;
                if( chunk_size == 0 )
                {
                    break;
                }

                let mut chunk_buf = vec![0u8; chunk_size];
                reader.read_exact( &mut chunk_buf )
                    .map_err( |e| format!( "Failed to read chunk of size {}: {}", chunk_size, e ) )?;

                // Read trailing \r\n after chunk
                let mut crlf = [0u8; 2];
                reader.read_exact( &mut crlf ).ok();

                let chunk_str = String::from_utf8_lossy( &chunk_buf );
                for line in chunk_str.lines()
                {
                    let trimmed = line.trim();
                    if( !trimmed.is_empty() )
                    {
                        on_line( trimmed );
                    }
                }
            }
        }
        else
        {
            for line_res in reader.lines()
            {
                match line_res
                {
                    Ok( line ) => {
                        let trimmed = line.trim();
                        if( !trimmed.is_empty() )
                        {
                            on_line( trimmed );
                        }
                    }
                    Err( _ ) => break,
                }
            }
        }

        Ok( () )
    }

    fn sign_in_from_env( &mut self )
    {
        if( self.token.is_some() )
        {
            return;
        }

        let user = std::env::var( "AETHER_USERNAME" ).ok();
        let pass = std::env::var( "AETHER_PASSWORD" ).ok();
        if let ( Some( u ), Some( p ) ) = ( user, pass )
        {
            let _ = self.sign_in( &u, &p );
        }
    }

    pub fn sign_in( &mut self, name: &str, password: &str ) -> Result<(), String>
    {
        let url = format!( "{}/api/session/sign-in", self.base_url );
        let payload = json!({ "name": name, "password": password });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let cookie = resp.header( "set-cookie" ).unwrap_or( "" );
        self.session = session_from_set_cookie( cookie );
        if( self.session.is_none() )
        {
            return Err( "sign-in did not return a session".to_string() );
        }
        Ok( () )
    }

    pub fn create_user( &self, name: &str, password: &str, role: &str ) -> Result<(), String>
    {
        let url = format!( "{}/api/users", self.base_url );
        let payload = json!({ "name": name, "password": password, "role": role });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( () )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "create user failed" ).to_string() )
        }
    }

    pub fn fetch_daemon_config_raw( &self ) -> Result<String, String>
    {
        let url = format!( "{}/api/config/daemon/raw", self.base_url );
        let resp = self.http_get( &url )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( json["content"].as_str().unwrap_or( "" ).to_string() )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Unknown error" ).to_string() )
        }
    }

    pub fn save_daemon_config_raw( &self, text: &str ) -> Result<bool, String>
    {
        let url = format!( "{}/api/config/daemon/raw", self.base_url );
        let payload = json!({ "content": text });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( true )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Unknown error" ).to_string() )
        }
    }

    pub fn fetch_instance_config_raw( &self, id: &str ) -> Result<String, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/config/instance/{}/raw", self.base_url, real_id );
        let resp = self.http_get( &url )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( json["content"].as_str().unwrap_or( "" ).to_string() )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Unknown error" ).to_string() )
        }
    }

    pub fn save_instance_config_raw( &self, id: &str, text: &str ) -> Result<bool, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/config/instance/{}/raw", self.base_url, real_id );
        let payload = json!({ "content": text });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( true )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Unknown error" ).to_string() )
        }
    }

    pub fn fetch_instance_env_raw( &self, id: &str ) -> Result<String, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/config/instance/{}/env", self.base_url, real_id );
        let resp = self.http_get( &url )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( json["content"].as_str().unwrap_or( "" ).to_string() )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Unknown error" ).to_string() )
        }
    }

    pub fn fetch_instance_env_example_raw( &self, id: &str ) -> Result<String, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/config/instance/{}/env-example", self.base_url, real_id );
        let resp = self.http_get( &url )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( json["content"].as_str().unwrap_or( "" ).to_string() )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Unknown error" ).to_string() )
        }
    }

    pub fn save_instance_env_raw( &self, id: &str, text: &str ) -> Result<bool, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/config/instance/{}/env", self.base_url, real_id );
        let payload = json!({ "content": text });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( true )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Unknown error" ).to_string() )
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
        let url = format!(
            "{}/api/state?viewMode={}&selectedInstance={}&selectedPid={}&selectedService={}&logLinesCount={}",
            self.base_url,
            view_mode,
            selected_instance,
            selected_pid,
            selected_service,
            log_lines_count
        );
        let resp = self.http_get( &url ).map_err( |e| Box::<dyn std::error::Error>::from( e ) )?;
        if( !resp.is_success() )
        {
            return Err( Box::<dyn std::error::Error>::from( extract_response_error( &resp ) ) );
        }
        let state: types::StateResponse = json::from_slice( &resp.body )
            .map_err( |e| Box::<dyn std::error::Error>::from( e ) )?;
        Ok( state )
    }

    pub fn send_command( &self, endpoint: &str, body: ConfigValue ) -> bool
    {
        let url = format!( "{}{}", self.base_url, endpoint );
        if let Ok( resp ) = self.http_post_json( &url, &body )
        {
            if let Ok( json ) = json::from_slice::<ConfigValue>( &resp.body )
            {
                return json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
            }
        }
        false
    }

    pub fn start_instance(
        &self,
        id: &str,
        approve_certs: Option<std::collections::HashMap<String, bool>>,
    ) -> Result<ConfigValue, String>
    {
        let url = format!( "{}/api/start", self.base_url );
        let payload = build_start_instance_payload( id, approve_certs );
        let resp = self.http_post_json( &url, &payload )?;

        if let Ok( json ) = json::from_slice::<ConfigValue>( &resp.body )
        {
            if( resp.is_success() )
            {
                return Ok( json );
            }

            if( json
                .get( "certCheckFailed" )
                .or_else( || json.get( "cert_check_failed" ) )
                .and_then( |v| v.as_bool() )
                .unwrap_or( false ) )
            {
                return Ok( json );
            }

            let err = json
                .get( "error" )
                .and_then( |v| v.as_str() )
                .unwrap_or( "Start failed" )
                .to_string();
            return Err( err );
        }

        if( !resp.is_success() )
        {
            return Err( format!( "HTTP error {}", resp.status_code ) );
        }

        Err( "Failed to parse daemon response".to_string() )
    }

    pub fn create_instance( &self, package: &str, id: &str, version: Option<&str>, start: bool ) -> Result<String, String>
    {
        let url = format!( "{}/api/instance/create", self.base_url );
        let payload = json!({
            "package": package,
            "id": id,
            "version": version,
            "start": start
        });
        let resp = self.http_post_json( &url, &payload )?;
        if let Ok( json ) = json::from_slice::<ConfigValue>( &resp.body )
        {
            let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
            if( success )
            {
                let returned_id = json.get( "id" )
                    .and_then( |v| v.as_str() )
                    .unwrap_or( "" )
                    .to_string();
                Ok( returned_id )
            }
            else
            {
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

    pub fn resolve_instance_id( &self, name_or_id: &str ) -> Result<String, String>
    {
        let instances = self.list_instances()?;
        if let Some( inst ) = instances.iter().find( |i| i.id == name_or_id )
        {
            return Ok( inst.id.clone() );
        }
        if let Some( inst ) = instances.iter().find( |i| i.name.as_deref() == Some( name_or_id ) )
        {
            return Ok( inst.id.clone() );
        }
        Ok( name_or_id.to_string() )
    }

    pub fn resolve_version( &self, id: &str, version: &str ) -> Result<String, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/resolve-version", self.base_url );
        let payload = json!({
            "id": real_id,
            "version": version
        });

        let resp = self.http_post_json( &url, &payload )?;
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            json["version"].as_str().map( |s| s.to_string() ).ok_or_else( || "Missing version in response".to_string() )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Failed to resolve version" ).to_string() )
        }
    }

    pub fn get_migration_preview( &self, id: &str, version: &str ) -> Result<aether_common::system::MigrationPreview, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/update/preview", self.base_url );
        let payload = json!({
            "id": real_id,
            "version": version
        });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        json::from_slice( &resp.body )
            .map_err( |e| format!( "Failed to parse preview response: {}", e ) )
    }

    pub fn update_instance_reconciled(
        &self,
        id: &str,
        version: &str,
        variables: Option<std::collections::HashMap<String, String>>,
        ports: Option<std::collections::HashMap<String, String>>,
    ) -> Result<(), String>
    {
        self.update_instance_reconciled_with_progress( id, version, variables, ports, |_| {} )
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
        F: FnMut( &str ),
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let path = "/api/instance/update?stream=true";
        let mut payload = json!({
            "id": real_id,
            "version": version
        });
        if let Some( vars ) = variables
        {
            payload["variables"] = vars.to_json();
        }
        if let Some( p ) = ports
        {
            payload["ports"] = p.to_json();
        }

        let mut last_error = None;
        let mut succeeded = false;

        self.execute_post_stream( path, &payload, std::time::Duration::from_secs( 300 ), |line| {
            if let Ok( v ) = json::from_str::<ConfigValue>( line )
            {
                if let Some( msg ) = v.get( "message" ).and_then( |m| m.as_str() )
                {
                    on_progress( msg );
                }
                if let Some( success ) = v.get( "success" ).and_then( |s| s.as_bool() )
                {
                    if( success )
                    {
                        succeeded = true;
                    }
                    else
                    {
                        let err = v.get( "error" ).and_then( |e| e.as_str() ).unwrap_or( "Update failed" );
                        last_error = Some( err.to_string() );
                    }
                }
            }
        } )?;

        if( succeeded )
        {
            Ok( () )
        }
        else
        {
            Err( last_error.unwrap_or_else( || "Update stream closed unexpectedly without success confirmation".to_string() ) )
        }
    }

    pub fn update_instance( &self, id: &str, version: &str ) -> Result<(), String>
    {
        let resolved = self.resolve_version( id, version )?;
        self.update_instance_reconciled( id, &resolved, None, None )
    }

    pub fn remove_instance( &self, id: &str ) -> Result<(), String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/remove", self.base_url );
        let payload = json!({
            "id": real_id
        });
        let resp = self.http_post_json( &url, &payload )?;
        if let Ok( json ) = json::from_slice::<ConfigValue>( &resp.body )
        {
            let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
            if( success )
            {
                Ok( () )
            }
            else
            {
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

    pub fn npm_view( &self, package: &str ) -> Result<ConfigValue, String>
    {
        let url = format!( "{}/api/npm/view", self.base_url );
        let payload = json!({
            "package": package
        });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let res: types::NpmViewResponse = json::from_slice( &resp.body )
            .map_err( |e| format!( "Failed to parse registry payload: {}", e ) )?;
        if( res.success )
        {
            if let Some( data ) = res.data
            {
                Ok( data )
            }
            else
            {
                Err( "Daemon returned success but no data".to_string() )
            }
        }
        else
        {
            Err( res.error.unwrap_or_else( || "Unknown registry error".to_string() ) )
        }
    }

    pub fn clear_certificate( &self, name: &str ) -> Result<(), String>
    {
        let url = format!( "{}/api/certificates/clear", self.base_url );
        let payload = json!({
            "name": name
        });
        let resp = self.http_post_json( &url, &payload )?;
        if let Ok( json ) = json::from_slice::<ConfigValue>( &resp.body )
        {
            let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
            if( success )
            {
                Ok( () )
            }
            else
            {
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

    pub fn fetch_instance_logs( &self, id: &str, limit: usize, replica: Option<usize> ) -> Result<Vec<String>, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/logs", self.base_url );
        let mut payload = json!({
            "id": real_id,
            "limit": limit
        });
        if let Some( rep ) = replica
        {
            payload["replica"] = rep.to_json();
        }
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
        if( success )
        {
            if let Some( arr ) = json.get( "logs" ).and_then( |v| v.as_array() )
            {
                let logs = arr.iter().map( |v| v.as_str().unwrap_or( "" ).to_string() ).collect();
                Ok( logs )
            }
            else
            {
                Ok( Vec::new() )
            }
        }
        else
        {
            let err = json.get( "error" ).and_then( |v| v.as_str() ).unwrap_or( "Unknown error" );
            Err( err.to_string() )
        }
    }

    pub fn subscribe_events(
        &self,
        tx: std::sync::mpsc::Sender<crate::terminal::TaskResult>,
    ) -> std::thread::JoinHandle<()>
    {
        let client = self.clone();
        std::thread::spawn( move || {
            let mut backoff = std::time::Duration::from_millis( 100 );
            loop
            {
                match client.open_sse_stream( "/api/events" )
                {
                    Ok( reader ) => {
                        backoff = std::time::Duration::from_millis( 100 );
                        use std::io::BufRead;
                        for line_res in reader.lines()
                        {
                            match line_res
                            {
                                Ok( line ) => {
                                    let trimmed = line.trim();
                                    if let Some( data ) = trimmed.strip_prefix( "data:" )
                                    {
                                        let json_str = data.trim();
                                        if( !json_str.is_empty() )
                                        {
                                            if let Ok( event ) = json::from_str::<types::DaemonEvent>( json_str )
                                             {
                                                if( tx.send( crate::terminal::TaskResult::DaemonEvent( event ) ).is_err() )
                                                {
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                }
                                Err( _ ) => break,
                            }
                        }
                    }
                    Err( _ ) => {}
                }

                std::thread::sleep( backoff );
                backoff = std::cmp::min( backoff * 2, std::time::Duration::from_secs( 2 ) );
            }
        } )
    }

    pub fn create_backup( &self, id: &str, passphrase: Option<&str> ) -> Result<(String, bool), String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/backup", self.base_url );
        let mut payload = json!({
            "id": real_id,
        });
        if let Some( pass ) = passphrase
        {
            payload["passphrase"] = pass.to_json();
        }
        let resp = self.http_post_json( &url, &payload )?;
        if let Ok( json ) = json::from_slice::<ConfigValue>( &resp.body )
        {
            let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
            if( success )
            {
                let path = json.get( "path" ).and_then( |v| v.as_str() ).unwrap_or( "" ).to_string();
                let secrets_omitted = json.get( "secretsOmitted" ).and_then( |v| v.as_bool() ).unwrap_or( false );
                Ok( ( path, secrets_omitted ) )
            }
            else
            {
                let err = json.get( "error" ).and_then( |v| v.as_str() ).unwrap_or( "Backup failed" ).to_string();
                Err( err )
            }
        }
        else
        {
            Err( "Failed to parse response".to_string() )
        }
    }

    pub fn restore_backup( &self, backup_path: &str, passphrase: Option<&str> ) -> Result<String, String>
    {
        let url = format!( "{}/api/instance/restore", self.base_url );
        let mut payload = json!({
            "backupPath": backup_path,
        });
        if let Some( pass ) = passphrase
        {
            payload["passphrase"] = pass.to_json();
        }
        let resp = self.http_post_json( &url, &payload )?;
        if let Ok( json ) = json::from_slice::<ConfigValue>( &resp.body )
        {
            let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
            if( success )
            {
                let inst_id = json.get( "instanceId" ).and_then( |v| v.as_str() ).unwrap_or( "" ).to_string();
                Ok( inst_id )
            }
            else
            {
                let err = json.get( "error" ).and_then( |v| v.as_str() ).unwrap_or( "Restore failed" ).to_string();
                Err( err )
            }
        }
        else
        {
            Err( "Failed to parse response".to_string() )
        }
    }

    pub fn list_backups( &self ) -> Result<Vec<aether_common::system::BackupArchiveInfo>, String>
    {
        let url = format!( "{}/api/backups", self.base_url );
        let resp = self.http_get( &url )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
        if( success )
        {
            let backups_val = json.get( "backups" ).cloned().unwrap_or_else( || json!( [] ) );
            Vec::<aether_common::system::BackupArchiveInfo>::from_json( &backups_val ).map_err( |e| e.to_string() )
        }
        else
        {
            let err = json.get( "error" ).and_then( |v| v.as_str() ).unwrap_or( "Failed to list backups" ).to_string();
            Err( err )
        }
    }

    pub fn prune_system( &self, options: &aether_common::system::PruneOptions ) -> Result<aether_common::system::PruneResult, String>
    {
        let url = format!( "{}/api/system/prune", self.base_url );
        let payload = options.to_json();
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        json::from_slice( &resp.body )
            .map_err( |e| format!( "Failed to parse prune response: {}", e ) )
    }

    pub fn list_instances( &self ) -> Result<Vec<types::InstanceInfo>, String>
    {
        let state = self.fetch_state( "instances", "", 0, "", 0 )
            .map_err( |e| format!( "Failed to connect to Aether daemon: {}", e ) )?;
        Ok( state.instances )
    }

    pub fn start_instance_by_id( &self, id: &str ) -> Result<(), String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/start", self.base_url );
        let payload = json!({ "id": real_id });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( () )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Failed to start instance" ).to_string() )
        }
    }

    pub fn stop_instance_by_id( &self, id: &str ) -> Result<(), String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/stop", self.base_url );
        let payload = json!({ "id": real_id, "instanceId": real_id, "pid": 0 });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( () )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Failed to stop instance" ).to_string() )
        }
    }

    pub fn restart_instance( &self, id: &str, mode: Option<&str> ) -> Result<(), String>
    {
        self.restart_instance_with_progress( id, mode, |_| {} )
    }

    pub fn restart_instance_with_progress<F>( &self, id: &str, mode: Option<&str>, mut on_progress: F ) -> Result<(), String>
    where
        F: FnMut( &str ),
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let path = "/api/instance/restart?stream=true";
        let mut body = json!({ "id": real_id });
        if let Some( m ) = mode
        {
            body["mode"] = m.to_json();
        }

        let mut last_error = None;
        let mut succeeded = false;

        self.execute_post_stream( path, &body, std::time::Duration::from_secs( 300 ), |line| {
            if let Ok( v ) = json::from_str::<ConfigValue>( line )
            {
                if let Some( msg ) = v.get( "message" ).and_then( |m| m.as_str() )
                {
                    on_progress( msg );
                }
                if let Some( success ) = v.get( "success" ).and_then( |s| s.as_bool() )
                {
                    if( success )
                    {
                        succeeded = true;
                    }
                    else
                    {
                        let err = v.get( "error" ).and_then( |e| e.as_str() ).unwrap_or( "Restart failed" );
                        last_error = Some( err.to_string() );
                    }
                }
            }
        } )?;

        if( succeeded )
        {
            Ok( () )
        }
        else
        {
            Err( last_error.unwrap_or_else( || "Restart failed".to_string() ) )
        }
    }

    pub fn enable_instance( &self, id: &str ) -> Result<(), String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/enable", self.base_url );
        let payload = json!({ "id": real_id });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( () )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Failed to enable instance" ).to_string() )
        }
    }

    pub fn disable_instance( &self, id: &str ) -> Result<(), String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/disable", self.base_url );
        let payload = json!({ "id": real_id });
        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json["success"].as_bool().unwrap_or( false ) )
        {
            Ok( () )
        }
        else
        {
            Err( json["error"].as_str().unwrap_or( "Failed to disable instance" ).to_string() )
        }
    }

    #[allow(dead_code)]
    pub fn scale_instance( &self, id: &str, count: u32, mode: Option<&str> ) -> Result<(), String>
    {
        self.scale_instance_with_progress( id, count, mode, |_| {} )
    }

    pub fn scale_instance_with_progress<F>( &self, id: &str, count: u32, mode: Option<&str>, mut on_progress: F ) -> Result<(), String>
    where
        F: FnMut( &str ),
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let path = "/api/instance/scale?stream=true";
        let mut body = json!({
            "id": real_id,
            "count": count
        });
        if let Some( m ) = mode
        {
            body["mode"] = m.to_json();
        }

        let mut last_error = None;
        let mut succeeded = false;

        self.execute_post_stream( path, &body, std::time::Duration::from_secs( 300 ), |line| {
            if let Ok( v ) = json::from_str::<ConfigValue>( line )
            {
                if let Some( msg ) = v.get( "message" ).and_then( |m| m.as_str() )
                {
                    on_progress( msg );
                }
                if let Some( success ) = v.get( "success" ).and_then( |s| s.as_bool() )
                {
                    if( success )
                    {
                        succeeded = true;
                    }
                    else
                    {
                        let err = v.get( "error" ).and_then( |e| e.as_str() ).unwrap_or( "Scale failed" );
                        last_error = Some( err.to_string() );
                    }
                }
            }
        } )?;

        if( succeeded )
        {
            Ok( () )
        }
        else
        {
            Err( last_error.unwrap_or_else( || "Scale failed".to_string() ) )
        }
    }

    pub fn stream_instance_logs( &self, id: &str, use_color: bool, replica: Option<usize> ) -> Result<(), String>
    {
        use std::io::BufRead;
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let mut path = format!( "/api/instance/{}/logs/stream", real_id );
        if let Some( rep ) = replica
        {
            path.push_str( &format!( "?replica={}", rep ) );
        }
        let reader = self.open_sse_stream( &path )
            .map_err( |e| format!( "Failed to connect to log stream: {}", e ) )?;

        for line_res in reader.lines()
        {
            match line_res
            {
                Ok( line ) => {
                    let trimmed = line.trim();
                    if let Some( data ) = trimmed.strip_prefix( "data:" )
                    {
                        let data_str = data.trim();
                        if let Ok( val ) = json::from_str::<ConfigValue>( data_str )
                        {
                            if let Some( text ) = val.get( "line" ).and_then( |l| l.as_str() )
                            {
                                println!( "{}", aether_common::system::utils::format_log_line( text, use_color ) );
                            }
                        }
                        else if( !data_str.is_empty() )
                        {
                            println!( "{}", aether_common::system::utils::format_log_line( data_str, use_color ) );
                        }
                    }
                }
                Err( e ) => {
                    return Err( format!( "Error reading log stream: {}", e ) );
                }
            }
        }
        Ok( () )
    }

    pub fn get_instance_allowlist( &self, id: &str ) -> Result<AllowlistInfo, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/{}/allowlist", self.base_url, real_id );
        let resp = self.http_get( &url )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: AllowlistInfo = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json.success )
        {
            Ok( json )
        }
        else
        {
            Err( json.error.unwrap_or_else( || "Failed to fetch allowlist".to_string() ) )
        }
    }

    pub fn update_instance_allowlist(
        &self,
        id: &str,
        allow: Option<Vec<String>>,
        disallow: Option<Vec<String>>,
    ) -> Result<AllowlistInfo, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let url = format!( "{}/api/instance/allowlist", self.base_url );
        let payload = json!({
            "id": real_id,
            "allow": allow,
            "disallow": disallow,
        });

        let resp = self.http_post_json( &url, &payload )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: AllowlistInfo = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        if( json.success )
        {
            Ok( json )
        }
        else
        {
            Err( json.error.unwrap_or_else( || "Failed to update allowlist".to_string() ) )
        }
    }

    pub fn fetch_instance_egress_logs(
        &self,
        id: &str,
        limit: usize,
        filter: Option<&str>,
    ) -> Result<Vec<String>, String>
    {
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let mut url = format!( "{}/api/instance/{}/egress?limit={}", self.base_url, real_id, limit );
        if let Some( f ) = filter
        {
            url.push_str( &format!( "&filter={}", f ) );
        }
        let resp = self.http_get( &url )?;
        if( !resp.is_success() )
        {
            return Err( extract_response_error( &resp ) );
        }
        let json: ConfigValue = json::from_slice( &resp.body ).map_err( |e| e.to_string() )?;
        let success = json.get( "success" ).and_then( |v| v.as_bool() ).unwrap_or( false );
        if( success )
        {
            if let Some( arr ) = json.get( "lines" ).and_then( |v| v.as_array() )
            {
                let lines = arr.iter().map( |v| v.as_str().unwrap_or( "" ).to_string() ).collect();
                Ok( lines )
            }
            else
            {
                Ok( Vec::new() )
            }
        }
        else
        {
            let err = json.get( "error" ).and_then( |v| v.as_str() ).unwrap_or( "Unknown error" );
            Err( err.to_string() )
        }
    }

    pub fn stream_instance_egress_logs(
        &self,
        id: &str,
        use_color: bool,
        filter: Option<&str>,
    ) -> Result<(), String>
    {
        use std::io::BufRead;
        let real_id = self.resolve_instance_id( id ).unwrap_or_else( |_| id.to_string() );
        let mut path = format!( "/api/instance/{}/egress/stream", real_id );
        if let Some( f ) = filter
        {
            path.push_str( &format!( "?filter={}", f ) );
        }
        let reader = self.open_sse_stream( &path )
            .map_err( |e| format!( "Failed to connect to egress stream: {}", e ) )?;

        for line_res in reader.lines()
        {
            match line_res
            {
                Ok( line ) => {
                    let trimmed = line.trim();
                    if let Some( data ) = trimmed.strip_prefix( "data:" )
                    {
                        let data_str = data.trim();
                        if let Ok( val ) = json::from_str::<ConfigValue>( data_str )
                        {
                            if let Some( text ) = val.get( "line" ).and_then( |l| l.as_str() )
                            {
                                println!( "{}", aether_common::system::utils::format_egress_line( text, use_color ) );
                            }
                        }
                        else if( !data_str.is_empty() )
                        {
                            println!( "{}", aether_common::system::utils::format_egress_line( data_str, use_color ) );
                        }
                    }
                }
                Err( e ) => {
                    return Err( format!( "Error reading egress stream: {}", e ) );
                }
            }
        }
        Ok( () )
    }
}

#[derive(Debug, Clone)]
pub struct AllowlistInfo
{
    pub success: bool,
    pub allowed_domains: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub error: Option<String>,
}

impl ToJson for AllowlistInfo
{
    fn to_json( &self ) -> ConfigValue
    {
        let mut map = std::collections::BTreeMap::new();
        map.insert( "success".to_string(), self.success.to_json() );
        map.insert( "allowedDomains".to_string(), self.allowed_domains.to_json() );
        map.insert( "allowedIPs".to_string(), self.allowed_ips.to_json() );
        if let Some( v ) = &self.error { map.insert( "error".to_string(), v.to_json() ); }
        ConfigValue::Object( map )
    }
}

impl FromJson for AllowlistInfo
{
    fn from_json( val: &ConfigValue ) -> Result<Self, String>
    {
        Ok( AllowlistInfo {
            success: val.get_or_default( "success" ),
            allowed_domains: val.get_flexible( "allowedDomains" ).or_else( || val.get_flexible( "allowed_domains" ) ).and_then( |v| Vec::<String>::from_json( v ).ok() ).unwrap_or_default(),
            allowed_ips: val.get_flexible( "allowedIPs" ).or_else( || val.get_flexible( "allowed_ips" ) ).and_then( |v| Vec::<String>::from_json( v ).ok() ).unwrap_or_default(),
            error: val.get_as_opt( "error" )?,
        } )
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn machine_token_wins_over_session()
    {
        let header = credential_header( &Some( "machine".into() ), &Some( "session".into() ) );
        assert_eq!( header.as_deref(), Some( "Bearer machine" ) );
    }

    #[test]
    fn named_user_sends_session_and_anonymous_sends_nothing()
    {
        let header = credential_header( &None, &Some( "session".into() ) );
        assert_eq!( header.as_deref(), Some( "Bearer session" ) );
        assert!( credential_header( &None, &None ).is_none() );
    }

    #[test]
    fn session_cookie_is_parsed()
    {
        let id = session_from_set_cookie( "aether_session=abc123; HttpOnly; SameSite=Strict; Path=/" );
        assert_eq!( id.as_deref(), Some( "abc123" ) );
        let tls_id = session_from_set_cookie( "aether_session=tls456; HttpOnly; SameSite=Strict; Path=/; Secure" );
        assert_eq!( tls_id.as_deref(), Some( "tls456" ) );
        assert!( session_from_set_cookie( "other=abc" ).is_none() );
    }

    #[test]
    fn start_instance_payload_omits_image_and_command_overrides()
    {
        let payload = build_start_instance_payload( "inst-1", None );
        assert_eq!( payload["id"].as_str(), Some( "inst-1" ) );
        assert!( payload.get( "image" ).is_none() );
        assert!( payload.get( "command" ).is_none() );
    }

    #[test]
    fn cert_check_failure_extracts_camel_case_and_snake_case()
    {
        let camel_payload = json!({
            "success": false,
            "certCheckFailed": true,
            "missingDomains": ["app.local", "api.local"]
        });
        assert_eq!(
            parse_cert_check_failure( &camel_payload ),
            Some( vec!["app.local".to_string(), "api.local".to_string()] )
        );

        let snake_payload = json!({
            "success": false,
            "cert_check_failed": true,
            "missing_domains": ["legacy.local"]
        });
        assert_eq!(
            parse_cert_check_failure( &snake_payload ),
            Some( vec!["legacy.local".to_string()] )
        );

        let ok_payload = json!({
            "success": true
        });
        assert_eq!( parse_cert_check_failure( &ok_payload ), None );
    }
}
