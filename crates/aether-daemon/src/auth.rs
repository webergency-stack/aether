#![allow(unused_parens)]

use std::sync::{Arc, RwLock};
use aether_common::system;
use crate::state::{DaemonState, read_state};
use crate::web::{
    HeaderMap, IntoResponse, Json, Method, Next, Request, Response, State, StatusCode, header,
};

#[derive(Clone, Debug)]
pub enum Caller
{
    Root,
    User( system::UserPrincipal ),
}

impl Caller
{
    pub fn is_readonly( &self ) -> bool
    {
        matches!( self, Caller::User( p ) if !p.may_see_secrets() )
    }

    pub fn tenant_id( &self ) -> &str
    {
        match self
        {
            Caller::Root => "*",
            Caller::User( p ) => &p.tenant_id,
        }
    }

    pub fn is_global_scope( &self ) -> bool
    {
        match self
        {
            Caller::Root => true,
            Caller::User( p ) => p.is_global_scope(),
        }
    }

    pub fn can_access_tenant( &self, tenant_id: &str ) -> bool
    {
        match self
        {
            Caller::Root => true,
            Caller::User( p ) => p.can_access_tenant( tenant_id ),
        }
    }

    pub fn has_capability( &self, cap: system::Capability ) -> bool
    {
        match self
        {
            Caller::Root => true,
            Caller::User( p ) => p.has_capability( cap ),
        }
    }

    pub fn has_capability_for_tenant( &self, cap: system::Capability, tenant_id: &str ) -> bool
    {
        match self
        {
            Caller::Root => true,
            Caller::User( p ) => p.has_capability_for_tenant( cap, tenant_id ),
        }
    }

    pub fn can_manage_identity(
        &self,
        target_tenant: &str,
        target_role: system::Role,
        target_perms: &[system::Capability],
    ) -> bool
    {
        match self
        {
            Caller::Root => true,
            Caller::User( p ) => p.can_manage_identity( target_tenant, target_role.as_str(), target_perms ),
        }
    }
}

impl<S: Sync> crate::web::FromRequest<S> for Caller
{
    async fn from_request( req: &mut Request, _state: &S ) -> Result<Self, Response>
    {
        Ok( req
            .extensions()
            .get::<Caller>()
            .cloned()
            .unwrap_or( Caller::Root ) )
    }
}

pub fn presented_token( req: &Request ) -> Option<String>
{
    req.headers()
        .get( header::AUTHORIZATION )
        .and_then( |h| h.to_str().ok() )
        .map( |h| h.strip_prefix( "Bearer " ).unwrap_or( h ).trim().to_string() )
        .or_else( || {
            req.headers()
                .get( "x-api-token" )
                .and_then( |h| h.to_str().ok() )
                .map( |h| h.trim().to_string() )
        } )
        .filter( |s| !s.is_empty() )
}

pub fn session_cookie( req: &Request ) -> Option<String>
{
    let raw = req.headers().get( header::COOKIE )?.to_str().ok()?;

    for part in raw.split( ';' )
    {
        let mut pair = part.trim().splitn( 2, '=' );

        if( pair.next() == Some( "aether_session" ) )
        {
            return pair
                .next()
                .map( |v| v.trim().to_string() )
                .filter( |v| !v.is_empty() );
        }
    }

    None
}

pub fn verify_origin_matches_host( origin_or_referer: &str, host_header: &str ) -> bool
{
    let host = host_header.trim();

    if( host.is_empty() || host.contains( '/' ) || host.contains( '@' ) || host.chars().any( |c| c.is_whitespace() ) )
    {
        return false;
    }

    let raw = origin_or_referer.trim();
    let after_scheme = if let Some( rest ) = raw.strip_prefix( "https://" )
    {
        rest
    }
    else if let Some( rest ) = raw.strip_prefix( "http://" )
    {
        rest
    }
    else
    {
        return false;
    };

    let authority_end = after_scheme
        .find( ['/', '?', '#'] )
        .unwrap_or( after_scheme.len() );
    let authority = &after_scheme[..authority_end];

    if( authority.is_empty() || authority.contains( '@' ) || authority.chars().any( |c| c.is_whitespace() ) )
    {
        return false;
    }

    authority.eq_ignore_ascii_case( host )
}

pub fn csrf_ok( req: &Request ) -> bool
{
    let host = req
        .headers()
        .get( header::HOST )
        .and_then( |h| h.to_str().ok() )
        .unwrap_or( "" );

    if( host.is_empty() ){ return false; }

    if let Some( origin ) = req
        .headers()
        .get( header::ORIGIN )
        .and_then( |h| h.to_str().ok() )
    {
        return verify_origin_matches_host( origin, host );
    }

    if let Some( referer ) = req
        .headers()
        .get( header::REFERER )
        .and_then( |h| h.to_str().ok() )
    {
        return verify_origin_matches_host( referer, host );
    }

    false
}

pub fn is_tls_request( headers: &HeaderMap ) -> bool
{
    if let Some( proto ) = headers.get( "x-forwarded-proto" ).and_then( |h| h.to_str().ok() )
        &&( proto.trim().eq_ignore_ascii_case( "https" ) ){ return true; }

    if let Some( origin ) = headers.get( header::ORIGIN ).and_then( |h| h.to_str().ok() )
        &&( origin.trim().starts_with( "https://" ) ){ return true; }

    if let Some( referer ) = headers.get( header::REFERER ).and_then( |h| h.to_str().ok() )
        &&( referer.trim().starts_with( "https://" ) ){ return true; }

    false
}

pub fn session_cookie_header( id: &str, clear: bool, secure: bool ) -> String
{
    let secure_attr = if secure { "; Secure" } else { "" };

    if( clear )
    {
        return format!( "aether_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}" );
    }

    format!( "aether_session={id}; HttpOnly; SameSite=Strict; Path=/{secure_attr}" )
}

pub fn extract_client_ip( headers: &HeaderMap ) -> String
{
    if let Some( xff ) = headers.get( "x-forwarded-for" ).and_then( |h| h.to_str().ok() )
        && let Some( first ) = xff.split( ',' ).next()
        {
            let trimmed = first.trim();

            if( trimmed.parse::<std::net::IpAddr>().is_ok() )
            {
                return trimmed.to_string();
            }
        }

    if let Some( real_ip ) = headers.get( "x-real-ip" ).and_then( |h| h.to_str().ok() )
    {
        let trimmed = real_ip.trim();

        if( trimmed.parse::<std::net::IpAddr>().is_ok() )
        {
            return trimmed.to_string();
        }
    }

    "local".to_string()
}

pub fn is_secret_read( path: &str ) -> bool
{
    path.contains( "/env" ) || path.ends_with( "/raw" ) || path.starts_with( "/api/config" )
}

pub fn is_log_or_event_stream( path: &str ) -> bool
{
    path == "/api/events"
        || path == "/api/instance/logs"
        || path.ends_with( "/logs/stream" )
        || path.ends_with( "/egress" )
        || path.ends_with( "/egress/stream" )
        || path.starts_with( "/api/audit/logs" )
}

pub fn is_user_admin( path: &str ) -> bool
{
    path.starts_with( "/api/users" ) || path.starts_with( "/api/apikeys" )
}

fn extract_target_instance_id( path: &str, body: &[u8] ) -> Option<String>
{
    if let Some( rest ) = path.strip_prefix( "/api/config/instance/" )
    {
        let seg = rest.split( '/' ).next().unwrap_or( "" ).trim();
        if !seg.is_empty()
        {
            return Some( seg.to_string() );
        }
    }

    if let Some( rest ) = path.strip_prefix( "/api/instance/" )
    {
        let mut parts = rest.split( '/' );
        if let ( Some( first ), Some( _second ) ) = ( parts.next(), parts.next() )
        {
            let seg = first.trim();
            if !seg.is_empty() && seg != "update"
            {
                return Some( seg.to_string() );
            }
        }
    }

    if path != "/api/instance/create"
        && !is_user_admin( path )
        && !body.is_empty()
        && let Ok( val ) = webergency_stack_core::codec::json::from_slice::<webergency_stack_core::codec::ConfigValue>( body )
        && let Some( id ) = val
            .get_flexible( "instanceId" )
            .or_else( || val.get_flexible( "instance_id" ) )
            .or_else( || val.get_flexible( "id" ) )
            .or_else( || val.get_flexible( "name" ) )
            .and_then( |v| v.as_str() )
    {
        let trimmed = id.trim();
        if !trimmed.is_empty()
        {
            return Some( trimmed.to_string() );
        }
    }

    None
}

pub fn unauthorized() -> Response
{
    (
        StatusCode::UNAUTHORIZED,
        Json( webergency_stack_core::json!( { "success": false, "error": "Unauthorized" } ) ),
    )
        .into_response()
}

pub fn forbidden() -> Response
{
    (
        StatusCode::FORBIDDEN,
        Json( webergency_stack_core::json!( { "success": false, "error": "Forbidden" } ) ),
    )
        .into_response()
}

pub async fn auth_middleware(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    mut req: Request,
    next: Next,
) -> Response
{
    let ( store, machine_token ) = {
        let guard = read_state( &state );
        ( guard.identity.clone(), guard.machine_token.clone() )
    };

    let presented = presented_token( &req );
    let bearer_is_root = presented
        .as_ref()
        .zip( machine_token.as_ref() )
        .map( |( got, expected )| system::constant_time_eq( got, expected ) )
        .unwrap_or( false );

    let ( caller, via_cookie ) = if bearer_is_root
    {
        ( Caller::Root, false )
    }
    else if let Some( token ) = presented.clone()
    {
        match store.validate_session( &token, system::unix_now() )
        {
            Ok( Some( principal ) ) => ( Caller::User( principal ), false ),
            _ => return unauthorized(),
        }
    }
    else if let Some( id ) = session_cookie( &req )
    {
        match store.validate_session( &id, system::unix_now() )
        {
            Ok( Some( principal ) ) => ( Caller::User( principal ), true ),
            _ => return unauthorized(),
        }
    }
    else
    {
        return unauthorized();
    };

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let mutating = method != Method::get() && method != Method::head();

    if( mutating && via_cookie && !csrf_ok( &req ) )
    {
        return forbidden();
    }

    if let Caller::User( ref principal ) = caller
    {
        if path == "/api/session/sign-out"
        {
            req.extensions_mut().insert( caller );
            return next.run( req ).await;
        }

        if path == "/metrics" || path == "/api/metrics"
        {
            if !principal.may_read_metrics()
            {
                return forbidden();
            }
            req.extensions_mut().insert( caller );
            return next.run( req ).await;
        }

        if is_user_admin( &path )
        {
            if !principal.may_manage_users()
            {
                return forbidden();
            }
        }
        else if !mutating
        {
            if ( path == "/api/state" || path == "/api/backups" || path.ends_with( "/allowlist" ) )
                && !principal.may_read_state()
            {
                return forbidden();
            }

            if is_secret_read( &path ) && !principal.may_see_secrets()
            {
                return forbidden();
            }

            if is_log_or_event_stream( &path )
                && !principal.has_capability( system::Capability::LogsRead )
                && !principal.may_see_secrets()
            {
                return forbidden();
            }
        }
        else
        {
            if !principal.may_change_state()
            {
                return forbidden();
            }

            if path == "/api/instance/create"
            {
                if !principal.may_create_pod()
                {
                    return forbidden();
                }

                if !req.body.is_empty()
                    && let Ok( val ) = webergency_stack_core::codec::json::from_slice::<webergency_stack_core::codec::ConfigValue>( &req.body )
                    && let Some( req_tenant ) = val
                        .get_flexible( "tenantId" )
                        .or_else( || val.get_flexible( "tenant_id" ) )
                        .or_else( || val.get_flexible( "tenant" ) )
                        .and_then( |v| v.as_str() )
                {
                    let trimmed = req_tenant.trim();
                    if !trimmed.is_empty() && !principal.can_access_tenant( trimmed )
                    {
                        return forbidden();
                    }
                }
            }
            else if path == "/api/instance/remove"
            {
                if !principal.may_delete_pod()
                {
                    return forbidden();
                }
            }
            else if path == "/api/system/prune"
            {
                if !principal.may_delete_pod() || !principal.is_global_scope()
                {
                    return forbidden();
                }
            }
            else if path == "/api/instance/backup" || path == "/api/instance/restore"
            {
                if !principal.may_manage_backups()
                {
                    return forbidden();
                }
            }
            else if path == "/api/instance/logs"
            {
                if !principal.has_capability( system::Capability::LogsRead ) && !principal.may_see_secrets()
                {
                    return forbidden();
                }
            }
            else if path == "/api/npm/view"
                || path == "/api/instance/resolve-version"
                || path == "/api/instance/update/preview"
            {
                if !principal.may_update_pod() && !principal.may_create_pod()
                {
                    return forbidden();
                }
            }
            else if path == "/api/config"
                || path == "/api/config/daemon/raw"
                || path == "/api/install-container-tool"
                || path == "/api/configure-runtime"
                || path.starts_with( "/api/npm/" )
                || path.starts_with( "/api/service/" )
                || path == "/api/certificates/clear"
            {
                if !principal.has_capability( system::Capability::TenantAdmin )
                {
                    return forbidden();
                }
            }
            else if path.starts_with( "/api/config/instance/" )
            {
                if !principal.may_update_pod() || !principal.may_see_secrets()
                {
                    return forbidden();
                }
            }
            else if !principal.may_update_pod()
            {
                return forbidden();
            }
        }

        if let Some( target_id ) = extract_target_instance_id( &path, &req.body )
        {
            let resolved = system::resolve_instance_id( &target_id ).unwrap_or( target_id );
            let inst_tenant = system::get_instance_tenant( &resolved );
            if !principal.can_access_tenant( &inst_tenant )
            {
                return forbidden();
            }
        }
    }

    req.extensions_mut().insert( caller );
    next.run( req ).await
}
