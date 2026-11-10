#![allow(unused_parens)]

use std::sync::{Arc, RwLock};
use webergency_stack_core::codec::{ConfigValue, FromJson};
use webergency_stack_core::json;
use webergency_stack_core::rt::task::spawn_blocking;
use aether_common::system;
use crate::auth::{
    Caller, extract_client_ip, forbidden, is_tls_request, presented_token, session_cookie,
    session_cookie_header,
};
use crate::state::{DaemonState, read_state};
use crate::web::{HeaderMap, IntoResponse, Json, Query, Request, Response, State, StatusCode, header};

#[derive(Debug, Clone)]
pub struct SignInBody
{
    pub name: String,
    pub password: String,
}

impl FromJson for SignInBody
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        Ok( SignInBody {
            name: val.get_as( "name" )?,
            password: val.get_as( "password" )?,
        } )
    }
}

pub async fn handle_sign_in(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    headers: HeaderMap,
    Json( body ): Json<SignInBody>,
) -> Response
{
    let ( store, limiter, semaphore ) = {
        let guard = read_state( &state );
        (
            guard.identity.clone(),
            guard.sign_in_limiter.clone(),
            guard.argon2_semaphore.clone(),
        )
    };

    let client_ip = extract_client_ip( &headers );
    let now_secs = system::unix_now();

    if( !limiter.check_allowed( &client_ip, now_secs ) )
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json( json!( {
                "success": false,
                "error": "Too many failed sign-in attempts. Please try again later."
            } ) ),
        )
            .into_response();
    }

    let _permit = match semaphore.acquire().await
    {
        Ok( p ) => p,
        Err( _ ) =>
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json( json!( { "success": false, "error": "Service busy" } ) ),
            )
                .into_response();
        }
    };

    let name = body.name.clone();
    let password = body.password.clone();
    let store_for_task = store.clone();
    let sign_in_res = spawn_blocking( move || {
        store_for_task.sign_in( &name, &password, now_secs )
    } )
    .await;

    match sign_in_res
    {
        Ok( Ok( id ) ) =>
        {
            limiter.clear( &client_ip );
            let ( role, tenant_id, permissions ) = store
                .validate_session( &id, now_secs )
                .ok()
                .flatten()
                .map( |principal| (
                    principal.role.as_str().to_string(),
                    principal.tenant_id,
                    principal
                        .permissions
                        .iter()
                        .map( |c| c.as_str().to_string() )
                        .collect::<Vec<_>>(),
                ) )
                .unwrap_or_else( || ( "readonly".to_string(), "default".to_string(), vec![] ) );
            let secure = is_tls_request( &headers );

            (
                [(
                    header::SET_COOKIE,
                    session_cookie_header( &id, false, secure ),
                )],
                Json( json!( {
                    "success": true,
                    "role": role,
                    "tenantId": tenant_id,
                    "permissions": permissions
                } ) ),
            )
                .into_response()
        }
        _ =>
        {
            limiter.record_failure( &client_ip, now_secs );
            (
                StatusCode::UNAUTHORIZED,
                Json( json!( { "success": false, "error": "invalid credentials" } ) ),
            )
                .into_response()
        }
    }
}

pub async fn handle_sign_out(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    req: Request,
) -> Response
{
    let store = read_state( &state ).identity.clone();
    let secure = is_tls_request( req.headers() );

    if let Some( id ) = session_cookie( &req ).or_else( || presented_token( &req ) )
    {
        let _ = spawn_blocking( move || store.sign_out( &id ) ).await;
    }

    (
        [(
            header::SET_COOKIE,
            session_cookie_header( "", true, secure ),
        )],
        Json( json!( { "success": true } ) ),
    )
        .into_response()
}

fn parse_capabilities_opt( val: &ConfigValue ) -> Option<Vec<system::Capability>>
{
    val.get_flexible( "permissions" )
        .and_then( |v| v.as_array() )
        .map( |arr| {
            arr.iter()
                .filter_map( |item| item.as_str() )
                .filter_map( system::Capability::parse )
                .collect::<Vec<_>>()
        } )
}

#[derive(Debug, Clone)]
pub struct CreateUserBody
{
    pub name: String,
    pub password: String,
    pub role: system::Role,
    pub tenant_id: Option<String>,
    pub permissions: Option<Vec<system::Capability>>,
}

impl FromJson for CreateUserBody
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        let tenant_id = val
            .get_flexible( "tenantId" )
            .or_else( || val.get_flexible( "tenant_id" ) )
            .or_else( || val.get_flexible( "tenant" ) )
            .and_then( |v| v.as_str() )
            .map( |s| s.to_string() );
        Ok( CreateUserBody {
            name: val.get_as( "name" )?,
            password: val.get_as( "password" )?,
            role: val.get_as( "role" )?,
            tenant_id,
            permissions: parse_capabilities_opt( val ),
        } )
    }
}

pub async fn handle_create_user(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json( body ): Json<CreateUserBody>,
) -> Response
{
    let effective_tenant = body
        .tenant_id
        .clone()
        .filter( |t| !t.trim().is_empty() )
        .unwrap_or_else( || {
            if matches!( body.role, system::Role::SuperAdmin | system::Role::SuperReader )
            {
                "*".to_string()
            }
            else if caller.is_global_scope()
            {
                "default".to_string()
            }
            else
            {
                caller.tenant_id().to_string()
            }
        } );
    let effective_perms = body
        .permissions
        .clone()
        .unwrap_or_else( || body.role.default_capabilities() );

    if !caller.can_manage_identity( &effective_tenant, body.role, &effective_perms )
    {
        return forbidden();
    }

    let ( store, semaphore ) = {
        let guard = read_state( &state );
        ( guard.identity.clone(), guard.argon2_semaphore.clone() )
    };

    let _permit = semaphore.acquire().await.ok();
    let tenant_for_task = effective_tenant.clone();
    let res = spawn_blocking( move || {
        store.create_user_scoped(
            &body.name,
            &body.password,
            body.role,
            &tenant_for_task,
            effective_perms,
        )
    } )
    .await;

    match res
    {
        Ok( Ok( () ) ) => Json( json!( {
            "success": true,
            "tenantId": effective_tenant,
            "role": body.role.as_str()
        } ) )
        .into_response(),
        Ok( Err( err ) ) => (
            StatusCode::BAD_REQUEST,
            Json( json!( { "success": false, "error": err } ) ),
        )
            .into_response(),
        Err( err ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( json!( { "success": false, "error": err.to_string() } ) ),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct SetRoleBody
{
    pub name: String,
    pub role: system::Role,
    pub tenant_id: Option<String>,
    pub permissions: Option<Vec<system::Capability>>,
}

impl FromJson for SetRoleBody
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        let tenant_id = val
            .get_flexible( "tenantId" )
            .or_else( || val.get_flexible( "tenant_id" ) )
            .or_else( || val.get_flexible( "tenant" ) )
            .and_then( |v| v.as_str() )
            .map( |s| s.to_string() );
        Ok( SetRoleBody {
            name: val.get_as( "name" )?,
            role: val.get_as( "role" )?,
            tenant_id,
            permissions: parse_capabilities_opt( val ),
        } )
    }
}

pub async fn handle_set_role(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json( body ): Json<SetRoleBody>,
) -> Response
{
    let store = read_state( &state ).identity.clone();
    let existing = store.get_user( &body.name ).ok().flatten();
    if let Some( ref u ) = existing
        && !caller.can_manage_identity( &u.tenant_id, u.role, &u.permissions )
    {
        return forbidden();
    }

    let target_tenant = body
        .tenant_id
        .clone()
        .or_else( || existing.map( |u| u.tenant_id ) )
        .unwrap_or_else( || caller.tenant_id().to_string() );
    let target_perms = body
        .permissions
        .clone()
        .unwrap_or_else( || body.role.default_capabilities() );

    if !caller.can_manage_identity( &target_tenant, body.role, &target_perms )
    {
        return forbidden();
    }

    let res = spawn_blocking( move || {
        store.set_user_access(
            &body.name,
            body.role,
            body.tenant_id,
            body.permissions,
        )
    } )
    .await;

    match res
    {
        Ok( Ok( () ) ) => Json( json!( { "success": true } ) ).into_response(),
        Ok( Err( err ) ) => (
            StatusCode::BAD_REQUEST,
            Json( json!( { "success": false, "error": err } ) ),
        )
            .into_response(),
        Err( err ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( json!( { "success": false, "error": err.to_string() } ) ),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct RemoveUserBody
{
    pub name: String,
}

impl FromJson for RemoveUserBody
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        Ok( RemoveUserBody {
            name: val.get_as( "name" )?,
        } )
    }
}

pub async fn handle_remove_user(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json( body ): Json<RemoveUserBody>,
) -> Response
{
    let store = read_state( &state ).identity.clone();
    if let Ok( Some( u ) ) = store.get_user( &body.name )
        && !caller.can_manage_identity( &u.tenant_id, u.role, &u.permissions )
    {
        return forbidden();
    }

    let res = spawn_blocking( move || store.remove_user( &body.name ) ).await;

    match res
    {
        Ok( Ok( () ) ) => Json( json!( { "success": true } ) ).into_response(),
        Ok( Err( err ) ) => (
            StatusCode::BAD_REQUEST,
            Json( json!( { "success": false, "error": err } ) ),
        )
            .into_response(),
        Err( err ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( json!( { "success": false, "error": err.to_string() } ) ),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct TenantFilterQuery
{
    pub tenant: Option<String>,
}

impl FromJson for TenantFilterQuery
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        Ok( TenantFilterQuery {
            tenant: val
                .get_flexible( "tenant" )
                .or_else( || val.get_flexible( "tenantId" ) )
                .or_else( || val.get_flexible( "tenant_id" ) )
                .and_then( |v| v.as_str() )
                .map( |s| s.to_string() ),
        } )
    }
}

pub async fn handle_list_users(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Query( query ): Query<TenantFilterQuery>,
) -> Response
{
    let store = read_state( &state ).identity.clone();
    let filter_tenant = if caller.is_global_scope()
    {
        query.tenant
    }
    else if let Some( ref req_t ) = query.tenant
    {
        if !caller.can_access_tenant( req_t )
        {
            return forbidden();
        }
        Some( req_t.clone() )
    }
    else
    {
        Some( caller.tenant_id().to_string() )
    };

    let res = spawn_blocking( move || store.list_users( filter_tenant.as_deref() ) ).await;
    match res
    {
        Ok( Ok( users ) ) =>
        {
            let items: Vec<ConfigValue> = users
                .into_iter()
                .map( |u| {
                    let perms: Vec<String> = u
                        .permissions
                        .iter()
                        .map( |c| c.as_str().to_string() )
                        .collect();
                    json!( {
                        "name": u.name,
                        "role": u.role.as_str(),
                        "tenantId": u.tenant_id,
                        "permissions": perms
                    } )
                } )
                .collect();
            Json( json!( { "success": true, "users": items } ) ).into_response()
        }
        Ok( Err( err ) ) => (
            StatusCode::BAD_REQUEST,
            Json( json!( { "success": false, "error": err } ) ),
        )
            .into_response(),
        Err( err ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( json!( { "success": false, "error": err.to_string() } ) ),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct CreateApiKeyBody
{
    pub name: String,
    pub role: Option<system::Role>,
    pub tenant_id: Option<String>,
    pub permissions: Option<Vec<system::Capability>>,
}

impl FromJson for CreateApiKeyBody
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        let tenant_id = val
            .get_flexible( "tenantId" )
            .or_else( || val.get_flexible( "tenant_id" ) )
            .or_else( || val.get_flexible( "tenant" ) )
            .and_then( |v| v.as_str() )
            .map( |s| s.to_string() );
        let role = val.get_as_opt( "role" )?;
        Ok( CreateApiKeyBody {
            name: val.get_as( "name" )?,
            role,
            tenant_id,
            permissions: parse_capabilities_opt( val ),
        } )
    }
}

pub async fn handle_create_api_key(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json( body ): Json<CreateApiKeyBody>,
) -> Response
{
    let role = body.role.unwrap_or( system::Role::Readonly );
    let effective_tenant = body
        .tenant_id
        .clone()
        .filter( |t| !t.trim().is_empty() )
        .unwrap_or_else( || {
            if matches!( role, system::Role::SuperAdmin | system::Role::SuperReader )
            {
                "*".to_string()
            }
            else if caller.is_global_scope()
            {
                "default".to_string()
            }
            else
            {
                caller.tenant_id().to_string()
            }
        } );
    let effective_perms = body
        .permissions
        .clone()
        .unwrap_or_else( || role.default_capabilities() );

    if !caller.can_manage_identity( &effective_tenant, role, &effective_perms )
    {
        return forbidden();
    }

    let store = read_state( &state ).identity.clone();
    let created_by = match caller
    {
        Caller::Root => "root".to_string(),
        Caller::User( ref p ) => p.name.clone(),
    };
    let now_unix = system::unix_now();
    let res = spawn_blocking( move || {
        store.create_api_key(
            &body.name,
            &effective_tenant,
            role,
            effective_perms,
            &created_by,
            now_unix,
            None,
        )
    } )
    .await;

    match res
    {
        Ok( Ok( ( raw_token, record ) ) ) =>
        {
            let perms: Vec<String> = record
                .capabilities
                .iter()
                .map( |c| c.as_str().to_string() )
                .collect();
            Json( json!( {
                "success": true,
                "token": raw_token,
                "key": {
                    "id": record.id,
                    "name": record.name,
                    "tenantId": record.tenant_id,
                    "role": record.role,
                    "permissions": perms,
                    "createdAt": record.created_at_unix
                }
            } ) )
            .into_response()
        }
        Ok( Err( err ) ) => (
            StatusCode::BAD_REQUEST,
            Json( json!( { "success": false, "error": err } ) ),
        )
            .into_response(),
        Err( err ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( json!( { "success": false, "error": err.to_string() } ) ),
        )
            .into_response(),
    }
}

pub async fn handle_list_api_keys(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Query( query ): Query<TenantFilterQuery>,
) -> Response
{
    let store = read_state( &state ).identity.clone();
    let filter_tenant = if caller.is_global_scope()
    {
        query.tenant
    }
    else if let Some( ref req_t ) = query.tenant
    {
        if !caller.can_access_tenant( req_t )
        {
            return forbidden();
        }
        Some( req_t.clone() )
    }
    else
    {
        Some( caller.tenant_id().to_string() )
    };

    let res = spawn_blocking( move || store.list_api_keys( filter_tenant.as_deref() ) ).await;
    match res
    {
        Ok( Ok( keys ) ) =>
        {
            let items: Vec<ConfigValue> = keys
                .into_iter()
                .map( |k| {
                    let perms: Vec<String> = k
                        .capabilities
                        .iter()
                        .map( |c| c.as_str().to_string() )
                        .collect();
                    json!( {
                        "id": k.id,
                        "name": k.name,
                        "tenantId": k.tenant_id,
                        "role": k.role,
                        "permissions": perms,
                        "createdAt": k.created_at_unix
                    } )
                } )
                .collect();
            Json( json!( { "success": true, "keys": items } ) ).into_response()
        }
        Ok( Err( err ) ) => (
            StatusCode::BAD_REQUEST,
            Json( json!( { "success": false, "error": err } ) ),
        )
            .into_response(),
        Err( err ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( json!( { "success": false, "error": err.to_string() } ) ),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone)]
pub struct RevokeApiKeyBody
{
    pub id: String,
}

impl FromJson for RevokeApiKeyBody
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        let id = val
            .get_flexible( "id" )
            .or_else( || val.get_flexible( "name" ) )
            .and_then( |v| v.as_str() )
            .map( |s| s.to_string() )
            .ok_or_else( || webergency_stack_core::error::CodecError::MissingField( "id".to_string() ) )?;
        Ok( RevokeApiKeyBody { id } )
    }
}

pub async fn handle_revoke_api_key(
    State( state ): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    Json( body ): Json<RevokeApiKeyBody>,
) -> Response
{
    let store = read_state( &state ).identity.clone();
    if let Ok( keys ) = store.list_api_keys( None )
        && let Some( target ) = keys.into_iter().find( |k| k.id == body.id || k.name == body.id )
    {
        let role = system::Role::parse( &target.role ).unwrap_or( system::Role::Readonly );
        let perms: Vec<system::Capability> = target.capabilities.clone();
        if !caller.can_manage_identity( &target.tenant_id, role, &perms )
        {
            return forbidden();
        }
    }

    let allowed_tenant = if caller.is_global_scope()
    {
        None
    }
    else
    {
        Some( caller.tenant_id().to_string() )
    };
    let res = spawn_blocking( move || store.revoke_api_key( &body.id, allowed_tenant.as_deref() ) ).await;
    match res
    {
        Ok( Ok( () ) ) => Json( json!( { "success": true } ) ).into_response(),
        Ok( Err( err ) ) => (
            StatusCode::BAD_REQUEST,
            Json( json!( { "success": false, "error": err } ) ),
        )
            .into_response(),
        Err( err ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( json!( { "success": false, "error": err.to_string() } ) ),
        )
            .into_response(),
    }
}
