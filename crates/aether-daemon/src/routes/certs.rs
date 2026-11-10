#![allow(unused_parens)]

use webergency_stack_core::codec::{ConfigValue, FromJson};
use webergency_stack_core::rt::task::spawn_blocking;
use aether_common::system;
use crate::state::ActionResponse;
use crate::web::{IntoResponse, Json, Response, StatusCode};

#[derive(Debug, Clone)]
pub struct CertInstancePayload
{
    pub id: String,
}

impl FromJson for CertInstancePayload
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        Ok( CertInstancePayload {
            id: val.get_as( "id" )?,
        } )
    }
}

#[derive(Debug, Clone)]
pub struct ClearCertPayload
{
    pub name: String,
}

impl FromJson for ClearCertPayload
{
    fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
    {
        Ok( ClearCertPayload {
            name: val.get_as( "name" )?,
        } )
    }
}

pub async fn handle_generate_certs(
    Json( payload ): Json<CertInstancePayload>,
) -> Response
{
    let id = match crate::routes::instances::resolve_valid_instance_id( &payload.id )
    {
        Ok( id ) => id,
        Err( ( status, err ) ) =>
        {
            return (
                status,
                Json( ActionResponse {
                    success: false,
                    error: Some( err ),
                } ),
            )
                .into_response();
        }
    };

    let res = spawn_blocking( move || system::generate_instance_certs( &id ) ).await;

    match res
    {
        Ok( true ) => Json( ActionResponse {
            success: true,
            error: None,
        } )
        .into_response(),
        Ok( false ) => Json( ActionResponse {
            success: false,
            error: Some( "Some certificates failed to generate".to_string() ),
        } )
        .into_response(),
        Err( e ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( ActionResponse {
                success: false,
                error: Some( format!( "Join error: {}", e ) ),
            } ),
        )
            .into_response(),
    }
}

pub async fn handle_clear_certificate(
    Json( payload ): Json<ClearCertPayload>,
) -> Response
{
    if( payload.name.is_empty() )
    {
        return (
            StatusCode::BAD_REQUEST,
            Json( ActionResponse {
                success: false,
                error: Some( "Certificate name cannot be empty".to_string() ),
            } ),
        )
            .into_response();
    }

    if let Err( err ) = system::validate_safe_identifier( &payload.name )
    {
        return (
            StatusCode::BAD_REQUEST,
            Json( ActionResponse {
                success: false,
                error: Some( err ),
            } ),
        )
            .into_response();
    }

    let name = payload.name.clone();
    let name_for_task = name.clone();
    let res = spawn_blocking( move || {
        let cert_path = format!( "/etc/letsencrypt/live/{}/cert.pem", name_for_task );

        if( !std::path::Path::new( &cert_path ).exists() )
        {
            return Err( format!( "Certificate '{}' does not exist", name_for_task ) );
        }

        let domains = match system::parse_cert_domains( &cert_path )
        {
            Some( d ) => d,
            None => vec![name_for_task.clone()],
        };

        if let Some( ( inst_name, matched_domain ) ) = system::check_cert_in_use_by_enabled_instance( &domains )
        {
            return Err( format!(
                "Cannot delete certificate: domain '{}' is currently in use by enabled instance '{}'.",
                matched_domain, inst_name
            ) );
        }

        system::delete_certificate( &name_for_task )
    } )
    .await;

    match res
    {
        Ok( Ok( () ) ) =>
        {
            system::log_audit(
                "CERTIFICATE_CLEAR",
                "client",
                Some( &name ),
                "SUCCESS",
                None,
                None,
            );
            Json( ActionResponse {
                success: true,
                error: None,
            } )
            .into_response()
        }
        Ok( Err( e ) ) =>
        {
            system::log_audit(
                "CERTIFICATE_CLEAR",
                "client",
                Some( &name ),
                "FAILURE",
                Some( &e ),
                None,
            );
            Json( ActionResponse {
                success: false,
                error: Some( e ),
            } )
            .into_response()
        }
        Err( e ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json( ActionResponse {
                success: false,
                error: Some( format!( "Join error: {}", e ) ),
            } ),
        )
            .into_response(),
    }
}
