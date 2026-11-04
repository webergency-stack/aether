#![allow(unused_parens)]

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::future::Future;
use serde::de::DeserializeOwned;
use serde::Serialize;
use crate::web::request::Request;
use crate::web::response::{Response, ResponseBody, IntoResponse};
use crate::web::status::StatusCode;
use crate::web::headers::{HeaderMap, header};
use crate::web::query::parse_query;

pub trait FromRequest<S>: Sized
{
    fn from_request(
        req: &mut Request,
        state: &S,
    ) -> impl Future<Output = Result<Self, Response>> + Send;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Json<T>( pub T );

impl<T> Deref for Json<T>
{
    type Target = T;

    fn deref( &self ) -> &Self::Target
    {
        &self.0
    }
}

impl<T> DerefMut for Json<T>
{
    fn deref_mut( &mut self ) -> &mut Self::Target
    {
        &mut self.0
    }
}

impl<T: Serialize + Send> IntoResponse for Json<T>
{
    fn into_response( self ) -> Response
    {
        match serde_json::to_vec( &self.0 )
        {
            Ok( bytes ) =>
            {
                let mut headers = HeaderMap::new();
                headers.insert( header::CONTENT_TYPE, "application/json" );

                Response {
                    status: StatusCode::OK,
                    headers,
                    body: ResponseBody::Bytes( bytes ),
                }
            }
            Err( e ) =>
            {
                let mut headers = HeaderMap::new();
                headers.insert( header::CONTENT_TYPE, "application/json" );

                Response {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    headers,
                    body: ResponseBody::Bytes(
                        format!( "{{\"error\":\"JSON serialization error: {}\"}}", e ).into_bytes(),
                    ),
                }
            }
        }
    }
}

impl<S: Sync, T: DeserializeOwned> FromRequest<S> for Json<T>
{
    async fn from_request( req: &mut Request, _state: &S ) -> Result<Self, Response>
    {
        if( req.body.is_empty() )
        {
            // Try parsing "{}" or fail
            if let Ok( val ) = serde_json::from_str( "{}" )
            {
                return Ok( Json( val ) );
            }
        }

        match serde_json::from_slice( &req.body )
        {
            Ok( val ) => Ok( Json( val ) ),
            Err( e ) =>
            {
                let mut headers = HeaderMap::new();
                headers.insert( header::CONTENT_TYPE, "application/json" );

                Err( Response {
                    status: StatusCode::BAD_REQUEST,
                    headers,
                    body: ResponseBody::Bytes(
                        format!( "{{\"success\":false,\"error\":\"Invalid JSON: {}\"}}", e ).into_bytes(),
                    ),
                } )
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PathParams( pub HashMap<String, String> );

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path<T>( pub T );

impl<T> Deref for Path<T>
{
    type Target = T;

    fn deref( &self ) -> &Self::Target
    {
        &self.0
    }
}

impl<T> DerefMut for Path<T>
{
    fn deref_mut( &mut self ) -> &mut Self::Target
    {
        &mut self.0
    }
}

impl<S: Sync> FromRequest<S> for Path<String>
{
    async fn from_request( req: &mut Request, _state: &S ) -> Result<Self, Response>
    {
        if let Some( params ) = req.extensions.get::<PathParams>()
        {
            if let Some( ( _, val ) ) = params.0.iter().next()
            {
                return Ok( Path( val.clone() ) );
            }
        }

        Err( Response {
            status: StatusCode::NOT_FOUND,
            headers: HeaderMap::new(),
            body: ResponseBody::Empty,
        } )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query<T>( pub T );

impl<T> Deref for Query<T>
{
    type Target = T;

    fn deref( &self ) -> &Self::Target
    {
        &self.0
    }
}

impl<T> DerefMut for Query<T>
{
    fn deref_mut( &mut self ) -> &mut Self::Target
    {
        &mut self.0
    }
}

impl<S: Sync, T: DeserializeOwned> FromRequest<S> for Query<T>
{
    async fn from_request( req: &mut Request, _state: &S ) -> Result<Self, Response>
    {
        let query_str = req.uri.query().unwrap_or( "" );

        match parse_query::<T>( query_str )
        {
            Ok( val ) => Ok( Query( val ) ),
            Err( e ) =>
            {
                let mut headers = HeaderMap::new();
                headers.insert( header::CONTENT_TYPE, "application/json" );

                Err( Response {
                    status: StatusCode::BAD_REQUEST,
                    headers,
                    body: ResponseBody::Bytes(
                        format!( "{{\"success\":false,\"error\":\"Invalid query parameters: {}\"}}", e ).into_bytes(),
                    ),
                } )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State<S>( pub S );

impl<S> Deref for State<S>
{
    type Target = S;

    fn deref( &self ) -> &Self::Target
    {
        &self.0
    }
}

impl<S> DerefMut for State<S>
{
    fn deref_mut( &mut self ) -> &mut Self::Target
    {
        &mut self.0
    }
}

impl<S: Clone + Sync> FromRequest<S> for State<S>
{
    async fn from_request( _req: &mut Request, state: &S ) -> Result<Self, Response>
    {
        Ok( State( state.clone() ) )
    }
}

impl<S: Sync, T: FromRequest<S>> FromRequest<S> for Option<T>
{
    async fn from_request( req: &mut Request, state: &S ) -> Result<Self, Response>
    {
        match T::from_request( req, state ).await
        {
            Ok( val ) => Ok( Some( val ) ),
            Err( _ ) => Ok( None ),
        }
    }
}

impl<S: Sync> FromRequest<S> for HeaderMap
{
    async fn from_request( req: &mut Request, _state: &S ) -> Result<Self, Response>
    {
        Ok( req.headers.clone() )
    }
}

impl<S: Sync> FromRequest<S> for Request
{
    async fn from_request( req: &mut Request, _state: &S ) -> Result<Self, Response>
    {
        let mut owned_req = Request::new( req.method.clone(), req.uri.clone() );
        owned_req.headers = std::mem::take( &mut req.headers );
        owned_req.body = std::mem::take( &mut req.body );
        owned_req.extensions = std::mem::take( &mut req.extensions );

        Ok( owned_req )
    }
}
