#![allow(unused_parens)]

use std::fmt;
use crate::web::status::StatusCode;
use crate::web::headers::{HeaderMap, header};

pub enum ResponseBody
{
    Empty,
    Bytes( Vec<u8> ),
    Stream( webergency_stack_core::rt::sync::mpsc::Receiver<Vec<u8>> ),
}

impl ResponseBody
{
    pub async fn into_bytes( mut self ) -> Result<Vec<u8>, String>
    {
        match self
        {
            ResponseBody::Empty => Ok( Vec::new() ),
            ResponseBody::Bytes( b ) => Ok( b ),
            ResponseBody::Stream( ref mut rx ) =>
            {
                let mut acc = Vec::new();

                while let Some( chunk ) = rx.recv().await
                {
                    acc.extend_from_slice( &chunk );
                }

                Ok( acc )
            }
        }
    }
}

impl fmt::Debug for ResponseBody
{
    fn fmt( &self, f: &mut fmt::Formatter<'_> ) -> fmt::Result
    {
        match self
        {
            ResponseBody::Empty => write!( f, "ResponseBody::Empty" ),
            ResponseBody::Bytes( b ) => write!( f, "ResponseBody::Bytes({} bytes)", b.len() ),
            ResponseBody::Stream( _ ) => write!( f, "ResponseBody::Stream" ),
        }
    }
}

#[derive(Debug)]
pub struct Response
{
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: ResponseBody,
}

impl Response
{
    pub fn new( body: ResponseBody ) -> Self
    {
        Self {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body,
        }
    }

    pub fn builder() -> ResponseBuilder
    {
        ResponseBuilder::new()
    }

    pub fn status( &self ) -> StatusCode
    {
        self.status
    }

    pub fn status_mut( &mut self ) -> &mut StatusCode
    {
        &mut self.status
    }

    pub fn headers( &self ) -> &HeaderMap
    {
        &self.headers
    }

    pub fn headers_mut( &mut self ) -> &mut HeaderMap
    {
        &mut self.headers
    }

    pub fn body( &self ) -> &ResponseBody
    {
        &self.body
    }

    pub fn into_body( self ) -> ResponseBody
    {
        self.body
    }
}

pub struct ResponseBuilder
{
    status: StatusCode,
    headers: HeaderMap,
}

impl ResponseBuilder
{
    pub fn new() -> Self
    {
        Self {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
        }
    }

    pub fn status( mut self, status: impl Into<StatusCode> ) -> Self
    {
        self.status = status.into();
        self
    }

    pub fn header( mut self, key: impl Into<String>, value: impl Into<String> ) -> Self
    {
        self.headers.append( key, value.into() );
        self
    }

    pub fn body( self, body: impl Into<ResponseBody> ) -> Result<Response, std::convert::Infallible>
    {
        Ok( Response {
            status: self.status,
            headers: self.headers,
            body: body.into(),
        } )
    }
}

impl From<Vec<u8>> for ResponseBody
{
    fn from( b: Vec<u8> ) -> Self
    {
        ResponseBody::Bytes( b )
    }
}

impl From<String> for ResponseBody
{
    fn from( s: String ) -> Self
    {
        ResponseBody::Bytes( s.into_bytes() )
    }
}

impl From<&'static str> for ResponseBody
{
    fn from( s: &'static str ) -> Self
    {
        ResponseBody::Bytes( s.as_bytes().to_vec() )
    }
}

pub trait IntoResponse: Send
{
    fn into_response( self ) -> Response;
}

impl IntoResponse for Response
{
    fn into_response( self ) -> Response
    {
        self
    }
}

impl IntoResponse for StatusCode
{
    fn into_response( self ) -> Response
    {
        Response {
            status: self,
            headers: HeaderMap::new(),
            body: ResponseBody::Empty,
        }
    }
}

impl IntoResponse for &'static str
{
    fn into_response( self ) -> Response
    {
        let mut headers = HeaderMap::new();
        headers.insert( header::CONTENT_TYPE, "text/plain; charset=utf-8" );

        Response {
            status: StatusCode::OK,
            headers,
            body: ResponseBody::Bytes( self.as_bytes().to_vec() ),
        }
    }
}

impl IntoResponse for String
{
    fn into_response( self ) -> Response
    {
        let mut headers = HeaderMap::new();
        headers.insert( header::CONTENT_TYPE, "text/plain; charset=utf-8" );

        Response {
            status: StatusCode::OK,
            headers,
            body: ResponseBody::Bytes( self.into_bytes() ),
        }
    }
}

impl<T: IntoResponse> IntoResponse for (StatusCode, T)
{
    fn into_response( self ) -> Response
    {
        let mut res = self.1.into_response();
        res.status = self.0;
        res
    }
}

impl<K: Into<String> + Send, V: Into<String> + Send, const N: usize, T: IntoResponse> IntoResponse for ([(K, V); N], T)
{
    fn into_response( self ) -> Response
    {
        let ( arr, inner ) = self;
        let mut res = inner.into_response();

        for ( k, v ) in arr
        {
            res.headers.append( k, v.into() );
        }

        res
    }
}

impl<K: Into<String> + Send, V: Into<String> + Send, const N: usize> IntoResponse for (StatusCode, [(K, V); N], String)
{
    fn into_response( self ) -> Response
    {
        let ( status, arr, body ) = self;
        let mut headers = HeaderMap::new();

        for ( k, v ) in arr
        {
            headers.append( k, v.into() );
        }

        Response {
            status,
            headers,
            body: ResponseBody::Bytes( body.into_bytes() ),
        }
    }
}

pub mod body
{
    use super::ResponseBody;

    pub async fn to_bytes( body: ResponseBody, _limit: usize ) -> Result<Vec<u8>, String>
    {
        body.into_bytes().await
    }
}
