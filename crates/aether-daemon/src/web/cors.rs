#![allow(unused_parens)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use crate::web::request::Request;
use crate::web::response::{Response, ResponseBody};
use crate::web::status::StatusCode;
use crate::web::headers::{HeaderMap, HeaderValue, header};
use crate::web::handler::ErasedHandler;
use crate::web::middleware::Layer;

#[derive(Clone, Copy, Debug)]
pub struct Any;

#[derive(Clone, Debug, Default)]
pub struct CorsLayer
{
    allowed_origins: Vec<String>,
    allow_all_origins: bool,
    allow_credentials: bool,
}

impl CorsLayer
{
    pub fn new() -> Self
    {
        Self {
            allowed_origins: Vec::new(),
            allow_all_origins: false,
            allow_credentials: true,
        }
    }

    pub fn allow_origin<I, T>( mut self, origins: I ) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<HeaderValue>,
    {
        for origin in origins
        {
            let val = origin.into();
            self.allowed_origins.push( val.0 );
        }

        self
    }

    pub fn allow_methods( self, _methods: Any ) -> Self
    {
        self
    }

    pub fn allow_headers( self, _headers: Any ) -> Self
    {
        self
    }
}

impl<S: Send + Sync + 'static> Layer<S> for CorsLayer
{
    fn apply(
        &self,
        inner: Arc<dyn ErasedHandler<S>>,
    ) -> Arc<dyn ErasedHandler<S>>
    {
        Arc::new( CorsHandler {
            inner,
            layer: self.clone(),
        } )
    }
}

struct CorsHandler<S>
{
    inner: Arc<dyn ErasedHandler<S>>,
    layer: CorsLayer,
}

impl<S: Send + Sync + 'static> ErasedHandler<S> for CorsHandler<S>
{
    fn call(
        &self,
        req: Request,
        state: S,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>>
    {
        let inner = self.inner.clone();
        let layer = self.layer.clone();

        Box::pin( async move {
            let origin_header = req
                .headers()
                .get( header::ORIGIN )
                .map( |h| h.0.clone() );

            let is_options = req.method().as_str().eq_ignore_ascii_case( "OPTIONS" );

            if( is_options )
            {
                let mut resp = Response {
                    status: StatusCode::NO_CONTENT,
                    headers: HeaderMap::new(),
                    body: ResponseBody::Empty,
                };

                if let Some( ref origin ) = origin_header
                {
                    if( layer.allow_all_origins || layer.allowed_origins.iter().any( |o| o == origin ) )
                    {
                        resp.headers.insert( header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone() );
                        resp.headers.insert(
                            header::ACCESS_CONTROL_ALLOW_METHODS,
                            "GET, POST, PUT, DELETE, OPTIONS, HEAD",
                        );
                        resp.headers.insert( header::ACCESS_CONTROL_ALLOW_HEADERS, "*" );

                        if( layer.allow_credentials )
                        {
                            resp.headers.insert( header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true" );
                        }
                    }
                }

                return resp;
            }

            let mut resp = inner.call( req, state ).await;

            if let Some( ref origin ) = origin_header
            {
                if( layer.allow_all_origins || layer.allowed_origins.iter().any( |o| o == origin ) )
                {
                    resp.headers.insert( header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone() );

                    if( layer.allow_credentials )
                    {
                        resp.headers.insert( header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true" );
                    }
                }
            }

            resp
        } )
    }
}
