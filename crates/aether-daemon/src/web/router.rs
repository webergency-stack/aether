#![allow(unused_parens)]

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use crate::web::request::{Request, Method};
use crate::web::response::{Response, ResponseBody};
use crate::web::status::StatusCode;
use crate::web::headers::HeaderMap;
use crate::web::extract::PathParams;
use crate::web::handler::{Handler, ErasedHandler, erase_handler};
use crate::web::middleware::Layer;
use crate::web::fs::ServeDir;

pub struct MethodRouter<S>
{
    handlers: Vec<(Method, Arc<dyn ErasedHandler<S>>)>,
}

impl<S: Send + Sync + 'static> MethodRouter<S>
{
    pub fn new() -> Self
    {
        Self { handlers: Vec::new() }
    }

    pub fn get<H, Args>( mut self, handler: H ) -> Self
    where
        H: Handler<Args, S>,
        Args: Send + Sync + 'static,
    {
        self.handlers.push( ( Method::get(), erase_handler( handler ) ) );
        self
    }

    pub fn post<H, Args>( mut self, handler: H ) -> Self
    where
        H: Handler<Args, S>,
        Args: Send + Sync + 'static,
    {
        self.handlers.push( ( Method::post(), erase_handler( handler ) ) );
        self
    }

    pub fn put<H, Args>( mut self, handler: H ) -> Self
    where
        H: Handler<Args, S>,
        Args: Send + Sync + 'static,
    {
        self.handlers.push( ( Method::put(), erase_handler( handler ) ) );
        self
    }

    pub fn delete<H, Args>( mut self, handler: H ) -> Self
    where
        H: Handler<Args, S>,
        Args: Send + Sync + 'static,
    {
        self.handlers.push( ( Method::delete(), erase_handler( handler ) ) );
        self
    }
}

pub mod routing
{
    use super::*;

    pub fn get<H, Args, S>( handler: H ) -> MethodRouter<S>
    where
        H: Handler<Args, S>,
        S: Send + Sync + 'static,
        Args: Send + Sync + 'static,
    {
        MethodRouter::new().get( handler )
    }

    pub fn post<H, Args, S>( handler: H ) -> MethodRouter<S>
    where
        H: Handler<Args, S>,
        S: Send + Sync + 'static,
        Args: Send + Sync + 'static,
    {
        MethodRouter::new().post( handler )
    }

    pub fn put<H, Args, S>( handler: H ) -> MethodRouter<S>
    where
        H: Handler<Args, S>,
        S: Send + Sync + 'static,
        Args: Send + Sync + 'static,
    {
        MethodRouter::new().put( handler )
    }

    pub fn delete<H, Args, S>( handler: H ) -> MethodRouter<S>
    where
        H: Handler<Args, S>,
        S: Send + Sync + 'static,
        Args: Send + Sync + 'static,
    {
        MethodRouter::new().delete( handler )
    }
}

pub struct RouteEntry<S>
{
    pub pattern: String,
    pub handlers: Vec<(Method, Arc<dyn ErasedHandler<S>>)>,
}

pub struct Router<S = ()>
{
    routes: Vec<RouteEntry<S>>,
    nested_dirs: Vec<(String, ServeDir)>,
}

impl<S: Send + Sync + 'static> Router<S>
{
    pub fn new() -> Self
    {
        Self {
            routes: Vec::new(),
            nested_dirs: Vec::new(),
        }
    }

    pub fn route( mut self, path: &str, method_router: MethodRouter<S> ) -> Self
    {
        self.routes.push( RouteEntry {
            pattern: path.to_string(),
            handlers: method_router.handlers,
        } );
        self
    }

    pub fn merge( mut self, other: Router<S> ) -> Self
    {
        self.routes.extend( other.routes );
        self.nested_dirs.extend( other.nested_dirs );
        self
    }

    pub fn nest_service( mut self, path: &str, serve_dir: ServeDir ) -> Self
    {
        self.nested_dirs.push( ( path.to_string(), serve_dir ) );
        self
    }

    pub fn route_layer<L>( mut self, layer: L ) -> Self
    where
        L: Layer<S>,
    {
        for route in &mut self.routes
        {
            for ( _, handler ) in &mut route.handlers
            {
                *handler = layer.apply( handler.clone() );
            }
        }
        self
    }

    pub fn layer<L>( mut self, layer: L ) -> Self
    where
        L: Layer<S>,
    {
        for route in &mut self.routes
        {
            for ( _, handler ) in &mut route.handlers
            {
                *handler = layer.apply( handler.clone() );
            }
        }
        self
    }
}

impl<S: Clone + Send + Sync + 'static> Router<S>
{
    pub fn with_state( self, state: S ) -> Router<()>
    {
        let mut new_routes: Vec<RouteEntry<()>> = Vec::new();

        for route in self.routes
        {
            let mut mapped_handlers = Vec::new();

            for ( method, handler ) in route.handlers
            {
                let captured_state = state.clone();
                let erased_handler: Arc<dyn ErasedHandler<()>> = Arc::new( StateCapturedHandler {
                    inner: handler,
                    state: captured_state,
                } );
                mapped_handlers.push( ( method, erased_handler ) );
            }

            new_routes.push( RouteEntry {
                pattern: route.pattern,
                handlers: mapped_handlers,
            } );
        }

        Router {
            routes: new_routes,
            nested_dirs: self.nested_dirs,
        }
    }
}

struct StateCapturedHandler<S>
{
    inner: Arc<dyn ErasedHandler<S>>,
    state: S,
}

impl<S: Clone + Send + Sync + 'static> ErasedHandler<()> for StateCapturedHandler<S>
{
    fn call(
        &self,
        req: Request,
        _state: (),
    ) -> Pin<Box<dyn Future<Output = Response> + Send>>
    {
        let inner = self.inner.clone();
        let state = self.state.clone();
        Box::pin( async move { inner.call( req, state ).await } )
    }
}

impl Router<()>
{
    pub async fn oneshot( &self, req: Request ) -> Result<Response, std::convert::Infallible>
    {
        Ok( self.dispatch( req ).await )
    }

    pub async fn dispatch( &self, mut req: Request ) -> Response
    {
        let path = req.uri.path().to_string();

        // Check nested dirs
        for ( prefix, serve_dir ) in &self.nested_dirs
        {
            if( path.starts_with( prefix ) )
            {
                let subpath = &path[prefix.len()..];
                return serve_dir.handle( &req, subpath ).await;
            }
        }

        // Match routes
        let r_segs: Vec<&str> = path.split( '/' ).filter( |s| !s.is_empty() ).collect();
        let mut method_mismatch = false;

        for route in &self.routes
        {
            let p_segs: Vec<&str> = route.pattern.split( '/' ).filter( |s| !s.is_empty() ).collect();

            if( p_segs.len() != r_segs.len() ){ continue; }

            let mut matched = true;
            let mut params = HashMap::new();

            for i in 0..p_segs.len()
            {
                if( p_segs[i].starts_with( ':' ) )
                {
                    params.insert( p_segs[i][1..].to_string(), r_segs[i].to_string() );
                }
                else if( p_segs[i] != r_segs[i] )
                {
                    matched = false;
                    break;
                }
            }

            if( matched )
            {
                let req_method = req.method().as_str();

                for ( method, handler ) in &route.handlers
                {
                    if( method.as_str().eq_ignore_ascii_case( req_method ) )
                    {
                        req.extensions.insert( PathParams( params ) );
                        return handler.call( req, () ).await;
                    }
                }

                method_mismatch = true;
            }
        }

        if( method_mismatch )
        {
            return Response {
                status: StatusCode::METHOD_NOT_ALLOWED,
                headers: HeaderMap::new(),
                body: ResponseBody::Bytes( b"Method Not Allowed".to_vec() ),
            };
        }

        Response {
            status: StatusCode::NOT_FOUND,
            headers: HeaderMap::new(),
            body: ResponseBody::Bytes( b"Not Found".to_vec() ),
        }
    }
}
