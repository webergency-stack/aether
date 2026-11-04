#![allow(unused_parens)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use crate::web::request::Request;
use crate::web::response::Response;
use crate::web::extract::State;
use crate::web::handler::ErasedHandler;

pub struct Next
{
    inner: Arc<dyn Fn( Request ) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync>,
}

impl Next
{
    pub fn new<F>( f: F ) -> Self
    where
        F: Fn( Request ) -> Pin<Box<dyn Future<Output = Response> + Send>> + Send + Sync + 'static,
    {
        Self { inner: Arc::new( f ) }
    }

    pub async fn run( self, req: Request ) -> Response
    {
        ( self.inner )( req ).await
    }
}

pub trait Layer<S>: Send + Sync + 'static
{
    fn apply(
        &self,
        inner: Arc<dyn ErasedHandler<S>>,
    ) -> Arc<dyn ErasedHandler<S>>;
}

pub struct FromFnWithState<S, F>
{
    state: S,
    f: F,
}

impl<S, F, Fut> Layer<S> for FromFnWithState<S, F>
where
    S: Clone + Send + Sync + 'static,
    F: Fn( State<S>, Request, Next ) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    fn apply(
        &self,
        inner: Arc<dyn ErasedHandler<S>>,
    ) -> Arc<dyn ErasedHandler<S>>
    {
        let state = self.state.clone();
        let f = self.f.clone();

        Arc::new( MiddlewareHandler {
            inner,
            state,
            f,
        } )
    }
}

struct MiddlewareHandler<S, F>
{
    inner: Arc<dyn ErasedHandler<S>>,
    state: S,
    f: F,
}

impl<S, F, Fut> ErasedHandler<S> for MiddlewareHandler<S, F>
where
    S: Clone + Send + Sync + 'static,
    F: Fn( State<S>, Request, Next ) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    fn call(
        &self,
        req: Request,
        state: S,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>>
    {
        let inner = self.inner.clone();
        let state_for_next = state.clone();
        let next = Next::new( move |r| {
            let inner_clone = inner.clone();
            let st = state_for_next.clone();
            Box::pin( async move { inner_clone.call( r, st ).await } )
        } );

        let f = self.f.clone();
        let mw_state = State( self.state.clone() );

        Box::pin( async move { f( mw_state, req, next ).await } )
    }
}

pub fn from_fn_with_state<S, F, Fut>(
    state: S,
    f: F,
) -> FromFnWithState<S, F>
where
    S: Clone + Send + Sync + 'static,
    F: Fn( State<S>, Request, Next ) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    FromFnWithState { state, f }
}
