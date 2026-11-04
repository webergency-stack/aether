#![allow(unused_parens)]

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use crate::web::request::Request;
use crate::web::response::{Response, IntoResponse};
use crate::web::extract::FromRequest;

pub trait Handler<Args, S>: Clone + Send + Sync + 'static
{
    fn call(
        self,
        req: Request,
        state: S,
    ) -> impl Future<Output = Response> + Send;
}

pub trait ErasedHandler<S>: Send + Sync
{
    fn call(
        &self,
        req: Request,
        state: S,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>>;
}

pub struct IntoErasedHandler<H, Args>
{
    pub handler: H,
    pub _marker: PhantomData<Args>,
}

impl<H, Args, S> ErasedHandler<S> for IntoErasedHandler<H, Args>
where
    H: Handler<Args, S> + Clone,
    S: Send + Sync + 'static,
    Args: Send + Sync + 'static,
{
    fn call(
        &self,
        req: Request,
        state: S,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>>
    {
        let h = self.handler.clone();
        Box::pin( async move { h.call( req, state ).await } )
    }
}

pub fn erase_handler<H, Args, S>( handler: H ) -> Arc<dyn ErasedHandler<S>>
where
    H: Handler<Args, S>,
    S: Send + Sync + 'static,
    Args: Send + Sync + 'static,
{
    Arc::new( IntoErasedHandler {
        handler,
        _marker: PhantomData,
    } )
}

// 0 arguments
impl<F, Fut, Res, S> Handler<(), S> for F
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send,
    Res: IntoResponse,
    S: Send + Sync + 'static,
{
    async fn call( self, _req: Request, _state: S ) -> Response
    {
        ( self )().await.into_response()
    }
}

// 1 argument
impl<F, Fut, T1, Res, S> Handler<(T1,), S> for F
where
    F: Fn( T1 ) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send,
    Res: IntoResponse,
    T1: FromRequest<S> + Send,
    S: Send + Sync + 'static,
{
    async fn call( self, mut req: Request, state: S ) -> Response
    {
        let t1 = match T1::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };

        ( self )( t1 ).await.into_response()
    }
}

// 2 arguments
impl<F, Fut, T1, T2, Res, S> Handler<(T1, T2), S> for F
where
    F: Fn( T1, T2 ) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send,
    Res: IntoResponse,
    T1: FromRequest<S> + Send,
    T2: FromRequest<S> + Send,
    S: Send + Sync + 'static,
{
    async fn call( self, mut req: Request, state: S ) -> Response
    {
        let t1 = match T1::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };
        let t2 = match T2::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };

        ( self )( t1, t2 ).await.into_response()
    }
}

// 3 arguments
impl<F, Fut, T1, T2, T3, Res, S> Handler<(T1, T2, T3), S> for F
where
    F: Fn( T1, T2, T3 ) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send,
    Res: IntoResponse,
    T1: FromRequest<S> + Send,
    T2: FromRequest<S> + Send,
    T3: FromRequest<S> + Send,
    S: Send + Sync + 'static,
{
    async fn call( self, mut req: Request, state: S ) -> Response
    {
        let t1 = match T1::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };
        let t2 = match T2::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };
        let t3 = match T3::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };

        ( self )( t1, t2, t3 ).await.into_response()
    }
}

// 4 arguments
impl<F, Fut, T1, T2, T3, T4, Res, S> Handler<(T1, T2, T3, T4), S> for F
where
    F: Fn( T1, T2, T3, T4 ) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send,
    Res: IntoResponse,
    T1: FromRequest<S> + Send,
    T2: FromRequest<S> + Send,
    T3: FromRequest<S> + Send,
    T4: FromRequest<S> + Send,
    S: Send + Sync + 'static,
{
    async fn call( self, mut req: Request, state: S ) -> Response
    {
        let t1 = match T1::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };
        let t2 = match T2::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };
        let t3 = match T3::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };
        let t4 = match T4::from_request( &mut req, &state ).await
        {
            Ok( val ) => val,
            Err( resp ) => return resp,
        };

        ( self )( t1, t2, t3, t4 ).await.into_response()
    }
}
