#![allow(unused_parens)]

use std::time::Duration;
use crate::web::response::{Response, ResponseBody, IntoResponse};
use crate::web::status::StatusCode;
use crate::web::headers::{HeaderMap, header};

#[derive(Clone, Debug, Default)]
pub struct SseEvent
{
    data: String,
    event: Option<String>,
    id: Option<String>,
}

impl SseEvent
{
    pub fn default() -> Self
    {
        Self {
            data: String::new(),
            event: None,
            id: None,
        }
    }

    pub fn data( mut self, data: impl Into<String> ) -> Self
    {
        self.data = data.into();
        self
    }

    pub fn event( mut self, event: impl Into<String> ) -> Self
    {
        self.event = Some( event.into() );
        self
    }

    pub fn id( mut self, id: impl Into<String> ) -> Self
    {
        self.id = Some( id.into() );
        self
    }

    pub fn to_bytes( &self ) -> Vec<u8>
    {
        let mut out = String::new();

        if let Some( ref ev ) = self.event
        {
            out.push_str( &format!( "event: {}\n", ev ) );
        }
        if let Some( ref id ) = self.id
        {
            out.push_str( &format!( "id: {}\n", id ) );
        }

        for line in self.data.lines()
        {
            out.push_str( &format!( "data: {}\n", line ) );
        }

        out.push( '\n' );
        out.into_bytes()
    }
}

#[derive(Clone, Debug)]
pub struct KeepAlive
{
    interval: Duration,
    text: String,
}

impl KeepAlive
{
    pub fn new() -> Self
    {
        Self {
            interval: Duration::from_secs( 15 ),
            text: "keepalive".to_string(),
        }
    }

    pub fn interval( mut self, d: Duration ) -> Self
    {
        self.interval = d;
        self
    }

    pub fn text( mut self, t: impl Into<String> ) -> Self
    {
        self.text = t.into();
        self
    }
}

#[derive(Debug)]
pub struct Sse
{
    response: Response,
}

impl Sse
{
    pub fn new( response: Response ) -> Self
    {
        Self { response }
    }

    pub fn keep_alive( self, _keep_alive: KeepAlive ) -> Self
    {
        self
    }
}

impl IntoResponse for Sse
{
    fn into_response( self ) -> Response
    {
        self.response
    }
}

impl Response
{
    pub fn sse( rx: webergency_stack_core::rt::sync::mpsc::Receiver<Vec<u8>> ) -> Response
    {
        let mut headers = HeaderMap::new();
        headers.insert( header::CONTENT_TYPE, "text/event-stream" );
        headers.insert( header::CACHE_CONTROL, "no-cache" );
        headers.insert( header::CONNECTION, "keep-alive" );
        headers.insert( header::ACCESS_CONTROL_ALLOW_ORIGIN, "*" );

        Response {
            status: StatusCode::OK,
            headers,
            body: ResponseBody::Stream( rx ),
        }
    }

    pub fn ndjson( rx: webergency_stack_core::rt::sync::mpsc::Receiver<Vec<u8>> ) -> Response
    {
        let mut headers = HeaderMap::new();
        headers.insert( header::CONTENT_TYPE, "application/x-ndjson" );
        headers.insert( header::CACHE_CONTROL, "no-cache" );
        headers.insert( header::CONNECTION, "keep-alive" );

        Response {
            status: StatusCode::OK,
            headers,
            body: ResponseBody::Stream( rx ),
        }
    }

    pub fn ndjson_lines( mut rx: webergency_stack_core::rt::sync::mpsc::UnboundedReceiver<String> ) -> Response
    {
        let ( tx, rx_bytes ) = webergency_stack_core::rt::sync::mpsc::channel( 64 );

        webergency_stack_core::rt::task::spawn( async move {
            while let Some( line ) = rx.recv().await
            {
                if( tx.send( format!( "{}\n", line ).into_bytes() ).await.is_err() )
                {
                    break;
                }
            }
        } );

        Response::ndjson( rx_bytes )
    }
}
