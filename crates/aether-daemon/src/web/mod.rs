#![allow(unused_parens)]

pub mod status;
pub mod headers;
pub mod request;
pub mod response;
pub mod query;
pub mod extract;
pub mod handler;
pub mod router;
pub mod middleware;
pub mod cors;
pub mod fs;
pub mod sse;
pub mod server;

pub use status::StatusCode;
pub use headers::{HeaderMap, HeaderValue, header};
pub use request::{Request, RequestBuilder, Method, Uri, Extensions};
pub use response::{Response, ResponseBuilder, ResponseBody, IntoResponse, body};
pub use extract::{Json, Path, Query, State, FromRequest};
pub use handler::{Handler, ErasedHandler};
pub use router::{Router, MethodRouter, routing};
pub use middleware::{Next, Layer, from_fn_with_state};
pub use cors::{CorsLayer, Any};
pub use fs::ServeDir;
pub use sse::{Sse, SseEvent, KeepAlive};
pub use server::serve;

pub mod http
{
    pub use super::status::StatusCode;
    pub use super::headers::{HeaderMap, HeaderValue, header};
    pub use super::request::{Method, Request};
}
