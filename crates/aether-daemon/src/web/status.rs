#![allow(unused_parens)]

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusCode( pub u16 );

impl StatusCode
{
    pub const OK: StatusCode = StatusCode( 200 );
    pub const CREATED: StatusCode = StatusCode( 201 );
    pub const ACCEPTED: StatusCode = StatusCode( 202 );
    pub const NO_CONTENT: StatusCode = StatusCode( 204 );
    pub const MOVED_PERMANENTLY: StatusCode = StatusCode( 301 );
    pub const FOUND: StatusCode = StatusCode( 302 );
    pub const NOT_MODIFIED: StatusCode = StatusCode( 304 );
    pub const BAD_REQUEST: StatusCode = StatusCode( 400 );
    pub const UNAUTHORIZED: StatusCode = StatusCode( 401 );
    pub const FORBIDDEN: StatusCode = StatusCode( 403 );
    pub const NOT_FOUND: StatusCode = StatusCode( 404 );
    pub const METHOD_NOT_ALLOWED: StatusCode = StatusCode( 405 );
    pub const CONFLICT: StatusCode = StatusCode( 409 );
    pub const PAYLOAD_TOO_LARGE: StatusCode = StatusCode( 413 );
    pub const TOO_MANY_REQUESTS: StatusCode = StatusCode( 429 );
    pub const INTERNAL_SERVER_ERROR: StatusCode = StatusCode( 500 );
    pub const NOT_IMPLEMENTED: StatusCode = StatusCode( 501 );
    pub const BAD_GATEWAY: StatusCode = StatusCode( 502 );
    pub const SERVICE_UNAVAILABLE: StatusCode = StatusCode( 503 );
    pub const GATEWAY_TIMEOUT: StatusCode = StatusCode( 504 );

    pub fn as_u16( &self ) -> u16
    {
        self.0
    }

    pub fn canonical_reason( &self ) -> Option<&'static str>
    {
        match self.0
        {
            200 => Some( "OK" ),
            201 => Some( "Created" ),
            202 => Some( "Accepted" ),
            204 => Some( "No Content" ),
            301 => Some( "Moved Permanently" ),
            302 => Some( "Found" ),
            304 => Some( "Not Modified" ),
            400 => Some( "Bad Request" ),
            401 => Some( "Unauthorized" ),
            403 => Some( "Forbidden" ),
            404 => Some( "Not Found" ),
            405 => Some( "Method Not Allowed" ),
            409 => Some( "Conflict" ),
            413 => Some( "Payload Too Large" ),
            429 => Some( "Too Many Requests" ),
            500 => Some( "Internal Server Error" ),
            501 => Some( "Not Implemented" ),
            502 => Some( "Bad Gateway" ),
            503 => Some( "Service Unavailable" ),
            504 => Some( "Gateway Timeout" ),
            _ => None
        }
    }
}

impl fmt::Display for StatusCode
{
    fn fmt( &self, f: &mut fmt::Formatter<'_> ) -> fmt::Result
    {
        write!( f, "{}", self.0 )
    }
}

impl From<u16> for StatusCode
{
    fn from( code: u16 ) -> Self
    {
        StatusCode( code )
    }
}
