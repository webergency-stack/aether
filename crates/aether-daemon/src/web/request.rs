#![allow(unused_parens)]

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt;
use crate::web::headers::HeaderMap;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Method( pub String );

impl Method
{
    pub const GET: Method = Method( String::new() );
    pub const POST: Method = Method( String::new() );
    pub const PUT: Method = Method( String::new() );
    pub const DELETE: Method = Method( String::new() );
    pub const HEAD: Method = Method( String::new() );
    pub const OPTIONS: Method = Method( String::new() );
    pub const PATCH: Method = Method( String::new() );

    pub fn as_str( &self ) -> &str
    {
        if( self.0.is_empty() )
        {
            // Placeholder for const variants
            return "";
        }

        &self.0
    }
}

impl Method
{
    pub fn get() -> Self
    {
        Method( "GET".to_string() )
    }

    pub fn post() -> Self
    {
        Method( "POST".to_string() )
    }

    pub fn put() -> Self
    {
        Method( "PUT".to_string() )
    }

    pub fn delete() -> Self
    {
        Method( "DELETE".to_string() )
    }

    pub fn head() -> Self
    {
        Method( "HEAD".to_string() )
    }

    pub fn options() -> Self
    {
        Method( "OPTIONS".to_string() )
    }

    pub fn patch() -> Self
    {
        Method( "PATCH".to_string() )
    }
}

impl PartialEq<Method> for &str
{
    fn eq( &self, other: &Method ) -> bool
    {
        self.eq_ignore_ascii_case( other.as_str() )
    }
}

impl PartialEq<&str> for Method
{
    fn eq( &self, other: &&str ) -> bool
    {
        self.as_str().eq_ignore_ascii_case( *other )
    }
}

impl PartialEq<str> for Method
{
    fn eq( &self, other: &str ) -> bool
    {
        self.as_str().eq_ignore_ascii_case( other )
    }
}

impl fmt::Display for Method
{
    fn fmt( &self, f: &mut fmt::Formatter<'_> ) -> fmt::Result
    {
        write!( f, "{}", self.as_str() )
    }
}

impl From<&str> for Method
{
    fn from( s: &str ) -> Self
    {
        Method( s.to_uppercase() )
    }
}

impl From<String> for Method
{
    fn from( s: String ) -> Self
    {
        Method( s.to_uppercase() )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uri
{
    raw: String,
    path_len: usize,
}

impl Uri
{
    pub fn new( raw: impl Into<String> ) -> Self
    {
        let raw = raw.into();
        let path_len = raw.find( '?' ).unwrap_or( raw.len() );

        Uri { raw, path_len }
    }

    pub fn path( &self ) -> &str
    {
        &self.raw[..self.path_len]
    }

    pub fn query( &self ) -> Option<&str>
    {
        if( self.path_len < self.raw.len() )
        {
            Some( &self.raw[self.path_len + 1..] )
        }
        else
        {
            None
        }
    }

    pub fn as_str( &self ) -> &str
    {
        &self.raw
    }
}

impl fmt::Display for Uri
{
    fn fmt( &self, f: &mut fmt::Formatter<'_> ) -> fmt::Result
    {
        write!( f, "{}", self.raw )
    }
}

impl From<&str> for Uri
{
    fn from( s: &str ) -> Self
    {
        Uri::new( s )
    }
}

impl From<String> for Uri
{
    fn from( s: String ) -> Self
    {
        Uri::new( s )
    }
}

#[derive(Default)]
pub struct Extensions
{
    map: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
}

impl Extensions
{
    pub fn new() -> Self
    {
        Self { map: HashMap::new() }
    }

    pub fn insert<T: Send + Sync + 'static>( &mut self, val: T ) -> Option<T>
    {
        self.map
            .insert( TypeId::of::<T>(), Box::new( val ) )
            .and_then( |b| b.downcast::<T>().ok() )
            .map( |b| *b )
    }

    pub fn get<T: Send + Sync + 'static>( &self ) -> Option<&T>
    {
        self.map
            .get( &TypeId::of::<T>() )
            .and_then( |b| b.downcast_ref::<T>() )
    }

    pub fn get_mut<T: Send + Sync + 'static>( &mut self ) -> Option<&mut T>
    {
        self.map
            .get_mut( &TypeId::of::<T>() )
            .and_then( |b| b.downcast_mut::<T>() )
    }

    pub fn remove<T: Send + Sync + 'static>( &mut self ) -> Option<T>
    {
        self.map
            .remove( &TypeId::of::<T>() )
            .and_then( |b| b.downcast::<T>().ok() )
            .map( |b| *b )
    }
}

impl fmt::Debug for Extensions
{
    fn fmt( &self, f: &mut fmt::Formatter<'_> ) -> fmt::Result
    {
        f.debug_struct( "Extensions" ).finish()
    }
}

#[derive(Default)]
pub struct Request
{
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub extensions: Extensions,
}

impl Request
{
    pub fn new( method: Method, uri: Uri ) -> Self
    {
        Self {
            method,
            uri,
            headers: HeaderMap::new(),
            body: Vec::new(),
            extensions: Extensions::new(),
        }
    }

    pub fn builder() -> RequestBuilder
    {
        RequestBuilder::new()
    }

    pub fn method( &self ) -> &Method
    {
        &self.method
    }

    pub fn uri( &self ) -> &Uri
    {
        &self.uri
    }

    pub fn headers( &self ) -> &HeaderMap
    {
        &self.headers
    }

    pub fn headers_mut( &mut self ) -> &mut HeaderMap
    {
        &mut self.headers
    }

    pub fn body( &self ) -> &[u8]
    {
        &self.body
    }

    pub fn into_body( self ) -> Vec<u8>
    {
        self.body
    }

    pub fn extensions( &self ) -> &Extensions
    {
        &self.extensions
    }

    pub fn extensions_mut( &mut self ) -> &mut Extensions
    {
        &mut self.extensions
    }
}

impl Default for Method
{
    fn default() -> Self
    {
        Method( "GET".to_string() )
    }
}

impl Default for Uri
{
    fn default() -> Self
    {
        Uri::new( "/" )
    }
}

pub struct RequestBuilder
{
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    extensions: Extensions,
}

impl RequestBuilder
{
    pub fn new() -> Self
    {
        Self {
            method: Method::get(),
            uri: Uri::new( "/" ),
            headers: HeaderMap::new(),
            extensions: Extensions::new(),
        }
    }

    pub fn method( mut self, method: impl Into<Method> ) -> Self
    {
        self.method = method.into();
        self
    }

    pub fn uri( mut self, uri: impl Into<Uri> ) -> Self
    {
        self.uri = uri.into();
        self
    }

    pub fn header( mut self, key: impl Into<String>, value: impl Into<String> ) -> Self
    {
        self.headers.append( key, value.into() );
        self
    }

    pub fn extension<T: Send + Sync + 'static>( mut self, val: T ) -> Self
    {
        self.extensions.insert( val );
        self
    }

    pub fn body( self, body: impl Into<Vec<u8>> ) -> Result<Request, std::convert::Infallible>
    {
        Ok( Request {
            method: self.method,
            uri: self.uri,
            headers: self.headers,
            body: body.into(),
            extensions: self.extensions,
        } )
    }
}
