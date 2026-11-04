#![allow(unused_parens)]

use std::fmt;

pub mod header
{
    pub const AUTHORIZATION: &'static str = "authorization";
    pub const COOKIE: &'static str = "cookie";
    pub const SET_COOKIE: &'static str = "set-cookie";
    pub const HOST: &'static str = "host";
    pub const ORIGIN: &'static str = "origin";
    pub const REFERER: &'static str = "referer";
    pub const CONTENT_TYPE: &'static str = "content-type";
    pub const CONTENT_LENGTH: &'static str = "content-length";
    pub const CACHE_CONTROL: &'static str = "cache-control";
    pub const CONNECTION: &'static str = "connection";
    pub const TRANSFER_ENCODING: &'static str = "transfer-encoding";
    pub const LOCATION: &'static str = "location";
    pub const ACCESS_CONTROL_ALLOW_ORIGIN: &'static str = "access-control-allow-origin";
    pub const ACCESS_CONTROL_ALLOW_METHODS: &'static str = "access-control-allow-methods";
    pub const ACCESS_CONTROL_ALLOW_HEADERS: &'static str = "access-control-allow-headers";
    pub const ACCESS_CONTROL_ALLOW_CREDENTIALS: &'static str = "access-control-allow-credentials";
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderValue( pub String );

impl HeaderValue
{
    pub fn new( val: impl Into<String> ) -> Self
    {
        HeaderValue( val.into() )
    }

    pub fn to_str( &self ) -> Result<&str, std::convert::Infallible>
    {
        Ok( &self.0 )
    }

    pub fn as_str( &self ) -> &str
    {
        &self.0
    }
}

impl fmt::Display for HeaderValue
{
    fn fmt( &self, f: &mut fmt::Formatter<'_> ) -> fmt::Result
    {
        write!( f, "{}", self.0 )
    }
}

impl<T: Into<String>> From<T> for HeaderValue
{
    fn from( val: T ) -> Self
    {
        HeaderValue( val.into() )
    }
}

impl std::str::FromStr for HeaderValue
{
    type Err = std::convert::Infallible;

    fn from_str( s: &str ) -> Result<Self, Self::Err>
    {
        Ok( HeaderValue( s.to_string() ) )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderMap
{
    entries: Vec<(String, HeaderValue)>,
}

impl HeaderMap
{
    pub fn new() -> Self
    {
        Self { entries: Vec::new() }
    }

    pub fn get( &self, name: &str ) -> Option<&HeaderValue>
    {
        self.entries
            .iter()
            .find( |( k, _ )| k.eq_ignore_ascii_case( name ) )
            .map( |( _, v )| v )
    }

    pub fn insert( &mut self, name: impl Into<String>, value: impl Into<HeaderValue> )
    {
        let key = name.into();
        let val = value.into();

        if let Some( entry ) = self.entries.iter_mut().find( |( k, _ )| k.eq_ignore_ascii_case( &key ) )
        {
            entry.1 = val;
        }
        else
        {
            self.entries.push( ( key, val ) );
        }
    }

    pub fn append( &mut self, name: impl Into<String>, value: impl Into<HeaderValue> )
    {
        self.entries.push( ( name.into(), value.into() ) );
    }

    pub fn iter( &self ) -> impl Iterator<Item = (&str, &HeaderValue)>
    {
        self.entries.iter().map( |( k, v )| ( k.as_str(), v ) )
    }

    pub fn contains_key( &self, name: &str ) -> bool
    {
        self.entries.iter().any( |( k, _ )| k.eq_ignore_ascii_case( name ) )
    }

    pub fn remove( &mut self, name: &str ) -> Option<HeaderValue>
    {
        if let Some( pos ) = self.entries.iter().position( |( k, _ )| k.eq_ignore_ascii_case( name ) )
        {
            Some( self.entries.remove( pos ).1 )
        }
        else
        {
            None
        }
    }
}

impl<K: Into<String>, V: Into<HeaderValue>, const N: usize> From<[(K, V); N]> for HeaderMap
{
    fn from( arr: [(K, V); N] ) -> Self
    {
        let mut map = HeaderMap::new();

        for ( k, v ) in arr
        {
            map.append( k, v );
        }

        map
    }
}
