#![allow(unused_parens)]

use std::collections::BTreeMap;
use webergency_stack_core::config::{ConfigValue, FromJson};

pub fn url_decode( input: &str ) -> String
{
    let mut out: Vec<u8> = Vec::with_capacity( input.len() );
    let bytes = input.as_bytes();
    let mut i = 0;

    while( i < bytes.len() )
    {
        if( bytes[i] == b'+' )
        {
            out.push( b' ' );
            i += 1;
        }
        else if( bytes[i] == b'%' && i + 2 < bytes.len() )
        {
            if let ( Some( h1 ), Some( h2 ) ) = ( hex_val( bytes[i + 1] ), hex_val( bytes[i + 2] ) )
            {
                out.push( ( h1 << 4 ) | h2 );
                i += 3;
            }
            else
            {
                out.push( bytes[i] );
                i += 1;
            }
        }
        else
        {
            out.push( bytes[i] );
            i += 1;
        }
    }

    String::from_utf8_lossy( &out ).into_owned()
}

fn hex_val( b: u8 ) -> Option<u8>
{
    match b
    {
        b'0'..=b'9' => Some( b - b'0' ),
        b'a'..=b'f' => Some( b - b'a' + 10 ),
        b'A'..=b'F' => Some( b - b'A' + 10 ),
        _ => None,
    }
}

pub fn parse_query<T: FromJson>( query: &str ) -> Result<T, String>
{
    let mut map = BTreeMap::new();

    for part in query.split( '&' )
    {
        if( part.trim().is_empty() ){ continue; }

        let mut split = part.splitn( 2, '=' );
        let raw_key = split.next().unwrap_or( "" );
        let raw_val = split.next().unwrap_or( "" );

        let key = url_decode( raw_key );
        let val = url_decode( raw_val );
        map.insert( key, ConfigValue::String( val ) );
    }

    T::from_json( &ConfigValue::Object( map ) )
}
