#![allow(unused_parens)]

use serde::de::{
    self, DeserializeSeed, Deserializer, IntoDeserializer, MapAccess, Visitor,
};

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

pub fn parse_query<'de, T: serde::de::Deserialize<'de>>( query: &'de str ) -> Result<T, String>
{
    let mut pairs: Vec<(String, String)> = Vec::new();

    for part in query.split( '&' )
    {
        if( part.trim().is_empty() ){ continue; }

        let mut split = part.splitn( 2, '=' );
        let raw_key = split.next().unwrap_or( "" );
        let raw_val = split.next().unwrap_or( "" );

        pairs.push( ( url_decode( raw_key ), url_decode( raw_val ) ) );
    }

    T::deserialize( QueryDeserializer { pairs: &pairs } ).map_err( |e| e.to_string() )
}

struct QueryDeserializer<'a>
{
    pairs: &'a [(String, String)],
}

impl<'de, 'a> Deserializer<'de> for QueryDeserializer<'a>
{
    type Error = de::value::Error;

    fn deserialize_any<V>( self, visitor: V ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_map( QueryMapAccess {
            pairs: self.pairs,
            index: 0,
            current_value: None,
        } )
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

struct QueryMapAccess<'a>
{
    pairs: &'a [(String, String)],
    index: usize,
    current_value: Option<&'a str>,
}

impl<'de, 'a> MapAccess<'de> for QueryMapAccess<'a>
{
    type Error = de::value::Error;

    fn next_key_seed<K>( &mut self, seed: K ) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        if( self.index >= self.pairs.len() ){ return Ok( None ); }

        let ( key, val ) = &self.pairs[self.index];
        self.current_value = Some( val.as_str() );
        self.index += 1;

        seed.deserialize( key.as_str().into_deserializer() ).map( Some )
    }

    fn next_value_seed<V>( &mut self, seed: V ) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let val = self.current_value.take().unwrap_or( "" );
        seed.deserialize( ValueDeserializer { val } )
    }
}

struct ValueDeserializer<'a>
{
    val: &'a str,
}

impl<'de, 'a> Deserializer<'de> for ValueDeserializer<'a>
{
    type Error = de::value::Error;

    fn deserialize_any<V>( self, visitor: V ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_str( self.val )
    }

    fn deserialize_option<V>( self, visitor: V ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        if( self.val.is_empty() )
        {
            visitor.visit_none()
        }
        else
        {
            visitor.visit_some( self )
        }
    }

    fn deserialize_bool<V>( self, visitor: V ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self.val.trim().to_ascii_lowercase().as_str()
        {
            "true" | "1" | "yes" => visitor.visit_bool( true ),
            "false" | "0" | "no" => visitor.visit_bool( false ),
            other => Err( de::Error::custom( format!( "invalid boolean: {}", other ) ) ),
        }
    }

    fn deserialize_u64<V>( self, visitor: V ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let n: u64 = self.val.trim().parse().map_err( de::Error::custom )?;
        visitor.visit_u64( n )
    }

    fn deserialize_i64<V>( self, visitor: V ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let n: i64 = self.val.trim().parse().map_err( de::Error::custom )?;
        visitor.visit_i64( n )
    }

    fn deserialize_f64<V>( self, visitor: V ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let n: f64 = self.val.trim().parse().map_err( de::Error::custom )?;
        visitor.visit_f64( n )
    }

    serde::forward_to_deserialize_any! {
        i8 i16 i32 i128 u8 u16 u32 u128 f32 char str string
        bytes byte_buf unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}
