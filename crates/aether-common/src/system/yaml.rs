#![allow(unused_parens)]

use webergency_stack_core::config::value::ConfigValue;
use webergency_stack_core::config::yaml::{parse_yaml, to_yaml_string as core_to_yaml_string};

pub fn config_value_to_json( val: ConfigValue ) -> serde_json::Value
{
    match val
    {
        ConfigValue::Null => serde_json::Value::Null,
        ConfigValue::Bool( b ) => serde_json::Value::Bool( b ),
        ConfigValue::Integer( i ) => serde_json::Value::Number( i.into() ),
        ConfigValue::Float( f ) => serde_json::Number::from_f64( f )
            .map( serde_json::Value::Number )
            .unwrap_or( serde_json::Value::Null ),
        ConfigValue::String( s ) => serde_json::Value::String( s ),
        ConfigValue::Array( arr ) => serde_json::Value::Array( arr.into_iter().map( config_value_to_json ).collect() ),
        ConfigValue::Object( map ) => serde_json::Value::Object(
            map.into_iter().map( |( k, v )| ( k, config_value_to_json( v ) ) ).collect()
        ),
    }
}

pub fn json_to_config_value( val: serde_json::Value ) -> ConfigValue
{
    match val
    {
        serde_json::Value::Null => ConfigValue::Null,
        serde_json::Value::Bool( b ) => ConfigValue::Bool( b ),
        serde_json::Value::Number( num ) => {
            if let Some( i ) = num.as_i64()
            {
                ConfigValue::Integer( i )
            }
            else if let Some( f ) = num.as_f64()
            {
                ConfigValue::Float( f )
            }
            else
            {
                ConfigValue::Null
            }
        }
        serde_json::Value::String( s ) => ConfigValue::String( s ),
        serde_json::Value::Array( arr ) => ConfigValue::Array( arr.into_iter().map( json_to_config_value ).collect() ),
        serde_json::Value::Object( map ) => ConfigValue::Object(
            map.into_iter().map( |( k, v )| ( k, json_to_config_value( v ) ) ).collect()
        ),
    }
}

pub fn from_yaml_str<T: serde::de::DeserializeOwned>( content: &str ) -> Result<T, String>
{
    let config_val = parse_yaml( content )?;
    let json_val = config_value_to_json( config_val );
    serde_json::from_value( json_val ).map_err( |e| e.to_string() )
}

pub fn to_yaml_string<T: serde::Serialize>( val: &T ) -> Result<String, String>
{
    let json_val = serde_json::to_value( val ).map_err( |e| e.to_string() )?;
    let config_val = json_to_config_value( json_val );
    Ok( core_to_yaml_string( &config_val ) )
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct SampleConfig
    {
        runtime: String,
        port: u16,
        enabled: bool,
    }

    #[test]
    fn test_yaml_roundtrip_with_core_parser()
    {
        let yaml = "runtime: podman\nport: 8080\nenabled: true\n";
        let cfg: SampleConfig = from_yaml_str( yaml ).unwrap();
        assert_eq!( cfg, SampleConfig {
            runtime: "podman".to_string(),
            port: 8080,
            enabled: true,
        } );

        let formatted = to_yaml_string( &cfg ).unwrap();
        assert!( formatted.contains( "runtime: podman" ) || formatted.contains( "runtime: \"podman\"" ) );
    }
}
