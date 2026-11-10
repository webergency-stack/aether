#![allow(unused_parens)]

use webergency_stack_core::codec::traits::{ToJson, FromJson};
use webergency_stack_core::codec::yaml::{parse_yaml, to_yaml_string as core_to_yaml_string};

pub fn from_yaml_str<T: FromJson>( content: &str ) -> Result<T, String>
{
    let config_val = parse_yaml( content ).map_err( |e| e.to_string() )?;
    T::from_json( &config_val ).map_err( |e| e.to_string() )
}

pub fn to_yaml_string<T: ToJson>( val: &T ) -> Result<String, String>
{
    let config_val = val.to_json();
    Ok( core_to_yaml_string( &config_val ) )
}

#[cfg(test)]
mod tests
{
    use super::*;
    use webergency_stack_core::codec::ConfigValue;

    #[derive(Debug, PartialEq)]
    struct SampleConfig
    {
        runtime: String,
        port: u16,
        enabled: bool,
    }

    impl ToJson for SampleConfig
    {
        fn to_json( &self ) -> ConfigValue
        {
            webergency_stack_core::json!( {
                "runtime": self.runtime,
                "port": self.port,
                "enabled": self.enabled
            } )
        }
    }

    impl FromJson for SampleConfig
    {
        fn from_json( val: &ConfigValue ) -> Result<Self, webergency_stack_core::error::CodecError>
        {
            Ok( Self {
                runtime: val.get_as( "runtime" )?,
                port: val.get_as( "port" )?,
                enabled: val.get_as( "enabled" )?,
            } )
        }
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
