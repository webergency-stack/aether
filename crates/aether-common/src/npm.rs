use std::collections::HashMap;
use crate::system::{NpmConfig, NpmRegistryConfig};

pub struct NpmClient
{
    registries: HashMap<String, NpmRegistryConfig>,
    organizations: HashMap<String, String>,
}

impl NpmClient
{
    pub fn from_config( config: &NpmConfig ) -> Self
    {
        Self {
            registries: config.registries.clone(),
            organizations: config.organizations.clone(),
        }
    }

    /// Resolves the registry URL and optional auth token for a package.
    /// Falls back to the public npm registry if no match is found.
    pub fn resolve_registry( &self, package: &str ) -> (String, Option<String>)
    {
        let mut npm_scope = "default".to_string();
        if package.starts_with( '@' )
        {
            if let Some( slash ) = package.find( '/' )
            {
                npm_scope = package[..slash].to_string();
            }
        }

        let lookup_key = npm_scope.strip_prefix( '@' ).unwrap_or( &npm_scope );
        let registry_name = self.organizations.get( lookup_key )
            .or_else( || self.organizations.get( "default" ) );

        if let Some( reg_name ) = registry_name
        {
            if let Some( reg ) = self.registries.get( reg_name )
            {
                return ( reg.url.clone(), reg.token.clone() );
            }
        }

        // Default public fallback
        ( "https://registry.npmjs.org".to_string(), None )
    }

    /// URL-encodes the package name if it is a scoped package (e.g. @org/pkg -> @org%2Fpkg).
    fn encode_package_url( registry_url: &str, package: &str ) -> String
    {
        let registry_clean = registry_url.trim_end_matches( '/' );
        if package.starts_with( '@' )
        {
            if let Some( slash ) = package.find( '/' )
            {
                let scope = &package[..slash];
                let name = &package[slash + 1..];
                return format!( "{}/{}%2F{}", registry_clean, scope, name );
            }
        }
        format!( "{}/{}", registry_clean, package )
    }

    /// Fetches package metadata from the resolved registry.
    pub fn view( &self, package: &str ) -> Result<serde_json::Value, String>
    {
        let (registry_url, token) = self.resolve_registry( package );
        let url = Self::encode_package_url( &registry_url, package );

        let mut req = ureq::get( &url )
            .set( "Accept", "application/json" );

        if let Some( ref tok ) = token
        {
            req = req.set( "Authorization", &format!( "Bearer {}", tok ) );
        }

        match req.call()
        {
            Ok( resp ) => {
                resp.into_json::<serde_json::Value>()
                    .map_err( |e| format!( "Failed to parse JSON response: {}", e ) )
            }
            Err( ureq::Error::Status( code, resp ) ) => {
                let err_detail = resp.into_string().unwrap_or_default();
                Err( format!( "Registry returned status code {} (response: {})", code, err_detail ) )
            }
            Err( e ) => {
                Err( format!( "HTTP request failed: {}", e ) )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_npm_view_public() {
        let config = NpmConfig::default();
        let client = NpmClient::from_config(&config);
        let res = client.view("express");
        println!("Result: {:?}", res);
        assert!(res.is_ok());
    }
}
