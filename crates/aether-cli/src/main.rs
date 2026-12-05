#![allow(unused_parens)]

use webergency_stack_core::cli::tui::{format_bytes, format_rss_kb, run_tui_app};
use webergency_stack_core::cli::{
    ArgSpec, AsciiTable, CliApp, CliArgs, CommandSpec, FlagSpec, KeyValueList, OutputFormat,
    TableColumn, prompt_confirm, prompt_input,
};
use webergency_stack_core::codec::{ConfigValue, ToJson, json as json_codec, yaml as yaml_codec};

mod capabilities;
mod client;
mod editor;
mod terminal;
mod types;

use terminal::TerminalManager;

fn print_formatted_value(val: &ConfigValue, format: OutputFormat) {
    match format {
        OutputFormat::Yaml => {
            print!("{}", yaml_codec::to_string(val));
        }
        _ => {
            println!("{}", json_codec::to_string_pretty(val));
        }
    }
}

pub(crate) fn filter_log_lines_by_regex(lines: Vec<String>, grep: Option<&str>) -> Vec<String> {
    let Some(pattern) = grep else {
        return lines;
    };
    if pattern.is_empty() {
        return lines;
    }
    let matcher = webergency_stack_core::cli::tui::RegexMatcher::new(pattern);
    lines
        .into_iter()
        .filter(|line| matcher.is_match(&webergency_stack_core::cli::tui::strip_ansi(line)))
        .collect()
}

fn build_cli_app() -> CliApp {
    let token_flag = || {
        FlagSpec::value(
            Some('t'),
            "token",
            "token",
            "API Bearer token (or set AETHER_API_TOKEN)",
        )
    };

    CliApp::new(
        "aether",
        "Aether CLI",
        env!("CARGO_PKG_VERSION"),
        "Container Micro-PaaS & Pod Manager",
    )
    .with_tui_mode(true)
    .with_config_ext("yml")
    .with_global_flag(token_flag())
    .with_global_flag(FlagSpec::boolean(None, "json", "Output in JSON format"))
    .with_global_flag(FlagSpec::boolean(None, "yaml", "Output in YAML format"))
    .with_global_flag(FlagSpec::value(
        None,
        "format",
        "fmt",
        "Output format (table, json, yaml, quiet)",
    ))
    .with_global_flag(FlagSpec::boolean(
        Some('q'),
        "quiet",
        "Quiet mode (minimal ID/token output)",
    ))
    // Instance Management
    .with_command(
        CommandSpec::new(
            "ps",
            "List running instances, status, health & resource usage",
        )
        .with_aliases(["list"])
        .with_category("Instance Management")
        .with_description(
            "List all registered instances, container status, health, resource usage, and ports.",
        ),
    )
    .with_command(
        CommandSpec::new("logs", "View or stream instance stdout/stderr logs")
            .with_category("Instance Management")
            .with_description("View or stream stdout and stderr logs from an instance container.")
            .with_arg(ArgSpec::required(
                "id_or_name",
                "Instance ID or pod name (required)",
            ))
            .with_flag(FlagSpec::boolean(
                Some('f'),
                "follow",
                "Follow log output in real-time via Server-Sent Events (SSE)",
            ))
            .with_flag(FlagSpec::value(
                Some('r'),
                "replica",
                "N",
                "Filter logs for a specific replica or worker index (e.g. 0)",
            ))
            .with_flag(FlagSpec::value(
                Some('n'),
                "lines",
                "N",
                "Number of historical lines to fetch (default: 50)",
            ))
            .with_flag(FlagSpec::value(
                Some('g'),
                "grep",
                "REGEX",
                "Filter log lines by regular expression",
            ))
            .with_flag(FlagSpec::boolean(
                None,
                "no-color",
                "Disable colored timestamps and error highlighting",
            ))
            .with_example("aether logs pod-test")
            .with_example("aether logs sbkfkv -n 100")
            .with_example("aether logs sbkfkv --grep \"ERROR|WARN\"")
            .with_example("aether logs sbkfkv --replica 0 -f"),
    )
    .with_command(
        CommandSpec::new("start", "Start a stopped pod instance")
            .with_category("Instance Management")
            .with_description("Start a stopped instance container pod.")
            .with_arg(ArgSpec::required(
                "id_or_name",
                "Instance ID or pod name (required)",
            ))
            .with_example("aether start pod-test"),
    )
    .with_command(
        CommandSpec::new("stop", "Stop a running pod instance")
            .with_category("Instance Management")
            .with_description("Stop a running instance container pod gracefully.")
            .with_arg(ArgSpec::required(
                "id_or_name",
                "Instance ID or pod name (required)",
            ))
            .with_example("aether stop pod-test"),
    )
    .with_command(
        CommandSpec::new("restart", "Restart a pod instance")
            .with_category("Instance Management")
            .with_description(
                "Restart an instance container pod. Defaults to Zero-Downtime Blue-Green restart when running uninterrupted.",
            )
            .with_arg(ArgSpec::required(
                "id_or_name",
                "Instance ID or pod name (required)",
            ))
            .with_flag(FlagSpec::boolean(
                Some('f'),
                "hard",
                "Force in-place restart: kills existing pod first before starting fresh",
            ))
            .with_flag(FlagSpec::boolean(
                None,
                "blue-green",
                "Force zero-downtime blue-green rollout (verifies /health before cutover)",
            ))
            .with_example("aether restart pod-test")
            .with_example("aether restart sbkfkv --hard")
            .with_example("aether restart sbkfkv --blue-green"),
    )
    .with_command(
        CommandSpec::new("enable", "Enable instance to auto-restart on daemon reboot")
            .with_category("Instance Management")
            .with_description(
                "Enable an instance so it automatically starts whenever the daemon boots or restarts.",
            )
            .with_arg(ArgSpec::required(
                "id_or_name",
                "Instance ID or pod name (required)",
            ))
            .with_example("aether enable pod-test"),
    )
    .with_command(
        CommandSpec::new(
            "disable",
            "Disable instance auto-restart on daemon reboot",
        )
        .with_category("Instance Management")
        .with_description(
            "Disable an instance from auto-restarting when the daemon boots or restarts.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        ))
        .with_example("aether disable pod-test"),
    )
    .with_command(
        CommandSpec::new(
            "scale",
            "Dynamically rescale replica count with zero-downtime blue-green cutover",
        )
        .with_category("Instance Management")
        .with_description(
            "Dynamically scale an instance's replica count with zero downtime via blue-green cutover.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        ))
        .with_arg(ArgSpec::required(
            "count",
            "Target replica count (1 - 32, required)",
        ))
        .with_flag(FlagSpec::value(
            Some('m'),
            "mode",
            "mode",
            "Scaling mode: 'process' (multi-worker in 1 container) or 'pod' (multi-container)",
        ))
        .with_example("aether scale sbkfkv 4")
        .with_example("aether scale my-service 2 --mode pod"),
    )
    .with_command(
        CommandSpec::new(
            "replicas",
            "Inspect individual replica slots, endpoints & metrics",
        )
        .with_aliases(["replica", "reps"])
        .with_category("Instance Management")
        .with_description(
            "Inspect individual replica slots, IP:port endpoints, container names, status, and resource metrics.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        ))
        .with_example("aether replicas pod-test"),
    )
    .with_command(
        CommandSpec::new(
            "update",
            "Upgrade or downgrade pod with zero downtime & config merge",
        )
        .with_category("Instance Management")
        .with_description(
            "Upgrade or downgrade a pod instance with zero-downtime Blue-Green deployment and interactive or automated configuration reconciliation.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name to update (required)",
        ))
        .with_arg(ArgSpec::optional(
            "version",
            "Target version to deploy (e.g. '1.0.8' or 'latest', defaults to 'latest')",
        ))
        .with_flag(FlagSpec::boolean(
            Some('y'),
            "yes",
            "Non-interactive headless mode (fails fast if required env vars are missing)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "env",
            "KEY=VAL",
            "Supply environment variable override (repeatable)",
        ))
        .with_example("aether update pod-test latest")
        .with_example("aether update pod-test 1.0.8 -y"),
    )
    // Security & Firewall (Egress)
    .with_command(
        CommandSpec::new(
            "allow",
            "Allow outbound egress for domains and IPs/CIDRs",
        )
        .with_category("Security & Firewall (Egress)")
        .with_description(
            "Add domains, wildcard patterns, IP addresses, or CIDR subnets to the instance egress allowlist.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        ))
        .with_arg(ArgSpec::optional(
            "entries...",
            "Domains (e.g. google.com, api.stripe.com:80,443) and/or IPs/CIDRs",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "remove",
            "Remove the specified entries instead of adding them",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "restart",
            "Trigger a zero-downtime blue-green restart after updating",
        ))
        .with_example("aether allow pod-test google.com *.ramp.global 123.232.22.21")
        .with_example("aether allow pod-test api.stripe.com:80,443,8000-8080 10.0.0.0/8:5432"),
    )
    .with_command(
        CommandSpec::new(
            "disallow",
            "Disallow outbound egress for domains and IPs/CIDRs",
        )
        .with_aliases(["deny"])
        .with_category("Security & Firewall (Egress)")
        .with_description(
            "Remove domains, IP addresses, or CIDR subnets from the instance egress allowlist.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        ))
        .with_arg(ArgSpec::required(
            "entries...",
            "Domains and/or IPs to remove from the allowlist",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "restart",
            "Trigger a zero-downtime blue-green restart after updating",
        ))
        .with_example("aether disallow pod-test google.com 123.232.22.21"),
    )
    .with_command(
        CommandSpec::new(
            "allowlist",
            "Inspect allowed egress domains, IPs & CIDR subnets",
        )
        .with_category("Security & Firewall (Egress)")
        .with_description(
            "Inspect all allowed egress domains, IP addresses, and CIDR subnets for an instance.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        )),
    )
    .with_command(
        CommandSpec::new(
            "egress",
            "Inspect or stream outbound network activity (domains & IPs)",
        )
        .with_category("Security & Firewall (Egress)")
        .with_description(
            "View or stream outbound network activity (DNS domain queries & direct IP connections) recorded in the instance's dedicated egress log.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        ))
        .with_flag(FlagSpec::boolean(
            Some('f'),
            "follow",
            "Follow / stream egress network events in real time",
        ))
        .with_flag(FlagSpec::value(
            Some('n'),
            "lines",
            "N",
            "Number of recent log lines to display (default: 50)",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "blocked",
            "Filter to only show BLOCKED / denied attempts",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "allowed",
            "Filter to only show ALLOWED attempts",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "dns",
            "Filter to only show DNS domain lookups",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "ip",
            "Filter to only show direct IP connection attempts",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "raw",
            "Print raw unformatted log lines",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "no-color",
            "Disable ANSI terminal colors",
        ))
        .with_example("aether egress pod-test -f")
        .with_example("aether egress pod-test --blocked"),
    )
    // Maintenance & Storage
    .with_command(
        CommandSpec::new(
            "backup",
            "Create, list, verify, or prune instance backup archives",
        )
        .with_category("Maintenance & Storage")
        .with_description(
            "Create a snapshot backup archive of an instance's configuration and persistent storage, or list, verify, or prune managed backup archives.",
        )
        .with_arg(ArgSpec::optional(
            "id_or_name",
            "Instance ID or pod name (required unless --list, --verify, or --prune is passed)",
        ))
        .with_flag(FlagSpec::boolean(
            Some('l'),
            "list",
            "List managed backup archives in /var/lib/aether/backups/",
        ))
        .with_flag(FlagSpec::value(
            None,
            "verify",
            "path",
            "Verify backup archive integrity and inspect manifest",
        ))
        .with_flag(FlagSpec::value(
            None,
            "prune",
            "N",
            "Prune oldest backup archives keeping the N newest",
        ))
        .with_flag(FlagSpec::value(
            None,
            "passphrase",
            "pwd",
            "Optional passphrase to encrypt the backup with AES-256-GCM",
        ))
        .with_example("aether backup pod-test")
        .with_example("aether backup --list"),
    )
    .with_command(
        CommandSpec::new(
            "backups",
            "List managed backup archives in /var/lib/aether/backups/",
        )
        .with_category("Maintenance & Storage")
        .with_description("List all managed backup archives stored in /var/lib/aether/backups/.")
        .with_example("aether backups"),
    )
    .with_command(
        CommandSpec::new("restore", "Restore an instance from a backup archive")
            .with_category("Maintenance & Storage")
            .with_description("Restore an instance from a backup archive file.")
            .with_arg(ArgSpec::required(
                "path",
                "Path to the backup archive (required)",
            ))
            .with_flag(FlagSpec::value(
                None,
                "passphrase",
                "pwd",
                "Decryption passphrase if the backup was encrypted",
            ))
            .with_example("aether restore /var/lib/aether/backups/sbkfkv_backup.tar.gz"),
    )
    .with_command(
        CommandSpec::new(
            "prune",
            "Prune orphaned instances, configs, certs & containers",
        )
        .with_category("Maintenance & Storage")
        .with_description(
            "Prune orphaned instances, stale configurations, unused container images, and unshared SSL certs.",
        )
        .with_flag(FlagSpec::boolean(
            None,
            "dry-run",
            "Preview resources that would be deleted without modifying system",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "all",
            "Prune everything including unused container images and unshared certs",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "images",
            "Include unused container images in prune",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "certs",
            "Include unshared SSL certificates in prune",
        ))
        .with_flag(FlagSpec::boolean(
            Some('y'),
            "yes",
            "Skip confirmation prompt",
        ))
        .with_example("aether prune --dry-run")
        .with_example("aether prune --all -y"),
    )
    // Daemon Lifecycle & System
    .with_command(
        CommandSpec::new(
            "install",
            "Install aether-daemon service, directories & default config",
        )
        .with_category("Daemon Lifecycle & System")
        .with_description(
            "Install the aether-daemon service unit (systemd on Linux, launchd on macOS), initialize directories, and optionally start the daemon.",
        )
        .with_flag(FlagSpec::boolean(None, "system", "Install as system-wide service"))
        .with_flag(FlagSpec::boolean(None, "user", "Install as user-scoped service"))
        .with_flag(FlagSpec::value(None, "bin", "path", "Custom daemon binary path"))
        .with_flag(FlagSpec::boolean(None, "start", "Start service immediately after install")),
    )
    .with_command(
        CommandSpec::new(
            "uninstall",
            "Stop and uninstall aether-daemon service (--purge to delete data)",
        )
        .with_category("Daemon Lifecycle & System")
        .with_description(
            "Stop and uninstall the aether-daemon service unit. Pass --purge to remove data, config, and logs.",
        )
        .with_flag(FlagSpec::boolean(
            None,
            "purge",
            "Remove all data, configuration, and log directories",
        ))
        .with_flag(FlagSpec::boolean(
            Some('y'),
            "yes",
            "Skip confirmation prompt",
        )),
    )
    .with_command(
        CommandSpec::new(
            "user",
            "Manage multi-tenant users and fine-grained roles/permissions",
        )
        .with_category("Daemon Lifecycle & System")
        .with_arg(ArgSpec::required("action", "create | list | remove")),
    )
    .with_command(
        CommandSpec::new(
            "apikey",
            "Manage scoped API keys for metrics, pod ops, or tenant admin",
        )
        .with_aliases(["apikeys"])
        .with_category("Daemon Lifecycle & System")
        .with_arg(ArgSpec::required("action", "create | list | revoke")),
    )
    .with_command(
        CommandSpec::new(
            "metrics",
            "Fetch tenant-scoped or global pod & host metrics",
        )
        .with_category("Daemon Lifecycle & System"),
    )
    .with_command(
        CommandSpec::new(
            "dev",
            "Create a custom OCI/dev container with repo bind mounts & egress filtering",
        )
        .with_aliases(["create-custom"])
        .with_category("Instance Management")
        .with_description(
            "Create a sandboxed custom container from any OCI/Podman image without npm bundling, with direct host repository bind mounts, port routing, and strict DNS/nftables egress filtering.",
        )
        .with_arg(ArgSpec::required("name", "Instance name (required)"))
        .with_flag(FlagSpec::value(
            None,
            "image",
            "image_ref",
            "Container image (e.g. node:22-bookworm, ubuntu:24.04); optional if --dockerfile is set",
        ))
        .with_flag(FlagSpec::value(
            Some('f'),
            "dockerfile",
            "path",
            "Build container image once from this Dockerfile before creating the sandbox",
        ))
        .with_flag(FlagSpec::value(
            None,
            "context",
            "dir",
            "Build context directory for --dockerfile (defaults to Dockerfile's directory)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "mount",
            "host:container[:opts]",
            "Bind mount(s), comma-separated or repeated (e.g. /path/repo:/workspace:rw)",
        ))
        .with_flag(FlagSpec::value(
            Some('w'),
            "workdir",
            "path",
            "Working directory inside the container (e.g. /workspace)",
        ))
        .with_flag(FlagSpec::value(
            Some('p'),
            "port",
            "port:target",
            "Port mapping(s), comma-separated or repeated (e.g. 3000:dev.local)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "allow-domain",
            "domain",
            "Allowed egress domain(s), comma-separated or repeated",
        ))
        .with_flag(FlagSpec::value(
            None,
            "allow-ip",
            "ip[:port]",
            "Allowed egress IP(s), comma-separated or repeated",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "no-start",
            "Create instance without starting it immediately",
        ))
        .with_example(
            "aether dev my-api --image node:22-bookworm --mount /srv/repo:/workspace:rw --workdir /workspace --port 3000:dev.local --allow-domain registry.npmjs.org,github.com",
        ),
    )
    .with_command(
        CommandSpec::new(
            "exec",
            "Run an interactive shell or command inside a running pod container",
        )
        .with_category("Instance Management")
        .with_arg(ArgSpec::required("id_or_name", "Instance ID or pod name"))
        .with_example("aether exec my-api -- bash")
        .with_example("aether exec my-api -- npm test"),
    )
    .with_command(
        CommandSpec::new(
            "up",
            "Build (if needed) and start a dev container from ./aether.yml",
        )
        .with_category("Instance Management")
        .with_flag(FlagSpec::value(
            Some('f'),
            "file",
            "path",
            "Path to aether.yml (default: ./aether.yml)",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "build",
            "Force rebuild of Dockerfile image even if it already exists",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "recreate",
            "Remove and recreate the instance from aether.yml if it already exists",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "no-start",
            "Create instance without starting it immediately",
        ))
        .with_example("aether up")
        .with_example("aether up --build --recreate"),
    )
    .with_command(
        CommandSpec::new(
            "down",
            "Stop the dev container defined in ./aether.yml (or by name/ID)",
        )
        .with_category("Instance Management")
        .with_arg(ArgSpec::optional(
            "id_or_name",
            "Optional instance ID or name (defaults to name in ./aether.yml)",
        ))
        .with_flag(FlagSpec::value(
            Some('f'),
            "file",
            "path",
            "Path to aether.yml (default: ./aether.yml)",
        ))
        .with_example("aether down"),
    )
    .with_command(
        CommandSpec::new(
            "shell",
            "Open an interactive shell inside the container from ./aether.yml (or by name/ID)",
        )
        .with_aliases(["sh"])
        .with_category("Instance Management")
        .with_arg(ArgSpec::optional(
            "id_or_name",
            "Optional instance ID or name (defaults to name in ./aether.yml)",
        ))
        .with_flag(FlagSpec::value(
            Some('f'),
            "file",
            "path",
            "Path to aether.yml (default: ./aether.yml)",
        ))
        .with_example("aether shell")
        .with_example("aether shell -- npm test"),
    )
    .with_standard_admin_commands()
}

fn print_general_help() {
    print!("{}", build_cli_app().render_general_help());
}

fn print_subcommand_help(cmd: &str) {
    let app = build_cli_app();
    if let Some(help) = app.render_subcommand_help(cmd) {
        print!("{}", help);
    } else {
        println!(
            "No specific help available for '{}'.\nRun 'aether help' for a list of available commands.",
            cmd
        );
    }
}

fn handle_subcommands(args: &[String]) -> bool {
    if args.len() <= 1 {
        return false;
    }

    let app = build_cli_app();
    let top_parsed = app.parse_args(args.iter().skip(1));
    let out_fmt = top_parsed.output_format();

    match args[1].as_str() {
        "up" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("up");
                std::process::exit(0);
            }
            let mut manifest_path = "aether.yml".to_string();
            let mut force_build = false;
            let mut recreate = false;
            let mut start = true;
            let mut custom_token: Option<String> = None;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "-f" | "--file" if i + 1 < args.len() => {
                        manifest_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--build" => {
                        force_build = true;
                        i += 1;
                    }
                    "--recreate" => {
                        recreate = true;
                        i += 1;
                    }
                    "--no-start" => {
                        start = false;
                        i += 1;
                    }
                    "-t" | "--token" if i + 1 < args.len() => {
                        custom_token = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown argument for 'aether up': {}", other);
                        std::process::exit(1);
                    }
                }
            }

            let spec = match load_local_dev_manifest(std::path::Path::new(&manifest_path)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            };

            let tool = aether_common::system::load_daemon_config().runtime;
            let tool = if tool.trim().is_empty() {
                "podman".to_string()
            } else {
                tool
            };

            if let Some(ref df_path) = spec.dockerfile {
                let image_exists = std::process::Command::new(&tool)
                    .args(["image", "inspect", &spec.image])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);

                if force_build || !image_exists {
                    let ctx = spec
                        .context
                        .as_deref()
                        .unwrap_or(".");
                    println!(
                        "Building image '{}' from '{}' (context: {})...",
                        spec.image, df_path, ctx
                    );
                    let status = std::process::Command::new(&tool)
                        .args(["build", "-t", &spec.image, "-f", df_path, ctx])
                        .status();
                    match status {
                        Ok(s) if s.success() => {}
                        Ok(s) => {
                            eprintln!(
                                "Image build failed with exit code {}",
                                s.code().unwrap_or(1)
                            );
                            std::process::exit(1);
                        }
                        Err(e) => {
                            eprintln!("Failed to run '{} build': {}", tool, e);
                            std::process::exit(1);
                        }
                    }
                }
            }

            let client = client::DaemonClient::with_token(custom_token);
            if let Ok(existing_id) = client.resolve_instance_id(&spec.name) {
                if recreate {
                    println!("Recreating existing instance '{}' ({})...", spec.name, existing_id);
                    let _ = client.stop_instance_by_id(&existing_id);
                    if let Err(e) = client.remove_instance(&existing_id) {
                        eprintln!("Failed to remove existing instance: {}", e);
                        std::process::exit(1);
                    }
                } else {
                    let mut allow_entries = spec.allowed_domains.clone();
                    allow_entries.extend(spec.allowed_ips.iter().cloned());
                    if !allow_entries.is_empty()
                        && let Err(e) = client.update_instance_allowlist(
                            &existing_id,
                            Some(allow_entries),
                            None,
                        )
                    {
                        eprintln!("Warning: could not sync allowlist: {}", e);
                    }
                    if start {
                        if let Err(e) = client.restart_instance(&existing_id, None)
                            && let Err(e2) = client.start_instance_by_id(&existing_id)
                        {
                            eprintln!("Failed to start instance '{}': {} / {}", spec.name, e, e2);
                            std::process::exit(1);
                        }
                        println!(
                            "Instance '{}' ({}) is up. Attach with: aether shell",
                            spec.name, existing_id
                        );
                    } else {
                        println!("Instance '{}' ({}) already exists.", spec.name, existing_id);
                    }
                    std::process::exit(0);
                }
            }

            match client.create_custom_instance(
                &spec.name,
                &spec.image,
                &spec.command,
                &spec.mounts,
                spec.workdir.as_deref(),
                &spec.ports,
                &spec.allowed_domains,
                &spec.allowed_ips,
                start,
            ) {
                Ok(created_id) => {
                    println!(
                        "Instance '{}' is up (id: {}, image: {}).",
                        spec.name, created_id, spec.image
                    );
                    if start {
                        println!("Attach with: aether shell");
                    }
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Failed to start '{}': {}", spec.name, e);
                    std::process::exit(1);
                }
            }
        }
        "down" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("down");
                std::process::exit(0);
            }
            let mut manifest_path = "aether.yml".to_string();
            let mut target_opt: Option<String> = None;
            let mut custom_token: Option<String> = None;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "-f" | "--file" if i + 1 < args.len() => {
                        manifest_path = args[i + 1].clone();
                        i += 2;
                    }
                    "-t" | "--token" if i + 1 < args.len() => {
                        custom_token = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other if !other.starts_with('-') && target_opt.is_none() => {
                        target_opt = Some(other.to_string());
                        i += 1;
                    }
                    other => {
                        eprintln!("Unknown argument for 'aether down': {}", other);
                        std::process::exit(1);
                    }
                }
            }

            let target = match target_opt {
                Some(t) => t,
                None => match load_local_dev_manifest(std::path::Path::new(&manifest_path)) {
                    Ok(s) => s.name,
                    Err(e) => {
                        eprintln!("{}", e);
                        std::process::exit(1);
                    }
                },
            };

            let client = client::DaemonClient::with_token(custom_token);
            let id = match client.resolve_instance_id(&target) {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("Could not find instance '{}': {}", target, e);
                    std::process::exit(1);
                }
            };
            match client.stop_instance_by_id(&id) {
                Ok(()) => {
                    println!("Instance '{}' ({}) stopped.", target, id);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Failed to stop '{}': {}", target, e);
                    std::process::exit(1);
                }
            }
        }
        "shell" | "sh" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("shell");
                std::process::exit(0);
            }
            let dashdash = args.iter().position(|a| a == "--");
            let flag_slice = match dashdash {
                Some(idx) => &args[2..idx],
                None => &args[2..],
            };
            let exec_cmd: Vec<String> = match dashdash {
                Some(idx) if idx + 1 < args.len() => args[idx + 1..].to_vec(),
                _ => vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "command -v bash >/dev/null 2>&1 && exec bash || exec sh".to_string(),
                ],
            };

            let mut manifest_path = "aether.yml".to_string();
            let mut target_opt: Option<String> = None;
            let mut custom_token: Option<String> = None;
            let mut i = 0;
            while i < flag_slice.len() {
                match flag_slice[i].as_str() {
                    "-f" | "--file" if i + 1 < flag_slice.len() => {
                        manifest_path = flag_slice[i + 1].clone();
                        i += 2;
                    }
                    "-t" | "--token" if i + 1 < flag_slice.len() => {
                        custom_token = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    other if !other.starts_with('-') && target_opt.is_none() => {
                        target_opt = Some(other.to_string());
                        i += 1;
                    }
                    other => {
                        eprintln!("Unknown argument for 'aether shell': {}", other);
                        std::process::exit(1);
                    }
                }
            }

            let target = match target_opt {
                Some(t) => t,
                None => match load_local_dev_manifest(std::path::Path::new(&manifest_path)) {
                    Ok(s) => s.name,
                    Err(e) => {
                        eprintln!("{}", e);
                        std::process::exit(1);
                    }
                },
            };

            let client = client::DaemonClient::with_token(custom_token);
            let instance_id = client
                .resolve_instance_id(&target)
                .unwrap_or_else(|_| target.clone());
            let container_name = format!("aether-{}", instance_id);
            let tool = aether_common::system::load_daemon_config().runtime;
            let tool = if tool.trim().is_empty() {
                "podman".to_string()
            } else {
                tool
            };

            let mut cmd = std::process::Command::new(&tool);
            cmd.arg("exec").arg("-it").arg(&container_name).args(&exec_cmd);
            match cmd.status() {
                Ok(status) => std::process::exit(status.code().unwrap_or(1)),
                Err(e) => {
                    eprintln!("Failed to open shell in '{}': {}", container_name, e);
                    std::process::exit(1);
                }
            }
        }
        "dev" | "create-custom" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("dev");
                std::process::exit(0);
            }
            let dashdash = args.iter().position(|a| a == "--");
            let flag_slice = match dashdash {
                Some(idx) => &args[2..idx],
                None => &args[2..],
            };
            let cmd_parts: Vec<String> = match dashdash {
                Some(idx) => args[idx + 1..].to_vec(),
                None => Vec::new(),
            };

            let mut name = String::new();
            let mut image = String::new();
            let mut dockerfile: Option<String> = None;
            let mut build_context: Option<String> = None;
            let mut mounts: Vec<String> = Vec::new();
            let mut workdir: Option<String> = None;
            let mut ports = std::collections::HashMap::new();
            let mut allowed_domains: Vec<String> = Vec::new();
            let mut allowed_ips: Vec<String> = Vec::new();
            let mut start = true;
            let mut custom_token: Option<String> = None;

            let mut i = 0;
            while i < flag_slice.len() {
                match flag_slice[i].as_str() {
                    "--image" if i + 1 < flag_slice.len() => {
                        image = flag_slice[i + 1].clone();
                        i += 2;
                    }
                    "--dockerfile" | "-f" if i + 1 < flag_slice.len() => {
                        dockerfile = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--context" if i + 1 < flag_slice.len() => {
                        build_context = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--mount" | "-v" if i + 1 < flag_slice.len() => {
                        for part in flag_slice[i + 1].split(',') {
                            let t = part.trim();
                            if !t.is_empty() {
                                mounts.push(t.to_string());
                            }
                        }
                        i += 2;
                    }
                    "--workdir" | "-w" if i + 1 < flag_slice.len() => {
                        workdir = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--port" | "-p" if i + 1 < flag_slice.len() => {
                        for part in flag_slice[i + 1].split(',') {
                            if let Some((k, v)) = part.trim().split_once(':') {
                                ports.insert(k.trim().to_string(), v.trim().to_string());
                            } else if !part.trim().is_empty() {
                                let p = part.trim().to_string();
                                ports.insert(p.clone(), p);
                            }
                        }
                        i += 2;
                    }
                    "--allow-domain" if i + 1 < flag_slice.len() => {
                        for part in flag_slice[i + 1].split(',') {
                            let t = part.trim();
                            if !t.is_empty() {
                                allowed_domains.push(t.to_string());
                            }
                        }
                        i += 2;
                    }
                    "--allow-ip" if i + 1 < flag_slice.len() => {
                        for part in flag_slice[i + 1].split(',') {
                            let t = part.trim();
                            if !t.is_empty() {
                                allowed_ips.push(t.to_string());
                            }
                        }
                        i += 2;
                    }
                    "--no-start" => {
                        start = false;
                        i += 1;
                    }
                    "--token" | "-t" if i + 1 < flag_slice.len() => {
                        custom_token = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    other if !other.starts_with('-') && name.is_empty() => {
                        name = other.to_string();
                        i += 1;
                    }
                    other => {
                        eprintln!("Unknown or incomplete argument: {}", other);
                        std::process::exit(1);
                    }
                }
            }

            if name.is_empty() || (image.is_empty() && dockerfile.is_none()) {
                eprintln!(
                    "Usage: aether dev <name> (--image <image_ref> | --dockerfile <path>) [--context <dir>] [--mount <host:container[:opts]>] [--workdir <path>] [--port <p:target>] [--allow-domain <dom>] [--allow-ip <ip>] [-- <cmd...>]"
                );
                std::process::exit(1);
            }

            if let Some(ref df_path) = dockerfile {
                let df = std::path::Path::new(df_path);
                if !df.exists() {
                    eprintln!("Dockerfile not found: {}", df_path);
                    std::process::exit(1);
                }
                if image.is_empty() {
                    image = format!(
                        "aether-dev-{}:latest",
                        aether_common::system::sanitize_image_name(&name)
                    );
                }
                let ctx_dir = build_context.clone().unwrap_or_else(|| {
                    df.parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|| ".".to_string())
                });
                let tool = aether_common::system::load_daemon_config().runtime;
                let tool = if tool.trim().is_empty() {
                    "podman".to_string()
                } else {
                    tool
                };
                println!(
                    "Building image '{}' from '{}' (context: {})...",
                    image, df_path, ctx_dir
                );
                let status = std::process::Command::new(&tool)
                    .arg("build")
                    .arg("-t")
                    .arg(&image)
                    .arg("-f")
                    .arg(df_path)
                    .arg(&ctx_dir)
                    .status();
                match status {
                    Ok(s) if s.success() => {}
                    Ok(s) => {
                        eprintln!(
                            "Image build failed with exit code {}",
                            s.code().unwrap_or(1)
                        );
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("Failed to execute '{} build': {}", tool, e);
                        std::process::exit(1);
                    }
                }
            }

            let client = client::DaemonClient::with_token(custom_token);
            match client.create_custom_instance(
                &name,
                &image,
                &cmd_parts,
                &mounts,
                workdir.as_deref(),
                &ports,
                &allowed_domains,
                &allowed_ips,
                start,
            ) {
                Ok(created_id) => {
                    println!(
                        "Custom dev container '{}' created (id: {}, image: {}).",
                        name, created_id, image
                    );
                    if start {
                        println!("Attach with: aether exec {} -- bash", created_id);
                    }
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Failed to create custom dev container: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "exec" => {
            if args.len() < 3 || args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("exec");
                std::process::exit(if args.len() < 3 { 1 } else { 0 });
            }
            let target = &args[2];
            let dashdash = args.iter().position(|a| a == "--");
            let exec_cmd: Vec<String> = match dashdash {
                Some(idx) if idx + 1 < args.len() => args[idx + 1..].to_vec(),
                None if args.len() > 3 => args[3..].to_vec(),
                _ => vec!["sh".to_string()],
            };

            let client = client::DaemonClient::new();
            let instance_id = client
                .resolve_instance_id(target)
                .unwrap_or_else(|_| target.to_string());
            let container_name = format!("aether-{}", instance_id);
            let tool = aether_common::system::load_daemon_config().runtime;
            let tool = if tool.trim().is_empty() {
                "podman".to_string()
            } else {
                tool
            };

            let mut cmd = std::process::Command::new(&tool);
            cmd.arg("exec").arg("-it").arg(&container_name).args(&exec_cmd);
            match cmd.status() {
                Ok(status) => std::process::exit(status.code().unwrap_or(1)),
                Err(e) => {
                    eprintln!("Failed to exec into '{}': {}", container_name, e);
                    std::process::exit(1);
                }
            }
        }
        "user" => {
            if top_parsed.is_help() {
                print_subcommand_help("user");
                std::process::exit(0);
            }
            if let Err(err) = app.validate_args(&top_parsed) {
                eprintln!("{}", err);
                std::process::exit(1);
            }
            let action = top_parsed.positional(0).unwrap_or("");
            match action {
                "create" => {
                    if args.len() < 6 {
                        eprintln!(
                            "Usage: aether user create <name> <role> <password> [--tenant <t>] [--permissions <p1,p2>] [--token <token>]"
                        );
                        std::process::exit(1);
                    }
                    let parsed =
                        CliArgs::parse_from_index(args, 6, &["json", "yaml", "q", "quiet"]);
                    let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
                    let tenant_id = parsed.flag("tenant");
                    let permissions = parsed.flag_or("permissions", "perms").map(|p| {
                        p.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                    });
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.create_user_scoped(
                        &args[3],
                        &args[5],
                        &args[4],
                        tenant_id,
                        permissions,
                    ) {
                        Ok(()) => {
                            println!("User '{}' created.", args[3]);
                            std::process::exit(0);
                        }
                        Err(e) => {
                            eprintln!("Failed to create user: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "list" | "ls" => {
                    let parsed =
                        CliArgs::parse_from_index(args, 3, &["json", "yaml", "q", "quiet"]);
                    let fmt = parsed.output_format();
                    let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
                    let tenant_id = parsed.flag("tenant");
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.list_users(tenant_id) {
                        Ok(users) => {
                            match fmt {
                                OutputFormat::Json | OutputFormat::Yaml => {
                                    print_formatted_value(&ConfigValue::Array(users), fmt);
                                }
                                OutputFormat::Quiet => {
                                    for u in users {
                                        if let Some(name) = u["name"].as_str() {
                                            println!("{}", name);
                                        }
                                    }
                                }
                                OutputFormat::Table => {
                                    let mut table = AsciiTable::new(vec![
                                        TableColumn::new("NAME").min_width(20),
                                        TableColumn::new("TENANT").min_width(16),
                                        TableColumn::new("ROLE").min_width(16),
                                        TableColumn::new("PERMISSIONS"),
                                    ]);
                                    for u in users {
                                        let name = u["name"].as_str().unwrap_or("-");
                                        let tenant = u["tenantId"].as_str().unwrap_or("default");
                                        let role = u["role"].as_str().unwrap_or("-");
                                        let perms = u["permissions"]
                                            .as_array()
                                            .map(|a| {
                                                a.iter()
                                                    .filter_map(|v| v.as_str())
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            })
                                            .unwrap_or_default();
                                        table.add_row(vec![
                                            name.to_string(),
                                            tenant.to_string(),
                                            role.to_string(),
                                            perms,
                                        ]);
                                    }
                                    for line in table.render() {
                                        println!("{}", line);
                                    }
                                }
                            }
                            std::process::exit(0);
                        }
                        Err(e) => {
                            eprintln!("Failed to list users: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "remove" | "delete" | "rm" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether user remove <name> [--token <token>]");
                        std::process::exit(1);
                    }
                    let parsed =
                        CliArgs::parse_from_index(args, 4, &["json", "yaml", "q", "quiet"]);
                    let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.remove_user(&args[3]) {
                        Ok(()) => {
                            println!("User '{}' removed.", args[3]);
                            std::process::exit(0);
                        }
                        Err(e) => {
                            eprintln!("Failed to remove user: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                _ => {
                    eprintln!("Usage: aether user <create|list|remove> [options]");
                    std::process::exit(1);
                }
            }
        }
        "apikey" | "apikeys" => {
            if top_parsed.is_help() {
                print_subcommand_help("apikey");
                std::process::exit(0);
            }
            if let Err(err) = app.validate_args(&top_parsed) {
                eprintln!("{}", err);
                std::process::exit(1);
            }
            let action = top_parsed.positional(0).unwrap_or("");
            match action {
                "create" => {
                    if args.len() < 4 {
                        eprintln!(
                            "Usage: aether apikey create <name> [--role <role>] [--tenant <t>] [--permissions <p1,p2>] [--token <token>]"
                        );
                        std::process::exit(1);
                    }
                    let name = &args[3];
                    let parsed =
                        CliArgs::parse_from_index(args, 4, &["json", "yaml", "q", "quiet"]);
                    let fmt = parsed.output_format();
                    let role = parsed.flag("role");
                    let tenant_id = parsed.flag("tenant");
                    let permissions = parsed.flag_or("permissions", "perms").map(|p| {
                        p.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                    });
                    let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.create_api_key(name, role, tenant_id, permissions) {
                        Ok(res) => {
                            match fmt {
                                OutputFormat::Json | OutputFormat::Yaml => {
                                    print_formatted_value(&res, fmt);
                                }
                                OutputFormat::Quiet => {
                                    println!("{}", res["token"].as_str().unwrap_or(""));
                                }
                                OutputFormat::Table => {
                                    let token = res["token"].as_str().unwrap_or("");
                                    let key = &res["key"];
                                    println!("API Key '{}' created:", name);
                                    let mut kv = KeyValueList::new();
                                    kv.add("ID", key["id"].as_str().unwrap_or("-"));
                                    kv.add("Tenant", key["tenantId"].as_str().unwrap_or("default"));
                                    kv.add("Role", key["role"].as_str().unwrap_or("-"));
                                    kv.add("Token", token);
                                    for line in kv.render() {
                                        println!("  {}", line);
                                    }
                                }
                            }
                            std::process::exit(0);
                        }
                        Err(e) => {
                            eprintln!("Failed to create API key: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "list" | "ls" => {
                    let parsed =
                        CliArgs::parse_from_index(args, 3, &["json", "yaml", "q", "quiet"]);
                    let fmt = parsed.output_format();
                    let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
                    let tenant_id = parsed.flag("tenant");
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.list_api_keys(tenant_id) {
                        Ok(keys) => {
                            match fmt {
                                OutputFormat::Json | OutputFormat::Yaml => {
                                    print_formatted_value(&ConfigValue::Array(keys), fmt);
                                }
                                OutputFormat::Quiet => {
                                    for k in keys {
                                        if let Some(id) = k["id"].as_str() {
                                            println!("{}", id);
                                        }
                                    }
                                }
                                OutputFormat::Table => {
                                    let mut table = AsciiTable::new(vec![
                                        TableColumn::new("ID").min_width(18),
                                        TableColumn::new("NAME").min_width(20),
                                        TableColumn::new("TENANT").min_width(16),
                                        TableColumn::new("ROLE").min_width(16),
                                        TableColumn::new("PERMISSIONS"),
                                    ]);
                                    for k in keys {
                                        let id = k["id"].as_str().unwrap_or("-");
                                        let name = k["name"].as_str().unwrap_or("-");
                                        let tenant = k["tenantId"].as_str().unwrap_or("default");
                                        let role = k["role"].as_str().unwrap_or("-");
                                        let perms = k["permissions"]
                                            .as_array()
                                            .map(|a| {
                                                a.iter()
                                                    .filter_map(|v| v.as_str())
                                                    .collect::<Vec<_>>()
                                                    .join(", ")
                                            })
                                            .unwrap_or_default();
                                        table.add_row(vec![
                                            id.to_string(),
                                            name.to_string(),
                                            tenant.to_string(),
                                            role.to_string(),
                                            perms,
                                        ]);
                                    }
                                    for line in table.render() {
                                        println!("{}", line);
                                    }
                                }
                            }
                            std::process::exit(0);
                        }
                        Err(e) => {
                            eprintln!("Failed to list API keys: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "revoke" | "remove" | "delete" | "rm" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether apikey revoke <id_or_name> [--token <token>]");
                        std::process::exit(1);
                    }
                    let parsed =
                        CliArgs::parse_from_index(args, 4, &["json", "yaml", "q", "quiet"]);
                    let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.revoke_api_key(&args[3]) {
                        Ok(()) => {
                            println!("API key '{}' revoked.", args[3]);
                            std::process::exit(0);
                        }
                        Err(e) => {
                            eprintln!("Failed to revoke API key: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                _ => {
                    eprintln!("Usage: aether apikey <create|list|revoke> [options]");
                    std::process::exit(1);
                }
            }
        }
        "metrics" => {
            if top_parsed.is_help() {
                print_subcommand_help("metrics");
                std::process::exit(0);
            }
            let custom_token = top_parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            match client.fetch_metrics() {
                Ok(val) => {
                    print_formatted_value(&val, out_fmt);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Failed to fetch metrics: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "ps" | "list" => {
            if top_parsed.is_help() {
                print_subcommand_help("ps");
                std::process::exit(0);
            }
            let custom_token = top_parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            match client.list_instances() {
                Ok(instances) => {
                    match out_fmt {
                        OutputFormat::Json | OutputFormat::Yaml => {
                            print_formatted_value(&instances.to_json(), out_fmt);
                        }
                        OutputFormat::Quiet => {
                            for inst in &instances {
                                println!("{}", inst.id);
                            }
                        }
                        OutputFormat::Table => {
                            print_instances_table(&instances);
                        }
                    }
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Failed to list instances: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "logs" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("logs");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether logs <id_or_name> [-f|--follow] [-r|--replica <N>] [-n <lines>] [-g|--grep <REGEX>] [--no-color] [--token <token>]\nRun 'aether help logs' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = top_parsed.positional(0).unwrap_or(args[2].as_str());
            let parsed = CliArgs::parse_from_index(
                args,
                3,
                &["f", "follow", "no-color", "json", "yaml", "q", "quiet"],
            );
            let fmt = if parsed.output_format() != OutputFormat::Table {
                parsed.output_format()
            } else {
                out_fmt
            };
            let follow = parsed.has_flag_or("follow", "f") || top_parsed.has_flag_or("follow", "f");
            let lines = parsed
                .flag_or("lines", "n")
                .or_else(|| top_parsed.flag_or("lines", "n"))
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let replica = parsed
                .flag_or("replica", "r")
                .or_else(|| top_parsed.flag_or("replica", "r"))
                .and_then(|s| s.parse::<usize>().ok());
            let grep_pattern = parsed
                .flag_or("grep", "g")
                .or_else(|| top_parsed.flag_or("grep", "g"))
                .map(|s| s.to_string());
            let custom_token = parsed
                .flag_or("token", "t")
                .or_else(|| top_parsed.flag_or("token", "t"))
                .map(|s| s.to_string());
            let no_color = parsed.has_flag("no-color") || top_parsed.has_flag("no-color");

            use std::io::IsTerminal;
            let use_color = !no_color && std::io::stdout().is_terminal();

            let client = client::DaemonClient::with_token(custom_token);
            if follow {
                if let Err(e) = client.stream_instance_logs_filtered(
                    inst_id,
                    use_color,
                    replica,
                    grep_pattern.as_deref(),
                ) {
                    eprintln!("Log stream error: {}", e);
                    std::process::exit(1);
                }
                std::process::exit(0);
            } else {
                match client.fetch_instance_logs(inst_id, lines, replica) {
                    Ok(log_lines) => {
                        let filtered =
                            filter_log_lines_by_regex(log_lines, grep_pattern.as_deref());
                        match fmt {
                            OutputFormat::Json | OutputFormat::Yaml => {
                                let arr: Vec<ConfigValue> =
                                    filtered.into_iter().map(ConfigValue::String).collect();
                                print_formatted_value(&ConfigValue::Array(arr), fmt);
                            }
                            OutputFormat::Quiet => {
                                for line in filtered {
                                    println!("{}", line);
                                }
                            }
                            OutputFormat::Table => {
                                for line in filtered {
                                    println!(
                                        "{}",
                                        aether_common::system::utils::format_log_line(
                                            &line, use_color
                                        )
                                    );
                                }
                            }
                        }
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("Failed to fetch logs for '{}': {}", inst_id, e);
                        std::process::exit(1);
                    }
                }
            }
        }
        "egress" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("egress");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether egress <id_or_name> [options]\nRun 'aether help egress' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(
                args,
                3,
                &[
                    "f", "follow", "blocked", "allowed", "dns", "ip", "raw", "no-color",
                ],
            );
            let follow = parsed.has_flag_or("follow", "f");
            let lines = parsed
                .flag_or("lines", "n")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let no_color = parsed.has_flag("no-color");
            let raw = parsed.has_flag("raw");
            let filter = if parsed.has_flag("ip") {
                Some("ip")
            } else if parsed.has_flag("dns") {
                Some("dns")
            } else if parsed.has_flag("allowed") {
                Some("allowed")
            } else if parsed.has_flag("blocked") {
                Some("blocked")
            } else {
                None
            };

            use std::io::IsTerminal;
            let use_color = !no_color && !raw && std::io::stdout().is_terminal();

            let client = client::DaemonClient::with_token(custom_token);
            if follow {
                if let Err(e) = client.stream_instance_egress_logs(inst_id, use_color, filter) {
                    eprintln!("Egress stream error: {}", e);
                    std::process::exit(1);
                }
                std::process::exit(0);
            } else {
                match client.fetch_instance_egress_logs(inst_id, lines, filter) {
                    Ok(log_lines) => {
                        if log_lines.is_empty() {
                            println!("No egress network activity recorded yet for '{}'.", inst_id);
                        } else {
                            for line in log_lines {
                                if raw {
                                    println!("{}", line);
                                } else {
                                    println!(
                                        "{}",
                                        aether_common::system::utils::format_egress_line(
                                            &line, use_color
                                        )
                                    );
                                }
                            }
                        }
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("Failed to fetch egress logs for '{}': {}", inst_id, e);
                        std::process::exit(1);
                    }
                }
            }
        }
        "start" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("start");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether start <instance_id> [--token <token>]\nRun 'aether help start' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &[]);
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            println!("Starting instance '{}'...", inst_id);
            match client.start_instance_by_id(inst_id) {
                Ok(()) => {
                    println!(
                        "\x1b[32mSuccessfully started instance '{}'!\x1b[0m",
                        inst_id
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!(
                        "\x1b[31mFailed to start instance '{}': {}\x1b[0m",
                        inst_id, e
                    );
                    std::process::exit(1);
                }
            }
        }
        "stop" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("stop");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether stop <instance_id> [--token <token>]\nRun 'aether help stop' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &[]);
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            println!("Stopping instance '{}'...", inst_id);
            match client.stop_instance_by_id(inst_id) {
                Ok(()) => {
                    println!(
                        "\x1b[32mSuccessfully stopped instance '{}'!\x1b[0m",
                        inst_id
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!(
                        "\x1b[31mFailed to stop instance '{}': {}\x1b[0m",
                        inst_id, e
                    );
                    std::process::exit(1);
                }
            }
        }
        "restart" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("restart");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether restart <instance_id> [--hard | --blue-green] [--token <token>]\nRun 'aether help restart' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed =
                CliArgs::parse_from_index(args, 3, &["hard", "f", "force", "blue-green", "bg"]);
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let mode = if parsed.has_flag_or("blue-green", "bg") {
                Some("blue-green")
            } else if parsed.has_flag_or("hard", "f") || parsed.has_flag("force") {
                Some("hard")
            } else {
                None
            };
            let client = client::DaemonClient::with_token(custom_token);
            let mode_str = match mode {
                Some("hard") => " (hard in-place)",
                Some("blue-green") => " (zero-downtime blue-green)",
                _ => "",
            };
            println!("Restarting instance '{}'{}...", inst_id, mode_str);
            match client.restart_instance_with_progress(inst_id, mode, |msg| {
                println!("  \x1b[36m-->\x1b[0m {}", msg);
            }) {
                Ok(()) => {
                    println!(
                        "\x1b[32m✔ Successfully restarted instance '{}'!\x1b[0m",
                        inst_id
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!(
                        "\x1b[31mFailed to restart instance '{}': {}\x1b[0m",
                        inst_id, e
                    );
                    std::process::exit(1);
                }
            }
        }
        "enable" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("enable");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether enable <instance_id> [--token <token>]\nRun 'aether help enable' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &[]);
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            println!("Enabling auto-restart for instance '{}'...", inst_id);
            match client.enable_instance(inst_id) {
                Ok(()) => {
                    println!(
                        "\x1b[32mSuccessfully enabled instance '{}' (will auto-start on daemon boot)!\x1b[0m",
                        inst_id
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!(
                        "\x1b[31mFailed to enable instance '{}': {}\x1b[0m",
                        inst_id, e
                    );
                    std::process::exit(1);
                }
            }
        }
        "disable" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("disable");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether disable <instance_id> [--token <token>]\nRun 'aether help disable' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &[]);
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            println!("Disabling auto-restart for instance '{}'...", inst_id);
            match client.disable_instance(inst_id) {
                Ok(()) => {
                    println!(
                        "\x1b[32mSuccessfully disabled instance '{}' (will not auto-start on daemon boot)!\x1b[0m",
                        inst_id
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!(
                        "\x1b[31mFailed to disable instance '{}': {}\x1b[0m",
                        inst_id, e
                    );
                    std::process::exit(1);
                }
            }
        }
        "backups" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("backups");
                std::process::exit(0);
            }
            run_list_backups_cli(args);
        }
        "backup" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("backup");
                std::process::exit(0);
            }
            if args.iter().any(|a| a == "--list" || a == "-l") {
                run_list_backups_cli(args);
            }
            if let Some(pos) = args.iter().position(|a| a == "--verify" || a == "verify") {
                let archive = args.get(pos + 1).unwrap_or_else(|| {
                    eprintln!("Usage: aether backup --verify <archive_path>");
                    std::process::exit(1);
                });
                match webergency_stack_core::storage::backup::BackupManager::verify_backup(
                    std::path::Path::new(archive),
                ) {
                    Ok(manifest) => {
                        println!("Backup verified successfully:");
                        println!("  App        : {}", manifest.app_name);
                        println!("  Target ID  : {}", manifest.target_id);
                        println!("  Version    : {}", manifest.app_version);
                        println!("  Created At : {}", manifest.created_at);
                        println!("  Encrypted  : {}", manifest.has_portable_secrets);
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("Backup verification failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            if let Some(pos) = args.iter().position(|a| a == "--prune" || a == "prune") {
                let keep: usize = args.get(pos + 1).and_then(|s| s.parse().ok()).unwrap_or(5);
                let system_mode = webergency_stack_core::sys::paths::is_root_user();
                let paths = webergency_stack_core::sys::paths::AppPaths::for_app_with_mode(
                    "aether",
                    system_mode,
                );
                let mgr = webergency_stack_core::storage::backup::BackupManager::new(
                    "aether",
                    paths.data_dir.join("backups"),
                );
                match mgr.prune_backups(keep) {
                    Ok(removed) => {
                        println!(
                            "Pruned {} old backup archive(s) (kept latest {}).",
                            removed, keep
                        );
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("Backup prune failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether backup <instance_id> [--passphrase <password>] [--token <token>]\n       aether backup --list [--token <token>]\n       aether backup --verify <archive_path>\n       aether backup --prune <keep_count>\nRun 'aether help backup' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &["json", "yaml", "q", "quiet"]);
            let fmt = parsed.output_format();
            let passphrase = parsed.flag("passphrase");
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            if fmt == OutputFormat::Table {
                println!("Creating backup for instance '{}'...", inst_id);
            }
            match client.create_backup(inst_id, passphrase) {
                Ok((path, secrets_omitted)) => {
                    match fmt {
                        OutputFormat::Json | OutputFormat::Yaml => {
                            let val = webergency_stack_core::json!({
                                "instanceId": inst_id,
                                "path": path,
                                "secretsOmitted": secrets_omitted
                            });
                            print_formatted_value(&val, fmt);
                        }
                        OutputFormat::Quiet => {
                            println!("{}", path);
                        }
                        OutputFormat::Table => {
                            println!("Backup created successfully: {}", path);
                            if secrets_omitted {
                                println!(
                                    "Secrets were omitted. Re-run with --passphrase to include environment variables in a portable archive."
                                );
                            }
                        }
                    }
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Backup failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "restore" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("restore");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether restore <backup_path> [--passphrase <password>] [--token <token>]\nRun 'aether help restore' for more details."
                );
                std::process::exit(1);
            }
            let backup_path = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &["json", "yaml", "q", "quiet"]);
            let passphrase = parsed.flag("passphrase");
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            println!("Restoring backup from '{}'...", backup_path);
            match client.restore_backup(backup_path, passphrase) {
                Ok(id) => {
                    println!("Restore completed successfully for instance: {}", id);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Restore failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "prune" => {
            let parsed = CliArgs::parse_from_index(
                args,
                2,
                &[
                    "dry-run", "all", "images", "certs", "y", "yes", "json", "yaml", "q", "quiet",
                ],
            );
            let fmt = parsed.output_format();
            if parsed.is_help() {
                print_subcommand_help("prune");
                std::process::exit(0);
            }
            let mut opts = aether_common::system::PruneOptions {
                dry_run: parsed.has_flag("dry-run"),
                ..Default::default()
            };
            if parsed.has_flag("all") {
                opts.prune_instances = true;
                opts.prune_nginx = true;
                opts.prune_certs = true;
                opts.prune_containers = true;
                opts.prune_images = true;
                opts.prune_netns = true;
            }
            if parsed.has_flag("images") {
                opts.prune_images = true;
            }
            if parsed.has_flag("certs") {
                opts.prune_certs = true;
            }
            let assume_yes = parsed.has_flag_or("yes", "y");

            if !opts.dry_run && !assume_yes {
                println!(
                    "WARNING: This will permanently delete orphaned instances, storage, Nginx configs, and certificates."
                );
                if !prompt_confirm("Proceed?", false).unwrap_or(false) {
                    println!("Aborted.");
                    std::process::exit(0);
                }
            }

            if fmt == OutputFormat::Table {
                if opts.dry_run {
                    println!("[DRY RUN] Scanning system for orphaned resources...");
                } else {
                    println!("Pruning orphaned system resources...");
                }
            }

            let client = client::DaemonClient::new();
            match client.prune_system(&opts) {
                Ok(result) => {
                    match fmt {
                        OutputFormat::Json | OutputFormat::Yaml => {
                            print_formatted_value(&result.to_json(), fmt);
                        }
                        OutputFormat::Quiet => {
                            println!("{}", result.reclaimed_bytes);
                        }
                        OutputFormat::Table => {
                            print_prune_summary(&result);
                        }
                    }
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("Prune failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "update" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("update");
                std::process::exit(0);
            }
            let mut positional = Vec::new();
            let mut explicit_vars = std::collections::HashMap::new();
            let mut assume_yes = false;
            let mut custom_token = None;

            let mut i = 2;
            while i < args.len() {
                if args[i] == "--env" && i + 1 < args.len() {
                    let pair = &args[i + 1];
                    if let Some(pos) = pair.find('=') {
                        explicit_vars.insert(pair[..pos].to_string(), pair[pos + 1..].to_string());
                    }
                    i += 2;
                } else if args[i] == "-y" || args[i] == "--yes" {
                    assume_yes = true;
                    i += 1;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else if !args[i].starts_with('-') {
                    positional.push(args[i].clone());
                    i += 1;
                } else {
                    i += 1;
                }
            }

            if positional.is_empty() {
                eprintln!(
                    "Usage: aether update <instance_id> [new_version] [--env KEY=VAL] [-y|--yes] [--token <token>]\nRun 'aether help update' for more details."
                );
                std::process::exit(1);
            }

            let inst_id = &positional[0];
            let raw_version = if positional.len() > 1 {
                positional[1].as_str()
            } else {
                "latest"
            };

            let client = client::DaemonClient::with_token(custom_token);

            let new_version = if raw_version == "latest"
                || raw_version.trim().is_empty()
                || raw_version == "vlatest"
            {
                print!("Resolving 'latest' version for instance '{}'... ", inst_id);
                std::io::Write::flush(&mut std::io::stdout()).ok();
                match client.resolve_version(inst_id, raw_version) {
                    Ok(v) => {
                        println!("\x1b[32mv{}\x1b[0m", v);
                        v
                    }
                    Err(e) => {
                        println!("\x1b[31mfailed\x1b[0m");
                        eprintln!("Error: Failed to resolve 'latest' version: {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                raw_version
                    .strip_prefix('v')
                    .unwrap_or(raw_version)
                    .to_string()
            };

            println!(
                "Fetching migration preview for '{}' (target v{})...",
                inst_id, new_version
            );
            let preview = match client.get_migration_preview(inst_id, &new_version) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Failed to compute update preview: {}", e);
                    std::process::exit(1);
                }
            };

            let (reconciled_vars, port_override) = if assume_yes {
                // Headless mode
                let mut missing = Vec::new();
                for diff in &preview.variable_diffs {
                    if diff.change_type == aether_common::system::VariableChangeType::New
                        && !explicit_vars.contains_key(&diff.key)
                    {
                        if let Some(ref def) = diff.default_value {
                            if def.is_empty() && diff.is_required {
                                missing.push(diff.key.clone());
                            }
                        } else if diff.is_required {
                            missing.push(diff.key.clone());
                        }
                    }
                }
                if !missing.is_empty() {
                    missing.sort();
                    eprintln!(
                        "\nError: Cannot perform non-interactive update. Missing required variables without defaults: [{}].",
                        missing.join(", ")
                    );
                    eprintln!("Supply them using --env KEY=VALUE or run interactively without -y.");
                    std::process::exit(1);
                }
                (
                    Some(explicit_vars),
                    if preview.port_diff.auto_migrated {
                        Some(preview.port_diff.auto_migrated_ports.clone())
                    } else {
                        None
                    },
                )
            } else {
                // Interactive sequential prompt
                run_interactive_cli_merge(&preview, &explicit_vars)
            };

            println!("\nApplying update to v{}...", new_version);
            match client.update_instance_reconciled_with_progress(
                inst_id,
                &new_version,
                reconciled_vars,
                port_override,
                |msg| {
                    println!("  \x1b[36m-->\x1b[0m {}", msg);
                },
            ) {
                Ok(()) => {
                    println!(
                        "\n\x1b[32mSuccessfully updated instance '{}' to version {} (Zero Downtime)!\x1b[0m",
                        inst_id, new_version
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\n\x1b[31mUpdate failed:\x1b[0m {}", e);
                    std::process::exit(1);
                }
            }
        }
        "replicas" | "replica" | "reps" => {
            if top_parsed.is_help() {
                print_subcommand_help("replicas");
                std::process::exit(0);
            }
            if let Err(err) = app.validate_args(&top_parsed) {
                eprintln!("{}", err);
                std::process::exit(1);
            }
            let inst_id = top_parsed.positional(0).unwrap();
            let custom_token = top_parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            print_instance_replicas(&client, inst_id, out_fmt);
            std::process::exit(0);
        }
        "scale" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("scale");
                std::process::exit(0);
            }
            if args.len() < 4 {
                eprintln!(
                    "Usage: aether scale <id_or_name> <count> [--mode process|pod] [--token <token>]\nRun 'aether help scale' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let count: u32 = match args[3].parse() {
                Ok(n) if (1..=32).contains(&n) => n,
                _ => {
                    eprintln!("Error: replica count must be an integer between 1 and 32.");
                    std::process::exit(1);
                }
            };
            let parsed = CliArgs::parse_from_index(args, 4, &[]);
            let mode = parsed.flag_or("mode", "m").map(|s| s.to_string());
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            let mode_str = mode
                .as_deref()
                .map(|m| format!(" (mode: {})", m))
                .unwrap_or_default();
            println!(
                "Scaling instance '{}' to {} replicas{}...",
                inst_id, count, mode_str
            );
            match client.scale_instance_with_progress(inst_id, count, mode.as_deref(), |msg| {
                println!("  \x1b[36m-->\x1b[0m {}", msg);
            }) {
                Ok(()) => {
                    println!(
                        "\x1b[32m✔ Instance '{}' scaled to {} replicas successfully.\x1b[0m",
                        inst_id, count
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to scale instance: {}\x1b[0m", e);
                    std::process::exit(1);
                }
            }
        }
        "allow" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("allow");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether allow <id_or_name> [entries...] [--remove] [--restart] [--token <token>]\nRun 'aether help allow' for more details."
                );
                std::process::exit(1);
            }

            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &["remove", "deny", "restart"]);
            let entries = parsed.positionals().to_vec();
            let remove = parsed.has_flag_or("remove", "deny");
            let restart = parsed.has_flag("restart");
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());

            let client = client::DaemonClient::with_token(custom_token);

            if entries.is_empty() && !remove {
                match client.get_instance_allowlist(inst_id) {
                    Ok(info) => {
                        print_instance_allowlist(inst_id, &info, out_fmt);
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("\x1b[31mFailed to fetch allowlist:\x1b[0m {}", e);
                        std::process::exit(1);
                    }
                }
            }

            for e in &entries {
                if let Err(err) = aether_common::system::parse_destination_target(e) {
                    eprintln!("\x1b[31mError:\x1b[0m {}", err);
                    std::process::exit(1);
                }
            }

            if remove {
                if entries.is_empty() {
                    eprintln!("Error: specify at least one domain or IP to remove.");
                    std::process::exit(1);
                }
                println!(
                    "Removing {} entries from allowlist for instance '{}'...",
                    entries.len(),
                    inst_id
                );
                match client.update_instance_allowlist(inst_id, None, Some(entries.clone())) {
                    Ok(_) => {
                        println!(
                            "\x1b[32m✔ Successfully updated allowlist for instance '{}'.\x1b[0m",
                            inst_id
                        );
                        for e in &entries {
                            println!("  \x1b[31m-\x1b[0m {}", e);
                        }
                        if restart {
                            println!(
                                "\nRestarting instance '{}' (Zero-Downtime Blue-Green)...",
                                inst_id
                            );
                            let _ = client.restart_instance_with_progress(inst_id, None, |msg| {
                                println!("  \x1b[36m-->\x1b[0m {}", msg);
                            });
                        }
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("\x1b[31mFailed to update allowlist:\x1b[0m {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                println!(
                    "Adding {} entries to allowlist for instance '{}'...",
                    entries.len(),
                    inst_id
                );
                match client.update_instance_allowlist(inst_id, Some(entries.clone()), None) {
                    Ok(_) => {
                        println!(
                            "\x1b[32m✔ Successfully updated allowlist for instance '{}'.\x1b[0m",
                            inst_id
                        );
                        for e in &entries {
                            if aether_common::system::is_ip_or_cidr_entry(e) {
                                println!("  \x1b[32m+\x1b[0m {} \x1b[90m(IP/Subnet)\x1b[0m", e);
                            } else {
                                println!("  \x1b[32m+\x1b[0m {} \x1b[90m(Domain)\x1b[0m", e);
                            }
                        }
                        if restart {
                            println!(
                                "\nRestarting instance '{}' (Zero-Downtime Blue-Green)...",
                                inst_id
                            );
                            let _ = client.restart_instance_with_progress(inst_id, None, |msg| {
                                println!("  \x1b[36m-->\x1b[0m {}", msg);
                            });
                        }
                        std::process::exit(0);
                    }
                    Err(e) => {
                        eprintln!("\x1b[31mFailed to update allowlist:\x1b[0m {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }
        "disallow" | "deny" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("disallow");
                std::process::exit(0);
            }
            if args.len() < 4 {
                eprintln!(
                    "Usage: aether disallow <id_or_name> <entries...> [--restart] [--token <token>]\nRun 'aether help disallow' for more details."
                );
                std::process::exit(1);
            }

            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &["restart"]);
            let entries = parsed.positionals().to_vec();
            let restart = parsed.has_flag("restart");
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());

            if entries.is_empty() {
                eprintln!("Error: specify at least one domain or IP to disallow.");
                std::process::exit(1);
            }

            for e in &entries {
                if let Err(err) = aether_common::system::parse_destination_target(e) {
                    eprintln!("\x1b[31mError:\x1b[0m {}", err);
                    std::process::exit(1);
                }
            }

            let client = client::DaemonClient::with_token(custom_token);
            println!(
                "Removing {} entries from allowlist for instance '{}'...",
                entries.len(),
                inst_id
            );
            match client.update_instance_allowlist(inst_id, None, Some(entries.clone())) {
                Ok(_) => {
                    println!(
                        "\x1b[32m✔ Successfully updated allowlist for instance '{}'.\x1b[0m",
                        inst_id
                    );
                    for e in &entries {
                        println!("  \x1b[31m-\x1b[0m {}", e);
                    }
                    if restart {
                        println!(
                            "\nRestarting instance '{}' (Zero-Downtime Blue-Green)...",
                            inst_id
                        );
                        let _ = client.restart_instance_with_progress(inst_id, None, |msg| {
                            println!("  \x1b[36m-->\x1b[0m {}", msg);
                        });
                    }
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to update allowlist:\x1b[0m {}", e);
                    std::process::exit(1);
                }
            }
        }
        "allowlist" => {
            if top_parsed.is_help() {
                print_subcommand_help("allowlist");
                std::process::exit(0);
            }
            if let Err(err) = app.validate_args(&top_parsed) {
                eprintln!("{}", err);
                std::process::exit(1);
            }
            let inst_id = top_parsed.positional(0).unwrap();
            let custom_token = top_parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            match client.get_instance_allowlist(inst_id) {
                Ok(info) => {
                    print_instance_allowlist(inst_id, &info, out_fmt);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to fetch allowlist:\x1b[0m {}", e);
                    std::process::exit(1);
                }
            }
        }
        "install" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("install");
                std::process::exit(0);
            }
            run_aether_install_cli(args);
        }
        "service" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("service");
                std::process::exit(0);
            }
            run_aether_service_cli(args);
        }
        "uninstall" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("uninstall");
                std::process::exit(0);
            }
            run_aether_uninstall_cli(args);
        }
        "--help" | "-h" | "help" => {
            if args.len() > 2 {
                print_subcommand_help(&args[2]);
            } else {
                print_general_help();
            }
            std::process::exit(0);
        }
        "--version" | "-v" | "-V" | "version" => {
            println!("aether {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        "paths" | "config" | "secrets" | "doctor" | "self-update" | "completions" => {
            let app = build_cli_app();
            let parsed = app.parse_args(args.iter().skip(1));
            match app.try_handle_standard_command(&parsed) {
                Ok(_) => std::process::exit(0),
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        _ => {
            eprintln!(
                "Unknown command: '{}'\nRun 'aether help' for a list of available commands.",
                args[1]
            );
            std::process::exit(1);
        }
    }
}

fn print_prune_summary(res: &aether_common::system::PruneResult) {
    let mode_str = if res.dry_run {
        "[DRY RUN] Resources that would be pruned:"
    } else {
        "Prune Summary:"
    };
    println!("\n{}", mode_str);
    println!("------------------------------------------------------------");

    if !res.removed_instances.is_empty() {
        println!("  Orphaned Instances ({}):", res.removed_instances.len());
        for id in &res.removed_instances {
            println!("    - /var/lib/aether/instances/{}", id);
        }
    }
    if !res.removed_nginx_configs.is_empty() {
        println!(
            "  Orphaned Nginx Sites ({}):",
            res.removed_nginx_configs.len()
        );
        for cfg in &res.removed_nginx_configs {
            println!("    - /etc/nginx/sites-available/{}", cfg);
        }
    }
    if !res.removed_certs.is_empty() {
        println!("  Orphaned SSL Certs ({}):", res.removed_certs.len());
        for cert in &res.removed_certs {
            println!("    - /etc/letsencrypt/live/{}", cert);
        }
    }
    if !res.removed_containers.is_empty() {
        println!(
            "  Exited/Orphaned Containers ({}):",
            res.removed_containers.len()
        );
        for c in &res.removed_containers {
            println!("    - {}", c);
        }
    }
    if !res.removed_images.is_empty() {
        println!("  Unused Images ({}):", res.removed_images.len());
        for img in &res.removed_images {
            println!("    - {}", img);
        }
    }
    if !res.removed_netns.is_empty() {
        println!(
            "  Orphaned Network Namespaces ({}):",
            res.removed_netns.len()
        );
        for ns in &res.removed_netns {
            println!("    - {}", ns);
        }
    }

    let total_items = res.removed_instances.len()
        + res.removed_nginx_configs.len()
        + res.removed_certs.len()
        + res.removed_containers.len()
        + res.removed_images.len()
        + res.removed_netns.len();

    println!("------------------------------------------------------------");
    if total_items == 0 {
        println!("  System is completely clean! No orphaned resources found.");
    } else {
        println!(
            "  Total Resources {}: {}",
            if res.dry_run { "Found" } else { "Pruned" },
            total_items
        );
        println!(
            "  Reclaimed Disk Space: {}",
            format_bytes(res.reclaimed_bytes)
        );
    }

    if !res.errors.is_empty() {
        println!("\n  Warnings/Errors ({}):", res.errors.len());
        for err in &res.errors {
            eprintln!("    - {}", err);
        }
    }
}

type StringMap = std::collections::HashMap<String, String>;

fn run_interactive_cli_merge(
    preview: &aether_common::system::MigrationPreview,
    explicit_vars: &StringMap,
) -> (Option<StringMap>, Option<StringMap>) {
    let mut reconciled = std::collections::HashMap::new();

    let total_changes = preview.variable_diffs.len();
    if total_changes == 0 && preview.port_diff.auto_migrated {
        println!(
            "No variable changes detected between v{} and v{}.",
            preview.current_version, preview.target_version
        );
        return (None, Some(preview.port_diff.auto_migrated_ports.clone()));
    }

    println!("\n============================================================");
    println!(
        " [Configuration Migration: {} (v{} -> v{})]",
        preview.instance_id, preview.current_version, preview.target_version
    );
    if preview.is_downgrade {
        println!(
            " Mode: Downgrade (historical snapshot available: {})",
            if preview.has_history { "yes" } else { "no" }
        );
    } else {
        println!(" Mode: Upgrade");
    }
    println!(
        " Found {} configuration variable difference(s):",
        total_changes
    );
    println!("============================================================");

    for (idx, diff) in preview.variable_diffs.iter().enumerate() {
        println!(
            "\n[{}/{}] Variable: \x1b[1m{}\x1b[0m",
            idx + 1,
            total_changes,
            diff.key
        );

        if let Some(val) = explicit_vars.get(&diff.key) {
            println!("  Supplied via --env: {}", val);
            reconciled.insert(diff.key.clone(), val.clone());
            continue;
        }

        match diff.change_type {
            aether_common::system::VariableChangeType::New => {
                println!(
                    "  Status: \x1b[32mNEW\x1b[0m variable required by v{}",
                    preview.target_version
                );
                if let Some(ref def) = diff.default_value
                    && !def.is_empty()
                {
                    let val = prompt_input("  Accept default or type new value", Some(def))
                        .unwrap_or_else(|_| def.clone());
                    reconciled.insert(diff.key.clone(), val);
                } else {
                    loop {
                        let val = prompt_input("  Enter value", None).unwrap_or_default();
                        if !val.is_empty() || !diff.is_required {
                            reconciled.insert(diff.key.clone(), val);
                            break;
                        }
                        println!("  Error: This variable cannot be empty.");
                    }
                }
            }
            aether_common::system::VariableChangeType::Modified => {
                let curr = diff.current_value.as_deref().unwrap_or("");
                let hist = diff
                    .historical_value
                    .as_deref()
                    .or(diff.default_value.as_deref())
                    .unwrap_or("");
                println!(
                    "  Status: \x1b[33mMODIFIED\x1b[0m between current running pod and target version"
                );
                println!("  Current active value : {}", curr);
                println!("  Historical / default : {}", hist);
                let choice = prompt_input(
                    "  Keep current [C], restore target [T], or enter custom value",
                    Some("C"),
                )
                .unwrap_or_else(|_| "C".to_string());
                if choice.eq_ignore_ascii_case("c") {
                    reconciled.insert(diff.key.clone(), curr.to_string());
                } else if choice.eq_ignore_ascii_case("t") {
                    reconciled.insert(diff.key.clone(), hist.to_string());
                } else {
                    reconciled.insert(diff.key.clone(), choice);
                }
            }
            aether_common::system::VariableChangeType::Obsolete => {
                let curr = diff.current_value.as_deref().unwrap_or("");
                println!(
                    "  Status: \x1b[35mOBSOLETE\x1b[0m (present in running pod, but not defined in v{})",
                    preview.target_version
                );
                println!("  Current value: {}", curr);
                if prompt_confirm("  Keep variable?", true).unwrap_or(true) {
                    reconciled.insert(diff.key.clone(), curr.to_string());
                }
            }
        }
    }

    let port_override = if preview.port_diff.auto_migrated {
        if !preview.port_diff.auto_migrated_ports.is_empty() {
            println!("\nSmart Port Auto-Migration:");
            for (new_port, domain) in &preview.port_diff.auto_migrated_ports {
                println!("  Mapped container port {} -> {}", new_port, domain);
            }
        }
        Some(preview.port_diff.auto_migrated_ports.clone())
    } else {
        None
    };

    (Some(reconciled), port_override)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if handle_subcommands(&args) {
        return;
    }

    let mut manager = TerminalManager::new();
    let task_rx = manager.take_task_rx();

    if let Err(err) = run_tui_app(&mut manager, Some(task_rx)) {
        eprintln!("Fatal error running Aether TUI: {}", err);
        std::process::exit(1);
    }
}

fn print_instances_table(instances: &[types::InstanceInfo]) {
    if instances.is_empty() {
        println!("No instances found.");
        return;
    }

    let mut table = AsciiTable::new(vec![
        TableColumn::new("ID").min_width(10),
        TableColumn::new("NAME").min_width(16),
        TableColumn::new("PACKAGE").min_width(28),
        TableColumn::new("VERSION").min_width(10),
        TableColumn::new("STATUS").min_width(12),
        TableColumn::new("HEALTH").min_width(16),
        TableColumn::new("CPU").min_width(8),
        TableColumn::new("RSS").min_width(10),
        TableColumn::new("UPTIME").min_width(10),
        TableColumn::new("PORTS / DOMAINS"),
    ]);

    for inst in instances {
        let mut name = inst.name.as_deref().unwrap_or("-").to_string();
        if let Some(ref rep) = inst.replicas
            && rep.count > 1
        {
            name = format!("{} ({}x {})", name, rep.count, rep.mode);
        }
        let pkg = inst.package.as_deref().unwrap_or("-");
        let status_color = match inst.status.as_str() {
            "RUNNING" => format!("\x1b[32m{}\x1b[0m", inst.status),
            "STOPPED" => format!("\x1b[33m{}\x1b[0m", inst.status),
            "STARTING" | "RESTARTING" | "UPDATING" => format!("\x1b[36m{}\x1b[0m", inst.status),
            _ => inst.status.clone(),
        };

        let health_str = inst.health_status.as_deref().unwrap_or("-");
        let mut health_color = match health_str.to_uppercase().as_str() {
            "HEALTHY" => format!("\x1b[32m{}\x1b[0m", health_str),
            "UNHEALTHY" => format!("\x1b[31m{}\x1b[0m", health_str),
            "STARTING" => format!("\x1b[36m{}\x1b[0m", health_str),
            s if s.starts_with("DEGRADED") => format!("\x1b[33m{}\x1b[0m", health_str),
            s if s.starts_with("CRASH") => format!("\x1b[31m{}\x1b[0m", health_str),
            _ => health_str.to_string(),
        };
        if let Some(ref diag) = inst.crash_diagnosis
            && !diag.is_empty()
            && (inst.status != "RUNNING" || health_str != "HEALTHY")
        {
            if health_str == "-" {
                health_color = format!("\x1b[31m{}\x1b[0m", diag);
            } else {
                health_color = format!("{} \x1b[31m({})\x1b[0m", health_color, diag);
            }
        }

        let cpu = format!("{:.1}%", inst.cpu);
        let rss = if inst.rss == 0 {
            "-".to_string()
        } else {
            format_rss_kb(inst.rss)
        };

        let uptime_secs = if inst.status == "RUNNING" {
            inst.started_at
                .as_deref()
                .map(|s| aether_common::system::utils::calculate_uptime_secs(Some(s)))
                .or(inst.uptime)
                .unwrap_or(0)
        } else {
            0
        };

        let uptime = if uptime_secs == 0 {
            if inst.status == "RUNNING" && inst.started_at.is_some() {
                "0s".to_string()
            } else {
                "-".to_string()
            }
        } else if uptime_secs >= 86400 {
            format!("{}d {}h", uptime_secs / 86400, (uptime_secs % 86400) / 3600)
        } else if uptime_secs >= 3600 {
            format!("{}h {}m", uptime_secs / 3600, (uptime_secs % 3600) / 60)
        } else if uptime_secs >= 60 {
            format!("{}m {}s", uptime_secs / 60, uptime_secs % 60)
        } else {
            format!("{}s", uptime_secs)
        };

        let ports = if let Some(ref p) = inst.ports {
            if p.is_empty() {
                "-".to_string()
            } else {
                let mut entries: Vec<String> =
                    p.iter().map(|(k, v)| format!("{} -> {}", k, v)).collect();
                entries.sort();
                entries.join(", ")
            }
        } else {
            "-".to_string()
        };

        table.add_row(vec![
            inst.id.clone(),
            if name.len() > 15 {
                format!("{}...", &name[..12])
            } else {
                name
            },
            if pkg.len() > 27 {
                format!("{}...", &pkg[..24])
            } else {
                pkg.to_string()
            },
            inst.version.clone(),
            status_color,
            health_color,
            cpu,
            rss,
            uptime,
            ports,
        ]);
    }

    for line in table.render() {
        println!("{}", line);
    }
}

fn print_instance_replicas(client: &client::DaemonClient, id_or_name: &str, out_fmt: OutputFormat) {
    let instances = match client.list_instances() {
        Ok(insts) => insts,
        Err(e) => {
            eprintln!("Failed to fetch instances: {}", e);
            std::process::exit(1);
        }
    };

    let real_id = client
        .resolve_instance_id(id_or_name)
        .unwrap_or_else(|_| id_or_name.to_string());
    let inst = match instances
        .iter()
        .find(|i| i.id == real_id || i.name.as_deref() == Some(id_or_name))
    {
        Some(i) => i,
        None => {
            eprintln!("Instance '{}' not found.", id_or_name);
            std::process::exit(1);
        }
    };

    match out_fmt {
        OutputFormat::Json | OutputFormat::Yaml => {
            let val = webergency_stack_core::json!({
                "id": inst.id,
                "name": inst.name,
                "replicas": inst.replicas,
                "replicaDetails": inst.replica_details
            });
            print_formatted_value(&val, out_fmt);
            return;
        }
        OutputFormat::Quiet => {
            if let Some(ref details) = inst.replica_details {
                for rep in details {
                    println!("{}", rep.container_name);
                }
            }
            return;
        }
        OutputFormat::Table => {}
    }

    let inst_name = inst.name.as_deref().unwrap_or(&inst.id);
    let replicas_cfg = match inst.replicas {
        Some(ref r) => r,
        None => {
            println!(
                "Instance '{}' ({}) has no replicas configured (running as single instance).",
                inst_name, inst.id
            );
            return;
        }
    };

    println!(
        "\x1b[1mInstance Replicas:\x1b[0m {} ({})",
        inst_name, inst.id
    );
    let mut kv = KeyValueList::new();
    kv.add("Mode", &replicas_cfg.mode);
    kv.add("Count", replicas_cfg.count.to_string());
    kv.add("Port Step", replicas_cfg.port_step.to_string());
    if let Some(ref hash) = replicas_cfg.hash {
        kv.add("Hash Routing", hash);
    }
    if !inst.domains.is_empty() {
        kv.add("Domains", inst.domains.join(", "));
    }
    for line in kv.render() {
        println!("  {}", line);
    }
    println!();

    let details = match inst.replica_details {
        Some(ref d) if !d.is_empty() => d,
        _ => {
            println!("No replica details available.");
            return;
        }
    };

    let mut table = AsciiTable::new(vec![
        TableColumn::new("INDEX").min_width(6),
        TableColumn::new("SLOT").min_width(8),
        TableColumn::new("ENDPOINT").min_width(24),
        TableColumn::new("CONTAINER").min_width(28),
        TableColumn::new("STATUS").min_width(14),
        TableColumn::new("HEALTH").min_width(14),
        TableColumn::new("CPU").min_width(8),
        TableColumn::new("RSS").min_width(10),
        TableColumn::new("PID"),
    ]);

    for rep in details {
        let slot_str = rep
            .slot
            .map(|s| format!("#{}", s))
            .unwrap_or_else(|| "-".to_string());
        let endpoint = format!("{}:{}", rep.ip, rep.port);
        let status_color = match rep.status.as_str() {
            "RUNNING" => format!("\x1b[32m● {}\x1b[0m", rep.status),
            "STOPPED" => format!("\x1b[31m■ {}\x1b[0m", rep.status),
            "STARTING" => format!("\x1b[36m▲ {}\x1b[0m", rep.status),
            _ => rep.status.clone(),
        };

        let health_str = rep.health_status.as_deref().unwrap_or("-");
        let health_color = match health_str.to_uppercase().as_str() {
            "HEALTHY" => format!("\x1b[32m● {}\x1b[0m", health_str),
            "UNHEALTHY" => format!("\x1b[31m■ {}\x1b[0m", health_str),
            "STARTING" => format!("\x1b[36m▲ {}\x1b[0m", health_str),
            _ => health_str.to_string(),
        };

        let cpu = format!("{:.1}%", rep.cpu);
        let rss = if rep.rss == 0 {
            "-".to_string()
        } else {
            format_rss_kb(rep.rss)
        };

        let pid_str = rep
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());

        table.add_row(vec![
            rep.index.to_string(),
            slot_str,
            endpoint,
            if rep.container_name.len() > 27 {
                format!("{}...", &rep.container_name[..24])
            } else {
                rep.container_name.clone()
            },
            status_color,
            health_color,
            cpu,
            rss,
            pid_str,
        ]);
    }

    for line in table.render() {
        println!("{}", line);
    }
}

fn print_instance_allowlist(id: &str, info: &client::AllowlistInfo, out_fmt: OutputFormat) {
    match out_fmt {
        OutputFormat::Json | OutputFormat::Yaml => {
            print_formatted_value(&info.to_json(), out_fmt);
            return;
        }
        OutputFormat::Quiet => {
            for d in &info.allowed_domains {
                println!("{}", d);
            }
            for ip in &info.allowed_ips {
                println!("{}", ip);
            }
            return;
        }
        OutputFormat::Table => {}
    }

    println!(
        "\x1b[1mInstance Allowlist (Egress):\x1b[0m \x1b[36m{}\x1b[0m\n",
        id
    );

    println!("  \x1b[1mAllowed Domains:\x1b[0m");
    if info.allowed_domains.is_empty() {
        println!("    \x1b[90m(none - all egress DNS queries blocked)\x1b[0m");
    } else {
        for d in &info.allowed_domains {
            println!("    \x1b[32m•\x1b[0m {}", d);
        }
    }

    println!("\n  \x1b[1mAllowed IPs & CIDR Subnets:\x1b[0m");
    if info.allowed_ips.is_empty() {
        println!("    \x1b[90m(none - all direct egress IP traffic blocked)\x1b[0m");
    } else {
        for ip in &info.allowed_ips {
            println!("    \x1b[32m•\x1b[0m {}", ip);
        }
    }
    println!();
}

fn run_list_backups_cli(args: &[String]) -> ! {
    let parsed = CliArgs::parse_from_index(args, 2, &["list", "l", "json", "yaml", "q", "quiet"]);
    let fmt = parsed.output_format();
    let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
    let client = client::DaemonClient::with_token(custom_token);
    match client.list_backups() {
        Ok(backups) => {
            match fmt {
                OutputFormat::Json | OutputFormat::Yaml => {
                    print_formatted_value(&backups.to_json(), fmt);
                }
                OutputFormat::Quiet => {
                    for b in &backups {
                        println!("{}", b.path);
                    }
                }
                OutputFormat::Table => {
                    print_backups_table(&backups);
                }
            }
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("Failed to list backups: {}", e);
            std::process::exit(1);
        }
    }
}

fn print_backups_table(backups: &[aether_common::system::BackupArchiveInfo]) {
    if backups.is_empty() {
        println!("No managed backups found in /var/lib/aether/backups/.");
        return;
    }

    let mut table = AsciiTable::new(vec![
        TableColumn::new("FILENAME").min_width(36),
        TableColumn::new("INSTANCE").min_width(16),
        TableColumn::new("CREATED AT").min_width(24),
        TableColumn::new("SIZE").min_width(12),
        TableColumn::new("SECRETS").min_width(12),
        TableColumn::new("PATH"),
    ]);

    for b in backups {
        let inst = b.instance_id.as_deref().unwrap_or("-");
        let created = b.created_at.as_deref().unwrap_or("-");
        let size = format_bytes(b.size_bytes);
        let secrets = if b.has_portable_secrets {
            "Encrypted"
        } else {
            "Omitted"
        };
        table.add_row(vec![
            b.filename.clone(),
            inst.to_string(),
            created.to_string(),
            size,
            secrets.to_string(),
            b.path.clone(),
        ]);
    }

    for line in table.render() {
        println!("{}", line);
    }
}

fn parse_aether_system_mode(args: &[String]) -> (bool, Option<std::path::PathBuf>) {
    let parsed = CliArgs::parse_from_index(args, 2, &["system", "user", "start", "purge"]);
    let mut system_mode = webergency_stack_core::sys::paths::is_root_user();
    if parsed.has_flag("system") {
        system_mode = true;
    } else if parsed.has_flag("user") {
        system_mode = false;
    }
    let custom_bin = parsed.flag("bin").map(std::path::PathBuf::from);
    (system_mode, custom_bin)
}

fn build_aether_service_spec(
    system_mode: bool,
    custom_bin: Option<std::path::PathBuf>,
) -> (
    webergency_stack_core::sys::paths::AppPaths,
    webergency_stack_core::sys::service::ServiceSpec,
) {
    use webergency_stack_core::sys::paths::AppPaths;
    use webergency_stack_core::sys::service::{ServiceManager, ServiceSpec};

    let paths = AppPaths::for_app_with_mode("aether", system_mode);
    let bin_path =
        custom_bin.unwrap_or_else(|| ServiceManager::resolve_daemon_binary("aether-daemon"));

    let mut spec = ServiceSpec::for_app(
        "aether",
        "aether",
        "Aether Container Micro-PaaS & Pod Manager Daemon",
        bin_path,
    )
    .with_system_mode(system_mode);

    spec.working_dir = Some(paths.data_dir.clone());
    spec.stdout_log = Some(paths.log_file("aether"));
    spec.stderr_log = Some(paths.log_file("aether.err"));
    spec.pid_file = Some(paths.pid_file("aether"));

    (paths, spec)
}

fn run_aether_install_cli(args: &[String]) -> ! {
    use webergency_stack_core::sys::service::ServiceManager;

    let (system_mode, custom_bin) = parse_aether_system_mode(args);
    let (paths, spec) = build_aether_service_spec(system_mode, custom_bin);

    if let Err(e) = paths.ensure_dirs() {
        eprintln!("Failed to create Aether directories: {}", e);
        std::process::exit(1);
    }

    let config_file = paths.config_file("yml");
    if !config_file.exists() {
        let default_yaml = format!(
            "runtime: podman\napiBind: 127.0.0.1:8585\ninstancesPath: {}\n",
            paths.data_dir.join("instances").to_string_lossy()
        );
        let _ = std::fs::write(&config_file, default_yaml);
        println!("Created default configuration: {}", config_file.display());
    }

    match ServiceManager::install(&spec) {
        Ok(unit_path) => {
            println!(
                "Installed Aether daemon service ({:?}) at {}",
                ServiceManager::detect_backend(),
                unit_path.display()
            );
            println!("  Data directory : {}", paths.data_dir.display());
            println!("  Log directory  : {}", paths.log_dir.display());
            println!("  Daemon binary  : {}", spec.exec_path.display());
        }
        Err(e) => {
            eprintln!("Failed to install Aether daemon service: {}", e);
            std::process::exit(1);
        }
    }

    if args.iter().any(|a| a == "--start") {
        if let Err(e) = ServiceManager::start(&spec) {
            eprintln!("Failed to start Aether service: {}", e);
            std::process::exit(1);
        }
        println!("Aether daemon service started.");
    } else {
        println!("Run 'aether service start' to start the daemon.");
    }
    std::process::exit(0);
}

fn run_aether_service_cli(args: &[String]) -> ! {
    use webergency_stack_core::sys::service::ServiceManager;

    let action = args
        .get(2)
        .filter(|a| !a.starts_with('-'))
        .map(|s| s.as_str())
        .unwrap_or("status");
    let (system_mode, custom_bin) = parse_aether_system_mode(args);
    let (paths, spec) = build_aether_service_spec(system_mode, custom_bin);

    match action {
        "start" => {
            let _ = paths.ensure_dirs();
            if let Err(e) = ServiceManager::start(&spec) {
                eprintln!("Failed to start Aether service: {}", e);
                std::process::exit(1);
            }
            println!("Aether daemon service started.");
        }
        "stop" => {
            if let Err(e) = ServiceManager::stop(&spec) {
                eprintln!("Failed to stop Aether service: {}", e);
                std::process::exit(1);
            }
            println!("Aether daemon service stopped.");
        }
        "restart" => {
            let _ = paths.ensure_dirs();
            if let Err(e) = ServiceManager::restart(&spec) {
                eprintln!("Failed to restart Aether service: {}", e);
                std::process::exit(1);
            }
            println!("Aether daemon service restarted.");
        }
        "status" => match ServiceManager::status(&spec) {
            Ok(st) => {
                println!("--- Aether Daemon Service Status ---");
                let mut kv = KeyValueList::new();
                kv.add("Service Name", &st.name);
                kv.add("Backend", format!("{:?}", st.backend));
                kv.add("Enabled", st.enabled.to_string());
                kv.add("State", format!("{:?}", st.state));
                kv.add("PID", format!("{:?}", st.pid));
                kv.add("Unit File", st.unit_path.display().to_string());
                kv.add("Data Dir", paths.data_dir.display().to_string());
                kv.add("Logs", paths.log_file("aether").display().to_string());
                for line in kv.render() {
                    println!("  {}", line);
                }
            }
            Err(e) => {
                eprintln!("Failed to query Aether service status: {}", e);
                std::process::exit(1);
            }
        },
        "logs" => {
            let parsed = CliArgs::parse_from_index(args, 3, &[]);
            let lines = parsed
                .flag_or("lines", "n")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100);
            let log_file = paths.log_file("aether");
            if !log_file.exists() {
                println!("No daemon log file found at {}", log_file.display());
            } else if let Ok(tail) =
                webergency_stack_core::obs::read_last_lines_filtered(&log_file, lines, None)
            {
                for line in tail {
                    println!("{}", line);
                }
            }
        }
        other => {
            eprintln!(
                "Unknown service action: '{}'. Expected: start, stop, restart, status, logs",
                other
            );
            std::process::exit(1);
        }
    }
    std::process::exit(0);
}

fn run_aether_uninstall_cli(args: &[String]) -> ! {
    use webergency_stack_core::sys::service::ServiceManager;

    let (system_mode, custom_bin) = parse_aether_system_mode(args);
    let (paths, spec) = build_aether_service_spec(system_mode, custom_bin);
    let purge = args.iter().any(|a| a == "--purge");

    if let Err(e) = ServiceManager::uninstall(&spec) {
        eprintln!("Failed to uninstall Aether service: {}", e);
        std::process::exit(1);
    }
    println!("Uninstalled Aether daemon service.");

    if purge {
        for dir in [
            &paths.data_dir,
            &paths.config_dir,
            &paths.log_dir,
            &paths.run_dir,
        ] {
            if dir.exists() {
                let _ = std::fs::remove_dir_all(dir);
                println!("Purged directory: {}", dir.display());
            }
        }
    }
    std::process::exit(0);
}

#[derive(Debug, Clone)]
struct LocalDevManifest {
    name: String,
    image: String,
    dockerfile: Option<String>,
    context: Option<String>,
    mounts: Vec<String>,
    workdir: Option<String>,
    command: Vec<String>,
    ports: std::collections::HashMap<String, String>,
    allowed_domains: Vec<String>,
    allowed_ips: Vec<String>,
}

fn expand_relative_mount(spec: &str, base_dir: &std::path::Path) -> Result<String, String> {
    let trimmed = spec.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return aether_common::system::validate_bind_mount(trimmed);
    }
    let host_raw = parts[0];
    let resolved_host = if host_raw.starts_with('/') {
        std::path::PathBuf::from(host_raw)
    } else if host_raw == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(host_raw)
    };
    let canonical_host = resolved_host.canonicalize().unwrap_or(resolved_host);
    let rebuilt = if parts.len() == 3 {
        format!(
            "{}:{}:{}",
            canonical_host.to_string_lossy(),
            parts[1],
            parts[2]
        )
    } else {
        format!("{}:{}", canonical_host.to_string_lossy(), parts[1])
    };
    aether_common::system::validate_bind_mount(&rebuilt)
}

fn load_local_dev_manifest(path: &std::path::Path) -> Result<LocalDevManifest, String> {
    let abs_path = path
        .canonicalize()
        .map_err(|e| format!("Could not read '{}': {}", path.display(), e))?;
    let base_dir = abs_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();

    let raw = std::fs::read_to_string(&abs_path)
        .map_err(|e| format!("Failed to read '{}': {}", abs_path.display(), e))?;
    let root: webergency_stack_core::codec::ConfigValue =
        aether_common::system::yaml::from_yaml_str(&raw)
            .map_err(|e| format!("Failed to parse YAML '{}': {}", abs_path.display(), e))?;
    let section = root.get("container").cloned().unwrap_or_else(|| root.clone());

    let default_name = base_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("dev-pod")
        .to_string();
    let name = root
        .get("name")
        .or_else(|| section.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name);

    let dockerfile = section
        .get("dockerfile")
        .or_else(|| root.get("dockerfile"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = std::path::Path::new(s);
            if p.is_absolute() {
                p.to_string_lossy().to_string()
            } else {
                base_dir.join(p).to_string_lossy().to_string()
            }
        });

    let context = section
        .get("context")
        .or_else(|| root.get("context"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = std::path::Path::new(s);
            if p.is_absolute() {
                p.to_string_lossy().to_string()
            } else {
                base_dir.join(p).to_string_lossy().to_string()
            }
        })
        .or_else(|| {
            dockerfile.as_deref().map(|df| {
                std::path::Path::new(df)
                    .parent()
                    .unwrap_or(&base_dir)
                    .to_string_lossy()
                    .to_string()
            })
        });

    let mut image = section
        .get("image")
        .or_else(|| root.get("image"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    if image.is_empty() {
        if dockerfile.is_some() {
            image = format!(
                "aether-dev-{}:latest",
                aether_common::system::sanitize_image_name(&name)
            );
        } else {
            return Err(format!(
                "'{}' must specify either 'image' or 'dockerfile'",
                abs_path.display()
            ));
        }
    }

    let mut mounts = Vec::new();
    if let Some(arr) = section
        .get("mounts")
        .or_else(|| section.get("volumes"))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                mounts.push(expand_relative_mount(s, &base_dir)?);
            }
        }
    } else if let Some(single) = section.get("mount").and_then(|v| v.as_str()) {
        mounts.push(expand_relative_mount(single, &base_dir)?);
    }

    let workdir = section
        .get("workdir")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let command: Vec<String> = if let Some(arr) = section.get("command").and_then(|v| v.as_array()) {
        arr.iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect()
    } else if let Some(cmd_str) = section.get("command").and_then(|v| v.as_str()) {
        cmd_str.split_whitespace().map(|s| s.to_string()).collect()
    } else {
        Vec::new()
    };

    let ports = aether_common::system::manifest::extract_ports_map(&section);
    let allowed_domains = aether_common::system::manifest::extract_domains_list(&section);
    let allowed_ips: Vec<String> = section
        .get("allowedIPs")
        .or_else(|| section.get("allowed_ips"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Ok(LocalDevManifest {
        name,
        image,
        dockerfile,
        context,
        mounts,
        workdir,
        command,
        ports,
        allowed_domains,
        allowed_ips,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_declarative_cli_app_help_and_completions() {
        let app = build_cli_app();
        let general = app.render_general_help();
        assert!(general.contains("Aether CLI"));
        assert!(general.contains("Instance Management:"));
        assert!(general.contains("Security & Firewall (Egress):"));
        assert!(general.contains("Maintenance & Storage:"));
        assert!(general.contains("Daemon Lifecycle & System:"));
        assert!(general.contains("System & Administration:"));

        let logs_help = app.render_subcommand_help("logs").expect("logs help");
        assert!(logs_help.contains("--follow"));
        assert!(logs_help.contains("--replica"));

        let reps_help = app.render_subcommand_help("reps").expect("alias reps help");
        assert!(reps_help.contains("replicas"));

        let up_help = app.render_subcommand_help("up").expect("up help");
        assert!(up_help.contains("--build"));
    }

    #[test]
    fn test_load_local_dev_manifest_expands_relative_mounts_and_dockerfile() {
        let tmp = std::env::temp_dir().join(format!("aether_up_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let yml_path = tmp.join("aether.yml");
        std::fs::write(
            &yml_path,
            r#"name: api-employer
dockerfile: ./Dockerfile.dev
mounts:
  - .:/workspace:rw
workdir: /workspace
command: ["node", "dist/src/main.js"]
ports:
  "6086": api-employer.sandbox.ramp.global
allowedDomains:
  - demo.ramp.global:32770
  - api.app.ramp.global
allowedIPs:
  - 1.1.1.1:443
"#,
        )
        .unwrap();

        let spec = load_local_dev_manifest(&yml_path).unwrap();
        let canonical_tmp = tmp.canonicalize().unwrap();
        assert_eq!(spec.name, "api-employer");
        assert_eq!(spec.image, "aether-dev-api-employer:latest");
        assert_eq!(
            spec.mounts,
            vec![format!("{}:/workspace:rw", canonical_tmp.to_string_lossy())]
        );
        assert_eq!(spec.workdir.as_deref(), Some("/workspace"));
        assert_eq!(spec.command, vec!["node", "dist/src/main.js"]);
        assert_eq!(
            spec.ports.get("6086").map(|s| s.as_str()),
            Some("api-employer.sandbox.ramp.global")
        );
        assert_eq!(
            spec.allowed_domains,
            vec!["demo.ramp.global:32770", "api.app.ramp.global"]
        );
        assert_eq!(spec.allowed_ips, vec!["1.1.1.1:443"]);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
