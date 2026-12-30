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
mod mcp;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LogSearchOutputLine {
    Match(String),
    Context(String),
    Separator,
}

pub(crate) fn filter_log_lines_with_context(
    lines: Vec<String>,
    pattern: Option<&str>,
    before: usize,
    after: usize,
) -> Vec<LogSearchOutputLine> {
    let Some(pat) = pattern.filter(|p| !p.is_empty()) else {
        return lines.into_iter().map(LogSearchOutputLine::Match).collect();
    };
    if lines.is_empty() {
        return Vec::new();
    }
    let matcher = webergency_stack_core::cli::tui::RegexMatcher::new(pat);
    let len = lines.len();
    let mut matched = vec![false; len];
    let mut include = vec![false; len];
    for (idx, line) in lines.iter().enumerate() {
        if matcher.is_match(&webergency_stack_core::cli::tui::strip_ansi(line)) {
            matched[idx] = true;
            let start = idx.saturating_sub(before);
            let end = (idx + after).min(len - 1);
            for slot in &mut include[start..=end] {
                *slot = true;
            }
        }
    }

    let mut out = Vec::new();
    let mut last_emitted: Option<usize> = None;
    let show_separators = before > 0 || after > 0;
    for (idx, line) in lines.into_iter().enumerate() {
        if !include[idx] {
            continue;
        }
        if show_separators
            && let Some(prev) = last_emitted
            && idx > prev + 1
        {
            out.push(LogSearchOutputLine::Separator);
        }
        if matched[idx] {
            out.push(LogSearchOutputLine::Match(line));
        } else {
            out.push(LogSearchOutputLine::Context(line));
        }
        last_emitted = Some(idx);
    }
    out
}

pub(crate) fn filter_log_lines_by_regex(lines: Vec<String>, grep: Option<&str>) -> Vec<String> {
    filter_log_lines_with_context(lines, grep, 0, 0)
        .into_iter()
        .filter_map(|item| match item {
            LogSearchOutputLine::Match(s) | LogSearchOutputLine::Context(s) => Some(s),
            LogSearchOutputLine::Separator => None,
        })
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
    .with_global_flag(FlagSpec::boolean(None, "yaml", "Output in YAML format"))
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
        )
        .with_example("aether ps")
        .with_example("aether ps --json"),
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
                "Number of latest historical lines to inspect (default: 50, or 20000 with --search)",
            ))
            .with_flag(FlagSpec::value(
                Some('s'),
                "search",
                "REGEX",
                "Search log lines by regular expression",
            ))
            .with_flag(FlagSpec::value(
                Some('g'),
                "grep",
                "REGEX",
                "Alias for --search: filter log lines by regular expression",
            ))
            .with_flag(FlagSpec::value(
                Some('B'),
                "before",
                "N",
                "Print N lines of leading context before each search match",
            ))
            .with_flag(FlagSpec::value(
                Some('A'),
                "after",
                "N",
                "Print N lines of trailing context after each search match",
            ))
            .with_flag(FlagSpec::value(
                Some('C'),
                "context",
                "N",
                "Print N lines of context before and after each search match",
            ))
            .with_flag(FlagSpec::boolean(
                None,
                "aether",
                "Show Aether management log (aether.log) instead of process stdout/stderr",
            ))
            .with_flag(FlagSpec::value(
                None,
                "source",
                "instance|aether",
                "Log source: 'instance' (process stdout/stderr) or 'aether' (management events)",
            ))
            .with_flag(FlagSpec::boolean(
                None,
                "no-color",
                "Disable colored timestamps and error highlighting",
            ))
            .with_example("aether logs pod-test -n 20")
            .with_example("aether logs pod-test --aether")
            .with_example("aether logs sbkfkv --search \"ERROR|WARN\" -B 2 -A 3")
            .with_example("aether logs sbkfkv --aether -s BACKUP -C 2")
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
        CommandSpec::new("remove", "Remove a pod instance and its registration")
            .with_aliases(["rm"])
            .with_category("Instance Management")
            .with_description(
                "Remove an instance container pod and unregister it from the daemon.",
            )
            .with_arg(ArgSpec::required(
                "id_or_name",
                "Instance ID or pod name (required)",
            ))
            .with_example("aether remove pod-test")
            .with_example("aether rm sbkfkv"),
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
        .with_flag(FlagSpec::value(
            None,
            "port-step",
            "step",
            "Port increment per worker in 'process' mode (1 - 100, default: 1)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "hash",
            "spec",
            "Sticky routing: 'none', 'ip', 'header:<NAME>', or 'cookie:<NAME>'",
        ))
        .with_flag(FlagSpec::value(
            None,
            "sticky-header",
            "header",
            "Shorthand for --hash header:<NAME> (routes matching header to the same replica)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "sticky-cookie",
            "cookie",
            "Shorthand for --hash cookie:<NAME> (routes matching cookie to the same replica)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "strategy",
            "strategy",
            "Rollout strategy for pod mode: 'blue-green' (atomic) or 'rolling' (capped surge)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "max-surge",
            "count",
            "Max extra pods during 'rolling' strategy cutover (1 - 32, default: 1)",
        ))
        .with_example("aether scale sbkfkv 4")
        .with_example("aether scale my-service 3 --mode process --port-step 1")
        .with_example("aether scale my-service 3 --mode pod --sticky-header X-Tenant-Id")
        .with_example("aether scale my-service 4 --mode pod --strategy rolling --max-surge 1"),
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
        .with_flag(FlagSpec::value(
            None,
            "unset",
            "KEY",
            "Remove an environment variable (repeatable)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "rename",
            "OLD=NEW",
            "Copy active value from OLD to NEW and remove OLD (repeatable)",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "prune-obsolete",
            "Automatically drop obsolete variables absent from target .env.example",
        ))
        .with_flag(FlagSpec::value(
            None,
            "port",
            "PORT=TARGET",
            "Bind or override exposed container port to domain/host port (repeatable)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "drop-port",
            "PORT",
            "Remove a port mapping during update (repeatable)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "rename-port",
            "OLD=NEW",
            "Carry bound target from OLD port onto NEW port and drop OLD (repeatable)",
        ))
        .with_example("aether update pod-test latest")
        .with_example("aether update pod-test 1.0.8 -y --prune-obsolete")
        .with_example("aether update pod-test 1.0.8 --port 3012=admin.example.com --rename-port 3012=3022")
        .with_example("aether update pod-test 1.0.8 --rename API_ENDPOINT=SERVICE_API_URL --unset LEGACY_FLAG"),
    )
    .with_command(
        CommandSpec::new(
            "ports",
            "Inspect or live-update exposed container port bindings (zero restart)",
        )
        .with_aliases(["port"])
        .with_category("Instance Management")
        .with_description(
            "Inspect active and manifest-exposed ports for an instance, or bind/unbind ports live via aether-ingress with zero container restart.",
        )
        .with_arg(ArgSpec::required(
            "id_or_name",
            "Instance ID or pod name (required)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "set",
            "PORT=TARGET",
            "Bind or update a port mapping (repeatable; empty target unbinds)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "unset",
            "PORT",
            "Remove a port mapping completely (repeatable)",
        ))
        .with_example("aether ports pod-test")
        .with_example("aether ports pod-test --set 3032=metrics.staging.ramp.global"),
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
        ))
        .with_example("aether allowlist pod-test")
        .with_example("aether allowlist pod-test --json"),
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
        .with_flag(FlagSpec::boolean(None, "start", "Start service immediately after install"))
        .with_example("sudo aether install --system --start"),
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
        ))
        .with_example("sudo aether uninstall")
        .with_example("sudo aether uninstall --purge -y"),
    )
    .with_command(
        CommandSpec::new(
            "user",
            "Manage multi-tenant users and fine-grained roles/permissions",
        )
        .with_category("Daemon Lifecycle & System")
        .with_description(
            "Create, list, or remove multi-tenant users and assign roles or explicit capabilities.",
        )
        .with_arg(ArgSpec::required("action", "create | list | remove"))
        .with_arg(ArgSpec::optional("args...", "For create: <name> <role> <password>; for remove: <name>"))
        .with_flag(FlagSpec::value(None, "tenant", "tenant", "Scope user to a tenant ID"))
        .with_flag(FlagSpec::value(
            None,
            "permissions",
            "p1,p2",
            "Comma-separated explicit permissions override",
        ))
        .with_example("aether user list")
        .with_example("aether user create alice operator <password> --tenant acme")
        .with_example("aether user remove alice"),
    )
    .with_command(
        CommandSpec::new(
            "apikey",
            "Manage scoped API keys for metrics, pod ops, or tenant admin",
        )
        .with_aliases(["apikeys"])
        .with_category("Daemon Lifecycle & System")
        .with_description(
            "Create, list, or revoke scoped API keys for CI/CD automation, metrics scraping, or tenant operations.",
        )
        .with_arg(ArgSpec::required("action", "create | list | revoke"))
        .with_arg(ArgSpec::optional("target", "Key name (for create) or key ID/name (for revoke)"))
        .with_flag(FlagSpec::value(
            None,
            "role",
            "role",
            "Key role (e.g. readonly, operator, admin)",
        ))
        .with_flag(FlagSpec::value(None, "tenant", "tenant", "Scope key to a tenant ID"))
        .with_flag(FlagSpec::value(
            None,
            "permissions",
            "p1,p2",
            "Comma-separated explicit permissions override",
        ))
        .with_example("aether apikey list")
        .with_example("aether apikey create ci-bot --role readonly")
        .with_example("aether apikey revoke <key_id>"),
    )
    .with_command(
        CommandSpec::new(
            "metrics",
            "Fetch tenant-scoped or global pod & host metrics",
        )
        .with_category("Daemon Lifecycle & System")
        .with_description("Fetch Prometheus-formatted host and pod metrics from the daemon.")
        .with_example("aether metrics")
        .with_example("aether metrics --json"),
    )
    .with_command(
        CommandSpec::new(
            "runtime",
            "Inspect or install task isolation runtimes (gvisor, krun)",
        )
        .with_category("Daemon Lifecycle & System")
        .with_description(
            "Inspect availability and registration status of OCI, gVisor (runsc), and libkrun (crun-krun) isolation runtimes, or install gvisor/krun via the daemon.",
        )
        .with_arg(ArgSpec::required("action", "status | install"))
        .with_arg(ArgSpec::optional(
            "isolation",
            "gvisor | krun (required for install)",
        ))
        .with_flag(FlagSpec::boolean(None, "json", "Output JSON"))
        .with_example("aether runtime status")
        .with_example("aether runtime status --json")
        .with_example("aether runtime install gvisor")
        .with_example("aether runtime install krun"),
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
        .with_arg(ArgSpec::optional("command...", "Command to run inside container (default: sh)"))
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
    .with_command(
        CommandSpec::new(
            "run",
            "Run a one-shot ephemeral task sandbox and discard it immediately after completion",
        )
        .with_category("Agentic Tasks")
        .with_flag(FlagSpec::value(None, "image", "ref", "OCI container image (overrides template/capabilities)"))
        .with_flag(FlagSpec::value(None, "template", "name", "Named sandbox template (e.g. minimal, python, node, browser)"))
        .with_flag(FlagSpec::value(None, "cap", "capability", "Required capability tag (repeatable; auto-selects lightest matching template)"))
        .with_flag(FlagSpec::value(None, "id", "task_id", "Optional task identifier"))
        .with_flag(FlagSpec::value(
            None,
            "allow",
            "domain_or_ip",
            "Allow outbound domain or IP/CIDR (repeatable; offline by default)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "mount",
            "host:container[:opts]",
            "Bind mount host path into container (repeatable)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "env",
            "K=V",
            "Environment variable (repeatable)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "file",
            "dest=local_src",
            "Inject local file into /workspace/<dest> (repeatable)",
        ))
        .with_flag(FlagSpec::value(
            None,
            "collect",
            "rel_path",
            "Collect artifact from /workspace/<rel_path> before teardown (repeatable)",
        ))
        .with_flag(FlagSpec::value(None, "workdir", "path", "Container workdir (default: /workspace)"))
        .with_flag(FlagSpec::value(None, "cpu", "cores", "CPU limit (default: 1.0)"))
        .with_flag(FlagSpec::value(None, "memory", "size", "Memory limit (default: 512m)"))
        .with_flag(FlagSpec::value(None, "timeout", "secs", "Execution timeout in seconds (default: 120)"))
        .with_flag(FlagSpec::boolean(None, "read-only", "Mount container rootfs read-only with tmpfs /tmp"))
        .with_flag(FlagSpec::value(None, "isolation", "mode", "Isolation runtime: oci | gvisor | krun"))
        .with_flag(FlagSpec::value(None, "stdin", "text", "UTF-8 text piped to command stdin"))
        .with_flag(FlagSpec::boolean(None, "stream", "Stream stdout/stderr live via NDJSON"))
        .with_flag(FlagSpec::boolean(None, "json", "Output result as JSON"))
        .with_example("aether run --image python:3.12-slim -- python3 -c \"print(2+2)\"")
        .with_example("aether run --image node:22-alpine --allow registry.npmjs.org --file script.js=./script.js -- node script.js"),
    )
    .with_command(
        CommandSpec::new(
            "task",
            "Manage multi-step ephemeral task-bound sandbox sessions",
        )
        .with_category("Agentic Tasks")
        .with_arg(ArgSpec::required("action", "create | exec | templates | ls | rm | shell | upload | download | fork | preview | preview-stop"))
        .with_arg(ArgSpec::optional("task_id", "Task session ID"))
        .with_flag(FlagSpec::value(None, "image", "ref", "OCI container image (for create; overrides template/capabilities)"))
        .with_flag(FlagSpec::value(None, "template", "name", "Named sandbox template (for create)"))
        .with_flag(FlagSpec::value(None, "cap", "capability", "Required capability tag (for create; repeatable)"))
        .with_flag(FlagSpec::value(None, "id", "task_id", "Optional task identifier (for create)"))
        .with_flag(FlagSpec::value(None, "allow", "domain_or_ip", "Allow outbound domain or IP/CIDR (for create)"))
        .with_flag(FlagSpec::value(None, "isolation", "mode", "Isolation runtime: oci | gvisor | krun (for create)"))
        .with_flag(FlagSpec::value(None, "ttl", "secs", "Max session lifetime in seconds (default: 900)"))
        .with_flag(FlagSpec::value(None, "idle", "secs", "Max idle lifetime in seconds (default: 300)"))
        .with_flag(FlagSpec::value(None, "stdin", "text", "UTF-8 text piped to command stdin (for exec)"))
        .with_flag(FlagSpec::boolean(None, "read-only", "Mount rootfs read-only (for create)"))
        .with_flag(FlagSpec::boolean(None, "archive", "Download as .tar.gz archive (for download)"))
        .with_flag(FlagSpec::boolean(None, "stream", "Stream output live (for exec)"))
        .with_flag(FlagSpec::boolean(None, "json", "Output JSON"))
        .with_example("aether task create --image python:3.12-slim --isolation gvisor --ttl 600")
        .with_example("aether task exec task_abcd1234 -- python3 -V")
        .with_example("aether task shell task_abcd1234")
        .with_example("aether task upload task_abcd1234 ./repo .")
        .with_example("aether task download task_abcd1234 dist ./dist.tar.gz --archive")
        .with_example("aether task ls")
        .with_example("aether task rm task_abcd1234"),
    )
    .with_command(
        CommandSpec::new(
            "job",
            "Submit and manage asynchronous sandbox jobs",
        )
        .with_category("Agentic Tasks")
        .with_arg(ArgSpec::required("action", "submit | list | get | logs | cancel | delete"))
        .with_arg(ArgSpec::optional("job_id", "Job ID"))
        .with_flag(FlagSpec::value(None, "image", "ref", "OCI image"))
        .with_flag(FlagSpec::value(None, "template", "name", "Named sandbox template"))
        .with_flag(FlagSpec::value(None, "cap", "capability", "Required capability tag (repeatable)"))
        .with_flag(FlagSpec::value(None, "env", "K=V", "Environment variable (repeatable)"))
        .with_flag(FlagSpec::value(None, "allow", "domain_or_ip", "Allow outbound domain or IP/CIDR (repeatable)"))
        .with_flag(FlagSpec::value(None, "isolation", "mode", "Isolation runtime: oci | gvisor | krun"))
        .with_flag(FlagSpec::value(None, "cpu", "cores", "CPU limit (e.g. 1.0)"))
        .with_flag(FlagSpec::value(None, "memory", "size", "Memory limit (e.g. 512m)"))
        .with_flag(FlagSpec::value(None, "timeout", "secs", "Execution timeout in seconds"))
        .with_flag(FlagSpec::boolean(None, "read-only", "Mount container rootfs read-only"))
        .with_flag(FlagSpec::value(None, "retries", "n", "Max retry attempts (0-10)"))
        .with_flag(FlagSpec::value(None, "retry-backoff", "secs", "Base retry backoff in seconds (1-300)"))
        .with_flag(FlagSpec::value(None, "priority", "n", "Job priority (higher runs first)"))
        .with_flag(FlagSpec::value(None, "idempotency-key", "key", "Idempotency key"))
        .with_flag(FlagSpec::value(None, "webhook-url", "url", "HMAC-signed completion webhook URL"))
        .with_flag(FlagSpec::value(None, "webhook-secret", "secret", "HMAC signing secret"))
        .with_flag(FlagSpec::value(None, "status", "state", "Filter status (for list)"))
        .with_flag(FlagSpec::boolean(None, "json", "Output JSON"))
        .with_example("aether job submit --template python --retries 2 -- python3 -c 'print(1)'")
        .with_example("aether job list"),
    )
    .with_command(
        CommandSpec::new(
            "schedule",
            "Manage recurring cron schedules for sandbox jobs",
        )
        .with_category("Agentic Tasks")
        .with_arg(ArgSpec::required("action", "create | list | get | pause | resume | trigger | delete"))
        .with_arg(ArgSpec::optional("schedule_id", "Schedule ID"))
        .with_flag(FlagSpec::value(None, "name", "name", "Schedule display name"))
        .with_flag(FlagSpec::value(None, "cron", "expr", "5-field cron expression or @hourly/@daily/@every_5m"))
        .with_flag(FlagSpec::value(None, "timezone", "tz", "IANA timezone (e.g. Europe/Prague) or UTC/offset (alias: --tz)"))
        .with_flag(FlagSpec::value(None, "template", "name", "Named sandbox template"))
        .with_flag(FlagSpec::value(None, "image", "ref", "OCI image"))
        .with_flag(FlagSpec::value(None, "cap", "capability", "Required capability tag (repeatable)"))
        .with_flag(FlagSpec::value(None, "env", "K=V", "Environment variable (repeatable)"))
        .with_flag(FlagSpec::value(None, "allow", "domain_or_ip", "Allow outbound domain or IP/CIDR (repeatable)"))
        .with_flag(FlagSpec::value(None, "isolation", "mode", "Isolation runtime: oci | gvisor | krun"))
        .with_flag(FlagSpec::value(None, "cpu", "cores", "CPU limit (e.g. 1.0)"))
        .with_flag(FlagSpec::value(None, "memory", "size", "Memory limit (e.g. 512m)"))
        .with_flag(FlagSpec::value(None, "timeout", "secs", "Execution timeout in seconds"))
        .with_flag(FlagSpec::boolean(None, "read-only", "Mount container rootfs read-only"))
        .with_flag(FlagSpec::value(None, "overlap", "policy", "Overlap policy: skip | queue | cancel_previous"))
        .with_flag(FlagSpec::value(None, "retries", "n", "Max retry attempts (0-10)"))
        .with_flag(FlagSpec::value(None, "retry-backoff", "secs", "Base retry backoff in seconds (1-300)"))
        .with_flag(FlagSpec::value(None, "webhook-url", "url", "HMAC-signed completion webhook URL"))
        .with_flag(FlagSpec::value(None, "webhook-secret", "secret", "HMAC signing secret"))
        .with_example("aether schedule create --name nightly --cron @daily --template python -- python3 job.py"),
    )
    .with_command(
        CommandSpec::new(
            "usage",
            "Show tenant-scoped sandbox & job usage metering and live quota status",
        )
        .with_category("Agentic Tasks")
        .with_flag(FlagSpec::value(None, "tenant", "id", "Filter by tenant ID"))
        .with_example("aether usage"),
    )
    .with_command(
        CommandSpec::new(
            "receipts",
            "List recent immutable sandbox/job execution compliance receipts",
        )
        .with_category("Agentic Tasks")
        .with_flag(FlagSpec::value(None, "tenant", "id", "Filter by tenant ID"))
        .with_flag(FlagSpec::value(None, "limit", "n", "Max receipts to return (default: 50)"))
        .with_example("aether receipts --limit 25"),
    )
    .with_command(
        CommandSpec::new(
            "mcp",
            "Run a stdio Model Context Protocol (MCP) server exposing Aether sandboxes as tools",
        )
        .with_category("Agentic Tasks")
        .with_flag(FlagSpec::value(None, "url", "base_url", "Override Aether daemon API URL"))
        .with_flag(FlagSpec::value(Some('t'), "token", "token", "API bearer token"))
        .with_example("aether mcp"),
    )
    .with_command(
        CommandSpec::new(
            "doctor",
            "Run preflight host and daemon diagnostics (binaries, runtimes, systemd, permissions, disk)",
        )
        .with_category("System & Administration")
        .with_flag(FlagSpec::boolean(None, "json", "Output raw JSON report"))
        .with_flag(FlagSpec::boolean(None, "local", "Run checks locally without querying daemon API"))
        .with_flag(token_flag())
        .with_example("aether doctor")
        .with_example("aether doctor --local --json"),
    )
    .with_command(
        CommandSpec::new(
            "gc",
            "Reclaim stale task containers, netns, nft tables, static temp dirs, and orphaned job logs",
        )
        .with_category("System & Administration")
        .with_flag(FlagSpec::boolean(None, "dry-run", "Preview items to remove without deleting"))
        .with_flag(FlagSpec::boolean(None, "json", "Output raw JSON report"))
        .with_flag(token_flag())
        .with_example("aether gc --dry-run")
        .with_example("aether gc --json"),
    )
    .with_command(
        CommandSpec::new(
            "ingress",
            "Inspect native :80/:443 TLS ingress status, routes, and built-in Root CA",
        )
        .with_category("System & Administration")
        .with_description(
            "Manage aether-ingress routes (status, route add/remove, ca-cert) including L7 HTTP/HTTPS upstreams and L4 SNI TLS passthrough.",
        )
        .with_arg(ArgSpec::required("subcommand", "status | route | ca-cert"))
        .with_arg(ArgSpec::optional("action", "add | remove (for 'route')"))
        .with_arg(ArgSpec::optional("host", "Hostname or wildcard pattern (e.g. atlas.example.com)"))
        .with_arg(ArgSpec::optional("upstream", "Upstream URL (http://, https://, or tcp://)"))
        .with_flag(FlagSpec::boolean(
            None,
            "tls-passthrough",
            "Enable L4 SNI TLS passthrough instead of terminating TLS at ingress",
        ))
        .with_flag(FlagSpec::value(
            None,
            "cert-mode",
            "mode",
            "Certificate mode override: auto | acme | custom | self_ca",
        ))
        .with_flag(FlagSpec::value(
            None,
            "static-root",
            "dir",
            "Serve static assets from absolute directory <dir>",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "insecure-upstream",
            "Skip TLS verification when connecting to an HTTPS upstream",
        ))
        .with_flag(FlagSpec::boolean(
            None,
            "no-websocket",
            "Disable WebSocket Upgrade tunneling on this route",
        ))
        .with_flag(FlagSpec::boolean(None, "json", "Output raw JSON"))
        .with_flag(token_flag())
        .with_example("aether ingress status")
        .with_example("aether ingress route add atlas.example.com http://127.0.0.1:7443")
        .with_example("aether ingress route add atlas.example.com tcp://127.0.0.1:7443 --tls-passthrough")
        .with_example("aether ingress route remove atlas.example.com")
        .with_example("aether ingress ca-cert"),
    )
    .with_standard_admin_commands()
    .with_command(
        CommandSpec::new("help", "Show general help or detailed usage for a command")
            .with_category("Help & Information")
            .with_description(
                "Show the command overview, detailed usage for a single command, or pass --all to print usage for every command.",
            )
            .with_arg(ArgSpec::optional("command", "Specific subcommand to inspect"))
            .with_flag(FlagSpec::boolean(
                None,
                "all",
                "Print full detailed usage, options, and examples for all commands",
            ))
            .with_example("aether help")
            .with_example("aether help logs")
            .with_example("aether help --all"),
    )
    .with_command(
        CommandSpec::new("version", "Show Aether CLI version information")
            .with_category("Help & Information")
            .with_description("Print the installed Aether CLI version.")
            .with_example("aether version")
            .with_example("aether --version"),
    )
}

fn render_all_commands_help(app: &CliApp) -> String {
    let mut out = app.render_general_help();
    out.push_str("\n=== FULL COMMAND REFERENCE ===\n\n");
    for cmd in &app.commands {
        if let Some(detail) = app.render_subcommand_help(&cmd.name) {
            out.push_str(&detail);
            out.push_str(
                "\n--------------------------------------------------------------------------------\n\n",
            );
        }
    }
    out
}

fn print_general_help() {
    print!("{}", build_cli_app().render_general_help());
    println!("Run 'aether help --all' to print full usage and options for every command.");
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
                None,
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
            let mut isolation: Option<String> = None;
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
                    "--isolation" if i + 1 < flag_slice.len() => {
                        isolation = Some(flag_slice[i + 1].clone());
                        i += 2;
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
                isolation.as_deref(),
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
        "run" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("run");
                std::process::exit(0);
            }
            let dashdash = args.iter().position(|a| a == "--");
            let flag_slice = dashdash.map(|i| &args[2..i]).unwrap_or(&args[2..]);
            let command: Vec<String> = match dashdash {
                Some(idx) if idx + 1 < args.len() => args[idx + 1..].to_vec(),
                _ => Vec::new(),
            };
            let mut req = aether_common::system::TaskRunRequest {
                command,
                ..Default::default()
            };
            let mut cpu_opt: Option<f64> = None;
            let mut mem_opt: Option<String> = None;
            let mut stream = false;
            let mut as_json = false;
            let mut custom_token: Option<String> = None;
            let cwd = std::env::current_dir().unwrap_or_default();

            let mut i = 0;
            while i < flag_slice.len() {
                match flag_slice[i].as_str() {
                    "--image" if i + 1 < flag_slice.len() => {
                        req.image = flag_slice[i + 1].clone();
                        i += 2;
                    }
                    "--template" if i + 1 < flag_slice.len() => {
                        req.template = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--cap" | "--capability" if i + 1 < flag_slice.len() => {
                        req.capabilities.push(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--id" if i + 1 < flag_slice.len() => {
                        req.id = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--allow" if i + 1 < flag_slice.len() => {
                        let entry = flag_slice[i + 1].trim().to_string();
                        if aether_common::system::is_ip_or_cidr(&entry) {
                            req.allowed_ips.push(entry);
                        } else {
                            req.allowed_domains.push(entry);
                        }
                        i += 2;
                    }
                    "--mount" if i + 1 < flag_slice.len() => {
                        match expand_relative_mount(&flag_slice[i + 1], &cwd) {
                            Ok(m) => req.mounts.push(m),
                            Err(e) => {
                                eprintln!("Invalid --mount '{}': {}", flag_slice[i + 1], e);
                                std::process::exit(1);
                            }
                        }
                        i += 2;
                    }
                    "--env" if i + 1 < flag_slice.len() => {
                        if let Some((k, v)) = flag_slice[i + 1].split_once('=') {
                            req.env.insert(k.to_string(), v.to_string());
                        } else {
                            eprintln!("Invalid --env format '{}' (expected K=V)", flag_slice[i + 1]);
                            std::process::exit(1);
                        }
                        i += 2;
                    }
                    "--file" if i + 1 < flag_slice.len() => {
                        if let Some((dest, src)) = flag_slice[i + 1].split_once('=') {
                            let content = match std::fs::read_to_string(src) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("Failed to read --file source '{}': {}", src, e);
                                    std::process::exit(1);
                                }
                            };
                            req.files.insert(dest.to_string(), content);
                        } else {
                            eprintln!("Invalid --file format '{}' (expected dest=local_src)", flag_slice[i + 1]);
                            std::process::exit(1);
                        }
                        i += 2;
                    }
                    "--collect" if i + 1 < flag_slice.len() => {
                        req.collect_files.push(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--workdir" if i + 1 < flag_slice.len() => {
                        req.workdir = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--cpu" if i + 1 < flag_slice.len() => {
                        cpu_opt = flag_slice[i + 1].parse::<f64>().ok();
                        i += 2;
                    }
                    "--memory" if i + 1 < flag_slice.len() => {
                        mem_opt = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--timeout" if i + 1 < flag_slice.len() => {
                        req.timeout_seconds = flag_slice[i + 1].parse::<u64>().ok();
                        i += 2;
                    }
                    "--read-only" => {
                        req.read_only_rootfs = Some(true);
                        i += 1;
                    }
                    "--isolation" if i + 1 < flag_slice.len() => {
                        req.isolation = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--stdin" if i + 1 < flag_slice.len() => {
                        req.stdin = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    "--stream" => {
                        stream = true;
                        i += 1;
                    }
                    "--json" => {
                        as_json = true;
                        i += 1;
                    }
                    "-t" | "--token" if i + 1 < flag_slice.len() => {
                        custom_token = Some(flag_slice[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown argument for 'aether run': {}", other);
                        std::process::exit(1);
                    }
                }
            }
            if (req.image.trim().is_empty()
                && req.template.as_deref().map(str::trim).unwrap_or("").is_empty()
                && req.capabilities.is_empty())
                || req.command.is_empty()
            {
                eprintln!("Usage: aether run (--template <name> | --cap <cap> | --image <ref>) [options] -- <command...>");
                std::process::exit(1);
            }
            if cpu_opt.is_some() || mem_opt.is_some() {
                req.limits = Some(aether_common::system::PodLimits {
                    cpu: cpu_opt,
                    memory: mem_opt,
                });
            }

            let client = client::DaemonClient::with_token(custom_token);
            let res = if stream && !as_json {
                client.run_task_stream(&req, |kind, data| {
                    if kind == "stderr" {
                        eprint!("{}", data);
                    } else {
                        print!("{}", data);
                    }
                })
            } else {
                client.run_task(&req)
            };
            match res {
                Ok(r) => {
                    if as_json {
                        println!("{}", webergency_stack_core::codec::json::to_string_pretty(&r.to_json()));
                    } else if !stream {
                        if !r.stdout.is_empty() {
                            print!("{}", r.stdout);
                        }
                        if !r.stderr.is_empty() {
                            eprint!("{}", r.stderr);
                        }
                    }
                    std::process::exit(if r.timed_out { 124 } else { r.exit_code });
                }
                Err(e) => {
                    eprintln!("Task run failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "task" => {
            if args.len() < 3 || args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("task");
                std::process::exit(if args.len() < 3 { 1 } else { 0 });
            }
            let sub = args[2].as_str();
            let cwd = std::env::current_dir().unwrap_or_default();
            match sub {
                "create" => {
                    let mut req = aether_common::system::TaskCreateRequest::default();
                    let mut cpu_opt: Option<f64> = None;
                    let mut mem_opt: Option<String> = None;
                    let mut as_json = false;
                    let mut custom_token: Option<String> = None;
                    let mut i = 3;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--image" if i + 1 < args.len() => {
                                req.image = args[i + 1].clone();
                                i += 2;
                            }
                            "--template" if i + 1 < args.len() => {
                                req.template = Some(args[i + 1].clone());
                                i += 2;
                            }
                            "--cap" | "--capability" if i + 1 < args.len() => {
                                req.capabilities.push(args[i + 1].clone());
                                i += 2;
                            }
                            "--id" if i + 1 < args.len() => {
                                req.id = Some(args[i + 1].clone());
                                i += 2;
                            }
                            "--allow" if i + 1 < args.len() => {
                                let entry = args[i + 1].trim().to_string();
                                if aether_common::system::is_ip_or_cidr(&entry) {
                                    req.allowed_ips.push(entry);
                                } else {
                                    req.allowed_domains.push(entry);
                                }
                                i += 2;
                            }
                            "--mount" if i + 1 < args.len() => {
                                match expand_relative_mount(&args[i + 1], &cwd) {
                                    Ok(m) => req.mounts.push(m),
                                    Err(e) => {
                                        eprintln!("Invalid --mount '{}': {}", args[i + 1], e);
                                        std::process::exit(1);
                                    }
                                }
                                i += 2;
                            }
                            "--env" if i + 1 < args.len() => {
                                if let Some((k, v)) = args[i + 1].split_once('=') {
                                    req.env.insert(k.to_string(), v.to_string());
                                }
                                i += 2;
                            }
                            "--file" if i + 1 < args.len() => {
                                if let Some((dest, src)) = args[i + 1].split_once('=')
                                    && let Ok(c) = std::fs::read_to_string(src)
                                {
                                    req.files.insert(dest.to_string(), c);
                                }
                                i += 2;
                            }
                            "--workdir" if i + 1 < args.len() => {
                                req.workdir = Some(args[i + 1].clone());
                                i += 2;
                            }
                            "--cpu" if i + 1 < args.len() => {
                                cpu_opt = args[i + 1].parse::<f64>().ok();
                                i += 2;
                            }
                            "--memory" if i + 1 < args.len() => {
                                mem_opt = Some(args[i + 1].clone());
                                i += 2;
                            }
                            "--ttl" if i + 1 < args.len() => {
                                req.ttl_seconds = args[i + 1].parse::<u64>().ok();
                                i += 2;
                            }
                            "--idle" if i + 1 < args.len() => {
                                req.idle_timeout_seconds = args[i + 1].parse::<u64>().ok();
                                i += 2;
                            }
                            "--read-only" => {
                                req.read_only_rootfs = Some(true);
                                i += 1;
                            }
                            "--isolation" if i + 1 < args.len() => {
                                req.isolation = Some(args[i + 1].clone());
                                i += 2;
                            }
                            "--json" => {
                                as_json = true;
                                i += 1;
                            }
                            "-t" | "--token" if i + 1 < args.len() => {
                                custom_token = Some(args[i + 1].clone());
                                i += 2;
                            }
                            other => {
                                eprintln!("Unknown argument for 'aether task create': {}", other);
                                std::process::exit(1);
                            }
                        }
                    }
                    if req.image.trim().is_empty()
                        && req.template.as_deref().map(str::trim).unwrap_or("").is_empty()
                        && req.capabilities.is_empty()
                    {
                        eprintln!("Usage: aether task create (--template <name> | --cap <cap> | --image <ref>) [options]");
                        std::process::exit(1);
                    }
                    if cpu_opt.is_some() || mem_opt.is_some() {
                        req.limits = Some(aether_common::system::PodLimits {
                            cpu: cpu_opt,
                            memory: mem_opt,
                        });
                    }
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.create_task(&req) {
                        Ok(info) => {
                            if as_json {
                                println!("{}", webergency_stack_core::codec::json::to_string_pretty(&info.to_json()));
                            } else {
                                println!("Created task session '{}' (image={}, network={})", info.id, info.image, info.network_mode);
                            }
                            true
                        }
                        Err(e) => {
                            eprintln!("Failed to create task session: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "exec" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether task exec <task_id> [options] -- <command...>");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let dashdash = args.iter().position(|a| a == "--");
                    let flag_slice = dashdash.map(|i| &args[4..i]).unwrap_or(&args[4..]);
                    let command: Vec<String> = match dashdash {
                        Some(idx) if idx + 1 < args.len() => args[idx + 1..].to_vec(),
                        _ => Vec::new(),
                    };
                    let mut req = aether_common::system::TaskExecRequest {
                        command,
                        ..Default::default()
                    };
                    let mut stream = false;
                    let mut as_json = false;
                    let mut custom_token: Option<String> = None;
                    let mut i = 0;
                    while i < flag_slice.len() {
                        match flag_slice[i].as_str() {
                            "--workdir" if i + 1 < flag_slice.len() => {
                                req.workdir = Some(flag_slice[i + 1].clone());
                                i += 2;
                            }
                            "--env" if i + 1 < flag_slice.len() => {
                                if let Some((k, v)) = flag_slice[i + 1].split_once('=') {
                                    req.env.insert(k.to_string(), v.to_string());
                                }
                                i += 2;
                            }
                            "--file" if i + 1 < flag_slice.len() => {
                                if let Some((dest, src)) = flag_slice[i + 1].split_once('=')
                                    && let Ok(c) = std::fs::read_to_string(src)
                                {
                                    req.files.insert(dest.to_string(), c);
                                }
                                i += 2;
                            }
                            "--collect" if i + 1 < flag_slice.len() => {
                                req.collect_files.push(flag_slice[i + 1].clone());
                                i += 2;
                            }
                            "--timeout" if i + 1 < flag_slice.len() => {
                                req.timeout_seconds = flag_slice[i + 1].parse::<u64>().ok();
                                i += 2;
                            }
                            "--stdin" if i + 1 < flag_slice.len() => {
                                req.stdin = Some(flag_slice[i + 1].clone());
                                i += 2;
                            }
                            "--stream" => {
                                stream = true;
                                i += 1;
                            }
                            "--json" => {
                                as_json = true;
                                i += 1;
                            }
                            "-t" | "--token" if i + 1 < flag_slice.len() => {
                                custom_token = Some(flag_slice[i + 1].clone());
                                i += 2;
                            }
                            other => {
                                eprintln!("Unknown argument for 'aether task exec': {}", other);
                                std::process::exit(1);
                            }
                        }
                    }
                    if req.command.is_empty() {
                        eprintln!("Usage: aether task exec <task_id> [options] -- <command...>");
                        std::process::exit(1);
                    }
                    let client = client::DaemonClient::with_token(custom_token);
                    let res = if stream && !as_json {
                        client.exec_task_stream(task_id, &req, |kind, data| {
                            if kind == "stderr" {
                                eprint!("{}", data);
                            } else {
                                print!("{}", data);
                            }
                        })
                    } else {
                        client.exec_task(task_id, &req)
                    };
                    match res {
                        Ok(r) => {
                            if as_json {
                                println!("{}", webergency_stack_core::codec::json::to_string_pretty(&r.to_json()));
                            } else if !stream {
                                if !r.stdout.is_empty() {
                                    print!("{}", r.stdout);
                                }
                                if !r.stderr.is_empty() {
                                    eprint!("{}", r.stderr);
                                }
                            }
                            std::process::exit(if r.timed_out { 124 } else { r.exit_code });
                        }
                        Err(e) => {
                            eprintln!("Task exec failed: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "templates" => {
                    let as_json = args.iter().any(|a| a == "--json");
                    let custom_token = args
                        .windows(2)
                        .find(|w| w[0] == "-t" || w[0] == "--token")
                        .map(|w| w[1].clone());
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.list_task_templates() {
                        Ok(templates) => {
                            if as_json {
                                println!(
                                    "{}",
                                    webergency_stack_core::codec::json::to_string_pretty(
                                        &templates.to_json()
                                    )
                                );
                            } else {
                                println!(
                                    "{:<12} {:<40} {:<6} {:<8} {}",
                                    "NAME", "IMAGE", "CPU", "MEMORY", "CAPABILITIES"
                                );
                                for t in templates {
                                    let cpu = t
                                        .cpu
                                        .map(|c| format!("{:.1}", c))
                                        .unwrap_or_else(|| "-".to_string());
                                    let mem = t.memory.unwrap_or_else(|| "-".to_string());
                                    println!(
                                        "{:<12} {:<40} {:<6} {:<8} {}",
                                        t.name,
                                        t.image,
                                        cpu,
                                        mem,
                                        t.capabilities.join(", ")
                                    );
                                }
                            }
                            true
                        }
                        Err(e) => {
                            eprintln!("Failed to list task templates: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "ls" | "list" => {
                    let as_json = args.iter().any(|a| a == "--json");
                    let custom_token = args
                        .windows(2)
                        .find(|w| w[0] == "-t" || w[0] == "--token")
                        .map(|w| w[1].clone());
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.list_tasks() {
                        Ok(tasks) => {
                            if as_json {
                                println!("{}", webergency_stack_core::codec::json::to_string_pretty(&tasks.to_json()));
                            } else if tasks.is_empty() {
                                println!("No active task sessions.");
                            } else {
                                println!("{:<18} {:<24} {:<10} {:<6} {}", "ID", "IMAGE", "NETWORK", "EXECS", "STATUS");
                                for t in tasks {
                                    println!("{:<18} {:<24} {:<10} {:<6} {}", t.id, t.image, t.network_mode, t.exec_count, t.status);
                                }
                            }
                            true
                        }
                        Err(e) => {
                            eprintln!("Failed to list tasks: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "shell" | "ssh" | "sh" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether task shell <task_id> [-- <command...>]");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let dashdash = args.iter().position(|a| a == "--");
                    let custom_token = dashdash
                        .map(|d| &args[4..d])
                        .unwrap_or(&args[4..])
                        .windows(2)
                        .find(|w| w[0] == "-t" || w[0] == "--token")
                        .map(|w| w[1].clone());
                    let exec_cmd: Vec<String> = match dashdash {
                        Some(idx) if idx + 1 < args.len() => args[idx + 1..].to_vec(),
                        _ => vec![
                            "sh".to_string(),
                            "-c".to_string(),
                            "command -v bash >/dev/null 2>&1 && exec bash || exec sh".to_string(),
                        ],
                    };
                    let client = client::DaemonClient::with_token(custom_token);
                    let info = match client.get_task(task_id) {
                        Ok(i) => i,
                        Err(e) => {
                            eprintln!("Failed to look up task session '{}': {}", task_id, e);
                            std::process::exit(1);
                        }
                    };
                    let tool = aether_common::system::detect_container_runtime();
                    let status = std::process::Command::new(&tool)
                        .arg("exec")
                        .arg("-it")
                        .arg("-w")
                        .arg(&info.workdir)
                        .arg(&info.container_name)
                        .args(&exec_cmd)
                        .status();
                    match status {
                        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
                        Err(e) => {
                            eprintln!("Failed to attach shell to '{}': {}", info.container_name, e);
                            std::process::exit(1);
                        }
                    }
                }
                "upload" => {
                    if args.len() < 5 {
                        eprintln!("Usage: aether task upload <task_id> <local_path> [remote_rel_path]");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let local_path = std::path::Path::new(&args[4]);
                    let remote_opt = args.get(5).filter(|s| !s.starts_with('-')).map(String::as_str);
                    let custom_token = args
                        .windows(2)
                        .find(|w| w[0] == "-t" || w[0] == "--token")
                        .map(|w| w[1].clone());
                    let client = client::DaemonClient::with_token(custom_token);
                    if local_path.is_dir() {
                        let archive = match aether_common::system::pack_workspace_tar_gz(
                            local_path,
                            None,
                            64 * 1024 * 1024,
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                eprintln!("Failed to pack '{}': {}", local_path.display(), e);
                                std::process::exit(1);
                            }
                        };
                        match client.upload_task_archive(task_id, remote_opt, &archive) {
                            Ok(n) => {
                                println!("Uploaded archive ({} entries) to task '{}'.", n, task_id);
                                true
                            }
                            Err(e) => {
                                eprintln!("Upload failed: {}", e);
                                std::process::exit(1);
                            }
                        }
                    } else {
                        let bytes = match std::fs::read(local_path) {
                            Ok(b) => b,
                            Err(e) => {
                                eprintln!("Failed to read '{}': {}", local_path.display(), e);
                                std::process::exit(1);
                            }
                        };
                        let default_name = local_path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "file".to_string());
                        let rel = remote_opt.unwrap_or(&default_name);
                        match client.upload_task_file_bytes(task_id, rel, &bytes) {
                            Ok(n) => {
                                println!("Uploaded {} bytes to '/workspace/{}' in task '{}'.", n, rel, task_id);
                                true
                            }
                            Err(e) => {
                                eprintln!("Upload failed: {}", e);
                                std::process::exit(1);
                            }
                        }
                    }
                }
                "download" => {
                    if args.len() < 6 {
                        eprintln!("Usage: aether task download <task_id> <remote_path> <local_dest> [--archive]");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let remote_path = &args[4];
                    let local_dest = std::path::Path::new(&args[5]);
                    let as_archive = args.iter().any(|a| a == "--archive") || remote_path == ".";
                    let custom_token = args
                        .windows(2)
                        .find(|w| w[0] == "-t" || w[0] == "--token")
                        .map(|w| w[1].clone());
                    let client = client::DaemonClient::with_token(custom_token);
                    if as_archive {
                        let archive = match client.download_task_archive(task_id, Some(remote_path)) {
                            Ok(b) => b,
                            Err(e) => {
                                eprintln!("Archive download failed: {}", e);
                                std::process::exit(1);
                            }
                        };
                        let dest_str = local_dest.to_string_lossy();
                        if dest_str.ends_with(".tar.gz") || dest_str.ends_with(".tgz") {
                            if let Err(e) = std::fs::write(local_dest, &archive) {
                                eprintln!("Failed to write '{}': {}", local_dest.display(), e);
                                std::process::exit(1);
                            }
                            println!("Saved archive ({} bytes) to '{}'.", archive.len(), local_dest.display());
                        } else {
                            match aether_common::system::extract_workspace_tar_gz(local_dest, &archive, None) {
                                Ok(n) => println!("Extracted {} entries to '{}'.", n, local_dest.display()),
                                Err(e) => {
                                    eprintln!("Failed to extract archive to '{}': {}", local_dest.display(), e);
                                    std::process::exit(1);
                                }
                            }
                        }
                        true
                    } else {
                        let bytes = match client.download_task_file_bytes(task_id, remote_path) {
                            Ok(b) => b,
                            Err(e) => {
                                eprintln!("Download failed: {}", e);
                                std::process::exit(1);
                            }
                        };
                        if let Some(parent) = local_dest.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        if let Err(e) = std::fs::write(local_dest, &bytes) {
                            eprintln!("Failed to write '{}': {}", local_dest.display(), e);
                            std::process::exit(1);
                        }
                        println!("Downloaded {} bytes to '{}'.", bytes.len(), local_dest.display());
                        true
                    }
                }
                "fork" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether task fork <task_id> [--id <new_id>] [--ttl <secs>]");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let mut payload = webergency_stack_core::json!({});
                    let mut custom_token: Option<String> = None;
                    let mut i = 4;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--id" if i + 1 < args.len() => {
                                payload["id"] = webergency_stack_core::codec::ConfigValue::String(args[i + 1].clone());
                                i += 2;
                            }
                            "--ttl" if i + 1 < args.len() => {
                                if let Ok(v) = args[i + 1].parse::<u64>() {
                                    payload["ttlSeconds"] = webergency_stack_core::codec::ConfigValue::Integer(v as i64);
                                }
                                i += 2;
                            }
                            "-t" | "--token" if i + 1 < args.len() => {
                                custom_token = Some(args[i + 1].clone());
                                i += 2;
                            }
                            _ => i += 1,
                        }
                    }
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.fork_task_session(task_id, &payload) {
                        Ok(v) => {
                            println!("{}", webergency_stack_core::codec::json::to_string_pretty(&v));
                            true
                        }
                        Err(e) => {
                            eprintln!("Failed to fork task '{}': {}", task_id, e);
                            std::process::exit(1);
                        }
                    }
                }
                "preview" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether task preview <task_id> [--port 3000] [--ttl 600]");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let mut port: u16 = 3000;
                    let mut ttl: u64 = 600;
                    let mut custom_token: Option<String> = None;
                    let mut i = 4;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--port" if i + 1 < args.len() => {
                                port = args[i + 1].parse().unwrap_or(3000);
                                i += 2;
                            }
                            "--ttl" if i + 1 < args.len() => {
                                ttl = args[i + 1].parse().unwrap_or(600);
                                i += 2;
                            }
                            "-t" | "--token" if i + 1 < args.len() => {
                                custom_token = Some(args[i + 1].clone());
                                i += 2;
                            }
                            _ => i += 1,
                        }
                    }
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.create_task_preview(task_id, port, ttl) {
                        Ok(v) => {
                            println!("{}", webergency_stack_core::codec::json::to_string_pretty(&v));
                            true
                        }
                        Err(e) => {
                            eprintln!("Failed to create preview for '{}': {}", task_id, e);
                            std::process::exit(1);
                        }
                    }
                }
                "preview-stop" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether task preview-stop <task_id>");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let custom_token = args
                        .windows(2)
                        .find(|w| w[0] == "-t" || w[0] == "--token")
                        .map(|w| w[1].clone());
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.delete_task_preview(task_id) {
                        Ok(v) => {
                            println!("{}", webergency_stack_core::codec::json::to_string_pretty(&v));
                            true
                        }
                        Err(e) => {
                            eprintln!("Failed to stop previews for '{}': {}", task_id, e);
                            std::process::exit(1);
                        }
                    }
                }
                "rm" | "destroy" | "delete" => {
                    if args.len() < 4 {
                        eprintln!("Usage: aether task rm <task_id>");
                        std::process::exit(1);
                    }
                    let task_id = &args[3];
                    let custom_token = args
                        .windows(2)
                        .find(|w| w[0] == "-t" || w[0] == "--token")
                        .map(|w| w[1].clone());
                    let client = client::DaemonClient::with_token(custom_token);
                    match client.destroy_task(task_id) {
                        Ok(()) => {
                            println!("Destroyed task session '{}'.", task_id);
                            true
                        }
                        Err(e) => {
                            eprintln!("Failed to destroy task session '{}': {}", task_id, e);
                            std::process::exit(1);
                        }
                    }
                }
                other => {
                    eprintln!("Unknown task subcommand '{}'. Use create, exec, templates, shell, upload, download, fork, preview, preview-stop, ls, or rm.", other);
                    std::process::exit(1);
                }
            }
        }
        "job" => {
            if args.len() < 3 || args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("job");
                std::process::exit(if args.len() < 3 { 1 } else { 0 });
            }
            let parsed = match parse_job_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let client = client::DaemonClient::with_token(parsed.token);
            let res = match parsed.action {
                JobCliAction::Submit(payload) => client.submit_job(&payload),
                JobCliAction::List(status) => client.list_jobs(status.as_deref()),
                JobCliAction::Get(id) => client.get_job(&id),
                JobCliAction::Logs(id) => client.get_job_logs(&id),
                JobCliAction::Cancel(id) => client.cancel_job(&id),
                JobCliAction::Delete(id) => client.delete_job(&id),
            };
            match res {
                Ok(v) => {
                    print!("{}", format_cli_value(&v, parsed.format));
                    true
                }
                Err(e) => {
                    eprintln!("Job command failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "schedule" => {
            if args.len() < 3 || args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("schedule");
                std::process::exit(if args.len() < 3 { 1 } else { 0 });
            }
            let parsed = match parse_schedule_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let client = client::DaemonClient::with_token(parsed.token);
            let res = match parsed.action {
                ScheduleCliAction::Create(payload) => client.create_schedule(&payload),
                ScheduleCliAction::List => client.list_schedules(),
                ScheduleCliAction::Get(id) => client.get_schedule(&id),
                ScheduleCliAction::Pause(id) => client.pause_schedule(&id),
                ScheduleCliAction::Resume(id) => client.resume_schedule(&id),
                ScheduleCliAction::Trigger(id) => client.trigger_schedule(&id),
                ScheduleCliAction::Delete(id) => client.delete_schedule(&id),
            };
            match res {
                Ok(v) => {
                    print!("{}", format_cli_value(&v, parsed.format));
                    true
                }
                Err(e) => {
                    eprintln!("Schedule command failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "usage" => {
            if args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("usage");
                std::process::exit(0);
            }
            let parsed = match parse_usage_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let client = client::DaemonClient::with_token(parsed.token);
            match client.get_usage(parsed.tenant.as_deref()) {
                Ok(v) => {
                    print!("{}", format_cli_value(&v, parsed.format));
                    true
                }
                Err(e) => {
                    eprintln!("Failed to fetch usage: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "receipts" => {
            if args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("receipts");
                std::process::exit(0);
            }
            let parsed = match parse_receipts_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let client = client::DaemonClient::with_token(parsed.token);
            match client.get_receipts(parsed.tenant.as_deref(), parsed.limit) {
                Ok(v) => {
                    print!("{}", format_cli_value(&v, parsed.format));
                    true
                }
                Err(e) => {
                    eprintln!("Failed to fetch receipts: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "mcp" => {
            if args.iter().any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("mcp");
                std::process::exit(0);
            }
            let mut custom_url: Option<String> = None;
            let mut custom_token: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--url" if i + 1 < args.len() => {
                        custom_url = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "-t" | "--token" if i + 1 < args.len() => {
                        custom_token = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown argument for 'aether mcp': {}", other);
                        std::process::exit(1);
                    }
                }
            }
            let client = if let Some(url) = custom_url {
                client::DaemonClient::with_base_url_and_token(&url, custom_token)
            } else {
                client::DaemonClient::with_token(custom_token)
            };
            mcp::run_mcp_server(client);
            true
        }
        "doctor" => {
            if args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("doctor");
                std::process::exit(0);
            }
            let parsed = match parse_doctor_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let report = if parsed.local {
                aether_common::system::doctor::run_doctor().to_json()
            } else {
                let client = client::DaemonClient::with_token(parsed.token);
                match client.run_doctor() {
                    Ok(v) => v,
                    Err(err) => {
                        if is_doctor_auth_error(&err) {
                            eprintln!("Doctor command failed: {}", err);
                            std::process::exit(1);
                        }
                        if !parsed.json {
                            eprintln!(
                                "Note: daemon unreachable ({}); running local preflight checks.",
                                err
                            );
                        }
                        aether_common::system::doctor::run_doctor().to_json()
                    }
                }
            };
            if parsed.json || matches!(parsed.format, OutputFormat::Json | OutputFormat::Yaml) {
                print_formatted_value(
                    &report,
                    if parsed.json {
                        OutputFormat::Json
                    } else {
                        parsed.format
                    },
                );
            } else {
                print_doctor_report_table(&report);
            }
            let overall = report
                .get("overall")
                .and_then(|v| v.as_str())
                .unwrap_or("ok");
            if overall == "fail" {
                std::process::exit(1);
            }
            true
        }
        "gc" => {
            if args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("gc");
                std::process::exit(0);
            }
            let parsed = match parse_gc_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let client = client::DaemonClient::with_token(parsed.token);
            match client.run_gc(parsed.dry_run) {
                Ok(report) => {
                    if parsed.json || matches!(parsed.format, OutputFormat::Json | OutputFormat::Yaml) {
                        print_formatted_value(
                            &report,
                            if parsed.json {
                                OutputFormat::Json
                            } else {
                                parsed.format
                            },
                        );
                    } else {
                        print_gc_report_table(&report);
                    }
                    true
                }
                Err(err) => {
                    eprintln!("GC command failed: {}", err);
                    std::process::exit(1);
                }
            }
        }
        "ingress" => {
            if args.len() < 3
                || args
                    .iter()
                    .take_while(|a| a.as_str() != "--")
                    .any(|a| a == "-h" || a == "--help")
            {
                print_subcommand_help("ingress");
                std::process::exit(if args.len() < 3 { 1 } else { 0 });
            }
            let parsed = match parse_ingress_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let client = client::DaemonClient::with_token(parsed.token);
            match parsed.action {
                IngressCliAction::Status => match client.get_ingress_status() {
                    Ok(status) => {
                        if parsed.json
                            || matches!(parsed.format, OutputFormat::Json | OutputFormat::Yaml)
                        {
                            print_formatted_value(
                                &status,
                                if parsed.json {
                                    OutputFormat::Json
                                } else {
                                    parsed.format
                                },
                            );
                        } else {
                            print_ingress_status_table(&status);
                        }
                        true
                    }
                    Err(err) => {
                        eprintln!("Ingress status failed: {}", err);
                        std::process::exit(1);
                    }
                },
                IngressCliAction::RouteAdd(route) => match client.upsert_ingress_route(&route) {
                    Ok(res) => {
                        if parsed.json
                            || matches!(parsed.format, OutputFormat::Json | OutputFormat::Yaml)
                        {
                            print_formatted_value(
                                &res,
                                if parsed.json {
                                    OutputFormat::Json
                                } else {
                                    parsed.format
                                },
                            );
                        } else {
                            let act = res
                                .get("action")
                                .and_then(|v| v.as_str())
                                .unwrap_or("saved");
                            println!(
                                "Ingress route {} ({}): {} -> {}",
                                act,
                                if route.tls_passthrough {
                                    "L4 TLS passthrough"
                                } else {
                                    "L7 proxy"
                                },
                                route.host,
                                route.upstream.as_deref().unwrap_or("-")
                            );
                        }
                        true
                    }
                    Err(err) => {
                        eprintln!("Ingress route add failed: {}", err);
                        std::process::exit(1);
                    }
                },
                IngressCliAction::RouteRemove(host) => match client.delete_ingress_route(&host) {
                    Ok(res) => {
                        if parsed.json
                            || matches!(parsed.format, OutputFormat::Json | OutputFormat::Yaml)
                        {
                            print_formatted_value(
                                &res,
                                if parsed.json {
                                    OutputFormat::Json
                                } else {
                                    parsed.format
                                },
                            );
                        } else {
                            println!("Removed ingress route '{}'", host);
                        }
                        true
                    }
                    Err(err) => {
                        eprintln!("Ingress route remove failed: {}", err);
                        std::process::exit(1);
                    }
                },
                IngressCliAction::CaCert => match client.get_ingress_ca_cert() {
                    Ok(pem) => {
                        print!("{}", pem);
                        if !pem.ends_with('\n') {
                            println!();
                        }
                        true
                    }
                    Err(err) => {
                        eprintln!("Ingress CA cert fetch failed: {}", err);
                        std::process::exit(1);
                    }
                },
            }
        }
        "runtime" => {
            if args.len() < 3 || args.iter().take_while(|a| a.as_str() != "--").any(|a| a == "-h" || a == "--help") {
                print_subcommand_help("runtime");
                std::process::exit(if args.len() < 3 { 1 } else { 0 });
            }
            let parsed = match parse_runtime_cli_args(args, out_fmt) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("{}", msg);
                    std::process::exit(1);
                }
            };
            let client = client::DaemonClient::with_token(parsed.token);
            match parsed.action {
                RuntimeCliAction::Status => match client.get_runtime_status() {
                    Ok(val) => {
                        match parsed.format {
                            OutputFormat::Json | OutputFormat::Yaml | OutputFormat::Quiet => {
                                print!("{}", format_cli_value(&val, parsed.format));
                            }
                            OutputFormat::Table => {
                                print!("{}", format_runtime_status_table(&val));
                            }
                        }
                        true
                    }
                    Err(e) => {
                        eprintln!("Failed to fetch runtime status: {}", e);
                        std::process::exit(1);
                    }
                },
                RuntimeCliAction::Install(iso) => match client.install_runtime(iso) {
                    Ok(val) => {
                        match parsed.format {
                            OutputFormat::Json | OutputFormat::Yaml | OutputFormat::Quiet => {
                                print!("{}", format_cli_value(&val, parsed.format));
                            }
                            OutputFormat::Table => {
                                let installed = val
                                    .get("installed")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                let bin = val
                                    .get("binaryPath")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("-");
                                let registered = val
                                    .get("registeredInConf")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                let kvm = val
                                    .get("kvmAvailable")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                let notes = val
                                    .get("notes")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                println!(
                                    "Runtime '{}': installed={}, binary={}, registered={}, kvm={}",
                                    iso, installed, bin, registered, kvm
                                );
                                if !notes.is_empty() {
                                    println!("Notes: {}", notes);
                                }
                            }
                        }
                        true
                    }
                    Err(e) => {
                        eprintln!(
                            "Failed to install runtime '{}': {}\nEnsure aether-daemon is running and you have global admin permissions (or check AETHER_API_URL / AETHER_API_TOKEN).",
                            iso, e
                        );
                        std::process::exit(1);
                    }
                },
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
                    "Usage: aether logs <id_or_name> [-n <lines>] [-s|--search <REGEX>] [-B <N>] [-A <N>] [-C <N>] [--aether] [-f|--follow] [-r|--replica <N>] [--no-color] [--token <token>]\nRun 'aether help logs' for more details."
                );
                std::process::exit(1);
            }
            let parsed = CliArgs::parse_from_index(
                args,
                2,
                &["f", "follow", "aether", "no-color", "json", "yaml", "q", "quiet"],
            );
            let Some(inst_id) = parsed.positional(0) else {
                eprintln!(
                    "Usage: aether logs <id_or_name> [-n <lines>] [-s|--search <REGEX>] [-B <N>] [-A <N>] [-C <N>] [--aether] [-f|--follow] [-r|--replica <N>] [--no-color] [--token <token>]\nRun 'aether help logs' for more details."
                );
                std::process::exit(1);
            };
            let parse_usize_flag = |flag_label: &str, raw: Option<&str>| -> Option<usize> {
                raw.map(|s| {
                    s.parse::<usize>().unwrap_or_else(|_| {
                        eprintln!("Invalid value '{}' for {}: expected non-negative integer", s, flag_label);
                        std::process::exit(1);
                    })
                })
            };
            let fmt = if parsed.output_format() != OutputFormat::Table {
                parsed.output_format()
            } else {
                out_fmt
            };
            let follow = parsed.has_flag_or("follow", "f") || top_parsed.has_flag_or("follow", "f");
            let aether_flag = parsed.has_flag("aether") || top_parsed.has_flag("aether");
            let raw_source = parsed
                .flag("source")
                .or_else(|| top_parsed.flag("source"))
                .map(|s| s.trim().to_ascii_lowercase());
            let source = if aether_flag {
                "aether"
            } else {
                match raw_source.as_deref() {
                    None | Some("") | Some("instance") | Some("process") => "instance",
                    Some("aether") | Some("management") => "aether",
                    Some(other) => {
                        eprintln!(
                            "Invalid --source '{}': expected 'instance' or 'aether'",
                            other
                        );
                        std::process::exit(1);
                    }
                }
            };
            let search_pattern = parsed
                .flag_or("search", "s")
                .or_else(|| parsed.flag_or("grep", "g"))
                .or_else(|| top_parsed.flag_or("search", "s"))
                .or_else(|| top_parsed.flag_or("grep", "g"))
                .map(|s| s.to_string());
            let explicit_lines = parse_usize_flag(
                "-n/--lines",
                parsed
                    .flag_or("lines", "n")
                    .or_else(|| top_parsed.flag_or("lines", "n")),
            );
            let lines = explicit_lines.unwrap_or(if search_pattern.is_some() { 20000 } else { 50 });
            let context_default = parse_usize_flag(
                "-C/--context",
                parsed
                    .flag_or("context", "C")
                    .or_else(|| top_parsed.flag_or("context", "C")),
            )
            .unwrap_or(0);
            let before = parse_usize_flag(
                "-B/--before",
                parsed
                    .flag_or("before", "B")
                    .or_else(|| top_parsed.flag_or("before", "B")),
            )
            .unwrap_or(context_default);
            let after = parse_usize_flag(
                "-A/--after",
                parsed
                    .flag_or("after", "A")
                    .or_else(|| top_parsed.flag_or("after", "A")),
            )
            .unwrap_or(context_default);
            let replica = parse_usize_flag(
                "-r/--replica",
                parsed
                    .flag_or("replica", "r")
                    .or_else(|| top_parsed.flag_or("replica", "r")),
            );
            let custom_token = parsed
                .flag_or("token", "t")
                .or_else(|| top_parsed.flag_or("token", "t"))
                .map(|s| s.to_string());
            let no_color = parsed.has_flag("no-color") || top_parsed.has_flag("no-color");

            use std::io::IsTerminal;
            let use_color = !no_color && std::io::stdout().is_terminal();

            let client = client::DaemonClient::with_token(custom_token);
            if follow {
                if let Err(e) = client.stream_instance_logs_with_options(
                    inst_id,
                    use_color,
                    replica,
                    search_pattern.as_deref(),
                    before,
                    after,
                    source,
                ) {
                    eprintln!("Log stream error: {}", e);
                    std::process::exit(1);
                }
                std::process::exit(0);
            } else {
                match client.fetch_instance_logs_with_source(inst_id, lines, replica, source) {
                    Ok(log_lines) => {
                        let results = filter_log_lines_with_context(
                            log_lines,
                            search_pattern.as_deref(),
                            before,
                            after,
                        );
                        match fmt {
                            OutputFormat::Json | OutputFormat::Yaml => {
                                let arr: Vec<ConfigValue> = results
                                    .into_iter()
                                    .filter_map(|item| match item {
                                        LogSearchOutputLine::Match(line)
                                        | LogSearchOutputLine::Context(line) => {
                                            Some(ConfigValue::String(line))
                                        }
                                        LogSearchOutputLine::Separator => None,
                                    })
                                    .collect();
                                print_formatted_value(&ConfigValue::Array(arr), fmt);
                            }
                            OutputFormat::Quiet => {
                                for item in results {
                                    match item {
                                        LogSearchOutputLine::Match(line)
                                        | LogSearchOutputLine::Context(line) => {
                                            println!("{}", line);
                                        }
                                        LogSearchOutputLine::Separator => {
                                            println!("--");
                                        }
                                    }
                                }
                            }
                            OutputFormat::Table => {
                                for item in results {
                                    match item {
                                        LogSearchOutputLine::Match(line)
                                        | LogSearchOutputLine::Context(line) => {
                                            println!(
                                                "{}",
                                                aether_common::system::utils::format_log_line(
                                                    &line, use_color
                                                )
                                            );
                                        }
                                        LogSearchOutputLine::Separator => {
                                            if use_color {
                                                println!("\x1b[90m--\x1b[0m");
                                            } else {
                                                println!("--");
                                            }
                                        }
                                    }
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
        "remove" | "rm" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("remove");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!(
                    "Usage: aether remove <id_or_name> [--token <token>]\nRun 'aether help remove' for more details."
                );
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let parsed = CliArgs::parse_from_index(args, 3, &[]);
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            println!("Removing instance '{}'...", inst_id);
            match client.remove_instance(inst_id) {
                Ok(()) => {
                    println!(
                        "\x1b[32mSuccessfully removed instance '{}'!\x1b[0m",
                        inst_id
                    );
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!(
                        "\x1b[31mFailed to remove instance '{}': {}\x1b[0m",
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
                match aether_common::system::verify_instance_backup(std::path::Path::new(archive)) {
                    Ok(meta) => {
                        let pkg = meta
                            .instance_info
                            .as_ref()
                            .map(|i| i.package.as_str())
                            .unwrap_or("-");
                        let ver = meta
                            .instance_info
                            .as_ref()
                            .map(|i| i.version.as_str())
                            .unwrap_or("-");
                        println!("Backup verified successfully:");
                        println!("  Instance ID: {}", meta.instance_id);
                        println!("  Package    : {}", pkg);
                        println!("  Version    : {}", ver);
                        println!("  Aether Ver : {}", meta.aether_version);
                        println!("  Created At : {}", meta.created_at);
                        println!("  Encrypted  : {}", meta.has_portable_secrets);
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
                match aether_common::system::prune_managed_backups(keep) {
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
                    "WARNING: This will permanently delete orphaned instances, storage, and certificates."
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
            let mut remove_vars: Vec<String> = Vec::new();
            let mut rename_pairs: Vec<(String, String)> = Vec::new();
            let mut port_sets: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            let mut port_drops: Vec<String> = Vec::new();
            let mut port_renames: Vec<(String, String)> = Vec::new();
            let mut prune_obsolete = false;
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
                } else if args[i] == "--unset" && i + 1 < args.len() {
                    let key = args[i + 1].trim();
                    if !key.is_empty() {
                        remove_vars.push(key.to_string());
                    }
                    i += 2;
                } else if args[i] == "--rename" && i + 1 < args.len() {
                    if let Some((old_k, new_k)) = args[i + 1].split_once('=') {
                        let ok = old_k.trim();
                        let nk = new_k.trim();
                        if !ok.is_empty() && !nk.is_empty() {
                            rename_pairs.push((ok.to_string(), nk.to_string()));
                        }
                    }
                    i += 2;
                } else if args[i] == "--prune-obsolete" {
                    prune_obsolete = true;
                    i += 1;
                } else if args[i] == "--port" && i + 1 < args.len() {
                    if let Some((p, t)) = args[i + 1].split_once('=') {
                        let pk = p.trim();
                        if !pk.is_empty() {
                            port_sets.insert(pk.to_string(), t.trim().to_string());
                        }
                    }
                    i += 2;
                } else if args[i] == "--drop-port" && i + 1 < args.len() {
                    let pk = args[i + 1].trim();
                    if !pk.is_empty() {
                        port_drops.push(pk.to_string());
                    }
                    i += 2;
                } else if args[i] == "--rename-port" && i + 1 < args.len() {
                    if let Some((old_p, new_p)) = args[i + 1].split_once('=') {
                        let op = old_p.trim();
                        let np = new_p.trim();
                        if !op.is_empty() && !np.is_empty() {
                            port_renames.push((op.to_string(), np.to_string()));
                        }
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
                    "Usage: aether update <instance_id> [new_version] [--env KEY=VAL] [--unset KEY] [--rename OLD=NEW] [--prune-obsolete] [-y|--yes] [--token <token>]\nRun 'aether help update' for more details."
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

            // Apply CLI --rename OLD=NEW against current env snapshot
            if !rename_pairs.is_empty() {
                let live_env: std::collections::HashMap<String, String> = client
                    .fetch_instance_env_raw(inst_id)
                    .map(|raw| parse_simple_env_lines(&raw))
                    .unwrap_or_default();
                for (old_k, new_k) in &rename_pairs {
                    if !explicit_vars.contains_key(new_k)
                        && let Some(val) = live_env.get(old_k).or_else(|| {
                            preview
                                .variable_diffs
                                .iter()
                                .find(|d| d.key == *old_k)
                                .and_then(|d| d.current_value.as_ref())
                        })
                    {
                        explicit_vars.insert(new_k.clone(), val.clone());
                    }
                    if !remove_vars.contains(old_k) {
                        remove_vars.push(old_k.clone());
                    }
                }
            }

            let (reconciled_vars, mut merged_removes, mut port_override) = if assume_yes {
                // Headless mode (explicit `# @renamed-from` directives carry over automatically)
                let explicit_rename_targets: std::collections::HashSet<&str> = preview
                    .renames
                    .iter()
                    .filter(|r| r.explicit && r.current_value.is_some())
                    .map(|r| r.new_key.as_str())
                    .collect();
                let mut missing = Vec::new();
                for diff in &preview.variable_diffs {
                    if diff.change_type == aether_common::system::VariableChangeType::New
                        && !explicit_vars.contains_key(&diff.key)
                        && !explicit_rename_targets.contains(diff.key.as_str())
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
                    eprintln!(
                        "Supply them using --env KEY=VALUE, map renames with --rename OLD=NEW, or run interactively without -y."
                    );
                    std::process::exit(1);
                }
                (
                    Some(explicit_vars),
                    Vec::new(),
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

            if !port_sets.is_empty() || !port_drops.is_empty() || !port_renames.is_empty() {
                let mut map = port_override
                    .unwrap_or_else(|| preview.port_diff.auto_migrated_ports.clone());
                for (old_p, new_p) in &port_renames {
                    let carried = map
                        .remove(old_p)
                        .or_else(|| preview.port_diff.old_ports.get(old_p).cloned())
                        .unwrap_or_default();
                    map.entry(new_p.clone()).or_insert(carried);
                }
                for dp in &port_drops {
                    map.remove(dp);
                }
                for (pk, pv) in port_sets {
                    map.insert(pk, pv);
                }
                port_override = Some(map);
            }

            for k in remove_vars {
                if !merged_removes.contains(&k) {
                    merged_removes.push(k);
                }
            }
            let removes_opt = if merged_removes.is_empty() {
                None
            } else {
                Some(merged_removes)
            };

            println!("\nApplying update to v{}...", new_version);
            match client.update_instance_with_env_options(
                inst_id,
                &new_version,
                reconciled_vars,
                removes_opt,
                prune_obsolete,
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
        "ports" | "port" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("ports");
                std::process::exit(0);
            }
            let mut positional = Vec::new();
            let mut set_pairs: Vec<(String, String)> = Vec::new();
            let mut unset_ports: Vec<String> = Vec::new();
            let mut custom_token = None;
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--set" && i + 1 < args.len() {
                    if let Some((p, t)) = args[i + 1].split_once('=') {
                        set_pairs.push((p.trim().to_string(), t.trim().to_string()));
                    }
                    i += 2;
                } else if args[i] == "--unset" && i + 1 < args.len() {
                    unset_ports.push(args[i + 1].trim().to_string());
                    i += 2;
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
                eprintln!("Usage: aether ports <id_or_name> [--set PORT=TARGET] [--unset PORT]");
                std::process::exit(1);
            }
            let inst_id = &positional[0];
            let client = client::DaemonClient::with_token(custom_token);
            let (mut active, exposed) = match client.fetch_instance_ports(inst_id) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            if !set_pairs.is_empty() || !unset_ports.is_empty() {
                for p in unset_ports {
                    active.remove(&p);
                }
                for (p, t) in set_pairs {
                    active.insert(p, t);
                }
                match client.save_instance_ports(inst_id, &active) {
                    Ok(saved) => {
                        active = saved;
                        println!("Updated ports live for '{}' (zero restart).", inst_id);
                    }
                    Err(e) => {
                        eprintln!("Error updating ports: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            let mut all_keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            all_keys.extend(active.keys().cloned());
            all_keys.extend(exposed.keys().cloned());
            if out_fmt == OutputFormat::Json {
                println!(
                    "{}",
                    webergency_stack_core::codec::json::to_string_pretty(&webergency_stack_core::json!({
                        "instanceId": inst_id,
                        "ports": active,
                        "exposedPorts": exposed,
                    }))
                );
            } else {
                println!("{:<8} {:<10} {}", "PORT", "STATUS", "TARGET");
                for k in all_keys {
                    let (status, target) = match (active.get(&k), exposed.get(&k)) {
                        (Some(t), Some(_)) if !t.is_empty() => ("BOUND", t.as_str()),
                        (Some(_), Some(_)) => ("OPEN", "(unbound)"),
                        (None, Some(def)) if !def.is_empty() => ("MISSING", def.as_str()),
                        (None, Some(_)) => ("OPEN", "(unbound)"),
                        (Some(t), None) if !t.is_empty() => ("CUSTOM", t.as_str()),
                        (Some(_), None) => ("OBSOLETE", "(unbound)"),
                        (None, None) => ("?", ""),
                    };
                    println!("{:<8} {:<10} {}", k, status, target);
                }
            }
            std::process::exit(0);
        }
        "replicas" | "replica" | "reps" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("replicas");
                std::process::exit(0);
            }
            let parsed = CliArgs::parse_from_index(args, 2, &[]);
            let Some(inst_id) = parsed.positional(0) else {
                eprintln!(
                    "Usage: aether replicas <id_or_name> [--token <token>]\nRun 'aether help replicas' for more details."
                );
                std::process::exit(1);
            };
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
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
                    "Usage: aether scale <id_or_name> <count> [--mode process|pod] [--port-step <N>] [--hash none|ip|header:X|cookie:X] [--sticky-header <X>] [--sticky-cookie <X>] [--strategy blue-green|rolling] [--max-surge <N>] [--token <token>]\nRun 'aether help scale' for more details."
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
            let port_step: Option<u16> = match parsed.flag("port-step") {
                Some(raw) => match raw.parse::<u16>() {
                    Ok(n) if (1..=100).contains(&n) => Some(n),
                    _ => {
                        eprintln!("Error: --port-step must be an integer between 1 and 100.");
                        std::process::exit(1);
                    }
                },
                None => None,
            };
            let hash_arg: Option<String> = if let Some(h) = parsed.flag("sticky-header") {
                Some(format!("header:{}", h.trim()))
            } else if let Some(c) = parsed.flag("sticky-cookie") {
                Some(format!("cookie:{}", c.trim()))
            } else {
                parsed.flag("hash").map(|s| s.to_string())
            };
            if let Some(ref h) = hash_arg
                && let Err(err) = aether_common::system::normalize_replica_hash_spec(h)
            {
                eprintln!("Error: {}", err);
                std::process::exit(1);
            }
            let strategy = parsed.flag("strategy").map(|s| s.to_string());
            let max_surge: Option<u32> = match parsed.flag("max-surge") {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(n) if (1..=32).contains(&n) => Some(n),
                    _ => {
                        eprintln!("Error: --max-surge must be an integer between 1 and 32.");
                        std::process::exit(1);
                    }
                },
                None => None,
            };
            let custom_token = parsed.flag_or("token", "t").map(|s| s.to_string());
            let client = client::DaemonClient::with_token(custom_token);
            let mode_str = mode
                .as_deref()
                .map(|m| format!(" (mode: {})", m))
                .unwrap_or_default();
            let step_str = port_step
                .map(|s| format!(" (port step: {})", s))
                .unwrap_or_default();
            let hash_str = hash_arg
                .as_deref()
                .map(|h| format!(" (hash: {})", h))
                .unwrap_or_default();
            let strat_str = strategy
                .as_deref()
                .map(|s| format!(" (strategy: {})", s))
                .unwrap_or_default();
            println!(
                "Scaling instance '{}' to {} replicas{}{}{}{}...",
                inst_id, count, mode_str, step_str, hash_str, strat_str
            );
            match client.scale_instance_with_progress(
                inst_id,
                count,
                mode.as_deref(),
                port_step,
                hash_arg.as_deref(),
                strategy.as_deref(),
                max_surge,
                |msg| {
                    println!("  \x1b[36m-->\x1b[0m {}", msg);
                },
            ) {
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
            if args.iter().skip(2).any(|a| a == "--all" || a == "-a" || a == "all") {
                print!("{}", render_all_commands_help(&build_cli_app()));
            } else if args.len() > 2 {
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
        "paths" | "config" | "secrets" | "self-update" | "completions" => {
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
    if !res.removed_certs.is_empty() {
        println!("  Orphaned TLS Certs ({}):", res.removed_certs.len());
        for cert in &res.removed_certs {
            println!(
                "    - {}/{}",
                aether_common::system::ingress::DEFAULT_CERT_STORAGE_DIR,
                cert
            );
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

fn parse_simple_env_lines(raw: &str) -> StringMap {
    let mut map = std::collections::HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn run_interactive_cli_merge(
    preview: &aether_common::system::MigrationPreview,
    explicit_vars: &StringMap,
) -> (Option<StringMap>, Vec<String>, Option<StringMap>) {
    let mut reconciled = std::collections::HashMap::new();
    let mut remove_vars: Vec<String> = Vec::new();
    let mut mapped_obsolete = std::collections::HashSet::new();

    let total_changes = preview.variable_diffs.len()
        + preview.renames.iter().filter(|r| r.explicit).count()
        + preview.default_changes.len();
    if total_changes == 0 && preview.port_diff.auto_migrated {
        println!(
            "No variable changes detected between v{} and v{}.",
            preview.current_version, preview.target_version
        );
        return (
            None,
            Vec::new(),
            Some(preview.port_diff.auto_migrated_ports.clone()),
        );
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
        " Found {} configuration change(s) ({} explicit rename(s), {} default change(s), {} diff(s)):",
        total_changes,
        preview.renames.iter().filter(|r| r.explicit).count(),
        preview.default_changes.len(),
        preview.variable_diffs.len()
    );
    println!("============================================================");

    // 1. Explicit renames (`# @renamed-from`)
    for ren in preview.renames.iter().filter(|r| r.explicit) {
        let carried = ren.current_value.as_deref().unwrap_or("");
        let masked = aether_common::system::mask_secret_value(&ren.new_key, carried);
        println!(
            "\n\x1b[36mRENAMED\x1b[0m: \x1b[1m{} -> {}\x1b[0m",
            ren.old_key, ren.new_key
        );
        if let Some(val) = explicit_vars.get(&ren.new_key) {
            println!(
                "  Supplied via --env: {}",
                aether_common::system::mask_secret_value(&ren.new_key, val)
            );
            reconciled.insert(ren.new_key.clone(), val.clone());
        } else {
            println!("  Carried value: {}", masked);
            let input = prompt_input("  Press Enter to keep carried value, or enter new value", None)
                .unwrap_or_default();
            if input.is_empty() {
                reconciled.insert(ren.new_key.clone(), carried.to_string());
            } else {
                reconciled.insert(ren.new_key.clone(), input);
            }
        }
        remove_vars.push(ren.old_key.clone());
        mapped_obsolete.insert(ren.old_key.clone());
    }

    // 2. Default-value drift in .env.example
    for dc in &preview.default_changes {
        let curr = dc.current_value.as_deref().unwrap_or("");
        let curr_disp = aether_common::system::mask_secret_value(&dc.key, curr);
        let old_disp = aether_common::system::mask_secret_value(&dc.key, &dc.old_default);
        let new_disp = aether_common::system::mask_secret_value(&dc.key, &dc.new_default);
        println!(
            "\n\x1b[33mDEFAULT CHANGED\x1b[0m: \x1b[1m{}\x1b[0m ({} -> {})",
            dc.key, old_disp, new_disp
        );
        println!(
            "  Current active value: {} ({})",
            curr_disp,
            if dc.is_custom { "custom" } else { "old default" }
        );
        if let Some(val) = explicit_vars.get(&dc.key) {
            reconciled.insert(dc.key.clone(), val.clone());
            continue;
        }
        let choice = prompt_input(
            "  Keep current [K], adopt new default [A], or enter custom value",
            Some("K"),
        )
        .unwrap_or_else(|_| "K".to_string());
        if choice.eq_ignore_ascii_case("a") {
            reconciled.insert(dc.key.clone(), dc.new_default.clone());
        } else if !choice.eq_ignore_ascii_case("k") {
            reconciled.insert(dc.key.clone(), choice);
        }
    }

    // 3. New / Modified / Obsolete diffs
    let obsolete_values: std::collections::HashMap<String, String> = preview
        .variable_diffs
        .iter()
        .filter(|d| d.change_type == aether_common::system::VariableChangeType::Obsolete)
        .filter_map(|d| d.current_value.clone().map(|v| (d.key.clone(), v)))
        .collect();

    for (idx, diff) in preview.variable_diffs.iter().enumerate() {
        if diff.change_type == aether_common::system::VariableChangeType::Obsolete
            && mapped_obsolete.contains(&diff.key)
        {
            continue;
        }

        println!(
            "\n[{}/{}] Variable: \x1b[1m{}\x1b[0m",
            idx + 1,
            preview.variable_diffs.len(),
            diff.key
        );

        if let Some(val) = explicit_vars.get(&diff.key) {
            println!(
                "  Supplied via --env: {}",
                aether_common::system::mask_secret_value(&diff.key, val)
            );
            reconciled.insert(diff.key.clone(), val.clone());
            continue;
        }

        match diff.change_type {
            aether_common::system::VariableChangeType::New => {
                println!(
                    "  Status: \x1b[32mNEW\x1b[0m variable required by v{}",
                    preview.target_version
                );
                let hint = preview
                    .renames
                    .iter()
                    .find(|r| !r.explicit && r.new_key == diff.key && !mapped_obsolete.contains(&r.old_key));
                if let Some(h) = hint {
                    let hval = aether_common::system::mask_secret_value(
                        &h.old_key,
                        h.current_value.as_deref().unwrap_or(""),
                    );
                    println!(
                        "  \x1b[36mHint:\x1b[0m Looks renamed from obsolete \x1b[1m{}\x1b[0m (= {}). Type 'm' to copy & drop old.",
                        h.old_key, hval
                    );
                }

                if let Some(ref def) = diff.default_value
                    && !def.is_empty()
                {
                    let def_disp = aether_common::system::mask_secret_value(&diff.key, def);
                    let val = prompt_input(
                        &format!("  Accept default ({}) or type new value", def_disp),
                        Some(def),
                    )
                    .unwrap_or_else(|_| def.clone());
                    if val.eq_ignore_ascii_case("m")
                        && let Some(h) = hint
                        && let Some(old_val) = obsolete_values.get(&h.old_key)
                    {
                        reconciled.insert(diff.key.clone(), old_val.clone());
                        remove_vars.push(h.old_key.clone());
                        mapped_obsolete.insert(h.old_key.clone());
                    } else {
                        reconciled.insert(diff.key.clone(), val);
                    }
                } else {
                    loop {
                        let val = prompt_input("  Enter value (or 'm' to map suggested obsolete)", None)
                            .unwrap_or_default();
                        if val.eq_ignore_ascii_case("m")
                            && let Some(h) = hint
                            && let Some(old_val) = obsolete_values.get(&h.old_key)
                        {
                            reconciled.insert(diff.key.clone(), old_val.clone());
                            remove_vars.push(h.old_key.clone());
                            mapped_obsolete.insert(h.old_key.clone());
                            break;
                        }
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
                println!(
                    "  Current active value : {}",
                    aether_common::system::mask_secret_value(&diff.key, curr)
                );
                println!(
                    "  Historical / default : {}",
                    aether_common::system::mask_secret_value(&diff.key, hist)
                );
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
                println!(
                    "  Current value: {}",
                    aether_common::system::mask_secret_value(&diff.key, curr)
                );
                if prompt_confirm("  Drop obsolete variable?", true).unwrap_or(true) {
                    remove_vars.push(diff.key.clone());
                } else {
                    reconciled.insert(diff.key.clone(), curr.to_string());
                }
            }
        }
    }

    let mut mapped_obsolete_ports = std::collections::HashSet::new();
    let has_port_changes = !preview.port_diff.added.is_empty()
        || !preview.port_diff.removed.is_empty()
        || preview.port_diff.renamed.iter().any(|r| r.explicit);

    let port_override = if has_port_changes {
        let mut next_ports = preview.port_diff.kept.clone();
        println!("\n--- Port Reconciliation ---");

        for ren in preview.port_diff.renamed.iter().filter(|r| r.explicit) {
            println!(
                "  \x1b[36mPORT RENAMED\x1b[0m: :{} -> :{} (carried: {})",
                ren.old_port,
                ren.new_port,
                if ren.target.is_empty() {
                    "(unbound)"
                } else {
                    ren.target.as_str()
                }
            );
            let input = prompt_input("  Press Enter to keep carried target, or type new binding", None)
                .unwrap_or_default();
            let chosen = if input.is_empty() {
                ren.target.clone()
            } else {
                input
            };
            next_ports.insert(ren.new_port.clone(), chosen);
            mapped_obsolete_ports.insert(ren.old_port.clone());
        }

        for add in &preview.port_diff.added {
            let hint = preview
                .port_diff
                .renamed
                .iter()
                .find(|r| !r.explicit && r.new_port == add.port && !mapped_obsolete_ports.contains(&r.old_port));
            println!(
                "  \x1b[32mPORT ADDED\x1b[0m: :{} (default: {})",
                add.port,
                if add.target.is_empty() {
                    "(unbound)"
                } else {
                    add.target.as_str()
                }
            );
            if let Some(h) = hint {
                println!(
                    "  \x1b[36mHint:\x1b[0m Looks renamed from removed :{} (={}). Type 'm' to copy & drop old.",
                    h.old_port,
                    if h.target.is_empty() {
                        "(unbound)"
                    } else {
                        h.target.as_str()
                    }
                );
            }
            let input = prompt_input(
                "  Enter domain/target (Enter for default/unbound, 'm' to map suggested)",
                None,
            )
            .unwrap_or_default();
            if input.eq_ignore_ascii_case("m")
                && let Some(h) = hint
            {
                next_ports.insert(add.port.clone(), h.target.clone());
                mapped_obsolete_ports.insert(h.old_port.clone());
            } else if input.is_empty() {
                next_ports.insert(add.port.clone(), add.target.clone());
            } else {
                next_ports.insert(add.port.clone(), input);
            }
        }

        for rem in &preview.port_diff.removed {
            if mapped_obsolete_ports.contains(&rem.port) {
                continue;
            }
            println!(
                "  \x1b[35mPORT REMOVED\x1b[0m: :{} (={})",
                rem.port,
                if rem.target.is_empty() {
                    "(unbound)"
                } else {
                    rem.target.as_str()
                }
            );
            if !prompt_confirm("  Drop removed port mapping?", true).unwrap_or(true) {
                next_ports.insert(rem.port.clone(), rem.target.clone());
            }
        }

        Some(next_ports)
    } else if preview.port_diff.auto_migrated {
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

    (Some(reconciled), remove_vars, port_override)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if handle_subcommands(&args) {
        return;
    }

    let mut manager = TerminalManager::new();
    let task_rx = manager.take_task_rx();

    let tui_res = run_tui_app(&mut manager, Some(task_rx));
    manager.shutdown_event_thread();
    if let Err(err) = tui_res {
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

fn format_cli_value(val: &ConfigValue, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Yaml => yaml_codec::to_string(val),
        OutputFormat::Quiet => {
            if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                return format!("{}\n", id);
            }
            for key in ["job", "schedule"] {
                if let Some(id) = val.get(key).and_then(|o| o.get("id")).and_then(|v| v.as_str()) {
                    return format!("{}\n", id);
                }
            }
            for key in ["jobs", "schedules", "receipts"] {
                if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
                    let ids: Vec<&str> = arr
                        .iter()
                        .filter_map(|item| item.get("id").and_then(|v| v.as_str()))
                        .collect();
                    if !ids.is_empty() || arr.is_empty() {
                        return if ids.is_empty() {
                            String::new()
                        } else {
                            format!("{}\n", ids.join("\n"))
                        };
                    }
                }
            }
            format!("{}\n", json_codec::to_string(val))
        }
        OutputFormat::Json | OutputFormat::Table => {
            format!("{}\n", json_codec::to_string_pretty(val))
        }
    }
}

fn parse_output_format_value(raw: &str) -> Result<OutputFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "table" => Ok(OutputFormat::Table),
        "json" => Ok(OutputFormat::Json),
        "yaml" | "yml" => Ok(OutputFormat::Yaml),
        "quiet" => Ok(OutputFormat::Quiet),
        other => Err(format!(
            "Invalid output format '{}'. Expected one of: table, json, yaml, quiet.",
            other
        )),
    }
}

fn consume_common_flag(
    flag_slice: &[String],
    i: &mut usize,
    token: &mut Option<String>,
    format: &mut OutputFormat,
) -> Result<bool, String> {
    match flag_slice[*i].as_str() {
        "-t" | "--token" => {
            if *i + 1 >= flag_slice.len() {
                return Err(format!("Flag '{}' requires a value.", flag_slice[*i]));
            }
            *token = Some(flag_slice[*i + 1].clone());
            *i += 2;
            Ok(true)
        }
        "--json" => {
            *format = OutputFormat::Json;
            *i += 1;
            Ok(true)
        }
        "--yaml" => {
            *format = OutputFormat::Yaml;
            *i += 1;
            Ok(true)
        }
        "-q" | "--quiet" => {
            *format = OutputFormat::Quiet;
            *i += 1;
            Ok(true)
        }
        "--format" => {
            if *i + 1 >= flag_slice.len() {
                return Err("Flag '--format' requires a value.".to_string());
            }
            *format = parse_output_format_value(&flag_slice[*i + 1])?;
            *i += 2;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn split_at_dashdash(slice: &[String]) -> (&[String], Vec<String>) {
    if let Some(pos) = slice.iter().position(|a| a == "--") {
        (&slice[..pos], slice[pos + 1..].to_vec())
    } else {
        (slice, Vec::new())
    }
}

#[derive(Debug)]
enum RuntimeCliAction {
    Status,
    Install(&'static str),
}

#[derive(Debug)]
struct RuntimeCliParsed {
    action: RuntimeCliAction,
    token: Option<String>,
    format: OutputFormat,
}

fn parse_runtime_cli_args(args: &[String], default_fmt: OutputFormat) -> Result<RuntimeCliParsed, String> {
    if args.len() < 3 {
        return Err("Usage: aether runtime <status|install> [gvisor|krun]".to_string());
    }
    let action_str = args[2].as_str();
    let (flag_slice, extra_after_dd) = split_at_dashdash(&args[3..]);
    if !extra_after_dd.is_empty() {
        return Err("Unexpected arguments after '--' for 'aether runtime'.".to_string());
    }
    let mut token = None;
    let mut format = default_fmt;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < flag_slice.len() {
        if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
            continue;
        }
        let arg = &flag_slice[i];
        if arg.starts_with('-') {
            return Err(format!("Unknown flag '{}' for 'aether runtime {}'.", arg, action_str));
        }
        positionals.push(arg.clone());
        i += 1;
    }

    let action = match action_str {
        "status" => {
            if !positionals.is_empty() {
                return Err(format!(
                    "Unexpected argument '{}' for 'aether runtime status'.",
                    positionals[0]
                ));
            }
            RuntimeCliAction::Status
        }
        "install" => {
            if positionals.len() != 1 {
                return Err("Usage: aether runtime install <gvisor|krun> [--json]".to_string());
            }
            RuntimeCliAction::Install(validate_runtime_install_arg(&positionals[0])?)
        }
        other => {
            return Err(format!(
                "Unknown runtime subcommand '{}'. Use 'status' or 'install <gvisor|krun>'.",
                other
            ));
        }
    };
    Ok(RuntimeCliParsed {
        action,
        token,
        format,
    })
}

#[derive(Debug)]
enum JobCliAction {
    Submit(ConfigValue),
    List(Option<String>),
    Get(String),
    Logs(String),
    Cancel(String),
    Delete(String),
}

#[derive(Debug)]
struct JobCliParsed {
    action: JobCliAction,
    token: Option<String>,
    format: OutputFormat,
}

fn require_flag_value<'a>(flag_slice: &'a [String], i: &mut usize, name: &str) -> Result<&'a str, String> {
    if *i + 1 >= flag_slice.len() {
        return Err(format!("Flag '{}' requires a value.", name));
    }
    let val = flag_slice[*i + 1].as_str();
    *i += 2;
    Ok(val)
}

fn apply_sandbox_flag(
    flag: &str,
    flag_slice: &[String],
    i: &mut usize,
    payload: &mut ConfigValue,
    env_map: &mut std::collections::BTreeMap<String, ConfigValue>,
    allowed_domains: &mut Vec<ConfigValue>,
    allowed_ips: &mut Vec<ConfigValue>,
    caps: &mut Vec<ConfigValue>,
    cpu_opt: &mut Option<f64>,
    mem_opt: &mut Option<String>,
    cmd_name: &str,
) -> Result<bool, String> {
    match flag {
        "--env" => {
            let raw = require_flag_value(flag_slice, i, flag)?;
            let Some((k, v)) = raw.split_once('=') else {
                return Err(format!(
                    "Invalid --env value '{}' for '{}': expected K=V.",
                    raw, cmd_name
                ));
            };
            env_map.insert(k.to_string(), ConfigValue::String(v.to_string()));
            Ok(true)
        }
        "--allow" => {
            let raw = require_flag_value(flag_slice, i, flag)?.trim();
            if aether_common::system::is_ip_or_cidr(raw) {
                allowed_ips.push(ConfigValue::String(raw.to_string()));
            } else {
                allowed_domains.push(ConfigValue::String(raw.to_string()));
            }
            Ok(true)
        }
        "--isolation" => {
            let raw = require_flag_value(flag_slice, i, flag)?;
            payload["isolation"] = ConfigValue::String(raw.to_string());
            Ok(true)
        }
        "--cpu" => {
            let raw = require_flag_value(flag_slice, i, flag)?;
            let parsed = raw
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v > 0.0)
                .ok_or_else(|| {
                    format!(
                        "Invalid --cpu value '{}' for '{}': expected a positive number.",
                        raw, cmd_name
                    )
                })?;
            *cpu_opt = Some(parsed);
            Ok(true)
        }
        "--memory" => {
            let raw = require_flag_value(flag_slice, i, flag)?;
            *mem_opt = Some(raw.to_string());
            Ok(true)
        }
        "--timeout" => {
            let raw = require_flag_value(flag_slice, i, flag)?;
            let secs = raw.parse::<u64>().map_err(|_| {
                format!(
                    "Invalid --timeout value '{}' for '{}': expected a positive integer.",
                    raw, cmd_name
                )
            })?;
            payload["timeoutSeconds"] = ConfigValue::Integer(secs as i64);
            Ok(true)
        }
        "--read-only" => {
            payload["readOnlyRootfs"] = ConfigValue::Bool(true);
            *i += 1;
            Ok(true)
        }
        "--cap" | "--capability" => {
            let raw = require_flag_value(flag_slice, i, flag)?;
            caps.push(ConfigValue::String(raw.to_string()));
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn finalize_sandbox_payload_fields(
    payload: &mut ConfigValue,
    env_map: std::collections::BTreeMap<String, ConfigValue>,
    allowed_domains: Vec<ConfigValue>,
    allowed_ips: Vec<ConfigValue>,
    caps: Vec<ConfigValue>,
    cpu_opt: Option<f64>,
    mem_opt: Option<String>,
) {
    if !env_map.is_empty() {
        payload["env"] = ConfigValue::Object(env_map);
    }
    if !allowed_domains.is_empty() {
        payload["allowedDomains"] = ConfigValue::Array(allowed_domains);
    }
    if !allowed_ips.is_empty() {
        payload["allowedIPs"] = ConfigValue::Array(allowed_ips);
    }
    if !caps.is_empty() {
        payload["capabilities"] = ConfigValue::Array(caps);
    }
    if cpu_opt.is_some() || mem_opt.is_some() {
        let mut limits = webergency_stack_core::json!({});
        if let Some(cpu) = cpu_opt {
            limits["cpu"] = ConfigValue::Float(cpu);
        }
        if let Some(mem) = mem_opt {
            limits["memory"] = ConfigValue::String(mem);
        }
        payload["limits"] = limits;
    }
}

fn parse_single_id_action(
    flag_slice: &[String],
    token: &mut Option<String>,
    format: &mut OutputFormat,
    cmd_label: &str,
) -> Result<String, String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < flag_slice.len() {
        if consume_common_flag(flag_slice, &mut i, token, format)? {
            continue;
        }
        let arg = &flag_slice[i];
        if arg.starts_with('-') {
            return Err(format!("Unknown flag '{}' for '{}'.", arg, cmd_label));
        }
        positionals.push(arg.clone());
        i += 1;
    }
    if positionals.len() != 1 {
        return Err(format!("Usage: {} <id>", cmd_label));
    }
    Ok(positionals.remove(0))
}

fn parse_job_cli_args(args: &[String], default_fmt: OutputFormat) -> Result<JobCliParsed, String> {
    if args.len() < 3 {
        return Err("Usage: aether job <submit|list|get|logs|cancel|delete> ...".to_string());
    }
    let action_str = args[2].as_str();
    let (flag_slice, cmd_vec) = split_at_dashdash(&args[3..]);
    let mut token = None;
    let mut format = default_fmt;

    let action = match action_str {
        "submit" => {
            let mut payload = webergency_stack_core::json!({});
            let mut env_map = std::collections::BTreeMap::new();
            let mut allowed_domains = Vec::new();
            let mut allowed_ips = Vec::new();
            let mut caps = Vec::new();
            let mut cpu_opt = None;
            let mut mem_opt = None;
            let mut i = 0;
            while i < flag_slice.len() {
                if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                    continue;
                }
                let flag = flag_slice[i].clone();
                if apply_sandbox_flag(
                    &flag,
                    flag_slice,
                    &mut i,
                    &mut payload,
                    &mut env_map,
                    &mut allowed_domains,
                    &mut allowed_ips,
                    &mut caps,
                    &mut cpu_opt,
                    &mut mem_opt,
                    "aether job submit",
                )? {
                    continue;
                }
                match flag.as_str() {
                    "--image" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["image"] = ConfigValue::String(val.to_string());
                    }
                    "--template" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["template"] = ConfigValue::String(val.to_string());
                    }
                    "--retries" => {
                        let raw = require_flag_value(flag_slice, &mut i, &flag)?;
                        let n = raw.parse::<i64>().map_err(|_| {
                            format!(
                                "Invalid --retries value '{}' for 'aether job submit': expected an integer (0-10).",
                                raw
                            )
                        })?;
                        if !(0..=10).contains(&n) {
                            return Err(format!(
                                "Invalid --retries value '{}' for 'aether job submit': must be between 0 and 10.",
                                raw
                            ));
                        }
                        payload["maxRetries"] = ConfigValue::Integer(n);
                    }
                    "--retry-backoff" => {
                        let raw = require_flag_value(flag_slice, &mut i, &flag)?;
                        let n = raw.parse::<u64>().map_err(|_| {
                            format!(
                                "Invalid --retry-backoff value '{}' for 'aether job submit': expected an integer.",
                                raw
                            )
                        })?;
                        payload["retryBackoffSeconds"] = ConfigValue::Integer(n as i64);
                    }
                    "--priority" => {
                        let raw = require_flag_value(flag_slice, &mut i, &flag)?;
                        let n = raw.parse::<i64>().map_err(|_| {
                            format!(
                                "Invalid --priority value '{}' for 'aether job submit': expected an integer.",
                                raw
                            )
                        })?;
                        payload["priority"] = ConfigValue::Integer(n);
                    }
                    "--idempotency-key" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["idempotencyKey"] = ConfigValue::String(val.to_string());
                    }
                    "--webhook-url" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["webhookUrl"] = ConfigValue::String(val.to_string());
                    }
                    "--webhook-secret" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["webhookSecret"] = ConfigValue::String(val.to_string());
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("Unknown flag '{}' for 'aether job submit'.", other));
                    }
                    other => {
                        return Err(format!(
                            "Unexpected positional argument '{}' for 'aether job submit' (place command after '--').",
                            other
                        ));
                    }
                }
            }
            finalize_sandbox_payload_fields(
                &mut payload,
                env_map,
                allowed_domains,
                allowed_ips,
                caps,
                cpu_opt,
                mem_opt,
            );
            payload["command"] = ConfigValue::Array(
                cmd_vec.into_iter().map(ConfigValue::String).collect(),
            );
            JobCliAction::Submit(payload)
        }
        "list" | "ls" => {
            if !cmd_vec.is_empty() {
                return Err("Unexpected arguments after '--' for 'aether job list'.".to_string());
            }
            let mut status = None;
            let mut i = 0;
            while i < flag_slice.len() {
                if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                    continue;
                }
                match flag_slice[i].as_str() {
                    "--status" => {
                        let val = require_flag_value(flag_slice, &mut i, "--status")?;
                        status = Some(val.to_string());
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("Unknown flag '{}' for 'aether job list'.", other));
                    }
                    other => {
                        return Err(format!(
                            "Unexpected argument '{}' for 'aether job list'.",
                            other
                        ));
                    }
                }
            }
            JobCliAction::List(status)
        }
        "get" => {
            if !cmd_vec.is_empty() {
                return Err("Unexpected arguments after '--' for 'aether job get'.".to_string());
            }
            JobCliAction::Get(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether job get",
            )?)
        }
        "logs" => {
            if !cmd_vec.is_empty() {
                return Err("Unexpected arguments after '--' for 'aether job logs'.".to_string());
            }
            JobCliAction::Logs(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether job logs",
            )?)
        }
        "cancel" => {
            if !cmd_vec.is_empty() {
                return Err("Unexpected arguments after '--' for 'aether job cancel'.".to_string());
            }
            JobCliAction::Cancel(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether job cancel",
            )?)
        }
        "delete" | "rm" => {
            if !cmd_vec.is_empty() {
                return Err("Unexpected arguments after '--' for 'aether job delete'.".to_string());
            }
            JobCliAction::Delete(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether job delete",
            )?)
        }
        other => {
            return Err(format!(
                "Unknown job subcommand '{}'. Use submit, list, get, logs, cancel, or delete.",
                other
            ));
        }
    };

    Ok(JobCliParsed {
        action,
        token,
        format,
    })
}

#[derive(Debug)]
enum ScheduleCliAction {
    Create(ConfigValue),
    List,
    Get(String),
    Pause(String),
    Resume(String),
    Trigger(String),
    Delete(String),
}

#[derive(Debug)]
struct ScheduleCliParsed {
    action: ScheduleCliAction,
    token: Option<String>,
    format: OutputFormat,
}

fn parse_schedule_cli_args(
    args: &[String],
    default_fmt: OutputFormat,
) -> Result<ScheduleCliParsed, String> {
    if args.len() < 3 {
        return Err(
            "Usage: aether schedule <create|list|get|pause|resume|trigger|delete> ...".to_string(),
        );
    }
    let action_str = args[2].as_str();
    let (flag_slice, cmd_vec) = split_at_dashdash(&args[3..]);
    let mut token = None;
    let mut format = default_fmt;

    let action = match action_str {
        "create" => {
            let mut payload = webergency_stack_core::json!({});
            let mut env_map = std::collections::BTreeMap::new();
            let mut allowed_domains = Vec::new();
            let mut allowed_ips = Vec::new();
            let mut caps = Vec::new();
            let mut cpu_opt = None;
            let mut mem_opt = None;
            let mut i = 0;
            while i < flag_slice.len() {
                if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                    continue;
                }
                let flag = flag_slice[i].clone();
                if apply_sandbox_flag(
                    &flag,
                    flag_slice,
                    &mut i,
                    &mut payload,
                    &mut env_map,
                    &mut allowed_domains,
                    &mut allowed_ips,
                    &mut caps,
                    &mut cpu_opt,
                    &mut mem_opt,
                    "aether schedule create",
                )? {
                    continue;
                }
                match flag.as_str() {
                    "--name" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["name"] = ConfigValue::String(val.to_string());
                    }
                    "--cron" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["cron"] = ConfigValue::String(val.to_string());
                    }
                    "--timezone" | "--tz" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["timezone"] = ConfigValue::String(val.to_string());
                    }
                    "--template" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["template"] = ConfigValue::String(val.to_string());
                    }
                    "--image" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["image"] = ConfigValue::String(val.to_string());
                    }
                    "--overlap" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["overlapPolicy"] = ConfigValue::String(val.to_string());
                    }
                    "--retries" => {
                        let raw = require_flag_value(flag_slice, &mut i, &flag)?;
                        let n = raw.parse::<i64>().map_err(|_| {
                            format!(
                                "Invalid --retries value '{}' for 'aether schedule create': expected an integer (0-10).",
                                raw
                            )
                        })?;
                        if !(0..=10).contains(&n) {
                            return Err(format!(
                                "Invalid --retries value '{}' for 'aether schedule create': must be between 0 and 10.",
                                raw
                            ));
                        }
                        payload["maxRetries"] = ConfigValue::Integer(n);
                    }
                    "--retry-backoff" => {
                        let raw = require_flag_value(flag_slice, &mut i, &flag)?;
                        let n = raw.parse::<u64>().map_err(|_| {
                            format!(
                                "Invalid --retry-backoff value '{}' for 'aether schedule create': expected an integer.",
                                raw
                            )
                        })?;
                        payload["retryBackoffSeconds"] = ConfigValue::Integer(n as i64);
                    }
                    "--webhook-url" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["webhookUrl"] = ConfigValue::String(val.to_string());
                    }
                    "--webhook-secret" => {
                        let val = require_flag_value(flag_slice, &mut i, &flag)?;
                        payload["webhookSecret"] = ConfigValue::String(val.to_string());
                    }
                    other if other.starts_with('-') => {
                        return Err(format!(
                            "Unknown flag '{}' for 'aether schedule create'.",
                            other
                        ));
                    }
                    other => {
                        return Err(format!(
                            "Unexpected positional argument '{}' for 'aether schedule create' (place command after '--').",
                            other
                        ));
                    }
                }
            }
            finalize_sandbox_payload_fields(
                &mut payload,
                env_map,
                allowed_domains,
                allowed_ips,
                caps,
                cpu_opt,
                mem_opt,
            );
            payload["command"] = ConfigValue::Array(
                cmd_vec.into_iter().map(ConfigValue::String).collect(),
            );
            ScheduleCliAction::Create(payload)
        }
        "list" | "ls" => {
            if !cmd_vec.is_empty() {
                return Err(
                    "Unexpected arguments after '--' for 'aether schedule list'.".to_string(),
                );
            }
            let mut i = 0;
            while i < flag_slice.len() {
                if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                    continue;
                }
                let arg = &flag_slice[i];
                if arg.starts_with('-') {
                    return Err(format!(
                        "Unknown flag '{}' for 'aether schedule list'.",
                        arg
                    ));
                }
                return Err(format!(
                    "Unexpected argument '{}' for 'aether schedule list'.",
                    arg
                ));
            }
            ScheduleCliAction::List
        }
        "get" => {
            if !cmd_vec.is_empty() {
                return Err(
                    "Unexpected arguments after '--' for 'aether schedule get'.".to_string(),
                );
            }
            ScheduleCliAction::Get(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether schedule get",
            )?)
        }
        "pause" => {
            if !cmd_vec.is_empty() {
                return Err(
                    "Unexpected arguments after '--' for 'aether schedule pause'.".to_string(),
                );
            }
            ScheduleCliAction::Pause(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether schedule pause",
            )?)
        }
        "resume" => {
            if !cmd_vec.is_empty() {
                return Err(
                    "Unexpected arguments after '--' for 'aether schedule resume'.".to_string(),
                );
            }
            ScheduleCliAction::Resume(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether schedule resume",
            )?)
        }
        "trigger" => {
            if !cmd_vec.is_empty() {
                return Err(
                    "Unexpected arguments after '--' for 'aether schedule trigger'.".to_string(),
                );
            }
            ScheduleCliAction::Trigger(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether schedule trigger",
            )?)
        }
        "delete" | "rm" => {
            if !cmd_vec.is_empty() {
                return Err(
                    "Unexpected arguments after '--' for 'aether schedule delete'.".to_string(),
                );
            }
            ScheduleCliAction::Delete(parse_single_id_action(
                flag_slice,
                &mut token,
                &mut format,
                "aether schedule delete",
            )?)
        }
        other => {
            return Err(format!(
                "Unknown schedule subcommand '{}'. Use create, list, get, pause, resume, trigger, or delete.",
                other
            ));
        }
    };

    Ok(ScheduleCliParsed {
        action,
        token,
        format,
    })
}

#[derive(Debug)]
struct UsageCliParsed {
    tenant: Option<String>,
    token: Option<String>,
    format: OutputFormat,
}

fn parse_usage_cli_args(
    args: &[String],
    default_fmt: OutputFormat,
) -> Result<UsageCliParsed, String> {
    let (flag_slice, extra) = split_at_dashdash(&args[2..]);
    if !extra.is_empty() {
        return Err("Unexpected arguments after '--' for 'aether usage'.".to_string());
    }
    let mut tenant = None;
    let mut token = None;
    let mut format = default_fmt;
    let mut i = 0;
    while i < flag_slice.len() {
        if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
            continue;
        }
        match flag_slice[i].as_str() {
            "--tenant" => {
                tenant = Some(require_flag_value(flag_slice, &mut i, "--tenant")?.to_string());
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag '{}' for 'aether usage'.", other));
            }
            other => {
                return Err(format!("Unexpected argument '{}' for 'aether usage'.", other));
            }
        }
    }
    Ok(UsageCliParsed {
        tenant,
        token,
        format,
    })
}

#[derive(Debug)]
struct ReceiptsCliParsed {
    tenant: Option<String>,
    limit: Option<usize>,
    token: Option<String>,
    format: OutputFormat,
}

fn parse_receipts_cli_args(
    args: &[String],
    default_fmt: OutputFormat,
) -> Result<ReceiptsCliParsed, String> {
    let (flag_slice, extra) = split_at_dashdash(&args[2..]);
    if !extra.is_empty() {
        return Err("Unexpected arguments after '--' for 'aether receipts'.".to_string());
    }
    let mut tenant = None;
    let mut limit = None;
    let mut token = None;
    let mut format = default_fmt;
    let mut i = 0;
    while i < flag_slice.len() {
        if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
            continue;
        }
        match flag_slice[i].as_str() {
            "--tenant" => {
                tenant = Some(require_flag_value(flag_slice, &mut i, "--tenant")?.to_string());
            }
            "--limit" => {
                let raw = require_flag_value(flag_slice, &mut i, "--limit")?;
                let n = raw.parse::<usize>().map_err(|_| {
                    format!(
                        "Invalid --limit value '{}' for 'aether receipts': expected a non-negative integer.",
                        raw
                    )
                })?;
                limit = Some(n);
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag '{}' for 'aether receipts'.", other));
            }
            other => {
                return Err(format!(
                    "Unexpected argument '{}' for 'aether receipts'.",
                    other
                ));
            }
        }
    }
    Ok(ReceiptsCliParsed {
        tenant,
        limit,
        token,
        format,
    })
}

fn validate_runtime_install_arg(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gvisor" | "runsc" => Ok("gvisor"),
        "krun" | "libkrun" => Ok("krun"),
        "oci" | "default" => Err(
            "OCI runtime is built-in and does not require installation. Use 'gvisor' or 'krun'."
                .to_string(),
        ),
        "kata" => Err(
            "Isolation runtime 'kata' is no longer supported. Use 'gvisor' or 'krun'."
                .to_string(),
        ),
        other => Err(format!(
            "Invalid isolation runtime '{}'. Expected 'gvisor' or 'krun'.",
            other
        )),
    }
}

fn format_runtime_status_table(val: &ConfigValue) -> String {
    let mut table = AsciiTable::new(vec![
        TableColumn::new("ISOLATION").min_width(9),
        TableColumn::new("INSTALLED").min_width(9),
        TableColumn::new("BINARY").min_width(24),
        TableColumn::new("REGISTERED").min_width(10),
        TableColumn::new("KVM").min_width(5),
        TableColumn::new("NOTES").min_width(32),
    ]);

    if let Some(arr) = val.get("runtimes").and_then(|v| v.as_array()) {
        for item in arr {
            let iso = item.get("isolation").and_then(|v| v.as_str()).unwrap_or("-");
            let installed = if item
                .get("installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                "yes"
            } else {
                "no"
            };
            let binary = item
                .get("binaryPath")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let registered = if item
                .get("registeredInConf")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                "yes"
            } else {
                "no"
            };
            let kvm = if item
                .get("kvmAvailable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                "yes"
            } else {
                "no"
            };
            let notes = item.get("notes").and_then(|v| v.as_str()).unwrap_or("-");
            table.add_row(vec![
                iso.to_string(),
                installed.to_string(),
                binary.to_string(),
                registered.to_string(),
                kvm.to_string(),
                notes.to_string(),
            ]);
        }
    }

    let auto_install = val
        .get("autoInstallIsolation")
        .and_then(|v| v.as_bool())
        .map(|b| if b { "enabled" } else { "disabled" })
        .unwrap_or("unknown");

    format!(
        "{}\nAuto-install isolation: {}\n",
        table.render().join("\n"),
        auto_install
    )
}

#[derive(Debug, PartialEq)]
struct DoctorCliParsed {
    json: bool,
    local: bool,
    token: Option<String>,
    format: OutputFormat,
}

#[derive(Debug, PartialEq)]
struct GcCliParsed {
    dry_run: bool,
    json: bool,
    token: Option<String>,
    format: OutputFormat,
}

pub(crate) fn is_doctor_auth_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("401")
        || lower.contains("403")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
}

fn parse_doctor_cli_args(
    args: &[String],
    default_fmt: OutputFormat,
) -> Result<DoctorCliParsed, String> {
    let mut json = false;
    let mut local = false;
    let mut token = None;
    let mut format = default_fmt;
    let flag_slice = &args[2..];
    let mut i = 0;
    while i < flag_slice.len() {
        if flag_slice[i] == "--json" {
            json = true;
            format = OutputFormat::Json;
            i += 1;
            continue;
        }
        if flag_slice[i] == "--local" {
            local = true;
            i += 1;
            continue;
        }
        if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
            continue;
        }
        return Err(format!(
            "Unknown argument '{}' for 'aether doctor'.",
            flag_slice[i]
        ));
    }
    Ok(DoctorCliParsed {
        json,
        local,
        token,
        format,
    })
}

fn parse_gc_cli_args(
    args: &[String],
    default_fmt: OutputFormat,
) -> Result<GcCliParsed, String> {
    let mut dry_run = false;
    let mut json = false;
    let mut token = None;
    let mut format = default_fmt;
    let flag_slice = &args[2..];
    let mut i = 0;
    while i < flag_slice.len() {
        if flag_slice[i] == "--json" {
            json = true;
            format = OutputFormat::Json;
            i += 1;
            continue;
        }
        if flag_slice[i] == "--dry-run" {
            dry_run = true;
            i += 1;
            continue;
        }
        if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
            continue;
        }
        return Err(format!(
            "Unknown argument '{}' for 'aether gc'.",
            flag_slice[i]
        ));
    }
    Ok(GcCliParsed {
        dry_run,
        json,
        token,
        format,
    })
}

fn print_doctor_report_table(report: &ConfigValue) {
    let overall = report
        .get("overall")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let host_os = report.get("hostOs").and_then(|v| v.as_str()).unwrap_or("");
    let arch = report.get("arch").and_then(|v| v.as_str()).unwrap_or("");
    println!(
        "Aether Doctor — overall: {} ({}/{})",
        overall.to_uppercase(),
        host_os,
        arch
    );

    let mut table = AsciiTable::new(vec![
        TableColumn::new("CHECK"),
        TableColumn::new("STATUS"),
        TableColumn::new("DETAIL"),
        TableColumn::new("REMEDIATION"),
    ]);
    if let Some(checks) = report.get("checks").and_then(|v| v.as_array()) {
        for c in checks {
            let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
            let status = c.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
            let detail = c.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            let rem = c
                .get("remediation")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            table.add_row(vec![
                name.to_string(),
                status.to_uppercase(),
                detail.to_string(),
                rem.to_string(),
            ]);
        }
    }
    for line in table.render() {
        println!("{}", line);
    }
}

fn print_gc_report_table(report: &ConfigValue) {
    let dry_run = report
        .get("dryRun")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let arr_len = |key: &str| {
        report
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0)
    };
    let freed_bytes = report
        .get("freedBytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let errors = report
        .get("errors")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    let title = if dry_run {
        "Aether GC Summary (DRY RUN)"
    } else {
        "Aether GC Summary"
    };
    println!("{}", title);
    let mut table = AsciiTable::new(vec![
        TableColumn::new("RESOURCE"),
        TableColumn::new("COUNT / SIZE")
            .align(webergency_stack_core::cli::TableAlign::Right),
    ]);
    table.add_row(vec![
        "Static temp dirs".to_string(),
        arr_len("removedStaticTempDirs").to_string(),
    ]);
    table.add_row(vec![
        "Containers".to_string(),
        arr_len("removedContainers").to_string(),
    ]);
    table.add_row(vec![
        "Network namespaces".to_string(),
        arr_len("removedNetns").to_string(),
    ]);
    table.add_row(vec![
        "nftables tables".to_string(),
        arr_len("removedNftTables").to_string(),
    ]);
    table.add_row(vec![
        "Job log files".to_string(),
        arr_len("removedJobLogFiles").to_string(),
    ]);
    table.add_row(vec![
        "Freed bytes".to_string(),
        format!("{} ({})", format_bytes(freed_bytes), freed_bytes),
    ]);
    table.add_row(vec!["Errors".to_string(), errors.to_string()]);
    for line in table.render() {
        println!("{}", line);
    }

    if let Some(errs) = report.get("errors").and_then(|v| v.as_array()) {
        for e in errs {
            if let Some(msg) = e.as_str() {
                eprintln!("  error: {}", msg);
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum IngressCliAction {
    Status,
    RouteAdd(aether_common::system::ingress::IngressRoute),
    RouteRemove(String),
    CaCert,
}

#[derive(Debug)]
struct IngressCliParsed {
    action: IngressCliAction,
    json: bool,
    token: Option<String>,
    format: OutputFormat,
}

fn parse_ingress_cli_args(
    args: &[String],
    default_fmt: OutputFormat,
) -> Result<IngressCliParsed, String> {
    if args.len() < 3 {
        return Err("Missing subcommand for 'aether ingress' (expected: status | route | ca-cert)".to_string());
    }

    let mut json = false;
    let mut token = None;
    let mut format = default_fmt;
    let sub = args[2].as_str();

    match sub {
        "status" => {
            let flag_slice = &args[3..];
            let mut i = 0;
            while i < flag_slice.len() {
                if flag_slice[i] == "--json" {
                    json = true;
                    format = OutputFormat::Json;
                    i += 1;
                    continue;
                }
                if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                    continue;
                }
                return Err(format!(
                    "Unknown argument '{}' for 'aether ingress status'.",
                    flag_slice[i]
                ));
            }
            Ok(IngressCliParsed {
                action: IngressCliAction::Status,
                json,
                token,
                format,
            })
        }
        "ca-cert" => {
            let flag_slice = &args[3..];
            let mut i = 0;
            while i < flag_slice.len() {
                if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                    continue;
                }
                return Err(format!(
                    "Unknown argument '{}' for 'aether ingress ca-cert'.",
                    flag_slice[i]
                ));
            }
            Ok(IngressCliParsed {
                action: IngressCliAction::CaCert,
                json,
                token,
                format,
            })
        }
        "route" => {
            let Some(route_op) = args.get(3).map(String::as_str) else {
                return Err("Missing action for 'aether ingress route' (expected: add | remove)".to_string());
            };
            match route_op {
                "add" => {
                    let flag_slice = &args[4..];
                    let mut positionals: Vec<String> = Vec::new();
                    let mut route = aether_common::system::ingress::IngressRoute::default();
                    let mut i = 0;
                    while i < flag_slice.len() {
                        match flag_slice[i].as_str() {
                            "--json" => {
                                json = true;
                                format = OutputFormat::Json;
                                i += 1;
                            }
                            "--tls-passthrough" => {
                                route.tls_passthrough = true;
                                i += 1;
                            }
                            "--cert-mode" => {
                                let raw = require_flag_value(flag_slice, &mut i, "--cert-mode")?;
                                let mode = aether_common::system::ingress::IngressCertMode::parse(raw)?;
                                route.cert_mode = Some(mode);
                            }
                            "--static-root" => {
                                let dir = require_flag_value(flag_slice, &mut i, "--static-root")?;
                                route.static_root = Some(dir.to_string());
                            }
                            "--insecure-upstream" => {
                                route.tls_insecure_skip_verify = true;
                                i += 1;
                            }
                            "--no-websocket" => {
                                route.websocket = false;
                                i += 1;
                            }
                            other => {
                                if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                                    continue;
                                }
                                if other.starts_with('-') {
                                    return Err(format!(
                                        "Unknown flag '{}' for 'aether ingress route add'.",
                                        other
                                    ));
                                }
                                positionals.push(other.to_string());
                                i += 1;
                            }
                        }
                    }
                    if positionals.len() < 2 {
                        return Err(
                            "Usage: aether ingress route add <host> <upstream> [--tls-passthrough] [--cert-mode auto|acme|custom|self_ca] [--static-root <dir>] [--insecure-upstream] [--no-websocket] [--json]"
                                .to_string(),
                        );
                    }
                    if positionals.len() > 2 {
                        return Err(format!(
                            "Unexpected positional argument '{}' for 'aether ingress route add'.",
                            positionals[2]
                        ));
                    }
                    route.host = positionals.remove(0);
                    route.upstream = Some(positionals.remove(0));
                    Ok(IngressCliParsed {
                        action: IngressCliAction::RouteAdd(route),
                        json,
                        token,
                        format,
                    })
                }
                "remove" => {
                    let flag_slice = &args[4..];
                    let mut positionals: Vec<String> = Vec::new();
                    let mut i = 0;
                    while i < flag_slice.len() {
                        if flag_slice[i] == "--json" {
                            json = true;
                            format = OutputFormat::Json;
                            i += 1;
                            continue;
                        }
                        if consume_common_flag(flag_slice, &mut i, &mut token, &mut format)? {
                            continue;
                        }
                        if flag_slice[i].starts_with('-') {
                            return Err(format!(
                                "Unknown flag '{}' for 'aether ingress route remove'.",
                                flag_slice[i]
                            ));
                        }
                        positionals.push(flag_slice[i].clone());
                        i += 1;
                    }
                    if positionals.len() != 1 {
                        return Err(
                            "Usage: aether ingress route remove <host> [--json]".to_string(),
                        );
                    }
                    Ok(IngressCliParsed {
                        action: IngressCliAction::RouteRemove(positionals.remove(0)),
                        json,
                        token,
                        format,
                    })
                }
                other => Err(format!(
                    "Unknown action '{}' for 'aether ingress route' (expected: add | remove).",
                    other
                )),
            }
        }
        other => Err(format!(
            "Unknown subcommand '{}' for 'aether ingress' (expected: status | route | ca-cert).",
            other
        )),
    }
}

fn print_ingress_status_table(status: &ConfigValue) {
    let cfg = status.get("config").unwrap_or(&ConfigValue::Null);
    let http_bind = cfg
        .get("httpBind")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0.0:80");
    let https_bind = cfg
        .get("httpsBind")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0.0:443");
    let cert_mode = cfg
        .get("certMode")
        .and_then(|v| v.as_str())
        .unwrap_or("auto");
    let challenge = cfg
        .get("acmeChallenge")
        .and_then(|v| v.as_str())
        .unwrap_or("http-01");

    println!(
        "Aether Ingress (http={}, https={}, certMode={}, acmeChallenge={})",
        http_bind, https_bind, cert_mode, challenge
    );
    if let Some(rt) = status.get("runtime") {
        let connected = rt
            .get("connected")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if connected {
            let pid = rt.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
            let rev = rt.get("controlRev").and_then(|v| v.as_u64()).unwrap_or(0);
            let held = rt.get("heldRequests").and_then(|v| v.as_u64()).unwrap_or(0);
            let retried = rt.get("totalRetried").and_then(|v| v.as_u64()).unwrap_or(0);
            let woken = rt
                .get("totalHeldWoken")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            println!(
                "  IPC: connected (pid={}, rev={}, held={}, retried={}, woken={})",
                pid, rev, held, retried, woken
            );
        } else {
            println!("  IPC: offline");
        }
    }

    let routes = status
        .get("routes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if routes.is_empty() {
        println!("\nRoutes: (none configured)");
    } else {
        println!("\nRoutes:");
        let mut table = AsciiTable::new(vec![
            TableColumn::new("HOST"),
            TableColumn::new("UPSTREAM"),
            TableColumn::new("STATIC ROOT"),
            TableColumn::new("PASSTHROUGH"),
            TableColumn::new("CERT MODE"),
            TableColumn::new("WS"),
        ]);
        for r in &routes {
            table.add_row(vec![
                r.get("host").and_then(|v| v.as_str()).unwrap_or("-").to_string(),
                r.get("upstream").and_then(|v| v.as_str()).unwrap_or("-").to_string(),
                r.get("staticRoot").and_then(|v| v.as_str()).unwrap_or("-").to_string(),
                if r.get("tlsPassthrough").and_then(|v| v.as_bool()).unwrap_or(false) {
                    "yes"
                } else {
                    "no"
                }
                .to_string(),
                r.get("certMode").and_then(|v| v.as_str()).unwrap_or("default").to_string(),
                if r.get("websocket").and_then(|v| v.as_bool()).unwrap_or(true) {
                    "yes"
                } else {
                    "no"
                }
                .to_string(),
            ]);
        }
        for line in table.render() {
            println!("{}", line);
        }
    }

    let certs = status
        .get("certs")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if !certs.is_empty() {
        println!("\nCertificates:");
        let mut table = AsciiTable::new(vec![
            TableColumn::new("DOMAIN"),
            TableColumn::new("MODE"),
            TableColumn::new("DAYS LEFT")
                .align(webergency_stack_core::cli::TableAlign::Right),
            TableColumn::new("ISSUER"),
        ]);
        for c in &certs {
            table.add_row(vec![
                c.get("domain").and_then(|v| v.as_str()).unwrap_or("-").to_string(),
                c.get("mode").and_then(|v| v.as_str()).unwrap_or("-").to_string(),
                c.get("daysRemaining")
                    .and_then(|v| v.as_i64())
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                c.get("issuer").and_then(|v| v.as_str()).unwrap_or("-").to_string(),
            ]);
        }
        for line in table.render() {
            println!("{}", line);
        }
    }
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

        let remove_help = app.render_subcommand_help("remove").expect("remove help");
        assert!(remove_help.contains("id_or_name"));
        let rm_help = app.render_subcommand_help("rm").expect("alias rm help");
        assert!(rm_help.contains("remove"));

        let up_help = app.render_subcommand_help("up").expect("up help");
        assert!(up_help.contains("--build"));

        let run_help = app.render_subcommand_help("run").expect("run help");
        assert!(run_help.contains("--allow"));
        assert!(run_help.contains("--read-only"));
        assert!(run_help.contains("--collect"));

        let task_help = app.render_subcommand_help("task").expect("task help");
        assert!(task_help.contains("create"));
        assert!(task_help.contains("exec"));
        assert!(task_help.contains("templates"));
        assert!(task_help.contains("--template"));
        assert!(task_help.contains("--cap"));
        assert!(task_help.contains("shell"));
        assert!(task_help.contains("upload"));
        assert!(task_help.contains("download"));
        assert!(task_help.contains("--isolation"));
        assert!(task_help.contains("ls"));
        assert!(task_help.contains("rm"));

        let mcp_help = app.render_subcommand_help("mcp").expect("mcp help");
        assert!(mcp_help.contains("Model Context Protocol"));

        let runtime_help = app.render_subcommand_help("runtime").expect("runtime help");
        assert!(runtime_help.contains("status"));
        assert!(runtime_help.contains("install"));
        assert!(runtime_help.contains("gvisor"));
        assert!(runtime_help.contains("krun"));

        assert!(!run_help.to_ascii_lowercase().contains("kata"));
        assert!(!task_help.to_ascii_lowercase().contains("kata"));
        assert!(run_help.contains("oci | gvisor | krun"));
        assert!(task_help.contains("oci | gvisor | krun"));
    }

    #[test]
    fn test_validate_runtime_install_arg() {
        assert_eq!(validate_runtime_install_arg("gvisor"), Ok("gvisor"));
        assert_eq!(validate_runtime_install_arg("GVISOR"), Ok("gvisor"));
        assert_eq!(validate_runtime_install_arg("runsc"), Ok("gvisor"));
        assert_eq!(validate_runtime_install_arg("krun"), Ok("krun"));
        assert_eq!(validate_runtime_install_arg("libkrun"), Ok("krun"));

        let oci_err = validate_runtime_install_arg("oci").unwrap_err();
        assert!(oci_err.contains("built-in"));
        let kata_err = validate_runtime_install_arg("kata").unwrap_err();
        assert!(kata_err.contains("no longer supported"));
        let bad_err = validate_runtime_install_arg("firecracker").unwrap_err();
        assert!(bad_err.contains("gvisor"));
        assert!(bad_err.contains("krun"));
    }

    #[test]
    fn test_format_runtime_status_table() {
        let payload = webergency_stack_core::json!({
            "autoInstallIsolation": true,
            "runtimes": [
                {
                    "isolation": "oci",
                    "installed": true,
                    "binaryPath": "/usr/bin/crun",
                    "registeredInConf": true,
                    "kvmAvailable": false,
                    "autoInstallSupported": false,
                    "notes": "Default OCI runtime"
                },
                {
                    "isolation": "gvisor",
                    "installed": false,
                    "binaryPath": null,
                    "registeredInConf": false,
                    "kvmAvailable": false,
                    "autoInstallSupported": true,
                    "notes": "Not installed"
                },
                {
                    "isolation": "krun",
                    "installed": true,
                    "binaryPath": "/usr/bin/crun-krun",
                    "registeredInConf": true,
                    "kvmAvailable": true,
                    "autoInstallSupported": true,
                    "notes": "Ready"
                }
            ]
        });
        let rendered = format_runtime_status_table(&payload);
        assert!(rendered.contains("ISOLATION"));
        assert!(rendered.contains("INSTALLED"));
        assert!(rendered.contains("BINARY"));
        assert!(rendered.contains("REGISTERED"));
        assert!(rendered.contains("KVM"));
        assert!(rendered.contains("NOTES"));
        assert!(rendered.contains("gvisor"));
        assert!(rendered.contains("/usr/bin/crun-krun"));
        assert!(rendered.contains("Auto-install isolation: enabled"));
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

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn test_runtime_install_skips_token_flag_value() {
        let args = svec(&["aether", "runtime", "install", "-t", "secret-tok", "gvisor"]);
        let parsed = parse_runtime_cli_args(&args, OutputFormat::Table).unwrap();
        assert_eq!(parsed.token.as_deref(), Some("secret-tok"));
        assert!(matches!(parsed.action, RuntimeCliAction::Install("gvisor")));

        let args_long = svec(&["aether", "runtime", "install", "--token", "tok2", "--yaml", "krun"]);
        let parsed_long = parse_runtime_cli_args(&args_long, OutputFormat::Table).unwrap();
        assert_eq!(parsed_long.token.as_deref(), Some("tok2"));
        assert_eq!(parsed_long.format, OutputFormat::Yaml);
        assert!(matches!(parsed_long.action, RuntimeCliAction::Install("krun")));

        let err_unknown = parse_runtime_cli_args(
            &svec(&["aether", "runtime", "install", "--bogus", "gvisor"]),
            OutputFormat::Table,
        )
        .unwrap_err();
        assert!(err_unknown.contains("Unknown flag"));
    }

    #[test]
    fn test_job_cli_dashdash_id_order_flags_and_errors() {
        // `-t` after `--` must go to container command, NOT auth token
        let args = svec(&[
            "aether", "job", "submit", "--template", "python", "--env", "FOO=bar",
            "--allow", "example.com", "--allow", "1.1.1.1/32", "--isolation", "gvisor",
            "--cpu", "1.5", "--memory", "512m", "--timeout", "90", "--read-only",
            "--cap", "code_execution", "--retries", "3", "--retry-backoff", "10",
            "--priority", "5", "--webhook-secret", "whsec", "--yaml",
            "--", "python3", "app.py", "-t", "not-a-cli-token",
        ]);
        let parsed = parse_job_cli_args(&args, OutputFormat::Table).unwrap();
        assert!(parsed.token.is_none());
        assert_eq!(parsed.format, OutputFormat::Yaml);
        match parsed.action {
            JobCliAction::Submit(payload) => {
                assert_eq!(payload["template"].as_str(), Some("python"));
                assert_eq!(payload["env"]["FOO"].as_str(), Some("bar"));
                assert_eq!(payload["allowedDomains"][0].as_str(), Some("example.com"));
                assert_eq!(payload["allowedIPs"][0].as_str(), Some("1.1.1.1/32"));
                assert_eq!(payload["isolation"].as_str(), Some("gvisor"));
                assert_eq!(payload["limits"]["cpu"].as_f64(), Some(1.5));
                assert_eq!(payload["limits"]["memory"].as_str(), Some("512m"));
                assert_eq!(payload["timeoutSeconds"].as_i64(), Some(90));
                assert_eq!(payload["readOnlyRootfs"].as_bool(), Some(true));
                assert_eq!(payload["capabilities"][0].as_str(), Some("code_execution"));
                assert_eq!(payload["maxRetries"].as_i64(), Some(3));
                assert_eq!(payload["retryBackoffSeconds"].as_i64(), Some(10));
                assert_eq!(payload["priority"].as_i64(), Some(5));
                assert_eq!(payload["webhookSecret"].as_str(), Some("whsec"));
                assert_eq!(payload["command"][2].as_str(), Some("-t"));
                assert_eq!(payload["command"][3].as_str(), Some("not-a-cli-token"));
            }
            other => panic!("expected Submit, got {:?}", other),
        }

        // Token preceding ID must not break ID extraction
        let get_parsed = parse_job_cli_args(
            &svec(&["aether", "job", "get", "-t", "tok", "job_123", "--quiet"]),
            OutputFormat::Table,
        )
        .unwrap();
        assert_eq!(get_parsed.token.as_deref(), Some("tok"));
        assert_eq!(get_parsed.format, OutputFormat::Quiet);
        assert!(matches!(get_parsed.action, JobCliAction::Get(id) if id == "job_123"));

        // Reject unknown flag and invalid non-integer --retries / --priority
        assert!(parse_job_cli_args(
            &svec(&["aether", "job", "submit", "--nope", "--", "echo"]),
            OutputFormat::Table
        ).is_err());
        assert!(parse_job_cli_args(
            &svec(&["aether", "job", "submit", "--retries", "abc", "--", "echo"]),
            OutputFormat::Table
        ).is_err());
        assert!(parse_job_cli_args(
            &svec(&["aether", "job", "submit", "--priority", "high", "--", "echo"]),
            OutputFormat::Table
        ).is_err());
    }

    #[test]
    fn test_schedule_usage_receipts_cli_parsing() {
        let sched = parse_schedule_cli_args(
            &svec(&[
                "aether", "schedule", "create", "--name", "nightly", "--cron", "@daily",
                "--env", "A=1", "--allow", "api.example.com", "--isolation", "gvisor",
                "--cpu", "0.5", "--memory", "256m", "--timeout", "60", "--read-only",
                "--cap", "shell", "--webhook-secret", "sec", "--retry-backoff", "15",
                "--retries", "2", "--", "sh", "-c", "echo -t foo",
            ]),
            OutputFormat::Table,
        )
        .unwrap();
        assert!(sched.token.is_none());
        match sched.action {
            ScheduleCliAction::Create(payload) => {
                assert_eq!(payload["name"].as_str(), Some("nightly"));
                assert_eq!(payload["cron"].as_str(), Some("@daily"));
                assert_eq!(payload["webhookSecret"].as_str(), Some("sec"));
                assert_eq!(payload["retryBackoffSeconds"].as_i64(), Some(15));
                assert_eq!(payload["readOnlyRootfs"].as_bool(), Some(true));
                assert_eq!(payload["env"]["A"].as_str(), Some("1"));
            }
            other => panic!("expected Create, got {:?}", other),
        }

        let pause = parse_schedule_cli_args(
            &svec(&["aether", "schedule", "pause", "--token", "t1", "sched_42"]),
            OutputFormat::Table,
        )
        .unwrap();
        assert_eq!(pause.token.as_deref(), Some("t1"));
        assert!(matches!(pause.action, ScheduleCliAction::Pause(id) if id == "sched_42"));

        assert!(parse_schedule_cli_args(
            &svec(&["aether", "schedule", "create", "--unknown"]),
            OutputFormat::Table
        ).is_err());
        assert!(parse_schedule_cli_args(
            &svec(&["aether", "schedule", "create", "--retries", "bad"]),
            OutputFormat::Table
        ).is_err());

        assert!(parse_usage_cli_args(
            &svec(&["aether", "usage", "--bogus"]),
            OutputFormat::Table
        ).is_err());
        assert!(parse_receipts_cli_args(
            &svec(&["aether", "receipts", "--limit", "nan"]),
            OutputFormat::Table
        ).is_err());
        let quiet_out = format_cli_value(&webergency_stack_core::json!({"id": "job_9"}), OutputFormat::Quiet);
        assert_eq!(quiet_out, "job_9\n");

        let tz_sched = parse_schedule_cli_args(
            &svec(&[
                "aether", "schedule", "create", "--name", "eu-morning",
                "--cron", "0 9 * * *", "--timezone", "Europe/Prague",
            ]),
            OutputFormat::Table,
        )
        .unwrap();
        match tz_sched.action {
            ScheduleCliAction::Create(payload) => {
                assert_eq!(payload["timezone"].as_str(), Some("Europe/Prague"));
            }
            other => panic!("expected Create, got {:?}", other),
        }

        let tz_alias = parse_schedule_cli_args(
            &svec(&[
                "aether", "schedule", "create", "--cron", "0 9 * * *", "--tz", "+02:00",
            ]),
            OutputFormat::Table,
        )
        .unwrap();
        match tz_alias.action {
            ScheduleCliAction::Create(payload) => {
                assert_eq!(payload["timezone"].as_str(), Some("+02:00"));
            }
            other => panic!("expected Create, got {:?}", other),
        }
    }

    #[test]
    fn test_doctor_and_gc_cli_parsing() {
        let doc = parse_doctor_cli_args(
            &svec(&["aether", "doctor", "--local", "--json", "-t", "tok"]),
            OutputFormat::Table,
        )
        .unwrap();
        assert!(doc.local);
        assert!(doc.json);
        assert_eq!(doc.token.as_deref(), Some("tok"));

        assert!(parse_doctor_cli_args(
            &svec(&["aether", "doctor", "--bogus"]),
            OutputFormat::Table
        ).is_err());

        let gc = parse_gc_cli_args(
            &svec(&["aether", "gc", "--dry-run", "--json", "--token", "t2"]),
            OutputFormat::Table,
        )
        .unwrap();
        assert!(gc.dry_run);
        assert!(gc.json);
        assert_eq!(gc.token.as_deref(), Some("t2"));

        assert!(parse_gc_cli_args(
            &svec(&["aether", "gc", "--unknown"]),
            OutputFormat::Table
        ).is_err());

        assert!(is_doctor_auth_error("HTTP 401 Unauthorized"));
        assert!(is_doctor_auth_error("403 forbidden"));
        assert!(!is_doctor_auth_error("connection refused"));

        let app = build_cli_app();
        assert!(app.render_subcommand_help("doctor").unwrap().contains("--local"));
        assert!(app.render_subcommand_help("gc").unwrap().contains("--dry-run"));
        assert!(app.render_subcommand_help("schedule").unwrap().contains("--timezone"));
    }

    #[test]
    fn test_ingress_cli_parsing_and_help() {
        let status = parse_ingress_cli_args(
            &svec(&["aether", "ingress", "status", "--json", "-t", "tok"]),
            OutputFormat::Table,
        )
        .unwrap();
        assert!(status.json);
        assert_eq!(status.token.as_deref(), Some("tok"));
        assert_eq!(status.action, IngressCliAction::Status);

        let add = parse_ingress_cli_args(
            &svec(&[
                "aether",
                "ingress",
                "route",
                "add",
                "atlas.example.com",
                "tcp://127.0.0.1:7443",
                "--tls-passthrough",
                "--cert-mode",
                "self_ca",
                "--static-root",
                "/var/www/atlas",
                "--insecure-upstream",
                "--no-websocket",
                "--json",
            ]),
            OutputFormat::Table,
        )
        .unwrap();
        assert!(add.json);
        match add.action {
            IngressCliAction::RouteAdd(route) => {
                assert_eq!(route.host, "atlas.example.com");
                assert_eq!(route.upstream.as_deref(), Some("tcp://127.0.0.1:7443"));
                assert!(route.tls_passthrough);
                assert_eq!(
                    route.cert_mode,
                    Some(aether_common::system::ingress::IngressCertMode::SelfCa)
                );
                assert_eq!(route.static_root.as_deref(), Some("/var/www/atlas"));
                assert!(route.tls_insecure_skip_verify);
                assert!(!route.websocket);
            }
            other => panic!("expected RouteAdd, got {:?}", other),
        }

        // Invalid --cert-mode rejected
        let bad_mode = parse_ingress_cli_args(
            &svec(&[
                "aether",
                "ingress",
                "route",
                "add",
                "atlas.example.com",
                "http://127.0.0.1:7443",
                "--cert-mode",
                "invalid",
            ]),
            OutputFormat::Table,
        );
        assert!(bad_mode.is_err());

        // Missing upstream rejected
        assert!(parse_ingress_cli_args(
            &svec(&["aether", "ingress", "route", "add", "atlas.example.com"]),
            OutputFormat::Table,
        )
        .is_err());

        // Unknown flag rejected
        assert!(parse_ingress_cli_args(
            &svec(&["aether", "ingress", "status", "--bogus"]),
            OutputFormat::Table,
        )
        .is_err());

        let rem = parse_ingress_cli_args(
            &svec(&["aether", "ingress", "route", "remove", "atlas.example.com", "--json"]),
            OutputFormat::Table,
        )
        .unwrap();
        assert!(rem.json);
        assert_eq!(
            rem.action,
            IngressCliAction::RouteRemove("atlas.example.com".to_string())
        );

        let ca = parse_ingress_cli_args(
            &svec(&["aether", "ingress", "ca-cert", "--token", "t3"]),
            OutputFormat::Table,
        )
        .unwrap();
        assert_eq!(ca.token.as_deref(), Some("t3"));
        assert_eq!(ca.action, IngressCliAction::CaCert);

        let help = build_cli_app()
            .render_subcommand_help("ingress")
            .expect("ingress help");
        assert!(help.contains("--tls-passthrough"));
        assert!(help.contains("--cert-mode"));
        assert!(help.contains("ca-cert"));
    }

    #[test]
    fn test_logs_cli_search_context_before_after_overlap_and_flags() {
        let lines: Vec<String> = (0..10).map(|i| format!("line-{}: {}", i, if i == 1 || i == 7 || i == 8 { "HIT" } else { "ok" })).collect();

        // Disjoint + overlapping matches with -B 1 -A 2
        let out = filter_log_lines_with_context(lines.clone(), Some("HIT"), 1, 2);
        assert_eq!(
            out,
            vec![
                LogSearchOutputLine::Context("line-0: ok".to_string()),
                LogSearchOutputLine::Match("line-1: HIT".to_string()),
                LogSearchOutputLine::Context("line-2: ok".to_string()),
                LogSearchOutputLine::Context("line-3: ok".to_string()),
                LogSearchOutputLine::Separator,
                LogSearchOutputLine::Context("line-6: ok".to_string()),
                LogSearchOutputLine::Match("line-7: HIT".to_string()),
                LogSearchOutputLine::Match("line-8: HIT".to_string()),
                LogSearchOutputLine::Context("line-9: ok".to_string()),
            ]
        );

        // Edge indices (0 and last) never panic or underflow
        let edge = filter_log_lines_with_context(
            vec!["HIT first".to_string(), "mid".to_string(), "HIT last".to_string()],
            Some("HIT"),
            5,
            5,
        );
        assert_eq!(edge.len(), 3);

        // No pattern returns all lines without filtering
        let all = filter_log_lines_with_context(lines.clone(), None, 2, 2);
        assert_eq!(all.len(), 10);

        // Flag-before-id order parsing
        let argv = svec(&[
            "aether", "logs", "-n", "15", "6hdn27", "--aether", "--search", "BACKUP", "-B", "2", "-A", "3",
        ]);
        let parsed = CliArgs::parse_from_index(
            &argv,
            2,
            &["f", "follow", "aether", "no-color", "json", "yaml", "q", "quiet"],
        );
        assert_eq!(parsed.positional(0), Some("6hdn27"));
        assert_eq!(parsed.flag_or("lines", "n"), Some("15"));
        assert!(parsed.has_flag("aether"));
        assert_eq!(parsed.flag_or("search", "s"), Some("BACKUP"));
        assert_eq!(parsed.flag_or("before", "B"), Some("2"));
        assert_eq!(parsed.flag_or("after", "A"), Some("3"));

        let argv_c = svec(&["aether", "logs", "6hdn27", "-s", "ERROR", "-C", "2"]);
        let parsed_c = CliArgs::parse_from_index(
            &argv_c,
            2,
            &["f", "follow", "aether", "no-color", "json", "yaml", "q", "quiet"],
        );
        assert_eq!(parsed_c.positional(0), Some("6hdn27"));
        assert_eq!(parsed_c.flag_or("search", "s"), Some("ERROR"));
        assert_eq!(parsed_c.flag_or("context", "C"), Some("2"));

        let help = build_cli_app()
            .render_subcommand_help("logs")
            .expect("logs help");
        assert!(help.contains("--search"));
        assert!(help.contains("--before"));
        assert!(help.contains("--after"));
        assert!(help.contains("--context"));
        assert!(help.contains("--lines"));
    }

    #[test]
    fn test_help_covers_every_dispatched_command_and_alias() {
        let app = build_cli_app();
        let general = app.render_general_help();
        let all_commands = [
            "up", "down", "shell", "sh", "dev", "create-custom", "run", "task", "job",
            "schedule", "usage", "receipts", "mcp", "doctor", "gc", "ingress", "runtime",
            "exec", "user", "apikey", "apikeys", "metrics", "ps", "list", "logs", "egress",
            "start", "stop", "restart", "enable", "disable", "remove", "rm", "backups",
            "backup", "restore", "prune", "update", "ports", "port", "replicas", "replica",
            "reps", "scale", "allow", "disallow", "deny", "allowlist", "install", "service",
            "uninstall", "help", "version", "paths", "config", "secrets", "self-update",
            "completions",
        ];

        for cmd in all_commands {
            let sub = app
                .render_subcommand_help(cmd)
                .unwrap_or_else(|| panic!("missing subcommand help for '{}'", cmd));
            let sub_plain = webergency_stack_core::cli::tui::strip_ansi(&sub);
            assert!(
                sub_plain.contains("Usage: aether "),
                "subcommand help for '{}' missing Usage line: {}",
                cmd,
                sub_plain
            );
            assert!(
                general.contains(cmd),
                "general help missing command/alias '{}'",
                cmd
            );
        }

        let full = webergency_stack_core::cli::tui::strip_ansi(&render_all_commands_help(&app));
        for expected in [
            "Usage: aether logs",
            "Usage: aether ports",
            "Usage: aether service",
            "Usage: aether user",
            "Usage: aether apikey",
            "Usage: aether help",
            "Usage: aether version",
        ] {
            assert!(
                full.contains(expected),
                "help --all missing '{}'",
                expected
            );
        }
    }
}
