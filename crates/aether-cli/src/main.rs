#![allow(unused_parens)]

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use webergency_stack_core::tui::events as event;
use webergency_stack_core::tui::Event;

mod types;
mod client;
mod editor;
mod capabilities;
mod terminal;

use terminal::TerminalManager;

enum AppEvent {
    Terminal(Event),
    Task(terminal::TaskResult),
}

fn print_general_help() {
    println!("\x1b[1mAether CLI\x1b[0m - Container Micro-PaaS & Pod Manager\n");
    println!("\x1b[1mUSAGE:\x1b[0m");
    println!("  aether [COMMAND] [OPTIONS]");
    println!("  aether                                  Launch interactive terminal UI (TUI)\n");
    println!("\x1b[1mCOMMANDS:\x1b[0m");
    println!("  \x1b[1mInstance Management:\x1b[0m");
    println!("    ps, list                              List running instances, status, health & resource usage");
    println!("    logs <id_or_name> [options]           View or stream instance stdout/stderr logs");
    println!("    start <id_or_name>                    Start a stopped pod instance");
    println!("    stop <id_or_name>                     Stop a running pod instance");
    println!("    restart <id_or_name>                  Restart a pod instance");
    println!("    enable <id_or_name>                   Enable instance to auto-restart on daemon reboot");
    println!("    disable <id_or_name>                  Disable instance auto-restart on daemon reboot");
    println!("    scale <id_or_name> <count> [opts]     Dynamically rescale replica count with zero-downtime blue-green cutover");
    println!("    replicas <id_or_name>                 Inspect individual replica slots, endpoints & metrics (aliases: replica, reps)");
    println!("    update <id_or_name> <ver> [options]   Upgrade or downgrade pod with zero downtime & config merge\n");
    println!("  \x1b[1mSecurity & Firewall (Egress):\x1b[0m");
    println!("    allow <id_or_name> [entries...]       Allow outbound egress for domains and IPs/CIDRs (e.g. google.com 1.2.3.4)");
    println!("    disallow <id_or_name> <entries...>    Disallow outbound egress for domains and IPs/CIDRs (alias: deny)");
    println!("    allowlist <id_or_name>                Inspect allowed egress domains, IPs & CIDR subnets");
    println!("    egress <id_or_name> [options]         Inspect or stream outbound network activity (domains & IPs)\n");
    println!("  \x1b[1mMaintenance & Storage:\x1b[0m");
    println!("    backup <id_or_name> [options]         Create an instance backup archive (optionally encrypted)");
    println!("    backups [options]                     List managed backup archives in /var/lib/aether/backups/");
    println!("    restore <path> [options]              Restore an instance from a backup archive");
    println!("    prune [options]                       Prune orphaned instances, configs, certs & containers\n");
    println!("  \x1b[1mHelp & Information:\x1b[0m");
    println!("    help [command]                        Show help for Aether or a specific subcommand");
    println!("    version, --version, -v                Show version information\n");
    println!("\x1b[1mGLOBAL OPTIONS:\x1b[0m");
    println!("    -t, --token <token>                   Bearer token for authorization (or set AETHER_API_TOKEN)");
    println!("    -h, --help                            Show this help message\n");
    println!("Run \x1b[36m'aether help <command>'\x1b[0m or \x1b[36m'aether <command> --help'\x1b[0m for detailed options on a specific command.");
}

fn print_subcommand_help(cmd: &str) {
    match cmd {
        "ps" | "list" => {
            println!("\x1b[1mUsage:\x1b[0m aether ps [options]");
            println!("       aether list [options]");
            println!("\nList all registered instances, container status, health, resource usage, and ports.");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mColumns:\x1b[0m");
            println!("  ID                     Unique instance identifier");
            println!("  NAME                   Human-friendly pod name");
            println!("  PACKAGE                NPM package name");
            println!("  VERSION                Currently deployed package version");
            println!("  STATUS                 Container runtime status (RUNNING, STOPPED, STARTING, etc.)");
            println!("  HEALTH                 Health endpoint status (HEALTHY, UNHEALTHY, STARTING, -)");
            println!("  CPU                    Current CPU utilization percentage");
            println!("  RSS                    Resident set memory size");
            println!("  UPTIME                 Instance uptime duration");
            println!("  PORTS / DOMAINS        Internal container port mapped to public domain");
        }
        "logs" => {
            println!("\x1b[1mUsage:\x1b[0m aether logs <id_or_name> [options]");
            println!("\nView or stream stdout and stderr logs from an instance container.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -f, --follow           Follow log output in real-time via Server-Sent Events (SSE)");
            println!("  -r, --replica <N>      Filter logs for a specific replica or worker index (e.g. 0)");
            println!("  -n, --lines <N>        Number of historical lines to fetch (default: 50)");
            println!("      --no-color         Disable colored timestamps and error highlighting");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether logs pod-test");
            println!("  aether logs sbkfkv -n 100");
            println!("  aether logs sbkfkv --replica 0 -f");
            println!("  aether logs pod-test -f");
        }
        "start" => {
            println!("\x1b[1mUsage:\x1b[0m aether start <id_or_name> [options]");
            println!("\nStart a stopped instance container pod.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether start pod-test");
            println!("  aether start sbkfkv");
        }
        "stop" => {
            println!("\x1b[1mUsage:\x1b[0m aether stop <id_or_name> [options]");
            println!("\nStop a running instance container pod gracefully.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether stop pod-test");
            println!("  aether stop sbkfkv");
        }
        "restart" => {
            println!("\x1b[1mUsage:\x1b[0m aether restart <id_or_name> [options]");
            println!("\nRestart an instance container pod. Defaults to Zero-Downtime Blue-Green restart when running uninterrupted.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("      --hard, -f         Force in-place restart: kills existing pod first before starting fresh");
            println!("      --blue-green, --bg Force zero-downtime blue-green rollout (verifies /health before cutover)");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether restart pod-test");
            println!("  aether restart sbkfkv --hard");
            println!("  aether restart sbkfkv --blue-green");
        }
        "enable" => {
            println!("\x1b[1mUsage:\x1b[0m aether enable <id_or_name> [options]");
            println!("\nEnable an instance so it automatically starts whenever the daemon boots or restarts.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether enable pod-test");
            println!("  aether enable sbkfkv");
        }
        "disable" => {
            println!("\x1b[1mUsage:\x1b[0m aether disable <id_or_name> [options]");
            println!("\nDisable an instance from auto-restarting when the daemon boots or restarts.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether disable pod-test");
            println!("  aether disable sbkfkv");
        }
        "update" => {
            println!("\x1b[1mUsage:\x1b[0m aether update <id_or_name> [version] [options]");
            println!("\nUpgrade or downgrade a pod instance with zero-downtime Blue-Green deployment");
            println!("and interactive or automated configuration reconciliation.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name to update (required)");
            println!("  [version]              Target version to deploy (e.g. '1.0.8' or 'latest', defaults to 'latest')");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -y, --yes              Non-interactive headless mode (fails fast if required env vars are missing)");
            println!("      --env KEY=VAL      Supply environment variable override (repeatable)");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether update pod-test latest");
            println!("  aether update sbkfkv 1.0.7");
            println!("  aether update pod-test 1.0.8 -y");
            println!("  aether update pod-test 1.0.8 --env DATABASE_URL=postgres://... -y");
        }
        "backup" => {
            println!("\x1b[1mUsage:\x1b[0m aether backup <id_or_name> [options]");
            println!("       aether backup --list [options]");
            println!("\nCreate a snapshot backup archive of an instance's configuration and persistent storage,");
            println!("or list managed backup archives.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required unless --list is passed)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("      --list, -l         List managed backup archives in /var/lib/aether/backups/");
            println!("      --passphrase <pwd> Optional passphrase to encrypt the backup with AES-256-GCM");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether backup pod-test");
            println!("  aether backup sbkfkv --passphrase \"my-secret-password\"");
            println!("  aether backup --list");
        }
        "backups" => {
            println!("\x1b[1mUsage:\x1b[0m aether backups [options]");
            println!("\nList all managed backup archives stored in /var/lib/aether/backups/.");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether backups");
        }
        "restore" => {
            println!("\x1b[1mUsage:\x1b[0m aether restore <path> [options]");
            println!("\nRestore an instance from a backup archive file.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <path>                 Path to the backup archive (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("      --passphrase <pwd> Decryption passphrase if the backup was encrypted");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether restore /var/lib/aether/backups/sbkfkv_backup.tar.gz");
        }
        "prune" => {
            println!("\x1b[1mUsage:\x1b[0m aether prune [options]");
            println!("\nPrune orphaned instances, stale configurations, unused container images, and unshared SSL certs.");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("      --dry-run          Preview resources that would be deleted without modifying system");
            println!("      --all              Prune everything including unused container images and unshared certs");
            println!("      --images           Include unused container images in prune");
            println!("      --certs            Include unshared SSL certificates in prune");
            println!("  -y, --yes              Skip confirmation prompt");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether prune --dry-run");
            println!("  aether prune --all -y");
        }
        "replicas" | "replica" | "reps" => {
            println!("\x1b[1mUsage:\x1b[0m aether replicas <id_or_name> [options]");
            println!("       aether reps <id_or_name> [options]");
            println!("\nInspect individual replica slots, IP:port endpoints, container names, status, and resource metrics.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether replicas pod-test");
            println!("  aether reps sbkfkv");
        }
        "scale" => {
            println!("\x1b[1mUsage:\x1b[0m aether scale <id_or_name> <count> [options]");
            println!("\nDynamically scale an instance's replica count with zero downtime.");
            println!("If the instance is running, initiates a blue-green cutover to the target replica count.");
            println!("If the instance is stopped, updates the manifest to launch with target count on next start.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("  <count>                Target replica count (1 - 32, required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -m, --mode <mode>      Scaling mode: 'process' (multi-worker in 1 container) or 'pod' (multi-container)");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether scale sbkfkv 4");
            println!("  aether scale my-service 2 --mode pod");
        }
        "allow" => {
            println!("\x1b[1mUsage:\x1b[0m aether allow <id_or_name> [entries...] [options]");
            println!("\nAdd domains, wildcard patterns, IP addresses, or CIDR subnets to the instance egress allowlist.");
            println!("Entries can optionally include port numbers and ranges (e.g. domain:80,443,8000-8080).");
            println!("If no entries are specified, displays the current allowed egress configuration.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("  [entries...]           Domains (e.g. google.com, api.stripe.com:80,443) and/or IPs/CIDRs (e.g. 1.2.3.4, 10.0.0.0/8:5432,8000-8080)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("      --remove, --deny   Remove the specified entries instead of adding them");
            println!("      --restart          Trigger a zero-downtime blue-green restart after updating");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether allow pod-test google.com *.ramp.global 123.232.22.21");
            println!("  aether allow pod-test api.stripe.com:80,443,8000-8080 10.0.0.0/8:5432");
            println!("  aether allow pod-test");
            println!("  aether allow pod-test --remove google.com");
        }
        "disallow" | "deny" => {
            println!("\x1b[1mUsage:\x1b[0m aether disallow <id_or_name> <entries...> [options]");
            println!("       aether deny <id_or_name> <entries...> [options]");
            println!("\nRemove domains, IP addresses, or CIDR subnets from the instance egress allowlist.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("  <entries...>           Domains and/or IPs to remove from the allowlist");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("      --restart          Trigger a zero-downtime blue-green restart after updating");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether disallow pod-test google.com 123.232.22.21");
        }
        "allowlist" => {
            println!("\x1b[1mUsage:\x1b[0m aether allowlist <id_or_name> [options]");
            println!("\nInspect all allowed egress domains, IP addresses, and CIDR subnets for an instance.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
        }
        "egress" => {
            println!("\x1b[1mUsage:\x1b[0m aether egress <id_or_name> [options]");
            println!("\nView or stream outbound network activity (DNS domain queries & direct IP connections)");
            println!("recorded in the instance's dedicated egress log with exact timestamps, targets, and decisions.");
            println!("\n\x1b[1mArguments:\x1b[0m");
            println!("  <id_or_name>           Instance ID or pod name (required)");
            println!("\n\x1b[1mOptions:\x1b[0m");
            println!("  -f, --follow           Follow / stream egress network events in real time");
            println!("  -n, --lines <N>        Number of recent log lines to display (default: 50)");
            println!("      --blocked          Filter to only show BLOCKED / denied attempts");
            println!("      --allowed          Filter to only show ALLOWED attempts");
            println!("      --dns              Filter to only show DNS domain lookups");
            println!("      --ip               Filter to only show direct IP connection attempts");
            println!("      --raw              Print raw unformatted log lines");
            println!("      --no-color         Disable ANSI terminal colors");
            println!("  -t, --token <token>    API Bearer token (or set AETHER_API_TOKEN)");
            println!("  -h, --help             Show this help message");
            println!("\n\x1b[1mExamples:\x1b[0m");
            println!("  aether egress pod-test");
            println!("  aether egress pod-test -f");
            println!("  aether egress pod-test --blocked");
            println!("  aether egress pod-test --allowed -n 100");
        }
        "help" => {
            println!("\x1b[1mUsage:\x1b[0m aether help [command]");
            println!("\nDisplay help information for Aether or for a specific command.");
            println!("\nRun 'aether help' to view all available commands.");
        }
        "version" => {
            println!("\x1b[1mUsage:\x1b[0m aether version");
            println!("       aether --version");
            println!("\nDisplay the current version of Aether.");
        }
        _ => {
            println!("No specific help available for '{}'.", cmd);
            println!("Run 'aether help' for a list of available commands.");
        }
    }
}

fn handle_subcommands(args: &[String]) -> bool {
    if args.len() <= 1 {
        return false;
    }
    match args[1].as_str() {
        "user" => {
            if args.get(2).map(|s| s.as_str()) != Some("create") || args.len() < 6 {
                eprintln!("Usage: aether user create <name> <readonly|edit> <password> [--token <token>]");
                std::process::exit(1);
            }
            let mut custom_token = None;
            let mut i = 6;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            match client.create_user(&args[3], &args[5], &args[4]) {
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
        "ps" | "list" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("ps");
                std::process::exit(0);
            }
            let mut custom_token = None;
            let mut i = 2;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            match client.list_instances() {
                Ok(instances) => {
                    print_instances_table(&instances);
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
                eprintln!("Usage: aether logs <id_or_name> [-f|--follow] [-r|--replica <N>] [-n <lines>] [--no-color] [--token <token>]\nRun 'aether help logs' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut follow = false;
            let mut lines = 50;
            let mut custom_token = None;
            let mut no_color = false;
            let mut replica = None;

            let mut i = 3;
            while i < args.len() {
                if args[i] == "-f" || args[i] == "--follow" {
                    follow = true;
                    i += 1;
                } else if (args[i] == "-n" || args[i] == "--lines") && i + 1 < args.len() {
                    lines = args[i + 1].parse::<usize>().unwrap_or(50);
                    i += 2;
                } else if (args[i] == "-r" || args[i] == "--replica") && i + 1 < args.len() {
                    replica = args[i + 1].parse::<usize>().ok();
                    i += 2;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else if args[i] == "--no-color" {
                    no_color = true;
                    i += 1;
                } else {
                    i += 1;
                }
            }

            use std::io::IsTerminal;
            let use_color = !no_color && std::io::stdout().is_terminal();

            let client = client::DaemonClient::with_token(custom_token);
            if follow {
                if let Err(e) = client.stream_instance_logs(inst_id, use_color, replica) {
                    eprintln!("Log stream error: {}", e);
                    std::process::exit(1);
                }
                std::process::exit(0);
            } else {
                match client.fetch_instance_logs(inst_id, lines, replica) {
                    Ok(log_lines) => {
                        for line in log_lines {
                            println!("{}", aether_common::system::utils::format_log_line(&line, use_color));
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
                eprintln!("Usage: aether egress <id_or_name> [options]\nRun 'aether help egress' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut follow = false;
            let mut lines = 50;
            let mut custom_token = None;
            let mut no_color = false;
            let mut filter: Option<String> = None;
            let mut raw = false;

            let mut i = 3;
            while i < args.len() {
                if args[i] == "-f" || args[i] == "--follow" {
                    follow = true;
                    i += 1;
                } else if (args[i] == "-n" || args[i] == "--lines") && i + 1 < args.len() {
                    lines = args[i + 1].parse::<usize>().unwrap_or(50);
                    i += 2;
                } else if args[i] == "--blocked" {
                    filter = Some("blocked".to_string());
                    i += 1;
                } else if args[i] == "--allowed" {
                    filter = Some("allowed".to_string());
                    i += 1;
                } else if args[i] == "--dns" {
                    filter = Some("dns".to_string());
                    i += 1;
                } else if args[i] == "--ip" {
                    filter = Some("ip".to_string());
                    i += 1;
                } else if args[i] == "--raw" {
                    raw = true;
                    i += 1;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else if args[i] == "--no-color" {
                    no_color = true;
                    i += 1;
                } else {
                    i += 1;
                }
            }

            use std::io::IsTerminal;
            let use_color = !no_color && !raw && std::io::stdout().is_terminal();

            let client = client::DaemonClient::with_token(custom_token);
            if follow {
                if let Err(e) = client.stream_instance_egress_logs(inst_id, use_color, filter.as_deref()) {
                    eprintln!("Egress stream error: {}", e);
                    std::process::exit(1);
                }
                std::process::exit(0);
            } else {
                match client.fetch_instance_egress_logs(inst_id, lines, filter.as_deref()) {
                    Ok(log_lines) => {
                        if log_lines.is_empty() {
                            println!("No egress network activity recorded yet for '{}'.", inst_id);
                        } else {
                            for line in log_lines {
                                if raw {
                                    println!("{}", line);
                                } else {
                                    println!("{}", aether_common::system::utils::format_egress_line(&line, use_color));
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
                eprintln!("Usage: aether start <instance_id> [--token <token>]\nRun 'aether help start' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            println!("Starting instance '{}'...", inst_id);
            match client.start_instance_by_id(inst_id) {
                Ok(()) => {
                    println!("\x1b[32mSuccessfully started instance '{}'!\x1b[0m", inst_id);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to start instance '{}': {}\x1b[0m", inst_id, e);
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
                eprintln!("Usage: aether stop <instance_id> [--token <token>]\nRun 'aether help stop' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            println!("Stopping instance '{}'...", inst_id);
            match client.stop_instance_by_id(inst_id) {
                Ok(()) => {
                    println!("\x1b[32mSuccessfully stopped instance '{}'!\x1b[0m", inst_id);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to stop instance '{}': {}\x1b[0m", inst_id, e);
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
                eprintln!("Usage: aether restart <instance_id> [--hard | --blue-green] [--token <token>]\nRun 'aether help restart' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut custom_token = None;
            let mut mode = None;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else if args[i] == "--hard" || args[i] == "-f" || args[i] == "--force" {
                    mode = Some("hard");
                    i += 1;
                } else if args[i] == "--blue-green" || args[i] == "--bg" {
                    mode = Some("blue-green");
                    i += 1;
                } else {
                    i += 1;
                }
            }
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
                    println!("\x1b[32m✔ Successfully restarted instance '{}'!\x1b[0m", inst_id);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to restart instance '{}': {}\x1b[0m", inst_id, e);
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
                eprintln!("Usage: aether enable <instance_id> [--token <token>]\nRun 'aether help enable' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            println!("Enabling auto-restart for instance '{}'...", inst_id);
            match client.enable_instance(inst_id) {
                Ok(()) => {
                    println!("\x1b[32mSuccessfully enabled instance '{}' (will auto-start on daemon boot)!\x1b[0m", inst_id);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to enable instance '{}': {}\x1b[0m", inst_id, e);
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
                eprintln!("Usage: aether disable <instance_id> [--token <token>]\nRun 'aether help disable' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            println!("Disabling auto-restart for instance '{}'...", inst_id);
            match client.disable_instance(inst_id) {
                Ok(()) => {
                    println!("\x1b[32mSuccessfully disabled instance '{}' (will not auto-start on daemon boot)!\x1b[0m", inst_id);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to disable instance '{}': {}\x1b[0m", inst_id, e);
                    std::process::exit(1);
                }
            }
        }
        "backups" => {
            if args.iter().any( |a| a == "--help" || a == "-h" )
            {
                print_subcommand_help( "backups" );
                std::process::exit( 0 );
            }
            run_list_backups_cli( &args );
        }
        "backup" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("backup");
                std::process::exit(0);
            }
            if args.iter().any( |a| a == "--list" || a == "-l" )
            {
                run_list_backups_cli( &args );
            }
            if args.len() < 3 {
                eprintln!("Usage: aether backup <instance_id> [--passphrase <password>] [--token <token>]\n       aether backup --list [--token <token>]\nRun 'aether help backup' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut passphrase = None;
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--passphrase" && i + 1 < args.len() {
                    passphrase = Some(args[i + 1].as_str());
                    i += 2;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            println!("Creating backup for instance '{}'...", inst_id);
            match client.create_backup(inst_id, passphrase) {
                Ok((path, secrets_omitted)) => {
                    println!("Backup created successfully: {}", path);
                    if secrets_omitted {
                        println!("Secrets were omitted. Re-run with --passphrase to include environment variables in a portable archive.");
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
                eprintln!("Usage: aether restore <backup_path> [--passphrase <password>] [--token <token>]\nRun 'aether help restore' for more details.");
                std::process::exit(1);
            }
            let backup_path = &args[2];
            let mut passphrase = None;
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--passphrase" && i + 1 < args.len() {
                    passphrase = Some(args[i + 1].as_str());
                    i += 2;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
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
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("prune");
                std::process::exit(0);
            }
            let mut opts = aether_common::system::PruneOptions::default();
            let mut assume_yes = false;

            for arg in &args[2..] {
                match arg.as_str() {
                    "--dry-run" => opts.dry_run = true,
                    "--all" => {
                        opts.prune_instances = true;
                        opts.prune_nginx = true;
                        opts.prune_certs = true;
                        opts.prune_containers = true;
                        opts.prune_images = true;
                        opts.prune_netns = true;
                    }
                    "--images" => opts.prune_images = true,
                    "--certs" => opts.prune_certs = true,
                    "-y" | "--yes" => assume_yes = true,
                    _ => {}
                }
            }

            if !opts.dry_run && !assume_yes {
                use std::io::Write;
                print!("WARNING: This will permanently delete orphaned instances, storage, Nginx configs, and certificates.\nProceed? [y/N]: ");
                let _ = std::io::stdout().flush();
                let mut input = String::new();
                let _ = std::io::stdin().read_line(&mut input);
                if !input.trim().eq_ignore_ascii_case("y") {
                    println!("Aborted.");
                    std::process::exit(0);
                }
            }

            if opts.dry_run {
                println!("[DRY RUN] Scanning system for orphaned resources...");
            } else {
                println!("Pruning orphaned system resources...");
            }

            let client = client::DaemonClient::new();
            match client.prune_system(&opts) {
                Ok(result) => {
                    print_prune_summary(&result);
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
                eprintln!("Usage: aether update <instance_id> [new_version] [--env KEY=VAL] [-y|--yes] [--token <token>]\nRun 'aether help update' for more details.");
                std::process::exit(1);
            }

            let inst_id = &positional[0];
            let raw_version = if positional.len() > 1 {
                positional[1].as_str()
            } else {
                "latest"
            };

            let client = client::DaemonClient::with_token(custom_token);

            let new_version = if raw_version == "latest" || raw_version.trim().is_empty() || raw_version == "vlatest" {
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
                raw_version.strip_prefix('v').unwrap_or(raw_version).to_string()
            };

            println!("Fetching migration preview for '{}' (target v{})...", inst_id, new_version);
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
                    if diff.change_type == aether_common::system::VariableChangeType::New {
                        if !explicit_vars.contains_key(&diff.key) {
                            if let Some(ref def) = diff.default_value {
                                if def.is_empty() && diff.is_required {
                                    missing.push(diff.key.clone());
                                }
                            } else if diff.is_required {
                                missing.push(diff.key.clone());
                            }
                        }
                    }
                }
                if !missing.is_empty() {
                    missing.sort();
                    eprintln!("\nError: Cannot perform non-interactive update. Missing required variables without defaults: [{}].", missing.join(", "));
                    eprintln!("Supply them using --env KEY=VALUE or run interactively without -y.");
                    std::process::exit(1);
                }
                (Some(explicit_vars), if preview.port_diff.auto_migrated { Some(preview.port_diff.auto_migrated_ports.clone()) } else { None })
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
                }
            ) {
                Ok(()) => {
                    println!("\n\x1b[32mSuccessfully updated instance '{}' to version {} (Zero Downtime)!\x1b[0m", inst_id, new_version);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\n\x1b[31mUpdate failed:\x1b[0m {}", e);
                    std::process::exit(1);
                }
            }
        }
        "replicas" | "replica" | "reps" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("replicas");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!("Usage: aether replicas <id_or_name> [--token <token>]\nRun 'aether help replicas' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            print_instance_replicas(&client, inst_id);
            std::process::exit(0);
        }
        "scale" => {
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("scale");
                std::process::exit(0);
            }
            if args.len() < 4 {
                eprintln!("Usage: aether scale <id_or_name> <count> [--mode process|pod] [--token <token>]\nRun 'aether help scale' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let count: u32 = match args[3].parse() {
                Ok(n) if n >= 1 && n <= 32 => n,
                _ => {
                    eprintln!("Error: replica count must be an integer between 1 and 32.");
                    std::process::exit(1);
                }
            };
            let mut mode = None;
            let mut custom_token = None;
            let mut i = 4;
            while i < args.len() {
                if (args[i] == "--mode" || args[i] == "-m") && i + 1 < args.len() {
                    mode = Some(args[i + 1].clone());
                    i += 2;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            let mode_str = mode.as_deref().map(|m| format!(" (mode: {})", m)).unwrap_or_default();
            println!("Scaling instance '{}' to {} replicas{}...", inst_id, count, mode_str);
            match client.scale_instance_with_progress(inst_id, count, mode.as_deref(), |msg| {
                println!("  \x1b[36m-->\x1b[0m {}", msg);
            }) {
                Ok(()) => {
                    println!("\x1b[32m✔ Instance '{}' scaled to {} replicas successfully.\x1b[0m", inst_id, count);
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
                eprintln!("Usage: aether allow <id_or_name> [entries...] [--remove] [--restart] [--token <token>]\nRun 'aether help allow' for more details.");
                std::process::exit(1);
            }

            let inst_id = &args[2];
            let mut entries = Vec::new();
            let mut remove = false;
            let mut restart = false;
            let mut custom_token = None;

            let mut i = 3;
            while i < args.len() {
                if args[i] == "--remove" || args[i] == "--deny" {
                    remove = true;
                    i += 1;
                } else if args[i] == "--restart" {
                    restart = true;
                    i += 1;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else if !args[i].starts_with('-') {
                    entries.push(args[i].clone());
                    i += 1;
                } else {
                    i += 1;
                }
            }

            let client = client::DaemonClient::with_token(custom_token);

            if entries.is_empty() && !remove {
                match client.get_instance_allowlist(inst_id) {
                    Ok(info) => {
                        print_instance_allowlist(inst_id, &info);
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
                println!("Removing {} entries from allowlist for instance '{}'...", entries.len(), inst_id);
                match client.update_instance_allowlist(inst_id, None, Some(entries.clone())) {
                    Ok(_) => {
                        println!("\x1b[32m✔ Successfully updated allowlist for instance '{}'.\x1b[0m", inst_id);
                        for e in &entries {
                            println!("  \x1b[31m-\x1b[0m {}", e);
                        }
                        if restart {
                            println!("\nRestarting instance '{}' (Zero-Downtime Blue-Green)...", inst_id);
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
                println!("Adding {} entries to allowlist for instance '{}'...", entries.len(), inst_id);
                match client.update_instance_allowlist(inst_id, Some(entries.clone()), None) {
                    Ok(_) => {
                        println!("\x1b[32m✔ Successfully updated allowlist for instance '{}'.\x1b[0m", inst_id);
                        for e in &entries {
                            if aether_common::system::is_ip_or_cidr_entry(e) {
                                println!("  \x1b[32m+\x1b[0m {} \x1b[90m(IP/Subnet)\x1b[0m", e);
                            } else {
                                println!("  \x1b[32m+\x1b[0m {} \x1b[90m(Domain)\x1b[0m", e);
                            }
                        }
                        if restart {
                            println!("\nRestarting instance '{}' (Zero-Downtime Blue-Green)...", inst_id);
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
                eprintln!("Usage: aether disallow <id_or_name> <entries...> [--restart] [--token <token>]\nRun 'aether help disallow' for more details.");
                std::process::exit(1);
            }

            let inst_id = &args[2];
            let mut entries = Vec::new();
            let mut restart = false;
            let mut custom_token = None;

            let mut i = 3;
            while i < args.len() {
                if args[i] == "--restart" {
                    restart = true;
                    i += 1;
                } else if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else if !args[i].starts_with('-') {
                    entries.push(args[i].clone());
                    i += 1;
                } else {
                    i += 1;
                }
            }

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
            println!("Removing {} entries from allowlist for instance '{}'...", entries.len(), inst_id);
            match client.update_instance_allowlist(inst_id, None, Some(entries.clone())) {
                Ok(_) => {
                    println!("\x1b[32m✔ Successfully updated allowlist for instance '{}'.\x1b[0m", inst_id);
                    for e in &entries {
                        println!("  \x1b[31m-\x1b[0m {}", e);
                    }
                    if restart {
                        println!("\nRestarting instance '{}' (Zero-Downtime Blue-Green)...", inst_id);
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
            if args.iter().any(|a| a == "--help" || a == "-h") {
                print_subcommand_help("allowlist");
                std::process::exit(0);
            }
            if args.len() < 3 {
                eprintln!("Usage: aether allowlist <id_or_name> [--token <token>]\nRun 'aether help allowlist' for more details.");
                std::process::exit(1);
            }
            let inst_id = &args[2];
            let mut custom_token = None;
            let mut i = 3;
            while i < args.len() {
                if (args[i] == "--token" || args[i] == "-t") && i + 1 < args.len() {
                    custom_token = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let client = client::DaemonClient::with_token(custom_token);
            match client.get_instance_allowlist(inst_id) {
                Ok(info) => {
                    print_instance_allowlist(inst_id, &info);
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("\x1b[31mFailed to fetch allowlist:\x1b[0m {}", e);
                    std::process::exit(1);
                }
            }
        }
        "--help" | "-h" | "help" => {
            if args.len() > 2 {
                print_subcommand_help(&args[2]);
            } else {
                print_general_help();
            }
            std::process::exit(0);
        }
        "--version" | "-v" | "version" => {
            println!("aether {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        _ => {
            eprintln!("Unknown command: '{}'\nRun 'aether help' for a list of available commands.", args[1]);
            std::process::exit(1);
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.2} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn print_prune_summary(res: &aether_common::system::PruneResult) {
    let mode_str = if res.dry_run { "[DRY RUN] Resources that would be pruned:" } else { "Prune Summary:" };
    println!("\n{}", mode_str);
    println!("------------------------------------------------------------");

    if !res.removed_instances.is_empty() {
        println!("  Orphaned Instances ({}):", res.removed_instances.len());
        for id in &res.removed_instances {
            println!("    - /var/lib/aether/instances/{}", id);
        }
    }
    if !res.removed_nginx_configs.is_empty() {
        println!("  Orphaned Nginx Sites ({}):", res.removed_nginx_configs.len());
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
        println!("  Exited/Orphaned Containers ({}):", res.removed_containers.len());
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
        println!("  Orphaned Network Namespaces ({}):", res.removed_netns.len());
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
        println!("  Total Resources {}: {}", if res.dry_run { "Found" } else { "Pruned" }, total_items);
        println!("  Reclaimed Disk Space: {}", format_bytes(res.reclaimed_bytes));
    }

    if !res.errors.is_empty() {
        println!("\n  Warnings/Errors ({}):", res.errors.len());
        for err in &res.errors {
            eprintln!("    - {}", err);
        }
    }
}

fn run_interactive_cli_merge(
    preview: &aether_common::system::MigrationPreview,
    explicit_vars: &std::collections::HashMap<String, String>,
) -> (Option<std::collections::HashMap<String, String>>, Option<std::collections::HashMap<String, String>>) {
    use std::io::Write;

    let mut reconciled = std::collections::HashMap::new();

    let total_changes = preview.variable_diffs.len();
    if total_changes == 0 && preview.port_diff.auto_migrated {
        println!("No variable changes detected between v{} and v{}.", preview.current_version, preview.target_version);
        return (None, Some(preview.port_diff.auto_migrated_ports.clone()));
    }

    println!("\n============================================================");
    println!(" [Configuration Migration: {} (v{} -> v{})]", preview.instance_id, preview.current_version, preview.target_version);
    if preview.is_downgrade {
        println!(" Mode: Downgrade (historical snapshot available: {})", if preview.has_history { "yes" } else { "no" });
    } else {
        println!(" Mode: Upgrade");
    }
    println!(" Found {} configuration variable difference(s):", total_changes);
    println!("============================================================");

    for (idx, diff) in preview.variable_diffs.iter().enumerate() {
        println!("\n[{}/{}] Variable: \x1b[1m{}\x1b[0m", idx + 1, total_changes, diff.key);

        // If explicitly supplied on command line via --env KEY=VAL, honor it immediately
        if let Some(val) = explicit_vars.get(&diff.key) {
            println!("  Supplied via --env: {}", val);
            reconciled.insert(diff.key.clone(), val.clone());
            continue;
        }

        match diff.change_type {
            aether_common::system::VariableChangeType::New => {
                println!("  Status: \x1b[32mNEW\x1b[0m variable required by v{}", preview.target_version);
                if let Some(ref def) = diff.default_value {
                    if !def.is_empty() {
                        print!("  Default value: [{}]\n  Press Enter to accept default, or type new value: ", def);
                        let _ = std::io::stdout().flush();
                        let mut input = String::new();
                        let _ = std::io::stdin().read_line(&mut input);
                        let trimmed = input.trim();
                        if trimmed.is_empty() {
                            reconciled.insert(diff.key.clone(), def.clone());
                        } else {
                            reconciled.insert(diff.key.clone(), trimmed.to_string());
                        }
                    } else {
                        loop {
                            print!("  No default value (Required). Enter value: ");
                            let _ = std::io::stdout().flush();
                            let mut input = String::new();
                            let _ = std::io::stdin().read_line(&mut input);
                            let trimmed = input.trim();
                            if !trimmed.is_empty() {
                                reconciled.insert(diff.key.clone(), trimmed.to_string());
                                break;
                            }
                            if !diff.is_required {
                                reconciled.insert(diff.key.clone(), String::new());
                                break;
                            }
                            println!("  Error: This variable cannot be empty.");
                        }
                    }
                } else {
                    loop {
                        print!("  No default value. Enter value: ");
                        let _ = std::io::stdout().flush();
                        let mut input = String::new();
                        let _ = std::io::stdin().read_line(&mut input);
                        let trimmed = input.trim();
                        if !trimmed.is_empty() {
                            reconciled.insert(diff.key.clone(), trimmed.to_string());
                            break;
                        }
                        if !diff.is_required {
                            reconciled.insert(diff.key.clone(), String::new());
                            break;
                        }
                        println!("  Error: This variable cannot be empty.");
                    }
                }
            }
            aether_common::system::VariableChangeType::Modified => {
                let curr = diff.current_value.as_deref().unwrap_or("");
                let hist = diff.historical_value.as_deref().or(diff.default_value.as_deref()).unwrap_or("");
                println!("  Status: \x1b[33mMODIFIED\x1b[0m between current running pod and target version");
                println!("  Current active value : {}", curr);
                println!("  Historical / default : {}", hist);
                print!("  Keep current [C], restore target [T], or enter custom value [c/t/custom]? [C]: ");
                let _ = std::io::stdout().flush();
                let mut input = String::new();
                let _ = std::io::stdin().read_line(&mut input);
                let trimmed = input.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("c") {
                    reconciled.insert(diff.key.clone(), curr.to_string());
                } else if trimmed.eq_ignore_ascii_case("t") {
                    reconciled.insert(diff.key.clone(), hist.to_string());
                } else {
                    reconciled.insert(diff.key.clone(), trimmed.to_string());
                }
            }
            aether_common::system::VariableChangeType::Obsolete => {
                let curr = diff.current_value.as_deref().unwrap_or("");
                println!("  Status: \x1b[35mOBSOLETE\x1b[0m (present in running pod, but not defined in v{})", preview.target_version);
                println!("  Current value: {}", curr);
                print!("  Keep variable [K] or purge/remove [R]? [K]: ");
                let _ = std::io::stdout().flush();
                let mut input = String::new();
                let _ = std::io::stdin().read_line(&mut input);
                let trimmed = input.trim();
                if trimmed.eq_ignore_ascii_case("r") {
                    // Purged: do not insert into reconciled
                } else {
                    reconciled.insert(diff.key.clone(), curr.to_string());
                }
            }
        }
    }

    // Ports handling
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

fn main()
{
    let args: Vec<String> = std::env::args().collect();
    if handle_subcommands(&args) {
        return;
    }

    // Setup panic hook to restore terminal state
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = webergency_stack_core::tui::disable_raw_mode();
        let _ = webergency_stack_core::tui::execute!(
            std::io::stdout(),
            webergency_stack_core::tui::LeaveAlternateScreen,
            webergency_stack_core::tui::cursor::Show,
            webergency_stack_core::tui::DisableMouseCapture
        );
        default_hook(info);
    }));

    // Setup signal handlers to clean up terminal on exit signals (e.g. SIGHUP from SSH disconnect, SIGINT, SIGTERM)
    extern "C" fn cleanup_terminal_signal_handler( sig: std::ffi::c_int )
    {
        let _ = webergency_stack_core::tui::disable_raw_mode();
        let _ = webergency_stack_core::tui::execute!(
            std::io::stdout(),
            webergency_stack_core::tui::LeaveAlternateScreen,
            webergency_stack_core::tui::cursor::Show,
            webergency_stack_core::tui::DisableMouseCapture
        );
        std::process::exit( 128 + sig );
    }

    unsafe
    {
        unsafe extern "C" {
            fn signal( sig: std::ffi::c_int, handler: extern "C" fn( std::ffi::c_int ) ) -> usize;
        }
        signal( 1, cleanup_terminal_signal_handler );  // SIGHUP
        signal( 2, cleanup_terminal_signal_handler );  // SIGINT
        signal( 15, cleanup_terminal_signal_handler ); // SIGTERM
    }

    let mut manager = TerminalManager::new();
    
    if let Err( err ) = manager.init()
    {
        eprintln!( "Fatal error initializing CLI: {}", err );
        manager.cleanup_and_exit();
        std::process::exit( 1 );
    }

    let ( tx, rx ) = mpsc::channel();
    
    let task_rx = manager.take_task_rx();
    let tx_for_tasks = tx.clone();
    thread::spawn( move || {
        while let Ok( res ) = task_rx.recv() {
            if tx_for_tasks.send( AppEvent::Task( res )).is_err() {
                break;
            }
        }
    });

    let tx_for_terminal = tx.clone();
    thread::spawn( move || {
        loop {
            if event::poll( Duration::from_millis( 100 )).unwrap_or( false )
            {
                if let Ok( ev ) = event::read()
                {
                    if tx_for_terminal.send( AppEvent::Terminal( ev )).is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    let mut last_tick = Instant::now();
    let mut last_backend_poll = Instant::now();

    let _ = manager.update_data();
    manager.render();

    loop
    {
        let has_active = manager.has_active_activities();
        let tick_duration = if has_active {
            Duration::from_millis( 100 )
        } else {
            Duration::from_secs( 1 )
        };

        let timeout = tick_duration.checked_sub( last_tick.elapsed() ).unwrap_or( Duration::from_millis( 10 ));
        
        match rx.recv_timeout( timeout )
        {
            Ok( AppEvent::Terminal( event ) ) => {
                let should_exit = manager.handle_event( event );

                if should_exit
                {
                    break;
                }

                if has_active {
                    let _ = manager.update_data();
                    last_backend_poll = Instant::now();
                } else if !manager.is_context_menu_active() && last_backend_poll.elapsed() >= Duration::from_secs( 2 ) {
                    let _ = manager.update_data();
                    last_backend_poll = Instant::now();
                }
                manager.render();
            }
            Ok( AppEvent::Task( task_result ) ) => {
                manager.handle_task_result( task_result );
                manager.render();
            }
            Err( mpsc::RecvTimeoutError::Timeout ) => {
                if !manager.is_context_menu_active()
                {
                    if last_backend_poll.elapsed() >= Duration::from_secs( 2 ) {
                        let _ = manager.update_data();
                        last_backend_poll = Instant::now();
                    }
                    manager.render();
                }
                last_tick = Instant::now();
            }
            Err( mpsc::RecvTimeoutError::Disconnected ) => {
                break;
            }
        }
    }

    manager.cleanup_and_exit();
}

fn print_instances_table(instances: &[types::InstanceInfo]) {
    if instances.is_empty() {
        println!("No instances found.");
        return;
    }

    println!("{:<10} {:<16} {:<28} {:<10} {:<12} {:<16} {:<8} {:<10} {:<10} {}",
        "ID", "NAME", "PACKAGE", "VERSION", "STATUS", "HEALTH", "CPU", "RSS", "UPTIME", "PORTS / DOMAINS");
    println!("{}", "-".repeat(132));

    for inst in instances {
        let mut name = inst.name.as_deref().unwrap_or("-").to_string();
        if let Some(ref rep) = inst.replicas {
            if rep.count > 1 {
                name = format!("{} ({}x {})", name, rep.count, rep.mode);
            }
        }
        let pkg = inst.package.as_deref().unwrap_or("-");
        let status_color = match inst.status.as_str() {
            "RUNNING" => format!("\x1b[32m{:<12}\x1b[0m", inst.status),
            "STOPPED" => format!("\x1b[33m{:<12}\x1b[0m", inst.status),
            "STARTING" | "RESTARTING" | "UPDATING" => format!("\x1b[36m{:<12}\x1b[0m", inst.status),
            _ => format!("{:<12}", inst.status),
        };

        let health_str = inst.health_status.as_deref().unwrap_or("-");
        let health_color = match health_str.to_uppercase().as_str() {
            "HEALTHY" => format!("\x1b[32m{:<16}\x1b[0m", health_str),
            "UNHEALTHY" => format!("\x1b[31m{:<16}\x1b[0m", health_str),
            "STARTING" => format!("\x1b[36m{:<16}\x1b[0m", health_str),
            s if s.starts_with("DEGRADED") => format!("\x1b[33m{:<16}\x1b[0m", health_str),
            _ => format!("{:<16}", health_str),
        };

        let cpu = format!("{:.1}%", inst.cpu);
        let rss = if inst.rss == 0 {
            "-".to_string()
        } else if inst.rss >= 1024 * 1024 {
            format!("{:.1} GB", inst.rss as f64 / (1024.0 * 1024.0))
        } else if inst.rss >= 1024 {
            format!("{:.1} MB", inst.rss as f64 / 1024.0)
        } else {
            format!("{} KB", inst.rss)
        };

        let uptime_secs = if inst.status == "RUNNING" {
            inst.started_at.as_deref()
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
                let mut entries: Vec<String> = p.iter().map(|(k, v)| format!("{} -> {}", k, v)).collect();
                entries.sort();
                entries.join(", ")
            }
        } else {
            "-".to_string()
        };

        println!("{:<10} {:<16} {:<28} {:<10} {} {} {:<8} {:<10} {:<10} {}",
            inst.id,
            if name.len() > 15 { format!("{}...", &name[..12]) } else { name.to_string() },
            if pkg.len() > 27 { format!("{}...", &pkg[..24]) } else { pkg.to_string() },
            inst.version,
            status_color,
            health_color,
            cpu,
            rss,
            uptime,
            ports
        );
    }
}

fn print_instance_replicas(client: &client::DaemonClient, id_or_name: &str) {
    let instances = match client.list_instances() {
        Ok(insts) => insts,
        Err(e) => {
            eprintln!("Failed to fetch instances: {}", e);
            std::process::exit(1);
        }
    };

    let real_id = client.resolve_instance_id(id_or_name).unwrap_or_else(|_| id_or_name.to_string());
    let inst = match instances.iter().find(|i| i.id == real_id || i.name.as_deref() == Some(id_or_name)) {
        Some(i) => i,
        None => {
            eprintln!("Instance '{}' not found.", id_or_name);
            std::process::exit(1);
        }
    };

    let inst_name = inst.name.as_deref().unwrap_or(&inst.id);
    let replicas_cfg = match inst.replicas {
        Some(ref r) => r,
        None => {
            println!("Instance '{}' ({}) has no replicas configured (running as single instance).", inst_name, inst.id);
            return;
        }
    };

    println!("\x1b[1mInstance Replicas:\x1b[0m {} ({})", inst_name, inst.id);
    println!("  Mode:         \x1b[36m{}\x1b[0m", replicas_cfg.mode);
    println!("  Count:        \x1b[36m{}\x1b[0m", replicas_cfg.count);
    println!("  Port Step:    \x1b[36m{}\x1b[0m", replicas_cfg.port_step);
    if let Some(ref hash) = replicas_cfg.hash {
        println!("  Hash Routing: \x1b[36m{}\x1b[0m", hash);
    }
    if !inst.domains.is_empty() {
        println!("  Domains:      \x1b[36m{}\x1b[0m", inst.domains.join(", "));
    }
    println!();

    let details = match inst.replica_details {
        Some(ref d) if !d.is_empty() => d,
        _ => {
            println!("No replica details available.");
            return;
        }
    };

    println!("{:<6} {:<8} {:<24} {:<28} {:<14} {:<14} {:<8} {:<10} {}",
        "INDEX", "SLOT", "ENDPOINT", "CONTAINER", "STATUS", "HEALTH", "CPU", "RSS", "PID");
    println!("{}", "-".repeat(126));

    for rep in details {
        let slot_str = rep.slot.map(|s| format!("#{}", s)).unwrap_or_else(|| "-".to_string());
        let endpoint = format!("{}:{}", rep.ip, rep.port);
        let status_color = match rep.status.as_str() {
            "RUNNING" => format!("\x1b[32m● {:<12}\x1b[0m", rep.status),
            "STOPPED" => format!("\x1b[31m■ {:<12}\x1b[0m", rep.status),
            "STARTING" => format!("\x1b[36m▲ {:<12}\x1b[0m", rep.status),
            _ => format!("{:<14}", rep.status),
        };

        let health_str = rep.health_status.as_deref().unwrap_or("-");
        let health_color = match health_str.to_uppercase().as_str() {
            "HEALTHY" => format!("\x1b[32m● {:<12}\x1b[0m", health_str),
            "UNHEALTHY" => format!("\x1b[31m■ {:<12}\x1b[0m", health_str),
            "STARTING" => format!("\x1b[36m▲ {:<12}\x1b[0m", health_str),
            _ => format!("{:<14}", health_str),
        };

        let cpu = format!("{:.1}%", rep.cpu);
        let rss = if rep.rss == 0 {
            "-".to_string()
        } else if rep.rss >= 1024 * 1024 {
            format!("{:.1} GB", rep.rss as f64 / (1024.0 * 1024.0))
        } else if rep.rss >= 1024 {
            format!("{:.1} MB", rep.rss as f64 / 1024.0)
        } else {
            format!("{} KB", rep.rss)
        };

        let pid_str = rep.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".to_string());

        println!("{:<6} {:<8} {:<24} {:<28} {} {} {:<8} {:<10} {}",
            rep.index,
            slot_str,
            endpoint,
            if rep.container_name.len() > 27 { format!("{}...", &rep.container_name[..24]) } else { rep.container_name.clone() },
            status_color,
            health_color,
            cpu,
            rss,
            pid_str
        );
    }
}

fn print_instance_allowlist(id: &str, info: &client::AllowlistInfo) {
    println!("\x1b[1mInstance Allowlist (Egress):\x1b[0m \x1b[36m{}\x1b[0m\n", id);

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

fn run_list_backups_cli( args: &[String] ) -> !
{
    let mut custom_token = None;
    let mut i = 2;
    while i < args.len()
    {
        if ( args[i] == "--token" || args[i] == "-t" ) && i + 1 < args.len()
        {
            custom_token = Some( args[i + 1].clone() );
            i += 2;
        }
        else
        {
            i += 1;
        }
    }
    let client = client::DaemonClient::with_token( custom_token );
    match client.list_backups()
    {
        Ok( backups ) =>
        {
            print_backups_table( &backups );
            std::process::exit( 0 );
        }
        Err( e ) =>
        {
            eprintln!( "Failed to list backups: {}", e );
            std::process::exit( 1 );
        }
    }
}

fn print_backups_table( backups: &[aether_common::system::BackupArchiveInfo] )
{
    if backups.is_empty()
    {
        println!( "No managed backups found in /var/lib/aether/backups/." );
        return;
    }

    println!(
        "{:<36} {:<16} {:<24} {:<12} {:<12} {}",
        "FILENAME", "INSTANCE", "CREATED AT", "SIZE", "SECRETS", "PATH"
    );
    println!( "{}", "-".repeat( 128 ) );

    for b in backups
    {
        let inst = b.instance_id.as_deref().unwrap_or( "-" );
        let created = b.created_at.as_deref().unwrap_or( "-" );
        let size = format_bytes( b.size_bytes );
        let secrets = if b.has_portable_secrets { "Encrypted" } else { "Omitted" };
        println!(
            "{:<36} {:<16} {:<24} {:<12} {:<12} {}",
            b.filename, inst, created, size, secrets, b.path
        );
    }
}



