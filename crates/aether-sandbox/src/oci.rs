use aether_common::system;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[allow(clippy::too_many_arguments)]
pub fn get_podman_args(
    sandbox_id: u32,
    image: &str,
    command: &[String],
    volumes: &[String],
    instance_id: &str,
    package: &str,
    version: &str,
    limits: Option<&system::PodLimits>,
    env_file: Option<&Path>,
    extra_env: Option<&[(&str, String)]>,
    container_name_override: Option<&str>,
    workdir: Option<&str>,
    isolation: system::TaskIsolation,
) -> Vec<String> {
    let container_name = container_name_override
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("aether-{}", instance_id));

    let (gw_ip, _) = system::get_sandbox_ips(sandbox_id);

    let mut args = vec!["run".to_string()];
    if let Some(rt) = isolation.oci_runtime_flag() {
        args.push(format!("--runtime={}", rt));
    }
    args.extend([
        "--rm".to_string(),
        "--init".to_string(),
        "--pids-limit=1024".to_string(),
        "--security-opt=no-new-privileges".to_string(),
        "--cap-drop=ALL".to_string(),
        "--cap-add=NET_BIND_SERVICE".to_string(),
        "--cap-add=CHOWN".to_string(),
        "--cap-add=SETUID".to_string(),
        "--cap-add=SETGID".to_string(),
        "--cap-add=KILL".to_string(),
        "--entrypoint".to_string(),
        "".to_string(),
        "--name".to_string(),
        container_name,
        format!("--network=ns:/var/run/netns/aether_ns_{}", instance_id),
        format!("--dns={}", gw_ip),
    ]);

    if let Some(env_p) = env_file {
        args.push(format!("--env-file={}", env_p.to_string_lossy()));
    }

    if let Some(extras) = extra_env {
        for (k, v) in extras {
            args.push("-e".to_string());
            args.push(format!("{}={}", k, v));
        }
    }

    if !package.is_empty() {
        args.push("-e".to_string());
        args.push(format!("npm_package_name={}", package));
    }
    if !version.is_empty() {
        args.push("-e".to_string());
        args.push(format!("npm_package_version={}", version));
    }

    let daemon_config = system::load_daemon_config();
    let cpu_limit = limits.and_then(|l| l.cpu).or(daemon_config.cpu_limit);
    let memory_limit = limits
        .and_then(|l| l.memory.clone())
        .or(daemon_config.memory_limit);
    args.extend(system::runtime_limit_args(
        cpu_limit,
        memory_limit.as_deref(),
    ));

    for vol in volumes {
        args.push("-v".to_string());
        args.push(vol.to_string());
    }

    if let Some(wd) = workdir
        && !wd.trim().is_empty()
    {
        args.push("-w".to_string());
        args.push(wd.trim().to_string());
    }

    args.push(image.to_string());
    args.extend(command.iter().cloned());
    args
}

pub fn run_cmd_args(program: &str, args: &[&str], is_dry_run: bool) -> String {
    let display_cmd = format!("{} {}", program, args.join(" "));
    if is_dry_run {
        println!("[DRY RUN] Would execute: {}", display_cmd);
        String::new()
    } else {
        println!("Executing: {}", display_cmd);

        let output = Command::new(program).args(args).output();

        match output {
            Ok(out) => {
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr).to_string();
                    eprintln!("Error executing command \"{}\": {}", display_cmd, err);
                }
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }
            Err(err) => {
                eprintln!("Failed to run command \"{}\": {}", display_cmd, err);
                String::new()
            }
        }
    }
}

pub fn parse_yaml(content: &str) -> Option<webergency_stack_core::codec::ConfigValue> {
    webergency_stack_core::codec::parse_yaml(content).ok()
}

pub fn get_current_timestamp() -> String {
    webergency_stack_core::rt::time::UtcDateTime::now().format("%Y-%m-%d %H:%M:%S")
}

pub fn write_log_marker(log_path: &Path, event: &str) {
    use std::io::Write;
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let timestamp = get_current_timestamp();
        let border = "-".repeat(80);
        let _ = writeln!(file, "{}", border);
        let _ = writeln!(file, "[{}] {}", timestamp, event);
        let _ = writeln!(file, "{}", border);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn write_egress_event(
    log_path: &Path,
    event_type: &str,
    status: &str,
    target_key: &str,
    target_val: &str,
    extra_key: &str,
    extra_val: &str,
    client: &str,
) {
    use std::io::Write;
    let ts = get_current_timestamp();
    let status_padded = if status == "ALLOWED" {
        "ALLOWED"
    } else {
        "BLOCKED"
    };
    let line = if extra_key.is_empty() {
        format!(
            "[{}] [{}] {:7} {}=\"{}\" client=\"{}\"\n",
            ts, event_type, status_padded, target_key, target_val, client
        )
    } else {
        format!(
            "[{}] [{}] {:7} {}=\"{}\" {}=\"{}\" client=\"{}\"\n",
            ts, event_type, status_padded, target_key, target_val, extra_key, extra_val, client
        )
    };

    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

pub fn spawn_log_forwarders(
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    log_path: PathBuf,
    prefix: Option<String>,
) {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::{Arc, Mutex};

    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path);

    let file_mutex = match file {
        Ok(f) => Arc::new(Mutex::new(f)),
        Err(e) => {
            eprintln!("Failed to open {:?} for log forwarding: {}", log_path, e);
            return;
        }
    };

    if let Some(out) = stdout {
        let file_clone = Arc::clone(&file_mutex);
        let pfx_clone = prefix.clone();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(out);
            let mut buf = Vec::new();
            while let Ok(n) = reader.read_until(b'\n', &mut buf) {
                if n == 0 {
                    break;
                }
                let mut len = buf.len();
                if len > 0 && buf[len - 1] == b'\n' {
                    len -= 1;
                }
                if len > 0 && buf[len - 1] == b'\r' {
                    len -= 1;
                }
                let line_str = String::from_utf8_lossy(&buf[..len]);
                let ts = get_current_timestamp();
                if let Ok(mut f) = file_clone.lock() {
                    if let Some(ref pfx) = pfx_clone {
                        let _ = writeln!(f, "[{}] [{}] {}", ts, pfx, line_str);
                    } else {
                        let _ = writeln!(f, "[{}] {}", ts, line_str);
                    }
                    let _ = f.flush();
                }
                buf.clear();
            }
        });
    }

    if let Some(err) = stderr {
        let file_clone = Arc::clone(&file_mutex);
        let pfx_clone = prefix;
        std::thread::spawn(move || {
            let mut reader = BufReader::new(err);
            let mut buf = Vec::new();
            while let Ok(n) = reader.read_until(b'\n', &mut buf) {
                if n == 0 {
                    break;
                }
                let mut len = buf.len();
                if len > 0 && buf[len - 1] == b'\n' {
                    len -= 1;
                }
                if len > 0 && buf[len - 1] == b'\r' {
                    len -= 1;
                }
                let line_str = String::from_utf8_lossy(&buf[..len]);
                let ts = get_current_timestamp();
                if let Ok(mut f) = file_clone.lock() {
                    if let Some(ref pfx) = pfx_clone {
                        let _ = writeln!(f, "[{}] [{}] [stderr] {}", ts, pfx, line_str);
                    } else {
                        let _ = writeln!(f, "[{}] [stderr] {}", ts, line_str);
                    }
                    let _ = f.flush();
                }
                buf.clear();
            }
        });
    }
}
