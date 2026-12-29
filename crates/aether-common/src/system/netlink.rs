use crate::system::utils::{get_sandbox_ips, get_veth_names};
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

pub fn get_netns_name(instance_id: &str) -> String {
    format!("aether_ns_{}", instance_id)
}

/// Generates the Netlink batch configuration commands executed in the host network namespace.
pub fn generate_host_batch(instance_id: &str, sandbox_id: u32) -> String {
    let ns = get_netns_name(instance_id);
    let (veth_host, veth_sandbox) = get_veth_names(instance_id, sandbox_id);
    let (gw_ip, _) = get_sandbox_ips(sandbox_id);

    format!(
        "netns add {ns}
link add {veth_host} type veth peer name {veth_sandbox}
link set {veth_sandbox} netns {ns}
addr add {gw_ip}/24 dev {veth_host}
link set {veth_host} up
"
    )
}

/// Generates the Netlink batch configuration commands executed inside the sandbox network namespace.
pub fn generate_netns_batch(sandbox_id: u32, veth_sandbox: &str) -> String {
    let (gw_ip, client_ip) = get_sandbox_ips(sandbox_id);

    format!(
        "addr add {client_ip}/24 dev {veth_sandbox}
link set {veth_sandbox} up
link set lo up
route add default via {gw_ip}
"
    )
}

/// Generates the Netlink batch teardown commands executed in the host network namespace.
pub fn generate_teardown_batch(instance_id: &str, sandbox_id: u32) -> String {
    let ns = get_netns_name(instance_id);
    let (veth_host, _) = get_veth_names(instance_id, sandbox_id);

    format!(
        "netns delete {ns}
link delete {veth_host}
"
    )
}

#[cfg(any(target_os = "linux", test))]
fn needs_ip_forward_enable(raw: &str) -> bool {
    raw.trim() == "0"
}

#[cfg(target_os = "linux")]
fn ensure_ip_forward_enabled() {
    const IP_FORWARD_PATH: &str = "/proc/sys/net/ipv4/ip_forward";
    match std::fs::read_to_string(IP_FORWARD_PATH) {
        Ok(raw) => {
            if needs_ip_forward_enable(&raw)
                && let Err(e) = std::fs::write(IP_FORWARD_PATH, "1\n")
            {
                eprintln!(
                    "Warning: {} is 0 and could not be set to 1 ({}). Sandbox egress may be blocked; run 'sysctl -w net.ipv4.ip_forward=1'.",
                    IP_FORWARD_PATH, e
                );
            }
        }
        Err(e) => {
            eprintln!(
                "Warning: Failed to read {}: {} (ensure net.ipv4.ip_forward=1 for sandbox egress)",
                IP_FORWARD_PATH, e
            );
        }
    }
}

/// Sets up the virtual network namespace and veth pair for an Aether pod
/// using batched Netlink operations, finishing in under 25ms without subshell forks.
pub fn setup_sandbox_network(instance_id: &str, sandbox_id: u32) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (instance_id, sandbox_id);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        ensure_ip_forward_enabled();
        let ns = get_netns_name(instance_id);
        let (_veth_host, veth_sandbox) = get_veth_names(instance_id, sandbox_id);

        let _ = std::fs::create_dir_all("/var/run/netns");

        // 1. Host side batch execution
        let host_script = generate_host_batch(instance_id, sandbox_id);
        let mut host_child = Command::new("ip")
            .args(["-batch", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn host ip batch process: {}", e))?;

        if let Some(mut stdin) = host_child.stdin.take() {
            stdin
                .write_all(host_script.as_bytes())
                .map_err(|e| format!("Failed to write host netlink batch: {}", e))?;
        }

        let host_output = host_child
            .wait_with_output()
            .map_err(|e| format!("Failed to wait on host ip batch: {}", e))?;

        if !host_output.status.success() {
            let stderr = String::from_utf8_lossy(&host_output.stderr);
            return Err(format!("Host network setup failed: {}", stderr.trim()));
        }

        // 2. Sandbox netns batch execution
        let netns_script = generate_netns_batch(sandbox_id, &veth_sandbox);
        let mut ns_child = Command::new("ip")
            .args(["-n", &ns, "-batch", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn netns ip batch process: {}", e))?;

        if let Some(mut stdin) = ns_child.stdin.take() {
            stdin
                .write_all(netns_script.as_bytes())
                .map_err(|e| format!("Failed to write netns netlink batch: {}", e))?;
        }

        let ns_output = ns_child
            .wait_with_output()
            .map_err(|e| format!("Failed to wait on netns ip batch: {}", e))?;

        if !ns_output.status.success() {
            let stderr = String::from_utf8_lossy(&ns_output.stderr);
            // Clean up created namespace and links on failure
            let _ = teardown_sandbox_network(instance_id, sandbox_id);
            return Err(format!(
                "Sandbox namespace network setup failed: {}",
                stderr.trim()
            ));
        }

        Ok(())
    }
}

/// Atomically removes the network namespace `aether_ns_{instance_id}` and host veth interface
/// in a single `ip -force -batch -` Netlink transaction.
pub fn teardown_sandbox_network(instance_id: &str, sandbox_id: u32) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (instance_id, sandbox_id);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let batch_script = generate_teardown_batch(instance_id, sandbox_id);
        let mut child = Command::new("ip")
            .args(["-force", "-batch", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn ip teardown batch process: {}", e))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(batch_script.as_bytes());
        }

        if let Ok(output) = child.wait_with_output() {
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stderr.contains("No such file or directory")
                    && !stderr.contains("does not exist")
                    && !stderr.contains("Cannot find device")
                {
                    eprintln!("Warning: netns teardown {}: {}", instance_id, stderr.trim());
                }
            }
        }

        Ok(())
    }
}

/// Checks if a network namespace `aether_ns_{instance_id}` exists.
pub fn check_netns_exists(instance_id: &str) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = instance_id;
        false
    }

    #[cfg(target_os = "linux")]
    {
        let ns_path = format!("/var/run/netns/{}", get_netns_name(instance_id));
        std::path::Path::new(&ns_path).exists()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_netns_name() {
        assert_eq!(get_netns_name("webapp"), "aether_ns_webapp");
        assert_eq!(get_netns_name("worker_next"), "aether_ns_worker_next");
    }

    #[test]
    fn test_generate_host_batch() {
        let batch = generate_host_batch("testapp", 1);
        assert!(batch.contains("netns add aether_ns_testapp"));
        assert!(batch.contains("link add veth_h1_testapp type veth peer name veth_s1_testapp"));
        assert!(batch.contains("link set veth_s1_testapp netns aether_ns_testapp"));
        assert!(batch.contains("addr add 10.200.1.1/24 dev veth_h1_testapp"));
        assert!(batch.contains("link set veth_h1_testapp up"));
    }

    #[test]
    fn test_generate_netns_batch() {
        let batch = generate_netns_batch(1, "veth_s1_testapp");
        assert!(batch.contains("addr add 10.200.1.2/24 dev veth_s1_testapp"));
        assert!(batch.contains("link set veth_s1_testapp up"));
        assert!(batch.contains("link set lo up"));
        assert!(batch.contains("route add default via 10.200.1.1"));
    }

    #[test]
    fn test_generate_teardown_batch() {
        let batch = generate_teardown_batch("testapp", 1);
        assert_eq!(
            batch,
            "netns delete aether_ns_testapp\nlink delete veth_h1_testapp\n"
        );
    }

    #[test]
    fn test_generate_tc_bandwidth_commands() {
        assert!(generate_tc_bandwidth_commands("app", 1, None, None).is_empty());

        let egress_only = generate_tc_bandwidth_commands("app", 1, Some(10_000), None);
        assert_eq!(egress_only.len(), 1);
        assert_eq!(egress_only[0].0.as_deref(), Some("aether_ns_app"));
        assert!(egress_only[0].1.contains(&"veth_s1_app".to_string()));
        assert!(egress_only[0].1.contains(&"10000kbit".to_string()));

        let both = generate_tc_bandwidth_commands("app", 1, Some(5_000), Some(20_000));
        assert_eq!(both.len(), 2);
        assert_eq!(both[1].0, None);
        assert!(both[1].1.contains(&"veth_h1_app".to_string()));
        assert!(both[1].1.contains(&"20000kbit".to_string()));
    }

    #[test]
    fn test_needs_ip_forward_enable() {
        assert!(needs_ip_forward_enable("0"));
        assert!(needs_ip_forward_enable("0\n"));
        assert!(needs_ip_forward_enable(" 0 \r\n"));
        assert!(!needs_ip_forward_enable("1"));
        assert!(!needs_ip_forward_enable("1\n"));
        assert!(!needs_ip_forward_enable(""));
    }
}

/// Builds kernel `tc` Token Bucket Filter (TBF) commands to throttle sandbox network egress/ingress.
/// Each tuple is `(optional_netns_name, tc_argv)`.
pub fn generate_tc_bandwidth_commands(
    instance_id: &str,
    sandbox_id: u32,
    egress_kbps: Option<u32>,
    ingress_kbps: Option<u32>,
) -> Vec<(Option<String>, Vec<String>)> {
    let ns = get_netns_name(instance_id);
    let (veth_host, veth_sandbox) = get_veth_names(instance_id, sandbox_id);
    let mut cmds = Vec::new();

    if let Some(rate) = egress_kbps.filter(|&r| r > 0) {
        cmds.push((
            Some(ns),
            vec![
                "qdisc".to_string(),
                "replace".to_string(),
                "dev".to_string(),
                veth_sandbox,
                "root".to_string(),
                "tbf".to_string(),
                "rate".to_string(),
                format!("{}kbit", rate),
                "burst".to_string(),
                "64kbit".to_string(),
                "latency".to_string(),
                "50ms".to_string(),
            ],
        ));
    }

    if let Some(rate) = ingress_kbps.filter(|&r| r > 0) {
        cmds.push((
            None,
            vec![
                "qdisc".to_string(),
                "replace".to_string(),
                "dev".to_string(),
                veth_host,
                "root".to_string(),
                "tbf".to_string(),
                "rate".to_string(),
                format!("{}kbit", rate),
                "burst".to_string(),
                "64kbit".to_string(),
                "latency".to_string(),
                "50ms".to_string(),
            ],
        ));
    }

    cmds
}

pub fn apply_sandbox_bandwidth_limits(
    instance_id: &str,
    sandbox_id: u32,
    egress_kbps: Option<u32>,
    ingress_kbps: Option<u32>,
) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (instance_id, sandbox_id, egress_kbps, ingress_kbps);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let cmds = generate_tc_bandwidth_commands(instance_id, sandbox_id, egress_kbps, ingress_kbps);
        for (ns_opt, tc_args) in cmds {
            let output = if let Some(ns) = ns_opt {
                Command::new("ip")
                    .args(["netns", "exec", &ns, "tc"])
                    .args(&tc_args)
                    .output()
            } else {
                Command::new("tc").args(&tc_args).output()
            }
            .map_err(|e| format!("Failed to invoke tc for bandwidth limit: {}", e))?;

            if !output.status.success() {
                return Err(format!(
                    "tc bandwidth limit failed for '{}': {}",
                    instance_id,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        }
        Ok(())
    }
}
