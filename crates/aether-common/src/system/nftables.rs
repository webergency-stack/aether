use crate::system::config::VpnSandboxConfig;
use crate::system::utils::{get_sandbox_ips, get_veth_names};
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

pub fn get_nft_table_name(instance_id: &str) -> String {
    format!("aether_pod_{}", instance_id)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PortRange {
    Single(u16),
    Range(u16, u16),
}

impl PortRange {
    pub fn to_nft_string(&self) -> String {
        match self {
            PortRange::Single(p) => p.to_string(),
            PortRange::Range(start, end) => format!("{}-{}", start, end),
        }
    }
}

/// Formats an IP/CIDR and a port range into an nftables concatenated element: "<ip> . <port_or_range>".
pub fn format_nft_port_element(ip_or_cidr: &str, port_range: &PortRange) -> String {
    format!("{} . {}", ip_or_cidr, port_range.to_nft_string())
}

/// Formats an IP/CIDR and a port range into a cache key that is unambiguous for both IPv4 and IPv6:
/// - IPv4: `1.2.3.4:443`
/// - IPv6: `[2001:db8::1]:443`
pub fn format_ip_port_cache_key(ip_or_cidr: &str, port_range: &PortRange) -> String {
    if is_ipv6_or_cidr(ip_or_cidr) {
        format!("[{}]:{}", ip_or_cidr, port_range.to_nft_string())
    } else {
        format!("{}:{}", ip_or_cidr, port_range.to_nft_string())
    }
}

/// Parses a comma-separated list of ports and port ranges (e.g. "80,443,8000-8080").
pub fn parse_port_specs(s: &str) -> Option<Vec<PortRange>> {
    let mut specs = Vec::new();

    for part in s.split(',') {
        let p = part.trim();
        if (p.is_empty()) {
            return None;
        }

        if let Some((start_str, end_str)) = p.split_once('-') {
            let start = start_str.trim().parse::<u16>().ok()?;
            let end = end_str.trim().parse::<u16>().ok()?;

            if (start == 0 || start > end) {
                return None;
            }

            if (start == end) {
                specs.push(PortRange::Single(start));
            } else {
                specs.push(PortRange::Range(start, end));
            }
        } else {
            let port = p.parse::<u16>().ok()?;
            if (port == 0) {
                return None;
            }

            specs.push(PortRange::Single(port));
        }
    }

    if (specs.is_empty()) {
        return None;
    }

    Some(specs)
}

/// Parses an allowlist entry into (target, Vec<PortRange>).
/// Handles domains, IPv4, CIDRs, bracketed IPv6, and optional ":80,443,8000-8080" suffixes.
pub fn parse_destination_target(entry: &str) -> Result<(String, Vec<PortRange>), String> {
    let trimmed = entry.trim();
    if (trimmed.is_empty()) {
        return Err("Allowlist entry cannot be empty".to_string());
    }

    // Bracketed IPv6: [2001:db8::1]:80,443 or [2001:db8::1]
    if (trimmed.starts_with('[')) {
        if let Some(close_idx) = trimmed.find(']') {
            let host = &trimmed[1..close_idx];
            let remainder = &trimmed[close_idx + 1..];

            if (remainder.is_empty()) {
                return Ok((host.to_string(), Vec::new()));
            }

            if let Some(ports_part) = remainder.strip_prefix(':') {
                if let Some(ports) = parse_port_specs(ports_part) {
                    return Ok((host.to_string(), ports));
                } else {
                    return Err(format!(
                        "Invalid port specification '{}' in '{}'",
                        ports_part, entry
                    ));
                }
            } else {
                return Err(format!(
                    "Invalid syntax after IPv6 closing bracket in '{}'",
                    entry
                ));
            }
        } else {
            return Err(format!("Unmatched '[' in '{}'", entry));
        }
    }

    // If the entire entry is a valid raw IP or CIDR (e.g. 1.2.3.4, 10.0.0.0/8, 2001:db8::1)
    if (is_ip_or_cidr(trimmed)) {
        return Ok((trimmed.to_string(), Vec::new()));
    }

    // Check if there is a colon separating target from ports
    if let Some((target, ports_part)) = trimmed.rsplit_once(':') {
        if (target.trim().is_empty()) {
            return Err(format!("Missing host or domain before ':' in '{}'", entry));
        }

        if let Some(ports) = parse_port_specs(ports_part) {
            return Ok((target.trim().to_string(), ports));
        } else {
            return Err(format!(
                "Invalid port specification '{}' in '{}'",
                ports_part, entry
            ));
        }
    }

    // Plain domain or target with no colon
    Ok((trimmed.to_string(), Vec::new()))
}

pub fn validate_network_interface(iface: &str) -> Result<(), String> {
    let trimmed = iface.trim();
    if trimmed.is_empty() || trimmed != iface || iface.len() > 15 {
        return Err(format!(
            "Invalid network interface name '{}': must be 1..=15 characters",
            iface
        ));
    }
    if iface.starts_with('-') || iface.starts_with('.') || iface.contains("..") {
        return Err(format!("Invalid network interface name '{}'", iface));
    }
    if !iface
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
    {
        return Err(format!(
            "Network interface '{}' contains invalid characters",
            iface
        ));
    }
    Ok(())
}

/// Generates a declarative, atomic nftables script for isolating an Aether pod.
///
/// Each pod receives a dedicated table `table inet aether_pod_{instance_id}`
/// containing O(1) interval sets (`allowed_ips`, `allowed_ports`, `allowed_ips_v6`, `allowed_ports_v6`),
/// prerouting DNS DNAT (UDP + TCP), postrouting MASQUERADE, and forward chain filtering.
///
/// The script begins with idempotent `table inet ...` + `flush table inet ...` commands so
/// `nft -f -` atomically creates or replaces the table in a single kernel transaction.
pub fn generate_nftables_rules(
    instance_id: &str,
    sandbox_id: u32,
    dns_port: u16,
    allowed_ips: &[String],
    vpn: Option<&VpnSandboxConfig>,
    allowed_domains: &[String],
) -> Result<String, String> {
    generate_atomic_nftables_transaction(
        instance_id,
        sandbox_id,
        dns_port,
        allowed_ips,
        vpn,
        allowed_domains,
    )
}

/// Generates an idempotent atomic `nft -f -` transaction that creates-or-flushes and replaces
/// `table inet aether_pod_{instance_id}` in a single kernel `nf_tables` commit.
pub fn generate_atomic_nftables_transaction(
    instance_id: &str,
    sandbox_id: u32,
    dns_port: u16,
    allowed_ips: &[String],
    vpn: Option<&VpnSandboxConfig>,
    allowed_domains: &[String],
) -> Result<String, String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    let table_name = get_nft_table_name(instance_id);
    let (gw_ip, client_ip) = get_sandbox_ips(sandbox_id);
    let (veth_host, _) = get_veth_names(instance_id, sandbox_id);

    let mut raw_ips = Vec::new();
    let mut port_elements = Vec::new();
    let mut raw_ips_v6 = Vec::new();
    let mut port_elements_v6 = Vec::new();

    for entry in allowed_ips {
        let trimmed = entry.trim();
        if (trimmed.is_empty()) {
            continue;
        }

        let (target, ports) = parse_destination_target(trimmed)?;
        if !is_ip_or_cidr(&target) {
            return Err(format!("Invalid IP or CIDR '{}' in allowed_ips", entry));
        }

        let is_v6 = is_ipv6_or_cidr(&target);
        if (ports.is_empty()) {
            if is_v6 {
                raw_ips_v6.push(target);
            } else {
                raw_ips.push(target);
            }
        } else {
            for p in &ports {
                if is_v6 {
                    port_elements_v6.push(format_nft_port_element(&target, p));
                } else {
                    port_elements.push(format_nft_port_element(&target, p));
                }
            }
        }
    }

    let elements_part = if raw_ips.is_empty() {
        String::new()
    } else {
        let formatted_ips = raw_ips.join(", ");
        format!("        elements = {{ {} }}\n", formatted_ips)
    };

    let port_elements_part = if port_elements.is_empty() {
        String::new()
    } else {
        let formatted_ports = port_elements.join(", ");
        format!("        elements = {{ {} }}\n", formatted_ports)
    };

    let elements_part_v6 = if raw_ips_v6.is_empty() {
        String::new()
    } else {
        let formatted_ips = raw_ips_v6.join(", ");
        format!("        elements = {{ {} }}\n", formatted_ips)
    };

    let port_elements_part_v6 = if port_elements_v6.is_empty() {
        String::new()
    } else {
        let formatted_ports = port_elements_v6.join(", ");
        format!("        elements = {{ {} }}\n", formatted_ports)
    };

    let mut vpn_postrouting = String::new();
    let mut vpn_forward = String::new();

    if let Some(vpn_cfg) = vpn {
        validate_network_interface(&vpn_cfg.interface)?;
        vpn_postrouting = format!(
            "        ip saddr {} oifname \"{}\" masquerade\n",
            client_ip, vpn_cfg.interface
        );

        if vpn_cfg.allowed_ips.is_empty() {
            vpn_forward = format!(
                "        iifname \"{}\" oifname \"{}\" accept\n",
                veth_host, vpn_cfg.interface
            );
        } else {
            for ip in &vpn_cfg.allowed_ips {
                let trimmed = ip.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (target, ports) = parse_destination_target(trimmed)?;
                if !is_ip_or_cidr(&target) {
                    return Err(format!(
                        "Invalid VPN allowed_ip '{}' for interface '{}'",
                        ip, vpn_cfg.interface
                    ));
                }
                let addr_family = if is_ipv6_or_cidr(&target) {
                    "ip6"
                } else {
                    "ip"
                };
                if (ports.is_empty()) {
                    vpn_forward.push_str(&format!(
                        "        iifname \"{}\" {} daddr {} oifname \"{}\" accept\n",
                        veth_host, addr_family, target, vpn_cfg.interface
                    ));
                } else {
                    for p in &ports {
                        vpn_forward.push_str( &format!(
                            "        iifname \"{}\" {} daddr {} tcp dport {} oifname \"{}\" accept\n",
                            veth_host, addr_family, target, p.to_nft_string(), vpn_cfg.interface
                        ));
                        vpn_forward.push_str( &format!(
                            "        iifname \"{}\" {} daddr {} udp dport {} oifname \"{}\" accept\n",
                            veth_host, addr_family, target, p.to_nft_string(), vpn_cfg.interface
                        ));
                    }
                }
            }
        }
    }

    let egress_action = if allowed_domains.iter().any(|d| d == "*") {
        format!(
            concat!(
                "        iifname \"{v}\" ip daddr 127.0.0.0/8 drop\n",
                "        iifname \"{v}\" ip daddr 10.0.0.0/8 drop\n",
                "        iifname \"{v}\" ip daddr 172.16.0.0/12 drop\n",
                "        iifname \"{v}\" ip daddr 192.168.0.0/16 drop\n",
                "        iifname \"{v}\" ip daddr 100.64.0.0/10 drop\n",
                "        iifname \"{v}\" ip daddr 169.254.0.0/16 drop\n",
                "        iifname \"{v}\" ip6 daddr ::1 drop\n",
                "        iifname \"{v}\" ip6 daddr fc00::/7 drop\n",
                "        iifname \"{v}\" ip6 daddr fe80::/10 drop\n",
                "        iifname \"{v}\" ip6 daddr ::ffff:0:0/96 drop\n",
                "        iifname \"{v}\" accept\n",
            ),
            v = veth_host
        )
    } else {
        format!(
            "        iifname \"{}\" ct state new log prefix \"aether-egress: BLOCK instance={} \"\n        iifname \"{}\" reject with icmpx type admin-prohibited\n",
            veth_host, instance_id, veth_host
        )
    };

    Ok(format!(
        r#"table inet {table_name}
flush table inet {table_name}
table inet {table_name} {{
    set allowed_ips {{
        type ipv4_addr
        flags interval
{elements_part}    }}

    set allowed_ports {{
        type ipv4_addr . inet_service
        flags interval
{port_elements_part}    }}

    set allowed_ips_v6 {{
        type ipv6_addr
        flags interval
{elements_part_v6}    }}

    set allowed_ports_v6 {{
        type ipv6_addr . inet_service
        flags interval
{port_elements_part_v6}    }}

    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname "{veth_host}" udp dport 53 dnat ip to {gw_ip}:{dns_port}
        iifname "{veth_host}" tcp dport 53 dnat ip to {gw_ip}:{dns_port}
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {client_ip} masquerade
{vpn_postrouting}    }}

    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "{veth_host}" ct state established,related accept
        iifname "{veth_host}" udp dport {dns_port} accept
        iifname "{veth_host}" tcp dport {dns_port} accept
        iifname "{veth_host}" udp dport 53 accept
        iifname "{veth_host}" tcp dport 53 accept
        iifname "{veth_host}" icmp type echo-request accept
        iifname "{veth_host}" drop
    }}

    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{veth_host}" ip daddr 169.254.0.0/16 drop
        iifname "{veth_host}" ip daddr 100.100.100.200 drop
        iifname "{veth_host}" ip6 daddr fd00:ec2::254 drop
        iifname "{veth_host}" ip6 daddr ::ffff:169.254.0.0/112 drop
        iifname "{veth_host}" ip daddr @allowed_ips ct state new log prefix "aether-egress: ALLOW instance={instance_id} "
        iifname "{veth_host}" ip daddr @allowed_ips accept
        iifname "{veth_host}" ip daddr . tcp dport @allowed_ports ct state new log prefix "aether-egress: ALLOW instance={instance_id} "
        iifname "{veth_host}" ip daddr . tcp dport @allowed_ports accept
        iifname "{veth_host}" ip daddr . udp dport @allowed_ports ct state new log prefix "aether-egress: ALLOW instance={instance_id} "
        iifname "{veth_host}" ip daddr . udp dport @allowed_ports accept
        iifname "{veth_host}" ip6 daddr @allowed_ips_v6 ct state new log prefix "aether-egress: ALLOW instance={instance_id} "
        iifname "{veth_host}" ip6 daddr @allowed_ips_v6 accept
        iifname "{veth_host}" ip6 daddr . tcp dport @allowed_ports_v6 ct state new log prefix "aether-egress: ALLOW instance={instance_id} "
        iifname "{veth_host}" ip6 daddr . tcp dport @allowed_ports_v6 accept
        iifname "{veth_host}" ip6 daddr . udp dport @allowed_ports_v6 ct state new log prefix "aether-egress: ALLOW instance={instance_id} "
        iifname "{veth_host}" ip6 daddr . udp dport @allowed_ports_v6 accept
{vpn_forward}{egress_action}        oifname "{veth_host}" ct state established,related accept
        oifname "{veth_host}" drop
    }}
}}
"#
    ))
}

/// Generates an idempotent atomic nftables script for host-level `veth_h*` firewall compatibility.
pub fn generate_host_compat_nft_rules() -> String {
    r#"table inet aether_host_compat
flush table inet aether_host_compat
table inet aether_host_compat {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "veth_h*" udp dport 53 accept
        iifname "veth_h*" tcp dport 53 accept
    }

    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        iifname "veth_h*" accept
        oifname "veth_h*" ct state established,related accept
    }
}
"#
    .to_string()
}

/// Applies an atomic nftables batch script via `nft -f -` over stdin in one kernel transaction.
pub fn apply_nft_batch_script(script: &str) -> Result<(), String> {
    if script.trim().is_empty() {
        return Ok(());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = script;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn nft process: {}", e))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("Failed to write nftables script to stdin: {}", e))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("Failed to wait on nft command: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "nftables transaction failed (status: {}): {}",
                output.status,
                stderr.trim()
            ));
        }

        Ok(())
    }
}

/// Applies an atomic nftables ruleset script via `nft -f -` through stdin.
pub fn apply_nftables_rules(script: &str) -> Result<(), String> {
    apply_nft_batch_script(script)?;
    ensure_host_firewall_rules();
    Ok(())
}

static HOST_FIREWALL_RULES_APPLIED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Ensures host-level firewall (nftables / iptables / UFW) compatibility rules for Aether veth interfaces.
///
/// Guarded by a process-wide `OnceLock<bool>` so host-level rules are applied at most once per
/// daemon/sandbox process lifetime, eliminating `/run/xtables.lock` contention during pod rollouts.
pub fn ensure_host_firewall_rules() {
    let _ = HOST_FIREWALL_RULES_APPLIED.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            let compat_script = generate_host_compat_nft_rules();
            let _ = apply_nft_batch_script(&compat_script);

            // 1. INPUT chain: accept UDP and TCP DNS queries arriving on host veth interfaces
            let check_dns = Command::new("iptables")
                .args([
                    "-C", "INPUT", "-i", "veth_h+", "-p", "udp", "--dport", "53", "-j", "ACCEPT",
                ])
                .output();
            if let Ok(out) = check_dns {
                if !out.status.success() {
                    let _ = Command::new("iptables")
                        .args([
                            "-I", "INPUT", "1", "-i", "veth_h+", "-p", "udp", "--dport", "53",
                            "-j", "ACCEPT",
                        ])
                        .status();
                }
            }

            let check_dns_tcp = Command::new("iptables")
                .args([
                    "-C", "INPUT", "-i", "veth_h+", "-p", "tcp", "--dport", "53", "-j", "ACCEPT",
                ])
                .output();
            if let Ok(out) = check_dns_tcp {
                if !out.status.success() {
                    let _ = Command::new("iptables")
                        .args([
                            "-I", "INPUT", "1", "-i", "veth_h+", "-p", "tcp", "--dport", "53",
                            "-j", "ACCEPT",
                        ])
                        .status();
                }
            }

            // 2. FORWARD chain: accept forwarded traffic from host veth interfaces
            let check_fwd_in = Command::new("iptables")
                .args(["-C", "FORWARD", "-i", "veth_h+", "-j", "ACCEPT"])
                .output();
            if let Ok(out) = check_fwd_in {
                if !out.status.success() {
                    let _ = Command::new("iptables")
                        .args(["-I", "FORWARD", "1", "-i", "veth_h+", "-j", "ACCEPT"])
                        .status();
                }
            }

            // 3. FORWARD chain: accept established/related return traffic to host veth interfaces
            let check_fwd_out = Command::new("iptables")
                .args([
                    "-C",
                    "FORWARD",
                    "-o",
                    "veth_h+",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ])
                .output();
            if let Ok(out) = check_fwd_out {
                if !out.status.success() {
                    let _ = Command::new("iptables")
                        .args([
                            "-I",
                            "FORWARD",
                            "2",
                            "-o",
                            "veth_h+",
                            "-m",
                            "conntrack",
                            "--ctstate",
                            "RELATED,ESTABLISHED",
                            "-j",
                            "ACCEPT",
                        ])
                        .status();
                }
            }
        }
        true
    });
}

/// Builds an atomic `nft -f -` batch script emitting `delete element` (for evicted entries) and
/// `add element` (for added IPv4/IPv6 IPs and port ranges), skipping any invalid entries.
pub fn build_nft_set_batch_script(
    instance_id: &str,
    added_ips: &[String],
    added_ports: &[(String, Vec<PortRange>)],
    evicted: &[String],
) -> String {
    if crate::system::utils::validate_safe_identifier(instance_id).is_err() {
        return String::new();
    }

    let table_name = get_nft_table_name(instance_id);
    let mut script = String::new();

    for ev in evicted {
        let Ok((target_ip, ports)) = parse_destination_target(ev) else {
            continue;
        };
        if !is_ip_or_cidr(&target_ip) {
            continue;
        }
        let is_v6 = is_ipv6_or_cidr(&target_ip);
        if ports.is_empty() {
            let set_name = if is_v6 {
                "allowed_ips_v6"
            } else {
                "allowed_ips"
            };
            script.push_str(&format!(
                "delete element inet {} {} {{ {} }}\n",
                table_name, set_name, target_ip
            ));
        } else {
            let set_name = if is_v6 {
                "allowed_ports_v6"
            } else {
                "allowed_ports"
            };
            for pr in ports {
                script.push_str(&format!(
                    "delete element inet {} {} {{ {} . {} }}\n",
                    table_name,
                    set_name,
                    target_ip,
                    pr.to_nft_string()
                ));
            }
        }
    }

    let mut valid_ips_v4 = Vec::new();
    let mut valid_ips_v6 = Vec::new();
    for ip in added_ips {
        let s = ip.as_str();
        if is_ip_or_cidr(s) {
            if is_ipv6_or_cidr(s) {
                valid_ips_v6.push(s);
            } else {
                valid_ips_v4.push(s);
            }
        }
    }

    if !valid_ips_v4.is_empty() {
        script.push_str(&format!(
            "add element inet {} allowed_ips {{ {} }}\n",
            table_name,
            valid_ips_v4.join(", ")
        ));
    }
    if !valid_ips_v6.is_empty() {
        script.push_str(&format!(
            "add element inet {} allowed_ips_v6 {{ {} }}\n",
            table_name,
            valid_ips_v6.join(", ")
        ));
    }

    let mut port_elements_v4 = Vec::new();
    let mut port_elements_v6 = Vec::new();
    for (ip, ports) in added_ports {
        if is_ip_or_cidr(ip) {
            let is_v6 = is_ipv6_or_cidr(ip);
            for pr in ports {
                let elem = format_nft_port_element(ip, pr);
                if is_v6 {
                    port_elements_v6.push(elem);
                } else {
                    port_elements_v4.push(elem);
                }
            }
        }
    }

    if !port_elements_v4.is_empty() {
        script.push_str(&format!(
            "add element inet {} allowed_ports {{ {} }}\n",
            table_name,
            port_elements_v4.join(", ")
        ));
    }
    if !port_elements_v6.is_empty() {
        script.push_str(&format!(
            "add element inet {} allowed_ports_v6 {{ {} }}\n",
            table_name,
            port_elements_v6.join(", ")
        ));
    }

    script
}

/// Validated version of [`build_nft_set_batch_script`] that returns `Err` if `instance_id` or any
/// IP/CIDR/port entry is malformed.
pub fn build_nft_set_batch(
    instance_id: &str,
    added_ips: &[String],
    added_ports: &[(String, Vec<PortRange>)],
    evicted: &[String],
) -> Result<String, String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;

    for ev in evicted {
        let trimmed = ev.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (target, _) = parse_destination_target(trimmed)?;
        if !is_ip_or_cidr(&target) {
            return Err(format!("Invalid evicted IP or CIDR '{}'", ev));
        }
    }

    for ip in added_ips {
        let trimmed = ip.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_ip_or_cidr(trimmed) {
            return Err(format!("Invalid added IP or CIDR '{}'", ip));
        }
    }

    for (ip, _) in added_ports {
        let trimmed = ip.trim();
        if !is_ip_or_cidr(trimmed) {
            return Err(format!("Invalid added port IP or CIDR '{}'", ip));
        }
    }

    Ok(build_nft_set_batch_script(
        instance_id,
        added_ips,
        added_ports,
        evicted,
    ))
}

/// Parses a slice of allowlist entries (`1.2.3.4`, `10.0.0.0/8:443,8000-8080`, `[2001:db8::1]:443`)
/// and applies them in a single atomic `nft -f -` transaction via [`apply_nft_batch_script`].
pub fn add_whitelisted_ips_batch(instance_id: &str, entries: &[String]) -> Result<String, String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;

    let mut added_ips = Vec::new();
    let mut added_ports = Vec::new();

    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (target, ports) = parse_destination_target(trimmed)?;
        if !is_ip_or_cidr(&target) {
            return Err(format!("Invalid IP or CIDR '{}'", entry));
        }

        if ports.is_empty() {
            added_ips.push(target);
        } else {
            added_ports.push((target, ports));
        }
    }

    let script = build_nft_set_batch(instance_id, &added_ips, &added_ports, &[])?;
    apply_nft_batch_script(&script)?;
    Ok(script)
}

/// Parses a slice of allowlist entries (`1.2.3.4`, `10.0.0.0/8:443,8000-8080`, `[2001:db8::1]:443`)
/// and deletes them in a single atomic `nft -f -` transaction via [`apply_nft_batch_script`].
pub fn delete_whitelisted_ips_batch(
    instance_id: &str,
    entries: &[String],
) -> Result<String, String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;

    let mut evicted = Vec::new();
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (target, _) = parse_destination_target(trimmed)?;
        if !is_ip_or_cidr(&target) {
            return Err(format!("Invalid IP or CIDR '{}'", entry));
        }
        evicted.push(trimmed.to_string());
    }

    let script = build_nft_set_batch(instance_id, &[], &[], &evicted)?;
    apply_nft_batch_script(&script)?;
    Ok(script)
}

/// Dynamically inserts an authorized IP address (with optional port specification) into the pod's nftables sets in O(1) time.
pub fn add_whitelisted_ip_to_nft_set(instance_id: &str, ip: &str) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    let (target, ports) = parse_destination_target(ip)?;
    if !is_ip_or_cidr(&target) {
        return Err(format!("Invalid IP or CIDR '{}'", ip));
    }

    if (ports.is_empty()) {
        add_raw_ip_to_nft_set(instance_id, &target)
    } else {
        add_whitelisted_ports_to_nft_set(instance_id, &target, &ports)
    }
}

/// Dynamically removes an authorized IP address or CIDR (with optional port specification) from the pod's nftables sets.
pub fn delete_whitelisted_ip_from_nft_set(instance_id: &str, ip: &str) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    let (target, ports) = parse_destination_target(ip)?;
    if !is_ip_or_cidr(&target) {
        return Err(format!("Invalid IP or CIDR '{}'", ip));
    }

    if (ports.is_empty()) {
        delete_raw_ip_from_nft_set(instance_id, &target)
    } else {
        delete_whitelisted_ports_from_nft_set(instance_id, &target, &ports)
    }
}

pub fn add_raw_ip_to_nft_set(instance_id: &str, ip: &str) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    if !is_ip_or_cidr(ip) {
        return Err(format!("Invalid IP or CIDR '{}'", ip));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (instance_id, ip);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let table_name = get_nft_table_name(instance_id);
        let set_name = if is_ipv6_or_cidr(ip) {
            "allowed_ips_v6"
        } else {
            "allowed_ips"
        };
        let output = Command::new("nft")
            .args([
                "add",
                "element",
                "inet",
                &table_name,
                set_name,
                &format!("{{ {} }}", ip),
            ])
            .output()
            .map_err(|e| format!("Failed to execute nft add element: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("File exists") || stderr.contains("already exists") {
                return Ok(());
            }

            return Err(format!(
                "Failed to add element {} to set {} {}: {}",
                ip,
                table_name,
                set_name,
                stderr.trim()
            ));
        }

        Ok(())
    }
}

pub fn delete_raw_ip_from_nft_set(instance_id: &str, ip: &str) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (instance_id, ip);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let table_name = get_nft_table_name(instance_id);
        let set_name = if is_ipv6_or_cidr(ip) {
            "allowed_ips_v6"
        } else {
            "allowed_ips"
        };
        let output = Command::new("nft")
            .args([
                "delete",
                "element",
                "inet",
                &table_name,
                set_name,
                &format!("{{ {} }}", ip),
            ])
            .output()
            .map_err(|e| format!("Failed to execute nft delete element: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
                return Ok(());
            }

            return Err(format!(
                "Failed to delete element {} from set {} {}: {}",
                ip,
                table_name,
                set_name,
                stderr.trim()
            ));
        }

        Ok(())
    }
}

pub fn add_whitelisted_ports_to_nft_set(
    instance_id: &str,
    ip: &str,
    ports: &[PortRange],
) -> Result<(), String> {
    if (ports.is_empty()) {
        return add_raw_ip_to_nft_set(instance_id, ip);
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (instance_id, ip, ports);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let table_name = get_nft_table_name(instance_id);
        let set_name = if is_ipv6_or_cidr(ip) {
            "allowed_ports_v6"
        } else {
            "allowed_ports"
        };
        let elements: Vec<String> = ports
            .iter()
            .map(|p| format_nft_port_element(ip, p))
            .collect();
        let formatted = elements.join(", ");

        let output = Command::new("nft")
            .args([
                "add",
                "element",
                "inet",
                &table_name,
                set_name,
                &format!("{{ {} }}", formatted),
            ])
            .output()
            .map_err(|e| format!("Failed to execute nft add element: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("File exists") || stderr.contains("already exists") {
                return Ok(());
            }

            return Err(format!(
                "Failed to add elements {} to set {} {}: {}",
                formatted,
                table_name,
                set_name,
                stderr.trim()
            ));
        }

        Ok(())
    }
}

pub fn delete_whitelisted_ports_from_nft_set(
    instance_id: &str,
    ip: &str,
    ports: &[PortRange],
) -> Result<(), String> {
    if (ports.is_empty()) {
        return delete_raw_ip_from_nft_set(instance_id, ip);
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (instance_id, ip, ports);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let table_name = get_nft_table_name(instance_id);
        let set_name = if is_ipv6_or_cidr(ip) {
            "allowed_ports_v6"
        } else {
            "allowed_ports"
        };
        let elements: Vec<String> = ports
            .iter()
            .map(|p| format_nft_port_element(ip, p))
            .collect();
        let formatted = elements.join(", ");

        let output = Command::new("nft")
            .args([
                "delete",
                "element",
                "inet",
                &table_name,
                set_name,
                &format!("{{ {} }}", formatted),
            ])
            .output()
            .map_err(|e| format!("Failed to execute nft delete element: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
                return Ok(());
            }

            return Err(format!(
                "Failed to delete elements {} from set {} {}: {}",
                formatted,
                table_name,
                set_name,
                stderr.trim()
            ));
        }

        Ok(())
    }
}

/// Determines whether an entry (with or without optional port spec) is an IP address or CIDR subnet.
/// E.g. "1.2.3.4", "10.0.0.0/8", "1.1.1.1:80,443", "10.0.0.0/8:5432,8000-8080".
pub fn is_ip_or_cidr_entry(entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Ok((target, _)) = parse_destination_target(trimmed) {
        is_ip_or_cidr(&target)
    } else {
        is_ip_or_cidr(trimmed)
    }
}

/// Determines whether an allowlist entry is an IP address or CIDR subnet (e.g. 1.2.3.4 or 10.0.0.0/8).
pub fn is_ip_or_cidr(entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Some((ip, cidr)) = trimmed.split_once('/') {
        if let Ok(mask) = cidr.parse::<u8>() {
            if let Ok(ip_addr) = ip.parse::<std::net::IpAddr>() {
                match ip_addr {
                    std::net::IpAddr::V4(_) => mask <= 32,
                    std::net::IpAddr::V6(_) => mask <= 128,
                }
            } else {
                false
            }
        } else {
            false
        }
    } else {
        trimmed.parse::<std::net::IpAddr>().is_ok()
    }
}

/// Determines whether a validated IP or CIDR string is an IPv6 address or IPv6 subnet.
pub fn is_ipv6_or_cidr(entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Some((ip, cidr)) = trimmed.split_once('/') {
        if let Ok(mask) = cidr.parse::<u8>()
            && let Ok(std::net::IpAddr::V6(_)) = ip.parse::<std::net::IpAddr>()
        {
            return mask <= 128;
        }
        false
    } else {
        matches!(
            trimmed.parse::<std::net::IpAddr>(),
            Ok(std::net::IpAddr::V6(_))
        )
    }
}

/// Atomically deletes the pod's dedicated `table inet aether_pod_{instance_id}`,
/// instantly purging all chains, rules, and sets in a single kernel transaction.
pub fn teardown_nftables_pod(instance_id: &str) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = instance_id;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let table_name = get_nft_table_name(instance_id);
        let output = Command::new("nft")
            .args(["delete", "table", "inet", &table_name])
            .output()
            .map_err(|e| format!("Failed to execute nft delete table: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
                return Ok(());
            }

            return Err(format!(
                "Failed to delete table {}: {}",
                table_name,
                stderr.trim()
            ));
        }

        Ok(())
    }
}

/// Checks if an nftables table `table inet aether_pod_{instance_id}` exists.
pub fn check_nft_table_exists(instance_id: &str) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = instance_id;
        false
    }

    #[cfg(target_os = "linux")]
    {
        let table_name = get_nft_table_name(instance_id);
        if let Ok(output) = Command::new("nft")
            .args(["list", "table", "inet", &table_name])
            .output()
        {
            return output.status.success();
        }
        false
    }
}

/// Lists all existing Aether nftables pod tables (`aether_pod_*`).
pub fn list_aether_nft_tables() -> Result<Vec<String>, String> {
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }

    #[cfg(target_os = "linux")]
    {
        let output = Command::new("nft")
            .args(["list", "tables", "inet"])
            .output()
            .map_err(|e| format!("Failed to list nftables tables: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Failed to query nftables tables: {}",
                stderr.trim()
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut tables = Vec::new();

        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("table inet aether_pod_") {
                if let Some(name) = trimmed.strip_prefix("table inet ") {
                    tables.push(name.trim().to_string());
                }
            }
        }

        Ok(tables)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelEgressEvent {
    pub instance_id: String,
    pub action: String, // "ALLOWED" or "BLOCKED"
    pub src_ip: String,
    pub src_port: Option<u16>,
    pub dst_ip: String,
    pub dst_port: Option<u16>,
    pub protocol: String,
}

impl KernelEgressEvent {
    pub fn to_egress_log_line(&self, timestamp: &str) -> String {
        let dst = if let Some(port) = self.dst_port {
            format!("{}:{}", self.dst_ip, port)
        } else {
            self.dst_ip.clone()
        };
        let client = if let Some(port) = self.src_port {
            format!("{}:{}", self.src_ip, port)
        } else {
            self.src_ip.clone()
        };

        let status_padded = if self.action == "ALLOWED" {
            "ALLOWED"
        } else {
            "BLOCKED"
        };
        if self.action == "ALLOWED" {
            format!(
                "[{}] [IP]  {:7} dst=\"{}\" proto=\"{}\" client=\"{}\"",
                timestamp, status_padded, dst, self.protocol, client
            )
        } else {
            format!(
                "[{}] [IP]  {:7} dst=\"{}\" proto=\"{}\" reason=\"firewall reject\" client=\"{}\"",
                timestamp, status_padded, dst, self.protocol, client
            )
        }
    }
}

pub fn parse_kernel_egress_log(line: &str) -> Option<KernelEgressEvent> {
    if !line.contains("aether-egress:") {
        return None;
    }

    let action = if line.contains("aether-egress: ALLOW") {
        "ALLOWED".to_string()
    } else if line.contains("aether-egress: BLOCK") {
        "BLOCKED".to_string()
    } else {
        return None;
    };

    let extract_field = |prefix: &str| -> Option<String> {
        let idx = line.find(prefix)?;
        let start = idx + prefix.len();
        let rem = &line[start..];
        let end = rem
            .find(|c: char| c.is_whitespace() || c == ';' || c == ',')
            .unwrap_or(rem.len());
        Some(rem[..end].trim().to_string())
    };

    let instance_id = extract_field("instance=")?.trim_matches('"').to_string();
    let src_ip = extract_field("SRC=").unwrap_or_default();
    let dst_ip = extract_field("DST=").unwrap_or_default();
    let protocol = extract_field("PROTO=").unwrap_or_else(|| "IP".to_string());
    let src_port = extract_field("SPT=").and_then(|p| p.parse::<u16>().ok());
    let dst_port = extract_field("DPT=").and_then(|p| p.parse::<u16>().ok());

    if instance_id.is_empty() || dst_ip.is_empty() {
        return None;
    }

    Some(KernelEgressEvent {
        instance_id,
        action,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        protocol,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nft_table_name() {
        assert_eq!(get_nft_table_name("myapp"), "aether_pod_myapp");
        assert_eq!(
            get_nft_table_name("api-worker_next"),
            "aether_pod_api-worker_next"
        );
    }

    #[test]
    fn test_generate_nftables_rules_standard() {
        let rules = generate_nftables_rules(
            "testpod",
            1,
            5301,
            &["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            None,
            &["api.example.com".to_string()],
        )
        .unwrap();

        assert!(rules.contains("table inet aether_pod_testpod {"));
        assert!(rules.contains("elements = { 1.1.1.1, 8.8.8.8 }"));
        assert!(
            rules.contains("iifname \"veth_h1_testpod\" udp dport 53 dnat ip to 10.200.1.1:5301")
        );
        assert!(
            rules.contains("iifname \"veth_h1_testpod\" tcp dport 53 dnat ip to 10.200.1.1:5301")
        );
        assert!(rules.contains("ip saddr 10.200.1.2 masquerade"));
        assert!(rules.contains("chain input {"));
        assert!(rules.contains("iifname \"veth_h1_testpod\" udp dport 5301 accept"));
        assert!(rules.contains("iifname \"veth_h1_testpod\" tcp dport 5301 accept"));
        assert!(rules.contains("iifname \"veth_h1_testpod\" udp dport 53 accept"));
        assert!(rules.contains("iifname \"veth_h1_testpod\" tcp dport 53 accept"));
        assert!(rules.contains("iifname \"veth_h1_testpod\" drop"));
        assert!(!rules.contains("iifname \"veth_h1_testpod\" ip daddr 10.200.1.1 accept"));
        assert!(rules.contains("iifname \"veth_h1_testpod\" ip daddr @allowed_ips accept"));
        assert!(
            rules.contains("iifname \"veth_h1_testpod\" reject with icmpx type admin-prohibited")
        );
        assert!(rules.contains("oifname \"veth_h1_testpod\" ct state established,related accept"));
        assert!(rules.contains("oifname \"veth_h1_testpod\" drop"));
    }

    #[test]
    fn test_generate_nftables_rules_wildcard() {
        let rules =
            generate_nftables_rules("testwild", 2, 5302, &[], None, &["*".to_string()]).unwrap();

        assert!(rules.contains("table inet aether_pod_testwild {"));
        assert!(!rules.contains("elements ="));
        assert!(rules.contains("chain input {"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" udp dport 5302 accept"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" tcp dport 5302 accept"));
        assert!(!rules.contains("10.200.0.0/11"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip daddr 127.0.0.0/8 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip daddr 10.0.0.0/8 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip daddr 172.16.0.0/12 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip daddr 192.168.0.0/16 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip daddr 100.64.0.0/10 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip daddr 169.254.0.0/16 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip6 daddr ::1 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip6 daddr fc00::/7 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip6 daddr fe80::/10 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" ip6 daddr ::ffff:0:0/96 drop"));
        assert!(rules.contains("iifname \"veth_h2_testwil\" accept"));
        assert!(!rules.contains("reject with icmpx"));
    }

    #[test]
    fn test_generate_nftables_rules_with_vpn() {
        let vpn_cfg = VpnSandboxConfig {
            interface: "wg0".to_string(),
            allowed_ips: vec!["10.0.0.0/8".to_string()],
        };

        let rules = generate_nftables_rules(
            "testvpn",
            3,
            5303,
            &[],
            Some(&vpn_cfg),
            &["internal.corp".to_string()],
        )
        .unwrap();

        assert!(rules.contains("ip saddr 10.200.3.2 oifname \"wg0\" masquerade"));
        assert!(
            rules
                .contains("iifname \"veth_h3_testvpn\" ip daddr 10.0.0.0/8 oifname \"wg0\" accept")
        );
    }

    #[test]
    fn test_generate_nftables_rules_rejects_injection() {
        // Malformed allowed_ips injection (Covers AE5)
        assert!(
            generate_nftables_rules(
                "testpod",
                1,
                5301,
                &["1.2.3.4; flush ruleset".to_string()],
                None,
                &[]
            )
            .is_err()
        );

        // Malformed VPN interface injection (Covers AE5)
        let bad_vpn = VpnSandboxConfig {
            interface: "wg0; !".to_string(),
            allowed_ips: vec!["10.0.0.0/8".to_string()],
        };
        assert!(generate_nftables_rules("testpod", 1, 5301, &[], Some(&bad_vpn), &[]).is_err());

        // Malformed VPN allowed_ips injection
        let bad_vpn_ip = VpnSandboxConfig {
            interface: "wg0".to_string(),
            allowed_ips: vec!["10.0.0.0/8; flush ruleset".to_string()],
        };
        assert!(generate_nftables_rules("testpod", 1, 5301, &[], Some(&bad_vpn_ip), &[]).is_err());
    }

    #[test]
    fn test_is_ip_or_cidr() {
        assert!(is_ip_or_cidr("123.232.22.21"));
        assert!(is_ip_or_cidr("1.1.1.1"));
        assert!(is_ip_or_cidr("10.0.0.0/8"));
        assert!(is_ip_or_cidr("192.168.1.0/24"));
        assert!(is_ip_or_cidr("172.16.0.1/32"));
        assert!(is_ip_or_cidr("2001:db8::1"));
        assert!(is_ip_or_cidr("2001:db8::/32"));

        assert!(!is_ip_or_cidr("google.com"));
        assert!(!is_ip_or_cidr("*.ramp.global"));
        assert!(!is_ip_or_cidr("*"));
        assert!(!is_ip_or_cidr("foo.bar.baz"));
        assert!(!is_ip_or_cidr("192.168.1.1/33"));
        assert!(!is_ip_or_cidr("256.1.1.1"));
        assert!(!is_ip_or_cidr(""));
    }

    #[test]
    fn test_parse_kernel_egress_log() {
        let allow_line = "6,1234,567890,-;aether-egress: ALLOW instance=sbkfkv IN=veth_h_sbkfkv OUT=eth0 SRC=10.200.1.2 DST=142.250.180.206 PROTO=TCP SPT=48212 DPT=443";
        let ev = parse_kernel_egress_log(allow_line).expect("Should parse allow line");
        assert_eq!(ev.instance_id, "sbkfkv");
        assert_eq!(ev.action, "ALLOWED");
        assert_eq!(ev.src_ip, "10.200.1.2");
        assert_eq!(ev.src_port, Some(48212));
        assert_eq!(ev.dst_ip, "142.250.180.206");
        assert_eq!(ev.dst_port, Some(443));
        assert_eq!(ev.protocol, "TCP");
        assert_eq!(
            ev.to_egress_log_line("2026-09-10 14:30:20"),
            "[2026-09-10 14:30:20] [IP]  ALLOWED dst=\"142.250.180.206:443\" proto=\"TCP\" client=\"10.200.1.2:48212\""
        );

        let block_line = "6,1235,567891,-;aether-egress: BLOCK instance=\"test-app\" IN=veth_h_test OUT=eth0 SRC=10.200.2.2 DST=1.1.1.1 PROTO=TCP SPT=50000 DPT=80";
        let ev_block = parse_kernel_egress_log(block_line).expect("Should parse block line");
        assert_eq!(ev_block.instance_id, "test-app");
        assert_eq!(ev_block.action, "BLOCKED");
        assert_eq!(ev_block.dst_ip, "1.1.1.1");
        assert_eq!(ev_block.dst_port, Some(80));
        assert_eq!(
            ev_block.to_egress_log_line("2026-09-10 14:31:00"),
            "[2026-09-10 14:31:00] [IP]  BLOCKED dst=\"1.1.1.1:80\" proto=\"TCP\" reason=\"firewall reject\" client=\"10.200.2.2:50000\""
        );

        assert!(parse_kernel_egress_log("random kernel message").is_none());
    }

    #[test]
    fn test_parse_port_specs() {
        assert_eq!(parse_port_specs("80"), Some(vec![PortRange::Single(80)]));

        assert_eq!(
            parse_port_specs("80,443"),
            Some(vec![PortRange::Single(80), PortRange::Single(443)])
        );

        assert_eq!(
            parse_port_specs("8000-8080"),
            Some(vec![PortRange::Range(8000, 8080)])
        );

        assert_eq!(
            parse_port_specs("80,443,8000-8080"),
            Some(vec![
                PortRange::Single(80),
                PortRange::Single(443),
                PortRange::Range(8000, 8080)
            ])
        );

        assert_eq!(
            parse_port_specs(" 80 , 443 , 8000 - 8080 "),
            Some(vec![
                PortRange::Single(80),
                PortRange::Single(443),
                PortRange::Range(8000, 8080)
            ])
        );

        // Single port range edge case
        assert_eq!(parse_port_specs("80-80"), Some(vec![PortRange::Single(80)]));

        // Invalid cases
        assert!(parse_port_specs("").is_none());
        assert!(parse_port_specs("0").is_none());
        assert!(parse_port_specs("70000").is_none());
        assert!(parse_port_specs("8080-8000").is_none());
        assert!(parse_port_specs("abc").is_none());
        assert!(parse_port_specs("80,,443").is_none());
    }

    #[test]
    fn test_parse_destination_target() {
        // Domain with ports & ranges
        let (dom, ports) = parse_destination_target("domain:80,443,8000-8080").unwrap();
        assert_eq!(dom, "domain");
        assert_eq!(
            ports,
            vec![
                PortRange::Single(80),
                PortRange::Single(443),
                PortRange::Range(8000, 8080)
            ]
        );

        // Wildcard domain with port
        let (dom, ports) = parse_destination_target("*.ramp.global:443").unwrap();
        assert_eq!(dom, "*.ramp.global");
        assert_eq!(ports, vec![PortRange::Single(443)]);

        // Plain domain
        let (dom, ports) = parse_destination_target("google.com").unwrap();
        assert_eq!(dom, "google.com");
        assert!(ports.is_empty());

        // IP with ports & ranges
        let (ip, ports) = parse_destination_target("1.1.1.1:80,443,8000-8080").unwrap();
        assert_eq!(ip, "1.1.1.1");
        assert_eq!(
            ports,
            vec![
                PortRange::Single(80),
                PortRange::Single(443),
                PortRange::Range(8000, 8080)
            ]
        );

        // CIDR with port
        let (cidr, ports) = parse_destination_target("10.0.0.0/8:5432").unwrap();
        assert_eq!(cidr, "10.0.0.0/8");
        assert_eq!(ports, vec![PortRange::Single(5432)]);

        // Plain IP
        let (ip, ports) = parse_destination_target("1.1.1.1").unwrap();
        assert_eq!(ip, "1.1.1.1");
        assert!(ports.is_empty());

        // Plain CIDR
        let (cidr, ports) = parse_destination_target("192.168.1.0/24").unwrap();
        assert_eq!(cidr, "192.168.1.0/24");
        assert!(ports.is_empty());

        // Bracketed IPv6
        let (ip6, ports) = parse_destination_target("[2001:db8::1]:80,443").unwrap();
        assert_eq!(ip6, "2001:db8::1");
        assert_eq!(ports, vec![PortRange::Single(80), PortRange::Single(443)]);

        // Plain IPv6
        let (ip6, ports) = parse_destination_target("2001:db8::1").unwrap();
        assert_eq!(ip6, "2001:db8::1");
        assert!(ports.is_empty());

        // Invalid inputs
        assert!(parse_destination_target("").is_err());
        assert!(parse_destination_target(":80").is_err());
        assert!(parse_destination_target("domain:invalid").is_err());
        assert!(parse_destination_target("1.1.1.1:70000").is_err());
    }

    #[test]
    fn test_is_ip_or_cidr_entry() {
        assert!(is_ip_or_cidr_entry("1.1.1.1"));
        assert!(is_ip_or_cidr_entry("1.1.1.1:80,443"));
        assert!(is_ip_or_cidr_entry("10.0.0.0/8:5432,8000-8080"));
        assert!(is_ip_or_cidr_entry("192.168.1.0/24"));
        assert!(is_ip_or_cidr_entry("[2001:db8::1]:80,443"));

        assert!(!is_ip_or_cidr_entry("google.com"));
        assert!(!is_ip_or_cidr_entry("domain:80,443,8000-8080"));
        assert!(!is_ip_or_cidr_entry("*.ramp.global:443"));
        assert!(!is_ip_or_cidr_entry(""));
    }

    #[test]
    fn test_generate_nftables_rules_with_ports() {
        let rules = generate_nftables_rules(
            "testports",
            10,
            5310,
            &[
                "1.1.1.1:80,443,8000-8080".to_string(),
                "8.8.8.8".to_string(),
            ],
            None,
            &["api.example.com:443".to_string()],
        )
        .unwrap();

        let (veth_host, _) = get_veth_names("testports", 10);

        assert!(rules.contains("table inet aether_pod_testports {"));
        assert!(rules.contains("set allowed_ips {"));
        assert!(rules.contains("elements = { 8.8.8.8 }"));
        assert!(rules.contains("set allowed_ports {"));
        assert!(rules.contains("type ipv4_addr . inet_service"));
        assert!(rules.contains("elements = { 1.1.1.1 . 80, 1.1.1.1 . 443, 1.1.1.1 . 8000-8080 }"));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip daddr . tcp dport @allowed_ports accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip daddr . udp dport @allowed_ports accept",
            veth_host
        )));
    }

    #[test]
    fn test_generate_nftables_rules_with_vpn_ports() {
        let vpn_cfg = VpnSandboxConfig {
            interface: "wg0".to_string(),
            allowed_ips: vec!["10.0.0.0/8:5432,8000-8080".to_string()],
        };

        let rules = generate_nftables_rules(
            "testvpnports",
            11,
            5311,
            &[],
            Some(&vpn_cfg),
            &["corp.internal".to_string()],
        )
        .unwrap();

        let (veth_host, _) = get_veth_names("testvpnports", 11);

        assert!(rules.contains(&format!(
            "iifname \"{}\" ip daddr 10.0.0.0/8 tcp dport 5432 oifname \"wg0\" accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip daddr 10.0.0.0/8 tcp dport 8000-8080 oifname \"wg0\" accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip daddr 10.0.0.0/8 udp dport 5432 oifname \"wg0\" accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip daddr 10.0.0.0/8 udp dport 8000-8080 oifname \"wg0\" accept",
            veth_host
        )));
    }

    #[test]
    fn test_generate_nftables_rules_dual_stack_ipv6() {
        let vpn_cfg = VpnSandboxConfig {
            interface: "wg0".to_string(),
            allowed_ips: vec![
                "fd00::/8".to_string(),
                "[fd00:1::10]:5432,8000-8080".to_string(),
            ],
        };

        let rules = generate_nftables_rules(
            "testipv6",
            12,
            5312,
            &[
                "1.1.1.1".to_string(),
                "2606:4700:4700::1111".to_string(),
                "[2001:4860:4860::8888]:443,8443-8445".to_string(),
            ],
            Some(&vpn_cfg),
            &["api.example.com:443".to_string()],
        )
        .unwrap();

        let (veth_host, _) = get_veth_names("testipv6", 12);

        assert!(rules.contains("set allowed_ips_v6 {"));
        assert!(rules.contains("type ipv6_addr"));
        assert!(rules.contains("elements = { 2606:4700:4700::1111 }"));
        assert!(rules.contains("set allowed_ports_v6 {"));
        assert!(rules.contains("type ipv6_addr . inet_service"));
        assert!(rules.contains(
            "elements = { 2001:4860:4860::8888 . 443, 2001:4860:4860::8888 . 8443-8445 }"
        ));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip6 daddr @allowed_ips_v6 accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip6 daddr . tcp dport @allowed_ports_v6 accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip6 daddr . udp dport @allowed_ports_v6 accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip6 daddr fd00::/8 oifname \"wg0\" accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip6 daddr fd00:1::10 tcp dport 5432 oifname \"wg0\" accept",
            veth_host
        )));
        assert!(rules.contains(&format!(
            "iifname \"{}\" ip6 daddr fd00:1::10 udp dport 8000-8080 oifname \"wg0\" accept",
            veth_host
        )));

        let wildcard_rules =
            generate_nftables_rules("testipv6", 12, 5312, &[], None, &["*".to_string()]).unwrap();
        assert!(wildcard_rules.contains(&format!(
            "iifname \"{}\" ip6 daddr ::1 drop",
            veth_host
        )));
        assert!(wildcard_rules.contains(&format!(
            "iifname \"{}\" ip6 daddr fe80::/10 drop",
            veth_host
        )));
        assert!(wildcard_rules.contains(&format!(
            "iifname \"{}\" ip6 daddr fc00::/7 drop",
            veth_host
        )));
        assert!(wildcard_rules.contains(&format!(
            "iifname \"{}\" ip6 daddr ::ffff:0:0/96 drop",
            veth_host
        )));
    }

    #[test]
    fn test_is_ipv6_or_cidr_and_cache_key() {
        assert!(is_ipv6_or_cidr("2001:db8::1"));
        assert!(is_ipv6_or_cidr("2001:db8::/32"));
        assert!(!is_ipv6_or_cidr("2001:db8::/129"));
        assert!(!is_ipv6_or_cidr("1.1.1.1"));
        assert!(!is_ipv6_or_cidr("10.0.0.0/8"));

        let key_v4 = format_ip_port_cache_key("1.1.1.1", &PortRange::Single(443));
        assert_eq!(key_v4, "1.1.1.1:443");
        let (parsed_v4, ports_v4) = parse_destination_target(&key_v4).unwrap();
        assert_eq!(parsed_v4, "1.1.1.1");
        assert_eq!(ports_v4, vec![PortRange::Single(443)]);

        let key_v6 = format_ip_port_cache_key("2001:db8::1", &PortRange::Range(8000, 8080));
        assert_eq!(key_v6, "[2001:db8::1]:8000-8080");
        let (parsed_v6, ports_v6) = parse_destination_target(&key_v6).unwrap();
        assert_eq!(parsed_v6, "2001:db8::1");
        assert_eq!(ports_v6, vec![PortRange::Range(8000, 8080)]);
    }

    #[test]
    fn test_generate_atomic_nftables_transaction_flush_and_replace() {
        let rules = generate_nftables_rules(
            "atomicpod",
            4,
            5304,
            &["1.1.1.1".to_string()],
            None,
            &["api.example.com".to_string()],
        )
        .unwrap();

        let expected_header = "table inet aether_pod_atomicpod\nflush table inet aether_pod_atomicpod\ntable inet aether_pod_atomicpod {";
        assert!(
            rules.starts_with(expected_header),
            "Ruleset must begin with idempotent create + flush + table block"
        );

        let direct = generate_atomic_nftables_transaction(
            "atomicpod",
            4,
            5304,
            &["1.1.1.1".to_string()],
            None,
            &["api.example.com".to_string()],
        )
        .unwrap();
        assert_eq!(rules, direct);
    }

    #[test]
    fn test_build_nft_set_batch_and_script() {
        let script = build_nft_set_batch_script(
            "pod1",
            &[
                "1.1.1.1".to_string(),
                "2001:db8::1".to_string(),
                "invalid_ip".to_string(),
            ],
            &[
                (
                    "10.0.0.0/8".to_string(),
                    vec![PortRange::Single(443), PortRange::Range(8000, 8080)],
                ),
                ("2001:db8::2".to_string(), vec![PortRange::Single(8443)]),
            ],
            &[
                "9.9.9.9".to_string(),
                "8.8.8.8:53".to_string(),
                "[2001:db8::9]:443".to_string(),
                "bad; flush ruleset".to_string(),
            ],
        );

        assert!(script.contains("delete element inet aether_pod_pod1 allowed_ips { 9.9.9.9 }"));
        assert!(
            script.contains("delete element inet aether_pod_pod1 allowed_ports { 8.8.8.8 . 53 }")
        );
        assert!(script.contains(
            "delete element inet aether_pod_pod1 allowed_ports_v6 { 2001:db8::9 . 443 }"
        ));
        assert!(script.contains("add element inet aether_pod_pod1 allowed_ips { 1.1.1.1 }"));
        assert!(script.contains("add element inet aether_pod_pod1 allowed_ips_v6 { 2001:db8::1 }"));
        assert!( script.contains( "add element inet aether_pod_pod1 allowed_ports { 10.0.0.0/8 . 443, 10.0.0.0/8 . 8000-8080 }" ) );
        assert!(
            script.contains(
                "add element inet aether_pod_pod1 allowed_ports_v6 { 2001:db8::2 . 8443 }"
            )
        );
        assert!(!script.contains("flush ruleset"));

        assert!(build_nft_set_batch("pod1", &["not_an_ip".to_string()], &[], &[],).is_err());

        let validated = build_nft_set_batch(
            "pod1",
            &["1.1.1.1".to_string()],
            &[("10.0.0.0/8".to_string(), vec![PortRange::Single(443)])],
            &["9.9.9.9".to_string()],
        )
        .unwrap();
        assert!(validated.contains("delete element inet aether_pod_pod1 allowed_ips { 9.9.9.9 }"));
        assert!(validated.contains("add element inet aether_pod_pod1 allowed_ips { 1.1.1.1 }"));
        assert!(
            validated
                .contains("add element inet aether_pod_pod1 allowed_ports { 10.0.0.0/8 . 443 }")
        );
    }

    #[test]
    fn test_add_and_delete_whitelisted_ips_batch() {
        let add_script = add_whitelisted_ips_batch(
            "batchpod",
            &[
                "1.2.3.4".to_string(),
                "10.0.0.0/8:443,8000-8080".to_string(),
                "[2001:db8::1]:443".to_string(),
                "2001:db8::/32".to_string(),
            ],
        )
        .unwrap();

        assert!(
            add_script.contains("add element inet aether_pod_batchpod allowed_ips { 1.2.3.4 }")
        );
        assert!(
            add_script
                .contains("add element inet aether_pod_batchpod allowed_ips_v6 { 2001:db8::/32 }")
        );
        assert!( add_script.contains( "add element inet aether_pod_batchpod allowed_ports { 10.0.0.0/8 . 443, 10.0.0.0/8 . 8000-8080 }" ) );
        assert!(add_script.contains(
            "add element inet aether_pod_batchpod allowed_ports_v6 { 2001:db8::1 . 443 }"
        ));

        let del_script = delete_whitelisted_ips_batch(
            "batchpod",
            &[
                "1.2.3.4".to_string(),
                "10.0.0.0/8:443,8000-8080".to_string(),
                "[2001:db8::1]:443".to_string(),
            ],
        )
        .unwrap();

        assert!(
            del_script.contains("delete element inet aether_pod_batchpod allowed_ips { 1.2.3.4 }")
        );
        assert!(del_script.contains(
            "delete element inet aether_pod_batchpod allowed_ports { 10.0.0.0/8 . 443 }"
        ));
        assert!(del_script.contains(
            "delete element inet aether_pod_batchpod allowed_ports { 10.0.0.0/8 . 8000-8080 }"
        ));
        assert!(del_script.contains(
            "delete element inet aether_pod_batchpod allowed_ports_v6 { 2001:db8::1 . 443 }"
        ));

        assert!(add_whitelisted_ips_batch("batchpod", &["evil.domain.com".to_string()]).is_err());
        assert!(
            delete_whitelisted_ips_batch("batchpod", &["evil.domain.com".to_string()]).is_err()
        );
    }

    #[test]
    fn test_generate_host_compat_nft_rules() {
        let rules = generate_host_compat_nft_rules();
        assert!( rules.starts_with( "table inet aether_host_compat\nflush table inet aether_host_compat\ntable inet aether_host_compat {" ) );
        assert!(rules.contains("iifname \"veth_h*\" udp dport 53 accept"));
        assert!(rules.contains("iifname \"veth_h*\" tcp dport 53 accept"));
        assert!(rules.contains("iifname \"veth_h*\" accept"));
        assert!(rules.contains("oifname \"veth_h*\" ct state established,related accept"));

        ensure_host_firewall_rules();
        assert_eq!(HOST_FIREWALL_RULES_APPLIED.get(), Some(&true));
    }

    #[test]
    fn test_forward_chain_unconditionally_drops_cloud_metadata_before_allowed_ips() {
        let rules = generate_nftables_rules(
            "metapod",
            7,
            5307,
            &["169.254.169.254".to_string(), "1.1.1.1".to_string()],
            None,
            &[],
        )
        .unwrap();
        let (veth_host, _) = get_veth_names("metapod", 7);

        let allow_pos = rules
            .find(&format!("iifname \"{}\" ip daddr @allowed_ips accept", veth_host))
            .expect("allowed_ips accept rule must exist");

        for drop_rule in [
            format!("iifname \"{}\" ip daddr 169.254.0.0/16 drop", veth_host),
            format!("iifname \"{}\" ip daddr 100.100.100.200 drop", veth_host),
            format!("iifname \"{}\" ip6 daddr fd00:ec2::254 drop", veth_host),
            format!("iifname \"{}\" ip6 daddr ::ffff:169.254.0.0/112 drop", veth_host),
        ] {
            let pos = rules
                .find(&drop_rule)
                .unwrap_or_else(|| panic!("Missing unconditional metadata drop rule: {}", drop_rule));
            assert!(
                pos < allow_pos,
                "Metadata drop rule '{}' must appear before @allowed_ips accept",
                drop_rule
            );
        }
    }
}
