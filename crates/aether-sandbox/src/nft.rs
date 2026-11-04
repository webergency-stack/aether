use std::collections::HashSet;
use std::io::Write;
use std::process::{Command, Stdio};
use aether_common::system;

#[derive(Debug, Clone)]
pub struct BoundedIpCache {
    capacity: usize,
    pinned: HashSet<String>,
    entries: HashSet<String>,
    order: std::collections::VecDeque<String>,
}

impl BoundedIpCache {
    pub fn new(capacity: usize, initial: &[String]) -> Self {
        let mut pinned = HashSet::with_capacity(initial.len());
        let mut entries = HashSet::with_capacity(capacity + initial.len());
        let order = std::collections::VecDeque::with_capacity(capacity);
        for raw in initial {
            if let Ok((target_ip, ports)) = system::parse_destination_target(raw) {
                if !system::is_ip_or_cidr(&target_ip) {
                    continue;
                }
                if ports.is_empty() {
                    pinned.insert(target_ip.clone());
                    entries.insert(target_ip);
                } else {
                    for p in ports {
                        let key = system::format_ip_port_cache_key(&target_ip, &p);
                        pinned.insert(key.clone());
                        entries.insert(key);
                    }
                }
            }
        }
        Self {
            capacity,
            pinned,
            entries,
            order,
        }
    }

    #[cfg(test)]
    pub fn contains(&self, ip: &str) -> bool {
        self.entries.contains(ip)
    }

    pub fn insert_with_eviction(&mut self, ip: String) -> (bool, Option<String>) {
        if self.pinned.contains(&ip) || self.entries.contains(&ip) {
            return (false, None);
        }
        let mut evicted = None;
        if self.order.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
                evicted = Some(oldest);
            }
        }
        self.entries.insert(ip.clone());
        self.order.push_back(ip);
        (true, evicted)
    }

    #[allow(dead_code)]
    pub fn retain_entries<F>(&mut self, mut keep: F)
    where
        F: FnMut(&str) -> bool,
    {
        let pinned = &self.pinned;
        self.entries.retain(|entry| pinned.contains(entry) || keep(entry));
        self.order.retain(|entry| self.entries.contains(entry));
    }

    #[allow(dead_code)]
    pub fn insert(&mut self, ip: String) -> bool {
        self.insert_with_eviction(ip).0
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

pub fn build_nft_set_batch(
    instance_id: &str,
    added_ips: &[String],
    added_ports: &[(String, Vec<system::PortRange>)],
    evicted: &[String],
) -> String {
    let table_name = system::get_nft_table_name(instance_id);
    let mut script = String::new();

    for ev in evicted {
        let Ok((target_ip, ports)) = system::parse_destination_target(ev) else {
            continue;
        };
        if !system::is_ip_or_cidr(&target_ip) {
            continue;
        }
        let is_v6 = system::is_ipv6_or_cidr(&target_ip);
        if ports.is_empty() {
            let set_name = if is_v6 { "allowed_ips_v6" } else { "allowed_ips" };
            script.push_str(&format!(
                "delete element inet {} {} {{ {} }}\n",
                table_name, set_name, target_ip
            ));
        } else {
            let set_name = if is_v6 { "allowed_ports_v6" } else { "allowed_ports" };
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
        if system::is_ip_or_cidr(s) {
            if system::is_ipv6_or_cidr(s) {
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
        if system::is_ip_or_cidr(ip) {
            let is_v6 = system::is_ipv6_or_cidr(ip);
            for pr in ports {
                let elem = format!("{} . {}", ip, pr.to_nft_string());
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

pub fn run_nft_batch_script(script: &str, is_dry_run: bool) {
    if script.is_empty() || is_dry_run {
        return;
    }
    if let Ok(mut child) = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(script.as_bytes());
        }
        if let Ok(out) = child.wait_with_output() {
            if !out.status.success() {
                eprintln!(
                    "[DNS NFT Error] Batched nft set update failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}

pub fn apply_nft_set_updates(
    instance_id: &str,
    added_ips: &[String],
    added_ports: &[(String, Vec<system::PortRange>)],
    evicted: &[String],
    is_dry_run: bool,
) {
    let add_script = build_nft_set_batch(instance_id, added_ips, added_ports, &[]);
    run_nft_batch_script(&add_script, is_dry_run);

    let evict_script = build_nft_set_batch(instance_id, &[], &[], evicted);
    run_nft_batch_script(&evict_script, is_dry_run);
}
