use aether_common::system;
use std::collections::HashSet;
use std::io::Write;
use std::process::{Command, Stdio};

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
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
            evicted = Some(oldest);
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
        self.entries
            .retain(|entry| pinned.contains(entry) || keep(entry));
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
    system::build_nft_set_batch_script(instance_id, added_ips, added_ports, evicted)
}

pub fn run_nft_batch_script(script: &str, is_dry_run: bool) -> bool {
    if script.is_empty() || is_dry_run {
        return true;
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
            if out.status.success() {
                return true;
            }
            eprintln!(
                "[DNS NFT Error] Batched nft set update failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    false
}

pub fn apply_nft_set_updates(
    instance_id: &str,
    added_ips: &[String],
    added_ports: &[(String, Vec<system::PortRange>)],
    evicted: &[String],
    is_dry_run: bool,
) {
    let combined_script = build_nft_set_batch(instance_id, added_ips, added_ports, evicted);
    if combined_script.is_empty() || is_dry_run {
        return;
    }

    if !run_nft_batch_script(&combined_script, is_dry_run) && !evicted.is_empty() {
        let add_script = build_nft_set_batch(instance_id, added_ips, added_ports, &[]);
        let _ = run_nft_batch_script(&add_script, is_dry_run);

        let evict_script = build_nft_set_batch(instance_id, &[], &[], evicted);
        let _ = run_nft_batch_script(&evict_script, is_dry_run);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nft_delegate_combined_set_batch_and_dry_run_apply() {
        let script = build_nft_set_batch(
            "pod_atomic",
            &["1.1.1.1".to_string(), "2001:db8::1".to_string()],
            &[(
                "10.0.0.0/8".to_string(),
                vec![system::PortRange::Single(443)],
            )],
            &["8.8.8.8".to_string(), "[2001:db8::2]:8443".to_string()],
        );
        assert!(
            script.contains("delete element inet aether_pod_pod_atomic allowed_ips { 8.8.8.8 }")
        );
        assert!(script.contains(
            "delete element inet aether_pod_pod_atomic allowed_ports_v6 { 2001:db8::2 . 8443 }"
        ));
        assert!(script.contains("add element inet aether_pod_pod_atomic allowed_ips { 1.1.1.1 }"));
        assert!(
            script
                .contains("add element inet aether_pod_pod_atomic allowed_ips_v6 { 2001:db8::1 }")
        );
        assert!(
            script.contains(
                "add element inet aether_pod_pod_atomic allowed_ports { 10.0.0.0/8 . 443 }"
            )
        );

        apply_nft_set_updates(
            "pod_atomic",
            &["1.1.1.1".to_string()],
            &[],
            &["8.8.8.8".to_string()],
            true,
        );
    }
}
