use aether_common::system;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ANON_DOMAIN: &str = "__anon__";

#[derive(Debug, Clone)]
pub struct BoundedIpCache {
    capacity: usize,
    pinned: HashSet<String>,
    entries: HashSet<String>,
    /// Reference counts by domain per cache key (lower-cased domain -> latest expiry or `None`).
    ref_domains: HashMap<String, HashMap<String, Option<Instant>>>,
    /// Monotonic generation per `(key, domain)` binding so refreshed entries invalidate old FIFO slots in O(1).
    binding_gen: HashMap<(String, String), u64>,
    next_gen: u64,
    /// FIFO eviction queue of `(key, domain, generation)`.
    order: VecDeque<(String, String, u64)>,
    /// Earliest known expiration timestamp for O(1) fast-path skip in `purge_expired_at`.
    next_expiry: Option<Instant>,
}

impl BoundedIpCache {
    pub fn new(capacity: usize, initial: &[String]) -> Self {
        let mut pinned = HashSet::with_capacity(initial.len());
        let mut entries = HashSet::with_capacity(capacity + initial.len());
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
            ref_domains: HashMap::with_capacity(capacity),
            binding_gen: HashMap::with_capacity(capacity),
            next_gen: 0,
            order: VecDeque::with_capacity(capacity),
            next_expiry: None,
        }
    }

    #[cfg(test)]
    pub fn contains(&self, ip: &str) -> bool {
        self.entries.contains(ip)
    }

    /// Returns `true` iff every key in `keys` is currently present in the active cache set.
    pub fn contains_all_keys(&self, keys: &[String]) -> bool {
        keys.iter().all(|k| self.entries.contains(k))
    }

    fn normalize_domain(domain: &str) -> String {
        let d = domain.trim().to_ascii_lowercase();
        if d.is_empty() {
            ANON_DOMAIN.to_string()
        } else {
            d
        }
    }

    /// Removes all expired `(key, domain)` bindings at `now`. Keys whose reference count drops to
    /// zero (and are not pinned) are removed from `entries` and returned so nftables deletes them.
    /// Runs in O(1) when no entry has reached `next_expiry`.
    pub fn purge_expired_at(&mut self, now: Instant) -> Vec<String> {
        if self.next_expiry.is_none_or(|ne| now < ne) {
            return Vec::new();
        }
        let mut expired_pairs: Vec<(String, String)> = Vec::new();
        let mut min_future: Option<Instant> = None;
        for (key, domains) in &self.ref_domains {
            for (domain, exp_opt) in domains {
                if let Some(exp) = exp_opt {
                    if *exp <= now {
                        expired_pairs.push((key.clone(), domain.clone()));
                    } else {
                        min_future = Some(min_future.map_or(*exp, |m| m.min(*exp)));
                    }
                }
            }
        }
        self.next_expiry = min_future;

        let mut evicted = Vec::new();
        for (key, domain) in expired_pairs {
            if self.remove_domain_binding(&key, &domain) {
                evicted.push(key);
            }
        }
        evicted
    }

    #[allow(dead_code)]
    pub fn purge_expired(&mut self) -> Vec<String> {
        self.purge_expired_at(Instant::now())
    }

    /// Drops `(key, domain)` binding. Returns `true` iff `key` had no remaining references and was
    /// removed from `entries` (so it should be deleted from nftables).
    fn remove_domain_binding(&mut self, key: &str, domain: &str) -> bool {
        if self.pinned.contains(key) {
            return false;
        }
        self.binding_gen.remove(&(key.to_string(), domain.to_string()));
        let remove_key = if let Some(domains) = self.ref_domains.get_mut(key) {
            domains.remove(domain);
            domains.is_empty()
        } else {
            false
        };
        if remove_key {
            self.ref_domains.remove(key);
            self.entries.remove(key)
        } else {
            false
        }
    }

    /// Inserts or refreshes `(ip, domain)` with an optional TTL relative to `now`.
    /// Returns `(newly_added_to_nftables, evicted_keys_to_delete_from_nftables)`.
    ///
    /// Shared CDN IPs referenced by multiple domains are only removed from `entries` (and
    /// nftables) once all referencing domains have expired or been FIFO-evicted.
    pub fn insert_for_domain_at(
        &mut self,
        ip: String,
        domain: &str,
        ttl: Option<Duration>,
        now: Instant,
    ) -> (bool, Vec<String>) {
        if self.pinned.contains(&ip) {
            return (false, Vec::new());
        }

        let mut evicted = self.purge_expired_at(now);
        let norm_domain = Self::normalize_domain(domain);
        let expiry = ttl.map(|d| now + d);
        if let Some(exp) = expiry {
            self.next_expiry = Some(self.next_expiry.map_or(exp, |m| m.min(exp)));
        }

        // Existing key: update domain refcount & expiry and bump FIFO generation
        if self.entries.contains(&ip) {
            let entry_gen = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1);
            self.ref_domains
                .entry(ip.clone())
                .or_default()
                .insert(norm_domain.clone(), expiry);
            self.binding_gen
                .insert((ip.clone(), norm_domain.clone()), entry_gen);
            self.order.push_back((ip, norm_domain, entry_gen));
            return (false, evicted);
        }

        // New key: enforce capacity via FIFO over `(key, domain)` bindings, skipping any key
        // that is still referenced by another active domain.
        let active_dynamic = self.entries.len().saturating_sub(self.pinned.len());
        if active_dynamic >= self.capacity {
            while self.entries.len().saturating_sub(self.pinned.len()) >= self.capacity {
                let Some((old_key, old_domain, old_gen)) = self.order.pop_front() else {
                    break;
                };
                if self.pinned.contains(&old_key) {
                    continue;
                }
                let is_current = self
                    .binding_gen
                    .get(&(old_key.clone(), old_domain.clone()))
                    .is_some_and(|&g| g == old_gen);
                if !is_current {
                    continue;
                }
                if self.remove_domain_binding(&old_key, &old_domain) {
                    evicted.push(old_key);
                }
            }
        }

        let entry_gen = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.entries.insert(ip.clone());
        self.ref_domains
            .entry(ip.clone())
            .or_default()
            .insert(norm_domain.clone(), expiry);
        self.binding_gen
            .insert((ip.clone(), norm_domain.clone()), entry_gen);
        self.order.push_back((ip, norm_domain, entry_gen));
        (true, evicted)
    }

    pub fn insert_for_domain(
        &mut self,
        ip: String,
        domain: &str,
        ttl: Option<Duration>,
    ) -> (bool, Vec<String>) {
        self.insert_for_domain_at(ip, domain, ttl, Instant::now())
    }

    pub fn insert_with_eviction(&mut self, ip: String) -> (bool, Option<String>) {
        let (inserted, evicted) = self.insert_for_domain_at(ip, ANON_DOMAIN, None, Instant::now());
        (inserted, evicted.into_iter().next())
    }

    #[allow(dead_code)]
    pub fn domain_ref_count(&self, ip: &str) -> usize {
        self.ref_domains.get(ip).map(|m| m.len()).unwrap_or(0)
    }

    #[allow(dead_code)]
    pub fn retain_entries<F>(&mut self, mut keep: F)
    where
        F: FnMut(&str) -> bool,
    {
        let pinned = &self.pinned;
        self.entries
            .retain(|entry| pinned.contains(entry) || keep(entry));
        let entries = &self.entries;
        self.ref_domains.retain(|k, _| entries.contains(k));
        self.binding_gen.retain(|(k, _), _| entries.contains(k));
        self.order.retain(|(k, d, g)| {
            entries.contains(k)
                && self
                    .binding_gen
                    .get(&(k.clone(), d.clone()))
                    .is_some_and(|cur| cur == g)
        });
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

    #[test]
    fn test_shared_cdn_ip_refcounting_and_ttl_expiry() {
        let mut cache = BoundedIpCache::new(2, &[]);
        let t0 = Instant::now();

        // a.com -> 1.1.1.1 (TTL 60s)
        let (ins, ev) = cache.insert_for_domain_at(
            "1.1.1.1".to_string(),
            "a.com",
            Some(Duration::from_secs(60)),
            t0,
        );
        assert!(ins);
        assert!(ev.is_empty());
        assert_eq!(cache.domain_ref_count("1.1.1.1"), 1);

        // c.com -> 2.2.2.2 (TTL 300s)
        let (ins, ev) = cache.insert_for_domain_at(
            "2.2.2.2".to_string(),
            "c.com",
            Some(Duration::from_secs(300)),
            t0,
        );
        assert!(ins);
        assert!(ev.is_empty());

        // b.com also resolves to shared CDN IP 1.1.1.1 (TTL 300s)
        let (ins, ev) = cache.insert_for_domain_at(
            "1.1.1.1".to_string(),
            "b.com",
            Some(Duration::from_secs(300)),
            t0,
        );
        assert!(!ins, "IP is already in nftables");
        assert!(ev.is_empty());
        assert_eq!(cache.domain_ref_count("1.1.1.1"), 2);

        // Adding d.com -> 3.3.3.3 hits capacity 2:
        // (1.1.1.1, a.com) is popped first, but b.com still references 1.1.1.1 so it MUST stay!
        // Next (2.2.2.2, c.com) is popped and 2.2.2.2 is evicted.
        let (ins, ev) = cache.insert_for_domain_at(
            "3.3.3.3".to_string(),
            "d.com",
            Some(Duration::from_secs(120)),
            t0 + Duration::from_secs(1),
        );
        assert!(ins);
        assert_eq!(ev, vec!["2.2.2.2".to_string()]);
        assert!(cache.contains("1.1.1.1"), "Shared CDN IP must remain allowed while b.com references it");
        assert_eq!(cache.domain_ref_count("1.1.1.1"), 1);
        assert!(!cache.contains("2.2.2.2"));
        assert!(cache.contains("3.3.3.3"));

        // At t0 + 150s, d.com (TTL 120s) expires while b.com (TTL 300s) still holds 1.1.1.1
        let expired = cache.purge_expired_at(t0 + Duration::from_secs(150));
        assert_eq!(expired, vec!["3.3.3.3".to_string()]);
        assert!(!cache.contains("3.3.3.3"));
        assert!(cache.contains("1.1.1.1"));

        // At t0 + 301s, b.com expires and 1.1.1.1 is finally evicted
        let expired2 = cache.purge_expired_at(t0 + Duration::from_secs(301));
        assert_eq!(expired2, vec!["1.1.1.1".to_string()]);
        assert!(!cache.contains("1.1.1.1"));
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_ttl_expiry_on_shared_ip_waits_for_last_domain() {
        let mut cache = BoundedIpCache::new(10, &[]);
        let t0 = Instant::now();

        cache.insert_for_domain_at(
            "5.5.5.5".to_string(),
            "short.cdn",
            Some(Duration::from_secs(30)),
            t0,
        );
        cache.insert_for_domain_at(
            "5.5.5.5".to_string(),
            "long.cdn",
            Some(Duration::from_secs(180)),
            t0,
        );
        assert_eq!(cache.domain_ref_count("5.5.5.5"), 2);

        // short.cdn expires, long.cdn keeps 5.5.5.5 alive
        let ev1 = cache.purge_expired_at(t0 + Duration::from_secs(60));
        assert!(ev1.is_empty());
        assert!(cache.contains("5.5.5.5"));
        assert_eq!(cache.domain_ref_count("5.5.5.5"), 1);

        // long.cdn expires, 5.5.5.5 is now evicted
        let ev2 = cache.purge_expired_at(t0 + Duration::from_secs(200));
        assert_eq!(ev2, vec!["5.5.5.5".to_string()]);
        assert!(!cache.contains("5.5.5.5"));
        assert!(!cache.contains_all_keys(&["5.5.5.5".to_string()]));
    }
}
