use crate::nft::{BoundedIpCache, apply_nft_set_updates};
use crate::oci::write_egress_event;
use aether_common::system;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub fn matches_domain_pattern(domain: &str, pattern: &str) -> bool {
    let d = domain.to_lowercase();
    let p = pattern.to_lowercase();

    if p == "*" || p == d {
        return true;
    }

    if let Some(suffix) = p.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        // Match apex (example.com) or any subdomain (foo.example.com),
        // but not prefix collisions (evilexample.com).
        return d == suffix || d.ends_with(&format!(".{}", suffix));
    }

    false
}

/// Build a DNS NXDOMAIN (Non-Existent Domain) response with RA=1 (Recursion Available).
/// Setting RCODE=3 (NXDOMAIN) and RA=1 signals to the client resolver that recursion
/// is active and this domain definitely does not exist. This causes glibc / libuv
/// to fail immediately (< 1ms) without retrying 8 times over the 5-second timeout.
pub fn make_dns_refused(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() < 12 {
        return resp;
    }
    // QR=1, copy opcode, AA=0, TC=0, RD from query; RA=1 (0x80); RCODE=3 (NXDOMAIN)
    let flags_hi = (resp[2] & 0x79) | 0x80;
    let flags_lo = (resp[3] & 0x70) | 0x83; // RA=1 (bit 7), RCODE=3 (NXDOMAIN)
    resp[2] = flags_hi;
    resp[3] = flags_lo;
    // Clear answer/authority/additional counts
    resp[6] = 0;
    resp[7] = 0;
    resp[8] = 0;
    resp[9] = 0;
    resp[10] = 0;
    resp[11] = 0;
    // Keep question section only
    if let Some((_, _, _)) = parse_dns_question(query) {
        // Truncate to header + question: find end of question
        let mut offset = 12;
        while offset < query.len() {
            let len = query[offset] as usize;
            if len == 0 {
                offset += 1;
                break;
            }
            if (len & 0xC0) == 0xC0 {
                offset += 2;
                break;
            }
            offset += 1 + len;
        }
        offset += 4; // qtype + qclass
        if offset <= query.len() {
            resp.truncate(offset);
            // Restore question count
            resp[4] = query[4];
            resp[5] = query[5];
        }
    }
    resp
}

pub fn parse_dns_question(buffer: &[u8]) -> Option<(String, u16, u16)> {
    if (buffer.len() < 12) {
        return None;
    }

    let qd_count = u16::from_be_bytes([buffer[4], buffer[5]]);

    if (qd_count == 0) {
        return None;
    }

    let mut offset = 12;
    let mut labels = Vec::new();

    while (offset < buffer.len()) {
        let len = buffer[offset] as usize;

        if (len == 0) {
            offset += 1;
            break;
        }

        if ((len & 0xC0) == 0xC0) {
            offset += 2;
            break;
        }

        offset += 1;

        if (offset + len > buffer.len()) {
            return None;
        }

        let label = std::str::from_utf8(&buffer[offset..offset + len]).ok()?;
        labels.push(label.to_string());
        offset += len;
    }

    if (offset + 4 > buffer.len()) {
        return None;
    }

    let qtype = u16::from_be_bytes([buffer[offset], buffer[offset + 1]]);
    let qclass = u16::from_be_bytes([buffer[offset + 2], buffer[offset + 3]]);

    Some((labels.join("."), qtype, qclass))
}

const MIN_DNS_TTL_SECS: u64 = 30;
const MAX_DNS_TTL_SECS: u64 = 3600;

/// Extracts both IPv4 `A` records (`rtype == 1`, `rdlength == 4`) and IPv6 `AAAA` records
/// (`rtype == 28`, `rdlength == 16`) along with their record TTL (in seconds).
pub fn parse_dns_answers_with_ttl(buffer: &[u8]) -> Vec<(String, u32)> {
    let mut records = Vec::new();
    if buffer.len() < 12 {
        return records;
    }
    let qd_count = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
    let an_count = u16::from_be_bytes([buffer[6], buffer[7]]) as usize;
    if an_count == 0 {
        return records;
    }

    let mut offset = 12;
    for _ in 0..qd_count {
        while offset < buffer.len() {
            let len = buffer[offset] as usize;
            if len == 0 {
                offset += 1;
                break;
            }
            if (len & 0xC0) == 0xC0 {
                offset += 2;
                break;
            }
            offset += 1 + len;
        }
        offset += 4;
        if offset > buffer.len() {
            return records;
        }
    }

    for _ in 0..an_count {
        if offset >= buffer.len() {
            break;
        }
        while offset < buffer.len() {
            let len = buffer[offset] as usize;
            if len == 0 {
                offset += 1;
                break;
            }
            if (len & 0xC0) == 0xC0 {
                offset += 2;
                break;
            }
            offset += 1 + len;
        }
        if offset + 10 > buffer.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buffer[offset], buffer[offset + 1]]);
        let ttl = u32::from_be_bytes([
            buffer[offset + 4],
            buffer[offset + 5],
            buffer[offset + 6],
            buffer[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([buffer[offset + 8], buffer[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > buffer.len() {
            break;
        }

        if rtype == 1 && rdlength == 4 {
            let ip = std::net::Ipv4Addr::new(
                buffer[offset],
                buffer[offset + 1],
                buffer[offset + 2],
                buffer[offset + 3],
            );
            records.push((ip.to_string(), ttl));
        } else if rtype == 28 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buffer[offset..offset + 16]);
            let ip = std::net::Ipv6Addr::from(octets);
            records.push((ip.to_string(), ttl));
        }
        offset += rdlength;
    }

    records
}

/// Extracts both IPv4 `A` records (`rtype == 1`, `rdlength == 4`) and IPv6 `AAAA` records
/// (`rtype == 28`, `rdlength == 16`) from a DNS response packet.
#[cfg(test)]
pub fn parse_dns_answers(buffer: &[u8]) -> Vec<String> {
    parse_dns_answers_with_ttl(buffer)
        .into_iter()
        .map(|(ip, _)| ip)
        .collect()
}

#[cfg(test)]
pub fn parse_dns_answers_v4(buffer: &[u8]) -> Vec<String> {
    parse_dns_answers(buffer)
        .into_iter()
        .filter(|ip| !system::is_ipv6_or_cidr(ip))
        .collect()
}

/// Verifies that an upstream DNS response arrived from the expected upstream resolver
/// address, has QR=1, and carries the exact 16-bit Transaction ID from the query.
pub fn verify_upstream_dns_response(
    query: &[u8],
    resp: &[u8],
    actual_src: std::net::SocketAddr,
    expected_upstream: std::net::SocketAddr,
) -> bool {
    actual_src == expected_upstream
        && query.len() >= 12
        && resp.len() >= 12
        && resp[0..2] == query[0..2]
        && (resp[2] & 0x80) != 0
}

pub fn get_system_dns() -> String {
    for path in &["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();

                if (parts.len() >= 2 && parts[0] == "nameserver") {
                    let ns = parts[1].trim();
                    if !ns.is_empty() {
                        return ns.to_string();
                    }
                }
            }
        }
    }

    "8.8.8.8".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainAllowRule {
    pub pattern: String,
    pub ports: Vec<system::PortRange>,
}

pub fn parse_domain_allow_rules(patterns: &[String]) -> Vec<DomainAllowRule> {
    let mut rules = Vec::new();

    for p in patterns {
        let trimmed = p.trim();
        if (trimmed.is_empty()) {
            continue;
        }

        if let Ok((pattern, ports)) = system::parse_destination_target(trimmed) {
            rules.push(DomainAllowRule { pattern, ports });
        } else {
            rules.push(DomainAllowRule {
                pattern: trimmed.to_string(),
                ports: Vec::new(),
            });
        }
    }

    rules
}

pub fn reload_instance_allowlists_from_disk(
    config_path_str: &str,
    instance_id: &str,
    env_vars: &HashMap<String, String>,
) -> Option<(Vec<String>, Vec<String>)> {
    let mut found_domains: Option<Vec<String>> = None;
    let mut found_ips: Option<Vec<String>> = None;

    let cfg_path = std::path::Path::new(config_path_str);
    if cfg_path.exists()
        && let Ok(content) = fs::read_to_string(cfg_path)
        && let Ok(val) = webergency_stack_core::codec::json::from_str::<
            webergency_stack_core::codec::ConfigValue,
        >(&content)
        && let Some(entry) = val.get(instance_id)
        && let Some(sb) = entry.get("sandbox")
    {
        if let Some(doms) = sb.get("allowedDomains").and_then(|v| v.as_array()) {
            found_domains = Some(
                doms.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
            );
        }
        if let Some(ips) = sb.get("allowedIPs").and_then(|v| v.as_array()) {
            found_ips = Some(
                ips.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
            );
        }
    }

    // Also check instances/<instance_id>/config.json
    let inst_config_path = if let Some(parent) = cfg_path.parent() {
        parent
            .join("instances")
            .join(instance_id)
            .join("config.json")
    } else {
        std::path::PathBuf::from("/var/lib/aether/instances")
            .join(instance_id)
            .join("config.json")
    };

    if inst_config_path.exists()
        && let Ok(content) = fs::read_to_string(&inst_config_path)
        && let Ok(val) = webergency_stack_core::codec::json::from_str::<
            webergency_stack_core::codec::ConfigValue,
        >(&content)
    {
        if let Some(doms) = val
            .get("allowedDomains")
            .or_else(|| val.get("domains"))
            .and_then(|v| v.as_array())
        {
            found_domains = Some(
                doms.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
            );
        }
        if let Some(ips) = val
            .get("allowedIPs")
            .or_else(|| val.get("ips"))
            .and_then(|v| v.as_array())
        {
            found_ips = Some(
                ips.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect(),
            );
        }
    }

    if found_domains.is_none() && found_ips.is_none() {
        return None;
    }

    let mut resolved_domains = Vec::new();
    for d in found_domains.unwrap_or_default() {
        let mut resolved = d.clone();
        for (k, v) in env_vars {
            let pattern = format!("${}", k);
            resolved = resolved.replace(&pattern, v);
        }
        resolved_domains.push(resolved);
    }

    Some((resolved_domains, found_ips.unwrap_or_default()))
}

/// Maximum positive DNS cache entries stored per `aether-sandbox` instance.
pub const MAX_DNS_CACHE_ENTRIES: usize = 1024;

#[derive(Debug, Clone)]
pub struct CachedDnsEntry {
    pub response_bytes: Vec<u8>,
    pub expires_at: std::time::Instant,
    pub nft_keys: Vec<String>,
}

pub struct DomainRules {
    pub raw_patterns: Vec<String>,
    pub parsed_rules: Vec<DomainAllowRule>,
    pub last_mtime: std::time::SystemTime,
    pub last_mtime_check: Option<std::time::Instant>,
}

pub struct DnsProxyContext {
    pub allowed_ips: Arc<Mutex<BoundedIpCache>>,
    pub domain_rules: Mutex<DomainRules>,
    pub dns_cache: Mutex<HashMap<(String, u16), CachedDnsEntry>>,
    pub nft_apply_lock: webergency_stack_core::rt::sync::AsyncMutex<()>,
    pub egress_log_handle: Mutex<Option<(std::fs::File, std::time::Instant)>>,
    pub upstream_addr: std::net::SocketAddr,
    pub instance_id: String,
    pub effective_instance_id: String,
    pub config_path_str: String,
    pub p1: PathBuf,
    pub p2: PathBuf,
    pub env_vars: HashMap<String, String>,
    pub egress_log_path: PathBuf,
    pub is_dry_run: bool,
    pub block_private_dns_answers: bool,
    pub explicit_allowed_ips: Vec<String>,
    pub semaphore: webergency_stack_core::rt::sync::Semaphore,
}

fn write_egress_event_cached(
    ctx: &DnsProxyContext,
    event_type: &str,
    status: &str,
    target_key: &str,
    target_val: &str,
    extra_key: &str,
    extra_val: &str,
    client: &str,
) {
    use std::io::Write;
    let ts = webergency_stack_core::rt::time::UtcDateTime::now().format("%Y-%m-%d %H:%M:%S");
    let status_padded = if status == "ALLOWED" { "ALLOWED" } else { "BLOCKED" };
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
    let mut guard = ctx.egress_log_handle.lock().unwrap_or_else(|p| p.into_inner());
    let needs_open = match guard.as_ref() {
        Some((_, opened_at)) => opened_at.elapsed() >= Duration::from_secs(5),
        None => true,
    };
    if needs_open {
        match fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ctx.egress_log_path)
        {
            Ok(f) => *guard = Some((f, std::time::Instant::now())),
            Err(_) => {
                *guard = None;
                drop(guard);
                write_egress_event(
                    &ctx.egress_log_path,
                    event_type,
                    status,
                    target_key,
                    target_val,
                    extra_key,
                    extra_val,
                    client,
                );
                return;
            }
        }
    }
    if let Some((ref mut f, _)) = *guard
        && f.write_all(line.as_bytes()).is_err()
    {
        *guard = None;
    }
}

fn patch_dns_txid(template: &[u8], query: &[u8]) -> Vec<u8> {
    let mut resp = template.to_vec();
    if resp.len() >= 2 && query.len() >= 2 {
        resp[0] = query[0];
        resp[1] = query[1];
    }
    resp
}

pub fn filter_ssrf_dns_answers(
    response_ips: &[String],
    block_private: bool,
    explicit_allowed_ips: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut safe_ips = Vec::with_capacity(response_ips.len());
    let mut blocked_ips = Vec::new();
    for ip_str in response_ips {
        if block_private
            && let Ok(ip) = ip_str.parse::<std::net::IpAddr>()
            && system::is_forbidden_ssrf_ip(ip)
            && !system::is_ip_explicitly_allowed(ip, explicit_allowed_ips)
        {
            blocked_ips.push(ip_str.clone());
            continue;
        }
        safe_ips.push(ip_str.clone());
    }
    (safe_ips, blocked_ips)
}

pub async fn query_upstream_tcp(
    upstream_addr: std::net::SocketAddr,
    query: &[u8],
) -> Option<Vec<u8>> {
    let mut stream = webergency_stack_core::rt::time::timeout(
        Duration::from_secs(3),
        webergency_stack_core::net::TcpStream::connect(upstream_addr),
    )
    .await
    .ok()?
    .ok()?;
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    webergency_stack_core::rt::time::timeout(Duration::from_secs(3), stream.write_all(&frame))
        .await
        .ok()?
        .ok()?;
    let _ = stream.flush().await;
    let mut resp_len_buf = [0u8; 2];
    webergency_stack_core::rt::time::timeout(
        Duration::from_secs(3),
        stream.read_exact(&mut resp_len_buf),
    )
    .await
    .ok()?
    .ok()?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if !(12..=65535).contains(&resp_len) {
        return None;
    }
    let mut resp_buf = vec![0u8; resp_len];
    webergency_stack_core::rt::time::timeout(
        Duration::from_secs(3),
        stream.read_exact(&mut resp_buf),
    )
    .await
    .ok()?
    .ok()?;
    if verify_upstream_dns_response(query, &resp_buf, upstream_addr, upstream_addr) {
        Some(resp_buf)
    } else {
        None
    }
}

pub async fn query_upstream_udp_or_tcp(
    upstream_addr: std::net::SocketAddr,
    query: &[u8],
    force_tcp: bool,
) -> Option<Vec<u8>> {
    if force_tcp {
        return query_upstream_tcp(upstream_addr, query).await;
    }
    let bind_addr = if upstream_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let ephemeral = webergency_stack_core::net::UdpSocket::bind(bind_addr)
        .await
        .ok()?;
    ephemeral.send_to(query, upstream_addr).await.ok()?;
    let mut resp_buf = vec![0u8; 4096];
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let Ok(Ok((resp_amt, recv_src))) =
            webergency_stack_core::rt::time::timeout(remaining, ephemeral.recv_from(&mut resp_buf))
                .await
        else {
            return None;
        };
        let slice = &resp_buf[..resp_amt];
        if !verify_upstream_dns_response(query, slice, recv_src, upstream_addr) {
            continue;
        }
        // If TC=1 (truncated), retry over TCP
        if (slice[2] & 0x02) != 0
            && let Some(tcp_resp) = query_upstream_tcp(upstream_addr, query).await
        {
            return Some(tcp_resp);
        }
        return Some(slice.to_vec());
    }
}

pub async fn process_dns_query(
    ctx: Arc<DnsProxyContext>,
    msg: Vec<u8>,
    src: std::net::SocketAddr,
    force_tcp: bool,
) -> Option<Vec<u8>> {
    let (domain, qtype, _qclass) = parse_dns_question(&msg)?;
    println!(
        "[DNS Intercepted] Request for domain: \"{}\" from {}",
        domain, src
    );

    let mut allowlist_reloaded = false;
    let mut reload_nft_updates: Option<(Vec<String>, Vec<(String, Vec<system::PortRange>)>, Vec<String>)> = None;
    let (matched, allow_all_ports, matched_ports) = {
        let mut rules = ctx.domain_rules.lock().unwrap();
        let check_match = |rule_list: &[DomainAllowRule]| -> (bool, bool, Vec<system::PortRange>) {
            let mut m = false;
            let mut all_p = false;
            let mut ports = Vec::new();
            for rule in rule_list {
                if matches_domain_pattern(&domain, &rule.pattern) {
                    m = true;
                    if rule.ports.is_empty() {
                        all_p = true;
                    } else {
                        for p in &rule.ports {
                            if !ports.contains(p) {
                                ports.push(p.clone());
                            }
                        }
                    }
                }
            }
            (m, all_p, ports)
        };

        let (mut m, mut all_p, mut ports) = check_match(&rules.parsed_rules);
        if !m
            && rules
                .last_mtime_check
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            rules.last_mtime_check = Some(std::time::Instant::now());
            let mut highest = fs::metadata(&ctx.p1)
                .and_then(|md| md.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            if let Ok(md) = fs::metadata(&ctx.p2).and_then(|md| md.modified())
                && md > highest
            {
                highest = md;
            }
            if highest > rules.last_mtime
                && let Some((new_domains, new_ips)) = reload_instance_allowlists_from_disk(
                    &ctx.config_path_str,
                    &ctx.instance_id,
                    &ctx.env_vars,
                )
            {
                println!(
                    "[DNS Allowlist Reload] Dynamically reloaded allowlists for {}: domains=[{}], ips=[{}]",
                    ctx.instance_id,
                    new_domains.join(", "),
                    new_ips.join(", ")
                );
                let new_rules = parse_domain_allow_rules(&new_domains);
                rules.raw_patterns = new_domains;
                rules.parsed_rules = new_rules;
                rules.last_mtime = highest;

                let mut added_ips = Vec::new();
                let mut added_ports = Vec::new();
                let mut evicted_keys = Vec::new();
                {
                    let mut locked_ips = ctx.allowed_ips.lock().unwrap();
                    for ip_str in new_ips {
                        let Ok((target_ip, p_list)) = system::parse_destination_target(&ip_str)
                        else {
                            continue;
                        };
                        if !system::is_ip_or_cidr(&target_ip) {
                            continue;
                        }
                        if p_list.is_empty() {
                            let (inserted, evicted) =
                                locked_ips.insert_with_eviction(target_ip.clone());
                            if let Some(ev) = evicted {
                                evicted_keys.push(ev);
                            }
                            if inserted {
                                added_ips.push(target_ip);
                            }
                        } else {
                            let mut unadded_ports = Vec::new();
                            for pr in &p_list {
                                let cache_key = system::format_ip_port_cache_key(&target_ip, pr);
                                let (inserted, evicted) =
                                    locked_ips.insert_with_eviction(cache_key);
                                if let Some(ev) = evicted {
                                    evicted_keys.push(ev);
                                }
                                if inserted {
                                    unadded_ports.push(pr.clone());
                                }
                            }
                            if !unadded_ports.is_empty() {
                                added_ports.push((target_ip, unadded_ports));
                            }
                        }
                    }
                }
                allowlist_reloaded = true;
                reload_nft_updates = Some((added_ips, added_ports, evicted_keys));

                let res = check_match(&rules.parsed_rules);
                m = res.0;
                all_p = res.1;
                ports = res.2;
            }
        }
        (m, all_p, ports)
    };

    if let Some((added_ips, added_ports, evicted_keys)) = reload_nft_updates {
        let eff_id = ctx.effective_instance_id.clone();
        let dry_run = ctx.is_dry_run;
        let _nft_guard = ctx.nft_apply_lock.lock().await;
        let _ = webergency_stack_core::rt::spawn_blocking(move || {
            apply_nft_set_updates(&eff_id, &added_ips, &added_ports, &evicted_keys, dry_run);
        })
        .await;
    }
    if allowlist_reloaded {
        ctx.dns_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    if !matched {
        println!("[DNS Rejected] Domain \"{}\" is not whitelisted.", domain);
        write_egress_event_cached(
            &ctx,
            "DNS",
            "BLOCKED",
            "domain",
            &domain,
            "reason",
            "not in allowlist",
            &src.to_string(),
        );
        return Some(make_dns_refused(&msg));
    }

    // Fast path: positive TTL-aware DNS cache hit (only if all nftables keys remain active).
    let cache_key = (domain.to_ascii_lowercase(), qtype);
    {
        let cached_opt = {
            let mut dc = ctx.dns_cache.lock().unwrap_or_else(|p| p.into_inner());
            match dc.get(&cache_key) {
                Some(entry) if std::time::Instant::now() < entry.expires_at => Some(entry.clone()),
                Some(_) => {
                    dc.remove(&cache_key);
                    None
                }
                None => None,
            }
        };
        if let Some(entry) = cached_opt {
            let keys_still_active = {
                let locked_ips = ctx.allowed_ips.lock().unwrap_or_else(|p| p.into_inner());
                locked_ips.contains_all_keys(&entry.nft_keys)
            };
            if keys_still_active {
                return Some(patch_dns_txid(&entry.response_bytes, &msg));
            }
            ctx.dns_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&cache_key);
        }
    }

    println!("[DNS Whitelist Match] \"{}\" matches whitelist.", domain);
    let Some(resp_bytes) = query_upstream_udp_or_tcp(ctx.upstream_addr, &msg, force_tcp).await
    else {
        write_egress_event_cached(
            &ctx,
            "DNS",
            "BLOCKED",
            "domain",
            &domain,
            "reason",
            "upstream timeout",
            &src.to_string(),
        );
        return None;
    };

    let raw_records = parse_dns_answers_with_ttl(&resp_bytes);
    let raw_response_ips: Vec<String> = raw_records.iter().map(|(ip, _)| ip.clone()).collect();
    let (response_ips, ssrf_blocked_ips) = filter_ssrf_dns_answers(
        &raw_response_ips,
        ctx.block_private_dns_answers,
        &ctx.explicit_allowed_ips,
    );
    for blocked_ip in &ssrf_blocked_ips {
        println!(
            "[DNS SSRF Blocked] Domain \"{}\" resolved to forbidden private/link-local IP {}",
            domain, blocked_ip
        );
        write_egress_event(
            &ctx.egress_log_path,
            "DNS",
            "BLOCKED",
            "domain",
            &domain,
            "reason",
            &format!("ssrf private/link-local ip blocked: {}", blocked_ip),
            &src.to_string(),
        );
    }
    if !raw_response_ips.is_empty() && response_ips.is_empty() {
        return Some(make_dns_refused(&msg));
    }

    let safe_ttl_map: HashMap<String, Duration> = raw_records
        .into_iter()
        .filter(|(ip, _)| response_ips.contains(ip))
        .map(|(ip, raw_ttl)| {
            let clamped = (raw_ttl as u64).clamp(MIN_DNS_TTL_SECS, MAX_DNS_TTL_SECS);
            (ip, Duration::from_secs(clamped))
        })
        .collect();

    let mut added_ips = Vec::new();
    let mut added_ports = Vec::new();
    let mut evicted_keys = Vec::new();
    let mut nft_keys_for_cache = Vec::new();

    {
        let mut locked_ips = ctx.allowed_ips.lock().unwrap();
        evicted_keys.extend(locked_ips.purge_expired());
        if allow_all_ports || matched_ports.is_empty() {
            for ip_str in &response_ips {
                nft_keys_for_cache.push(ip_str.clone());
                let ttl = safe_ttl_map.get(ip_str).copied();
                let (inserted, evicted) =
                    locked_ips.insert_for_domain(ip_str.clone(), &domain, ttl);
                evicted_keys.extend(evicted);
                if inserted {
                    println!(
                        "[DNS Answer Whitelisted] Dynamically allowing IP: {} (ttl={}s)",
                        ip_str,
                        ttl.map(|d| d.as_secs()).unwrap_or(0)
                    );
                    added_ips.push(ip_str.clone());
                }
            }
        } else {
            let ports_desc: Vec<String> = matched_ports.iter().map(|p| p.to_nft_string()).collect();
            let ports_str = ports_desc.join(",");
            for ip_str in &response_ips {
                let ttl = safe_ttl_map.get(ip_str).copied();
                let mut new_ports = Vec::new();
                for pr in &matched_ports {
                    let cache_key = system::format_ip_port_cache_key(ip_str, pr);
                    nft_keys_for_cache.push(cache_key.clone());
                    let (inserted, evicted) =
                        locked_ips.insert_for_domain(cache_key, &domain, ttl);
                    evicted_keys.extend(evicted);
                    if inserted {
                        new_ports.push(pr.clone());
                    }
                }
                if !new_ports.is_empty() {
                    println!(
                        "[DNS Answer Whitelisted] Dynamically allowing IP: {} ports: {} (ttl={}s)",
                        ip_str,
                        ports_str,
                        ttl.map(|d| d.as_secs()).unwrap_or(0)
                    );
                    added_ports.push((ip_str.clone(), new_ports));
                }
            }
        }
    }

    if !added_ips.is_empty() || !added_ports.is_empty() || !evicted_keys.is_empty() {
        let eff_id = ctx.effective_instance_id.clone();
        let dry_run = ctx.is_dry_run;
        let _nft_guard = ctx.nft_apply_lock.lock().await;
        let _ = webergency_stack_core::rt::spawn_blocking(move || {
            apply_nft_set_updates(&eff_id, &added_ips, &added_ports, &evicted_keys, dry_run);
        })
        .await;
    }

    if !response_ips.is_empty()
        && let Some(min_ttl) = safe_ttl_map.values().copied().min()
    {
        let mut dc = ctx.dns_cache.lock().unwrap_or_else(|p| p.into_inner());
        if dc.len() >= MAX_DNS_CACHE_ENTRIES && !dc.contains_key(&cache_key) {
            let now = std::time::Instant::now();
            dc.retain(|_, v| now < v.expires_at);
            if dc.len() >= MAX_DNS_CACHE_ENTRIES {
                dc.clear();
            }
        }
        dc.insert(
            cache_key,
            CachedDnsEntry {
                response_bytes: resp_bytes.clone(),
                expires_at: std::time::Instant::now() + min_ttl,
                nft_keys: nft_keys_for_cache,
            },
        );
    }

    write_egress_event_cached(
        &ctx,
        "DNS",
        "ALLOWED",
        "domain",
        &domain,
        "ips",
        &response_ips.join(","),
        &src.to_string(),
    );

    Some(resp_bytes)
}

#[cfg(test)]
mod ssrf_tests {
    use super::*;

    #[test]
    fn filters_private_and_metadata_dns_answers_unless_explicitly_allowed() {
        let answers = vec![
            "169.254.169.254".to_string(),
            "127.0.0.1".to_string(),
            "10.0.0.5".to_string(),
            "::ffff:169.254.169.254".to_string(),
            "fe80::1".to_string(),
            "fc00::1".to_string(),
            "93.184.216.34".to_string(),
        ];
        let (safe, blocked) = filter_ssrf_dns_answers(&answers, true, &[]);
        assert_eq!(safe, vec!["93.184.216.34".to_string()]);
        assert_eq!(blocked.len(), 6);

        // Explicit CIDR override allows only that private subnet
        let explicit = vec!["10.0.0.0/8".to_string()];
        let (safe2, blocked2) = filter_ssrf_dns_answers(&answers, true, &explicit);
        assert_eq!(
            safe2,
            vec!["10.0.0.5".to_string(), "93.184.216.34".to_string()]
        );
        assert!(blocked2.contains(&"169.254.169.254".to_string()));
        assert!(!blocked2.contains(&"10.0.0.5".to_string()));

        // Opt-out passes all through
        let (safe3, blocked3) = filter_ssrf_dns_answers(&answers, false, &[]);
        assert_eq!(safe3.len(), answers.len());
        assert!(blocked3.is_empty());
    }

    #[test]
    fn parses_dns_answers_with_ttl_for_a_and_aaaa() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0]);
        buf.push(1);
        buf.extend_from_slice(b"a");
        buf.push(3);
        buf.extend_from_slice(b"com");
        buf.push(0);
        buf.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // A record TTL=120s
        buf.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 1, 2, 3, 4]);
        // AAAA record TTL=600s
        buf.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x02, 0x58, 0x00, 0x10]);
        buf.extend_from_slice(&"2001:db8::9".parse::<std::net::Ipv6Addr>().unwrap().octets());

        let parsed = parse_dns_answers_with_ttl(&buf);
        assert_eq!(
            parsed,
            vec![
                ("1.2.3.4".to_string(), 120),
                ("2001:db8::9".to_string(), 600),
            ]
        );
    }
}
