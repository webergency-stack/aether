use crate::system::manifest::IngressConfig;
use crate::system::utils::{find_cert_dir_for_domain, get_sandbox_ips};
use std::collections::HashMap;
use std::fs;
use std::process::Command;

pub fn format_hash_directive(hash: Option<&str>) -> Option<String> {
    let hash_raw = hash?.trim();

    if (hash_raw.is_empty()
        || hash_raw.eq_ignore_ascii_case("round-robin")
        || hash_raw.eq_ignore_ascii_case("none"))
    {
        return None;
    }

    let lower = hash_raw.to_lowercase();

    if (lower == "ip" || lower == "remote_addr" || lower == "binary_remote_addr") {
        return Some("    hash $binary_remote_addr consistent;\n".to_string());
    }

    if (lower == "uri" || lower == "request_uri" || lower == "url" || lower == "path") {
        return Some("    hash $request_uri consistent;\n".to_string());
    }

    if (lower.starts_with("header:")) {
        let header_name = &hash_raw[7..].trim();
        let sanitized: String = header_name
            .chars()
            .map(|c| if (c == '-') { '_' } else { c })
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
            .to_lowercase();

        if (!sanitized.is_empty()) {
            return Some(format!("    hash $http_{} consistent;\n", sanitized));
        }
    }

    if (lower.starts_with("cookie:")) {
        let cookie_name = &hash_raw[7..].trim();
        let sanitized: String = cookie_name
            .chars()
            .map(|c| if (c == '-') { '_' } else { c })
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<String>()
            .to_lowercase();

        if (!sanitized.is_empty()) {
            return Some(format!("    hash $cookie_{} consistent;\n", sanitized));
        }
    }

    if let Some(stripped) = hash_raw.strip_prefix('$') {
        let var_clean: String = stripped
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();

        return Some(format!("    hash ${} consistent;\n", var_clean));
    }

    None
}

fn upstream_server_line(
    ip: &str,
    port: u16,
    index: usize,
    down_replicas: &[usize],
    backup: bool,
) -> String {
    let mut line = format!("    server {}:{}", ip, port);
    if down_replicas.contains(&index) {
        line.push_str(" down");
    }
    if backup {
        line.push_str(" backup");
    }
    line.push_str(";\n");
    line
}

/// Replica indexes that failed a health probe and must not receive traffic.
pub fn down_indexes_from_probe(results: &[(usize, bool)]) -> Vec<usize> {
    let mut down: Vec<usize> = results
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(idx, _)| *idx)
        .collect();
    down.sort_unstable();
    down
}

/// A configured health check must finish before Nginx lists the replica as active.
pub fn defer_nginx_until_probe(has_health_check: bool) -> bool {
    has_health_check
}

pub fn validate_nginx_rate_limit(rate: &str) -> Result<(), String> {
    let digits = rate
        .strip_suffix("r/s")
        .or_else(|| rate.strip_suffix("r/m"))
        .ok_or_else(|| {
            format!(
                "Invalid Nginx rate_limit '{}': must match ^\\d+r/[sm]$",
                rate
            )
        })?;
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "Invalid Nginx rate_limit '{}': must match ^\\d+r/[sm]$",
            rate
        ));
    }
    Ok(())
}

pub fn validate_nginx_body_size(size: &str) -> Result<(), String> {
    if size.is_empty() {
        return Err("Nginx client_max_body_size cannot be empty".to_string());
    }
    let digits = size
        .strip_suffix(['k', 'K', 'm', 'M', 'g', 'G'])
        .unwrap_or(size);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "Invalid Nginx client_max_body_size '{}': must match ^\\d+[kKmMgG]?$",
            size
        ));
    }
    Ok(())
}

pub fn validate_nginx_server_name(server_name: &str) -> Result<(), String> {
    if server_name.is_empty() || server_name.len() > 253 {
        return Err(format!("Invalid Nginx server_name '{}'", server_name));
    }
    if server_name.starts_with('-')
        || server_name.starts_with('.')
        || server_name.ends_with('-')
        || server_name.ends_with('.')
        || server_name.contains("..")
    {
        return Err(format!("Invalid Nginx server_name '{}'", server_name));
    }
    if !server_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '*')
    {
        return Err(format!(
            "Nginx server_name '{}' contains disallowed characters",
            server_name
        ));
    }
    Ok(())
}

pub fn validate_nginx_parameters(
    instance_id: &str,
    ports: &HashMap<String, String>,
    ingress: Option<&IngressConfig>,
) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    if let Some(ing) = ingress {
        if let Some(ref rate) = ing.rate_limit {
            validate_nginx_rate_limit(rate)?;
        }
        if let Some(ref max_body) = ing.client_max_body_size {
            validate_nginx_body_size(max_body)?;
        }
    }
    for (port_key, domain_url) in ports {
        if let Some(var_name) = port_key.strip_prefix('$') {
            crate::system::utils::validate_safe_identifier(var_name)?;
        } else {
            let p = port_key
                .parse::<u16>()
                .map_err(|_| format!("Invalid port key '{}' in ports map", port_key))?;
            if p == 0 {
                return Err("Port number in ports map cannot be 0".to_string());
            }
        }
        let server_name = domain_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        if !server_name.contains('$') {
            validate_nginx_server_name(server_name)?;
        }
    }
    Ok(())
}

pub fn generate_nginx_config(
    instance_id: &str,
    sandbox_id: u32,
    ports: &HashMap<String, String>,
    ingress: Option<&IngressConfig>,
    replicas: Option<&crate::system::manifest::ReplicasConfig>,
    replica_sandboxes: Option<&[u32]>,
) -> Option<String> {
    generate_nginx_config_with_health(
        instance_id,
        sandbox_id,
        ports,
        ingress,
        replicas,
        replica_sandboxes,
        &[],
    )
}

pub fn generate_nginx_config_with_health(
    instance_id: &str,
    sandbox_id: u32,
    ports: &HashMap<String, String>,
    ingress: Option<&IngressConfig>,
    replicas: Option<&crate::system::manifest::ReplicasConfig>,
    replica_sandboxes: Option<&[u32]>,
    down_replicas: &[usize],
) -> Option<String> {
    if let Err(e) = validate_nginx_parameters(instance_id, ports, ingress) {
        eprintln!(
            "Invalid Nginx configuration parameters for '{}': {}",
            instance_id, e
        );
        return None;
    }

    let (_, container_ip) = get_sandbox_ips(sandbox_id);
    let mut blocks = Vec::new();

    let safe_instance_id: String = instance_id
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();

    // Prepare ingress-level directives
    let mut rate_limit_zones = Vec::new();
    let mut location_extra = String::new();
    let mut server_extra = String::new();

    if let Some(ing) = ingress {
        if let Some(ref rate) = ing.rate_limit {
            let burst = ing.burst.unwrap_or(10);
            let zone_name = format!("rate_{}", safe_instance_id);
            rate_limit_zones.push(format!(
                "limit_req_zone $binary_remote_addr zone={}:10m rate={};",
                zone_name, rate
            ));
            location_extra.push_str(&format!(
                "        limit_req zone={} burst={} nodelay;\n",
                zone_name, burst
            ));
        }

        if ing.websocket == Some(true) {
            location_extra.push_str("        proxy_http_version 1.1;\n");
            location_extra.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
            location_extra.push_str("        proxy_set_header Connection \"upgrade\";\n");
        }

        if let Some(ref max_body) = ing.client_max_body_size {
            server_extra.push_str(&format!("    client_max_body_size {};\n", max_body));
        }

        if let Some(timeout) = ing.proxy_timeout_seconds {
            location_extra.push_str(&format!("        proxy_read_timeout {}s;\n", timeout));
            location_extra.push_str(&format!("        proxy_send_timeout {}s;\n", timeout));
        }
    }

    let rate_limit_zones_header = if rate_limit_zones.is_empty() {
        String::new()
    } else {
        format!("{}\n\n", rate_limit_zones.join("\n"))
    };

    for (port_key, domain_url) in ports {
        let resolved_port = port_key.clone();
        let resolved_domain = domain_url.clone();

        let server_name = resolved_domain
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');

        if server_name.contains('$') {
            continue;
        }

        let Ok(base_port_num) = resolved_port.parse::<u16>() else {
            continue;
        };

        let endpoints: Vec<(String, u16)> = if let Some(rep) = replicas {
            let count = std::cmp::max(rep.count, 1);
            let step = rep.port_step;

            if count > 1 && rep.mode == "pod" {
                (0..count)
                    .map(|idx| {
                        let s_id = replica_sandboxes
                            .and_then(|sbxs| sbxs.get(idx as usize).copied())
                            .unwrap_or(sandbox_id + idx);
                        let (_, pod_ip) = get_sandbox_ips(s_id);
                        let port = base_port_num + (idx as u16 * step);
                        (pod_ip, port)
                    })
                    .collect()
            } else if count > 1 && rep.mode == "process" {
                (0..count)
                    .map(|idx| {
                        let port = base_port_num + (idx as u16 * step);
                        (container_ip.clone(), port)
                    })
                    .collect()
            } else {
                vec![(container_ip.clone(), base_port_num)]
            }
        } else {
            vec![(container_ip.clone(), base_port_num)]
        };

        let hash_line = replicas.and_then(|r| format_hash_directive(r.hash.as_deref()));
        let is_two_tier = hash_line.is_some() || endpoints.len() > 1;

        let (upstream_block, primary_upstream_name, fallback_location_block, error_page_line) =
            if is_two_tier {
                let tier1_name = format!("aether_up_{}_{}", safe_instance_id, resolved_port);
                let tier2_name = format!("aether_retry_{}_{}", safe_instance_id, resolved_port);

                let mut t1_servers = String::new();
                if let Some(ref h) = hash_line {
                    t1_servers.push_str(h);
                }
                for (index, (ip, port)) in endpoints.iter().enumerate() {
                    t1_servers.push_str(&upstream_server_line(
                        ip,
                        *port,
                        index,
                        down_replicas,
                        false,
                    ));
                }

                let mut t2_servers = String::new();
                for (index, (ip, port)) in endpoints.iter().enumerate() {
                    t2_servers.push_str(&upstream_server_line(
                        ip,
                        *port,
                        index,
                        down_replicas,
                        false,
                    ));
                }
                for _ in 0..3 {
                    t2_servers.push_str("    server 127.0.0.9:9 backup;\n");
                    for (index, (ip, port)) in endpoints.iter().enumerate() {
                        t2_servers.push_str(&upstream_server_line(
                            ip,
                            *port,
                            index,
                            down_replicas,
                            true,
                        ));
                    }
                }
                t2_servers.push_str("    server 127.0.0.9:9 backup;\n");

                let upstreams = format!(
                    "upstream {} {{\n{}}}\n\nupstream {} {{\n{}}}",
                    tier1_name, t1_servers, tier2_name, t2_servers
                );

                let fallback_loc = format!(
                    "    location @retry_fallback {{\n\
                \x20       proxy_pass http://{};\n\
                \x20       proxy_connect_timeout 1s;\n\
                \x20       proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;\n\
                \x20       proxy_next_upstream_timeout 12s;\n\
                \x20       proxy_next_upstream_tries 20;\n\
                \x20       proxy_intercept_errors on;\n\
                \x20       error_page 502 503 504 =503 @service_unavailable;\n\
                \x20       proxy_set_header Host $host;\n\
                \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                {}\
                \x20   }}\n",
                    tier2_name, location_extra
                );

                let err_line = "        proxy_intercept_errors on;\n        error_page 502 503 504 = @retry_fallback;\n";

                (upstreams, tier1_name, fallback_loc, err_line)
            } else {
                let upstream_name = format!("aether_up_{}_{}", safe_instance_id, resolved_port);
                let mut upstream_servers = String::new();
                upstream_servers.push_str(&upstream_server_line(
                    &container_ip,
                    base_port_num,
                    0,
                    down_replicas,
                    false,
                ));

                for _ in 0..9 {
                    upstream_servers.push_str("    server 127.0.0.9:9 backup;\n");
                    upstream_servers.push_str(&upstream_server_line(
                        &container_ip,
                        base_port_num,
                        0,
                        down_replicas,
                        true,
                    ));
                }
                upstream_servers.push_str("    server 127.0.0.9:9 backup;\n");

                let upstream_block = format!(
                    "upstream {} {{\n\
                {}\
                }}",
                    upstream_name, upstream_servers
                );

                let err_line = "        proxy_intercept_errors on;\n        error_page 502 503 504 =503 @service_unavailable;\n";

                (upstream_block, upstream_name, String::new(), err_line)
            };

        let is_https = domain_url.starts_with("https://");
        if is_https {
            let cert_dir_opt = find_cert_dir_for_domain(server_name);
            if let Some(cert_dir) = cert_dir_opt {
                let cert_path = format!("/etc/letsencrypt/live/{}/fullchain.pem", cert_dir);
                let key_path = format!("/etc/letsencrypt/live/{}/privkey.pem", cert_dir);

                blocks.push(format!(
                    "{}\n\
                    \n\
                    server {{\n\
                    \x20   listen 80;\n\
                    \x20   server_name {};\n\
                    \x20   return 301 https://$host$request_uri;\n\
                    }}\n\
                    \n\
                    server {{\n\
                    \x20   listen 443 ssl;\n\
                    \x20   http2 on;\n\
                    \x20   server_name {};\n\
                    {}\
                    \x20   ssl_certificate {};\n\
                    \x20   ssl_certificate_key {};\n\
                    \n\
                    \x20   # Security Headers\n\
                    \x20   add_header X-Content-Type-Options \"nosniff\" always;\n\
                    \x20   add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
                    \x20   add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
                    \x20   add_header X-XSS-Protection \"1; mode=block\" always;\n\
                    \n\
                    \x20   # Asset Compression\n\
                    \x20   gzip on;\n\
                    \x20   gzip_vary on;\n\
                    \x20   gzip_proxied any;\n\
                    \x20   gzip_comp_level 6;\n\
                    \x20   gzip_types text/plain text/css text/xml application/json application/javascript application/rss+xml image/svg+xml;\n\
                    \n\
                    \x20   location / {{\n\
                    \x20       proxy_pass http://{};\n\
                    \x20       proxy_connect_timeout 1s;\n\
                    \x20       proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;\n\
                    \x20       proxy_next_upstream_tries 2;\n\
                    \x20       proxy_next_upstream_timeout 500ms;\n\
                    {}\
                    \x20       proxy_set_header Host $host;\n\
                    \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                    \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                    \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                    {}\
                    \x20   }}\n\
                    \n\
                    {}\
                    \x20   location @service_unavailable {{\n\
                    \x20       default_type text/plain;\n\
                    \x20       return 503 \"Service Unavailable\";\n\
                    \x20   }}\n\
                    }}",
                    upstream_block, server_name, server_name, server_extra, cert_path, key_path, primary_upstream_name, error_page_line, location_extra, fallback_location_block
                ));
            } else {
                eprintln!(
                    "Warning: No certificate found for '{}', falling back to HTTP-only proxy",
                    server_name
                );
                blocks.push(format!(
                    "{}\n\
                    \n\
                    server {{\n\
                    \x20   listen 80;\n\
                    \x20   server_name {};\n\
                    {}\
                    \n\
                    \x20   # Security Headers\n\
                    \x20   add_header X-Content-Type-Options \"nosniff\" always;\n\
                    \x20   add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
                    \x20   add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
                    \x20   add_header X-XSS-Protection \"1; mode=block\" always;\n\
                    \n\
                    \x20   # Asset Compression\n\
                    \x20   gzip on;\n\
                    \x20   gzip_vary on;\n\
                    \x20   gzip_proxied any;\n\
                    \x20   gzip_comp_level 6;\n\
                    \x20   gzip_types text/plain text/css text/xml application/json application/javascript application/rss+xml image/svg+xml;\n\
                    \n\
                    \x20   location / {{\n\
                    \x20       proxy_pass http://{};\n\
                    \x20       proxy_connect_timeout 1s;\n\
                    \x20       proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;\n\
                    \x20       proxy_next_upstream_tries 2;\n\
                    \x20       proxy_next_upstream_timeout 500ms;\n\
                    {}\
                    \x20       proxy_set_header Host $host;\n\
                    \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                    \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                    \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                    {}\
                    \x20   }}\n\
                    \n\
                    {}\
                    \x20   location @service_unavailable {{\n\
                    \x20       default_type text/plain;\n\
                    \x20       return 503 \"Service Unavailable\";\n\
                    \x20   }}\n\
                    }}",
                    upstream_block, server_name, server_extra, primary_upstream_name, error_page_line, location_extra, fallback_location_block
                ));
            }
        } else {
            blocks.push(format!(
                "{}\n\
                \n\
                server {{\n\
                \x20   listen 80;\n\
                \x20   server_name {};\n\
                {}\
                \n\
                \x20   # Security Headers\n\
                \x20   add_header X-Content-Type-Options \"nosniff\" always;\n\
                \x20   add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
                \x20   add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
                \x20   add_header X-XSS-Protection \"1; mode=block\" always;\n\
                \n\
                \x20   # Asset Compression\n\
                \x20   gzip on;\n\
                \x20   gzip_vary on;\n\
                \x20   gzip_proxied any;\n\
                \x20   gzip_comp_level 6;\n\
                \x20   gzip_types text/plain text/css text/xml application/json application/javascript application/rss+xml image/svg+xml;\n\
                \n\
                \x20   location / {{\n\
                \x20       proxy_pass http://{};\n\
                \x20       proxy_connect_timeout 1s;\n\
                \x20       proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;\n\
                \x20       proxy_next_upstream_tries 2;\n\
                \x20       proxy_next_upstream_timeout 500ms;\n\
                {}\
                \x20       proxy_set_header Host $host;\n\
                \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                {}\
                \x20   }}\n\
                \n\
                {}\
                \x20   location @service_unavailable {{\n\
                \x20       default_type text/plain;\n\
                \x20       return 503 \"Service Unavailable\";\n\
                \x20   }}\n\
                }}",
                upstream_block, server_name, server_extra, primary_upstream_name, error_page_line, location_extra, fallback_location_block
            ));
        }
    }

    if blocks.is_empty() {
        return None;
    }

    Some(format!(
        "# Auto-generated by Aether for pod: {} (sandbox_id: {})\n# DO NOT EDIT — this file is overwritten on every pod start.\n\n{}{}\n",
        instance_id,
        sandbox_id,
        rate_limit_zones_header,
        blocks.join("\n\n")
    ))
}

const SECURITY_HEADERS_BLOCK: &str = "\
    add_header X-Content-Type-Options \"nosniff\" always;\n\
    add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
    add_header X-XSS-Protection \"1; mode=block\" always;\n";

const GZIP_BLOCK: &str = "\
    gzip on;\n\
    gzip_vary on;\n\
    gzip_proxied any;\n\
    gzip_comp_level 6;\n\
    gzip_types text/plain text/css text/xml application/json application/javascript application/rss+xml image/svg+xml;\n";

fn validate_static_root_for_nginx(path: &std::path::Path) -> Result<String, String> {
    let s = path.to_string_lossy();
    if s.is_empty()
        || s.chars()
            .any(|c| c.is_control() || matches!(c, ';' | '{' | '}' | '"' | '\'' | '\n' | '\r'))
    {
        return Err(format!("Invalid static root path '{}'", s));
    }
    Ok(s.to_string())
}

fn build_ingress_directives(
    safe_instance_id: &str,
    ingress: Option<&IngressConfig>,
) -> (String, String, String) {
    let mut rate_limit_zones = Vec::new();
    let mut location_extra = String::new();
    let mut server_extra = String::new();

    if let Some(ing) = ingress {
        if let Some(ref rate) = ing.rate_limit {
            let burst = ing.burst.unwrap_or(10);
            let zone_name = format!("rate_{}", safe_instance_id);
            rate_limit_zones.push(format!(
                "limit_req_zone $binary_remote_addr zone={}:10m rate={};",
                zone_name, rate
            ));
            location_extra.push_str(&format!(
                "        limit_req zone={} burst={} nodelay;\n",
                zone_name, burst
            ));
        }

        if ing.websocket == Some(true) {
            location_extra.push_str("        proxy_http_version 1.1;\n");
            location_extra.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
            location_extra.push_str("        proxy_set_header Connection \"upgrade\";\n");
        }

        if let Some(ref max_body) = ing.client_max_body_size {
            server_extra.push_str(&format!("    client_max_body_size {};\n", max_body));
        }

        if let Some(timeout) = ing.proxy_timeout_seconds {
            location_extra.push_str(&format!("        proxy_read_timeout {}s;\n", timeout));
            location_extra.push_str(&format!("        proxy_send_timeout {}s;\n", timeout));
        }
    }

    let rate_limit_zones_header = if rate_limit_zones.is_empty() {
        String::new()
    } else {
        format!("{}\n\n", rate_limit_zones.join("\n"))
    };

    (rate_limit_zones_header, server_extra, location_extra)
}

fn format_immutable_headers_block() -> String {
    "\
        add_header Cache-Control \"public, max-age=31536000, immutable\" always;\n\
        add_header X-Content-Type-Options \"nosniff\" always;\n\
        add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
        add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
        add_header X-XSS-Protection \"1; mode=block\" always;\n"
        .to_string()
}

fn render_static_locations(
    static_root: &str,
    static_cfg: &crate::system::manifest::StaticConfig,
    fallback_target: Option<&str>,
    rate_limit_line: &str,
) -> (String, bool) {
    let mut routes = static_cfg.routes.clone();
    // Longest prefix first so specific paths like /_nuxt take precedence over /
    routes.sort_by(|a, b| b.path.len().cmp(&a.path.len()));

    let mut out = String::new();
    let mut has_root_route = false;

    for route in &routes {
        let headers = if route.immutable {
            format_immutable_headers_block()
        } else {
            String::new()
        };
        if route.path == "/" {
            has_root_route = true;
            let try_files = match fallback_target {
                Some(target) => format!("try_files $uri $uri/index.html {};", target),
                None if static_cfg.spa || route.spa => {
                    "try_files $uri $uri/ /index.html;".to_string()
                }
                None => "try_files $uri $uri/ =404;".to_string(),
            };
            out.push_str(&format!(
                "    location / {{\n\
                \x20       root {};\n\
                \x20       index index.html;\n\
                {}{}\
                \x20       {}\n\
                \x20   }}\n",
                static_root, rate_limit_line, headers, try_files
            ));
        } else {
            let loc_path = format!("{}/", route.path.trim_end_matches('/'));
            let try_files = match fallback_target {
                Some(target) => format!("try_files $uri {};", target),
                None if route.spa => format!("try_files $uri $uri/ {}/index.html;", route.path.trim_end_matches('/')),
                None => "try_files $uri =404;".to_string(),
            };
            out.push_str(&format!(
                "    location {} {{\n\
                \x20       root {};\n\
                {}{}\
                \x20       {}\n\
                \x20   }}\n",
                loc_path, static_root, rate_limit_line, headers, try_files
            ));
        }
    }

    (out, has_root_route)
}

fn render_server_blocks_for_domain(
    domain_url: &str,
    server_name: &str,
    server_extra: &str,
    preamble: &str,
    body: &str,
) -> String {
    let is_https = domain_url.starts_with("https://");
    if is_https {
        if let Some(cert_dir) = find_cert_dir_for_domain(server_name) {
            let cert_path = format!("/etc/letsencrypt/live/{}/fullchain.pem", cert_dir);
            let key_path = format!("/etc/letsencrypt/live/{}/privkey.pem", cert_dir);
            return format!(
                "{}server {{\n\
                \x20   listen 80;\n\
                \x20   server_name {};\n\
                \x20   return 301 https://$host$request_uri;\n\
                }}\n\
                \n\
                server {{\n\
                \x20   listen 443 ssl;\n\
                \x20   http2 on;\n\
                \x20   server_name {};\n\
                {}\
                \x20   ssl_certificate {};\n\
                \x20   ssl_certificate_key {};\n\
                \n\
                \x20   # Security Headers\n\
                {}\
                \n\
                \x20   # Asset Compression\n\
                {}\
                \n\
                {}\
                }}",
                preamble,
                server_name,
                server_name,
                server_extra,
                cert_path,
                key_path,
                SECURITY_HEADERS_BLOCK,
                GZIP_BLOCK,
                body
            );
        } else {
            eprintln!(
                "Warning: No certificate found for '{}', falling back to HTTP-only proxy",
                server_name
            );
        }
    }

    format!(
        "{}server {{\n\
        \x20   listen 80;\n\
        \x20   server_name {};\n\
        {}\
        \n\
        \x20   # Security Headers\n\
        {}\
        \n\
        \x20   # Asset Compression\n\
        {}\
        \n\
        {}\
        }}",
        preamble,
        server_name,
        server_extra,
        SECURITY_HEADERS_BLOCK,
        GZIP_BLOCK,
        body
    )
}

pub fn generate_nginx_config_for_sandbox(
    instance_id: &str,
    sb: &crate::system::registry::SandboxRegistryConfig,
    down_replicas: &[usize],
) -> Option<String> {
    if sb.is_pure_static() {
        let static_cfg = sb.static_config.as_ref()?;
        let static_root_path = crate::system::static_assets::static_link_path(instance_id);
        return generate_pure_static_nginx_config(
            instance_id,
            &sb.ports,
            sb.ingress.as_ref(),
            static_cfg,
            &static_root_path,
        );
    }

    if sb.has_static_assets() {
        let static_cfg = sb.static_config.as_ref()?;
        let static_root_path = crate::system::static_assets::static_link_path(instance_id);
        return generate_hybrid_nginx_config(
            instance_id,
            sb.id,
            &sb.ports,
            sb.ingress.as_ref(),
            sb.replicas.as_ref(),
            sb.replica_sandboxes.as_deref(),
            down_replicas,
            static_cfg,
            &static_root_path,
        );
    }

    generate_nginx_config_with_health(
        instance_id,
        sb.id,
        &sb.ports,
        sb.ingress.as_ref(),
        sb.replicas.as_ref(),
        sb.replica_sandboxes.as_deref(),
        down_replicas,
    )
}

pub fn generate_pure_static_nginx_config(
    instance_id: &str,
    ports: &HashMap<String, String>,
    ingress: Option<&IngressConfig>,
    static_cfg: &crate::system::manifest::StaticConfig,
    static_root_path: &std::path::Path,
) -> Option<String> {
    if crate::system::utils::validate_safe_identifier(instance_id).is_err() {
        return None;
    }
    if let Some(ing) = ingress {
        if let Some(ref rate) = ing.rate_limit
            && validate_nginx_rate_limit(rate).is_err()
        {
            return None;
        }
        if let Some(ref max_body) = ing.client_max_body_size
            && validate_nginx_body_size(max_body).is_err()
        {
            return None;
        }
    }
    for route in &static_cfg.routes {
        if crate::system::manifest::validate_static_url_path(&route.path).is_err()
            || crate::system::manifest::validate_static_dir(&route.dir).is_err()
        {
            return None;
        }
    }
    let static_root = validate_static_root_for_nginx(static_root_path).ok()?;

    let mut domains: Vec<String> = Vec::new();
    if let Some(ref d) = static_cfg.domain {
        let trimmed = d.trim();
        if !trimmed.is_empty() && !trimmed.contains('$') {
            domains.push(trimmed.to_string());
        }
    }
    for d in ports.values() {
        let trimmed = d.trim();
        if !trimmed.is_empty()
            && !trimmed.contains('$')
            && !domains.iter().any(|x| x == trimmed)
        {
            domains.push(trimmed.to_string());
        }
    }

    if domains.is_empty() {
        return None;
    }

    let safe_instance_id: String = instance_id
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    let (rate_limit_zones_header, server_extra, _location_extra) =
        build_ingress_directives(&safe_instance_id, ingress);
    let rate_limit_line = if let Some(ing) = ingress
        && ing.rate_limit.is_some()
    {
        let burst = ing.burst.unwrap_or(10);
        format!(
            "        limit_req zone=rate_{} burst={} nodelay;\n",
            safe_instance_id, burst
        )
    } else {
        String::new()
    };

    let (locations, has_root) =
        render_static_locations(&static_root, static_cfg, None, &rate_limit_line);
    let mut body = format!("    root {};\n\n{}", static_root, locations);
    if !has_root {
        let fallback = if static_cfg.spa {
            "try_files $uri $uri/ /index.html;"
        } else {
            "try_files $uri $uri/ =404;"
        };
        body.push_str(&format!(
            "\n    location / {{\n        root {};\n        index index.html;\n{}        {}\n    }}\n",
            static_root, rate_limit_line, fallback
        ));
    }

    let mut blocks = Vec::new();
    for domain_url in &domains {
        let server_name = domain_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        if validate_nginx_server_name(server_name).is_err() {
            return None;
        }
        blocks.push(render_server_blocks_for_domain(
            domain_url,
            server_name,
            &server_extra,
            "",
            &body,
        ));
    }

    Some(format!(
        "# Auto-generated by Aether for static site: {}\n# DO NOT EDIT — this file is overwritten on every deploy.\n\n{}{}\n",
        instance_id,
        rate_limit_zones_header,
        blocks.join("\n\n")
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn generate_hybrid_nginx_config(
    instance_id: &str,
    sandbox_id: u32,
    ports: &HashMap<String, String>,
    ingress: Option<&IngressConfig>,
    replicas: Option<&crate::system::manifest::ReplicasConfig>,
    replica_sandboxes: Option<&[u32]>,
    down_replicas: &[usize],
    static_cfg: &crate::system::manifest::StaticConfig,
    static_root_path: &std::path::Path,
) -> Option<String> {
    if validate_nginx_parameters(instance_id, ports, ingress).is_err() {
        return None;
    }
    for route in &static_cfg.routes {
        if crate::system::manifest::validate_static_url_path(&route.path).is_err()
            || crate::system::manifest::validate_static_dir(&route.dir).is_err()
        {
            return None;
        }
    }
    let static_root = validate_static_root_for_nginx(static_root_path).ok()?;

    let (_, container_ip) = get_sandbox_ips(sandbox_id);
    let safe_instance_id: String = instance_id
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    let (rate_limit_zones_header, server_extra, location_extra) =
        build_ingress_directives(&safe_instance_id, ingress);
    let rate_limit_line = if let Some(ing) = ingress
        && ing.rate_limit.is_some()
    {
        let burst = ing.burst.unwrap_or(10);
        format!(
            "        limit_req zone=rate_{} burst={} nodelay;\n",
            safe_instance_id, burst
        )
    } else {
        String::new()
    };

    let (static_locations, has_root_route) = render_static_locations(
        &static_root,
        static_cfg,
        Some("@aether_backend"),
        &rate_limit_line,
    );

    let mut blocks = Vec::new();
    for (port_key, domain_url) in ports {
        let server_name = domain_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        if server_name.contains('$') {
            continue;
        }
        let Ok(base_port_num) = port_key.parse::<u16>() else {
            continue;
        };

        let endpoints: Vec<(String, u16)> = if let Some(rep) = replicas {
            let count = std::cmp::max(rep.count, 1);
            let step = rep.port_step;
            if count > 1 && rep.mode == "pod" {
                (0..count)
                    .map(|idx| {
                        let s_id = replica_sandboxes
                            .and_then(|sbxs| sbxs.get(idx as usize).copied())
                            .unwrap_or(sandbox_id + idx);
                        let (_, pod_ip) = get_sandbox_ips(s_id);
                        (pod_ip, base_port_num + (idx as u16 * step))
                    })
                    .collect()
            } else if count > 1 && rep.mode == "process" {
                (0..count)
                    .map(|idx| (container_ip.clone(), base_port_num + (idx as u16 * step)))
                    .collect()
            } else {
                vec![(container_ip.clone(), base_port_num)]
            }
        } else {
            vec![(container_ip.clone(), base_port_num)]
        };

        let hash_line = replicas.and_then(|r| format_hash_directive(r.hash.as_deref()));
        let is_two_tier = hash_line.is_some() || endpoints.len() > 1;

        let (upstream_block, primary_upstream_name, fallback_location_block, error_page_line) =
            if is_two_tier {
                let tier1_name = format!("aether_up_{}_{}", safe_instance_id, port_key);
                let tier2_name = format!("aether_retry_{}_{}", safe_instance_id, port_key);
                let mut t1_servers = String::new();
                if let Some(ref h) = hash_line {
                    t1_servers.push_str(h);
                }
                for (index, (ip, port)) in endpoints.iter().enumerate() {
                    t1_servers.push_str(&upstream_server_line(ip, *port, index, down_replicas, false));
                }
                let mut t2_servers = String::new();
                for (index, (ip, port)) in endpoints.iter().enumerate() {
                    t2_servers.push_str(&upstream_server_line(ip, *port, index, down_replicas, false));
                }
                for _ in 0..3 {
                    t2_servers.push_str("    server 127.0.0.9:9 backup;\n");
                    for (index, (ip, port)) in endpoints.iter().enumerate() {
                        t2_servers.push_str(&upstream_server_line(ip, *port, index, down_replicas, true));
                    }
                }
                t2_servers.push_str("    server 127.0.0.9:9 backup;\n");
                let upstreams = format!(
                    "upstream {} {{\n{}}}\n\nupstream {} {{\n{}}}",
                    tier1_name, t1_servers, tier2_name, t2_servers
                );
                let fallback_loc = format!(
                    "    location @retry_fallback {{\n\
                    \x20       proxy_pass http://{};\n\
                    \x20       proxy_connect_timeout 1s;\n\
                    \x20       proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;\n\
                    \x20       proxy_next_upstream_timeout 12s;\n\
                    \x20       proxy_next_upstream_tries 20;\n\
                    \x20       proxy_intercept_errors on;\n\
                    \x20       error_page 502 503 504 =503 @service_unavailable;\n\
                    \x20       proxy_set_header Host $host;\n\
                    \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                    \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                    \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                    {}\
                    \x20   }}\n",
                    tier2_name, location_extra
                );
                (
                    upstreams,
                    tier1_name,
                    fallback_loc,
                    "        proxy_intercept_errors on;\n        error_page 502 503 504 = @retry_fallback;\n",
                )
            } else {
                let upstream_name = format!("aether_up_{}_{}", safe_instance_id, port_key);
                let mut upstream_servers = String::new();
                upstream_servers.push_str(&upstream_server_line(&container_ip, base_port_num, 0, down_replicas, false));
                for _ in 0..9 {
                    upstream_servers.push_str("    server 127.0.0.9:9 backup;\n");
                    upstream_servers.push_str(&upstream_server_line(&container_ip, base_port_num, 0, down_replicas, true));
                }
                upstream_servers.push_str("    server 127.0.0.9:9 backup;\n");
                (
                    format!("upstream {} {{\n{}}}", upstream_name, upstream_servers),
                    upstream_name,
                    String::new(),
                    "        proxy_intercept_errors on;\n        error_page 502 503 504 =503 @service_unavailable;\n",
                )
            };

        let proxy_directives = format!(
            "        proxy_pass http://{};\n\
            \x20       proxy_connect_timeout 1s;\n\
            \x20       proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;\n\
            \x20       proxy_next_upstream_tries 2;\n\
            \x20       proxy_next_upstream_timeout 500ms;\n\
            {}\
            \x20       proxy_set_header Host $host;\n\
            \x20       proxy_set_header X-Real-IP $remote_addr;\n\
            \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
            \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
            {}",
            primary_upstream_name, error_page_line, location_extra
        );

        let root_fallback_block = if has_root_route {
            String::new()
        } else {
            format!("    location / {{\n{}\x20   }}\n\n", proxy_directives)
        };

        let body = format!(
            "{}\n\
            {}{}\
            \x20   location @aether_backend {{\n\
            {}\
            \x20   }}\n\
            \n\
            {}\
            \x20   location @service_unavailable {{\n\
            \x20       default_type text/plain;\n\
            \x20       return 503 \"Service Unavailable\";\n\
            \x20   }}\n",
            static_locations, root_fallback_block, "", proxy_directives, fallback_location_block
        );

        let preamble = format!("{}\n\n", upstream_block);
        blocks.push(render_server_blocks_for_domain(
            domain_url,
            server_name,
            &server_extra,
            &preamble,
            &body,
        ));
    }

    if blocks.is_empty() {
        return None;
    }

    Some(format!(
        "# Auto-generated by Aether for hybrid pod: {} (sandbox_id: {})\n# DO NOT EDIT — this file is overwritten on every pod start.\n\n{}{}\n",
        instance_id,
        sandbox_id,
        rate_limit_zones_header,
        blocks.join("\n\n")
    ))
}

pub fn remove_nginx_proxy(instance_id: &str) -> bool {
    if crate::system::utils::validate_safe_identifier(instance_id).is_err() {
        return false;
    }
    let available_path = format!("/etc/nginx/sites-available/aether-{}.conf", instance_id);
    let enabled_path = format!("/etc/nginx/sites-enabled/aether-{}.conf", instance_id);
    let mut changed = false;
    if std::fs::symlink_metadata(&enabled_path).is_ok()
        && fs::remove_file(&enabled_path).is_ok()
    {
        changed = true;
    }
    if std::fs::symlink_metadata(&available_path).is_ok()
        && fs::remove_file(&available_path).is_ok()
    {
        changed = true;
    }
    if changed {
        let _ = Command::new("nginx").args(["-s", "reload"]).output();
    }
    changed
}

pub fn setup_nginx_proxy(instance_id: &str, config_content: &str) -> bool {
    if crate::system::utils::validate_safe_identifier(instance_id).is_err() {
        eprintln!(
            "Warning: Refusing to write nginx config for unsafe instance_id '{}'",
            instance_id
        );
        return false;
    }
    let available_path = format!("/etc/nginx/sites-available/aether-{}.conf", instance_id);
    let enabled_path = format!("/etc/nginx/sites-enabled/aether-{}.conf", instance_id);
    let backup_path = format!("/etc/nginx/sites-available/aether-{}.conf.bak", instance_id);

    let had_previous = std::path::Path::new(&available_path).exists();
    if had_previous {
        let _ = fs::copy(&available_path, &backup_path);
    }

    if fs::write(&available_path, config_content).is_err() {
        eprintln!(
            "Warning: Failed to write nginx config to {}",
            available_path
        );
        return false;
    }

    let _ = fs::remove_file(&enabled_path);
    if std::os::unix::fs::symlink(&available_path, &enabled_path).is_err() {
        eprintln!(
            "Warning: Failed to create symlink {} -> {}",
            enabled_path, available_path
        );
        return false;
    }

    let test = Command::new("nginx").arg("-t").output();
    let is_valid = match test {
        Ok(output) => {
            if output.status.success() {
                true
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                eprintln!(
                    "Warning: nginx -t failed for instance '{}': {}",
                    instance_id, stderr
                );
                false
            }
        }
        Err(e) => {
            eprintln!("Warning: Could not execute nginx -t: {}", e);
            false
        }
    };

    if is_valid {
        let _ = fs::remove_file(&backup_path);
        let _ = Command::new("nginx").args(["-s", "reload"]).output();
        true
    } else {
        if had_previous && std::path::Path::new(&backup_path).exists() {
            let _ = fs::rename(&backup_path, &available_path);
            let _ = Command::new("nginx").args(["-s", "reload"]).output();
        } else {
            let _ = fs::remove_file(&enabled_path);
            let _ = fs::remove_file(&available_path);
        }
        eprintln!("Aborted Nginx reload: configuration was invalid, rolled back.");
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_nginx_config_basic() {
        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "app.example.com".to_string());

        let conf = generate_nginx_config("mytest", 2, &ports, None, None, None)
            .expect("Nginx config should be generated");
        assert!(conf.contains("upstream aether_up_mytest_3000 {"));
        assert!(conf.contains("server 10.200.2.2:3000;"));
        assert!(conf.contains("server_name app.example.com;"));
        assert!(conf.contains("proxy_pass http://aether_up_mytest_3000;"));
        assert!(conf.contains(
            "proxy_next_upstream error timeout invalid_header http_502 http_503 http_504;"
        ));
        assert!(conf.contains("proxy_next_upstream_tries 2;"));
        assert!(conf.contains("proxy_next_upstream_timeout 500ms;"));
    }

    #[test]
    fn test_generate_nginx_config_ingress_features() {
        let mut ports = HashMap::new();
        ports.insert("8080".to_string(), "api.example.com".to_string());

        let ingress = IngressConfig {
            websocket: Some(true),
            rate_limit: Some("50r/s".to_string()),
            burst: Some(15),
            client_max_body_size: Some("100m".to_string()),
            proxy_timeout_seconds: Some(90),
            drain_timeout_seconds: Some(10),
            security: None,
        };

        let conf = generate_nginx_config("myapi", 3, &ports, Some(&ingress), None, None)
            .expect("Nginx config should be generated");
        assert!(
            conf.contains("limit_req_zone $binary_remote_addr zone=rate_myapi:10m rate=50r/s;")
        );
        assert!(conf.contains("limit_req zone=rate_myapi burst=15 nodelay;"));
        assert!(conf.contains("proxy_http_version 1.1;"));
        assert!(conf.contains("proxy_set_header Upgrade $http_upgrade;"));
        assert!(conf.contains("proxy_set_header Connection \"upgrade\";"));
        assert!(conf.contains("client_max_body_size 100m;"));
        assert!(conf.contains("proxy_read_timeout 90s;"));
        assert!(conf.contains("proxy_send_timeout 90s;"));
    }

    #[test]
    fn test_generate_nginx_config_security_and_compression() {
        let mut ports = HashMap::new();
        ports.insert("80".to_string(), "https://secure.example.com".to_string());

        let conf = generate_nginx_config("secureapp", 4, &ports, None, None, None)
            .expect("Nginx config should be generated");
        assert!(conf.contains("add_header X-Content-Type-Options \"nosniff\" always;"));
        assert!(conf.contains("add_header X-Frame-Options \"SAMEORIGIN\" always;"));
        assert!(
            conf.contains("add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;")
        );
        assert!(conf.contains("gzip on;"));
        assert!(conf.contains("gzip_types"));
    }

    #[test]
    fn test_generate_nginx_config_hash_ip_and_two_tier_retry() {
        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "app.example.com".to_string());

        let rep = crate::system::manifest::ReplicasConfig {
            count: 3,
            mode: "process".to_string(),
            port_step: 1,
            hash: Some("ip".to_string()),
        };

        let conf = generate_nginx_config("mytest", 2, &ports, None, Some(&rep), None)
            .expect("Config generated");
        // Tier 1 has hash directive and all endpoints
        assert!(conf.contains("upstream aether_up_mytest_3000 {"));
        assert!(conf.contains("hash $binary_remote_addr consistent;"));
        assert!(conf.contains("server 10.200.2.2:3000;"));
        assert!(conf.contains("server 10.200.2.2:3001;"));
        assert!(conf.contains("server 10.200.2.2:3002;"));
        // Tier 2 has fallback retry pool with interleaved backup
        assert!(conf.contains("upstream aether_retry_mytest_3000 {"));
        assert!(conf.contains("server 127.0.0.9:9 backup;"));
        // Location has error_page pointing to @retry_fallback
        assert!(conf.contains("error_page 502 503 504 = @retry_fallback;"));
        assert!(conf.contains("location @retry_fallback {"));
        assert!(conf.contains("proxy_pass http://aether_retry_mytest_3000;"));
    }

    #[test]
    fn test_generate_nginx_config_hash_header_and_pod_mode() {
        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "api.example.com".to_string());

        let rep = crate::system::manifest::ReplicasConfig {
            count: 3,
            mode: "pod".to_string(),
            port_step: 1,
            hash: Some("header:X-User-Id".to_string()),
        };

        let replica_sbxs = vec![10, 11, 12];
        let conf =
            generate_nginx_config("myapi", 10, &ports, None, Some(&rep), Some(&replica_sbxs))
                .expect("Config generated");
        assert!(conf.contains("hash $http_x_user_id consistent;"));
        assert!(conf.contains("server 10.200.10.2:3000;"));
        assert!(conf.contains("server 10.200.11.2:3001;"));
        assert!(conf.contains("server 10.200.12.2:3002;"));
        assert!(conf.contains("upstream aether_retry_myapi_3000 {"));
    }

    #[test]
    fn test_format_hash_directive() {
        assert_eq!(
            format_hash_directive(Some("ip")),
            Some("    hash $binary_remote_addr consistent;\n".to_string())
        );
        assert_eq!(
            format_hash_directive(Some("uri")),
            Some("    hash $request_uri consistent;\n".to_string())
        );
        assert_eq!(
            format_hash_directive(Some("header:X-Customer-ID")),
            Some("    hash $http_x_customer_id consistent;\n".to_string())
        );
        assert_eq!(
            format_hash_directive(Some("cookie:session_token")),
            Some("    hash $cookie_session_token consistent;\n".to_string())
        );
        assert_eq!(format_hash_directive(Some("round-robin")), None);
        assert_eq!(format_hash_directive(None), None);
    }

    #[test]
    fn test_unhealthy_replica_is_marked_down() {
        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "app.example.com".to_string());
        let rep = crate::system::manifest::ReplicasConfig {
            count: 2,
            mode: "process".to_string(),
            port_step: 1,
            hash: None,
        };
        let conf =
            generate_nginx_config_with_health("mytest", 2, &ports, None, Some(&rep), None, &[1])
                .expect("Config generated");
        assert!(conf.contains("server 10.200.2.2:3000;"));
        assert!(conf.contains("server 10.200.2.2:3001 down;"));
        assert!(conf.contains("location @service_unavailable {"));
    }

    #[test]
    fn test_all_replicas_down_keeps_unavailable_location() {
        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "app.example.com".to_string());
        let rep = crate::system::manifest::ReplicasConfig {
            count: 2,
            mode: "process".to_string(),
            port_step: 1,
            hash: None,
        };
        let conf =
            generate_nginx_config_with_health("mytest", 2, &ports, None, Some(&rep), None, &[0, 1])
                .expect("Config generated");
        assert!(conf.contains("server 10.200.2.2:3000 down;"));
        assert!(conf.contains("server 10.200.2.2:3001 down;"));
        assert!(conf.contains("location @service_unavailable {"));
    }

    #[test]
    fn test_empty_down_set_emits_no_down_flag() {
        let mut ports = HashMap::new();
        ports.insert("8080".to_string(), "app.example.com".to_string());
        let conf = generate_nginx_config_with_health("solo", 1, &ports, None, None, None, &[])
            .expect("Config generated");
        assert!(!conf.contains(" down"));
    }

    #[test]
    fn test_down_indexes_and_defer_gate() {
        assert_eq!(down_indexes_from_probe(&[(0, true), (1, false)]), vec![1]);
        assert!(down_indexes_from_probe(&[(0, true)]).is_empty());
        assert!(defer_nginx_until_probe(true));
        assert!(!defer_nginx_until_probe(false));
    }

    #[test]
    fn test_nginx_directive_injection_rejected() {
        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "app.example.com".to_string());

        // Malformed client_max_body_size injection (Covers AE5)
        let bad_body = IngressConfig {
            websocket: None,
            rate_limit: None,
            burst: None,
            client_max_body_size: Some("10m; lua_need_request_body on".to_string()),
            proxy_timeout_seconds: None,
            drain_timeout_seconds: None,
            security: None,
        };
        assert!(validate_nginx_parameters("myapi", &ports, Some(&bad_body)).is_err());
        assert!(generate_nginx_config("myapi", 1, &ports, Some(&bad_body), None, None).is_none());

        // Malformed rate_limit injection
        let bad_rate = IngressConfig {
            websocket: None,
            rate_limit: Some("10r/s; include /etc/passwd".to_string()),
            burst: None,
            client_max_body_size: None,
            proxy_timeout_seconds: None,
            drain_timeout_seconds: None,
            security: None,
        };
        assert!(validate_nginx_parameters("myapi", &ports, Some(&bad_rate)).is_err());
        assert!(generate_nginx_config("myapi", 1, &ports, Some(&bad_rate), None, None).is_none());

        // Malformed domain injection
        let mut bad_ports = HashMap::new();
        bad_ports.insert(
            "3000".to_string(),
            "app.example.com; return 200 pwned;".to_string(),
        );
        assert!(validate_nginx_parameters("myapi", &bad_ports, None).is_err());
        assert!(generate_nginx_config("myapi", 1, &bad_ports, None, None, None).is_none());

        // Malformed $-prefixed port key rejected, valid "$PORT" allowed and skipped when unresolved
        let mut bad_var_ports = HashMap::new();
        bad_var_ports.insert(
            "$p { server 1.2.3.4:80; }".to_string(),
            "app.example.com".to_string(),
        );
        assert!(validate_nginx_parameters("myapi", &bad_var_ports, None).is_err());
        assert!(generate_nginx_config("myapi", 1, &bad_var_ports, None, None, None).is_none());

        let mut unresolved_var_ports = HashMap::new();
        unresolved_var_ports.insert("$PORT".to_string(), "app.example.com".to_string());
        assert!(validate_nginx_parameters("myapi", &unresolved_var_ports, None).is_ok());
        assert!(
            generate_nginx_config_with_health(
                "myapi",
                1,
                &unresolved_var_ports,
                None,
                None,
                None,
                &[]
            )
            .is_none()
        );

        unresolved_var_ports.insert("3000".to_string(), "api.example.com".to_string());
        let mixed_conf = generate_nginx_config_with_health(
            "myapi",
            1,
            &unresolved_var_ports,
            None,
            None,
            None,
            &[],
        )
        .expect("Valid port should still generate config");
        assert!(mixed_conf.contains("upstream aether_up_myapi_3000 {"));
        assert!(!mixed_conf.contains("$PORT"));
    }

    #[test]
    fn test_generate_pure_static_nginx_config_spa_and_immutable() {
        let sc = crate::system::manifest::StaticConfig {
            mode: "static".to_string(),
            domain: Some("http://site.example.com".to_string()),
            spa: true,
            routes: vec![
                crate::system::manifest::StaticRouteConfig {
                    path: "/assets".to_string(),
                    dir: "dist/assets".to_string(),
                    immutable: true,
                    spa: false,
                },
                crate::system::manifest::StaticRouteConfig {
                    path: "/".to_string(),
                    dir: "dist".to_string(),
                    immutable: false,
                    spa: true,
                },
            ],
        };
        let root = std::path::Path::new("/var/lib/aether/instances/site1/static");
        let conf = generate_pure_static_nginx_config("site1", &HashMap::new(), None, &sc, root)
            .expect("pure static nginx config should generate");
        assert!(!conf.contains("upstream "));
        assert!(!conf.contains("proxy_pass"));
        assert!(conf.contains("server_name site.example.com;"));
        assert!(conf.contains("root /var/lib/aether/instances/site1/static;"));
        assert!(conf.contains("location /assets/ {"));
        assert!(conf.contains("Cache-Control \"public, max-age=31536000, immutable\" always;"));
        assert!(conf.contains("try_files $uri $uri/ /index.html;"));
        // Security headers must be repeated inside immutable location block
        let assets_idx = conf.find("location /assets/ {").unwrap();
        let assets_block = &conf[assets_idx..conf[assets_idx..].find('}').unwrap() + assets_idx];
        assert!(assets_block.contains("X-Content-Type-Options"));

        // Non-SPA mode returns =404
        let mut non_spa = sc;
        non_spa.spa = false;
        non_spa.routes[1].spa = false;
        let conf_404 =
            generate_pure_static_nginx_config("site1", &HashMap::new(), None, &non_spa, root)
                .expect("non-spa static config should generate");
        assert!(conf_404.contains("try_files $uri $uri/ =404;"));
    }

    #[test]
    fn test_generate_hybrid_nginx_config_with_nuxt_and_fallback() {
        let mut ports = HashMap::new();
        ports.insert("3000".to_string(), "http://app.example.com".to_string());
        let sc = crate::system::manifest::StaticConfig {
            mode: "hybrid".to_string(),
            domain: None,
            spa: false,
            routes: vec![
                crate::system::manifest::StaticRouteConfig {
                    path: "/_nuxt".to_string(),
                    dir: ".output/public/_nuxt".to_string(),
                    immutable: true,
                    spa: false,
                },
                crate::system::manifest::StaticRouteConfig {
                    path: "/".to_string(),
                    dir: ".output/public".to_string(),
                    immutable: false,
                    spa: false,
                },
            ],
        };
        let root = std::path::Path::new("/var/lib/aether/instances/nuxt1/static");
        let conf = generate_hybrid_nginx_config(
            "nuxt1", 5, &ports, None, None, None, &[], &sc, root,
        )
        .expect("hybrid nginx config should generate");
        assert!(conf.contains("upstream aether_up_nuxt1_3000 {"));
        assert!(conf.contains("server 10.200.5.2:3000;"));
        assert!(conf.contains("location /_nuxt/ {"));
        assert!(conf.contains("try_files $uri @aether_backend;"));
        assert!(conf.contains("try_files $uri $uri/index.html @aether_backend;"));
        assert!(conf.contains("location @aether_backend {"));
        assert!(conf.contains("proxy_pass http://aether_up_nuxt1_3000;"));
        assert!(conf.find("location /_nuxt/").unwrap() < conf.find("location / {").unwrap());

        // Unsafe route path rejected
        let mut bad_sc = sc;
        bad_sc.routes[0].path = "/_nuxt/../etc".to_string();
        assert!(
            generate_hybrid_nginx_config("nuxt1", 5, &ports, None, None, None, &[], &bad_sc, root)
                .is_none()
        );
    }
}
