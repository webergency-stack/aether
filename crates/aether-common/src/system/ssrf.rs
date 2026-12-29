use crate::system::nftables::parse_destination_target;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
use webergency_stack_core::net::tls::TlsStream;

const MAX_POST_RESPONSE_SNIPPET_BYTES: usize = 4096;
const MAX_POST_RESPONSE_HEADER_LINES: usize = 128;
const MAX_POST_RESPONSE_LINE_BYTES: usize = 8 * 1024;
const MAX_POST_RESPONSE_HEADER_BYTES: usize = 64 * 1024;

pub fn is_forbidden_ssrf_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (unspecified / "this" network)
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC1918 private)
    if o[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC6598 CGNAT / Tailscale)
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC1918 private)
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return true;
    }
    // 192.168.0.0/16 (RFC1918 private)
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved / broadcast)
    if o[0] >= 224 {
        return true;
    }
    false
}

/// Checks whether an IPv6 address is forbidden for outbound SSRF-sensitive requests.
///
/// Note: `Ipv6Addr` does not carry zone IDs (`%iface`). Callers parsing URL hosts or
/// textual IPv6 literals must reject any `%` zone identifier before calling `parse()`.
pub fn is_forbidden_ssrf_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d)
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ssrf_ipv4(mapped);
    }
    let segs = ip.segments();
    // ::/96 (deprecated IPv4-compatible IPv6 ::a.b.c.d)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return true;
    }
    // 64:ff9b:1::/48 (NAT64 local-use prefix)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 2002::/16 (6to4 tunneling)
    if segs[0] == 0x2002 {
        return true;
    }
    // 2001::/32 (Teredo tunneling)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // fe80::/10 (link-local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fc00::/7 (unique local address / private)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // 2001:db8::/32 (documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    false
}

pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ssrf_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ssrf_ipv6(v6),
    }
}

fn is_ip_numeric_part(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    part.bytes().all(|b| b.is_ascii_digit())
}

fn is_non_canonical_ipv4_literal(host: &str) -> bool {
    if host.contains(':') || host.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() {
        return false;
    }
    // Reject decimal (2130706433), hex (0x7f000001), octal (0177.0.0.1), short (127.1),
    // and mixed numeric forms before they can fall through to glibc getaddrinfo.
    if parts.len() <= 4 && parts.iter().all(|p| is_ip_numeric_part(p)) {
        return true;
    }
    // WHATWG "ends in a number" rule: reject hosts whose final label is numeric/hex.
    if let Some(last) = parts.last()
        && is_ip_numeric_part(last)
    {
        return true;
    }
    false
}

pub fn ip_matches_cidr_or_ip(ip: IpAddr, entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    let target = match parse_destination_target(trimmed) {
        Ok((host, _)) => host,
        Err(_) => trimmed.to_string(),
    };

    if let Some((net_str, prefix_str)) = target.split_once('/') {
        let Ok(prefix_len) = prefix_str.trim().parse::<u8>() else {
            return false;
        };
        let Ok(net_ip) = net_str.trim().parse::<IpAddr>() else {
            return false;
        };
        match (ip, net_ip) {
            (IpAddr::V4(addr), IpAddr::V4(net)) if prefix_len <= 32 => {
                if prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - prefix_len);
                (u32::from(addr) & mask) == (u32::from(net) & mask)
            }
            (IpAddr::V6(addr), IpAddr::V6(net)) if prefix_len <= 128 => {
                if prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - prefix_len);
                (u128::from(addr) & mask) == (u128::from(net) & mask)
            }
            _ => false,
        }
    } else if let Ok(exact) = target.parse::<IpAddr>() {
        match (ip, exact) {
            (IpAddr::V6(a), IpAddr::V4(b)) => a.to_ipv4_mapped() == Some(b),
            (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped() == Some(a),
            _ => ip == exact,
        }
    } else {
        false
    }
}

pub fn is_ip_explicitly_allowed(ip: IpAddr, explicit_allowed_ips: &[String]) -> bool {
    explicit_allowed_ips
        .iter()
        .any(|entry| ip_matches_cidr_or_ip(ip, entry))
}

/// Validates an outbound HTTP/HTTPS URL, checks SSRF rules, and optionally resolves DNS
/// (failing closed on DNS error or empty resolution).
///
/// Returns `(scheme, host, port, path_and_query, resolved_addrs)`.
pub(crate) fn validate_and_resolve_outbound_http_url_full(
    url: &str,
    allow_private: bool,
    always_resolve: bool,
) -> Result<(String, String, u16, String, Vec<SocketAddr>), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Outbound URL cannot be empty".to_string());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Outbound URL contains forbidden control or whitespace characters".to_string());
    }

    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err("Outbound URL must use http:// or https:// scheme".to_string());
    };

    // Strip #fragment before authority parsing (e.g. https://allowed.com#@evil.com).
    let rest_no_frag = match rest.find('#') {
        Some(idx) => &rest[..idx],
        None => rest,
    };

    // Split at the earliest '/' or '?' so query strings containing '/' cannot corrupt authority.
    let (authority, path_and_query) = match rest_no_frag.find(['/', '?']) {
        Some(idx) if rest_no_frag.as_bytes()[idx] == b'/' => {
            (&rest_no_frag[..idx], rest_no_frag[idx..].to_string())
        }
        Some(idx) => (&rest_no_frag[..idx], format!("/{}", &rest_no_frag[idx..])),
        None => (rest_no_frag, "/".to_string()),
    };

    if authority.is_empty() {
        return Err("Outbound URL is missing host".to_string());
    }
    if authority.contains('@') {
        return Err("Outbound URL must not embed userinfo credentials".to_string());
    }
    if authority.contains('\\') {
        return Err("Outbound URL authority must not contain backslash characters".to_string());
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (raw_host, port, is_bracketed_ipv6) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err("Unmatched '[' in IPv6 URL host".to_string());
        };
        let ipv6_host = &authority[1..end];
        let rem = &authority[end + 1..];
        let port = if rem.is_empty() {
            default_port
        } else if let Some(p_str) = rem.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port '{}' in URL", p_str))?
        } else {
            return Err("Invalid authority syntax after IPv6 literal".to_string());
        };
        (ipv6_host.to_string(), port, true)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port '{}' in URL", p_str))?;
        (h.to_string(), p, false)
    } else {
        (authority.to_string(), default_port, false)
    };

    if !is_bracketed_ipv6 && raw_host.contains(':') {
        return Err("IPv6 URL host must be enclosed in brackets".to_string());
    }
    if raw_host.trim().is_empty() {
        return Err("Outbound URL host cannot be empty".to_string());
    }
    if port == 0 {
        return Err("Outbound URL port cannot be 0".to_string());
    }
    if raw_host.contains('%') {
        return Err("Outbound URL host must not contain an IPv6 zone ID".to_string());
    }

    // Normalize trailing dots so "localhost." and "foo.localhost." cannot bypass checks.
    let host_normalized = raw_host.trim_end_matches('.');
    if host_normalized.is_empty() {
        return Err("Outbound URL host cannot be empty".to_string());
    }

    let host_lower = host_normalized.to_ascii_lowercase();
    if !allow_private {
        if host_lower == "localhost" || host_lower.ends_with(".localhost") {
            return Err(format!(
                "Outbound URL host '{}' is blocked by SSRF policy",
                raw_host
            ));
        }
        if !is_bracketed_ipv6 && is_non_canonical_ipv4_literal(host_normalized) {
            return Err(format!(
                "Outbound URL host '{}' uses a non-canonical IPv4 literal (SSRF policy)",
                raw_host
            ));
        }
    }

    let mut resolved_addrs = Vec::new();
    let should_resolve = !allow_private || always_resolve;
    if should_resolve {
        if let Ok(literal_ip) = host_normalized.parse::<IpAddr>() {
            if !allow_private && is_forbidden_ssrf_ip(literal_ip) {
                return Err(format!(
                    "Outbound URL IP '{}' is blocked by SSRF policy",
                    literal_ip
                ));
            }
            resolved_addrs.push(SocketAddr::new(literal_ip, port));
        } else {
            // Fail closed on DNS lookup error or empty result.
            let addrs: Vec<SocketAddr> = (host_normalized, port)
                .to_socket_addrs()
                .map_err(|e| {
                    format!(
                        "Failed to resolve outbound URL host '{}' (failing closed): {}",
                        raw_host, e
                    )
                })?
                .collect();
            if addrs.is_empty() {
                return Err(format!(
                    "Outbound URL host '{}' resolved to no addresses (failing closed)",
                    raw_host
                ));
            }
            if !allow_private {
                for addr in &addrs {
                    if is_forbidden_ssrf_ip(addr.ip()) {
                        return Err(format!(
                            "Outbound URL '{}' resolved to forbidden IP '{}' (SSRF policy)",
                            raw_host,
                            addr.ip()
                        ));
                    }
                }
            }
            resolved_addrs = addrs;
        }
    }

    Ok((scheme, host_normalized.to_string(), port, path_and_query, resolved_addrs))
}

/// Validates an outbound HTTP/HTTPS URL and guards against SSRF by checking literal IPs
/// and DNS resolution results against `is_forbidden_ssrf_ip` when `!allow_private`.
///
/// Fails closed if DNS resolution fails or yields no addresses.
/// Returns `(scheme, host, port, path_and_query)`.
pub fn validate_outbound_http_url(
    url: &str,
    allow_private: bool,
) -> Result<(String, String, u16, String), String> {
    let (scheme, host, port, path_and_query, _) =
        validate_and_resolve_outbound_http_url_full(url, allow_private, false)?;
    Ok((scheme, host, port, path_and_query))
}

/// Validates an outbound HTTP/HTTPS URL against SSRF rules and returns the resolved
/// `SocketAddr` list so callers can dial a pinned address without DNS rebinding TOCTOU.
///
/// Always fails closed if DNS resolution fails or yields no addresses.
pub fn validate_and_resolve_outbound_http_url(
    url: &str,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    let (_, _, _, _, addrs) =
        validate_and_resolve_outbound_http_url_full(url, allow_private, true)?;
    Ok(addrs)
}

fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn format_http_host_header(scheme: &str, host: &str, port: u16) -> String {
    let default_port = if scheme == "https" { 443 } else { 80 };
    let formatted_host = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    if port == default_port {
        formatted_host
    } else {
        format!("{}:{}", formatted_host, port)
    }
}

fn read_bounded_http_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|e| format!("Failed reading HTTP response line: {}", e))?;
        if buf.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len() + take > max_len {
                return Err("HTTP response line exceeds limit".to_string());
            }
            line.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(Some(line));
        }
        let len = buf.len();
        if line.len() + len > max_len {
            return Err("HTTP response line exceeds limit".to_string());
        }
        line.extend_from_slice(buf);
        reader.consume(len);
    }
}

fn strip_http_crlf(raw: &[u8]) -> &[u8] {
    if let Some(s) = raw.strip_suffix(b"\r\n") {
        s
    } else if let Some(s) = raw.strip_suffix(b"\n") {
        s
    } else {
        raw
    }
}

fn read_body_snippet_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    content_length: Option<usize>,
    is_chunked: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    if is_chunked {
        while out.len() < max_bytes {
            let Ok(Some(size_line_raw)) =
                read_bounded_http_line(reader, MAX_POST_RESPONSE_LINE_BYTES)
            else {
                break;
            };
            let size_line = String::from_utf8_lossy(strip_http_crlf(&size_line_raw));
            let hex = size_line.split(';').next().unwrap_or("").trim();
            let Ok(mut remaining) = usize::from_str_radix(hex, 16) else {
                break;
            };
            if remaining == 0 {
                break;
            }
            let mut buf = [0u8; 1024];
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                match reader.read(&mut buf[..to_read]) {
                    Ok(0) => return out,
                    Ok(n) => {
                        let space = max_bytes.saturating_sub(out.len());
                        if space > 0 {
                            out.extend_from_slice(&buf[..n.min(space)]);
                        }
                        remaining -= n;
                        if out.len() >= max_bytes {
                            return out;
                        }
                    }
                    Err(_) => return out,
                }
            }
            // Consume trailing CRLF after chunk data.
            if read_bounded_http_line(reader, 16).is_err() {
                break;
            }
        }
        return out;
    }

    let limit = match content_length {
        Some(cl) => cl.min(max_bytes),
        None => max_bytes,
    };
    let mut buf = [0u8; 1024];
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    out
}

fn send_post_and_read_response<S: Read + Write>(
    mut stream: S,
    host_header: &str,
    path_and_query: &str,
    sanitized_headers: &[(String, String)],
    body: &[u8],
) -> Result<(u16, String), String> {
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        path_and_query,
        host_header,
        body.len()
    );
    for (k, v) in sanitized_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Failed sending HTTP POST headers: {}", e))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("Failed sending HTTP POST body: {}", e))?;
    }
    stream
        .flush()
        .map_err(|e| format!("Failed flushing HTTP POST request: {}", e))?;

    let mut reader = BufReader::new(stream);
    let status_raw = read_bounded_http_line(&mut reader, MAX_POST_RESPONSE_LINE_BYTES)?
        .ok_or_else(|| "Upstream closed connection before response".to_string())?;
    let status_line = std::str::from_utf8(strip_http_crlf(&status_raw))
        .map_err(|_| "Upstream status line is not valid UTF-8".to_string())?;
    let mut parts = status_line.split_whitespace();
    let _ver = parts
        .next()
        .filter(|v| v.starts_with("HTTP/1."))
        .ok_or_else(|| "Upstream returned invalid HTTP version".to_string())?;
    let status: u16 = parts
        .next()
        .ok_or_else(|| "Upstream status line missing status code".to_string())?
        .parse()
        .ok()
        .filter(|c| (100..=599).contains(c))
        .ok_or_else(|| "Upstream returned invalid HTTP status code".to_string())?;

    let mut total_hdr_bytes = 0usize;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for _ in 0..MAX_POST_RESPONSE_HEADER_LINES {
        let Some(raw) = read_bounded_http_line(&mut reader, MAX_POST_RESPONSE_LINE_BYTES)? else {
            break;
        };
        total_hdr_bytes = total_hdr_bytes.saturating_add(raw.len());
        if total_hdr_bytes > MAX_POST_RESPONSE_HEADER_BYTES {
            return Err("Upstream response headers exceed limit".to_string());
        }
        if raw == b"\r\n" || raw == b"\n" {
            break;
        }
        let line = std::str::from_utf8(strip_http_crlf(&raw))
            .map_err(|_| "Upstream header is not valid UTF-8".to_string())?;
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim();
            let v = val.trim();
            if n.eq_ignore_ascii_case("content-length") {
                if let Ok(cl) = v.parse::<usize>() {
                    content_length = Some(cl);
                }
            } else if n.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let snippet = if matches!(status, 204 | 304) {
        Vec::new()
    } else {
        read_body_snippet_bounded(
            &mut reader,
            MAX_POST_RESPONSE_SNIPPET_BYTES,
            content_length,
            is_chunked,
        )
    };

    Ok((status, String::from_utf8_lossy(&snippet).into_owned()))
}

/// Validates and resolves `url` once (eliminating DNS-rebinding TOCTOU), connects directly to the
/// pinned resolved `SocketAddr`(s), performs TLS with SNI for `https://`, sends an HTTP/1.1 JSON
/// `POST` with zero redirects followed, and returns `(status_code, body_snippet)` capped at 4 KiB.
pub fn post_json_pinned(
    url: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
    allow_private: bool,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let mut sanitized_headers = Vec::with_capacity(extra_headers.len());
    for (k, v) in extra_headers {
        if has_crlf_or_nul(k) || has_crlf_or_nul(v) || !is_valid_http_header_name(k) {
            return Err("Invalid HTTP header name or value".to_string());
        }
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "content-type"
        ) {
            continue;
        }
        sanitized_headers.push((k.clone(), v.clone()));
    }

    let (scheme, host, port, path_and_query, resolved_addrs) =
        validate_and_resolve_outbound_http_url_full(url, allow_private, true)?;
    if has_crlf_or_nul(&host) || has_crlf_or_nul(&path_and_query) {
        return Err("Invalid control characters in outbound URL".to_string());
    }

    let deadline = Instant::now().checked_add(timeout);
    let mut last_err = None;
    let mut connected: Option<TcpStream> = None;
    for addr in &resolved_addrs {
        let remaining = match deadline {
            Some(dl) => dl.saturating_duration_since(Instant::now()),
            None => timeout,
        };
        if remaining.is_zero() {
            return Err("Timed out connecting to validated outbound address".to_string());
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                connected = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = connected.ok_or_else(|| {
        format!(
            "Failed to connect to validated outbound address(es): {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no addresses".to_string())
        )
    })?;

    let host_header = format_http_host_header(&scheme, &host, port);
    if scheme == "https" {
        let sni_host = host.trim_end_matches('.');
        let tls =
            TlsStream::connect(tcp, sni_host).map_err(|e| format!("TLS handshake failed: {}", e))?;
        send_post_and_read_response(tls, &host_header, &path_and_query, &sanitized_headers, body)
    } else {
        send_post_and_read_response(tcp, &host_header, &path_and_query, &sanitized_headers, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_loopback_metadata_and_mapped_ipv6() {
        let blocked = [
            "0.0.0.0",
            "10.0.0.1",
            "10.200.5.1",
            "100.64.0.1",
            "127.0.0.1",
            "127.0.1.1",
            "169.254.169.254",
            "169.254.0.10",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::127.0.0.1",
            "::169.254.169.254",
            "::8.8.8.8",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::127.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2001::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "2001:db8::1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().expect("valid ip");
            assert!(is_forbidden_ssrf_ip(ip), "expected {} to be blocked", s);
        }
    }

    #[test]
    fn allows_public_ips() {
        let allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "2606:4700:4700::1111"];
        for s in allowed {
            let ip: IpAddr = s.parse().expect("valid ip");
            assert!(!is_forbidden_ssrf_ip(ip), "expected {} to be allowed", s);
        }
    }

    #[test]
    fn explicit_cidr_override_matches_exact_and_subnet() {
        let allow = vec!["10.42.0.0/16".to_string(), "192.168.50.10:8080".to_string(), "fd00:abcd::/32".to_string()];
        assert!(is_ip_explicitly_allowed("10.42.7.9".parse().unwrap(), &allow));
        assert!(!is_ip_explicitly_allowed("10.43.0.1".parse().unwrap(), &allow));
        assert!(is_ip_explicitly_allowed("192.168.50.10".parse().unwrap(), &allow));
        assert!(!is_ip_explicitly_allowed("169.254.169.254".parse().unwrap(), &allow));
        assert!(is_ip_explicitly_allowed("fd00:abcd::5".parse().unwrap(), &allow));
    }

    #[test]
    fn validate_outbound_url_enforces_scheme_creds_and_ssrf() {
        assert!(validate_outbound_http_url("ftp://example.com/a", false).is_err());
        assert!(validate_outbound_http_url("https://user:pass@example.com/hook", false).is_err());
        assert!(validate_outbound_http_url("http://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_outbound_http_url("http://127.0.0.1:8080/hook", false).is_err());
        assert!(validate_outbound_http_url("http://localhost:8080/hook", false).is_err());
        assert!(validate_outbound_http_url("http://[::1]:8080/hook", false).is_err());

        let (scheme, host, port, path) =
            validate_outbound_http_url("https://93.184.216.34:8443/webhooks/job?v=1", false).unwrap();
        assert_eq!(scheme, "https");
        assert_eq!(host, "93.184.216.34");
        assert_eq!(port, 8443);
        assert_eq!(path, "/webhooks/job?v=1");

        // Private allowed when explicitly opted in
        assert!(validate_outbound_http_url("http://127.0.0.1:9999/hook", true).is_ok());
    }

    #[test]
    fn blocks_non_canonical_ipv4_literals() {
        let non_canonical = [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0X7F000001/",
            "http://017700000001/",
            "http://0177.0.0.1/",
            "http://127.0.0.01/",
            "http://127.1/",
            "http://127.0.1/",
            "http://127.0x0.0.1/",
            "http://0x7f.1/",
            "http://127.1./",
        ];
        for url in non_canonical {
            assert!(
                validate_outbound_http_url(url, false).is_err(),
                "expected non-canonical IPv4 URL {} to be rejected",
                url
            );
        }
    }

    #[test]
    fn blocks_ipv6_transition_and_zone_id_urls() {
        let blocked = [
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[64:ff9b:1::127.0.0.1]/",
            "http://[2002:7f00:1::1]/",
            "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "http://[fe80::1%eth0]/",
            "http://[fe80::1%25eth0]/",
            "http://[::1%lo]/",
        ];
        for url in blocked {
            assert!(
                validate_outbound_http_url(url, false).is_err(),
                "expected IPv6 URL {} to be rejected",
                url
            );
        }
    }

    #[test]
    fn normalizes_trailing_dots_and_splits_fragment_before_authority() {
        assert!(validate_outbound_http_url("http://localhost./hook", false).is_err());
        assert!(validate_outbound_http_url("http://foo.localhost./hook", false).is_err());
        assert!(validate_outbound_http_url("http://127.0.0.1./hook", false).is_err());
        assert!(validate_outbound_http_url("http://./hook", false).is_err());

        // Fragment split before authority parsing
        let (scheme, host, port, path) =
            validate_outbound_http_url("https://93.184.216.34#@evil.example.com", false).unwrap();
        assert_eq!(scheme, "https");
        assert_eq!(host, "93.184.216.34");
        assert_eq!(port, 443);
        assert_eq!(path, "/");

        let (_, host2, _, path2) =
            validate_outbound_http_url("https://93.184.216.34/api?next=/foo#frag", false).unwrap();
        assert_eq!(host2, "93.184.216.34");
        assert_eq!(path2, "/api?next=/foo");

        // Query before slash must not leak into authority
        let (_, host3, _, path3) =
            validate_outbound_http_url("https://93.184.216.34?x=/evil", false).unwrap();
        assert_eq!(host3, "93.184.216.34");
        assert_eq!(path3, "/?x=/evil");
    }

    #[test]
    fn fails_closed_on_dns_error_and_returns_pinned_addrs() {
        let unresolvable = "https://does-not-exist.invalid.aether-test-ssrf/hook";
        assert!(validate_outbound_http_url(unresolvable, false).is_err());
        assert!(validate_and_resolve_outbound_http_url(unresolvable, false).is_err());
        assert!(validate_and_resolve_outbound_http_url(unresolvable, true).is_err());

        let addrs = validate_and_resolve_outbound_http_url("https://93.184.216.34:8443/hook", false).unwrap();
        assert_eq!(addrs, vec!["93.184.216.34:8443".parse::<SocketAddr>().unwrap()]);

        let priv_addrs = validate_and_resolve_outbound_http_url("http://127.0.0.1:9090/hook", true).unwrap();
        assert_eq!(priv_addrs, vec!["127.0.0.1:9090".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn post_json_pinned_delivers_payload_and_headers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_lines = Vec::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap();
                }
                request_lines.push(line);
            }
            let mut req_body = vec![0u8; content_len];
            reader.read_exact(&mut req_body).unwrap();
            let resp_body = format!("{{\"received\":{}}}", String::from_utf8_lossy(&req_body));
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
            (request_lines, req_body)
        });

        let url = format!("http://{}/webhook?src=sched", addr);
        let headers = vec![
            ("X-Webhook-Sig".to_string(), "sha256=abc123".to_string()),
            ("Host".to_string(), "evil.example.com".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
        ];
        let body = br#"{"ok":true}"#;
        let (status, resp_snippet) =
            post_json_pinned(&url, &headers, body, true, Duration::from_secs(5)).unwrap();

        assert_eq!(status, 201);
        assert_eq!(resp_snippet, r#"{"received":{"ok":true}}"#);

        let (lines, req_body) = handle.join().unwrap();
        assert_eq!(req_body, body);
        let joined = lines.join("");
        assert!(joined.starts_with("POST /webhook?src=sched HTTP/1.1\r\n"));
        assert!(joined.contains("X-Webhook-Sig: sha256=abc123\r\n"));
        assert!(joined.contains("Content-Type: application/json\r\n"));
        assert!(!joined.contains("evil.example.com"));
        assert!(!joined.to_ascii_lowercase().contains("transfer-encoding:"));
    }

    #[test]
    fn post_json_pinned_rejects_private_when_disallowed_and_crlf_headers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}/hook", addr);

        assert!(post_json_pinned(&url, &[], b"{}", false, Duration::from_secs(2)).is_err());

        // CRLF or NUL in header names or values must be rejected before connecting.
        let bad_cases = [
            ("X-Bad\r\nInjected", "ok"),
            ("X-Bad\nName", "ok"),
            ("X-Bad\0Name", "ok"),
            ("X-Good", "val\r\nInjected: 1"),
            ("X-Good", "val\nline2"),
            ("X-Good", "val\0nul"),
            ("", "empty-name"),
            ("Bad Name", "space-in-name"),
            ("Host", "evil\r\nX-Inject: 1"),
        ];
        for (k, v) in bad_cases {
            let hdrs = vec![(k.to_string(), v.to_string())];
            assert!(
                post_json_pinned(&url, &hdrs, b"{}", true, Duration::from_secs(2)).is_err(),
                "expected header ({:?}, {:?}) to be rejected",
                k,
                v
            );
        }
    }

    #[test]
    fn post_json_pinned_no_redirect_and_truncates_large_body() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            // Request 1: 302 redirect (must not be followed)
            let (mut s1, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s1.read(&mut buf);
            s1.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/nope\r\nContent-Length: 4\r\n\r\nmoved",
            )
            .unwrap();
            s1.flush().unwrap();

            // Request 2: chunked response > 4 KiB (must decode and cap at 4096 bytes)
            let (mut s2, _) = listener.accept().unwrap();
            let _ = s2.read(&mut buf);
            let big = "A".repeat(6000);
            let chunk = format!("{:x}\r\n{}\r\n0\r\n\r\n", big.len(), big);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{}",
                chunk
            );
            s2.write_all(resp.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let url = format!("http://{}/hook", addr);
        let (st1, body1) = post_json_pinned(&url, &[], b"{}", true, Duration::from_secs(5)).unwrap();
        assert_eq!(st1, 302);
        assert_eq!(body1, "move");

        let (st2, body2) = post_json_pinned(&url, &[], b"{}", true, Duration::from_secs(5)).unwrap();
        assert_eq!(st2, 200);
        assert_eq!(body2.len(), 4096);
        assert!(body2.bytes().all(|b| b == b'A'));

        handle.join().unwrap();
    }
}
