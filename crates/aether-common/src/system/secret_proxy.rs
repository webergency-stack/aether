use crate::system::ssrf::validate_and_resolve_outbound_http_url_full;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::net::tls::TlsStream;
use webergency_stack_core::security::crypto::random::random_bytes;

const MAX_CONCURRENT_PROXY_CONNS: usize = 64;
const MAX_PROXY_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_PROXY_HEADER_LINES: usize = 128;
const MAX_PROXY_LINE_BYTES: usize = 8 * 1024;
const MAX_PROXY_HEADER_BYTES: usize = 64 * 1024;
const IO_CHUNK_BYTES: usize = 64 * 1024;

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(counter: &Arc<AtomicUsize>, max: usize) -> Option<ConnGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= max {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ConnGuard(counter.clone())),
            Err(actual) => cur = actual,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretInjectionSpec {
    pub env_var: String,
    pub secret_value: String,
    pub allowed_hosts: Vec<String>,
    pub header_name: Option<String>,
    pub header_prefix: Option<String>,
    pub base_url_env_var: Option<String>,
}

impl SecretInjectionSpec {
    pub fn to_redacted_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "envVar": self.env_var,
            "secretValue": "[REDACTED]",
            "allowedHosts": self.allowed_hosts,
            "headerName": self.header_name,
            "headerPrefix": self.header_prefix,
            "baseUrlEnvVar": self.base_url_env_var
        })
    }
}

impl ToJson for SecretInjectionSpec {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "envVar": self.env_var,
            "secretValue": self.secret_value,
            "allowedHosts": self.allowed_hosts,
            "headerName": self.header_name,
            "headerPrefix": self.header_prefix,
            "baseUrlEnvVar": self.base_url_env_var
        })
    }
}

impl FromJson for SecretInjectionSpec {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            env_var: val
                .get_as_opt("envVar")?
                .or_else(|| val.get_as_opt("env_var").ok().flatten())
                .unwrap_or_default(),
            secret_value: val
                .get_as_opt("secretValue")?
                .or_else(|| val.get_as_opt("secret_value").ok().flatten())
                .unwrap_or_default(),
            allowed_hosts: val
                .get_as_opt("allowedHosts")?
                .or_else(|| val.get_as_opt("allowed_hosts").ok().flatten())
                .unwrap_or_default(),
            header_name: val
                .get_as_opt("headerName")?
                .or_else(|| val.get_as_opt("header_name").ok().flatten()),
            header_prefix: val
                .get_as_opt("headerPrefix")?
                .or_else(|| val.get_as_opt("header_prefix").ok().flatten()),
            base_url_env_var: val
                .get_as_opt("baseUrlEnvVar")?
                .or_else(|| val.get_as_opt("base_url_env_var").ok().flatten()),
        })
    }
}

#[derive(Clone)]
struct CompiledInjectionRule {
    placeholder: String,
    secret_value: String,
    allowed_hosts: Vec<String>,
    header_name: Option<String>,
    header_prefix: String,
}

fn generate_placeholder() -> Result<String, String> {
    let bytes = random_bytes(16).map_err(|e| format!("Failed to generate proxy token: {}", e))?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    Ok(format!("aether_sec_{}", hex))
}

fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn is_valid_header_name(name: &str) -> bool {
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

fn normalize_host_for_match(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    let without_port = if let Some(rest) = s.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return String::new();
        };
        let inner = &rest[..end];
        let rem = &rest[end + 1..];
        if rem.is_empty()
            || rem
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok())
        {
            inner
        } else {
            return String::new();
        }
    } else if let Some((left, right)) = s.rsplit_once(':') {
        // Only strip :port when `left` contains no ':', otherwise it is a bare IPv6 literal.
        if !left.contains(':') && !left.is_empty() && right.parse::<u16>().is_ok() {
            left
        } else {
            s.as_str()
        }
    } else {
        s.as_str()
    };
    without_port.trim_end_matches('.').to_string()
}

pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = normalize_host_for_match(host);
    let p = normalize_host_for_match(pattern);
    if p.is_empty() || h.is_empty() {
        return false;
    }
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        let suffix = suffix.trim_end_matches('.');
        return !suffix.is_empty() && (h == suffix || h.ends_with(&format!(".{}", suffix)));
    }
    false
}

fn rule_allows_host(rule: &CompiledInjectionRule, host: &str) -> bool {
    rule.allowed_hosts
        .iter()
        .any(|pat| host_matches_pattern(host, pat))
}

pub fn validate_secret_injections(specs: &[SecretInjectionSpec]) -> Result<(), String> {
    for spec in specs {
        if spec.env_var.trim().is_empty() {
            return Err("Secret injection 'envVar' cannot be empty".to_string());
        }
        if spec.secret_value.is_empty() {
            return Err(format!(
                "Secret injection '{}' has empty 'secretValue'",
                spec.env_var
            ));
        }
        if has_crlf_or_nul(&spec.secret_value) {
            return Err(format!(
                "Secret injection '{}' contains forbidden control characters in 'secretValue'",
                spec.env_var
            ));
        }
        if let Some(ref hdr) = spec.header_name {
            let trimmed = hdr.trim();
            if !trimmed.is_empty() && !is_valid_header_name(trimmed) {
                return Err(format!(
                    "Secret injection '{}' has invalid headerName '{}'",
                    spec.env_var, hdr
                ));
            }
        }
        if let Some(ref prefix) = spec.header_prefix
            && has_crlf_or_nul(prefix)
        {
            return Err(format!(
                "Secret injection '{}' contains forbidden control characters in 'headerPrefix'",
                spec.env_var
            ));
        }
        if spec.allowed_hosts.is_empty()
            || spec.allowed_hosts.iter().all(|h| h.trim().is_empty())
        {
            return Err(format!(
                "Secret injection '{}' must specify at least one host in 'allowedHosts'",
                spec.env_var
            ));
        }
    }
    Ok(())
}

pub struct SecretProxyHandle {
    pub bind_addr: String,
    pub port: u16,
    pub container_env_overrides: HashMap<String, String>,
    pub raw_secrets: Vec<String>,
    #[cfg(test)]
    active_conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SecretProxyHandle {
    pub fn start(
        bind_ip: IpAddr,
        specs: &[SecretInjectionSpec],
        block_private_egress: bool,
    ) -> Result<Self, String> {
        Self::start_with_max_conns(bind_ip, specs, block_private_egress, MAX_CONCURRENT_PROXY_CONNS)
    }

    fn start_with_max_conns(
        bind_ip: IpAddr,
        specs: &[SecretInjectionSpec],
        block_private_egress: bool,
        max_conns: usize,
    ) -> Result<Self, String> {
        validate_secret_injections(specs)?;
        let listener = TcpListener::bind((bind_ip, 0))
            .map_err(|e| format!("Failed to bind secret proxy on {}: {}", bind_ip, e))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("Failed to read secret proxy local_addr: {}", e))?;
        let port = local_addr.port();
        let bind_addr = local_addr.to_string();

        let mut rules = Vec::with_capacity(specs.len());
        let mut env_overrides = HashMap::new();
        let mut raw_secrets = Vec::new();
        env_overrides.insert(
            "AETHER_CREDENTIAL_PROXY".to_string(),
            format!("http://{}", bind_addr),
        );

        for spec in specs {
            let placeholder = generate_placeholder()?;
            env_overrides.insert(spec.env_var.trim().to_string(), placeholder.clone());
            if let Some(ref base_env) = spec.base_url_env_var
                && !base_env.trim().is_empty()
                && let Some(first_host) = spec.allowed_hosts.first()
            {
                let clean_host = first_host
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .trim_start_matches("*.")
                    .trim_end_matches('/');
                env_overrides.insert(
                    base_env.trim().to_string(),
                    format!("http://{}/https/{}", bind_addr, clean_host),
                );
            }
            raw_secrets.push(spec.secret_value.clone());
            rules.push(CompiledInjectionRule {
                placeholder,
                secret_value: spec.secret_value.clone(),
                allowed_hosts: spec
                    .allowed_hosts
                    .iter()
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty())
                    .collect(),
                header_name: spec
                    .header_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
                header_prefix: spec.header_prefix.clone().unwrap_or_default(),
            });
        }
        raw_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_conns_bg = active_conns.clone();
        let rules_arc = Arc::new(rules);
        let secrets_arc = Arc::new(raw_secrets.clone());

        let thread = std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let Some(conn_guard) = try_acquire_conn(&active_conns_bg, max_conns) else {
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        &[],
                        b"Credential proxy connection limit exceeded",
                    );
                    continue;
                };
                let rules_c = rules_arc.clone();
                let secrets_c = secrets_arc.clone();
                std::thread::spawn(move || {
                    let _guard = conn_guard;
                    let _ = handle_proxy_connection(
                        stream,
                        &rules_c,
                        &secrets_c,
                        block_private_egress,
                    );
                });
            }
        });

        Ok(Self {
            bind_addr,
            port,
            container_env_overrides: env_overrides,
            raw_secrets,
            #[cfg(test)]
            active_conns,
            stop,
            thread: Some(thread),
        })
    }

    pub fn shutdown(&mut self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wake blocking accept()
        let _ = TcpStream::connect_timeout(
            &self.bind_addr.parse().unwrap_or_else(|_| {
                std::net::SocketAddr::from(([127, 0, 0, 1], self.port))
            }),
            Duration::from_millis(200),
        );
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }

    #[cfg(test)]
    fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }
}

impl Drop for SecretProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) {
    let safe_reason = if has_crlf_or_nul(reason) {
        "Proxy Response"
    } else {
        reason
    };
    let mut head = format!("HTTP/1.1 {} {}\r\n", status, safe_reason);
    let mut has_ct = false;
    for (k, v) in headers {
        if !is_valid_header_name(k) || has_crlf_or_nul(v) {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "content-length" | "connection"
        ) {
            continue;
        }
        if lower == "content-type" {
            has_ct = true;
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    if !has_ct && !body.is_empty() {
        head.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn parse_target_url(raw_target: &str) -> Result<String, String> {
    if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
        return Ok(raw_target.to_string());
    }
    if let Some(rest) = raw_target.strip_prefix("/https/") {
        return Ok(format!("https://{}", rest));
    }
    if let Some(rest) = raw_target.strip_prefix("/http/") {
        return Ok(format!("http://{}", rest));
    }
    Err("Invalid credential proxy target; use /https/<host>/<path> or http://<host>/<path>".to_string())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut rest = haystack;
    while let Some(pos) = find_subslice(rest, needle) {
        out.extend_from_slice(&rest[..pos]);
        out.extend_from_slice(replacement);
        rest = &rest[pos + needle.len()..];
    }
    out.extend_from_slice(rest);
    out
}

fn scrub_bytes_secrets(input: &[u8], secrets: &[String]) -> Vec<u8> {
    if secrets.is_empty() || input.is_empty() {
        return input.to_vec();
    }
    let mut out = input.to_vec();
    for sec in secrets {
        if !sec.is_empty() && contains_bytes(&out, sec.as_bytes()) {
            out = replace_bytes(&out, sec.as_bytes(), b"[REDACTED]");
        }
    }
    out
}

#[derive(Debug)]
enum LineReadError {
    TooLong,
    Io(String),
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, LineReadError> {
    let mut out = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| LineReadError::Io(format!("read failed: {}", e)))?;
        if available.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                return Err(LineReadError::TooLong);
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(out));
        }
        let avail_len = available.len();
        if out.len().saturating_add(avail_len) > max_bytes {
            return Err(LineReadError::TooLong);
        }
        out.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

fn strip_line_ending(raw: &[u8]) -> Result<&[u8], &'static str> {
    let body = if let Some(b) = raw.strip_suffix(b"\r\n") {
        b
    } else if let Some(b) = raw.strip_suffix(b"\n") {
        b
    } else {
        raw
    };
    if body.contains(&b'\r') || body.contains(&b'\n') || body.contains(&0) {
        return Err("Embedded CR/LF/NUL in HTTP line");
    }
    Ok(body)
}

#[derive(Debug)]
enum BodyReadError {
    Malformed(String),
    TooLarge,
    Io(String),
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    length: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if length > max_bytes {
        return Err(BodyReadError::TooLarge);
    }
    let mut out = Vec::with_capacity(length.min(IO_CHUNK_BYTES));
    let mut remaining = length;
    let mut buf = [0u8; IO_CHUNK_BYTES];
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|e| BodyReadError::Io(format!("read body failed: {}", e)))?;
        if n == 0 {
            return Err(BodyReadError::Io("unexpected EOF reading body".to_string()));
        }
        out.extend_from_slice(&buf[..n]);
        remaining -= n;
    }
    Ok(out)
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    let mut out = Vec::new();
    let mut chunk_buf = [0u8; IO_CHUNK_BYTES];
    loop {
        let raw_line = match read_bounded_line(reader, MAX_PROXY_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => return Err(BodyReadError::Malformed("Truncated chunked body".to_string())),
            Err(LineReadError::TooLong) => {
                return Err(BodyReadError::Malformed("Chunk size line too long".to_string()));
            }
            Err(LineReadError::Io(e)) => return Err(BodyReadError::Io(e)),
        };
        let line_bytes = strip_line_ending(&raw_line)
            .map_err(|e| BodyReadError::Malformed(e.to_string()))?;
        let line_str = std::str::from_utf8(line_bytes)
            .map_err(|_| BodyReadError::Malformed("Invalid UTF-8 in chunk size line".to_string()))?;
        let size_token = line_str
            .split_once(';')
            .map(|(s, _)| s)
            .unwrap_or(line_str)
            .trim();
        if size_token.is_empty() || !size_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BodyReadError::Malformed("Invalid chunk size".to_string()));
        }
        let chunk_size = usize::from_str_radix(size_token, 16)
            .map_err(|_| BodyReadError::TooLarge)?;
        if chunk_size == 0 {
            // Consume optional trailer section up to empty line.
            let mut trailer_bytes = 0usize;
            for idx in 0..=MAX_PROXY_HEADER_LINES {
                if idx == MAX_PROXY_HEADER_LINES {
                    return Err(BodyReadError::Malformed("Too many trailer lines".to_string()));
                }
                let t_line = match read_bounded_line(reader, MAX_PROXY_LINE_BYTES) {
                    Ok(Some(l)) => l,
                    Ok(None) => break,
                    Err(LineReadError::TooLong) => {
                        return Err(BodyReadError::Malformed("Trailer line too long".to_string()));
                    }
                    Err(LineReadError::Io(e)) => return Err(BodyReadError::Io(e)),
                };
                trailer_bytes = trailer_bytes.saturating_add(t_line.len());
                if trailer_bytes > MAX_PROXY_HEADER_BYTES {
                    return Err(BodyReadError::Malformed("Trailer section too large".to_string()));
                }
                if t_line == b"\r\n" || t_line == b"\n" {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_size) > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
        let mut remaining = chunk_size;
        while remaining > 0 {
            let to_read = remaining.min(chunk_buf.len());
            let n = reader
                .read(&mut chunk_buf[..to_read])
                .map_err(|e| BodyReadError::Io(format!("read chunk data failed: {}", e)))?;
            if n == 0 {
                return Err(BodyReadError::Malformed("Truncated chunk data".to_string()));
            }
            out.extend_from_slice(&chunk_buf[..n]);
            remaining -= n;
        }
        // Expect CRLF (or LF) terminating each chunk payload.
        let mut term = [0u8; 2];
        reader
            .read_exact(&mut term[..1])
            .map_err(|_| BodyReadError::Malformed("Missing chunk terminator".to_string()))?;
        if term[0] == b'\r' {
            reader
                .read_exact(&mut term[1..2])
                .map_err(|_| BodyReadError::Malformed("Truncated CRLF chunk terminator".to_string()))?;
            if term[1] != b'\n' {
                return Err(BodyReadError::Malformed("Invalid chunk terminator".to_string()));
            }
        } else if term[0] != b'\n' {
            return Err(BodyReadError::Malformed("Invalid chunk terminator".to_string()));
        }
    }
}

fn read_eof_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, BodyReadError> {
    let mut out = Vec::new();
    let mut buf = [0u8; IO_CHUNK_BYTES];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| BodyReadError::Io(format!("read response failed: {}", e)))?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn is_hop_by_hop_or_sensitive_client_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host"
            | "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "content-length"
            | "cookie"
            | "accept-encoding"
    )
}

fn is_hop_by_hop_response_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "content-length"
    )
}

fn collect_connection_tokens(headers: &[(String, String)]) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    tokens.insert(t);
                }
            }
        }
    }
    tokens
}

fn format_host_header(scheme: &str, host: &str, port: u16) -> String {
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

fn connect_pinned_tcp(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, String> {
    let deadline = Instant::now().checked_add(timeout);
    let mut last_err = None;
    for addr in addrs {
        let remaining = match deadline {
            Some(dl) => dl.saturating_duration_since(Instant::now()),
            None => timeout,
        };
        if remaining.is_zero() {
            return Err("Timed out connecting to upstream".to_string());
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                return Ok(s);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "Failed to connect to validated upstream address(es): {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no addresses".to_string())
    ))
}

fn exchange_http_pinned<S: Read + Write>(
    mut stream: S,
    method: &str,
    host_header: &str,
    path_and_query: &str,
    outbound_headers: &[(String, String)],
    body: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    if has_crlf_or_nul(method) || has_crlf_or_nul(host_header) || has_crlf_or_nul(path_and_query) {
        return Err("Invalid control characters in outbound request line/host".to_string());
    }
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\n",
        method, path_and_query, host_header
    );
    for (k, v) in outbound_headers {
        if !is_valid_header_name(k) || has_crlf_or_nul(v) {
            return Err("Invalid outbound header name or value".to_string());
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    let include_cl = !body.is_empty() || !matches!(method, "GET" | "HEAD" | "DELETE");
    if include_cl {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write upstream request headers failed: {}", e))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| format!("write upstream request body failed: {}", e))?;
    }
    stream
        .flush()
        .map_err(|e| format!("flush upstream request failed: {}", e))?;

    let mut reader = BufReader::new(stream);
    let (status, resp_headers) = {
        let mut final_status = 0u16;
        let mut final_headers = Vec::new();
        for round in 0..4 {
            let status_raw = match read_bounded_line(&mut reader, MAX_PROXY_LINE_BYTES) {
                Ok(Some(l)) => l,
                Ok(None) => return Err("Upstream closed connection before response".to_string()),
                Err(LineReadError::TooLong) => {
                    return Err("Upstream status line too long".to_string());
                }
                Err(LineReadError::Io(e)) => return Err(e),
            };
            let status_bytes = strip_line_ending(&status_raw)
                .map_err(|e| format!("Upstream status line invalid: {}", e))?;
            let status_line = std::str::from_utf8(status_bytes)
                .map_err(|_| "Upstream status line is not valid UTF-8".to_string())?;
            let mut sp = status_line.split_whitespace();
            let _http_ver = sp
                .next()
                .filter(|v| v.starts_with("HTTP/1."))
                .ok_or_else(|| "Upstream returned invalid HTTP version".to_string())?;
            let code_str = sp
                .next()
                .ok_or_else(|| "Upstream status line missing code".to_string())?;
            let status: u16 = code_str
                .parse()
                .ok()
                .filter(|c| (100..=599).contains(c))
                .ok_or_else(|| "Upstream returned invalid HTTP status code".to_string())?;

            let mut headers = Vec::new();
            let mut total_bytes = 0usize;
            let mut done_headers = false;
            for _ in 0..MAX_PROXY_HEADER_LINES {
                let raw = match read_bounded_line(&mut reader, MAX_PROXY_LINE_BYTES) {
                    Ok(Some(l)) => l,
                    Ok(None) => {
                        done_headers = true;
                        break;
                    }
                    Err(LineReadError::TooLong) => {
                        return Err("Upstream header line too long".to_string());
                    }
                    Err(LineReadError::Io(e)) => return Err(e),
                };
                total_bytes = total_bytes.saturating_add(raw.len());
                if total_bytes > MAX_PROXY_HEADER_BYTES {
                    return Err("Upstream response headers exceed limit".to_string());
                }
                if raw == b"\r\n" || raw == b"\n" {
                    done_headers = true;
                    break;
                }
                let line_bytes = strip_line_ending(&raw)
                    .map_err(|e| format!("Upstream header CRLF violation: {}", e))?;
                let line_str = std::str::from_utf8(line_bytes)
                    .map_err(|_| "Upstream header is not valid UTF-8".to_string())?;
                let (name, val) = line_str
                    .split_once(':')
                    .ok_or_else(|| "Upstream returned malformed header line".to_string())?;
                let n_trim = name.trim();
                let v_trim = val.trim();
                if !is_valid_header_name(n_trim) || has_crlf_or_nul(v_trim) {
                    return Err("Upstream returned invalid header name or value".to_string());
                }
                headers.push((n_trim.to_string(), v_trim.to_string()));
            }
            if !done_headers {
                return Err("Upstream returned too many response headers".to_string());
            }

            // Skip 1xx informational responses (e.g. 100 Continue).
            if (100..200).contains(&status) && status != 101 && round < 3 {
                continue;
            }
            final_status = status;
            final_headers = headers;
            break;
        }
        (final_status, final_headers)
    };

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for (k, v) in &resp_headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            let lower = v.to_ascii_lowercase();
            if lower.split(',').any(|p| p.trim() == "chunked") {
                is_chunked = true;
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            let parsed = v
                .parse::<usize>()
                .map_err(|_| "Upstream returned invalid Content-Length".to_string())?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err("Upstream returned conflicting Content-Length headers".to_string());
            }
            content_length = Some(parsed);
        }
    }

    let body_bytes = if method == "HEAD"
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(&mut reader, MAX_PROXY_RESPONSE_BYTES)
            .map_err(|e| format!("Upstream chunked response failed: {:?}", e))?
    } else if let Some(cl) = content_length {
        read_exact_bounded(&mut reader, cl, MAX_PROXY_RESPONSE_BYTES)
            .map_err(|e| format!("Upstream response body failed: {:?}", e))?
    } else {
        read_eof_bounded(&mut reader, MAX_PROXY_RESPONSE_BYTES)
            .map_err(|e| format!("Upstream response body failed: {:?}", e))?
    };

    Ok((status, resp_headers, body_bytes))
}

fn handle_proxy_connection(
    mut stream: TcpStream,
    rules: &[CompiledInjectionRule],
    raw_secrets: &[String],
    block_private_egress: bool,
) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let reader_stream = stream
        .try_clone()
        .map_err(|e| format!("clone tcp stream failed: {}", e))?;
    let mut reader = BufReader::new(reader_stream);

    let req_line_raw = match read_bounded_line(&mut reader, MAX_PROXY_LINE_BYTES) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(()),
        Err(LineReadError::TooLong) => {
            write_http_response(&mut stream, 400, "Bad Request", &[], b"Request line too long");
            return Ok(());
        }
        Err(LineReadError::Io(e)) => return Err(e),
    };
    let req_line_bytes = match strip_line_ending(&req_line_raw) {
        Ok(b) => b,
        Err(msg) => {
            write_http_response(&mut stream, 400, "Bad Request", &[], msg.as_bytes());
            return Ok(());
        }
    };
    let Ok(request_line) = std::str::from_utf8(req_line_bytes) else {
        write_http_response(&mut stream, 400, "Bad Request", &[], b"Invalid UTF-8 in request line");
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_http_response(&mut stream, 400, "Bad Request", &[], b"Malformed request line");
        return Ok(());
    }
    let method = parts[0].to_ascii_uppercase();
    if !is_valid_header_name(&method) {
        write_http_response(&mut stream, 400, "Bad Request", &[], b"Invalid HTTP method");
        return Ok(());
    }
    let raw_target = parts[1];

    let mut req_headers: Vec<(String, String)> = Vec::new();
    let mut total_header_bytes = 0usize;
    let mut content_length: Option<usize> = None;
    let mut transfer_encoding: Option<String> = None;
    let mut finished_headers = false;

    for _ in 0..MAX_PROXY_HEADER_LINES {
        let raw_line = match read_bounded_line(&mut reader, MAX_PROXY_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => {
                finished_headers = true;
                break;
            }
            Err(LineReadError::TooLong) => {
                write_http_response(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    &[],
                    b"Header line exceeds 8 KiB limit",
                );
                return Ok(());
            }
            Err(LineReadError::Io(e)) => return Err(e),
        };
        total_header_bytes = total_header_bytes.saturating_add(raw_line.len());
        if total_header_bytes > MAX_PROXY_HEADER_BYTES {
            write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &[],
                b"Total headers exceed 64 KiB limit",
            );
            return Ok(());
        }
        if raw_line == b"\r\n" || raw_line == b"\n" {
            finished_headers = true;
            break;
        }
        let line_bytes = match strip_line_ending(&raw_line) {
            Ok(b) => b,
            Err(msg) => {
                write_http_response(&mut stream, 400, "Bad Request", &[], msg.as_bytes());
                return Ok(());
            }
        };
        let Ok(line_str) = std::str::from_utf8(line_bytes) else {
            write_http_response(&mut stream, 400, "Bad Request", &[], b"Invalid UTF-8 in header");
            return Ok(());
        };
        let Some((name, val)) = line_str.split_once(':') else {
            write_http_response(&mut stream, 400, "Bad Request", &[], b"Malformed header line");
            return Ok(());
        };
        let n_trim = name.trim();
        let v_trim = val.trim();
        if !is_valid_header_name(n_trim) || has_crlf_or_nul(v_trim) {
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                b"Invalid header name or value",
            );
            return Ok(());
        }
        if n_trim.eq_ignore_ascii_case("content-length") {
            let Ok(cl) = v_trim.parse::<usize>() else {
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[],
                    b"Invalid Content-Length header",
                );
                return Ok(());
            };
            if let Some(prev) = content_length
                && prev != cl
            {
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[],
                    b"Conflicting Content-Length headers",
                );
                return Ok(());
            }
            content_length = Some(cl);
        } else if n_trim.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding.is_some() {
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &[],
                    b"Duplicate Transfer-Encoding header",
                );
                return Ok(());
            }
            transfer_encoding = Some(v_trim.to_string());
        }
        req_headers.push((n_trim.to_string(), v_trim.to_string()));
    }

    if !finished_headers {
        write_http_response(
            &mut stream,
            431,
            "Request Header Fields Too Large",
            &[],
            b"Too many header lines",
        );
        return Ok(());
    }

    // Reject ambiguous Transfer-Encoding + Content-Length (request smuggling defense).
    if transfer_encoding.is_some() && content_length.is_some() {
        write_http_response(
            &mut stream,
            400,
            "Bad Request",
            &[],
            b"Request must not include both Transfer-Encoding and Content-Length",
        );
        return Ok(());
    }

    let body = if let Some(te) = transfer_encoding {
        if !te.eq_ignore_ascii_case("chunked") {
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                &[],
                b"Unsupported Transfer-Encoding",
            );
            return Ok(());
        }
        match read_chunked_body(&mut reader, MAX_PROXY_REQUEST_BYTES) {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                write_http_response(
                    &mut stream,
                    413,
                    "Payload Too Large",
                    &[],
                    b"Request body too large",
                );
                return Ok(());
            }
            Err(BodyReadError::Malformed(e)) => {
                write_http_response(&mut stream, 400, "Bad Request", &[], e.as_bytes());
                return Ok(());
            }
            Err(BodyReadError::Io(e)) => return Err(e),
        }
    } else if let Some(cl) = content_length {
        match read_exact_bounded(&mut reader, cl, MAX_PROXY_REQUEST_BYTES) {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                write_http_response(
                    &mut stream,
                    413,
                    "Payload Too Large",
                    &[],
                    b"Request body too large",
                );
                return Ok(());
            }
            Err(BodyReadError::Malformed(e)) => {
                write_http_response(&mut stream, 400, "Bad Request", &[], e.as_bytes());
                return Ok(());
            }
            Err(BodyReadError::Io(e)) => return Err(e),
        }
    } else {
        Vec::new()
    };

    let target_url = match parse_target_url(raw_target) {
        Ok(u) => u,
        Err(e) => {
            write_http_response(&mut stream, 400, "Bad Request", &[], e.as_bytes());
            return Ok(());
        }
    };
    let (scheme, target_host, target_port, path_and_query, resolved_addrs) =
        match validate_and_resolve_outbound_http_url_full(
            &target_url,
            !block_private_egress,
            true,
        ) {
            Ok(v) => v,
            Err(e) => {
                write_http_response(&mut stream, 403, "Forbidden", &[], e.as_bytes());
                return Ok(());
            }
        };

    // Host must match at least one configured injection rule
    let matching_rules: Vec<&CompiledInjectionRule> = rules
        .iter()
        .filter(|r| rule_allows_host(r, &target_host))
        .collect();
    if matching_rules.is_empty() {
        write_http_response(
            &mut stream,
            403,
            "Forbidden",
            &[],
            b"Target host is not in credential proxy allowedHosts",
        );
        return Ok(());
    }

    // Reject if ANY placeholder token is being exfiltrated via headers, URL, query, or body
    // to a host outside that placeholder's allowlist.
    for rule in rules {
        if rule_allows_host(rule, &target_host) {
            continue;
        }
        let in_url = raw_target.contains(&rule.placeholder) || target_url.contains(&rule.placeholder);
        let in_body = contains_bytes(&body, rule.placeholder.as_bytes());
        let in_headers = req_headers
            .iter()
            .any(|(k, v)| k.contains(&rule.placeholder) || v.contains(&rule.placeholder));
        if in_url || in_body || in_headers {
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                &[],
                b"Blocked attempt to send scoped credential placeholder to unauthorized host",
            );
            return Ok(());
        }
    }

    // Strip hop-by-hop headers, sensitive client headers, and any headers named in `Connection`.
    let conn_tokens = collect_connection_tokens(&req_headers);
    let mut outbound_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in req_headers {
        let lower = k.to_ascii_lowercase();
        if is_hop_by_hop_or_sensitive_client_header(&lower) || conn_tokens.contains(&lower) {
            continue;
        }
        let mut replaced = v;
        for rule in &matching_rules {
            if replaced.contains(&rule.placeholder) {
                replaced = replaced.replace(&rule.placeholder, &rule.secret_value);
            }
        }
        outbound_headers.push((k, replaced));
    }

    // Always overwrite/replace any client header matching rule.header_name.
    for rule in &matching_rules {
        if let Some(ref hdr_name) = rule.header_name {
            outbound_headers.retain(|(k, _)| !k.eq_ignore_ascii_case(hdr_name));
            outbound_headers.push((
                hdr_name.clone(),
                format!("{}{}", rule.header_prefix, rule.secret_value),
            ));
        }
    }

    // Dial pinned resolved SocketAddr directly to prevent DNS rebinding TOCTOU.
    let host_header = format_host_header(&scheme, &target_host, target_port);
    let upstream_result = connect_pinned_tcp(&resolved_addrs, Duration::from_secs(30)).and_then(|tcp| {
        if scheme == "https" {
            let sni_host = target_host.trim_end_matches('.');
            let tls = TlsStream::connect(tcp, sni_host)
                .map_err(|e| format!("TLS handshake failed: {}", e))?;
            exchange_http_pinned(tls, &method, &host_header, &path_and_query, &outbound_headers, &body)
        } else {
            exchange_http_pinned(tcp, &method, &host_header, &path_and_query, &outbound_headers, &body)
        }
    });

    match upstream_result {
        Ok((status, resp_headers, resp_body)) => {
            let resp_conn_tokens = collect_connection_tokens(&resp_headers);
            let safe_body = scrub_bytes_secrets(&resp_body, raw_secrets);
            let safe_headers: Vec<(String, String)> = resp_headers
                .into_iter()
                .filter(|(k, _)| {
                    let lower = k.to_ascii_lowercase();
                    !is_hop_by_hop_response_header(&lower) && !resp_conn_tokens.contains(&lower)
                })
                .map(|(k, v)| {
                    let safe_v = scrub_bytes_secrets(v.as_bytes(), raw_secrets);
                    (k, String::from_utf8_lossy(&safe_v).into_owned())
                })
                .collect();
            let reason = if (200..300).contains(&status) {
                "OK"
            } else {
                "Proxy Response"
            };
            write_http_response(&mut stream, status, reason, &safe_headers, &safe_body);
        }
        Err(e) => {
            let msg = format!("Upstream request failed: {}", e);
            let safe_msg = scrub_bytes_secrets(msg.as_bytes(), raw_secrets);
            write_http_response(&mut stream, 502, "Bad Gateway", &[], &safe_msg);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use webergency_stack_core::net::http::HttpClient;

    #[test]
    fn host_pattern_matching() {
        assert!(host_matches_pattern("api.openai.com", "api.openai.com"));
        assert!(host_matches_pattern("api.openai.com.", "api.openai.com"));
        assert!(host_matches_pattern("api.openai.com", "api.openai.com."));
        assert!(host_matches_pattern("sub.example.com", "*.example.com"));
        assert!(host_matches_pattern("sub.example.com.", "*.example.com."));
        assert!(host_matches_pattern("example.com", "*.example.com"));
        assert!(!host_matches_pattern("evilexample.com", "*.example.com"));
        assert!(host_matches_pattern("127.0.0.1", "127.0.0.1:8080"));
        assert!(host_matches_pattern("[::1]:8080", "::1"));
        assert!(host_matches_pattern("[::1]:8080", "[::1]"));
        assert!(host_matches_pattern("::1", "[::1]:8080"));
        assert!(host_matches_pattern("2001:db8::1", "2001:db8::1"));
        assert!(!host_matches_pattern("[::1]:bad", "::1"));
    }

    #[test]
    fn scrub_bytes_secrets_handles_non_utf8_and_502_errors() {
        let secrets = vec!["sk-secret-12345".to_string(), "sk-sec".to_string()];
        let mut raw = vec![0xff, 0xfe, b'x'];
        raw.extend_from_slice(b"sk-secret-12345");
        raw.extend_from_slice(&[0x80, 0xc3, 0x28]);
        let scrubbed = scrub_bytes_secrets(&raw, &secrets);
        assert!(!contains_bytes(&scrubbed, b"sk-secret-12345"));
        assert!(contains_bytes(&scrubbed, b"[REDACTED]"));
        assert_eq!(&scrubbed[..3], &[0xff, 0xfe, b'x']);
        assert_eq!(&scrubbed[scrubbed.len() - 3..], &[0x80, 0xc3, 0x28]);
    }

    fn send_raw_http(addr: &str, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        s.write_all(req).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[test]
    fn secret_proxy_injects_on_allowlisted_host_blocks_exfil_and_redacts_echo() {
        // Start local mock upstream server
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let up_thread = std::thread::spawn(move || {
            for conn in upstream.incoming().take(1) {
                let mut s = conn.unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp_body = format!("echo:{}", req);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let real_secret = "sk-real-enterprise-secret-99999";
        let specs = vec![SecretInjectionSpec {
            env_var: "OPENAI_API_KEY".to_string(),
            secret_value: real_secret.to_string(),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            header_name: Some("Authorization".to_string()),
            header_prefix: Some("Bearer ".to_string()),
            base_url_env_var: Some("OPENAI_BASE_URL".to_string()),
        }];

        // allow private egress in unit test since mock upstream is on 127.0.0.1
        let mut proxy = SecretProxyHandle::start("127.0.0.1".parse().unwrap(), &specs, false).unwrap();
        let placeholder = proxy.container_env_overrides["OPENAI_API_KEY"].clone();
        assert_ne!(placeholder, real_secret);
        assert!(placeholder.starts_with("aether_sec_"));

        let client = HttpClient::new().timeout(Duration::from_secs(5));

        // 1. Valid allowlisted host -> secret injected upstream, echoed secret REDACTED in response
        let ok_url = format!("http://{}/http/127.0.0.1:{}/v1/test", proxy.bind_addr, up_port);
        let resp = client
            .request_with_headers(
                "GET",
                &ok_url,
                &[("X-Custom", &format!("key={}", placeholder))],
                &[],
            )
            .unwrap();
        assert_eq!(resp.status(), 200);
        let text = String::from_utf8_lossy(&resp.body);
        assert!(
            !text.contains(real_secret),
            "Real secret must be redacted from response! got: {}",
            text
        );
        assert!(text.contains("[REDACTED]"));

        // 2. Non-allowlisted host -> 403 Forbidden
        let bad_url = format!("http://{}/https/evil.example.com/steal", proxy.bind_addr);
        let bad_resp = client
            .request_with_headers("GET", &bad_url, &[("Authorization", &placeholder)], &[])
            .unwrap();
        assert_eq!(bad_resp.status(), 403);

        proxy.shutdown();
        let _ = up_thread.join();
    }

    #[test]
    fn secret_proxy_enforces_header_bounds_crlf_hop_by_hop_and_overwrite() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let up_thread = std::thread::spawn(move || {
            for conn in upstream.incoming().take(2) {
                let mut s = conn.unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut req_bytes = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    match s.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            req_bytes.extend_from_slice(&tmp[..n]);
                            if expected_total.is_none()
                                && let Some(hdr_end) = find_subslice(&req_bytes, b"\r\n\r\n")
                            {
                                let hdr_str = String::from_utf8_lossy(&req_bytes[..hdr_end]);
                                let cl = hdr_str
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                expected_total = Some(hdr_end + 4 + cl);
                            }
                            if let Some(total) = expected_total
                                && req_bytes.len() >= total
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&req_bytes).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    req.len(),
                    req
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let real_secret = "sk-overwrite-test-secret-abc";
        let specs = vec![SecretInjectionSpec {
            env_var: "API_KEY".to_string(),
            secret_value: real_secret.to_string(),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            header_name: Some("Authorization".to_string()),
            header_prefix: Some("Bearer ".to_string()),
            base_url_env_var: None,
        }];
        let mut proxy = SecretProxyHandle::start("127.0.0.1".parse().unwrap(), &specs, false).unwrap();

        // 1. Oversized header line (> 8 KiB) -> 431
        let big_val = "a".repeat(MAX_PROXY_LINE_BYTES + 100);
        let big_req = format!(
            "GET /http/127.0.0.1:{}/v1/test HTTP/1.1\r\nHost: proxy\r\nX-Big: {}\r\n\r\n",
            up_port, big_val
        );
        let r_big = send_raw_http(&proxy.bind_addr, big_req.as_bytes());
        assert!(r_big.starts_with("HTTP/1.1 431"), "expected 431, got: {}", r_big);

        // 2. Total headers > 64 KiB -> 431
        let mut total_req = format!("GET /http/127.0.0.1:{}/v1/test HTTP/1.1\r\nHost: proxy\r\n", up_port);
        let chunk_hdr = "b".repeat(4000);
        for i in 0..20 {
            total_req.push_str(&format!("X-H{}: {}\r\n", i, chunk_hdr));
        }
        total_req.push_str("\r\n");
        let r_total = send_raw_http(&proxy.bind_addr, total_req.as_bytes());
        assert!(r_total.starts_with("HTTP/1.1 431"), "expected 431, got: {}", r_total);

        // 3. Bare CR inside header value -> 400
        let crlf_req = format!(
            "GET /http/127.0.0.1:{}/v1/test HTTP/1.1\r\nHost: proxy\r\nX-Bad: foo\rbar\r\n\r\n",
            up_port
        );
        let r_crlf = send_raw_http(&proxy.bind_addr, crlf_req.as_bytes());
        assert!(r_crlf.starts_with("HTTP/1.1 400"), "expected 400, got: {}", r_crlf);

        // 4. Hop-by-hop + sensitive headers stripped, and client Authorization overwritten
        let hop_req = format!(
            "GET /http/127.0.0.1:{}/v1/echo HTTP/1.1\r\n\
             Host: proxy\r\n\
             Authorization: Bearer client-spoofed\r\n\
             Cookie: session=evil\r\n\
             Proxy-Authorization: Basic secret\r\n\
             Keep-Alive: timeout=5\r\n\
             Upgrade: websocket\r\n\
             TE: trailers\r\n\
             Trailer: X-Foo\r\n\
             Connection: X-Custom-Hop\r\n\
             X-Custom-Hop: drop-me\r\n\
             X-Keep: keep-me\r\n\r\n",
            up_port
        );
        let r_hop = send_raw_http(&proxy.bind_addr, hop_req.as_bytes());
        assert!(r_hop.starts_with("HTTP/1.1 200"), "expected 200, got: {}", r_hop);
        let lower = r_hop.to_ascii_lowercase();
        assert!(!lower.contains("client-spoofed"));
        assert!(!lower.contains("session=evil"));
        assert!(!lower.contains("proxy-authorization"));
        assert!(!lower.contains("keep-alive"));
        assert!(!lower.contains("upgrade:"));
        assert!(!lower.contains("te:"));
        assert!(!lower.contains("trailer:"));
        assert!(!lower.contains("drop-me"));
        assert!(lower.contains("x-keep: keep-me"));
        // Overwritten secret was sent upstream and redacted in the echoed response.
        assert!(!r_hop.contains(real_secret));
        assert!(r_hop.contains("authorization: Bearer [REDACTED]") || r_hop.contains("Authorization: Bearer [REDACTED]"));

        // 5. Chunked request body decoded and forwarded properly
        let chunked_req = format!(
            "POST /http/127.0.0.1:{}/v1/chunk HTTP/1.1\r\n\
             Host: proxy\r\n\
             Transfer-Encoding: chunked\r\n\r\n\
             5\r\nhello\r\n\
             6\r\n world\r\n\
             0\r\n\r\n",
            up_port
        );
        let r_chunk = send_raw_http(&proxy.bind_addr, chunked_req.as_bytes());
        assert!(r_chunk.starts_with("HTTP/1.1 200"), "expected 200, got: {}", r_chunk);
        assert!(r_chunk.contains("hello world"), "chunked body missing: {}", r_chunk);

        proxy.shutdown();
        let _ = up_thread.join();
    }

    #[test]
    fn secret_proxy_blocks_placeholder_exfil_in_url_and_body() {
        let specs = vec![
            SecretInjectionSpec {
                env_var: "KEY_A".to_string(),
                secret_value: "secret-a".to_string(),
                allowed_hosts: vec!["127.0.0.1".to_string()],
                header_name: None,
                header_prefix: None,
                base_url_env_var: None,
            },
            SecretInjectionSpec {
                env_var: "KEY_B".to_string(),
                secret_value: "secret-b".to_string(),
                allowed_hosts: vec!["api.other.example".to_string()],
                header_name: None,
                header_prefix: None,
                base_url_env_var: None,
            },
        ];
        let mut proxy = SecretProxyHandle::start("127.0.0.1".parse().unwrap(), &specs, false).unwrap();
        let key_b_placeholder = proxy.container_env_overrides["KEY_B"].clone();

        // KEY_B placeholder sent to 127.0.0.1 (allowed for KEY_A, NOT for KEY_B) via query string -> 403
        let url_req = format!(
            "GET /http/127.0.0.1:1/leak?token={} HTTP/1.1\r\nHost: proxy\r\n\r\n",
            key_b_placeholder
        );
        let r_url = send_raw_http(&proxy.bind_addr, url_req.as_bytes());
        assert!(r_url.starts_with("HTTP/1.1 403"), "expected 403, got: {}", r_url);

        // KEY_B placeholder sent to 127.0.0.1 via body -> 403
        let body = format!("payload={}", key_b_placeholder);
        let body_req = format!(
            "POST /http/127.0.0.1:1/leak HTTP/1.1\r\nHost: proxy\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let r_body = send_raw_http(&proxy.bind_addr, body_req.as_bytes());
        assert!(r_body.starts_with("HTTP/1.1 403"), "expected 403, got: {}", r_body);

        // Reject both Transfer-Encoding and Content-Length together
        let smuggle_req = "POST /http/127.0.0.1:1/x HTTP/1.1\r\nHost: proxy\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        let r_smug = send_raw_http(&proxy.bind_addr, smuggle_req.as_bytes());
        assert!(r_smug.starts_with("HTTP/1.1 400"), "expected 400, got: {}", r_smug);

        proxy.shutdown();
    }

    #[test]
    fn secret_proxy_returns_503_when_concurrency_cap_exceeded() {
        let specs = vec![SecretInjectionSpec {
            env_var: "KEY".to_string(),
            secret_value: "secret-val".to_string(),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            header_name: None,
            header_prefix: None,
            base_url_env_var: None,
        }];
        let mut proxy = SecretProxyHandle::start_with_max_conns(
            "127.0.0.1".parse().unwrap(),
            &specs,
            false,
            1,
        )
        .unwrap();

        // Hold the sole connection slot open without sending request line.
        let mut holder = TcpStream::connect(&proxy.bind_addr).unwrap();
        let start = Instant::now();
        while proxy.active_connections() == 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(proxy.active_connections(), 1);

        let r_503 = send_raw_http(
            &proxy.bind_addr,
            b"GET /http/127.0.0.1:1/x HTTP/1.1\r\nHost: proxy\r\n\r\n",
        );
        assert!(r_503.starts_with("HTTP/1.1 503"), "expected 503, got: {}", r_503);

        // Close holder and verify RAII guard releases slot.
        let _ = holder.write_all(b"\r\n");
        drop(holder);
        let release_start = Instant::now();
        while proxy.active_connections() > 0 && release_start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(proxy.active_connections(), 0);

        proxy.shutdown();
    }

    #[test]
    fn chunked_decoder_enforces_cap_and_rejects_malformed() {
        let mut ok_reader = BufReader::new(&b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Tr: v\r\n\r\n"[..]);
        let decoded = read_chunked_body(&mut ok_reader, 16).unwrap();
        assert_eq!(decoded, b"hello world");

        let mut big_reader = BufReader::new(&b"a\r\n0123456789\r\n0\r\n\r\n"[..]);
        assert!(matches!(
            read_chunked_body(&mut big_reader, 9),
            Err(BodyReadError::TooLarge)
        ));

        let mut bad_reader = BufReader::new(&b"zz\r\nhello\r\n0\r\n\r\n"[..]);
        assert!(matches!(
            read_chunked_body(&mut bad_reader, 64),
            Err(BodyReadError::Malformed(_))
        ));
    }

    #[test]
    fn secret_proxy_rejects_upstream_crlf_and_scrubs_502_body() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let secret = "sk-upstream-error-secret-xyz";
        let up_thread = std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                // Bare CR embedded inside upstream header value containing secret
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nX-Evil: leak-{}\rinjected\r\nContent-Length: 2\r\n\r\nok",
                    secret
                );
                let _ = s.write_all(raw.as_bytes());
            }
        });

        let specs = vec![SecretInjectionSpec {
            env_var: "KEY".to_string(),
            secret_value: secret.to_string(),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            header_name: None,
            header_prefix: None,
            base_url_env_var: None,
        }];
        let mut proxy = SecretProxyHandle::start("127.0.0.1".parse().unwrap(), &specs, false).unwrap();

        let req = format!(
            "GET /http/127.0.0.1:{}/v1/test HTTP/1.1\r\nHost: proxy\r\n\r\n",
            up_port
        );
        let resp = send_raw_http(&proxy.bind_addr, req.as_bytes());
        assert!(resp.starts_with("HTTP/1.1 502"), "expected 502, got: {}", resp);
        assert!(
            !resp.contains(secret),
            "502 body must not leak raw secret, got: {}",
            resp
        );

        proxy.shutdown();
        let _ = up_thread.join();
    }
}
