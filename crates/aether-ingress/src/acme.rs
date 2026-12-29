use std::collections::HashMap;
use std::fs;
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aether_common::system::ingress::{IngressCertMode, IngressConfig};
use webergency_stack_core::codec::ConfigValue;
use webergency_stack_core::codec::json as core_json;
use webergency_stack_core::net::TcpStream as AsyncTcpStream;
use webergency_stack_core::net::tls::{AsyncTlsStream, TlsClientConfig, TlsConnector};
use webergency_stack_core::rt;
use webergency_stack_core::security::crypto::base64::encode_url_safe;
use webergency_stack_core::security::crypto::p256::P256Keypair;
use webergency_stack_core::security::crypto::sha256::Sha256;
use webergency_stack_core::security::crypto::x509::{
    generate_p256_csr_der, p256_keypair_to_pkcs8_pem, parse_pkcs8_p256_pem,
};

use crate::certs::{
    IngressCertResolver, now_unix_secs, parse_cert_chain_pem, safe_host_dir_name,
    write_atomic_with_mode,
};

/// Renew ACME certificates when fewer than 30 days remain.
pub const ACME_RENEWAL_THRESHOLD_SECS: u64 = 30 * 24 * 60 * 60;
/// Check certificates for renewal every 6 hours.
pub const ACME_RENEWAL_CHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;

const MAX_BAD_NONCE_RETRIES: usize = 3;
const MAX_POLL_ATTEMPTS: usize = 30;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Thread-safe store mapping ACME HTTP-01 challenge tokens to keyAuthorizations.
pub type Http01ChallengeStore = Arc<RwLock<HashMap<String, String>>>;

pub fn new_challenge_store() -> Http01ChallengeStore {
    Arc::new(RwLock::new(HashMap::new()))
}

/// Returns `true` if a certificate expiring at `not_after_unix` should be renewed at `now_unix`.
pub fn needs_renewal(not_after_unix: u64, now_unix: u64) -> bool {
    not_after_unix <= now_unix
        || not_after_unix.saturating_sub(now_unix) < ACME_RENEWAL_THRESHOLD_SECS
}

/// Returns canonical RFC 7638 JWK JSON for a P-256 public key (lexicographic keys, no whitespace).
pub fn p256_jwk_json(kp: &P256Keypair) -> String {
    let pub_key = kp.public_key();
    let x = encode_url_safe(&pub_key.x);
    let y = encode_url_safe(&pub_key.y);
    format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        x, y
    )
}

/// Computes the base64url-encoded SHA-256 thumbprint of a P-256 account keypair's JWK.
pub fn p256_jwk_thumbprint(kp: &P256Keypair) -> String {
    let jwk = p256_jwk_json(kp);
    let digest = Sha256::digest(jwk.as_bytes());
    encode_url_safe(&digest)
}

/// Computes the DNS-01 `_acme-challenge` TXT record value from a keyAuthorization string.
pub fn dns01_txt_value(key_auth: &str) -> String {
    let digest = Sha256::digest(key_auth.as_bytes());
    encode_url_safe(&digest)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Builds a flattened JSON Web Signature (RFC 7515 / RFC 8555) signed with ES256 (P-256 + SHA-256).
///
/// The signature uses raw 64-byte IEEE P1363 `r || s` encoding as required by JWS.
pub fn sign_jws_es256(
    kp: &P256Keypair,
    url: &str,
    nonce: &str,
    payload: &str,
    kid: Option<&str>,
) -> String {
    let protected_json = if let Some(kid_url) = kid {
        format!(
            r#"{{"alg":"ES256","kid":"{}","nonce":"{}","url":"{}"}}"#,
            json_escape(kid_url),
            json_escape(nonce),
            json_escape(url)
        )
    } else {
        format!(
            r#"{{"alg":"ES256","jwk":{},"nonce":"{}","url":"{}"}}"#,
            p256_jwk_json(kp),
            json_escape(nonce),
            json_escape(url)
        )
    };

    let protected_b64 = encode_url_safe(protected_json.as_bytes());
    let payload_b64 = if payload.is_empty() {
        String::new()
    } else {
        encode_url_safe(payload.as_bytes())
    };
    let signing_input = format!("{}.{}", protected_b64, payload_b64);
    let sig_raw = kp.sign_raw(signing_input.as_bytes());
    let sig_b64 = encode_url_safe(&sig_raw);

    format!(
        r#"{{"protected":"{}","payload":"{}","signature":"{}"}}"#,
        protected_b64, payload_b64, sig_b64
    )
}

#[derive(Debug, Clone)]
pub struct AcmeHttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl AcmeHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn body_string(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

struct ParsedUrl {
    https: bool,
    host: String,
    host_header: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(url: &str) -> Result<ParsedUrl, String> {
    let trimmed = url.trim();
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("Unsupported URL scheme in '{}'", url));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    let default_port = if https { 443u16 } else { 80u16 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| format!("Invalid IPv6 URL host in '{}'", url))?;
        let h = after_bracket[..end].to_string();
        let tail = &after_bracket[end + 1..];
        let p = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in '{}'", url))?
        } else {
            default_port
        };
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in '{}'", url))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(format!("Empty host in URL '{}'", url));
    }
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };

    Ok(ParsedUrl {
        https,
        host,
        host_header,
        port,
        path_and_query,
    })
}

enum AcmeTransport {
    Plain(AsyncTcpStream),
    Tls(AsyncTlsStream),
}

impl AcmeTransport {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        let end = pos.saturating_add(size).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    out
}

async fn send_http_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    insecure_tls: bool,
) -> Result<AcmeHttpResponse, String> {
    let parsed = parse_http_url(url)?;
    let addrs: Vec<_> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}:{}': {}", parsed.host, parsed.port, e))?
        .collect();
    let addr = addrs
        .first()
        .copied()
        .ok_or_else(|| format!("No socket address resolved for '{}'", parsed.host))?;

    let mut transport = if parsed.https {
        let tcp = rt::timeout(HTTP_TIMEOUT, AsyncTcpStream::connect(addr))
            .await
            .map_err(|_| format!("Connect timed out for '{}'", url))?
            .map_err(|e| format!("TCP connect failed for '{}': {}", url, e))?;
        let tls_cfg = if insecure_tls {
            TlsClientConfig::danger_insecure_no_verify()
        } else {
            TlsClientConfig::default()
        };
        let connector = TlsConnector::new(tls_cfg).with_handshake_timeout(HTTP_TIMEOUT);
        let tls = connector
            .connect(tcp, &parsed.host)
            .await
            .map_err(|e| format!("TLS handshake failed for '{}': {}", url, e))?;
        AcmeTransport::Tls(tls)
    } else {
        let tcp = rt::timeout(HTTP_TIMEOUT, AsyncTcpStream::connect(addr))
            .await
            .map_err(|_| format!("Connect timed out for '{}'", url))?
            .map_err(|e| format!("TCP connect failed for '{}': {}", url, e))?;
        AcmeTransport::Plain(tcp)
    };

    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: aether-ingress/0.2.0\r\n",
        method, parsed.path_and_query, parsed.host_header
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !body.is_empty() || method.eq_ignore_ascii_case("POST") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    let mut req_bytes = req.into_bytes();
    req_bytes.extend_from_slice(body);

    rt::timeout(HTTP_TIMEOUT, transport.write_all(&req_bytes))
        .await
        .map_err(|_| format!("Write timed out for '{}'", url))?
        .map_err(|e| format!("Write failed for '{}': {}", url, e))?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = rt::timeout(HTTP_TIMEOUT, transport.read(&mut chunk))
            .await
            .map_err(|_| format!("Read timed out for '{}'", url))?
            .map_err(|e| format!("Read failed for '{}': {}", url, e))?;
        if n == 0 {
            return Err(format!("Unexpected EOF reading response headers from '{}'", url));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(format!("Response headers too large from '{}'", url));
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| format!("Empty HTTP response from '{}'", url))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Malformed HTTP status line '{}' from '{}'", status_line, url))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut raw_body = buf[header_end + 4..].to_vec();
    let is_head = method.eq_ignore_ascii_case("HEAD");
    if !is_head && status != 204 && status != 304 {
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok());
        if let Some(expected) = content_len {
            while raw_body.len() < expected {
                let n = rt::timeout(HTTP_TIMEOUT, transport.read(&mut chunk))
                    .await
                    .map_err(|_| format!("Body read timed out for '{}'", url))?
                    .map_err(|e| format!("Body read failed for '{}': {}", url, e))?;
                if n == 0 {
                    break;
                }
                raw_body.extend_from_slice(&chunk[..n]);
            }
            raw_body.truncate(expected);
        } else {
            loop {
                match rt::timeout(HTTP_TIMEOUT, transport.read(&mut chunk)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => raw_body.extend_from_slice(&chunk[..n]),
                    Ok(Err(_)) | Err(_) => break,
                }
                if raw_body.len() > 2 * 1024 * 1024 {
                    break;
                }
            }
        }
    } else {
        raw_body.clear();
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let final_body = if is_chunked && !raw_body.is_empty() {
        decode_chunked_body(&raw_body)
    } else {
        raw_body
    };

    Ok(AcmeHttpResponse {
        status,
        headers,
        body: final_body,
    })
}

fn base_domain_for_dns01(domain: &str) -> String {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    d.strip_prefix("*.").unwrap_or(&d).to_string()
}

/// Manages DNS-01 `_acme-challenge` TXT record creation and cleanup.
enum DnsRecordHandle {
    Cloudflare { zone_id: String, record_id: String },
    Hetzner { record_id: String },
    Webhook { base_domain: String, txt_value: String },
}

async fn dns01_present(
    provider: &str,
    token: Option<&str>,
    webhook_url: Option<&str>,
    domain: &str,
    txt_value: &str,
) -> Result<DnsRecordHandle, String> {
    let base = base_domain_for_dns01(domain);
    let record_name = format!("_acme-challenge.{}", base);

    match provider.trim().to_ascii_lowercase().as_str() {
        "cloudflare" => {
            let tok = token.ok_or("Cloudflare DNS-01 requires acme_dns_api_token")?;
            let auth = format!("Bearer {}", tok);
            let zone_id = find_cloudflare_zone(&auth, &base).await?;
            let url = format!(
                "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
                zone_id
            );
            let payload = format!(
                r#"{{"type":"TXT","name":"{}","content":"{}","ttl":120}}"#,
                record_name, txt_value
            );
            let resp = send_http_request(
                "POST",
                &url,
                &[
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                ],
                payload.as_bytes(),
                false,
            )
            .await?;
            if !(200..300).contains(&resp.status) {
                return Err(format!(
                    "Cloudflare TXT create failed ({}): {}",
                    resp.status,
                    resp.body_string()
                ));
            }
            let val: ConfigValue = core_json::from_str(&resp.body_string())
                .map_err(|e| format!("Invalid Cloudflare JSON: {}", e))?;
            let record_id = val
                .get("result")
                .and_then(|r| r.get("id"))
                .and_then(|v| v.as_str())
                .ok_or("Cloudflare response missing result.id")?
                .to_string();
            Ok(DnsRecordHandle::Cloudflare { zone_id, record_id })
        }
        "hetzner" => {
            let tok = token.ok_or("Hetzner DNS-01 requires acme_dns_api_token")?;
            let zone_id = find_hetzner_zone(tok, &base).await?;
            let payload = format!(
                r#"{{"value":"\"{}\"" ,"ttl":120,"type":"TXT","name":"_acme-challenge","zone_id":"{}"}}"#,
                txt_value, zone_id
            );
            let resp = send_http_request(
                "POST",
                "https://dns.hetzner.com/api/v1/records",
                &[
                    ("Auth-API-Token", tok),
                    ("Content-Type", "application/json"),
                ],
                payload.as_bytes(),
                false,
            )
            .await?;
            if !(200..300).contains(&resp.status) {
                return Err(format!(
                    "Hetzner TXT create failed ({}): {}",
                    resp.status,
                    resp.body_string()
                ));
            }
            let val: ConfigValue = core_json::from_str(&resp.body_string())
                .map_err(|e| format!("Invalid Hetzner JSON: {}", e))?;
            let record_id = val
                .get("record")
                .and_then(|r| r.get("id"))
                .and_then(|v| v.as_str())
                .ok_or("Hetzner response missing record.id")?
                .to_string();
            Ok(DnsRecordHandle::Hetzner { record_id })
        }
        "webhook" => {
            let wh_url = webhook_url.ok_or("Webhook DNS-01 requires acme_dns_webhook_url")?;
            let payload = format!(
                r#"{{"action":"present","domain":"{}","record":"{}","value":"{}"}}"#,
                json_escape(&base),
                json_escape(&record_name),
                json_escape(txt_value)
            );
            let mut hdrs = vec![("Content-Type", "application/json")];
            let auth_owned = token.map(|t| format!("Bearer {}", t));
            if let Some(ref a) = auth_owned {
                hdrs.push(("Authorization", a.as_str()));
            }
            let resp = send_http_request("POST", wh_url, &hdrs, payload.as_bytes(), false).await?;
            if !(200..300).contains(&resp.status) {
                return Err(format!(
                    "DNS-01 webhook present failed ({}): {}",
                    resp.status,
                    resp.body_string()
                ));
            }
            Ok(DnsRecordHandle::Webhook {
                base_domain: base,
                txt_value: txt_value.to_string(),
            })
        }
        other => Err(format!("Unsupported ACME DNS-01 provider '{}'", other)),
    }
}

async fn dns01_cleanup(
    handle: DnsRecordHandle,
    token: Option<&str>,
    webhook_url: Option<&str>,
) {
    match handle {
        DnsRecordHandle::Cloudflare { zone_id, record_id } => {
            if let Some(tok) = token {
                let auth = format!("Bearer {}", tok);
                let url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
                    zone_id, record_id
                );
                let _ = send_http_request("DELETE", &url, &[("Authorization", &auth)], &[], false).await;
            }
        }
        DnsRecordHandle::Hetzner { record_id } => {
            if let Some(tok) = token {
                let url = format!("https://dns.hetzner.com/api/v1/records/{}", record_id);
                let _ = send_http_request("DELETE", &url, &[("Auth-API-Token", tok)], &[], false).await;
            }
        }
        DnsRecordHandle::Webhook {
            base_domain,
            txt_value,
        } => {
            if let Some(wh_url) = webhook_url {
                let record_name = format!("_acme-challenge.{}", base_domain);
                let payload = format!(
                    r#"{{"action":"cleanup","domain":"{}","record":"{}","value":"{}"}}"#,
                    json_escape(&base_domain),
                    json_escape(&record_name),
                    json_escape(&txt_value)
                );
                let mut hdrs = vec![("Content-Type", "application/json")];
                let auth_owned = token.map(|t| format!("Bearer {}", t));
                if let Some(ref a) = auth_owned {
                    hdrs.push(("Authorization", a.as_str()));
                }
                let _ = send_http_request("POST", wh_url, &hdrs, payload.as_bytes(), false).await;
            }
        }
    }
}

fn candidate_parent_zones(base_domain: &str) -> Vec<String> {
    let labels: Vec<&str> = base_domain.split('.').collect();
    let mut zones = Vec::new();
    for i in 0..labels.len().saturating_sub(1) {
        zones.push(labels[i..].join("."));
    }
    if zones.is_empty() {
        zones.push(base_domain.to_string());
    }
    zones
}

async fn find_cloudflare_zone(auth: &str, base_domain: &str) -> Result<String, String> {
    for zone in candidate_parent_zones(base_domain) {
        let url = format!("https://api.cloudflare.com/client/v4/zones?name={}", zone);
        let resp = send_http_request("GET", &url, &[("Authorization", auth)], &[], false).await?;
        if !(200..300).contains(&resp.status) {
            continue;
        }
        if let Ok(val) = core_json::from_str::<ConfigValue>(&resp.body_string())
            && let Some(arr) = val.get("result").and_then(|v| v.as_array())
            && let Some(first) = arr.first()
            && let Some(id) = first.get("id").and_then(|v| v.as_str())
        {
            return Ok(id.to_string());
        }
    }
    Err(format!("Could not locate Cloudflare zone for '{}'", base_domain))
}

async fn find_hetzner_zone(token: &str, base_domain: &str) -> Result<String, String> {
    for zone in candidate_parent_zones(base_domain) {
        let url = format!("https://dns.hetzner.com/api/v1/zones?name={}", zone);
        let resp = send_http_request("GET", &url, &[("Auth-API-Token", token)], &[], false).await?;
        if !(200..300).contains(&resp.status) {
            continue;
        }
        if let Ok(val) = core_json::from_str::<ConfigValue>(&resp.body_string())
            && let Some(arr) = val.get("zones").and_then(|v| v.as_array())
            && let Some(first) = arr.first()
            && let Some(id) = first.get("id").and_then(|v| v.as_str())
        {
            return Ok(id.to_string());
        }
    }
    Err(format!("Could not locate Hetzner DNS zone for '{}'", base_domain))
}

#[derive(Debug, Clone)]
pub struct AcmeDirectory {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
}

/// Pure-Rust RFC 8555 ACMEv2 client using ES256 JWS signing and core TLS 1.3.
pub struct AcmeClient {
    directory_url: String,
    email: Option<String>,
    storage_dir: PathBuf,
    challenge_mode: String,
    dns_provider: Option<String>,
    dns_api_token: Option<String>,
    dns_webhook_url: Option<String>,
    challenge_store: Http01ChallengeStore,
    account_key: P256Keypair,
    account_url: Option<String>,
    nonce: Option<String>,
    directory: Option<AcmeDirectory>,
    poll_interval: Duration,
    insecure_tls: bool,
}

impl AcmeClient {
    pub fn from_config(
        config: &IngressConfig,
        challenge_store: Http01ChallengeStore,
    ) -> Result<Self, String> {
        let storage_dir = PathBuf::from(&config.cert_storage_dir);
        let account_key_path = storage_dir.join("acme").join("account.key");
        let account_url_path = storage_dir.join("acme").join("account.url");

        let account_key = if account_key_path.exists() {
            let pem = fs::read_to_string(&account_key_path)
                .map_err(|e| format!("Failed reading ACME account key: {}", e))?;
            parse_pkcs8_p256_pem(&pem)
                .map_err(|e| format!("Invalid persisted ACME account key: {}", e))?
        } else {
            let kp = P256Keypair::generate()
                .map_err(|e| format!("Failed generating ACME account P-256 keypair: {}", e))?;
            let pem = p256_keypair_to_pkcs8_pem(&kp);
            write_atomic_with_mode(&account_key_path, pem.as_bytes(), 0o600)?;
            kp
        };

        let account_url = fs::read_to_string(&account_url_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Ok(Self {
            directory_url: config.acme_directory_url.clone(),
            email: config.acme_email.clone(),
            storage_dir,
            challenge_mode: config.acme_challenge.trim().to_ascii_lowercase(),
            dns_provider: config.acme_dns_provider.clone(),
            dns_api_token: config.acme_dns_api_token.clone(),
            dns_webhook_url: config.acme_dns_webhook_url.clone(),
            challenge_store,
            account_key,
            account_url,
            nonce: None,
            directory: None,
            poll_interval: Duration::from_secs(2),
            insecure_tls: false,
        })
    }

    #[cfg(test)]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    fn save_account_url(&self, url: &str) {
        let path = self.storage_dir.join("acme").join("account.url");
        let _ = write_atomic_with_mode(&path, url.as_bytes(), 0o600);
    }

    fn update_nonce(&mut self, resp: &AcmeHttpResponse) {
        if let Some(n) = resp.header("replay-nonce")
            && !n.is_empty()
        {
            self.nonce = Some(n.to_string());
        }
    }

    pub async fn ensure_directory(&mut self) -> Result<AcmeDirectory, String> {
        if let Some(ref d) = self.directory {
            return Ok(d.clone());
        }
        let resp = send_http_request("GET", &self.directory_url, &[], &[], self.insecure_tls).await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "ACME directory GET '{}' failed ({}): {}",
                self.directory_url,
                resp.status,
                resp.body_string()
            ));
        }
        let val: ConfigValue = core_json::from_str(&resp.body_string())
            .map_err(|e| format!("Invalid ACME directory JSON: {}", e))?;
        let dir = AcmeDirectory {
            new_nonce: val
                .get("newNonce")
                .and_then(|v| v.as_str())
                .ok_or("ACME directory missing newNonce")?
                .to_string(),
            new_account: val
                .get("newAccount")
                .and_then(|v| v.as_str())
                .ok_or("ACME directory missing newAccount")?
                .to_string(),
            new_order: val
                .get("newOrder")
                .and_then(|v| v.as_str())
                .ok_or("ACME directory missing newOrder")?
                .to_string(),
        };
        self.directory = Some(dir.clone());
        Ok(dir)
    }

    async fn fetch_nonce(&mut self) -> Result<String, String> {
        let dir = self.ensure_directory().await?;
        let resp = send_http_request("HEAD", &dir.new_nonce, &[], &[], self.insecure_tls).await?;
        self.update_nonce(&resp);
        if let Some(ref n) = self.nonce {
            return Ok(n.clone());
        }
        let resp_get = send_http_request("GET", &dir.new_nonce, &[], &[], self.insecure_tls).await?;
        self.update_nonce(&resp_get);
        self.nonce
            .clone()
            .ok_or_else(|| "ACME newNonce response missing Replay-Nonce header".to_string())
    }

    async fn take_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            Ok(n)
        } else {
            self.fetch_nonce().await
        }
    }

    async fn signed_post(
        &mut self,
        url: &str,
        payload: &str,
        use_jwk: bool,
    ) -> Result<AcmeHttpResponse, String> {
        for attempt in 0..=MAX_BAD_NONCE_RETRIES {
            let nonce = self.take_nonce().await?;
            let kid = if use_jwk {
                None
            } else {
                Some(
                    self.account_url
                        .as_deref()
                        .ok_or("ACME account URL not initialized")?,
                )
            };
            let jws = sign_jws_es256(&self.account_key, url, &nonce, payload, kid);
            let resp = send_http_request(
                "POST",
                url,
                &[("Content-Type", "application/jose+json")],
                jws.as_bytes(),
                self.insecure_tls,
            )
            .await?;
            self.update_nonce(&resp);

            let is_bad_nonce = resp.status == 400
                && resp
                    .body_string()
                    .contains("urn:ietf:params:acme:error:badNonce");
            if is_bad_nonce && attempt < MAX_BAD_NONCE_RETRIES {
                continue;
            }
            return Ok(resp);
        }
        Err("Exceeded ACME badNonce retry limit".to_string())
    }

    pub async fn ensure_account(&mut self) -> Result<String, String> {
        if let Some(ref url) = self.account_url {
            return Ok(url.clone());
        }
        let dir = self.ensure_directory().await?;
        let payload = if let Some(ref email) = self.email {
            let trimmed = email.trim();
            if !trimmed.is_empty() {
                format!(
                    r#"{{"termsOfServiceAgreed":true,"contact":["mailto:{}"]}}"#,
                    json_escape(trimmed)
                )
            } else {
                r#"{"termsOfServiceAgreed":true}"#.to_string()
            }
        } else {
            r#"{"termsOfServiceAgreed":true}"#.to_string()
        };

        let resp = self.signed_post(&dir.new_account, &payload, true).await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!(
                "ACME newAccount failed ({}): {}",
                resp.status,
                resp.body_string()
            ));
        }
        let location = resp
            .header("location")
            .ok_or("ACME newAccount response missing Location header")?
            .to_string();
        self.account_url = Some(location.clone());
        self.save_account_url(&location);
        Ok(location)
    }

    /// Executes the full RFC 8555 certificate issuance flow for `domains`.
    ///
    /// Persists `fullchain.pem` (`0o644`), `privkey.pem` (`0o600`), and `domain.txt` (`0o644`)
    /// under `<cert_storage_dir>/acme/<safe_primary>/` and returns `(fullchain_pem, key_pem, cert_path)`.
    pub async fn issue_certificate(
        &mut self,
        domains: &[String],
    ) -> Result<(String, String, PathBuf), String> {
        if domains.is_empty() {
            return Err("Cannot issue ACME certificate for empty domain list".to_string());
        }
        let normalized: Vec<String> = domains
            .iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .collect();
        let primary = normalized[0].clone();

        let dir = self.ensure_directory().await?;
        self.ensure_account().await?;

        // 1. Create order
        let idents: Vec<String> = normalized
            .iter()
            .map(|d| format!(r#"{{"type":"dns","value":"{}"}}"#, json_escape(d)))
            .collect();
        let order_payload = format!(r#"{{"identifiers":[{}]}}"#, idents.join(","));
        let order_resp = self.signed_post(&dir.new_order, &order_payload, false).await?;
        if !(200..300).contains(&order_resp.status) {
            return Err(format!(
                "ACME newOrder failed ({}): {}",
                order_resp.status,
                order_resp.body_string()
            ));
        }
        let order_url = order_resp
            .header("location")
            .map(String::from)
            .unwrap_or_default();
        let order_json: ConfigValue = core_json::from_str(&order_resp.body_string())
            .map_err(|e| format!("Invalid ACME order JSON: {}", e))?;
        let finalize_url = order_json
            .get("finalize")
            .and_then(|v| v.as_str())
            .ok_or("ACME order missing finalize URL")?
            .to_string();
        let authz_urls: Vec<String> = order_json
            .get("authorizations")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let thumbprint = p256_jwk_thumbprint(&self.account_key);

        // 2. Complete each authorization challenge
        for authz_url in authz_urls {
            let az_resp = self.signed_post(&authz_url, "", false).await?;
            if !(200..300).contains(&az_resp.status) {
                return Err(format!(
                    "ACME authz fetch '{}' failed ({}): {}",
                    authz_url,
                    az_resp.status,
                    az_resp.body_string()
                ));
            }
            let az_json: ConfigValue = core_json::from_str(&az_resp.body_string())
                .map_err(|e| format!("Invalid ACME authz JSON: {}", e))?;
            let status = az_json
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("pending");
            if status == "valid" {
                continue;
            }
            let domain = az_json
                .get("identifier")
                .and_then(|i| i.get("value"))
                .and_then(|v| v.as_str())
                .unwrap_or(&primary)
                .to_string();

            let challenges = az_json
                .get("challenges")
                .and_then(|v| v.as_array())
                .ok_or("ACME authz missing challenges array")?;
            let selected = challenges
                .iter()
                .find(|c| c.get("type").and_then(|v| v.as_str()) == Some(self.challenge_mode.as_str()))
                .ok_or_else(|| {
                    format!(
                        "ACME authorization for '{}' does not offer challenge '{}'",
                        domain, self.challenge_mode
                    )
                })?;

            let chall_url = selected
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or("ACME challenge missing url")?
                .to_string();
            let token = selected
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or("ACME challenge missing token")?
                .to_string();
            let key_auth = format!("{}.{}", token, thumbprint);

            let mut dns_handle: Option<DnsRecordHandle> = None;
            if self.challenge_mode == "http-01" {
                let mut store = self.challenge_store.write().unwrap_or_else(|p| p.into_inner());
                store.insert(token.clone(), key_auth.clone());
            } else if self.challenge_mode == "dns-01" {
                let provider = self
                    .dns_provider
                    .as_deref()
                    .ok_or("dns-01 challenge requires acme_dns_provider")?;
                let txt = dns01_txt_value(&key_auth);
                let handle = dns01_present(
                    provider,
                    self.dns_api_token.as_deref(),
                    self.dns_webhook_url.as_deref(),
                    &domain,
                    &txt,
                )
                .await?;
                dns_handle = Some(handle);
            }

            let notify_resp = self.signed_post(&chall_url, "{}", false).await;
            let poll_res = match notify_resp {
                Ok(r) if (200..300).contains(&r.status) => {
                    self.poll_status(&authz_url, "authorization").await
                }
                Ok(r) => Err(format!(
                    "ACME challenge notify failed ({}): {}",
                    r.status,
                    r.body_string()
                )),
                Err(e) => Err(e),
            };

            if self.challenge_mode == "http-01" {
                let mut store = self.challenge_store.write().unwrap_or_else(|p| p.into_inner());
                store.remove(&token);
            }
            if let Some(handle) = dns_handle {
                dns01_cleanup(
                    handle,
                    self.dns_api_token.as_deref(),
                    self.dns_webhook_url.as_deref(),
                )
                .await;
            }
            poll_res?;
        }

        // 3. Generate leaf P-256 keypair + PKCS#10 CSR and finalize order
        let leaf_kp = P256Keypair::generate()
            .map_err(|e| format!("Failed generating ACME leaf P-256 keypair: {}", e))?;
        let domain_refs: Vec<&str> = normalized.iter().map(String::as_str).collect();
        let csr_der = generate_p256_csr_der(&leaf_kp, &domain_refs);
        let csr_b64 = encode_url_safe(&csr_der);
        let finalize_payload = format!(r#"{{"csr":"{}"}}"#, csr_b64);

        let fin_resp = self
            .signed_post(&finalize_url, &finalize_payload, false)
            .await?;
        if !(200..300).contains(&fin_resp.status) {
            return Err(format!(
                "ACME finalize failed ({}): {}",
                fin_resp.status,
                fin_resp.body_string()
            ));
        }

        let mut order_state: ConfigValue = core_json::from_str(&fin_resp.body_string())
            .map_err(|e| format!("Invalid ACME finalize JSON: {}", e))?;
        let cert_url = if let Some(u) = order_state.get("certificate").and_then(|v| v.as_str()) {
            u.to_string()
        } else if !order_url.is_empty() {
            order_state = self.poll_status(&order_url, "order").await?;
            order_state
                .get("certificate")
                .and_then(|v| v.as_str())
                .ok_or("ACME valid order missing certificate URL")?
                .to_string()
        } else {
            return Err("ACME finalize response missing certificate URL and order Location".to_string());
        };

        // 4. Download fullchain PEM and validate
        let cert_resp = self.signed_post(&cert_url, "", false).await?;
        if !(200..300).contains(&cert_resp.status) {
            return Err(format!(
                "ACME certificate download failed ({}): {}",
                cert_resp.status,
                cert_resp.body_string()
            ));
        }
        let fullchain_pem = cert_resp.body_string();
        parse_cert_chain_pem(&fullchain_pem)
            .map_err(|e| format!("Downloaded ACME cert chain failed validation: {}", e))?;
        let leaf_key_pem = p256_keypair_to_pkcs8_pem(&leaf_kp);

        // 5. Atomically persist with 0o644 cert / 0o600 key
        let cert_dir = self
            .storage_dir
            .join("acme")
            .join(safe_host_dir_name(&primary));
        let cert_path = cert_dir.join("fullchain.pem");
        let key_path = cert_dir.join("privkey.pem");
        let domain_path = cert_dir.join("domain.txt");
        write_atomic_with_mode(&cert_path, fullchain_pem.as_bytes(), 0o644)?;
        write_atomic_with_mode(&key_path, leaf_key_pem.as_bytes(), 0o600)?;
        write_atomic_with_mode(&domain_path, primary.as_bytes(), 0o644)?;

        Ok((fullchain_pem, leaf_key_pem, cert_path))
    }

    async fn poll_status(&mut self, url: &str, kind: &str) -> Result<ConfigValue, String> {
        for _ in 0..MAX_POLL_ATTEMPTS {
            let resp = self.signed_post(url, "", false).await?;
            if !(200..300).contains(&resp.status) {
                return Err(format!(
                    "ACME {} poll failed ({}): {}",
                    kind,
                    resp.status,
                    resp.body_string()
                ));
            }
            let val: ConfigValue = core_json::from_str(&resp.body_string())
                .map_err(|e| format!("Invalid ACME {} poll JSON: {}", kind, e))?;
            match val.get("status").and_then(|v| v.as_str()).unwrap_or("") {
                "valid" => return Ok(val),
                "invalid" => {
                    return Err(format!("ACME {} became invalid: {}", kind, resp.body_string()));
                }
                _ => rt::sleep(self.poll_interval).await,
            }
        }
        Err(format!("Timed out polling ACME {} '{}'", kind, url))
    }
}

/// Checks `domains` and issues/renews any ACME certificates that are missing or within 30 days of expiry.
pub async fn renew_domains_once(
    config: &IngressConfig,
    resolver: &Arc<IngressCertResolver>,
    challenge_store: &Http01ChallengeStore,
    domains: &[String],
) -> usize {
    if !matches!(config.cert_mode, IngressCertMode::Acme | IngressCertMode::Auto) {
        return 0;
    }
    let now = now_unix_secs();
    let pending: Vec<String> = domains
        .iter()
        .filter(|d| !d.starts_with("*."))
        .filter(|d| {
            resolver
                .acme_or_custom_expiry(d)
                .is_none_or(|not_after| needs_renewal(not_after, now))
        })
        .cloned()
        .collect();
    if pending.is_empty() {
        return 0;
    }

    let mut client = match AcmeClient::from_config(config, Arc::clone(challenge_store)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[aether-ingress] ACME client init error: {}", e);
            return 0;
        }
    };

    let mut renewed = 0usize;
    for domain in pending {
        match client.issue_certificate(std::slice::from_ref(&domain)).await {
            Ok((fullchain_pem, key_pem, cert_path)) => {
                if let Err(e) = resolver.install_acme_cert(
                    &domain,
                    &fullchain_pem,
                    &key_pem,
                    Some(cert_path.display().to_string()),
                ) {
                    eprintln!(
                        "[aether-ingress] ACME cert install failed for '{}': {}",
                        domain, e
                    );
                } else {
                    renewed += 1;
                }
            }
            Err(e) => {
                eprintln!(
                    "[aether-ingress] ACME issuance failed for '{}' (mode={}): {}",
                    domain,
                    config.cert_mode.as_str(),
                    e
                );
            }
        }
    }
    renewed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use webergency_stack_core::net::TcpListener as AsyncTcpListener;
    use webergency_stack_core::security::crypto::x509::{
        X509Certificate, generate_self_signed_p256_cert,
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_acme_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aether-ingress-acme-{}-{}-{}",
            tag,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn read_mock_request(sock: &mut AsyncTcpStream) -> (String, String, String) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                return (String::new(), String::new(), String::new());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
        let mut lines = hdr_str.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let mut cl = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = buf[hdr_end + 4..].to_vec();
        while body.len() < cl {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
        (method, path, String::from_utf8_lossy(&body).into_owned())
    }

    async fn send_mock_resp(
        sock: &mut AsyncTcpStream,
        status: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) {
        let mut resp = format!("HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n", status, body.len());
        for (k, v) in extra_headers {
            resp.push_str(&format!("{}: {}\r\n", k, v));
        }
        resp.push_str("\r\n");
        resp.push_str(body);
        sock.write_all(resp.as_bytes()).await.unwrap();
    }

    #[test]
    fn renewal_threshold_checks_30_days() {
        let now = 1_700_000_000u64;
        assert!(needs_renewal(now - 1, now));
        assert!(needs_renewal(now + 29 * 86_400, now));
        assert!(!needs_renewal(now + 31 * 86_400, now));
    }

    #[test]
    fn full_end_to_end_acme_http01_with_bad_nonce_retry() {
        rt::block_on(async {
            let dir = temp_acme_dir("e2e");
            let challenge_store = new_challenge_store();
            let store_for_srv = Arc::clone(&challenge_store);

            let listener = AsyncTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let base_url = format!("http://{}", addr);
            let base_for_srv = base_url.clone();

            let issued_kp = P256Keypair::generate().unwrap();
            let (_issued_der, issued_pem) =
                generate_self_signed_p256_cert("demo.example.com", &["demo.example.com"], &issued_kp);
            let bad_nonce_sent = Arc::new(AtomicUsize::new(0));
            let challenge_verified = Arc::new(AtomicUsize::new(0));
            let bad_nonce_flag = Arc::clone(&bad_nonce_sent);
            let chall_flag = Arc::clone(&challenge_verified);
            let nonce_seq = Arc::new(AtomicUsize::new(1));

            let srv = rt::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let (method, path, body) = read_mock_request(&mut sock).await;
                    if method.is_empty() {
                        continue;
                    }
                    let next_nonce = format!("nonce-{}", nonce_seq.fetch_add(1, Ordering::Relaxed));
                    match (method.as_str(), path.as_str()) {
                        ("GET", "/directory") => {
                            let body = format!(
                                r#"{{"newNonce":"{0}/new-nonce","newAccount":"{0}/new-acct","newOrder":"{0}/new-order"}}"#,
                                base_for_srv
                            );
                            send_mock_resp(&mut sock, "200 OK", &[("Content-Type", "application/json")], &body).await;
                        }
                        ("HEAD", "/new-nonce") | ("GET", "/new-nonce") => {
                            send_mock_resp(&mut sock, "200 OK", &[("Replay-Nonce", &next_nonce)], "").await;
                        }
                        ("POST", "/new-acct") => {
                            // First attempt deliberately triggers badNonce to prove automatic retry.
                            if bad_nonce_flag.fetch_add(1, Ordering::Relaxed) == 0 {
                                send_mock_resp(
                                    &mut sock,
                                    "400 Bad Request",
                                    &[
                                        ("Replay-Nonce", &next_nonce),
                                        ("Content-Type", "application/problem+json"),
                                    ],
                                    r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale nonce"}"#,
                                )
                                .await;
                            } else {
                                assert!(body.contains("\"signature\""));
                                let loc = format!("{}/acct/1", base_for_srv);
                                send_mock_resp(
                                    &mut sock,
                                    "201 Created",
                                    &[
                                        ("Replay-Nonce", &next_nonce),
                                        ("Location", &loc),
                                        ("Content-Type", "application/json"),
                                    ],
                                    r#"{"status":"valid"}"#,
                                )
                                .await;
                            }
                        }
                        ("POST", "/new-order") => {
                            let loc = format!("{}/order/1", base_for_srv);
                            let resp_body = format!(
                                r#"{{"status":"pending","authorizations":["{0}/authz/1"],"finalize":"{0}/order/1/finalize"}}"#,
                                base_for_srv
                            );
                            send_mock_resp(
                                &mut sock,
                                "201 Created",
                                &[
                                    ("Replay-Nonce", &next_nonce),
                                    ("Location", &loc),
                                    ("Content-Type", "application/json"),
                                ],
                                &resp_body,
                            )
                            .await;
                        }
                        ("POST", "/authz/1") => {
                            let status = if chall_flag.load(Ordering::Relaxed) > 0 {
                                "valid"
                            } else {
                                "pending"
                            };
                            let resp_body = format!(
                                r#"{{"status":"{}","identifier":{{"type":"dns","value":"demo.example.com"}},"challenges":[{{"type":"http-01","url":"{}/chall/1","token":"tok123"}}]}}"#,
                                status, base_for_srv
                            );
                            send_mock_resp(
                                &mut sock,
                                "200 OK",
                                &[("Replay-Nonce", &next_nonce), ("Content-Type", "application/json")],
                                &resp_body,
                            )
                            .await;
                        }
                        ("POST", "/chall/1") => {
                            // Confirm token was populated in the shared HTTP-01 challenge store.
                            let present = store_for_srv
                                .read()
                                .unwrap()
                                .get("tok123")
                                .map(|v| v.starts_with("tok123."))
                                .unwrap_or(false);
                            assert!(present, "HTTP-01 challenge token missing from store");
                            chall_flag.fetch_add(1, Ordering::Relaxed);
                            send_mock_resp(
                                &mut sock,
                                "200 OK",
                                &[("Replay-Nonce", &next_nonce), ("Content-Type", "application/json")],
                                r#"{"status":"valid"}"#,
                            )
                            .await;
                        }
                        ("POST", "/order/1/finalize") => {
                            let resp_body = format!(
                                r#"{{"status":"valid","certificate":"{}/cert/1"}}"#,
                                base_for_srv
                            );
                            send_mock_resp(
                                &mut sock,
                                "200 OK",
                                &[("Replay-Nonce", &next_nonce), ("Content-Type", "application/json")],
                                &resp_body,
                            )
                            .await;
                        }
                        ("POST", "/cert/1") => {
                            send_mock_resp(
                                &mut sock,
                                "200 OK",
                                &[
                                    ("Replay-Nonce", &next_nonce),
                                    ("Content-Type", "application/pem-certificate-chain"),
                                ],
                                &issued_pem,
                            )
                            .await;
                            break;
                        }
                        _ => {
                            send_mock_resp(&mut sock, "404 Not Found", &[], "not found").await;
                        }
                    }
                }
            });

            let cfg = IngressConfig {
                cert_mode: IngressCertMode::Acme,
                acme_email: Some("ops@example.com".to_string()),
                acme_directory_url: format!("{}/directory", base_url),
                acme_challenge: "http-01".to_string(),
                cert_storage_dir: dir.display().to_string(),
                ..IngressConfig::default()
            };

            let mut client = AcmeClient::from_config(&cfg, Arc::clone(&challenge_store))
                .unwrap()
                .with_poll_interval(Duration::from_millis(5));
            let (fullchain_pem, key_pem, cert_path) = client
                .issue_certificate(&["demo.example.com".to_string()])
                .await
                .unwrap();

            srv.await.unwrap();

            // Verify badNonce retry occurred and token was cleaned up afterward
            assert!(bad_nonce_sent.load(Ordering::Relaxed) >= 2);
            assert!(challenge_store.read().unwrap().is_empty());

            // Verify PEM persisted & valid
            let chain = parse_cert_chain_pem(&fullchain_pem).unwrap();
            let parsed = X509Certificate::from_der(&chain[0]).unwrap();
            assert_eq!(parsed.common_name.as_deref(), Some("demo.example.com"));
            assert!(cert_path.exists());
            assert!(cert_path.parent().unwrap().join("privkey.pem").exists());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let kmode = fs::metadata(cert_path.parent().unwrap().join("privkey.pem"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(kmode, 0o600);
            }

            // Hot-load into resolver
            let resolver = IngressCertResolver::new(&cfg).unwrap();
            resolver
                .install_acme_cert(
                    "demo.example.com",
                    &fullchain_pem,
                    &key_pem,
                    Some(cert_path.display().to_string()),
                )
                .unwrap();
            let summary = resolver.list_cert_summaries();
            assert!(summary.iter().any(|s| s.domain == "demo.example.com" && s.mode == "acme"));

            let _ = fs::remove_dir_all(&dir);
        });
    }
}
