use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_common::system::ingress::{
    CustomCertEntry, IngressCertMode, IngressCertSummary, IngressConfig, ingress_host_matches,
};
use webergency_stack_core::net::tls::{ResolvedServerCert, ServerCertResolver, TlsIdentityKey};
use webergency_stack_core::security::crypto::base64::decode as decode_base64;
use webergency_stack_core::security::crypto::p256::P256Keypair;
use webergency_stack_core::security::crypto::rsa::RsaKeypair;
use webergency_stack_core::security::crypto::x509::{
    X509Certificate, generate_ca_signed_p256_cert, generate_self_signed_p256_cert,
    p256_keypair_to_pkcs8_pem, parse_pkcs8_mldsa65_pem, parse_pkcs8_p256_pem,
    parse_pkcs8_p384_pem,
};

const SECS_PER_DAY: u64 = 86_400;
static CERT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Sanitizes a hostname (including wildcard `*.example.com`) into a safe directory name.
pub fn safe_host_dir_name(domain: &str) -> String {
    let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let replaced = lower.replace("*.", "wildcard_");
    let out: String = replaced
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

/// Atomically writes `data` to `path` with POSIX file permissions `mode` (e.g. `0o600` or `0o644`).
pub fn write_atomic_with_mode(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Path '{}' has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed creating dir '{}': {}", parent.display(), e))?;

    let seq = CERT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", fname, std::process::id(), seq));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed creating temp file '{}': {}", tmp_path.display(), e))?;
    file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("Failed writing temp file '{}': {}", tmp_path.display(), e)
        })?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "Failed renaming '{}' -> '{}': {}",
            tmp_path.display(),
            path.display(),
            e
        )
    })?;
    Ok(())
}

/// Parses one or more `-----BEGIN CERTIFICATE-----` PEM blocks into DER byte vectors
/// and validates each certificate with [`X509Certificate::from_der`].
pub fn parse_cert_chain_pem(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut chain = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            if !in_cert {
                return Err("Unexpected END CERTIFICATE marker".to_string());
            }
            in_cert = false;
            let der = decode_base64(&b64)
                .map_err(|e| format!("Invalid base64 in certificate PEM: {}", e))?;
            X509Certificate::from_der(&der)
                .map_err(|e| format!("Invalid X.509 DER certificate: {}", e))?;
            chain.push(der);
        } else if in_cert && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }

    if in_cert {
        return Err("Unterminated CERTIFICATE PEM block".to_string());
    }
    if chain.is_empty() {
        return Err("No PEM CERTIFICATE blocks found".to_string());
    }
    Ok(chain)
}

/// Loads a private key PEM supporting PKCS#8/SEC1 P-256, PKCS#8/SEC1 P-384,
/// PKCS#8 RSA, PKCS#1 RSA, and PKCS#8 ML-DSA-65.
pub fn parse_private_key_pem(pem: &str) -> Result<TlsIdentityKey, String> {
    if pem.contains("BEGIN RSA PRIVATE KEY") {
        let rsa = RsaKeypair::from_pkcs1_pem(pem)
            .map_err(|e| format!("Failed parsing PKCS#1 RSA private key: {}", e))?;
        return Ok(TlsIdentityKey::from(rsa));
    }

    if let Ok(kp) = parse_pkcs8_p256_pem(pem) {
        return Ok(TlsIdentityKey::from(kp));
    }
    if let Ok(kp) = parse_pkcs8_p384_pem(pem) {
        return Ok(TlsIdentityKey::from(kp));
    }
    if let Ok(rsa) = RsaKeypair::from_pkcs8_pem(pem) {
        return Ok(TlsIdentityKey::from(rsa));
    }
    if let Ok(kp) = parse_pkcs8_mldsa65_pem(pem) {
        return Ok(TlsIdentityKey::from(kp));
    }

    Err(
        "Unsupported or invalid private key PEM (expected P-256, P-384, RSA PKCS#8/PKCS#1, or ML-DSA-65)"
            .to_string(),
    )
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let len_byte = data[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + n] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + n)
    };
    let end = hdr_len.checked_add(len)?;
    if data.len() < end {
        return None;
    }
    Some((tag, &data[hdr_len..end], &data[end..]))
}

/// Extracts the Common Name (OID `2.5.4.3`) from an X.509 certificate's DER-encoded issuer Name.
pub fn extract_issuer_cn(cert: &X509Certificate) -> Option<String> {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    let (tag, mut name_body, _) = read_der_tlv(&cert.issuer_der)?;
    if tag != 0x30 {
        return None;
    }
    while let Some((rdn_tag, mut rdn_body, rem)) = read_der_tlv(name_body) {
        name_body = rem;
        if rdn_tag != 0x31 {
            continue;
        }
        while let Some((atv_tag, atv_body, atv_rem)) = read_der_tlv(rdn_body) {
            rdn_body = atv_rem;
            if atv_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_val, after_oid) = read_der_tlv(atv_body)?;
            if oid_tag == 0x06
                && oid_val == OID_CN
                && let Some((str_tag, str_val, _)) = read_der_tlv(after_oid)
                && matches!(str_tag, 0x0c | 0x13 | 0x16 | 0x1e)
                && let Ok(cn) = std::str::from_utf8(str_val)
            {
                return Some(cn.to_string());
            }
        }
    }
    None
}

/// Builds an [`IngressCertSummary`] by parsing `leaf_der` for expiry and issuer metadata.
pub fn build_cert_summary(
    domain: &str,
    mode: &str,
    leaf_der: &[u8],
    path: Option<String>,
    now_unix: u64,
) -> Result<IngressCertSummary, String> {
    let cert = X509Certificate::from_der(leaf_der)
        .map_err(|e| format!("Failed parsing leaf cert for '{}': {}", domain, e))?;
    let days_remaining = if cert.not_after >= now_unix {
        ((cert.not_after - now_unix) / SECS_PER_DAY) as i64
    } else {
        -(((now_unix - cert.not_after) / SECS_PER_DAY) as i64)
    };
    Ok(IngressCertSummary {
        domain: domain.to_string(),
        mode: mode.to_string(),
        not_after_unix: cert.not_after,
        days_remaining,
        issuer: extract_issuer_cn(&cert),
        path,
    })
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

#[derive(Clone)]
struct LoadedCertEntry {
    domain: String,
    mode: String,
    chain_der: Vec<Vec<u8>>,
    key: Arc<TlsIdentityKey>,
    not_after_unix: u64,
    issuer: Option<String>,
    path: Option<String>,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    cert_mtime: Option<SystemTime>,
    key_mtime: Option<SystemTime>,
}

struct CertStoreState {
    storage_dir: PathBuf,
    cert_mode: IngressCertMode,
    own_ca_common_name: String,
    ca_pair: Option<(Vec<u8>, P256Keypair)>,
    entries: HashMap<String, LoadedCertEntry>,
    custom_configs: Vec<CustomCertEntry>,
}

impl CertStoreState {
    fn ca_paths(&self) -> (PathBuf, PathBuf) {
        let dir = self.storage_dir.join("ca");
        (dir.join("root-ca.crt"), dir.join("root-ca.key"))
    }

    fn self_ca_leaf_paths(&self, domain: &str) -> (PathBuf, PathBuf) {
        let dir = self.storage_dir.join("self_ca").join(safe_host_dir_name(domain));
        (dir.join("fullchain.pem"), dir.join("privkey.pem"))
    }

    fn ensure_ca_locked(&mut self) -> Result<(Vec<u8>, P256Keypair), String> {
        if let Some(ref pair) = self.ca_pair {
            return Ok(pair.clone());
        }

        let (cert_path, key_path) = self.ca_paths();
        if cert_path.exists() && key_path.exists() {
            if let (Ok(cert_pem), Ok(key_pem)) =
                (fs::read_to_string(&cert_path), fs::read_to_string(&key_path))
                && let (Ok(chain), Ok(kp)) =
                    (parse_cert_chain_pem(&cert_pem), parse_pkcs8_p256_pem(&key_pem))
            {
                let pair = (chain[0].clone(), kp);
                self.ca_pair = Some(pair.clone());
                return Ok(pair);
            }
        }

        let kp = P256Keypair::generate()
            .map_err(|e| format!("Failed generating own Root CA P-256 keypair: {}", e))?;
        let cn = if self.own_ca_common_name.trim().is_empty() {
            "Aether Internal Root CA"
        } else {
            self.own_ca_common_name.trim()
        };
        let (cert_der, cert_pem) = generate_self_signed_p256_cert(cn, &[cn], &kp);
        let key_pem = p256_keypair_to_pkcs8_pem(&kp);

        write_atomic_with_mode(&cert_path, cert_pem.as_bytes(), 0o644)?;
        write_atomic_with_mode(&key_path, key_pem.as_bytes(), 0o600)?;

        let pair = (cert_der, kp);
        self.ca_pair = Some(pair.clone());
        Ok(pair)
    }

    fn find_matching_entry(&self, server_name: Option<&str>) -> Option<ResolvedServerCert> {
        let host = server_name
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();

        if !host.is_empty() {
            // 1. Exact match (highest priority)
            if let Some(entry) = self.entries.get(&host) {
                return Some((entry.chain_der.clone(), Arc::clone(&entry.key)));
            }
            // 2. Single-label wildcard match (*.parent)
            if let Some(dot) = host.find('.') {
                let wildcard_key = format!("*.{}", &host[dot + 1..]);
                if let Some(entry) = self.entries.get(&wildcard_key) {
                    return Some((entry.chain_der.clone(), Arc::clone(&entry.key)));
                }
            }
            // 3. Generic scan using shared Stage 6A matcher semantics
            for entry in self.entries.values() {
                if entry.domain.starts_with("*.") && ingress_host_matches(&entry.domain, &host) {
                    return Some((entry.chain_der.clone(), Arc::clone(&entry.key)));
                }
            }
        }

        None
    }
}

/// Thread-safe, hot-swappable SNI certificate resolver supporting ACME, custom PEMs, and own Root CA.
pub struct IngressCertResolver {
    inner: RwLock<CertStoreState>,
    allow_mint_fn: RwLock<Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>>,
}

impl IngressCertResolver {
    pub fn new(config: &IngressConfig) -> Result<Self, String> {
        let resolver = Self {
            inner: RwLock::new(CertStoreState {
                storage_dir: PathBuf::from(&config.cert_storage_dir),
                cert_mode: config.cert_mode,
                own_ca_common_name: config.own_ca_common_name.clone(),
                ca_pair: None,
                entries: HashMap::new(),
                custom_configs: config.custom_certs.clone(),
            }),
            allow_mint_fn: RwLock::new(None),
        };

        let _ = resolver.load_stored_acme_certs();
        if !config.custom_certs.is_empty() {
            resolver.load_custom_certs(&config.custom_certs)?;
        }
        if matches!(config.cert_mode, IngressCertMode::SelfCa | IngressCertMode::Auto) {
            let _ = resolver.ensure_ca();
        }
        Ok(resolver)
    }

    /// Configures a predicate restricting on-demand Self-CA leaf certificate minting
    /// to known configured hosts (preventing random-SNI DoS keygen/disk exhaustion).
    pub fn set_allow_mint_predicate(&self, pred: Arc<dyn Fn(&str) -> bool + Send + Sync>) {
        *self.allow_mint_fn.write().unwrap_or_else(|p| p.into_inner()) = Some(pred);
    }

    fn is_mint_allowed(&self, host: &str) -> bool {
        let guard = self.allow_mint_fn.read().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(pred) => pred(host),
            None => true,
        }
    }

    pub fn cert_mode(&self) -> IngressCertMode {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .cert_mode
    }

    pub fn ensure_ca(&self) -> Result<(Vec<u8>, P256Keypair), String> {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .ensure_ca_locked()
    }

    /// Returns a cached Self-CA leaf cert or mints one **without** holding the `RwLock`
    /// write lock during P-256 key generation, X.509 signing, or `fsync`.
    pub fn mint_self_ca_cert(&self, domain: &str) -> Result<ResolvedServerCert, String> {
        let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let key_name = if normalized.is_empty() {
            "localhost".to_string()
        } else {
            normalized
        };

        // 1. Fast-path read lock check against in-memory cache.
        {
            let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.entries.get(&key_name) {
                return Ok((entry.chain_der.clone(), Arc::clone(&entry.key)));
            }
        }

        // 2. Snapshot CA identity & paths under a brief lock (only writes on first-ever CA init).
        let (ca_der, ca_kp, ca_cn, ca_cert_path, cert_path, key_path) = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.entries.get(&key_name) {
                return Ok((entry.chain_der.clone(), Arc::clone(&entry.key)));
            }
            let (ca_der, ca_kp) = guard.ensure_ca_locked()?;
            let ca_cn = if guard.own_ca_common_name.trim().is_empty() {
                "Aether Internal Root CA".to_string()
            } else {
                guard.own_ca_common_name.trim().to_string()
            };
            let (ca_cert_path, _) = guard.ca_paths();
            let (cert_path, key_path) = guard.self_ca_leaf_paths(&key_name);
            (ca_der, ca_kp, ca_cn, ca_cert_path, cert_path, key_path)
        };

        // 3. Lock-free disk cache check OR keygen + X.509 sign + atomic fsync.
        let now = now_unix_secs();
        let entry = if cert_path.exists()
            && key_path.exists()
            && let (Ok(cert_pem), Ok(key_pem)) =
                (fs::read_to_string(&cert_path), fs::read_to_string(&key_path))
            && let (Ok(chain), Ok(id_key)) =
                (parse_cert_chain_pem(&cert_pem), parse_private_key_pem(&key_pem))
            && let Ok(parsed) = X509Certificate::from_der(&chain[0])
            && parsed.not_after > now.saturating_add(SECS_PER_DAY)
        {
            let arc_key = Arc::new(id_key);
            LoadedCertEntry {
                domain: key_name.clone(),
                mode: "self_ca".to_string(),
                chain_der: chain,
                key: arc_key,
                not_after_unix: parsed.not_after,
                issuer: extract_issuer_cn(&parsed),
                path: Some(cert_path.display().to_string()),
                cert_path: Some(cert_path),
                key_path: Some(key_path),
                cert_mtime: None,
                key_mtime: None,
            }
        } else {
            let leaf_kp = P256Keypair::generate()
                .map_err(|e| format!("Failed generating leaf P-256 keypair: {}", e))?;
            let (leaf_der, leaf_pem) = generate_ca_signed_p256_cert(
                &key_name,
                &[&key_name],
                false,
                &ca_cn,
                &leaf_kp,
                &ca_kp,
            );
            let ca_pem_disk = fs::read_to_string(&ca_cert_path).unwrap_or_default();
            let fullchain_pem = if ca_pem_disk.is_empty() {
                leaf_pem
            } else {
                format!("{}{}", leaf_pem, ca_pem_disk)
            };
            let leaf_key_pem = p256_keypair_to_pkcs8_pem(&leaf_kp);

            write_atomic_with_mode(&cert_path, fullchain_pem.as_bytes(), 0o644)?;
            write_atomic_with_mode(&key_path, leaf_key_pem.as_bytes(), 0o600)?;

            let parsed = X509Certificate::from_der(&leaf_der)
                .map_err(|e| format!("Generated leaf cert failed X.509 validation: {}", e))?;
            LoadedCertEntry {
                domain: key_name.clone(),
                mode: "self_ca".to_string(),
                chain_der: vec![leaf_der, ca_der],
                key: Arc::new(TlsIdentityKey::from(leaf_kp)),
                not_after_unix: parsed.not_after,
                issuer: extract_issuer_cn(&parsed),
                path: Some(cert_path.display().to_string()),
                cert_path: Some(cert_path),
                key_path: Some(key_path),
                cert_mtime: None,
                key_mtime: None,
            }
        };

        // 4. Brief write lock to publish (returning existing entry if another thread won the race).
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = guard.entries.get(&key_name) {
            return Ok((existing.chain_der.clone(), Arc::clone(&existing.key)));
        }
        let resolved = (entry.chain_der.clone(), Arc::clone(&entry.key));
        guard.entries.insert(key_name, entry);
        Ok(resolved)
    }

    /// Loads custom PEM certificate/key pairs configured in `IngressConfig::custom_certs`.
    pub fn load_custom_certs(&self, custom_certs: &[CustomCertEntry]) -> Result<usize, String> {
        let mut loaded = 0usize;
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        guard.custom_configs = custom_certs.to_vec();

        for cfg in custom_certs {
            let norm = cfg.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let cert_path = PathBuf::from(&cfg.cert_path);
            let key_path = PathBuf::from(&cfg.key_path);
            let cert_pem = fs::read_to_string(&cert_path).map_err(|e| {
                format!(
                    "Failed reading custom cert '{}' for '{}': {}",
                    cert_path.display(),
                    norm,
                    e
                )
            })?;
            let key_pem = fs::read_to_string(&key_path).map_err(|e| {
                format!(
                    "Failed reading custom key '{}' for '{}': {}",
                    key_path.display(),
                    norm,
                    e
                )
            })?;

            let chain = parse_cert_chain_pem(&cert_pem)?;
            let key = parse_private_key_pem(&key_pem)?;
            let parsed = X509Certificate::from_der(&chain[0])
                .map_err(|e| format!("Invalid custom leaf cert for '{}': {}", norm, e))?;

            guard.entries.insert(
                norm.clone(),
                LoadedCertEntry {
                    domain: norm,
                    mode: "custom".to_string(),
                    chain_der: chain,
                    key: Arc::new(key),
                    not_after_unix: parsed.not_after,
                    issuer: extract_issuer_cn(&parsed),
                    path: Some(cfg.cert_path.clone()),
                    cert_mtime: file_mtime(&cert_path),
                    key_mtime: file_mtime(&key_path),
                    cert_path: Some(cert_path),
                    key_path: Some(key_path),
                },
            );
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Hot-reloads any custom certificate whose cert or key file mtime changed on disk.
    pub fn reload_custom_certs_if_changed(&self) -> usize {
        let mut reloaded = 0usize;
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let configs = guard.custom_configs.clone();

        for cfg in configs {
            let norm = cfg.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let cert_path = PathBuf::from(&cfg.cert_path);
            let key_path = PathBuf::from(&cfg.key_path);
            let cur_cert_mtime = file_mtime(&cert_path);
            let cur_key_mtime = file_mtime(&key_path);

            let needs_reload = match guard.entries.get(&norm) {
                Some(e) if e.mode == "custom" => {
                    e.cert_mtime != cur_cert_mtime || e.key_mtime != cur_key_mtime
                }
                _ => true,
            };
            if !needs_reload {
                continue;
            }

            if let (Ok(cert_pem), Ok(key_pem)) =
                (fs::read_to_string(&cert_path), fs::read_to_string(&key_path))
                && let (Ok(chain), Ok(key)) =
                    (parse_cert_chain_pem(&cert_pem), parse_private_key_pem(&key_pem))
                && let Ok(parsed) = X509Certificate::from_der(&chain[0])
            {
                guard.entries.insert(
                    norm.clone(),
                    LoadedCertEntry {
                        domain: norm,
                        mode: "custom".to_string(),
                        chain_der: chain,
                        key: Arc::new(key),
                        not_after_unix: parsed.not_after,
                        issuer: extract_issuer_cn(&parsed),
                        path: Some(cfg.cert_path.clone()),
                        cert_mtime: cur_cert_mtime,
                        key_mtime: cur_key_mtime,
                        cert_path: Some(cert_path),
                        key_path: Some(key_path),
                    },
                );
                reloaded += 1;
            }
        }
        reloaded
    }

    /// Scans `<cert_storage_dir>/acme/*/` and loads all persisted valid ACME certificates.
    pub fn load_stored_acme_certs(&self) -> Result<usize, String> {
        let acme_dir = {
            let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
            guard.storage_dir.join("acme")
        };
        if !acme_dir.exists() {
            return Ok(0);
        }

        let dir_entries = fs::read_dir(&acme_dir)
            .map_err(|e| format!("Failed reading ACME cert dir '{}': {}", acme_dir.display(), e))?;
        let mut loaded = 0usize;

        for entry in dir_entries.flatten() {
            let dir_path = entry.path();
            if !dir_path.is_dir() {
                continue;
            }
            let cert_path = dir_path.join("fullchain.pem");
            let key_path = dir_path.join("privkey.pem");
            if !cert_path.exists() || !key_path.exists() {
                continue;
            }
            let (Ok(cert_pem), Ok(key_pem)) =
                (fs::read_to_string(&cert_path), fs::read_to_string(&key_path))
            else {
                continue;
            };
            let (Ok(chain), Ok(key)) =
                (parse_cert_chain_pem(&cert_pem), parse_private_key_pem(&key_pem))
            else {
                continue;
            };
            let Ok(parsed) = X509Certificate::from_der(&chain[0]) else {
                continue;
            };

            let domain = fs::read_to_string(dir_path.join("domain.txt"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .or_else(|| parsed.san_dns_names.first().map(|s| s.to_ascii_lowercase()))
                .or_else(|| parsed.common_name.clone().map(|s| s.to_ascii_lowercase()));
            let Some(domain) = domain else {
                continue;
            };

            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            // Do not overwrite an explicit custom cert with a stored ACME cert.
            if matches!(guard.entries.get(&domain), Some(e) if e.mode == "custom") {
                continue;
            }
            guard.entries.insert(
                domain.clone(),
                LoadedCertEntry {
                    domain,
                    mode: "acme".to_string(),
                    chain_der: chain,
                    key: Arc::new(key),
                    not_after_unix: parsed.not_after,
                    issuer: extract_issuer_cn(&parsed),
                    path: Some(cert_path.display().to_string()),
                    cert_mtime: file_mtime(&cert_path),
                    key_mtime: file_mtime(&key_path),
                    cert_path: Some(cert_path),
                    key_path: Some(key_path),
                },
            );
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Hot-loads a freshly issued ACME certificate chain and private key into memory.
    pub fn install_acme_cert(
        &self,
        domain: &str,
        fullchain_pem: &str,
        key_pem: &str,
        path: Option<String>,
    ) -> Result<(), String> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let chain = parse_cert_chain_pem(fullchain_pem)?;
        let key = parse_private_key_pem(key_pem)?;
        let parsed = X509Certificate::from_der(&chain[0])
            .map_err(|e| format!("Invalid ACME leaf cert for '{}': {}", norm, e))?;

        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let cert_path = path.as_ref().map(PathBuf::from);
        let cert_mtime = cert_path.as_deref().and_then(file_mtime);
        guard.entries.insert(
            norm.clone(),
            LoadedCertEntry {
                domain: norm,
                mode: "acme".to_string(),
                chain_der: chain,
                key: Arc::new(key),
                not_after_unix: parsed.not_after,
                issuer: extract_issuer_cn(&parsed),
                path,
                cert_path,
                key_path: None,
                cert_mtime,
                key_mtime: None,
            },
        );
        Ok(())
    }

    /// Applies updated ingress settings and reloads custom certificates.
    pub fn update_config(&self, config: &IngressConfig) -> Result<(), String> {
        {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            let storage_changed = guard.storage_dir != Path::new(&config.cert_storage_dir);
            guard.storage_dir = PathBuf::from(&config.cert_storage_dir);
            guard.cert_mode = config.cert_mode;
            guard.own_ca_common_name = config.own_ca_common_name.clone();
            if storage_changed {
                guard.ca_pair = None;
            }
            guard.custom_configs = config.custom_certs.clone();
        }
        let _ = self.load_stored_acme_certs();
        if !config.custom_certs.is_empty() {
            self.load_custom_certs(&config.custom_certs)?;
        }
        Ok(())
    }

    /// Returns the `not_after` Unix timestamp of the best matching ACME or custom cert for `domain`.
    pub fn acme_or_custom_expiry(&self, domain: &str) -> Option<u64> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut best: Option<u64> = None;
        for entry in guard.entries.values() {
            if (entry.mode == "acme" || entry.mode == "custom")
                && (entry.domain == norm || ingress_host_matches(&entry.domain, &norm))
            {
                best = Some(best.map_or(entry.not_after_unix, |b| b.max(entry.not_after_unix)));
            }
        }
        best
    }

    /// Lists all loaded certificates (plus the Root CA when available) sorted by domain.
    pub fn list_cert_summaries(&self) -> Vec<IngressCertSummary> {
        let now = now_unix_secs();
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::with_capacity(guard.entries.len() + 1);

        for entry in guard.entries.values() {
            let days_remaining = if entry.not_after_unix >= now {
                ((entry.not_after_unix - now) / SECS_PER_DAY) as i64
            } else {
                -(((now - entry.not_after_unix) / SECS_PER_DAY) as i64)
            };
            out.push(IngressCertSummary {
                domain: entry.domain.clone(),
                mode: entry.mode.clone(),
                not_after_unix: entry.not_after_unix,
                days_remaining,
                issuer: entry.issuer.clone(),
                path: entry.path.clone(),
            });
        }

        if let Some((ref ca_der, _)) = guard.ca_pair
            && let Ok(summary) = build_cert_summary(
                &guard.own_ca_common_name,
                "self_ca_root",
                ca_der,
                Some(guard.ca_paths().0.display().to_string()),
                now,
            )
        {
            out.push(summary);
        }

        out.sort_by(|a, b| a.domain.cmp(&b.domain));
        out
    }

    /// Suppresses unused-field warning by letting callers inspect the key/cert paths if needed.
    #[allow(dead_code)]
    pub fn cert_files_for(&self, domain: &str) -> Option<(Option<PathBuf>, Option<PathBuf>)> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .get(&norm)
            .map(|e| (e.cert_path.clone(), e.key_path.clone()))
    }
}

impl ServerCertResolver for IngressCertResolver {
    fn resolve(&self, server_name: Option<&str>) -> Option<ResolvedServerCert> {
        // Fast path: read lock lookup for exact or wildcard match.
        let (mode, matched) = {
            let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
            (guard.cert_mode, guard.find_matching_entry(server_name))
        };
        if let Some(found) = matched {
            return Some(found);
        }

        // On-demand leaf cert minting via own Root CA for SelfCa or Auto fallback,
        // restricted to configured hosts when an allow_mint predicate is installed.
        if matches!(mode, IngressCertMode::SelfCa | IngressCertMode::Auto) {
            let target = server_name
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "localhost".to_string());
            if self.is_mint_allowed(&target)
                && let Ok(minted) = self.mint_self_ca_cert(&target)
            {
                return Some(minted);
            }
        }

        // Fallback: prefer cached "localhost" cert, otherwise first loaded certificate if any exist.
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .get("localhost")
            .or_else(|| guard.entries.values().next())
            .map(|e| (e.chain_der.clone(), Arc::clone(&e.key)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webergency_stack_core::security::crypto::x509::RootCertStore;

    fn temp_cert_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aether-ingress-certs-{}-{}-{}",
            tag,
            std::process::id(),
            CERT_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn self_ca_mints_and_persists_verifiable_leaf_chain() {
        let dir = temp_cert_dir("self-ca");
        let cfg = IngressConfig {
            cert_mode: IngressCertMode::SelfCa,
            cert_storage_dir: dir.display().to_string(),
            own_ca_common_name: "Test Aether Root CA".to_string(),
            ..IngressConfig::default()
        };

        let resolver = IngressCertResolver::new(&cfg).unwrap();
        let (chain, _key) = resolver.resolve(Some("app.internal")).unwrap();
        assert_eq!(chain.len(), 2);

        let mut roots = RootCertStore::new();
        roots.add_der(&chain[1]).unwrap();
        let leaf = roots.verify_chain(&chain, "app.internal", None).unwrap();
        assert_eq!(leaf.common_name.as_deref(), Some("app.internal"));
        assert!(dir.join("ca/root-ca.crt").exists());
        assert!(dir.join("ca/root-ca.key").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(dir.join("ca/root-ca.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
        }

        let summaries = resolver.list_cert_summaries();
        assert!(summaries.iter().any(|s| s.domain == "app.internal" && s.mode == "self_ca"));
        assert!(summaries.iter().any(|s| s.mode == "self_ca_root"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_exact_then_wildcard_custom_certs_and_reports_expiry() {
        let dir = temp_cert_dir("wildcard");
        let wc_kp = P256Keypair::generate().unwrap();
        let (_wc_der, wc_pem) = generate_self_signed_p256_cert("*.example.com", &["*.example.com"], &wc_kp);
        let wc_cert_path = dir.join("wildcard.crt");
        let wc_key_path = dir.join("wildcard.key");
        fs::write(&wc_cert_path, &wc_pem).unwrap();
        fs::write(&wc_key_path, p256_keypair_to_pkcs8_pem(&wc_kp)).unwrap();

        let exact_kp = P256Keypair::generate().unwrap();
        let (exact_der, exact_pem) =
            generate_self_signed_p256_cert("exact.example.com", &["exact.example.com"], &exact_kp);
        let exact_cert_path = dir.join("exact.crt");
        let exact_key_path = dir.join("exact.key");
        fs::write(&exact_cert_path, &exact_pem).unwrap();
        fs::write(&exact_key_path, p256_keypair_to_pkcs8_pem(&exact_kp)).unwrap();

        let cfg = IngressConfig {
            cert_mode: IngressCertMode::Custom,
            cert_storage_dir: dir.display().to_string(),
            custom_certs: vec![
                CustomCertEntry {
                    domain: "*.example.com".to_string(),
                    cert_path: wc_cert_path.display().to_string(),
                    key_path: wc_key_path.display().to_string(),
                },
                CustomCertEntry {
                    domain: "exact.example.com".to_string(),
                    cert_path: exact_cert_path.display().to_string(),
                    key_path: exact_key_path.display().to_string(),
                },
            ],
            ..IngressConfig::default()
        };

        let resolver = IngressCertResolver::new(&cfg).unwrap();

        // Exact wins over wildcard
        let (exact_chain, _) = resolver.resolve(Some("exact.example.com")).unwrap();
        assert_eq!(exact_chain[0], exact_der);

        // Single-label wildcard matches foo.example.com
        let (wc_chain, _) = resolver.resolve(Some("FOO.EXAMPLE.COM")).unwrap();
        let parsed_wc = X509Certificate::from_der(&wc_chain[0]).unwrap();
        assert_eq!(parsed_wc.common_name.as_deref(), Some("*.example.com"));

        // Multi-label subdomain does NOT match wildcard (falls back to first loaded in Custom mode)
        let summaries = resolver.list_cert_summaries();
        assert_eq!(summaries.len(), 2);
        let exact_sum = summaries
            .iter()
            .find(|s| s.domain == "exact.example.com")
            .unwrap();
        assert_eq!(exact_sum.mode, "custom");
        assert!(exact_sum.days_remaining > 365);
        assert_eq!(exact_sum.issuer.as_deref(), Some("exact.example.com"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_mint_predicate_blocks_random_sni_minting() {
        let dir = std::env::temp_dir().join(format!(
            "aether-ingress-sni-dos-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut cfg = IngressConfig::default();
        cfg.cert_mode = IngressCertMode::SelfCa;
        cfg.cert_storage_dir = dir.to_string_lossy().into_owned();
        let resolver = IngressCertResolver::new(&cfg).unwrap();
        let _ = resolver.mint_self_ca_cert("localhost").unwrap();
        resolver.set_allow_mint_predicate(Arc::new(|h: &str| h == "localhost" || h == "allowed.test"));

        // Unknown random SNI must NOT mint a cert on disk; falls back to localhost cert.
        let (fallback_chain, _) = resolver.resolve(Some("random-scanner-xyz.evil")).unwrap();
        let parsed = X509Certificate::from_der(&fallback_chain[0]).unwrap();
        assert_eq!(parsed.common_name.as_deref(), Some("localhost"));
        assert!(!dir.join("self_ca").join("random-scanner-xyz.evil").exists());

        // Allowed host DOES mint and persist its cert.
        let (ok_chain, _) = resolver.resolve(Some("allowed.test")).unwrap();
        let ok_parsed = X509Certificate::from_der(&ok_chain[0]).unwrap();
        assert_eq!(ok_parsed.common_name.as_deref(), Some("allowed.test"));
        assert!(dir.join("self_ca").join("allowed.test").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
