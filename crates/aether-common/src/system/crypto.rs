#![allow(unused_parens)]

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub use webergency_stack_core::codec::{parse_env_str, serialize_env_str};
use webergency_stack_core::security::crypto::{
    aes_256_gcm_decrypt, aes_256_gcm_encrypt, from_hex, hkdf_expand, hkdf_extract,
    pbkdf2_hmac_sha256, random_bytes, to_hex,
};

pub const MAGIC_HOST_HEADER: &[u8] = b"AETH_ENC_V1";
pub const MAGIC_PASS_HEADER: &[u8] = b"AETH_PASS_V1";
const INTERNAL_PEPPER: &[u8] = b"aether-internal-secret-pepper-2026-v1";
const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;
const PBKDF2_ROUNDS: u32 = 100_000;

static CACHED_MACHINE_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn get_master_key_path() -> PathBuf {
    if let Ok(path) = std::env::var("AETHER_MASTER_KEY_PATH") {
        return PathBuf::from(path);
    }

    let etc_dir = Path::new("/etc/aether");

    if (etc_dir.exists() || fs::create_dir_all(etc_dir).is_ok()) {
        return etc_dir.join("master.key");
    }

    let inst_path = crate::system::get_instances_path();

    if let Some(parent) = inst_path.parent()
        && (parent.exists() || fs::create_dir_all(parent).is_ok())
    {
        return parent.join("master.key");
    }

    let fallback_dir = std::env::temp_dir().join("aether");
    let _ = fs::create_dir_all(&fallback_dir);
    fallback_dir.join("master.key")
}

fn write_master_key_atomic(path: &Path, key: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create master key directory {:?}: {}", parent, e))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("master.key");
    let nonce_bytes = random_bytes(8)?;
    let nonce = u64::from_ne_bytes(
        nonce_bytes
            .try_into()
            .map_err(|_| "Failed to generate temp file nonce".to_string())?,
    );
    let tmp_path = parent.join(format!(".{}.tmp.{}.{}", file_name, std::process::id(), nonce));

    let write_res: Result<(), String> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create temporary master key {:?}: {}", tmp_path, e))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                format!(
                    "Failed to set permissions on temporary master key {:?}: {}",
                    tmp_path, e
                )
            })?;
        }

        file.write_all(key)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("Failed to write temporary master key {:?}: {}", tmp_path, e))?;
        drop(file);

        fs::rename(&tmp_path, path)
            .map_err(|e| format!("Failed to commit master key to {:?}: {}", path, e))?;

        #[cfg(unix)]
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }

        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

pub fn get_or_create_master_key() -> Result<Vec<u8>, String> {
    if let Ok(key_hex) = std::env::var("AETHER_MASTER_KEY")
        && let Ok(bytes) = from_hex(&key_hex)
        && (bytes.len() == 32)
    {
        return Ok(bytes);
    }

    let path = get_master_key_path();

    if (path.exists()) {
        let mut file =
            File::open(&path).map_err(|e| format!("Failed to open master key file: {}", e))?;
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer)
            .map_err(|e| format!("Failed to read master key: {}", e))?;

        if (buffer.len() == 32) {
            return Ok(buffer);
        }

        if let Ok(s) = std::str::from_utf8(&buffer) {
            let trimmed = s.trim();

            if let Ok(bytes) = from_hex(trimmed)
                && (bytes.len() == 32)
            {
                return Ok(bytes);
            }
        }

        return Err(format!(
            "Master key file {:?} is invalid (expected 32 raw bytes or 64 hex chars)",
            path
        ));
    }

    // Generate new 32-byte key via core random_bytes and persist atomically.
    // Fail closed rather than silently falling back to an ephemeral RAM key.
    let key = random_bytes(32)?;
    write_master_key_atomic(&path, &key)?;
    Ok(key)
}

pub fn get_machine_id() -> String {
    CACHED_MACHINE_ID
        .get_or_init(|| {
            if let Ok(id) = std::env::var("AETHER_MACHINE_ID") {
                let trimmed = id.trim();

                if (!trimmed.is_empty()) {
                    return trimmed.to_string();
                }
            }

            for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
                if let Ok(content) = fs::read_to_string(path) {
                    let trimmed = content.trim();

                    if (!trimmed.is_empty()) {
                        return trimmed.to_string();
                    }
                }
            }

            // Fallback persistent seed in /etc/aether/machine.id or local
            let id_path = get_master_key_path().with_file_name("machine.id");

            if let Ok(content) = fs::read_to_string(&id_path) {
                let trimmed = content.trim();

                if (!trimmed.is_empty()) {
                    return trimmed.to_string();
                }
            }

            let random_id = random_bytes(16).unwrap_or_else(|_| vec![42u8; 16]);
            let hex_id = to_hex(&random_id);
            let _ = fs::write(&id_path, &hex_id);
            hex_id
        })
        .clone()
}

pub fn derive_host_key(master_key: &[u8], machine_id: &str) -> [u8; 32] {
    let prk = hkdf_extract(machine_id.as_bytes(), master_key);
    let okm_vec =
        hkdf_expand(&prk, INTERNAL_PEPPER, 32).expect("32 bytes is a valid HKDF length for Sha256");
    let mut okm = [0u8; 32];
    okm.copy_from_slice(&okm_vec);
    okm
}

pub fn get_active_host_key() -> Result<[u8; 32], String> {
    let master_key = get_or_create_master_key()?;
    let machine_id = get_machine_id();
    Ok(derive_host_key(&master_key, &machine_id))
}

pub fn encrypt_secrets(plaintext: &str, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let nonce_vec = random_bytes(NONCE_LEN)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&nonce_vec);

    let (mut ciphertext, tag) = aes_256_gcm_encrypt(key, &nonce_bytes, b"", plaintext.as_bytes());
    ciphertext.extend_from_slice(&tag);

    let mut result = Vec::with_capacity(MAGIC_HOST_HEADER.len() + NONCE_LEN + ciphertext.len());
    result.extend_from_slice(MAGIC_HOST_HEADER);
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

pub fn decrypt_secrets(bytes: &[u8], key: &[u8; 32]) -> Result<String, String> {
    let min_len = MAGIC_HOST_HEADER.len() + NONCE_LEN + 16; // 16 bytes auth tag

    if (bytes.len() < min_len) {
        return Err("Encrypted payload too short".to_string());
    }

    if (&bytes[..MAGIC_HOST_HEADER.len()] != MAGIC_HOST_HEADER) {
        return Err("Invalid or unrecognized encryption header".to_string());
    }

    let nonce_start = MAGIC_HOST_HEADER.len();
    let nonce_end = nonce_start + NONCE_LEN;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&bytes[nonce_start..nonce_end]);

    let ct_and_tag = &bytes[nonce_end..];

    if (ct_and_tag.len() < 16) {
        return Err("Ciphertext too short for auth tag".to_string());
    }

    let ct_len = ct_and_tag.len() - 16;
    let ciphertext = &ct_and_tag[..ct_len];
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ct_and_tag[ct_len..]);

    let decrypted = aes_256_gcm_decrypt(key, &nonce_bytes, b"", ciphertext, &tag)
        .map_err(|e| format!("Decryption failed or invalid authentication tag: {}", e))?;

    String::from_utf8(decrypted).map_err(|e| format!("Decrypted data is not valid UTF-8: {}", e))
}

pub fn export_secrets_with_passphrase(
    plaintext: &str,
    passphrase: &str,
) -> Result<Vec<u8>, String> {
    if (passphrase.trim().is_empty()) {
        return Err("Passphrase cannot be empty".to_string());
    }

    let salt_vec = random_bytes(SALT_LEN)?;
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&salt_vec);

    let mut derived_key = [0u8; 32];
    pbkdf2_hmac_sha256(
        passphrase.as_bytes(),
        &salt,
        PBKDF2_ROUNDS,
        &mut derived_key,
    );

    let nonce_vec = random_bytes(NONCE_LEN)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&nonce_vec);

    let (mut ciphertext, tag) =
        aes_256_gcm_encrypt(&derived_key, &nonce_bytes, b"", plaintext.as_bytes());
    ciphertext.extend_from_slice(&tag);

    let mut result =
        Vec::with_capacity(MAGIC_PASS_HEADER.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    result.extend_from_slice(MAGIC_PASS_HEADER);
    result.extend_from_slice(&salt);
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

pub fn import_secrets_with_passphrase(bytes: &[u8], passphrase: &str) -> Result<String, String> {
    let min_len = MAGIC_PASS_HEADER.len() + SALT_LEN + NONCE_LEN + 16;

    if (bytes.len() < min_len) {
        return Err("Encrypted archive secret too short".to_string());
    }

    if (&bytes[..MAGIC_PASS_HEADER.len()] != MAGIC_PASS_HEADER) {
        return Err("Invalid passphrase-encrypted header".to_string());
    }

    let salt_start = MAGIC_PASS_HEADER.len();
    let salt_end = salt_start + SALT_LEN;
    let nonce_end = salt_end + NONCE_LEN;

    let salt = &bytes[salt_start..salt_end];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&bytes[salt_end..nonce_end]);

    let ct_and_tag = &bytes[nonce_end..];

    if (ct_and_tag.len() < 16) {
        return Err("Ciphertext too short for auth tag".to_string());
    }

    let ct_len = ct_and_tag.len() - 16;
    let ciphertext = &ct_and_tag[..ct_len];
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ct_and_tag[ct_len..]);

    let mut derived_key = [0u8; 32];
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, PBKDF2_ROUNDS, &mut derived_key);

    let decrypted = aes_256_gcm_decrypt( &derived_key, &nonce_bytes, b"", ciphertext, &tag )
        .map_err( |e| format!( "Failed to decrypt secret with passphrase (wrong passphrase or corrupted archive): {}", e ) )?;

    String::from_utf8(decrypted).map_err(|e| format!("Decrypted data is not valid UTF-8: {}", e))
}

pub fn load_env_from_dir(dir: &Path) -> Result<HashMap<String, String>, String> {
    let enc_path = dir.join(".env.enc");

    if (enc_path.exists()) {
        let bytes = fs::read(&enc_path).map_err(|e| format!("Failed to read .env.enc: {}", e))?;
        let key = get_active_host_key()?;
        let decrypted = decrypt_secrets(&bytes, &key)?;
        return Ok(parse_env_str(&decrypted));
    }

    Ok(HashMap::new())
}

pub fn save_env_to_dir(dir: &Path, variables: &HashMap<String, String>) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("Failed to create directory {:?}: {}", dir, e))?;
    let enc_path = dir.join(".env.enc");

    let plaintext = serialize_env_str(variables);
    let key = get_active_host_key()?;
    let encrypted = encrypt_secrets(&plaintext, &key)?;

    let nonce_bytes = random_bytes(8).unwrap_or_else(|_| vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let nonce = u64::from_ne_bytes(nonce_bytes.try_into().unwrap());
    let tmp_path = dir.join(format!(".env.enc.tmp.{}", nonce));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temporary .env.enc: {}", e))?;

    if let Err(e) = file.write_all(&encrypted).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write temporary .env.enc: {}", e));
    }
    drop(file);

    fs::rename(&tmp_path, &enc_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to commit .env.enc: {}", e)
    })?;

    Ok(())
}

pub fn load_instance_env(instance_id: &str) -> Result<HashMap<String, String>, String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    let instances_path = crate::system::get_instances_path();
    let inst_dir = instances_path.join(instance_id);
    load_env_from_dir(&inst_dir)
}

pub fn save_instance_env(
    instance_id: &str,
    variables: &HashMap<String, String>,
) -> Result<(), String> {
    crate::system::utils::validate_safe_identifier(instance_id)?;
    let instances_path = crate::system::get_instances_path();
    let inst_dir = instances_path.join(instance_id);
    save_env_to_dir(&inst_dir, variables)
}

pub fn ensure_encryption_initialized() -> Result<PathBuf, String> {
    let key_path = get_master_key_path();
    get_or_create_master_key()?;
    let _ = get_machine_id();
    Ok(key_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_key_derivation_consistency() {
        let master_key = [7u8; 32];
        let machine_id = "test-machine-12345";
        let key1 = derive_host_key(&master_key, machine_id);
        let key2 = derive_host_key(&master_key, machine_id);
        assert_eq!(key1, key2);

        // Different machine id produces different key
        let key3 = derive_host_key(&master_key, "different-machine-99999");
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_aes_gcm_encryption_roundtrip() {
        let key = [42u8; 32];
        let plaintext = "DATABASE_URL=postgres://user:pass@host/db\nAPI_KEY=sk_test_999\n";

        let encrypted = encrypt_secrets(plaintext, &key).expect("encryption succeeds");
        assert!(encrypted.starts_with(MAGIC_HOST_HEADER));

        let decrypted = decrypt_secrets(&encrypted, &key).expect("decryption succeeds");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_tampered_ciphertext_rejection() {
        let key = [42u8; 32];
        let plaintext = "SECRET=super_secret";
        let mut encrypted = encrypt_secrets(plaintext, &key).unwrap();

        // Tamper with last byte (part of auth tag)
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0xFF;

        let result = decrypt_secrets(&encrypted, &key);
        assert!(
            result.is_err(),
            "Tampered ciphertext must fail authentication"
        );
    }

    #[test]
    fn test_wrong_key_rejection() {
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];
        let plaintext = "SECRET=topsecret";

        let encrypted = encrypt_secrets(plaintext, &key1).unwrap();
        let result = decrypt_secrets(&encrypted, &key2);
        assert!(result.is_err(), "Decryption with wrong key must fail");
    }

    #[test]
    fn test_portable_passphrase_export_import() {
        let plaintext = "STRIPE_KEY=sk_live_123456\nPORT=8080\n";
        let passphrase = "CorrectHorseBatteryStaple!";

        let exported =
            export_secrets_with_passphrase(plaintext, passphrase).expect("export succeeds");
        assert!(exported.starts_with(MAGIC_PASS_HEADER));

        let imported =
            import_secrets_with_passphrase(&exported, passphrase).expect("import succeeds");
        assert_eq!(imported, plaintext);

        // Wrong passphrase fails
        let wrong_result = import_secrets_with_passphrase(&exported, "WrongPassword");
        assert!(wrong_result.is_err());
    }

    #[test]
    fn test_parse_and_serialize_env() {
        let raw = "FOO=bar\n# comment\nBAZ=qux\n";
        let map = parse_env_str(raw);
        assert_eq!(map.get("FOO").unwrap(), "bar");
        assert_eq!(map.get("BAZ").unwrap(), "qux");

        let serialized = serialize_env_str(&map);
        assert!(serialized.contains("BAZ=qux\n"));
        assert!(serialized.contains("FOO=bar\n"));
    }

    #[test]
    fn test_save_and_load_env_to_dir_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "aether_env_dir_test_{}_{}",
            std::process::id(),
            crate::system::utils::generate_instance_id()
        ));
        let mut vars = HashMap::new();
        vars.insert("DATABASE_URL".to_string(), "postgres://secret".to_string());
        vars.insert("PORT".to_string(), "8080".to_string());

        save_env_to_dir(&dir, &vars).expect("save_env_to_dir should succeed");
        let enc_path = dir.join(".env.enc");
        assert!(enc_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&enc_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_env_from_dir(&dir).expect("load_env_from_dir should succeed");
        assert_eq!(loaded, vars);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_inline_secret_and_task_request_encryption_roundtrip() {
        let mut req = crate::system::tasks::TaskRunRequest {
            image: "python:3.12-slim".to_string(),
            command: vec!["python3".to_string(), "app.py".to_string()],
            ..Default::default()
        };
        req.env
            .insert("OPENAI_API_KEY".to_string(), "sk-inline-secret-value-123".to_string());
        req.env
            .insert("PUBLIC_MODE".to_string(), "production".to_string());
        req.secret_injections
            .push(crate::system::secret_proxy::SecretInjectionSpec {
                env_var: "STRIPE_SECRET".to_string(),
                secret_value: "rk_live_super_secret_987".to_string(),
                allowed_hosts: vec!["api.stripe.com".to_string()],
                header_name: Some("Authorization".to_string()),
                header_prefix: Some("Bearer ".to_string()),
                base_url_env_var: None,
            });

        let enc_req = encrypt_task_request_secrets(&req).expect("encryption succeeds");
        assert!(enc_req.env["OPENAI_API_KEY"].starts_with(INLINE_SECRET_PREFIX));
        assert!(!enc_req.env["OPENAI_API_KEY"].contains("sk-inline-secret-value-123"));
        assert_eq!(enc_req.env["PUBLIC_MODE"], "production");
        assert!(enc_req.secret_injections[0].secret_value.starts_with(INLINE_SECRET_PREFIX));
        assert!(!enc_req.secret_injections[0].secret_value.contains("rk_live_super_secret_987"));

        // Encrypting twice must be idempotent
        let enc_twice = encrypt_task_request_secrets(&enc_req).expect("re-encryption succeeds");
        assert_eq!(enc_twice.env["OPENAI_API_KEY"], enc_req.env["OPENAI_API_KEY"]);

        let dec_req = decrypt_task_request_secrets(&enc_req).expect("decryption succeeds");
        assert_eq!(dec_req.env["OPENAI_API_KEY"], "sk-inline-secret-value-123");
        assert_eq!(dec_req.env["PUBLIC_MODE"], "production");
        assert_eq!(dec_req.secret_injections[0].secret_value, "rk_live_super_secret_987");

        // Legacy plaintext passes through cleanly
        assert_eq!(decrypt_inline_secret("legacy-plain").unwrap(), "legacy-plain");
        assert_eq!(encrypt_inline_secret("").unwrap(), "");
    }

    #[test]
    fn test_decrypt_task_request_secrets_fails_closed() {
        // Corrupt env secret must return Err rather than leaving raw ciphertext
        let mut bad_env_req = crate::system::tasks::TaskRunRequest {
            image: "alpine:3.21".to_string(),
            command: vec!["env".to_string()],
            ..Default::default()
        };
        bad_env_req.env.insert(
            "API_KEY".to_string(),
            format!("{}deadbeefnotvalid", INLINE_SECRET_PREFIX),
        );
        let env_err = decrypt_task_request_secrets(&bad_env_req);
        assert!(
            env_err.is_err(),
            "Corrupt encrypted env var must fail closed"
        );
        assert!(env_err.unwrap_err().contains("API_KEY"));

        // Corrupt secret_injection must return Err rather than leaving raw ciphertext
        let mut bad_inj_req = crate::system::tasks::TaskRunRequest {
            image: "alpine:3.21".to_string(),
            command: vec!["env".to_string()],
            ..Default::default()
        };
        bad_inj_req
            .secret_injections
            .push(crate::system::secret_proxy::SecretInjectionSpec {
                env_var: "STRIPE_SECRET".to_string(),
                secret_value: format!("{}zzzz_not_hex", INLINE_SECRET_PREFIX),
                allowed_hosts: vec!["api.stripe.com".to_string()],
                header_name: Some("Authorization".to_string()),
                header_prefix: Some("Bearer ".to_string()),
                base_url_env_var: None,
            });
        let inj_err = decrypt_task_request_secrets(&bad_inj_req);
        assert!(
            inj_err.is_err(),
            "Corrupt encrypted secret injection must fail closed"
        );
        assert!(inj_err.unwrap_err().contains("STRIPE_SECRET"));
    }

    #[test]
    fn test_write_master_key_atomic_sets_0600_and_cleans_tmp() {
        let dir = std::env::temp_dir().join(format!(
            "aether_master_key_test_{}_{}",
            std::process::id(),
            crate::system::utils::generate_instance_id()
        ));
        let key_path = dir.join("master.key");
        let key = [0xABu8; 32];

        write_master_key_atomic(&key_path, &key).expect("atomic write should succeed");
        assert_eq!(fs::read(&key_path).unwrap(), key);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // No temporary files left behind
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["master.key"]);

        let _ = fs::remove_dir_all(&dir);
    }
}

pub const INLINE_SECRET_PREFIX: &str = "aether:enc:v1:";

pub fn encrypt_inline_secret(plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() || plaintext.starts_with(INLINE_SECRET_PREFIX) {
        return Ok(plaintext.to_string());
    }
    let key = get_active_host_key()?;
    let bytes = encrypt_secrets(plaintext, &key)?;
    Ok(format!("{}{}", INLINE_SECRET_PREFIX, to_hex(&bytes)))
}

pub fn decrypt_inline_secret(stored: &str) -> Result<String, String> {
    let Some(hex_payload) = stored.strip_prefix(INLINE_SECRET_PREFIX) else {
        return Ok(stored.to_string());
    };
    let bytes = from_hex(hex_payload).map_err(|e| format!("Invalid encrypted secret hex: {}", e))?;
    let key = get_active_host_key()?;
    decrypt_secrets(&bytes, &key)
}

pub fn encrypt_task_request_secrets(
    req: &crate::system::tasks::TaskRunRequest,
) -> Result<crate::system::tasks::TaskRunRequest, String> {
    let mut out = req.clone();
    for (k, v) in out.env.iter_mut() {
        if crate::system::policy::is_sensitive_env_key(k) && !v.is_empty() {
            *v = encrypt_inline_secret(v)?;
        }
    }
    for spec in out.secret_injections.iter_mut() {
        if !spec.secret_value.is_empty() {
            spec.secret_value = encrypt_inline_secret(&spec.secret_value)?;
        }
    }
    Ok(out)
}

pub fn decrypt_task_request_secrets(
    req: &crate::system::tasks::TaskRunRequest,
) -> Result<crate::system::tasks::TaskRunRequest, String> {
    let mut out = req.clone();
    for (k, v) in out.env.iter_mut() {
        if crate::system::policy::is_sensitive_env_key(k)
            && v.starts_with(INLINE_SECRET_PREFIX)
        {
            *v = decrypt_inline_secret(v)
                .map_err(|e| format!("Failed to decrypt secret env var '{}': {}", k, e))?;
        }
    }
    for spec in out.secret_injections.iter_mut() {
        if spec.secret_value.starts_with(INLINE_SECRET_PREFIX) {
            spec.secret_value = decrypt_inline_secret(&spec.secret_value).map_err(|e| {
                format!(
                    "Failed to decrypt secret injection '{}': {}",
                    spec.env_var, e
                )
            })?;
        }
    }
    Ok(out)
}
