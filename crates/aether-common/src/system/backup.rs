#![allow(unused_parens)]

use crate::system::config::get_instances_path;
use crate::system::nftables::{generate_nftables_rules, validate_network_interface};
use crate::system::nginx::validate_nginx_parameters;
use crate::system::registry::{InstanceEntry, load_instance_registry, save_instance_registry};
use crate::system::utils::{
    MANAGED_BACKUPS_DIR, get_current_iso_time, get_managed_backups_dir,
    resolve_managed_backup_path, validate_safe_identifier,
};
use std::fs;
use std::path::{Component, Path, PathBuf};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::storage::{TarBuilder, gzip_compress, gzip_decompress};

#[derive(Debug, Clone)]
pub struct BackupMetadata {
    pub instance_id: String,
    pub created_at: String,
    pub aether_version: String,
    pub instance_info: Option<InstanceEntry>,
    pub has_portable_secrets: bool,
}

impl ToJson for BackupMetadata {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "instance_id": self.instance_id,
            "created_at": self.created_at,
            "aether_version": self.aether_version,
            "instance_info": self.instance_info,
            "has_portable_secrets": self.has_portable_secrets
        })
    }
}

impl FromJson for BackupMetadata {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            instance_id: val.get_as("instance_id")?,
            created_at: val.get_as("created_at")?,
            aether_version: val.get_as("aether_version")?,
            instance_info: val.get_as_opt("instance_info")?,
            has_portable_secrets: val.get_or_default("has_portable_secrets"),
        })
    }
}

#[derive(Debug, Clone)]
pub struct BackupCreateResult {
    pub path: PathBuf,
    pub secrets_omitted: bool,
}

pub fn create_instance_backup(
    instance_id: &str,
    output_dir_or_file: Option<&Path>,
    passphrase: Option<&str>,
) -> Result<BackupCreateResult, String> {
    validate_safe_identifier(instance_id)?;

    let registry = load_instance_registry();
    let entry = registry.get(instance_id).cloned();

    let instances_path = get_instances_path();
    let instance_dir = instances_path.join(instance_id);

    if (!instance_dir.exists() && entry.is_none()) {
        return Err(format!(
            "Instance '{}' not found on filesystem or registry",
            instance_id
        ));
    }

    let timestamp = webergency_stack_core::rt::time::UtcDateTime::now().format("%Y%m%d_%H%M%S");
    let default_filename = format!("{}_backup_{}.tar.gz", instance_id, timestamp);
    let managed_dir = get_managed_backups_dir();

    let candidate_path = match output_dir_or_file {
        None => managed_dir.join(&default_filename),
        Some(p) if p == managed_dir.as_path() || p == Path::new(MANAGED_BACKUPS_DIR) => {
            managed_dir.join(&default_filename)
        }
        Some(p) => p.to_path_buf(),
    };

    let backup_path = resolve_managed_backup_path(&candidate_path)?;

    if let Some(parent) = backup_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let tmp_backup_path = backup_path.with_extension("tar.gz.tmp");

    // Host ciphertext and the master key never travel in the archive.
    // Portable secrets, when requested, are the passphrase payload below.
    let secrets_omitted =
        secrets_omitted_for_backup(passphrase, instance_dir.join(".env.enc").exists());

    let build_result: Result<(), String> = (|| {
        let mut tar_buf = Vec::new();
        let mut tar = TarBuilder::new(&mut tar_buf);

        // 1. Add metadata
        let has_portable_secrets = passphrase.is_some();
        let meta = BackupMetadata {
            instance_id: instance_id.to_string(),
            created_at: get_current_iso_time(),
            aether_version: env!("CARGO_PKG_VERSION").to_string(),
            instance_info: entry,
            has_portable_secrets,
        };
        let meta_json = webergency_stack_core::codec::json::to_vec_pretty(&meta);

        tar.append_file("meta.json", &meta_json, 0o644)
            .map_err(|e| format!("Failed to append metadata to tar: {}", e))?;

        // 2. If portable passphrase is provided, encrypt secrets into secrets.backup.enc
        if let Some(pass) = passphrase {
            let vars = crate::system::crypto::load_instance_env(instance_id).unwrap_or_default();
            let serialized = crate::system::crypto::serialize_env_str(&vars);
            let enc_secrets =
                crate::system::crypto::export_secrets_with_passphrase(&serialized, pass)?;
            tar.append_file("secrets.backup.enc", &enc_secrets, 0o600)
                .map_err(|e| format!("Failed to append secrets.backup.enc to tar: {}", e))?;
        }

        if (instance_dir.exists()) {
            append_dir_excluding_secrets(&mut tar, "instance", &instance_dir)?;
        }

        tar.finish()
            .map_err(|e| format!("Tar finalization failed: {}", e))?;

        let compressed = gzip_compress(&tar_buf);

        fs::write(&tmp_backup_path, compressed)
            .map_err(|e| format!("Failed to write backup: {}", e))?;

        Ok(())
    })();

    if let Err(err) = build_result {
        let _ = fs::remove_file(&tmp_backup_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_backup_path, &backup_path) {
        let _ = fs::remove_file(&tmp_backup_path);
        return Err(format!(
            "Failed to finalize backup file {:?}: {}",
            backup_path, e
        ));
    }

    Ok(BackupCreateResult {
        path: backup_path,
        secrets_omitted,
    })
}

pub fn secrets_omitted_for_backup(passphrase: Option<&str>, env_enc_exists: bool) -> bool {
    passphrase.is_none() && env_enc_exists
}

fn sanitize_config_json_bytes(raw: &[u8]) -> Vec<u8> {
    if let Ok(mut val) = webergency_stack_core::codec::json::from_slice::<ConfigValue>(raw)
        && let Some(obj) = val.as_object_mut()
        && (obj.remove("variables").is_some())
    {
        return webergency_stack_core::codec::json::to_vec(&val);
    }
    raw.to_vec()
}

fn append_dir_excluding_secrets<W: std::io::Write>(
    tar: &mut TarBuilder<W>,
    tar_path: &str,
    src: &Path,
) -> Result<(), String> {
    if (!src.is_dir()) {
        return Ok(());
    }

    for entry_res in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let file_type = entry.file_type().map_err(|e| e.to_string())?;

        if (file_type.is_symlink()) {
            continue;
        }

        let path = entry.path();
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();

        if (fname_str == ".env"
            || fname_str == ".env.enc"
            || fname_str == ".env.portable"
            || fname_str.starts_with(".env.enc.tmp")
            || fname_str == "master.key")
        {
            continue;
        }

        let rel_path = format!("{}/{}", tar_path, fname_str);

        if (file_type.is_dir()) {
            append_dir_excluding_secrets(tar, &rel_path, &path)?;
        } else if (fname_str == "config.json") {
            let raw = fs::read(&path).map_err(|e| e.to_string())?;
            let sanitized = sanitize_config_json_bytes(&raw);
            tar.append_file(&rel_path, &sanitized, 0o644)
                .map_err(|e| e.to_string())?;
        } else {
            let data = fs::read(&path).map_err(|e| e.to_string())?;
            tar.append_file(&rel_path, &data, 0o644)
                .map_err(|e| e.to_string())?;
        }
    }

    Ok(())
}

fn validate_tar_entry_path(path: &Path) -> Result<(), String> {
    if (path.as_os_str().is_empty() || path.is_absolute()) {
        return Err(format!("Disallowed archive entry path: {:?}", path));
    }

    let mut has_normal = false;

    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();

                if (s.is_empty() || s.contains('\0') || s.contains('\\')) {
                    return Err(format!("Disallowed archive entry component in {:?}", path));
                }

                has_normal = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Path traversal detected in archive entry: {:?}",
                    path
                ));
            }
        }
    }

    if (!has_normal) {
        return Err(format!("Empty archive entry path: {:?}", path));
    }

    Ok(())
}

fn validate_restored_entry(instance_id: &str, entry: &InstanceEntry) -> Result<(), String> {
    validate_safe_identifier(instance_id)?;

    if let Some(ref sb) = entry.sandbox {
        if let Some(ref vpn) = sb.vpn {
            validate_network_interface(&vpn.interface)?;
        }

        generate_nftables_rules(
            instance_id,
            sb.id,
            1053,
            &sb.allowed_ips,
            sb.vpn.as_ref(),
            &[],
        )?;
        validate_nginx_parameters(instance_id, &sb.ports, sb.ingress.as_ref())?;
    }

    Ok(())
}

fn unpack_backup_tar(
    tar_bytes: &[u8],
    temp_extract: &Path,
    meta_out: &mut Option<BackupMetadata>,
) -> Result<(), String> {
    let mut offset = 0;

    while (offset + 512 <= tar_bytes.len()) {
        let header = &tar_bytes[offset..offset + 512];

        if (header.iter().all(|&b| b == 0)) {
            break;
        }

        let end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let raw_name = String::from_utf8_lossy(&header[..end]).to_string();
        let path = PathBuf::from(&raw_name);
        validate_tar_entry_path(&path)?;

        let size_str = String::from_utf8_lossy(&header[124..136]);
        let size = u64::from_str_radix(size_str.trim().trim_matches('\0'), 8)
            .map_err(|e| format!("Invalid tar octal size: {}", e))? as usize;
        let typeflag = header[156];

        if (typeflag != b'0' && typeflag != 0 && typeflag != b'5') {
            return Err(format!(
                "Archive contains disallowed entry type {:?}",
                typeflag as char
            ));
        }

        let pad = if !size.is_multiple_of(512) {
            512 - (size % 512)
        } else {
            0
        };
        let data_start = offset + 512;
        let data_end = data_start + size;

        if (data_end > tar_bytes.len()) {
            return Err("Truncated archive entry payload".to_string());
        }

        let raw_bytes = &tar_bytes[data_start..data_end];

        if (path == Path::new("meta.json")) {
            let parsed: BackupMetadata = webergency_stack_core::codec::json::from_slice(raw_bytes)
                .map_err(|e| format!("Invalid meta.json in backup archive: {}", e))?;
            *meta_out = Some(parsed);
        } else {
            let dest_path = temp_extract.join(&path);

            if (typeflag == b'5') {
                fs::create_dir_all(&dest_path)
                    .map_err(|e| format!("Failed creating directory {:?}: {}", path, e))?;
            } else {
                if let Some(parent) = dest_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("Failed creating parent directory for {:?}: {}", path, e)
                    })?;
                }

                let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

                if (fname == ".env"
                    || fname == ".env.enc"
                    || fname == ".env.portable"
                    || fname.starts_with(".env.enc.tmp")
                    || fname == "master.key")
                {
                    offset += 512 + size + pad;
                    continue;
                }

                let to_write = if (fname == "config.json") {
                    sanitize_config_json_bytes(raw_bytes)
                } else {
                    raw_bytes.to_vec()
                };

                fs::write(&dest_path, to_write)
                    .map_err(|e| format!("Failed writing archive entry {:?}: {}", path, e))?;
            }
        }

        offset += 512 + size + pad;
    }

    Ok(())
}

pub fn restore_instance_backup(
    backup_path: &Path,
    passphrase: Option<&str>,
) -> Result<String, String> {
    let resolved_backup_path = resolve_managed_backup_path(backup_path)?;

    if (!resolved_backup_path.exists()) {
        return Err(format!("Backup file {:?} not found", resolved_backup_path));
    }

    let compressed = fs::read(&resolved_backup_path)
        .map_err(|e| format!("Failed to open backup file: {}", e))?;
    let tar_bytes = gzip_decompress(&compressed)
        .map_err(|e| format!("Failed to decompress gzip archive: {}", e))?;

    let mut meta: Option<BackupMetadata> = None;
    let instances_path = get_instances_path();
    let temp_extract = std::env::temp_dir().join(format!(
        "aether_restore_{}_{}",
        std::process::id(),
        webergency_stack_core::rt::time::UtcDateTime::now_nanos()
    ));
    let _ = fs::create_dir_all(&temp_extract);

    let unpack_result: Result<(), String> = unpack_backup_tar(&tar_bytes, &temp_extract, &mut meta);

    if let Err(e) = unpack_result {
        let _ = fs::remove_dir_all(&temp_extract);
        return Err(e);
    }

    let meta = match meta {
        Some(m) => m,
        None => {
            let _ = fs::remove_dir_all(&temp_extract);
            return Err("Backup archive missing meta.json".to_string());
        }
    };

    let instance_id = meta.instance_id.clone();

    if let Err(e) = validate_safe_identifier(&instance_id) {
        let _ = fs::remove_dir_all(&temp_extract);
        return Err(format!("Invalid instance_id in backup metadata: {}", e));
    }

    if let Some(ref entry) = meta.instance_info
        && let Err(e) = validate_restored_entry(&instance_id, entry)
    {
        let _ = fs::remove_dir_all(&temp_extract);
        return Err(format!("Invalid instance_info in backup metadata: {}", e));
    }

    let extracted_instance_dir = temp_extract.join("instance");
    let target_instance_dir = instances_path.join(&instance_id);

    if (target_instance_dir.exists()) {
        let _ = fs::remove_dir_all(&temp_extract);
        return Err(format!(
            "Cannot restore: target instance directory {:?} already exists. Please remove or backup existing instance first.",
            target_instance_dir
        ));
    }

    if (meta.has_portable_secrets) {
        let pass = match passphrase {
            Some(p) => p,
            None => {
                let _ = fs::remove_dir_all(&temp_extract);
                return Err( "Backup archive contains encrypted portable secrets. A passphrase is required to restore.".to_string() );
            }
        };

        let sec_file = temp_extract.join("secrets.backup.enc");

        if (!sec_file.exists()) {
            let _ = fs::remove_dir_all(&temp_extract);
            return Err(
                "Archive claims portable secrets but secrets.backup.enc was not found".to_string(),
            );
        }

        let raw_sec =
            fs::read(&sec_file).map_err(|e| format!("Failed reading secrets.backup.enc: {}", e))?;
        let plaintext = match crate::system::crypto::import_secrets_with_passphrase(&raw_sec, pass)
        {
            Ok(pt) => pt,
            Err(e) => {
                let _ = fs::remove_dir_all(&temp_extract);
                return Err(format!("Decryption failed (wrong passphrase?): {}", e));
            }
        };

        let vars = crate::system::crypto::parse_env_str(&plaintext);

        if let Err(e) = crate::system::crypto::save_env_to_dir(&extracted_instance_dir, &vars) {
            let _ = fs::remove_dir_all(&temp_extract);
            return Err(format!(
                "Failed to re-encrypt restored environment secrets: {}",
                e
            ));
        }
    }

    if (extracted_instance_dir.exists()) {
        if let Err(e) = fs::rename(&extracted_instance_dir, &target_instance_dir) {
            let _ = fs::remove_dir_all(&temp_extract);
            return Err(format!(
                "Failed to move restored files to {:?}: {}",
                target_instance_dir, e
            ));
        }
    } else {
        let _ = fs::create_dir_all(&target_instance_dir);
    }

    let _ = fs::remove_dir_all(&temp_extract);

    if let Some(entry) = meta.instance_info {
        let mut registry = load_instance_registry();
        registry.insert(instance_id.clone(), entry);
        save_instance_registry(&registry);
    }

    Ok(instance_id)
}

#[derive(Debug, Clone)]
pub struct BackupArchiveInfo {
    pub filename: String,
    pub path: String,
    pub instance_id: Option<String>,
    pub created_at: Option<String>,
    pub size_bytes: u64,
    pub has_portable_secrets: bool,
}

impl ToJson for BackupArchiveInfo {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "filename": self.filename,
            "path": self.path,
            "instanceId": self.instance_id,
            "createdAt": self.created_at,
            "sizeBytes": self.size_bytes,
            "hasPortableSecrets": self.has_portable_secrets
        })
    }
}

impl FromJson for BackupArchiveInfo {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            filename: val.get_as("filename")?,
            path: val.get_as("path")?,
            instance_id: val.get_as_opt("instanceId")?,
            created_at: val.get_as_opt("createdAt")?,
            size_bytes: val.get_or_default("sizeBytes"),
            has_portable_secrets: val.get_or_default("hasPortableSecrets"),
        })
    }
}

fn inspect_backup_archive_meta(archive_path: &Path) -> Option<BackupMetadata> {
    let gz_bytes = fs::read(archive_path).ok()?;
    let tar_bytes = gzip_decompress(&gz_bytes).ok()?;
    let meta_bytes = webergency_stack_core::storage::read_tar_file(
        std::io::Cursor::new(&tar_bytes),
        "meta.json",
    )
    .ok()??;
    webergency_stack_core::codec::json::from_slice::<BackupMetadata>(&meta_bytes).ok()
}

pub fn list_managed_backups() -> Result<Vec<BackupArchiveInfo>, String> {
    let managed_dir = get_managed_backups_dir();

    if (!managed_dir.exists()) {
        return Ok(Vec::new());
    }

    let mut backups = Vec::new();
    let entries = fs::read_dir(&managed_dir).map_err(|e| {
        format!(
            "Failed to read managed backups directory {:?}: {}",
            managed_dir, e
        )
    })?;

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };

        if (!file_type.is_file() || file_type.is_symlink()) {
            continue;
        }

        let path = entry.path();
        let filename = entry.file_name().to_string_lossy().to_string();

        if (!filename.ends_with(".tar.gz")) {
            continue;
        }

        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let meta = inspect_backup_archive_meta(&path);

        let instance_id = meta.as_ref().map(|m| m.instance_id.clone()).or_else(|| {
            filename
                .split_once("_backup_")
                .map(|(id, _)| id.to_string())
                .filter(|id| !id.is_empty())
        });
        let created_at = meta.as_ref().map(|m| m.created_at.clone());
        let has_portable_secrets = meta
            .as_ref()
            .map(|m| m.has_portable_secrets)
            .unwrap_or(false);

        backups.push(BackupArchiveInfo {
            filename,
            path: path.to_string_lossy().to_string(),
            instance_id,
            created_at,
            size_bytes,
            has_portable_secrets,
        });
    }

    backups.sort_by(|a, b| b.filename.cmp(&a.filename));
    Ok(backups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::registry::{InstanceEvents, SandboxRegistryConfig};
    use crate::system::utils::set_test_managed_backups_dir;

    fn list_tar_entry_names(tar_bytes: &[u8]) -> Vec<String> {
        let mut names = Vec::new();
        let mut offset = 0;

        while (offset + 512 <= tar_bytes.len()) {
            let header = &tar_bytes[offset..offset + 512];

            if (header.iter().all(|&b| b == 0)) {
                break;
            }

            let end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
            let name = String::from_utf8_lossy(&header[..end]).to_string();

            if (!name.is_empty()) {
                names.push(name);
            }

            let size_str = String::from_utf8_lossy(&header[124..136]);
            let size =
                u64::from_str_radix(size_str.trim().trim_matches('\0'), 8).unwrap_or(0) as usize;
            let pad = if !size.is_multiple_of(512) {
                512 - (size % 512)
            } else {
                0
            };
            offset += 512 + size + pad;
        }

        names
    }

    #[test]
    fn test_backup_and_restore_cycle_and_list() {
        let temp_dir =
            std::env::temp_dir().join(format!("aether_backup_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        set_test_managed_backups_dir(Some(temp_dir.clone()));

        let dummy_cfg = format!("instances_path: {:?}\n", temp_dir.join("instances"));
        crate::system::config::save_daemon_config_raw_to_path(
            &dummy_cfg,
            &temp_dir.join("aether.yml"),
        )
        .unwrap();

        let inst_id = "test-app";
        let inst_dir = crate::system::get_instances_path().join(inst_id);
        fs::create_dir_all(&inst_dir).unwrap();
        fs::write(inst_dir.join("app.txt"), b"restored-ok").unwrap();
        fs::write(
            inst_dir.join("config.json"),
            r#"{"id":"test-app","variables":{"SECRET":"LEAK"}}"#,
        )
        .unwrap();

        let mut registry = load_instance_registry();
        registry.insert(
            inst_id.to_string(),
            InstanceEntry {
                name: "app".to_string(),
                package: "pkg".to_string(),
                version: "1.0.0".to_string(),
                enabled: true,
                events: InstanceEvents {
                    created: get_current_iso_time(),
                    updated: get_current_iso_time(),
                    started: None,
                    stopped: None,
                },
                sandbox: None,
                restart_count: None,
                last_restart_secs: None,
                restart_policy: None,
                consecutive_failures: None,
                backoff_until: None,
                health_status: None,
                replica_health: None,
                last_exit_code: None,
                crash_diagnosis: None,
            },
        );
        save_instance_registry(&registry);

        let backup_file = temp_dir.join("test_backup.tar.gz");
        let res = create_instance_backup(inst_id, Some(&backup_file), None);
        assert!(res.is_ok(), "Backup creation failed: {:?}", res);
        assert!(!backup_file.with_extension("tar.gz.tmp").exists());

        let decompressed = gzip_decompress(&fs::read(&backup_file).unwrap()).unwrap();
        let names = list_tar_entry_names(&decompressed);
        assert!(names.iter().any(|name| name == "meta.json"));
        assert!(
            names
                .iter()
                .all(|name| !name.ends_with(".env.enc") && !name.ends_with("master.key"))
        );

        // Remove original instance before testing positive restore
        let _ = fs::remove_dir_all(&inst_dir);
        let mut registry = load_instance_registry();
        registry.remove(inst_id);
        save_instance_registry(&registry);

        let restored_id = restore_instance_backup(&backup_file, None)
            .expect("Positive restore_instance_backup without passphrase should succeed");
        assert_eq!(restored_id, inst_id);
        assert!(
            inst_dir.join("config.json").exists(),
            "Restored config.json should exist"
        );
        assert_eq!(
            fs::read_to_string(inst_dir.join("app.txt")).unwrap(),
            "restored-ok"
        );
        let restored_cfg = fs::read_to_string(inst_dir.join("config.json")).unwrap();
        assert!(
            !restored_cfg.contains("LEAK"),
            "Restored config.json must not contain stripped variables"
        );
        assert!(
            load_instance_registry().contains_key(inst_id),
            "Registry entry should be restored"
        );

        // Cleanup first test
        let _ = fs::remove_dir_all(&inst_dir);
        let mut registry = load_instance_registry();
        registry.remove(inst_id);
        save_instance_registry(&registry);

        // --- Now test portable passphrase backup sequentially ---
        let inst_id2 = "test-portable-app";
        let mut registry2 = load_instance_registry();
        registry2.insert(
            inst_id2.to_string(),
            InstanceEntry {
                name: "portable-app".to_string(),
                package: "portable-pkg".to_string(),
                version: "1.0.0".to_string(),
                enabled: true,
                events: InstanceEvents {
                    created: get_current_iso_time(),
                    updated: get_current_iso_time(),
                    started: None,
                    stopped: None,
                },
                sandbox: None,
                restart_count: None,
                last_restart_secs: None,
                restart_policy: None,
                consecutive_failures: None,
                backoff_until: None,
                health_status: None,
                replica_health: None,
                last_exit_code: None,
                crash_diagnosis: None,
            },
        );
        save_instance_registry(&registry2);

        let mut mock_vars = std::collections::HashMap::new();
        mock_vars.insert(
            "SUPER_SECRET".to_string(),
            "CorrectHorseBatteryStaple!".to_string(),
        );
        crate::system::crypto::save_instance_env(inst_id2, &mock_vars)
            .expect("save_instance_env for portable backup test");

        let backup_file2 = temp_dir.join("portable_backup.tar.gz");
        let pass = "MySecretPassphrase123!";
        let res2 = create_instance_backup(inst_id2, Some(&backup_file2), Some(pass));
        assert!(res2.is_ok(), "Portable backup creation failed: {:?}", res2);

        let decompressed2 = gzip_decompress(&fs::read(&backup_file2).unwrap()).unwrap();
        let names2 = list_tar_entry_names(&decompressed2);
        assert!(names2.iter().any(|name| name == "secrets.backup.enc"));
        assert!(
            names2
                .iter()
                .all(|name| !name.ends_with("master.key") && !name.ends_with(".env.enc"))
        );

        // Non-archive files to test list_managed_backups fallback
        fs::write(
            temp_dir.join("legacyinst_backup_20260101.tar.gz"),
            b"not-a-valid-gzip",
        )
        .unwrap();
        fs::write(temp_dir.join("random_archive.tar.gz"), b"not-a-valid-gzip").unwrap();
        fs::write(temp_dir.join("ignore_me.txt"), b"plain-text").unwrap();

        let listed_backups = list_managed_backups().expect("list_managed_backups should succeed");
        assert!(
            listed_backups
                .iter()
                .any(|b| b.filename == "test_backup.tar.gz"
                    && b.instance_id.as_deref() == Some(inst_id)
                    && !b.has_portable_secrets)
        );
        assert!(
            listed_backups
                .iter()
                .any(|b| b.filename == "portable_backup.tar.gz"
                    && b.instance_id.as_deref() == Some(inst_id2)
                    && b.has_portable_secrets)
        );
        assert!(
            listed_backups
                .iter()
                .any(|b| b.filename == "legacyinst_backup_20260101.tar.gz"
                    && b.instance_id.as_deref() == Some("legacyinst"))
        );
        assert!(
            listed_backups
                .iter()
                .any(|b| b.filename == "random_archive.tar.gz" && b.instance_id.is_none())
        );
        assert!(!listed_backups.iter().any(|b| b.filename == "ignore_me.txt"));

        let missing_pass = restore_instance_backup(&backup_file2, None);
        assert!(
            missing_pass.is_err(),
            "restore without passphrase must fail closed"
        );

        let inst_dir2 = crate::system::get_instances_path().join(inst_id2);
        let _ = fs::remove_dir_all(&inst_dir2);
        let mut registry = load_instance_registry();
        registry.remove(inst_id2);
        save_instance_registry(&registry);

        let restored_id2 = restore_instance_backup(&backup_file2, Some(pass))
            .expect("Positive restore_instance_backup with passphrase should succeed");
        assert_eq!(restored_id2, inst_id2);
        assert!(
            inst_dir2.join(".env.enc").exists(),
            ".env.enc must be restored from portable secrets"
        );
        let restored_vars = crate::system::crypto::load_instance_env(inst_id2)
            .expect("load_instance_env after portable restore");
        assert_eq!(
            restored_vars.get("SUPER_SECRET").map(|s| s.as_str()),
            Some("CorrectHorseBatteryStaple!")
        );
        assert!(load_instance_registry().contains_key(inst_id2));

        // Cleanup
        let mut registry = load_instance_registry();
        registry.remove(inst_id2);
        save_instance_registry(&registry);
        let _ =
            crate::system::config::save_daemon_config_raw_to_path("", &temp_dir.join("aether.yml"));
        set_test_managed_backups_dir(None);
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_restore_rejects_malicious_archives() {
        let temp_dir =
            std::env::temp_dir().join(format!("aether_backup_malicious_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        set_test_managed_backups_dir(Some(temp_dir.clone()));

        // 1. Archive with traversal meta.instance_id ("../../etc")
        let bad_meta_archive = temp_dir.join("bad_meta.tar.gz");
        {
            let mut tar_buf = Vec::new();
            let mut tar = TarBuilder::new(&mut tar_buf);
            let meta = BackupMetadata {
                instance_id: "../../etc".to_string(),
                created_at: get_current_iso_time(),
                aether_version: "0.1.0".to_string(),
                instance_info: None,
                has_portable_secrets: false,
            };
            let meta_bytes = webergency_stack_core::codec::json::to_vec(&meta);
            tar.append_file("meta.json", &meta_bytes, 0o644).unwrap();
            tar.finish().unwrap();
            let gz = gzip_compress(&tar_buf);
            fs::write(&bad_meta_archive, gz).unwrap();
        }
        assert!(
            restore_instance_backup(&bad_meta_archive, None).is_err(),
            "Must reject traversal meta.instance_id"
        );

        // 2. Archive with symlink entry (typeflag '2')
        let symlink_archive = temp_dir.join("symlink_entry.tar.gz");
        {
            let mut raw_tar = vec![0u8; 1536];
            raw_tar[..18].copy_from_slice(b"instance/evil_link");
            raw_tar[156] = b'2'; // Symlink typeflag
            // Checksum
            raw_tar[148..156].fill(b' ');
            let chksum: u32 = raw_tar[..512].iter().map(|&b| b as u32).sum();
            let chk_str = format!("{:06o}\0 ", chksum);
            raw_tar[148..156].copy_from_slice(chk_str.as_bytes());
            let gz = gzip_compress(&raw_tar);
            fs::write(&symlink_archive, gz).unwrap();
        }
        assert!(
            restore_instance_backup(&symlink_archive, None).is_err(),
            "Must reject archive containing symlink entry"
        );

        // 3. Archive with malicious nftables injection in instance_info
        let bad_nft_archive = temp_dir.join("bad_nft.tar.gz");
        {
            let mut tar_buf = Vec::new();
            let mut tar = TarBuilder::new(&mut tar_buf);
            let meta = BackupMetadata {
                instance_id: "safe-id".to_string(),
                created_at: get_current_iso_time(),
                aether_version: "0.1.0".to_string(),
                instance_info: Some(InstanceEntry {
                    name: "safe".to_string(),
                    package: "pkg".to_string(),
                    version: "1.0.0".to_string(),
                    enabled: true,
                    events: InstanceEvents {
                        created: get_current_iso_time(),
                        updated: get_current_iso_time(),
                        started: None,
                        stopped: None,
                    },
                    sandbox: Some(SandboxRegistryConfig {
                        id: 1,
                        command: vec!["node".to_string()],
                        allowed_domains: vec![],
                        allowed_ips: vec!["1.1.1.1; flush ruleset;".to_string()],
                        ports: std::collections::HashMap::new(),
                        ingress: None,
                        vpn: None,
                        limits: None,
                        health_check: None,
                        replicas: None,
                        replica_sandboxes: None,
                    }),
                    restart_count: None,
                    last_restart_secs: None,
                    restart_policy: None,
                    consecutive_failures: None,
                    backoff_until: None,
                    health_status: None,
                    replica_health: None,
                    last_exit_code: None,
                    crash_diagnosis: None,
                }),
                has_portable_secrets: false,
            };
            let meta_bytes = webergency_stack_core::codec::json::to_vec(&meta);
            tar.append_file("meta.json", &meta_bytes, 0o644).unwrap();
            tar.finish().unwrap();
            let gz = gzip_compress(&tar_buf);
            fs::write(&bad_nft_archive, gz).unwrap();
        }
        assert!(
            restore_instance_backup(&bad_nft_archive, None).is_err(),
            "Must reject archive with injected allowed_ips in metadata"
        );

        set_test_managed_backups_dir(None);
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
