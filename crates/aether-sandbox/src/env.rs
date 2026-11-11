use aether_common::system;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct StagedEnvFile {
    pub path: PathBuf,
}

impl StagedEnvFile {
    pub fn create(instance_id: &str, variables: &HashMap<String, String>) -> Option<Self> {
        system::validate_safe_identifier(instance_id).ok()?;
        #[cfg(target_os = "linux")]
        let target_dir = {
            let shm = Path::new("/dev/shm");
            if !shm.is_dir() {
                eprintln!(
                    "[aether-sandbox] CRITICAL: /dev/shm is unavailable; refusing to stage secrets to disk"
                );
                return None;
            }
            shm.to_path_buf()
        };
        #[cfg(not(target_os = "linux"))]
        let target_dir = {
            let shm = Path::new("/dev/shm");
            if shm.is_dir() {
                shm.to_path_buf()
            } else {
                std::env::temp_dir()
            }
        };
        Self::create_in_dir(instance_id, variables, &target_dir)
    }

    pub fn create_in_dir(
        instance_id: &str,
        variables: &HashMap<String, String>,
        target_dir: &Path,
    ) -> Option<Self> {
        system::validate_safe_identifier(instance_id).ok()?;
        if variables.is_empty() {
            return None;
        }

        let random_bytes = webergency_stack_core::security::crypto::random_bytes(16)
            .unwrap_or_else(|_| vec![0u8; 16]);
        let rand_hex = webergency_stack_core::security::crypto::to_hex(&random_bytes);

        let filename = format!("aether_{}_{}.env", instance_id, rand_hex);
        let path = target_dir.join(filename);
        let content = system::crypto::serialize_env_str(variables);

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        if let Ok(mut file) = opts.open(&path) {
            if file.write_all(content.as_bytes()).is_ok() {
                let _ = file.sync_all();
                return Some(Self { path });
            }
            let _ = fs::remove_file(&path);
        }
        None
    }

    #[allow(dead_code)]
    pub fn unlink_now(&self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for StagedEnvFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
