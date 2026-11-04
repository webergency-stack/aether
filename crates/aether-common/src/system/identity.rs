use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use webergency_stack_core::config::{ConfigValue, ToJson, FromJson};
use webergency_stack_core::crypto::{
    constant_time_eq as core_constant_time_eq,
    random_bytes, Sha256, to_hex,
    argon2::{hash_password_with_params, verify_password as core_verify_password},
};

/// OWASP Argon2id: 19 MiB, 2 iterations, parallelism 1.
const ARGON2_M_KIB: u32 = 19 * 1024;
const ARGON2_T: u32 = 2;
const ARGON2_P: u32 = 1;

pub const PASSWORD_MAX_LEN: usize = 128;
pub const NAME_MAX_LEN: usize = 64;
pub const IDLE_SECS: u64 = 30 * 60;
pub const ABSOLUTE_SECS: u64 = 8 * 60 * 60;
pub const SESSION_PERSIST_DEBOUNCE_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Readonly,
    Edit,
}

impl ToJson for Role {
    fn to_json(&self) -> ConfigValue {
        ConfigValue::String(match self {
            Role::Readonly => "readonly".to_string(),
            Role::Edit => "edit".to_string(),
        })
    }
}

impl FromJson for Role {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        match val.as_str() {
            Some("readonly") => Ok(Role::Readonly),
            Some("edit") => Ok(Role::Edit),
            other => Err(format!("Unknown role: {:?}", other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPrincipal {
    pub name: String,
    pub role: Role,
}

impl UserPrincipal {
    pub fn may_see_secrets(&self) -> bool {
        matches!(self.role, Role::Edit)
    }

    pub fn may_change_state(&self) -> bool {
        matches!(self.role, Role::Edit)
    }

    pub fn may_manage_users(&self) -> bool {
        matches!(self.role, Role::Edit)
    }
}

#[derive(Debug, Clone)]
struct UserRecord {
    name: String,
    role: Role,
    password_hash: String,
}

impl ToJson for UserRecord {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "role": self.role,
            "password_hash": self.password_hash
        })
    }
}

impl FromJson for UserRecord {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(Self {
            name: val.get_as("name")?,
            role: val.get_as("role")?,
            password_hash: val.get_as("password_hash")?,
        })
    }
}

#[derive(Debug, Clone)]
struct SessionRecord {
    id: String,
    user: String,
    created_unix: u64,
    last_seen_unix: u64,
}

impl ToJson for SessionRecord {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "id": self.id,
            "user": self.user,
            "created_unix": self.created_unix,
            "last_seen_unix": self.last_seen_unix
        })
    }
}

impl FromJson for SessionRecord {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(Self {
            id: val.get_as("id")?,
            user: val.get_as("user")?,
            created_unix: val.get_as("created_unix")?,
            last_seen_unix: val.get_as("last_seen_unix")?,
        })
    }
}

#[derive(Debug, Clone, Default)]
struct UserFile {
    users: Vec<UserRecord>,
}

impl ToJson for UserFile {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "users": self.users
        })
    }
}

impl FromJson for UserFile {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(Self {
            users: val.get_as_or("users", Vec::new()),
        })
    }
}

#[derive(Debug, Clone, Default)]
struct SessionFile {
    sessions: Vec<SessionRecord>,
}

impl ToJson for SessionFile {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "sessions": self.sessions
        })
    }
}

impl FromJson for SessionFile {
    fn from_json(val: &ConfigValue) -> Result<Self, String> {
        Ok(Self {
            sessions: val.get_as_or("sessions", Vec::new()),
        })
    }
}

#[derive(Debug, Default)]
struct IdentityInner {
    users_cache: Option<UserFile>,
    sessions_cache: Option<SessionFile>,
    last_persisted_unix: HashMap<String, u64>,
}

pub struct IdentityStore {
    dir: PathBuf,
    lock: Mutex<IdentityInner>,
}

/// Computes the lowercase 64-character hex SHA-256 digest of a raw session token.
pub fn hash_session_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    to_hex(&digest)
}

/// Constant-time string equality check using SHA-256 digests and length comparison.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return false;
    }
    core_constant_time_eq(a.as_bytes(), b.as_bytes())
}

impl IdentityStore {
    pub fn open(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            lock: Mutex::new(IdentityInner::default()),
        }
    }

    fn ensure_users_loaded<'a>(
        &self,
        inner: &'a mut IdentityInner,
    ) -> Result<&'a mut UserFile, String> {
        if inner.users_cache.is_none() {
            let loaded = self.load_users()?;
            inner.users_cache = Some(loaded);
        }
        Ok(inner.users_cache.as_mut().unwrap())
    }

    fn ensure_sessions_loaded<'a>(
        &self,
        inner: &'a mut IdentityInner,
    ) -> Result<&'a mut SessionFile, String> {
        if inner.sessions_cache.is_none() {
            let loaded = self.load_sessions()?;
            for s in &loaded.sessions {
                inner.last_persisted_unix.insert(s.id.clone(), s.last_seen_unix);
            }
            inner.sessions_cache = Some(loaded);
        }
        Ok(inner.sessions_cache.as_mut().unwrap())
    }

    pub fn create_user(&self, name: &str, password: &str, role: Role) -> Result<(), String> {
        validate_name(name)?;
        validate_password_length(password)?;
        let hash = hash_password(password)?;
        let mut inner = self.lock.lock().map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_users_loaded(&mut inner)?;
        if file.users.iter().any(|u| u.name == name) {
            return Err("a user with that name already exists".to_string());
        }
        file.users.push(UserRecord {
            name: name.to_string(),
            role,
            password_hash: hash,
        });
        let snapshot = file.clone();
        self.save_users(&snapshot)
    }

    pub fn set_role(&self, name: &str, role: Role) -> Result<(), String> {
        let mut inner = self.lock.lock().map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_users_loaded(&mut inner)?;
        let user = file
            .users
            .iter_mut()
            .find(|u| u.name == name)
            .ok_or_else(|| "user not found".to_string())?;
        user.role = role;
        let snapshot = file.clone();
        self.save_users(&snapshot)
    }

    pub fn remove_user(&self, name: &str) -> Result<(), String> {
        let mut inner = self.lock.lock().map_err(|_| "identity lock poisoned".to_string())?;
        self.ensure_users_loaded(&mut inner)?;
        self.ensure_sessions_loaded(&mut inner)?;
        let IdentityInner {
            ref mut users_cache,
            ref mut sessions_cache,
            ref mut last_persisted_unix,
        } = *inner;
        let file = users_cache.as_mut().unwrap();
        let before = file.users.len();
        file.users.retain(|u| u.name != name);
        if file.users.len() == before {
            return Err("user not found".to_string());
        }
        if let Some(sessions) = sessions_cache {
            sessions.sessions.retain(|s| {
                if s.user == name {
                    last_persisted_unix.remove(&s.id);
                    false
                } else {
                    true
                }
            });
            self.save_sessions(sessions)?;
        }
        self.save_users(file)
    }

    pub fn sign_in(&self, name: &str, password: &str, now_unix: u64) -> Result<String, String> {
        validate_password_length(password)?;
        let hash = {
            let mut inner = self.lock.lock().map_err(|_| "identity lock poisoned".to_string())?;
            let file = self.ensure_users_loaded(&mut inner)?;
            file.users
                .iter()
                .find(|u| u.name == name)
                .map(|u| u.password_hash.clone())
        };
        let Some(hash) = hash else {
            return Err("invalid credentials".to_string());
        };
        if !verify_password(password, &hash) {
            return Err("invalid credentials".to_string());
        }
        let raw_id = new_session_id();
        let id_hash = hash_session_token(&raw_id);
        let mut inner = self.lock.lock().map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_users_loaded(&mut inner)?;
        if !file.users.iter().any(|u| u.name == name) {
            return Err("invalid credentials".to_string());
        }
        self.ensure_sessions_loaded(&mut inner)?;
        inner.last_persisted_unix.insert(id_hash.clone(), now_unix);
        let sessions = inner.sessions_cache.as_mut().unwrap();
        sessions.sessions.push(SessionRecord {
            id: id_hash,
            user: name.to_string(),
            created_unix: now_unix,
            last_seen_unix: now_unix,
        });
        self.save_sessions(sessions)?;
        Ok(raw_id)
    }

    pub fn validate_session(&self, raw_id: &str, now_unix: u64) -> Result<Option<UserPrincipal>, String> {
        if raw_id.is_empty() {
            return Ok(None);
        }
        let id_hash = hash_session_token(raw_id);
        let mut inner = self.lock.lock().map_err(|_| "identity lock poisoned".to_string())?;
        self.ensure_users_loaded(&mut inner)?;
        self.ensure_sessions_loaded(&mut inner)?;

        let last_persisted = inner.last_persisted_unix.get(&id_hash).copied().unwrap_or(0);
        let sessions = inner.sessions_cache.as_mut().unwrap();
        let Some(idx) = sessions.sessions.iter().position(|s| constant_time_eq(&s.id, &id_hash)) else {
            return Ok(None);
        };
        let session = &sessions.sessions[idx];
        let idle = now_unix.saturating_sub(session.last_seen_unix);
        let age = now_unix.saturating_sub(session.created_unix);
        if idle >= IDLE_SECS || age > ABSOLUTE_SECS {
            let removed = sessions.sessions.remove(idx);
            let snapshot = sessions.clone();
            inner.last_persisted_unix.remove(&removed.id);
            self.save_sessions(&snapshot)?;
            return Ok(None);
        }
        sessions.sessions[idx].last_seen_unix = now_unix;
        let user_name = sessions.sessions[idx].user.clone();
        let snapshot_if_flush = if now_unix.saturating_sub(last_persisted) >= SESSION_PERSIST_DEBOUNCE_SECS {
            Some(sessions.clone())
        } else {
            None
        };
        if let Some(ref snapshot) = snapshot_if_flush {
            self.save_sessions(snapshot)?;
            inner.last_persisted_unix.insert(id_hash, now_unix);
        }

        let users = inner.users_cache.as_ref().unwrap();
        let Some(user) = users.users.iter().find(|u| u.name == user_name) else {
            return Ok(None);
        };
        Ok(Some(UserPrincipal {
            name: user.name.clone(),
            role: user.role,
        }))
    }

    #[cfg(test)]
    fn set_activity(&self, raw_id: &str, created_unix: u64, last_seen_unix: u64) {
        let id_hash = hash_session_token(raw_id);
        let mut inner = self.lock.lock().unwrap();
        self.ensure_sessions_loaded(&mut inner).unwrap();
        let sessions = inner.sessions_cache.as_mut().unwrap();
        let session = sessions.sessions.iter_mut().find(|s| s.id == id_hash).unwrap();
        session.created_unix = created_unix;
        session.last_seen_unix = last_seen_unix;
        let snapshot = sessions.clone();
        inner.last_persisted_unix.insert(id_hash, last_seen_unix);
        self.save_sessions(&snapshot).unwrap();
    }

    pub fn sign_out(&self, raw_id: &str) -> Result<(), String> {
        let id_hash = hash_session_token(raw_id);
        let mut inner = self.lock.lock().map_err(|_| "identity lock poisoned".to_string())?;
        self.ensure_sessions_loaded(&mut inner)?;
        inner.last_persisted_unix.remove(&id_hash);
        let sessions = inner.sessions_cache.as_mut().unwrap();
        sessions.sessions.retain(|s| s.id != id_hash);
        self.save_sessions(sessions)
    }

    fn load_users(&self) -> Result<UserFile, String> {
        load_json(&self.dir.join("users.json"))
    }

    fn save_users(&self, file: &UserFile) -> Result<(), String> {
        save_json(&self.dir.join("users.json"), file)
    }

    fn load_sessions(&self) -> Result<SessionFile, String> {
        load_json(&self.dir.join("sessions.json"))
    }

    fn save_sessions(&self, file: &SessionFile) -> Result<(), String> {
        save_json(&self.dir.join("sessions.json"), file)
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > NAME_MAX_LEN || name.chars().any(|c| c.is_control()) {
        return Err("invalid user name".to_string());
    }
    Ok(())
}

fn validate_password_length(password: &str) -> Result<(), String> {
    if password.is_empty() || password.len() > PASSWORD_MAX_LEN {
        return Err("invalid password".to_string());
    }
    Ok(())
}

fn hash_password(password: &str) -> Result<String, String> {
    let salt = random_bytes(16).map_err(|e| e.to_string())?;
    hash_password_with_params(password, &salt, ARGON2_M_KIB, ARGON2_T, ARGON2_P, 32)
}

fn verify_password(password: &str, encoded: &str) -> bool {
    core_verify_password(password, encoded)
}

fn new_session_id() -> String {
    let bytes = random_bytes(16).unwrap_or_else(|_| vec![0u8; 16]);
    to_hex(&bytes)
}

fn load_json<T: FromJson + Default>(path: &Path) -> Result<T, String> {
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    webergency_stack_core::config::json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn save_json<T: ToJson>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let raw = webergency_stack_core::config::json::to_vec(value);
    let tmp = path.with_extension("json.tmp");
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(|e| format!("open {}: {e}", tmp.display()))?;
        file.write_all(&raw).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))
}

pub fn default_identity_dir() -> PathBuf {
    if let Ok(path) = std::env::var("AETHER_IDENTITY_DIR") {
        return PathBuf::from(path);
    }
    PathBuf::from("/etc/aether")
}

pub fn redact_secrets(value: &mut ConfigValue) {
    match value {
        ConfigValue::Object(map) => {
            map.retain(|key, _| !is_secret_key(key));
            for child in map.values_mut() {
                redact_secrets(child);
            }
        }
        ConfigValue::Array(items) => {
            for item in items {
                redact_secrets(item);
            }
        }
        _ => {}
    }
}

fn is_secret_key(key: &str) -> bool {
    matches!(
        key,
        "token"
            | "password"
            | "secret"
            | "password_hash"
            | "api_token"
            | "apiToken"
            | "env"
            | "envVars"
            | "variables"
    )
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn store() -> IdentityStore {
        let dir = std::env::temp_dir().join(format!(
            "aether-identity-{}-{}",
            std::process::id(),
            new_session_id()
        ));
        IdentityStore::open(dir)
    }

    #[test]
    fn correct_password_creates_session_wrong_does_not() {
        let store = store();
        store.create_user("ada", "correct-horse", Role::Edit).unwrap();
        let now = 1_700_000_000;
        let id = store.sign_in("ada", "correct-horse", now).unwrap();
        let principal = store.validate_session(&id, now).unwrap().unwrap();
        assert_eq!(principal.name, "ada");
        assert!(store.sign_in("ada", "wrong-horse", now).is_err());
        assert!(store.sign_in("missing", "correct-horse", now).is_err());

        // Verify sessions.json stores only the 64-char SHA-256 hex digest, never the raw token
        let raw_disk = fs::read_to_string(store.dir.join("sessions.json")).unwrap();
        assert!(!raw_disk.contains(&id), "Raw session token must never appear in sessions.json");
        assert!(raw_disk.contains(&hash_session_token(&id)), "SHA-256 digest of session token must be stored");
    }

    #[test]
    fn session_validation_debounces_disk_writes_under_60_seconds() {
        let store = store();
        store.create_user("ada", "correct-horse", Role::Edit).unwrap();
        let t0 = 1_700_000_000;
        let id = store.sign_in("ada", "correct-horse", t0).unwrap();

        let disk_t0 = fs::read_to_string(store.dir.join("sessions.json")).unwrap();
        assert!(disk_t0.contains(&format!("\"last_seen_unix\":{}", t0)));

        // Validate at t0 + 10s -> in-memory updates, but disk file is NOT rewritten yet
        let p1 = store.validate_session(&id, t0 + 10).unwrap().unwrap();
        assert_eq!(p1.name, "ada");
        let disk_t10 = fs::read_to_string(store.dir.join("sessions.json")).unwrap();
        assert_eq!(disk_t0, disk_t10, "sessions.json should not be rewritten before 60s debounce");

        // Validate at t0 + 61s -> disk file IS updated
        let p2 = store.validate_session(&id, t0 + 61).unwrap().unwrap();
        assert_eq!(p2.name, "ada");
        let disk_t61 = fs::read_to_string(store.dir.join("sessions.json")).unwrap();
        assert!(disk_t61.contains(&format!("\"last_seen_unix\":{}", t0 + 61)));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("secret-token-123", "secret-token-123"));
        assert!(!constant_time_eq("secret-token-123", "secret-token-124"));
        assert!(!constant_time_eq("secret-token-123", "short"));
        assert!(!constant_time_eq("", ""));
    }

    #[test]
    fn readonly_cannot_see_secrets_or_change_users_edit_can() {
        let readonly = UserPrincipal {
            name: "look".into(),
            role: Role::Readonly,
        };
        let edit = UserPrincipal {
            name: "change".into(),
            role: Role::Edit,
        };
        assert!(!readonly.may_see_secrets());
        assert!(!readonly.may_change_state());
        assert!(!readonly.may_manage_users());
        assert!(edit.may_see_secrets());
        assert!(edit.may_change_state());
        assert!(edit.may_manage_users());
    }

    #[test]
    fn expired_sessions_are_invalid() {
        let store = store();
        store.create_user("ada", "correct-horse", Role::Edit).unwrap();
        let created = 1_700_000_000;
        let idle = store.sign_in("ada", "correct-horse", created).unwrap();
        assert!(store.validate_session(&idle, created + IDLE_SECS).unwrap().is_none());

        let within = store.sign_in("ada", "correct-horse", created).unwrap();
        let at_limit = created + ABSOLUTE_SECS;
        store.set_activity(&within, created, at_limit);
        assert!(store.validate_session(&within, at_limit).unwrap().is_some());

        let older = store.sign_in("ada", "correct-horse", created).unwrap();
        let past = created + ABSOLUTE_SECS + 1;
        store.set_activity(&older, created, past);
        assert!(store.validate_session(&older, past).unwrap().is_none());
    }

    #[test]
    fn sign_out_invalidates_session() {
        let store = store();
        store.create_user("ada", "correct-horse", Role::Readonly).unwrap();
        let now = 1_700_000_000;
        let id = store.sign_in("ada", "correct-horse", now).unwrap();
        store.sign_out(&id).unwrap();
        assert!(store.validate_session(&id, now).unwrap().is_none());
    }

    #[test]
    fn two_users_cannot_share_one_name() {
        let store = store();
        store.create_user("ada", "correct-horse", Role::Edit).unwrap();
        assert!(store.create_user("ada", "other-secret", Role::Readonly).is_err());
    }

    #[test]
    fn password_over_length_cap_is_refused_without_hashing() {
        let store = store();
        let huge = "a".repeat(PASSWORD_MAX_LEN + 1);
        let started = Instant::now();
        let err = store.create_user("ada", &huge, Role::Edit).unwrap_err();
        assert!(started.elapsed().as_millis() < 50, "over-long password must not hash");
        assert!(err.contains("password"));
        assert!(store.sign_in("ada", &huge, 1).is_err());
    }

    #[test]
    fn hash_uses_argon2id_owasp_params() {
        let hash = hash_password("correct-horse").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(hash.contains("m=19456,t=2,p=1"));
    }
}
