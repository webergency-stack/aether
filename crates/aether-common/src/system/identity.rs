use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static IDENTITY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
pub use webergency_stack_core::security::auth::{
    ALL_TENANTS_ID, ApiKeyRecord, Capability, DEFAULT_TENANT_ID, ScopedPrincipal,
};
use webergency_stack_core::security::crypto::{
    Sha256,
    argon2::{hash_password_with_params, verify_password as core_verify_password},
    constant_time_eq as core_constant_time_eq, random_bytes, to_hex,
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
    MetricsViewer,
    PodOperator,
    PodDeployer,
    PodDeleter,
    UserManager,
    TenantAdmin,
    SuperReader,
    SuperAdmin,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Readonly => "readonly",
            Role::Edit => "edit",
            Role::MetricsViewer => "metrics_viewer",
            Role::PodOperator => "pod_operator",
            Role::PodDeployer => "pod_deployer",
            Role::PodDeleter => "pod_deleter",
            Role::UserManager => "user_manager",
            Role::TenantAdmin => "tenant_admin",
            Role::SuperReader => "super_reader",
            Role::SuperAdmin => "super_admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "readonly" | "viewer" | "reader" => Some(Role::Readonly),
            "edit" => Some(Role::Edit),
            "metrics_viewer" | "metrics" | "metrics_only" | "metrics_reader" => {
                Some(Role::MetricsViewer)
            }
            "pod_operator" | "pod_updater" | "operator" => Some(Role::PodOperator),
            "pod_deployer" | "deployer" => Some(Role::PodDeployer),
            "pod_deleter" | "deleter" => Some(Role::PodDeleter),
            "user_manager" | "user_admin" => Some(Role::UserManager),
            "tenant_admin" | "tenantadmin" => Some(Role::TenantAdmin),
            "super_reader" | "super_read" | "global_viewer" | "global_readonly" => {
                Some(Role::SuperReader)
            }
            "super_admin" | "superadmin" | "admin" | "root" => Some(Role::SuperAdmin),
            _ => None,
        }
    }

    pub fn default_capabilities(&self) -> Vec<Capability> {
        ScopedPrincipal::new("_", self.as_str(), DEFAULT_TENANT_ID, Vec::new(), false).capabilities
    }
}

impl ToJson for Role {
    fn to_json(&self) -> ConfigValue {
        ConfigValue::String(self.as_str().to_string())
    }
}

impl FromJson for Role {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        match val.as_str().and_then(Role::parse) {
            Some(r) => Ok(r),
            None => Err(format!("Unknown role: {:?}", val.as_str()).into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPrincipal {
    pub name: String,
    pub role: Role,
    pub tenant_id: String,
    pub permissions: Vec<Capability>,
    pub is_api_key: bool,
}

impl UserPrincipal {
    pub fn new_simple(name: impl Into<String>, role: Role) -> Self {
        let tenant_id = match role {
            Role::SuperReader | Role::SuperAdmin => ALL_TENANTS_ID.to_string(),
            _ => DEFAULT_TENANT_ID.to_string(),
        };
        Self {
            name: name.into(),
            role,
            tenant_id,
            permissions: Vec::new(),
            is_api_key: false,
        }
    }

    pub fn to_scoped(&self) -> ScopedPrincipal {
        ScopedPrincipal::new(
            &self.name,
            self.role.as_str(),
            &self.tenant_id,
            self.permissions.clone(),
            self.is_api_key,
        )
    }

    pub fn is_global_scope(&self) -> bool {
        self.to_scoped().is_global_scope()
    }

    pub fn can_access_tenant(&self, target_tenant: &str) -> bool {
        self.to_scoped().can_access_tenant(target_tenant)
    }

    pub fn has_capability(&self, cap: Capability) -> bool {
        self.to_scoped().has_capability(cap)
    }

    pub fn has_capability_for_tenant(&self, cap: Capability, target_tenant: &str) -> bool {
        self.to_scoped()
            .has_capability_for_tenant(cap, target_tenant)
    }

    pub fn may_read_metrics(&self) -> bool {
        self.has_capability(Capability::MetricsRead)
    }

    pub fn may_read_state(&self) -> bool {
        self.has_capability(Capability::StateRead)
    }

    pub fn may_see_secrets(&self) -> bool {
        self.has_capability(Capability::SecretsRead)
    }

    pub fn may_see_logs(&self) -> bool {
        self.has_capability(Capability::LogsRead)
    }

    pub fn may_create_pod(&self) -> bool {
        self.has_capability(Capability::PodCreate)
    }

    pub fn may_update_pod(&self) -> bool {
        self.has_capability(Capability::PodUpdate)
    }

    pub fn may_delete_pod(&self) -> bool {
        self.has_capability(Capability::PodDelete)
    }

    pub fn may_manage_backups(&self) -> bool {
        self.has_capability(Capability::BackupManage)
    }

    pub fn may_change_state(&self) -> bool {
        self.may_create_pod()
            || self.may_update_pod()
            || self.may_delete_pod()
            || self.may_manage_backups()
            || self.may_manage_users()
    }

    pub fn may_manage_users(&self) -> bool {
        self.has_capability(Capability::UserManage)
    }

    pub fn can_manage_identity(
        &self,
        target_tenant: &str,
        target_role: &str,
        target_caps: &[Capability],
    ) -> bool {
        self.to_scoped()
            .can_manage_identity(target_tenant, target_role, target_caps)
    }
}

#[derive(Debug, Clone)]
struct UserRecord {
    name: String,
    role: Role,
    tenant_id: String,
    permissions: Vec<Capability>,
    password_hash: String,
}

impl ToJson for UserRecord {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "name": self.name,
            "role": self.role,
            "tenant_id": self.tenant_id,
            "permissions": self.permissions,
            "password_hash": self.password_hash
        })
    }
}

impl FromJson for UserRecord {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let role: Role = val.get_as("role")?;
        let default_tenant = match role {
            Role::SuperReader | Role::SuperAdmin => ALL_TENANTS_ID.to_string(),
            _ => DEFAULT_TENANT_ID.to_string(),
        };
        Ok(Self {
            name: val.get_as("name")?,
            role,
            tenant_id: val.get_as_or("tenant_id", default_tenant),
            permissions: val.get_as_or("permissions", Vec::new()),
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
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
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
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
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
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            sessions: val.get_as_or("sessions", Vec::new()),
        })
    }
}

#[derive(Debug, Clone, Default)]
struct ApiKeyFile {
    api_keys: Vec<ApiKeyRecord>,
}

impl ToJson for ApiKeyFile {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "api_keys": self.api_keys
        })
    }
}

impl FromJson for ApiKeyFile {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        Ok(Self {
            api_keys: val.get_as_or("api_keys", Vec::new()),
        })
    }
}

#[derive(Debug, Default)]
struct IdentityInner {
    users_cache: Option<UserFile>,
    sessions_cache: Option<SessionFile>,
    api_keys_cache: Option<ApiKeyFile>,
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
                inner
                    .last_persisted_unix
                    .insert(s.id.clone(), s.last_seen_unix);
            }
            inner.sessions_cache = Some(loaded);
        }
        Ok(inner.sessions_cache.as_mut().unwrap())
    }

    fn ensure_api_keys_loaded<'a>(
        &self,
        inner: &'a mut IdentityInner,
    ) -> Result<&'a mut ApiKeyFile, String> {
        if inner.api_keys_cache.is_none() {
            let loaded = self.load_api_keys()?;
            inner.api_keys_cache = Some(loaded);
        }
        Ok(inner.api_keys_cache.as_mut().unwrap())
    }

    pub fn create_user(&self, name: &str, password: &str, role: Role) -> Result<(), String> {
        let default_tenant = match role {
            Role::SuperReader | Role::SuperAdmin => ALL_TENANTS_ID,
            _ => DEFAULT_TENANT_ID,
        };
        self.create_user_scoped(name, password, role, default_tenant, Vec::new())
    }

    pub fn create_user_scoped(
        &self,
        name: &str,
        password: &str,
        role: Role,
        tenant_id: &str,
        permissions: Vec<Capability>,
    ) -> Result<(), String> {
        validate_name(name)?;
        validate_password_length(password)?;
        let clean_tenant = if tenant_id.trim().is_empty() {
            match role {
                Role::SuperReader | Role::SuperAdmin => ALL_TENANTS_ID.to_string(),
                _ => DEFAULT_TENANT_ID.to_string(),
            }
        } else {
            tenant_id.trim().to_string()
        };
        let hash = hash_password(password)?;
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_users_loaded(&mut inner)?;
        if file.users.iter().any(|u| u.name == name) {
            return Err("a user with that name already exists".to_string());
        }
        file.users.push(UserRecord {
            name: name.to_string(),
            role,
            tenant_id: clean_tenant,
            permissions,
            password_hash: hash,
        });
        let snapshot = file.clone();
        self.save_users(&snapshot)
    }

    pub fn list_users(&self, tenant_filter: Option<&str>) -> Result<Vec<UserPrincipal>, String> {
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_users_loaded(&mut inner)?;
        let mut out = Vec::new();
        for u in &file.users {
            if let Some(tf) = tenant_filter
                && tf != ALL_TENANTS_ID
                && u.tenant_id != tf
            {
                continue;
            }
            out.push(UserPrincipal {
                name: u.name.clone(),
                role: u.role,
                tenant_id: u.tenant_id.clone(),
                permissions: u.permissions.clone(),
                is_api_key: false,
            });
        }
        Ok(out)
    }

    pub fn get_user(&self, name: &str) -> Result<Option<UserPrincipal>, String> {
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_users_loaded(&mut inner)?;
        Ok(file
            .users
            .iter()
            .find(|u| u.name == name)
            .map(|u| UserPrincipal {
                name: u.name.clone(),
                role: u.role,
                tenant_id: u.tenant_id.clone(),
                permissions: u.permissions.clone(),
                is_api_key: false,
            }))
    }

    pub fn set_role(&self, name: &str, role: Role) -> Result<(), String> {
        self.set_user_access(name, role, None, None)
    }

    pub fn set_user_access(
        &self,
        name: &str,
        role: Role,
        tenant_id: Option<String>,
        permissions: Option<Vec<Capability>>,
    ) -> Result<(), String> {
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_users_loaded(&mut inner)?;
        let user = file
            .users
            .iter_mut()
            .find(|u| u.name == name)
            .ok_or_else(|| "user not found".to_string())?;
        user.role = role;
        if let Some(t) = tenant_id {
            user.tenant_id = t;
        }
        if let Some(p) = permissions {
            user.permissions = p;
        }
        let snapshot = file.clone();
        self.save_users(&snapshot)
    }

    pub fn remove_user(&self, name: &str) -> Result<(), String> {
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        self.ensure_users_loaded(&mut inner)?;
        self.ensure_sessions_loaded(&mut inner)?;
        let IdentityInner {
            ref mut users_cache,
            ref mut sessions_cache,
            ref mut last_persisted_unix,
            ..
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

    #[allow(clippy::too_many_arguments)]
    pub fn create_api_key(
        &self,
        name: &str,
        tenant_id: &str,
        role: Role,
        permissions: Vec<Capability>,
        created_by: &str,
        now_unix: u64,
        expires_at_unix: Option<u64>,
    ) -> Result<(String, ApiKeyRecord), String> {
        validate_name(name)?;
        let (raw_key, record) = ApiKeyRecord::generate(
            name,
            tenant_id,
            role.as_str(),
            permissions,
            created_by,
            now_unix,
            expires_at_unix,
        )
        .map_err(|e| e.to_string())?;

        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_api_keys_loaded(&mut inner)?;
        file.api_keys.push(record.clone());
        let snapshot = file.clone();
        self.save_api_keys(&snapshot)?;
        Ok((raw_key, record))
    }

    pub fn list_api_keys(&self, tenant_filter: Option<&str>) -> Result<Vec<ApiKeyRecord>, String> {
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_api_keys_loaded(&mut inner)?;
        let mut out = Vec::new();
        for k in &file.api_keys {
            if let Some(tf) = tenant_filter
                && tf != ALL_TENANTS_ID
                && k.tenant_id != tf
            {
                continue;
            }
            out.push(k.clone());
        }
        Ok(out)
    }

    pub fn revoke_api_key(
        &self,
        id_or_name: &str,
        allowed_tenant: Option<&str>,
    ) -> Result<(), String> {
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_api_keys_loaded(&mut inner)?;
        let before = file.api_keys.len();
        file.api_keys.retain(|k| {
            let matches_id_or_name = k.id == id_or_name || k.name == id_or_name;
            if !matches_id_or_name {
                return true;
            }
            if let Some(tenant) = allowed_tenant
                && tenant != ALL_TENANTS_ID
                && k.tenant_id != tenant
            {
                return true;
            }
            false
        });
        if file.api_keys.len() == before {
            return Err("api key not found".to_string());
        }
        let snapshot = file.clone();
        self.save_api_keys(&snapshot)
    }

    pub fn validate_api_key(
        &self,
        raw_key: &str,
        now_unix: u64,
    ) -> Result<Option<UserPrincipal>, String> {
        if raw_key.is_empty() {
            return Ok(None);
        }
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        let file = self.ensure_api_keys_loaded(&mut inner)?;
        for rec in &file.api_keys {
            if rec.matches_raw_key(raw_key, now_unix) {
                let role = Role::parse(&rec.role).unwrap_or(Role::Readonly);
                return Ok(Some(UserPrincipal {
                    name: rec.name.clone(),
                    role,
                    tenant_id: rec.tenant_id.clone(),
                    permissions: rec.capabilities.clone(),
                    is_api_key: true,
                }));
            }
        }
        Ok(None)
    }

    pub fn sign_in(&self, name: &str, password: &str, now_unix: u64) -> Result<String, String> {
        validate_password_length(password)?;
        let hash = {
            let mut inner = self
                .lock
                .lock()
                .map_err(|_| "identity lock poisoned".to_string())?;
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
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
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

    pub fn validate_session(
        &self,
        raw_id: &str,
        now_unix: u64,
    ) -> Result<Option<UserPrincipal>, String> {
        if raw_id.is_empty() {
            return Ok(None);
        }
        if raw_id.starts_with("wbg_ak_") {
            return self.validate_api_key(raw_id, now_unix);
        }
        let id_hash = hash_session_token(raw_id);
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
        self.ensure_users_loaded(&mut inner)?;
        self.ensure_sessions_loaded(&mut inner)?;

        let last_persisted = inner
            .last_persisted_unix
            .get(&id_hash)
            .copied()
            .unwrap_or(0);
        let sessions = inner.sessions_cache.as_mut().unwrap();
        let Some(idx) = sessions
            .sessions
            .iter()
            .position(|s| constant_time_eq(&s.id, &id_hash))
        else {
            drop(inner);
            return self.validate_api_key(raw_id, now_unix);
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
        let snapshot_if_flush =
            if now_unix.saturating_sub(last_persisted) >= SESSION_PERSIST_DEBOUNCE_SECS {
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
            tenant_id: user.tenant_id.clone(),
            permissions: user.permissions.clone(),
            is_api_key: false,
        }))
    }

    #[cfg(test)]
    fn set_activity(&self, raw_id: &str, created_unix: u64, last_seen_unix: u64) {
        let id_hash = hash_session_token(raw_id);
        let mut inner = self.lock.lock().unwrap();
        self.ensure_sessions_loaded(&mut inner).unwrap();
        let sessions = inner.sessions_cache.as_mut().unwrap();
        let session = sessions
            .sessions
            .iter_mut()
            .find(|s| s.id == id_hash)
            .unwrap();
        session.created_unix = created_unix;
        session.last_seen_unix = last_seen_unix;
        let snapshot = sessions.clone();
        inner.last_persisted_unix.insert(id_hash, last_seen_unix);
        self.save_sessions(&snapshot).unwrap();
    }

    pub fn sign_out(&self, raw_id: &str) -> Result<(), String> {
        let id_hash = hash_session_token(raw_id);
        let mut inner = self
            .lock
            .lock()
            .map_err(|_| "identity lock poisoned".to_string())?;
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

    fn load_api_keys(&self) -> Result<ApiKeyFile, String> {
        load_json(&self.dir.join("apikeys.json"))
    }

    fn save_api_keys(&self, file: &ApiKeyFile) -> Result<(), String> {
        save_json(&self.dir.join("apikeys.json"), file)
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
        .map_err(|e| e.to_string())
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
    webergency_stack_core::codec::json::from_str(&raw)
        .map_err(|e| format!("parse {}: {e}", path.display()))
}

fn save_json<T: ToJson>(path: &Path, value: &T) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    let raw = webergency_stack_core::codec::json::to_vec(value);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("identity.json");
    let seq = IDENTITY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        }
        file.write_all(&raw)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

pub fn default_identity_dir() -> PathBuf {
    if let Ok(path) = std::env::var("AETHER_IDENTITY_DIR") {
        return PathBuf::from(path);
    }
    if let Ok(cfg) = std::env::var("AETHER_CONFIG")
        && let Some(parent) = Path::new(&cfg).parent()
    {
        return parent.to_path_buf();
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
        store
            .create_user("ada", "correct-horse", Role::Edit)
            .unwrap();
        let now = 1_700_000_000;
        let id = store.sign_in("ada", "correct-horse", now).unwrap();
        let principal = store.validate_session(&id, now).unwrap().unwrap();
        assert_eq!(principal.name, "ada");
        assert!(store.sign_in("ada", "wrong-horse", now).is_err());
        assert!(store.sign_in("missing", "correct-horse", now).is_err());

        // Verify sessions.json stores only the 64-char SHA-256 hex digest, never the raw token
        let raw_disk = fs::read_to_string(store.dir.join("sessions.json")).unwrap();
        assert!(
            !raw_disk.contains(&id),
            "Raw session token must never appear in sessions.json"
        );
        assert!(
            raw_disk.contains(&hash_session_token(&id)),
            "SHA-256 digest of session token must be stored"
        );
    }

    #[test]
    fn session_validation_debounces_disk_writes_under_60_seconds() {
        let store = store();
        store
            .create_user("ada", "correct-horse", Role::Edit)
            .unwrap();
        let t0 = 1_700_000_000;
        let id = store.sign_in("ada", "correct-horse", t0).unwrap();

        let disk_t0 = fs::read_to_string(store.dir.join("sessions.json")).unwrap();
        assert!(disk_t0.contains(&format!("\"last_seen_unix\":{}", t0)));

        // Validate at t0 + 10s -> in-memory updates, but disk file is NOT rewritten yet
        let p1 = store.validate_session(&id, t0 + 10).unwrap().unwrap();
        assert_eq!(p1.name, "ada");
        let disk_t10 = fs::read_to_string(store.dir.join("sessions.json")).unwrap();
        assert_eq!(
            disk_t0, disk_t10,
            "sessions.json should not be rewritten before 60s debounce"
        );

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
        let readonly = UserPrincipal::new_simple("look", Role::Readonly);
        let edit = UserPrincipal::new_simple("change", Role::Edit);
        assert!(!readonly.may_see_secrets());
        assert!(!readonly.may_change_state());
        assert!(!readonly.may_manage_users());
        assert!(edit.may_see_secrets());
        assert!(edit.may_change_state());
        assert!(edit.may_manage_users());
    }

    #[test]
    fn scoped_api_keys_and_super_user_roles_work() {
        let store = store();
        let now = 1_700_000_000;
        let (raw_metrics_key, _) = store
            .create_api_key(
                "prom-key",
                "tenant-a",
                Role::MetricsViewer,
                vec![],
                "admin",
                now,
                None,
            )
            .unwrap();
        let p = store
            .validate_session(&raw_metrics_key, now)
            .unwrap()
            .unwrap();
        assert_eq!(p.tenant_id, "tenant-a");
        assert!(p.may_read_metrics());
        assert!(!p.may_read_state());
        assert!(!p.may_update_pod());
        assert!(!p.can_access_tenant("tenant-b"));

        let (raw_pod_key, _) = store
            .create_api_key(
                "pod-updater",
                "tenant-a",
                Role::PodOperator,
                vec![],
                "admin",
                now,
                None,
            )
            .unwrap();
        let p_pod = store.validate_session(&raw_pod_key, now).unwrap().unwrap();
        assert!(p_pod.may_update_pod());
        assert!(!p_pod.may_delete_pod());
        assert!(p_pod.has_capability_for_tenant(Capability::PodUpdate, "tenant-a"));
        assert!(!p_pod.has_capability_for_tenant(Capability::PodUpdate, "tenant-b"));

        store
            .create_user_scoped("auditor", "correct-horse", Role::SuperReader, "*", vec![])
            .unwrap();
        let sess = store.sign_in("auditor", "correct-horse", now).unwrap();
        let p_super_read = store.validate_session(&sess, now).unwrap().unwrap();
        assert!(p_super_read.is_global_scope());
        assert!(p_super_read.can_access_tenant("tenant-a"));
        assert!(p_super_read.can_access_tenant("tenant-b"));
        assert!(p_super_read.may_read_state());
        assert!(!p_super_read.may_update_pod());
    }

    #[test]
    fn expired_sessions_are_invalid() {
        let store = store();
        store
            .create_user("ada", "correct-horse", Role::Edit)
            .unwrap();
        let created = 1_700_000_000;
        let idle = store.sign_in("ada", "correct-horse", created).unwrap();
        assert!(
            store
                .validate_session(&idle, created + IDLE_SECS)
                .unwrap()
                .is_none()
        );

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
        store
            .create_user("ada", "correct-horse", Role::Readonly)
            .unwrap();
        let now = 1_700_000_000;
        let id = store.sign_in("ada", "correct-horse", now).unwrap();
        store.sign_out(&id).unwrap();
        assert!(store.validate_session(&id, now).unwrap().is_none());
    }

    #[test]
    fn two_users_cannot_share_one_name() {
        let store = store();
        store
            .create_user("ada", "correct-horse", Role::Edit)
            .unwrap();
        assert!(
            store
                .create_user("ada", "other-secret", Role::Readonly)
                .is_err()
        );
    }

    #[test]
    fn password_over_length_cap_is_refused_without_hashing() {
        let store = store();
        let huge = "a".repeat(PASSWORD_MAX_LEN + 1);
        let started = Instant::now();
        let err = store.create_user("ada", &huge, Role::Edit).unwrap_err();
        assert!(
            started.elapsed().as_millis() < 50,
            "over-long password must not hash"
        );
        assert!(err.contains("password"));
        assert!(store.sign_in("ada", &huge, 1).is_err());
    }

    #[test]
    fn hash_uses_argon2id_owasp_params() {
        let hash = hash_password("correct-horse").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(hash.contains("m=19456,t=2,p=1"));
    }

    #[cfg(unix)]
    #[test]
    fn save_json_uses_0600_and_leaves_no_temp_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "aether-identity-save-{}-{}",
            std::process::id(),
            new_session_id()
        ));
        let path = dir.join("users.json");
        save_json(&path, &UserFile::default()).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["users.json".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
