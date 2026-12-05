use std::cmp::Ordering;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use webergency_stack_core::codec::ConfigValue;
use webergency_stack_core::net::http::HttpClient;
use webergency_stack_core::net::tls::TlsClientConfig;
use webergency_stack_core::security::crypto::base64::decode as decode_base64;
use webergency_stack_core::security::crypto::sha1::Sha1;
use webergency_stack_core::security::crypto::sha512::Sha512;
use webergency_stack_core::security::crypto::x509::RootCertStore;
use webergency_stack_core::security::crypto::{Sha256, constant_time_eq, from_hex};
use webergency_stack_core::storage::archive::{
    ArchiveExtractOptions, safe_extract_tar_gz_file_with_options,
};

use crate::system::{NpmConfig, NpmRegistryConfig};

const PACKUMENT_MAX_BYTES: usize = 64 * 1024 * 1024;
const TARBALL_MAX_BYTES: usize = 512 * 1024 * 1024;
const DEFAULT_PUBLIC_REGISTRY: &str = "https://registry.npmjs.org";

static NPM_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmPackageSpec {
    pub scope: Option<String>,
    pub name: String,
    pub package_name: String,
    pub version_req: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NpmFetchOptions {
    pub allow_missing_integrity: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedNpmPackage {
    pub name: String,
    pub version: String,
    pub tarball_url: String,
    pub integrity: Option<String>,
    pub shasum: Option<String>,
    pub extracted_files: Vec<PathBuf>,
}

fn validate_npm_segment(label: &str, seg: &str) -> Result<(), String> {
    if seg.is_empty() {
        return Err(format!("npm {} cannot be empty", label));
    }
    if seg.len() > 214 {
        return Err(format!("npm {} exceeds 214 characters", label));
    }
    if seg == "." || seg == ".." || seg.contains("..") {
        return Err(format!(
            "Invalid npm {} '{}': path traversal segment '..' is forbidden",
            label, seg
        ));
    }
    if seg.starts_with('.') || seg.starts_with('_') {
        return Err(format!(
            "Invalid npm {} '{}': cannot start with '.' or '_'",
            label, seg
        ));
    }
    for b in seg.bytes() {
        let valid = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if !valid {
            return Err(format!(
                "Invalid character in npm {} '{}': only URL-safe npm identifier characters are allowed",
                label, seg
            ));
        }
    }
    Ok(())
}

/// Strictly parses `[ @scope/ ]name[ @version_or_range_or_tag ]` and rejects any path/URL injection.
pub fn parse_npm_package_spec(spec: &str) -> Result<NpmPackageSpec, String> {
    if spec.is_empty() {
        return Err("npm package spec cannot be empty".to_string());
    }
    if spec.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("npm package spec contains forbidden control characters".to_string());
    }

    let (scope, name, version_req) = if let Some(rest_after_at) = spec.strip_prefix('@') {
        let slash_rel = rest_after_at
            .find('/')
            .ok_or_else(|| format!("Scoped npm package spec '{}' is missing '/'", spec))?;
        let bare_scope = &rest_after_at[..slash_rel];
        validate_npm_segment("scope", bare_scope)?;

        let after_slash = &rest_after_at[slash_rel + 1..];
        let (pkg_name, ver_req) = match after_slash.find('@') {
            Some(at_idx) => {
                let n = &after_slash[..at_idx];
                let v = after_slash[at_idx + 1..].trim();
                if v.is_empty() {
                    return Err(format!(
                        "npm package spec '{}' has an empty version after '@'",
                        spec
                    ));
                }
                (n, v.to_string())
            }
            None => (after_slash, "latest".to_string()),
        };
        validate_npm_segment("package name", pkg_name)?;
        (
            Some(format!("@{}", bare_scope)),
            pkg_name.to_string(),
            ver_req,
        )
    } else {
        let (pkg_name, ver_req) = match spec.find('@') {
            Some(at_idx) => {
                let n = &spec[..at_idx];
                let v = spec[at_idx + 1..].trim();
                if v.is_empty() {
                    return Err(format!(
                        "npm package spec '{}' has an empty version after '@'",
                        spec
                    ));
                }
                (n, v.to_string())
            }
            None => (spec, "latest".to_string()),
        };
        validate_npm_segment("package name", pkg_name)?;
        (None, pkg_name.to_string(), ver_req)
    };

    let package_name = match &scope {
        Some(sc) => format!("{}/{}", sc, name),
        None => name.clone(),
    };
    if package_name.len() > 214 {
        return Err(format!(
            "npm package name '{}' exceeds maximum 214 character limit",
            package_name
        ));
    }

    Ok(NpmPackageSpec {
        scope,
        name,
        package_name,
        version_req,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReleaseId {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreReleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PreReleaseId>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let s = s
            .strip_prefix('v')
            .or_else(|| s.strip_prefix('V'))
            .unwrap_or(s);
        if s.is_empty() {
            return None;
        }
        // Strip optional +build metadata
        let without_build = s.split('+').next()?;
        let (core_part, pre_part) = match without_build.find('-') {
            Some(idx) => (&without_build[..idx], Some(&without_build[idx + 1..])),
            None => (without_build, None),
        };

        let mut nums = core_part.split('.');
        let major: u64 = nums.next()?.parse().ok()?;
        let minor: u64 = nums.next()?.parse().ok()?;
        let patch: u64 = nums.next()?.parse().ok()?;
        if nums.next().is_some() {
            return None;
        }

        let mut prerelease = Vec::new();
        if let Some(pre_str) = pre_part {
            if pre_str.is_empty() {
                return None;
            }
            for part in pre_str.split('.') {
                if part.is_empty() {
                    return None;
                }
                if part.bytes().all(|b| b.is_ascii_digit()) {
                    prerelease.push(PreReleaseId::Numeric(part.parse().ok()?));
                } else if part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    prerelease.push(PreReleaseId::AlphaNumeric(part.to_string()));
                } else {
                    return None;
                }
            }
        }

        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    fn tuple(&self) -> (u64, u64, u64) {
        (self.major, self.minor, self.patch)
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.tuple().cmp(&other.tuple()) {
            Ordering::Equal => match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            },
            ord => ord,
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
struct PartialVersion {
    major: Option<u64>,
    minor: Option<u64>,
    patch: Option<u64>,
    prerelease: Vec<PreReleaseId>,
}

impl PartialVersion {
    fn is_wildcard_part(s: &str) -> bool {
        matches!(s, "*" | "x" | "X")
    }

    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let s = s
            .strip_prefix('v')
            .or_else(|| s.strip_prefix('V'))
            .unwrap_or(s);
        if s.is_empty() || Self::is_wildcard_part(s) {
            return Some(Self {
                major: None,
                minor: None,
                patch: None,
                prerelease: Vec::new(),
            });
        }

        let without_build = s.split('+').next()?;
        let (core_part, pre_part) = match without_build.find('-') {
            Some(idx) => (&without_build[..idx], Some(&without_build[idx + 1..])),
            None => (without_build, None),
        };

        let parts: Vec<&str> = core_part.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return None;
        }

        let major = if Self::is_wildcard_part(parts[0]) {
            None
        } else {
            Some(parts[0].parse().ok()?)
        };

        let minor = if parts.len() < 2 || major.is_none() || Self::is_wildcard_part(parts[1]) {
            None
        } else {
            Some(parts[1].parse().ok()?)
        };

        let patch = if parts.len() < 3 || minor.is_none() || Self::is_wildcard_part(parts[2]) {
            None
        } else {
            Some(parts[2].parse().ok()?)
        };

        let mut prerelease = Vec::new();
        if let Some(pre_str) = pre_part {
            if patch.is_none() || pre_str.is_empty() {
                return None;
            }
            for item in pre_str.split('.') {
                if item.is_empty() {
                    return None;
                }
                if item.bytes().all(|b| b.is_ascii_digit()) {
                    prerelease.push(PreReleaseId::Numeric(item.parse().ok()?));
                } else if item.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    prerelease.push(PreReleaseId::AlphaNumeric(item.to_string()));
                } else {
                    return None;
                }
            }
        }

        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    fn to_zero_filled(&self) -> SemVer {
        SemVer {
            major: self.major.unwrap_or(0),
            minor: self.minor.unwrap_or(0),
            patch: self.patch.unwrap_or(0),
            prerelease: self.prerelease.clone(),
        }
    }
}

#[derive(Debug, Clone)]
enum Comparator {
    Any,
    Exact(SemVer),
    Gt(SemVer),
    Gte(SemVer),
    /// `Lt { bound, exclude_bound_prereleases }`: when `exclude_bound_prereleases` is true
    /// (for `<2.0.0`, i.e., `<2.0.0-0`), `2.0.0-alpha.1` is ALSO excluded per npm semver rules.
    Lt {
        bound: SemVer,
        exclude_bound_prereleases: bool,
    },
    Lte(SemVer),
}

impl Comparator {
    fn prerelease_tuple(&self) -> Option<(u64, u64, u64)> {
        match self {
            Self::Any => None,
            Self::Exact(v) | Self::Gt(v) | Self::Gte(v) | Self::Lte(v) => {
                v.is_prerelease().then_some(v.tuple())
            }
            Self::Lt { bound, .. } => bound.is_prerelease().then_some(bound.tuple()),
        }
    }

    fn matches(&self, v: &SemVer) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(target) => v == target,
            Self::Gt(bound) => v > bound,
            Self::Gte(bound) => v >= bound,
            Self::Lt {
                bound,
                exclude_bound_prereleases,
            } => {
                if *exclude_bound_prereleases && v.is_prerelease() && v.tuple() == bound.tuple() {
                    return false;
                }
                v < bound
            }
            Self::Lte(bound) => v <= bound,
        }
    }
}

fn zero_semver(major: u64, minor: u64, patch: u64) -> SemVer {
    SemVer {
        major,
        minor,
        patch,
        prerelease: Vec::new(),
    }
}

fn lt_zero(major: u64, minor: u64, patch: u64) -> Comparator {
    Comparator::Lt {
        bound: zero_semver(major, minor, patch),
        exclude_bound_prereleases: true,
    }
}

fn expand_single_comparator(token: &str) -> Result<Vec<Comparator>, String> {
    let t = token.trim();
    if t.is_empty() || matches!(t, "*" | "x" | "X") {
        return Ok(vec![Comparator::Any]);
    }

    if let Some(rest) = t.strip_prefix('^') {
        let pv = PartialVersion::parse(rest)
            .ok_or_else(|| format!("Invalid caret semver range '{}'", token))?;
        return Ok(match (pv.major, pv.minor, pv.patch) {
            (None, _, _) => vec![Comparator::Any],
            (Some(0), None, _) => vec![Comparator::Gte(zero_semver(0, 0, 0)), lt_zero(1, 0, 0)],
            (Some(m), None, _) => vec![Comparator::Gte(zero_semver(m, 0, 0)), lt_zero(m + 1, 0, 0)],
            (Some(0), Some(0), None) => {
                vec![Comparator::Gte(zero_semver(0, 0, 0)), lt_zero(0, 1, 0)]
            }
            (Some(0), Some(n), None) => {
                vec![Comparator::Gte(zero_semver(0, n, 0)), lt_zero(0, n + 1, 0)]
            }
            (Some(m), Some(n), None) => {
                vec![Comparator::Gte(zero_semver(m, n, 0)), lt_zero(m + 1, 0, 0)]
            }
            (Some(0), Some(0), Some(p)) => {
                vec![Comparator::Gte(pv.to_zero_filled()), lt_zero(0, 0, p + 1)]
            }
            (Some(0), Some(n), Some(_)) => {
                vec![Comparator::Gte(pv.to_zero_filled()), lt_zero(0, n + 1, 0)]
            }
            (Some(m), Some(_), Some(_)) => {
                vec![Comparator::Gte(pv.to_zero_filled()), lt_zero(m + 1, 0, 0)]
            }
        });
    }

    if let Some(rest) = t.strip_prefix('~') {
        let pv = PartialVersion::parse(rest)
            .ok_or_else(|| format!("Invalid tilde semver range '{}'", token))?;
        return Ok(match (pv.major, pv.minor, pv.patch) {
            (None, _, _) => vec![Comparator::Any],
            (Some(m), None, _) => vec![Comparator::Gte(zero_semver(m, 0, 0)), lt_zero(m + 1, 0, 0)],
            (Some(m), Some(n), None) => {
                vec![Comparator::Gte(zero_semver(m, n, 0)), lt_zero(m, n + 1, 0)]
            }
            (Some(m), Some(n), Some(_)) => {
                vec![Comparator::Gte(pv.to_zero_filled()), lt_zero(m, n + 1, 0)]
            }
        });
    }

    if let Some(rest) = t.strip_prefix(">=") {
        let pv = PartialVersion::parse(rest)
            .ok_or_else(|| format!("Invalid '>=' semver comparator '{}'", token))?;
        return Ok(match pv.major {
            None => vec![Comparator::Any],
            Some(_) => vec![Comparator::Gte(pv.to_zero_filled())],
        });
    }

    if let Some(rest) = t.strip_prefix("<=") {
        let pv = PartialVersion::parse(rest)
            .ok_or_else(|| format!("Invalid '<=' semver comparator '{}'", token))?;
        return Ok(match (pv.major, pv.minor, pv.patch) {
            (None, _, _) => vec![Comparator::Any],
            (Some(m), None, _) => vec![lt_zero(m + 1, 0, 0)],
            (Some(m), Some(n), None) => vec![lt_zero(m, n + 1, 0)],
            (Some(_), Some(_), Some(_)) => vec![Comparator::Lte(pv.to_zero_filled())],
        });
    }

    if let Some(rest) = t.strip_prefix('>') {
        let pv = PartialVersion::parse(rest)
            .ok_or_else(|| format!("Invalid '>' semver comparator '{}'", token))?;
        return Ok(match (pv.major, pv.minor, pv.patch) {
            (None, _, _) => vec![lt_zero(0, 0, 0)],
            (Some(m), None, _) => vec![Comparator::Gte(zero_semver(m + 1, 0, 0))],
            (Some(m), Some(n), None) => vec![Comparator::Gte(zero_semver(m, n + 1, 0))],
            (Some(_), Some(_), Some(_)) => vec![Comparator::Gt(pv.to_zero_filled())],
        });
    }

    if let Some(rest) = t.strip_prefix('<') {
        let pv = PartialVersion::parse(rest)
            .ok_or_else(|| format!("Invalid '<' semver comparator '{}'", token))?;
        return Ok(match pv.major {
            None => vec![lt_zero(0, 0, 0)],
            Some(_) => {
                let bound = pv.to_zero_filled();
                vec![Comparator::Lt {
                    bound,
                    exclude_bound_prereleases: false,
                }]
            }
        });
    }

    let bare = t.strip_prefix('=').unwrap_or(t);
    let pv = PartialVersion::parse(bare)
        .ok_or_else(|| format!("Invalid semver range or version '{}'", token))?;
    Ok(match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => vec![Comparator::Any],
        (Some(m), None, _) => vec![Comparator::Gte(zero_semver(m, 0, 0)), lt_zero(m + 1, 0, 0)],
        (Some(m), Some(n), None) => {
            vec![Comparator::Gte(zero_semver(m, n, 0)), lt_zero(m, n + 1, 0)]
        }
        (Some(_), Some(_), Some(_)) => vec![Comparator::Exact(pv.to_zero_filled())],
    })
}

#[derive(Debug, Clone)]
pub struct SemVerRange {
    branches: Vec<Vec<Comparator>>,
}

impl SemVerRange {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let mut branches = Vec::new();
        for branch_raw in expr.split("||") {
            let raw_tokens: Vec<&str> = branch_raw.split_whitespace().collect();
            if raw_tokens.is_empty() {
                branches.push(vec![Comparator::Any]);
                continue;
            }

            // Merge standalone operator tokens like `>= 1.0.0` -> `>=1.0.0`
            let mut merged: Vec<String> = Vec::with_capacity(raw_tokens.len());
            let mut idx = 0;
            while idx < raw_tokens.len() {
                let tok = raw_tokens[idx];
                if matches!(tok, ">=" | "<=" | ">" | "<" | "=" | "^" | "~")
                    && idx + 1 < raw_tokens.len()
                {
                    merged.push(format!("{}{}", tok, raw_tokens[idx + 1]));
                    idx += 2;
                } else {
                    merged.push(tok.to_string());
                    idx += 1;
                }
            }

            let mut comparators = Vec::new();
            let mut i = 0;
            while i < merged.len() {
                if i + 2 < merged.len() && merged[i + 1] == "-" {
                    let low = PartialVersion::parse(&merged[i]).ok_or_else(|| {
                        format!("Invalid hyphen range lower bound '{}'", merged[i])
                    })?;
                    let high = PartialVersion::parse(&merged[i + 2]).ok_or_else(|| {
                        format!("Invalid hyphen range upper bound '{}'", merged[i + 2])
                    })?;

                    if low.major.is_some() {
                        comparators.push(Comparator::Gte(low.to_zero_filled()));
                    }
                    match (high.major, high.minor, high.patch) {
                        (None, _, _) => {}
                        (Some(m), None, _) => comparators.push(lt_zero(m + 1, 0, 0)),
                        (Some(m), Some(n), None) => comparators.push(lt_zero(m, n + 1, 0)),
                        (Some(_), Some(_), Some(_)) => {
                            comparators.push(Comparator::Lte(high.to_zero_filled()));
                        }
                    }
                    i += 3;
                } else {
                    comparators.extend(expand_single_comparator(&merged[i])?);
                    i += 1;
                }
            }

            branches.push(comparators);
        }

        if branches.is_empty() {
            return Err("Empty semver range".to_string());
        }
        Ok(Self { branches })
    }

    pub fn matches(&self, v: &SemVer) -> bool {
        self.branches.iter().any(|set| {
            if !set.iter().all(|c| c.matches(v)) {
                return false;
            }
            if v.is_prerelease() {
                set.iter().any(|c| c.prerelease_tuple() == Some(v.tuple()))
            } else {
                true
            }
        })
    }
}

/// Resolves a version string (`1.2.3`), `dist-tags` entry (`latest`, `rc`, etc.), or SemVer range
/// (`^1.2.0`, `~1.0.0`, `>=1.0.0 <2.0.0`, `1.0.0 - 1.2.0`, `||`, `*`, `1.x`) against an npm packument.
pub fn resolve_packument_version<'a>(
    packument: &'a ConfigValue,
    version_req: &str,
) -> Result<(String, &'a ConfigValue), String> {
    let versions_obj = packument
        .get("versions")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "Packument JSON is missing 'versions' object".to_string())?;

    let req = version_req.trim();
    let req = if req.is_empty() { "latest" } else { req };

    // 1. Check dist-tags first (e.g., "latest", "next", "rc")
    if let Some(tag_target) = packument
        .get("dist-tags")
        .and_then(|dt| dt.get(req))
        .and_then(|v| v.as_str())
    {
        let meta = versions_obj.get(tag_target).ok_or_else(|| {
            format!(
                "dist-tag '{}' points to version '{}', which is absent from packument versions",
                req, tag_target
            )
        })?;
        return Ok((tag_target.to_string(), meta));
    }

    // 2. Check exact version key in `versions`
    let stripped_v = req.strip_prefix('v').unwrap_or(req);
    if let Some(meta) = versions_obj.get(req) {
        return Ok((req.to_string(), meta));
    }
    if let Some(meta) = versions_obj.get(stripped_v) {
        return Ok((stripped_v.to_string(), meta));
    }

    // 3. Evaluate as a SemVer range and select the highest matching version
    let range = SemVerRange::parse(req).map_err(|_| {
        format!(
            "Version or dist-tag '{}' was not found and is not a valid semver range",
            req
        )
    })?;

    let mut best: Option<(SemVer, &String, &ConfigValue)> = None;
    for (ver_str, meta) in versions_obj {
        let Some(parsed) = SemVer::parse(ver_str) else {
            continue;
        };
        if range.matches(&parsed) {
            match &best {
                Some((best_ver, _, _)) if &parsed <= best_ver => {}
                _ => best = Some((parsed, ver_str, meta)),
            }
        }
    }

    match best {
        Some((_, ver_key, meta)) => Ok((ver_key.clone(), meta)),
        None => Err(format!(
            "No published version matched requirement '{}' (out of {} versions)",
            req,
            versions_obj.len()
        )),
    }
}

/// Parses an HTTP/HTTPS URL into `(scheme_lower, host_lower, effective_port)`.
pub fn parse_http_origin(url: &str) -> Result<(String, String, u16), String> {
    let trimmed = url.trim();
    let (scheme, default_port, rest) = if let Some(s) = trimmed.strip_prefix("https://") {
        ("https".to_string(), 443u16, s)
    } else if let Some(s) = trimmed.strip_prefix("http://") {
        ("http".to_string(), 80u16, s)
    } else {
        return Err(format!(
            "Unsupported or missing URL scheme in '{}' (expected https:// or http://)",
            trimmed
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("Invalid URL authority in '{}'", trimmed));
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| format!("Unclosed IPv6 literal in '{}'", trimmed))?;
        let h = &authority[..=close + 1];
        let after = &bracketed[close + 1..];
        if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .map_err(|_| format!("Invalid port in '{}'", trimmed))?;
            (h.to_ascii_lowercase(), p)
        } else if after.is_empty() {
            (h.to_ascii_lowercase(), default_port)
        } else {
            return Err(format!("Invalid authority suffix in '{}'", trimmed));
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p: u16 = p_str
            .parse()
            .map_err(|_| format!("Invalid port in '{}'", trimmed))?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() {
        return Err(format!("Empty host in URL '{}'", trimmed));
    }
    Ok((scheme, host, port))
}

enum TarballIntegrityVerifier {
    Sha512 {
        hasher: Sha512,
        expected: Vec<[u8; 64]>,
    },
    Sha256 {
        hasher: Sha256,
        expected: Vec<[u8; 32]>,
    },
    Sha1 {
        hasher: Sha1,
        expected: [u8; 20],
    },
    AllowMissing,
}

impl TarballIntegrityVerifier {
    fn new(
        integrity: Option<&str>,
        shasum: Option<&str>,
        allow_missing: bool,
    ) -> Result<Self, String> {
        if let Some(sri_raw) = integrity.map(str::trim).filter(|s| !s.is_empty()) {
            let mut sha512_b64s: Vec<&str> = Vec::new();
            let mut sha256_b64s: Vec<&str> = Vec::new();

            for token in sri_raw.split_whitespace() {
                let hash_expr = token.split('?').next().unwrap_or(token);
                if let Some(b64) = hash_expr.strip_prefix("sha512-") {
                    sha512_b64s.push(b64);
                } else if let Some(b64) = hash_expr.strip_prefix("sha256-") {
                    sha256_b64s.push(b64);
                }
            }

            // Per W3C SRI: enforce ONLY the strongest recognized algorithm present
            if !sha512_b64s.is_empty() {
                let mut expected = Vec::new();
                for b64 in sha512_b64s {
                    if let Ok(decoded) = decode_base64(b64)
                        && let Ok(digest) = <[u8; 64]>::try_from(decoded.as_slice())
                    {
                        expected.push(digest);
                    }
                }
                if expected.is_empty() {
                    return Err("Malformed sha512 digest in dist.integrity".to_string());
                }
                return Ok(Self::Sha512 {
                    hasher: Sha512::new(),
                    expected,
                });
            }

            if !sha256_b64s.is_empty() {
                let mut expected = Vec::new();
                for b64 in sha256_b64s {
                    if let Ok(decoded) = decode_base64(b64)
                        && let Ok(digest) = <[u8; 32]>::try_from(decoded.as_slice())
                    {
                        expected.push(digest);
                    }
                }
                if expected.is_empty() {
                    return Err("Malformed sha256 digest in dist.integrity".to_string());
                }
                return Ok(Self::Sha256 {
                    hasher: Sha256::new(),
                    expected,
                });
            }

            return Err(format!(
                "Unsupported or malformed dist.integrity value '{}'",
                sri_raw
            ));
        }

        if let Some(hex_sha1) = shasum.map(str::trim).filter(|s| !s.is_empty()) {
            let decoded = from_hex(hex_sha1)
                .map_err(|e| format!("Malformed hex in dist.shasum '{}': {}", hex_sha1, e))?;
            let expected = <[u8; 20]>::try_from(decoded.as_slice()).map_err(|_| {
                format!(
                    "Invalid SHA-1 digest length {} in dist.shasum (expected 20 bytes)",
                    decoded.len()
                )
            })?;
            return Ok(Self::Sha1 {
                hasher: Sha1::new(),
                expected,
            });
        }

        if allow_missing {
            Ok(Self::AllowMissing)
        } else {
            Err(
                "Refusing to extract npm tarball: both dist.integrity and dist.shasum are missing"
                    .to_string(),
            )
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha512 { hasher, .. } => hasher.update(bytes),
            Self::Sha256 { hasher, .. } => hasher.update(bytes),
            Self::Sha1 { hasher, .. } => hasher.update(bytes),
            Self::AllowMissing => {}
        }
    }

    fn verify(self) -> Result<(), String> {
        match self {
            Self::Sha512 { hasher, expected } => {
                let actual = hasher.finalize();
                if expected.iter().any(|exp| constant_time_eq(&actual, exp)) {
                    Ok(())
                } else {
                    Err(
                        "Tarball SHA-512 integrity check failed (dist.integrity mismatch)"
                            .to_string(),
                    )
                }
            }
            Self::Sha256 { hasher, expected } => {
                let actual = hasher.finalize();
                if expected.iter().any(|exp| constant_time_eq(&actual, exp)) {
                    Ok(())
                } else {
                    Err(
                        "Tarball SHA-256 integrity check failed (dist.integrity mismatch)"
                            .to_string(),
                    )
                }
            }
            Self::Sha1 { hasher, expected } => {
                let actual = hasher.finalize();
                if constant_time_eq(&actual, &expected) {
                    Ok(())
                } else {
                    Err("Tarball SHA-1 integrity check failed (dist.shasum mismatch)".to_string())
                }
            }
            Self::AllowMissing => Ok(()),
        }
    }
}

struct HashingWriter<W> {
    inner: W,
    verifier: TarballIntegrityVerifier,
}

impl<W> HashingWriter<W> {
    fn new(inner: W, verifier: TarballIntegrityVerifier) -> Self {
        Self { inner, verifier }
    }

    fn into_parts(self) -> (W, TarballIntegrityVerifier) {
        (self.inner, self.verifier)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.verifier.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Verifies tarball bytes against `dist.integrity` (SRI `sha512-<base64>` / `sha256-<base64>`,
/// supporting multiple space-separated SRI hashes per W3C SRI) or falls back to `dist.shasum`
/// (hex SHA-1) ONLY when `dist.integrity` is absent.
pub fn verify_tarball_integrity(
    tarball_bytes: &[u8],
    integrity: Option<&str>,
    shasum: Option<&str>,
    allow_missing: bool,
) -> Result<(), String> {
    let mut verifier = TarballIntegrityVerifier::new(integrity, shasum, allow_missing)?;
    verifier.update(tarball_bytes);
    verifier.verify()
}

pub fn load_tls_config_from_ca_bundle_env() -> Result<Option<TlsClientConfig>, String> {
    let Ok(bundle_path) = std::env::var("AETHER_CA_BUNDLE") else {
        return Ok(None);
    };
    let trimmed = bundle_path.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let pem = fs::read_to_string(trimmed)
        .map_err(|e| format!("Failed to read AETHER_CA_BUNDLE '{}': {}", trimmed, e))?;
    let mut store = RootCertStore::new();
    store
        .add_pem_bundle(&pem)
        .map_err(|e| format!("Failed to parse AETHER_CA_BUNDLE '{}': {}", trimmed, e))?;
    Ok(Some(TlsClientConfig::with_root_store(store)))
}

#[derive(Clone)]
pub struct NpmClient {
    config: NpmConfig,
    tls_config: Option<TlsClientConfig>,
    use_env_npm_token: bool,
}

impl NpmClient {
    pub fn from_config(config: &NpmConfig) -> Self {
        Self {
            config: config.clone(),
            tls_config: None,
            use_env_npm_token: true,
        }
    }

    pub fn with_tls_config(mut self, tls_config: TlsClientConfig) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    pub fn with_env_token_fallback(mut self, enabled: bool) -> Self {
        self.use_env_npm_token = enabled;
        self
    }

    fn effective_tls_config(&self) -> Result<Option<TlsClientConfig>, String> {
        if let Some(ref cfg) = self.tls_config {
            return Ok(Some(cfg.clone()));
        }
        load_tls_config_from_ca_bundle_env()
    }

    fn build_http_client(
        &self,
        max_body_bytes: usize,
        timeout_secs: u64,
    ) -> Result<HttpClient, String> {
        let mut client = HttpClient::new()
            .with_timeout(Duration::from_secs(timeout_secs))
            .with_max_response_body_bytes(max_body_bytes);
        if let Some(tls_cfg) = self.effective_tls_config()? {
            client = client.with_tls_config(tls_cfg);
        }
        Ok(client)
    }

    fn env_token(&self) -> Option<String> {
        if !self.use_env_npm_token {
            return None;
        }
        std::env::var("NPM_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    }

    /// Resolves `(registry_url, in_memory_bearer_token)` for a package or spec without touching disk.
    pub fn resolve_registry(&self, package: &str) -> (String, Option<String>) {
        let parsed_scope = if let Ok(spec) = parse_npm_package_spec(package) {
            spec.scope
        } else if package.starts_with('@')
            && let Some(slash) = package.find('/')
        {
            Some(package[..slash].to_string())
        } else {
            None
        };

        // 1. Scoped resolution: `scoped_registries["@scope"]` -> `organizations["scope"]` -> `registries`
        if let Some(ref scope_with_at) = parsed_scope {
            let bare_scope = scope_with_at.strip_prefix('@').unwrap_or(scope_with_at);

            if let Some(scoped_url) = self
                .config
                .scoped_registries
                .get(scope_with_at)
                .or_else(|| self.config.scoped_registries.get(bare_scope))
                .filter(|u| !u.trim().is_empty())
            {
                let tok = self
                    .config
                    .scoped_tokens
                    .get(scope_with_at)
                    .or_else(|| self.config.scoped_tokens.get(bare_scope))
                    .or_else(|| self.config.scoped_tokens.get(scoped_url))
                    .or_else(|| {
                        self.config
                            .scoped_tokens
                            .get(scoped_url.trim_end_matches('/'))
                    })
                    .cloned()
                    .filter(|t| !t.trim().is_empty())
                    .or_else(|| self.find_token_for_registry_url(scoped_url))
                    .or_else(|| self.env_token());
                return (scoped_url.clone(), tok);
            }

            if let Some(reg_name) = self
                .config
                .organizations
                .get(bare_scope)
                .or_else(|| self.config.organizations.get(scope_with_at))
                && let Some(reg) = self.config.registries.get(reg_name)
            {
                let tok = reg
                    .token
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .or_else(|| self.config.scoped_tokens.get(scope_with_at).cloned())
                    .or_else(|| self.config.scoped_tokens.get(bare_scope).cloned())
                    .filter(|t| !t.trim().is_empty())
                    .or_else(|| self.env_token());
                return (reg.url.clone(), tok);
            }
        }

        // 2. Default registry resolution: `config.registry` -> `organizations["default"]` -> `registries["default"]` -> npmjs.org
        if let Some(ref default_url) = self.config.registry
            && !default_url.trim().is_empty()
        {
            let tok = self
                .config
                .token
                .clone()
                .filter(|t| !t.trim().is_empty())
                .or_else(|| self.find_token_for_registry_url(default_url))
                .or_else(|| self.env_token());
            return (default_url.clone(), tok);
        }

        let default_reg_entry: Option<&NpmRegistryConfig> = self
            .config
            .organizations
            .get("default")
            .and_then(|name| self.config.registries.get(name))
            .or_else(|| self.config.registries.get("default"));

        if let Some(reg) = default_reg_entry {
            let tok = reg
                .token
                .clone()
                .filter(|t| !t.trim().is_empty())
                .or_else(|| self.config.token.clone().filter(|t| !t.trim().is_empty()))
                .or_else(|| self.env_token());
            return (reg.url.clone(), tok);
        }

        let fallback_tok = self
            .config
            .token
            .clone()
            .filter(|t| !t.trim().is_empty())
            .or_else(|| self.env_token());
        (DEFAULT_PUBLIC_REGISTRY.to_string(), fallback_tok)
    }

    fn find_token_for_registry_url(&self, target_url: &str) -> Option<String> {
        let norm = target_url.trim().trim_end_matches('/');
        for reg in self.config.registries.values() {
            if reg.url.trim().trim_end_matches('/') == norm
                && let Some(ref t) = reg.token
                && !t.trim().is_empty()
            {
                return Some(t.clone());
            }
        }
        None
    }

    /// Encodes a validated package name into a safe packument URL (`@org/pkg` -> `@org%2Fpkg`).
    fn encode_package_url(registry_url: &str, spec: &NpmPackageSpec) -> String {
        let registry_clean = registry_url.trim().trim_end_matches('/');
        match &spec.scope {
            Some(scope) => format!("{}/{}%2F{}", registry_clean, scope, spec.name),
            None => format!("{}/{}", registry_clean, spec.name),
        }
    }

    fn fetch_packument_with_client(
        client: &HttpClient,
        registry_url: &str,
        token: Option<&str>,
        spec: &NpmPackageSpec,
    ) -> Result<ConfigValue, String> {
        let url = Self::encode_package_url(registry_url, spec);
        let bearer = token.map(|tok| format!("Bearer {}", tok));
        let mut headers = vec![(
            "Accept",
            "application/vnd.npm.install-v1+json, application/json",
        )];
        if let Some(ref auth) = bearer {
            headers.push(("Authorization", auth.as_str()));
        }

        let resp = client
            .request_with_headers("GET", &url, &headers, &[])
            .map_err(|e| e.to_string())?;
        if resp.is_success() {
            webergency_stack_core::codec::json::from_slice(&resp.body)
                .map_err(|e| format!("Failed to parse packument JSON response: {}", e))
        } else {
            let err_detail = resp.text().unwrap_or_default();
            Err(format!(
                "Registry returned status code {} for '{}' (response: {})",
                resp.status_code, spec.package_name, err_detail
            ))
        }
    }

    /// Fetches packument metadata JSON from the resolved registry with a 64 MiB pre-allocation cap.
    pub fn view(&self, package: &str) -> Result<ConfigValue, String> {
        let spec = parse_npm_package_spec(package)?;
        let (registry_url, token) = self.resolve_registry(&spec.package_name);
        let _ = parse_http_origin(&registry_url)?;
        let client = self.build_http_client(PACKUMENT_MAX_BYTES, 30)?;
        Self::fetch_packument_with_client(&client, &registry_url, token.as_deref(), &spec)
    }

    /// Resolves `spec`, streams `dist.tarball` to a temporary file, verifies cryptographic
    /// integrity (`dist.integrity` SHA-512 or fallback `dist.shasum` SHA-1) BEFORE extracting a
    /// single byte, and extracts into `dest_dir` stripping npm's `package/` prefix while
    /// preserving `0o755` executable permissions.
    pub fn fetch_and_extract_package(
        &self,
        spec: &str,
        dest_dir: &Path,
    ) -> Result<ResolvedNpmPackage, String> {
        self.fetch_and_extract_package_with_options(spec, dest_dir, NpmFetchOptions::default())
    }

    pub fn fetch_and_extract_package_with_options(
        &self,
        spec: &str,
        dest_dir: &Path,
        options: NpmFetchOptions,
    ) -> Result<ResolvedNpmPackage, String> {
        let parsed_spec = parse_npm_package_spec(spec)?;
        let (registry_url, token) = self.resolve_registry(&parsed_spec.package_name);
        let reg_origin = parse_http_origin(&registry_url)?;
        let client = self.build_http_client(PACKUMENT_MAX_BYTES, 30)?;

        let packument = Self::fetch_packument_with_client(
            &client,
            &registry_url,
            token.as_deref(),
            &parsed_spec,
        )?;
        let (resolved_version, ver_meta) =
            resolve_packument_version(&packument, &parsed_spec.version_req)?;

        let dist = ver_meta.get("dist").ok_or_else(|| {
            format!(
                "Packument version '{}@{}' is missing 'dist' metadata",
                parsed_spec.package_name, resolved_version
            )
        })?;
        let tarball_url = dist
            .get("tarball")
            .and_then(|t| t.as_str())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                format!(
                    "Packument version '{}@{}' is missing 'dist.tarball' URL",
                    parsed_spec.package_name, resolved_version
                )
            })?
            .to_string();

        let tar_origin = parse_http_origin(&tarball_url)?;
        if tar_origin.0 != "https" && reg_origin.0 != "http" {
            return Err(format!(
                "Refusing insecure non-HTTPS dist.tarball URL '{}' for registry '{}'",
                tarball_url, registry_url
            ));
        }

        let integrity = dist
            .get("integrity")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let shasum = dist
            .get("shasum")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let verifier = TarballIntegrityVerifier::new(
            integrity.as_deref(),
            shasum.as_deref(),
            options.allow_missing_integrity,
        )?;

        let tarball_client = client
            .with_timeout(Duration::from_secs(120))
            .with_max_response_body_bytes(TARBALL_MAX_BYTES);

        let seq = NPM_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let tmp_tgz =
            std::env::temp_dir().join(format!(".aether-npm-{}-{}.tgz", std::process::id(), seq));
        let _ = fs::remove_file(&tmp_tgz);

        let download_and_extract = (|| -> Result<Vec<PathBuf>, String> {
            #[cfg(unix)]
            let tmp_file = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_tgz)
                    .map_err(|e| format!("Failed creating temp tarball {:?}: {}", tmp_tgz, e))?
            };
            #[cfg(not(unix))]
            let tmp_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_tgz)
                .map_err(|e| format!("Failed creating temp tarball {:?}: {}", tmp_tgz, e))?;

            let auth_header_val = token.as_ref().map(|t| format!("Bearer {}", t));
            let mut extra_headers: Vec<(&str, &str)> = Vec::new();
            // Attach Authorization ONLY when dist.tarball shares the exact (scheme, host, port) origin
            if tar_origin == reg_origin
                && let Some(ref bearer) = auth_header_val
            {
                extra_headers.push(("Authorization", bearer.as_str()));
            }

            let mut hashing_writer = HashingWriter::new(tmp_file, verifier);
            let status = tarball_client
                .get_to_writer(&tarball_url, &extra_headers, &mut hashing_writer)
                .map_err(|e| format!("Failed downloading tarball '{}': {}", tarball_url, e))?;
            let (mut tmp_file, verifier) = hashing_writer.into_parts();
            tmp_file
                .flush()
                .map_err(|e| format!("Failed flushing temp tarball {:?}: {}", tmp_tgz, e))?;
            drop(tmp_file);

            if !(200..300).contains(&status) {
                return Err(format!(
                    "Tarball download '{}' failed with HTTP status {}",
                    tarball_url, status
                ));
            }

            // Cryptographic integrity verification BEFORE extracting a single byte!
            verifier.verify()?;

            fs::create_dir_all(dest_dir)
                .map_err(|e| format!("Failed creating destination dir {:?}: {}", dest_dir, e))?;
            let extract_opts = ArchiveExtractOptions::default()
                .with_strip_components(1)
                .with_preserve_permissions(true);
            safe_extract_tar_gz_file_with_options(&tmp_tgz, dest_dir, extract_opts)
                .map_err(|e| format!("Failed extracting verified npm tarball: {}", e))
        })();

        // Always delete temporary archive file (including on integrity mismatch or HTTP failure)
        let _ = fs::remove_file(&tmp_tgz);

        let extracted_files = download_and_extract?;
        Ok(ResolvedNpmPackage {
            name: parsed_spec.package_name,
            version: resolved_version,
            tarball_url,
            integrity,
            shasum,
            extracted_files,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use webergency_stack_core::codec::compress::deflate::GzipEncoder;
    use webergency_stack_core::net::tls::{TlsServerConfig, TlsStream};
    use webergency_stack_core::security::crypto::base64::encode as encode_base64;
    use webergency_stack_core::security::crypto::p384::P384Keypair;
    use webergency_stack_core::security::crypto::sha1::sha1;
    use webergency_stack_core::security::crypto::to_hex;
    use webergency_stack_core::security::crypto::x509::generate_self_signed_p384_cert;
    use webergency_stack_core::storage::archive::TarStreamWriter;

    fn build_npm_tgz(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let gz = GzipEncoder::new(&mut out).unwrap();
            let mut tar = TarStreamWriter::new(gz);
            tar.append_dir("package", 0o755).unwrap();
            for (rel, content, mode) in files {
                tar.append_file(&format!("package/{}", rel), content, *mode)
                    .unwrap();
            }
            let gz = tar.finish().unwrap();
            gz.finish().unwrap();
        }
        out
    }

    fn read_http_request_head<R: std::io::Read>(stream: &mut R) -> (String, Vec<(String, String)>) {
        let mut reader = BufReader::new(stream);
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        (req_line.trim().to_string(), headers)
    }

    #[test]
    fn test_strict_spec_parser_rejects_path_and_url_injection() {
        let ok = parse_npm_package_spec("@webergency/demo-pod@^1.2.0").unwrap();
        assert_eq!(ok.scope.as_deref(), Some("@webergency"));
        assert_eq!(ok.name, "demo-pod");
        assert_eq!(ok.package_name, "@webergency/demo-pod");
        assert_eq!(ok.version_req, "^1.2.0");

        let default_tag = parse_npm_package_spec("express").unwrap();
        assert_eq!(default_tag.scope, None);
        assert_eq!(default_tag.name, "express");
        assert_eq!(default_tag.version_req, "latest");

        for malicious in [
            "",
            "../secret",
            "@scope/../secret",
            "@../pkg",
            "@scope/pkg/extra",
            "@scope/pkg?token=leak",
            "@scope/pkg#frag",
            "pkg\\evil",
            "pkg name@1.0.0",
            ".hidden",
            "_private",
            "@scope/pkg@",
            "pkg@1.0.0\r\nX-Injected: 1",
        ] {
            assert!(
                parse_npm_package_spec(malicious).is_err(),
                "expected '{}' to be rejected",
                malicious
            );
        }
    }

    #[test]
    fn test_semver_resolution_ranges_and_prereleases() {
        let packument = webergency_stack_core::json!({
            "dist-tags": {
                "latest": "1.2.4",
                "rc": "2.0.0-rc.1"
            },
            "versions": {
                "0.0.3": { "dist": { "tarball": "https://example.com/0.0.3.tgz" } },
                "0.0.4": { "dist": { "tarball": "https://example.com/0.0.4.tgz" } },
                "0.2.3": { "dist": { "tarball": "https://example.com/0.2.3.tgz" } },
                "0.2.9": { "dist": { "tarball": "https://example.com/0.2.9.tgz" } },
                "0.3.0": { "dist": { "tarball": "https://example.com/0.3.0.tgz" } },
                "1.0.0": { "dist": { "tarball": "https://example.com/1.0.0.tgz" } },
                "1.1.5": { "dist": { "tarball": "https://example.com/1.1.5.tgz" } },
                "1.2.0": { "dist": { "tarball": "https://example.com/1.2.0.tgz" } },
                "1.2.4": { "dist": { "tarball": "https://example.com/1.2.4.tgz" } },
                "1.3.0-alpha.1": { "dist": { "tarball": "https://example.com/1.3.0-alpha.1.tgz" } },
                "2.0.0-rc.1": { "dist": { "tarball": "https://example.com/2.0.0-rc.1.tgz" } },
                "2.1.0": { "dist": { "tarball": "https://example.com/2.1.0.tgz" } }
            }
        });

        assert_eq!(
            resolve_packument_version(&packument, "latest").unwrap().0,
            "1.2.4"
        );
        assert_eq!(
            resolve_packument_version(&packument, "rc").unwrap().0,
            "2.0.0-rc.1"
        );
        assert_eq!(
            resolve_packument_version(&packument, "1.0.0").unwrap().0,
            "1.0.0"
        );
        assert_eq!(
            resolve_packument_version(&packument, "2.0.0-rc.1")
                .unwrap()
                .0,
            "2.0.0-rc.1"
        );
        assert_eq!(
            resolve_packument_version(&packument, "^1.2.0").unwrap().0,
            "1.2.4"
        );
        assert_eq!(
            resolve_packument_version(&packument, "^0.2.3").unwrap().0,
            "0.2.9"
        );
        assert_eq!(
            resolve_packument_version(&packument, "^0.0.3").unwrap().0,
            "0.0.3"
        );
        assert_eq!(
            resolve_packument_version(&packument, "~1.1.0").unwrap().0,
            "1.1.5"
        );
        assert_eq!(
            resolve_packument_version(&packument, ">=1.0.0 <1.2.4")
                .unwrap()
                .0,
            "1.2.0"
        );
        assert_eq!(
            resolve_packument_version(&packument, "1.0.0 - 1.1.9")
                .unwrap()
                .0,
            "1.1.5"
        );
        assert_eq!(
            resolve_packument_version(&packument, "^0.2.0 || ^1.2.0")
                .unwrap()
                .0,
            "1.2.4"
        );
        assert_eq!(
            resolve_packument_version(&packument, "1.x").unwrap().0,
            "1.2.4"
        );
        assert_eq!(
            resolve_packument_version(&packument, "*").unwrap().0,
            "2.1.0"
        );
        assert_eq!(
            resolve_packument_version(&packument, ">=2.0.0-rc.0 <2.0.0")
                .unwrap()
                .0,
            "2.0.0-rc.1"
        );
    }

    #[test]
    fn test_offline_https_packument_cross_origin_redirect_and_sha512_verification() {
        let kp = P384Keypair::from_secret_bytes(&[0x51u8; 48]).unwrap();
        let (cert_der, _cert_pem) =
            generate_self_signed_p384_cert("localhost", &["localhost", "127.0.0.1"], &kp);
        let srv_tls = Arc::new(TlsServerConfig::new(vec![cert_der.clone()], kp));

        let mut roots = RootCertStore::new();
        roots.add_der(&cert_der).unwrap();
        let client_tls = TlsClientConfig::with_root_store(roots);

        let tgz_bytes = build_npm_tgz(&[
            (
                "package.json",
                br#"{"name":"@acme/svc","version":"1.2.3"}"#,
                0o644,
            ),
            ("bin/run.sh", b"#!/bin/sh\necho ok\n", 0o755),
        ]);
        let sri_sha512 = format!("sha512-{}", encode_base64(&Sha512::digest(&tgz_bytes)));

        // 1. Cross-origin HTTPS CDN tarball server (on 127.0.0.1:<cdn_port>)
        let cdn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cdn_port = cdn_listener.local_addr().unwrap().port();
        let cdn_headers_seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let cdn_headers_clone = Arc::clone(&cdn_headers_seen);
        let cdn_tls = Arc::clone(&srv_tls);
        let tgz_for_cdn = tgz_bytes.clone();

        let cdn_handle = thread::spawn(move || {
            let (tcp, _) = cdn_listener.accept().unwrap();
            let mut tls = TlsStream::accept(tcp, &cdn_tls).unwrap();
            let (_req_line, headers) = read_http_request_head(&mut tls);
            *cdn_headers_clone.lock().unwrap() = headers;

            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                tgz_for_cdn.len()
            );
            tls.write_all(head.as_bytes()).unwrap();
            tls.write_all(&tgz_for_cdn).unwrap();
            tls.flush().unwrap();
        });

        // 2. Scoped HTTPS Registry server (on localhost:<reg_port>) serving packument -> 302 to 127.0.0.1:<cdn_port>
        let reg_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let reg_port = reg_listener.local_addr().unwrap().port();
        let reg_auth_seen: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let reg_auth_clone = Arc::clone(&reg_auth_seen);
        let reg_tls = Arc::clone(&srv_tls);

        let packument_body = webergency_stack_core::codec::json::to_string(
            &webergency_stack_core::json!({
                "name": "@acme/svc",
                "dist-tags": { "latest": "1.2.3" },
                "versions": {
                    "1.2.0": {
                        "version": "1.2.0",
                        "dist": {
                            "tarball": format!("https://localhost:{}/tarballs/svc-1.2.0.tgz", reg_port),
                            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                        }
                    },
                    "1.2.3": {
                        "version": "1.2.3",
                        "dist": {
                            "tarball": format!("https://localhost:{}/tarballs/svc-1.2.3.tgz", reg_port),
                            "integrity": format!("sha256-deadbeef {}", sri_sha512)
                        }
                    }
                }
            }),
        );

        let reg_handle = thread::spawn(move || {
            // Request 1: GET /@acme%2Fsvc (packument)
            // Request 2: GET /tarballs/svc-1.2.3.tgz -> 302 redirect to cross-origin https://127.0.0.1:<cdn_port>/svc-1.2.3.tgz
            for _ in 0..2 {
                let (tcp, _) = reg_listener.accept().unwrap();
                let mut tls = TlsStream::accept(tcp, &reg_tls).unwrap();
                let (req_line, headers) = read_http_request_head(&mut tls);
                let auth = headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.clone());
                reg_auth_clone.lock().unwrap().push(auth);

                if req_line.contains("/@acme%2Fsvc ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        packument_body.len(),
                        packument_body
                    );
                    tls.write_all(resp.as_bytes()).unwrap();
                } else {
                    let loc = format!("https://127.0.0.1:{}/cdn/svc-1.2.3.tgz", cdn_port);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        loc
                    );
                    tls.write_all(resp.as_bytes()).unwrap();
                }
                tls.flush().unwrap();
            }
        });

        let mut npm_cfg = NpmConfig::default();
        npm_cfg.scoped_registries.insert(
            "@acme".to_string(),
            format!("https://localhost:{}", reg_port),
        );
        npm_cfg.scoped_tokens.insert(
            "@acme".to_string(),
            "super-secret-registry-token".to_string(),
        );

        let client = NpmClient::from_config(&npm_cfg)
            .with_tls_config(client_tls)
            .with_env_token_fallback(false);

        let dest_dir =
            std::env::temp_dir().join(format!("aether_npm_ok_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest_dir);

        let resolved = client
            .fetch_and_extract_package("@acme/svc@^1.2.0", &dest_dir)
            .unwrap();
        assert_eq!(resolved.version, "1.2.3");
        assert!(dest_dir.join("package.json").exists());
        assert!(dest_dir.join("bin/run.sh").exists());
        assert!(!dest_dir.join(".npmrc").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dest_dir.join("bin/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }

        reg_handle.join().unwrap();
        cdn_handle.join().unwrap();

        // Registry received Bearer token on both same-origin requests, while cross-origin CDN received NONE!
        let reg_auths = reg_auth_seen.lock().unwrap();
        assert_eq!(reg_auths.len(), 2);
        assert_eq!(
            reg_auths[0].as_deref(),
            Some("Bearer super-secret-registry-token")
        );
        assert_eq!(
            reg_auths[1].as_deref(),
            Some("Bearer super-secret-registry-token")
        );

        let cdn_hdrs = cdn_headers_seen.lock().unwrap();
        assert!(
            !cdn_hdrs.iter().any(|(k, _)| k == "authorization"),
            "Authorization header MUST be stripped on cross-origin redirect to CDN!"
        );

        let _ = fs::remove_dir_all(&dest_dir);
    }

    #[test]
    fn test_tampered_tarball_aborts_before_extracting_any_file() {
        let valid_tgz = build_npm_tgz(&[("index.js", b"console.log('clean');\n", 0o644)]);
        let expected_integrity = format!("sha512-{}", encode_base64(&Sha512::digest(&valid_tgz)));

        // Tamper 1 byte in the served archive
        let mut tampered_tgz = valid_tgz.clone();
        let last = tampered_tgz.len() - 5;
        tampered_tgz[last] ^= 0x01;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let packument_body =
            webergency_stack_core::codec::json::to_string(&webergency_stack_core::json!({
                "name": "tamper-pkg",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "version": "1.0.0",
                        "dist": {
                            "tarball": format!("http://127.0.0.1:{}/tamper-pkg-1.0.0.tgz", port),
                            "integrity": expected_integrity,
                            "shasum": to_hex(&sha1(&tampered_tgz))
                        }
                    }
                }
            }));

        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut tcp, _) = listener.accept().unwrap();
                let (req_line, _) = read_http_request_head(&mut tcp);
                if req_line.contains("/tamper-pkg ") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        packument_body.len(),
                        packument_body
                    );
                    tcp.write_all(resp.as_bytes()).unwrap();
                } else {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        tampered_tgz.len()
                    );
                    tcp.write_all(resp.as_bytes()).unwrap();
                    tcp.write_all(&tampered_tgz).unwrap();
                }
                tcp.flush().unwrap();
            }
        });

        let npm_cfg = NpmConfig {
            registry: Some(format!("http://127.0.0.1:{}", port)),
            ..Default::default()
        };
        let client = NpmClient::from_config(&npm_cfg).with_env_token_fallback(false);

        let dest_dir =
            std::env::temp_dir().join(format!("aether_npm_tamper_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest_dir);

        let err = client
            .fetch_and_extract_package("tamper-pkg@1.0.0", &dest_dir)
            .unwrap_err();
        assert!(err.contains("SHA-512 integrity check failed"));
        // Destination directory must NOT exist / have any extracted files!
        assert!(!dest_dir.exists());

        handle.join().unwrap();
    }

    #[test]
    fn test_https_registry_rejects_downgraded_http_tarball_url() {
        let kp = P384Keypair::from_secret_bytes(&[0x77u8; 48]).unwrap();
        let (cert_der, _) = generate_self_signed_p384_cert("127.0.0.1", &["127.0.0.1"], &kp);
        let srv_tls = TlsServerConfig::new(vec![cert_der.clone()], kp);

        let mut roots = RootCertStore::new();
        roots.add_der(&cert_der).unwrap();
        let client_tls = TlsClientConfig::with_root_store(roots);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let packument_body = webergency_stack_core::codec::json::to_string(
            &webergency_stack_core::json!({
                "name": "downgrade-pkg",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "http://127.0.0.1:9/downgrade.tgz",
                            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                        }
                    }
                }
            }),
        );

        let handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut tls = TlsStream::accept(tcp, &srv_tls).unwrap();
            let _ = read_http_request_head(&mut tls);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                packument_body.len(),
                packument_body
            );
            tls.write_all(resp.as_bytes()).unwrap();
            tls.flush().unwrap();
        });

        let npm_cfg = NpmConfig {
            registry: Some(format!("https://127.0.0.1:{}", port)),
            ..Default::default()
        };
        let client = NpmClient::from_config(&npm_cfg)
            .with_tls_config(client_tls)
            .with_env_token_fallback(false);

        let dest_dir =
            std::env::temp_dir().join(format!("aether_npm_downgrade_{}", std::process::id()));
        let err = client
            .fetch_and_extract_package("downgrade-pkg", &dest_dir)
            .unwrap_err();
        assert!(err.contains("Refusing insecure non-HTTPS dist.tarball URL"));
        handle.join().unwrap();
    }
}
