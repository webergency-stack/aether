use crate::system::config::get_instances_path;
use crate::system::manifest::{StaticRouteConfig, validate_static_dir, validate_static_url_path};
use crate::system::utils::validate_safe_identifier;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const STATIC_LINK_NAME: &str = "static";
pub const STATIC_RELEASES_DIR_NAME: &str = "static-releases";
const STALE_TEMP_DIR_MAX_AGE: Duration = Duration::from_secs(3600);
const IMAGE_STAGE_CMD_TIMEOUT: Duration = Duration::from_secs(120);
const IMAGE_STAGE_RM_TIMEOUT: Duration = Duration::from_secs(30);

static STATIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_seq() -> u64 {
    STATIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_immutable_release_name(dir_name: &str) -> Option<(&str, u64, u64)> {
    let (prefix, seq_str) = dir_name.rsplit_once('-')?;
    if seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (version, ts_str) = prefix.rsplit_once('-')?;
    if version.is_empty() || ts_str.is_empty() || !ts_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ts = ts_str.parse::<u64>().ok()?;
    let seq = seq_str.parse::<u64>().ok()?;
    Some((version, ts, seq))
}

fn is_release_dir_for_version(dir_name: &str, version: &str) -> bool {
    if dir_name == version {
        return true;
    }
    matches!(parse_immutable_release_name(dir_name), Some((v, _, _)) if v == version)
}

fn find_latest_release_dir_name(releases_dir: &Path, version: &str) -> Option<String> {
    let entries = fs::read_dir(releases_dir).ok()?;
    let mut best_immutable: Option<((u64, u64), String)> = None;
    let mut has_exact = false;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        if name == version {
            has_exact = true;
            continue;
        }
        if let Some((v, ts, seq)) = parse_immutable_release_name(&name)
            && v == version
        {
            let key = (ts, seq);
            if best_immutable
                .as_ref()
                .is_none_or(|(best_key, _)| key > *best_key)
            {
                best_immutable = Some((key, name));
            }
        }
    }

    best_immutable
        .map(|(_, name)| name)
        .or_else(|| has_exact.then(|| version.to_string()))
}

fn make_immutable_release_name(version: &str) -> String {
    format!("{}-{}-{}", version, current_unix_secs(), next_seq())
}

fn active_static_release_dir_name_in_dir(instance_dir: &Path) -> Option<String> {
    let link_path = static_link_path_in_dir(instance_dir);
    let target = fs::read_link(&link_path).ok()?;
    let target_str = target.to_string_lossy();
    let prefix = format!("{}/", STATIC_RELEASES_DIR_NAME);
    if let Some(dir_name) = target_str.strip_prefix(&prefix) {
        let dir_name = dir_name.trim_end_matches('/');
        if !dir_name.is_empty() && validate_safe_identifier(dir_name).is_ok() {
            return Some(dir_name.to_string());
        }
    }
    None
}

pub fn static_link_path_in_dir(instance_dir: &Path) -> PathBuf {
    instance_dir.join(STATIC_LINK_NAME)
}

pub fn static_releases_dir_in_dir(instance_dir: &Path) -> PathBuf {
    instance_dir.join(STATIC_RELEASES_DIR_NAME)
}

pub fn static_link_path(instance_id: &str) -> PathBuf {
    static_link_path_in_dir(&get_instances_path().join(instance_id))
}

pub fn static_releases_dir(instance_id: &str) -> PathBuf {
    static_releases_dir_in_dir(&get_instances_path().join(instance_id))
}

pub fn static_release_dir_in_dir(instance_dir: &Path, version: &str) -> Result<PathBuf, String> {
    validate_safe_identifier(version)?;
    let releases_dir = static_releases_dir_in_dir(instance_dir);
    if let Some(dir_name) = find_latest_release_dir_name(&releases_dir, version) {
        Ok(releases_dir.join(dir_name))
    } else {
        Ok(releases_dir.join(version))
    }
}

pub fn static_release_dir(instance_id: &str, version: &str) -> Result<PathBuf, String> {
    validate_safe_identifier(instance_id)?;
    static_release_dir_in_dir(&get_instances_path().join(instance_id), version)
}

fn staging_dir_path(releases_dir: &Path, version: &str) -> PathBuf {
    releases_dir.join(format!(".staging-{}", version))
}

pub fn active_static_version_in_dir(instance_dir: &Path) -> Option<String> {
    let dir_name = active_static_release_dir_name_in_dir(instance_dir)?;
    if let Some((ver, _, _)) = parse_immutable_release_name(&dir_name) {
        Some(ver.to_string())
    } else {
        Some(dir_name)
    }
}

pub fn active_static_version(instance_id: &str) -> Option<String> {
    if validate_safe_identifier(instance_id).is_err() {
        return None;
    }
    active_static_version_in_dir(&get_instances_path().join(instance_id))
}

pub fn list_static_releases_in_dir(instance_dir: &Path) -> Vec<String> {
    let releases_dir = static_releases_dir_in_dir(instance_dir);
    let Ok(entries) = fs::read_dir(&releases_dir) else {
        return Vec::new();
    };
    let mut versions = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            versions.push(name);
        }
    }
    versions.sort();
    versions
}

pub fn list_static_releases(instance_id: &str) -> Vec<String> {
    if validate_safe_identifier(instance_id).is_err() {
        return Vec::new();
    }
    list_static_releases_in_dir(&get_instances_path().join(instance_id))
}

fn copy_dir_recursive_inner(src_root: &Path, src: &Path, dst: &Path) -> Result<usize, String> {
    fs::create_dir_all(dst)
        .map_err(|e| format!("Failed to create static destination '{}': {}", dst.display(), e))?;
    let mut count = 0usize;
    let entries = fs::read_dir(src)
        .map_err(|e| format!("Failed to read static source '{}': {}", src.display(), e))?;

    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to read dir entry: {}", e))?;
        let path = entry.path();
        let file_name = entry.file_name();
        let dest_path = dst.join(&file_name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed to inspect '{}': {}", path.display(), e))?;
        let file_type = meta.file_type();

        if file_type.is_symlink() {
            let resolved = fs::canonicalize(&path).map_err(|e| {
                format!(
                    "Symlink '{}' inside static directory cannot be resolved: {}",
                    path.display(),
                    e
                )
            })?;
            if !resolved.starts_with(src_root) {
                return Err(format!(
                    "Refusing to copy symlink '{}' escaping static root '{}'",
                    path.display(),
                    src_root.display()
                ));
            }
            if resolved.is_dir() {
                count += copy_dir_recursive_inner(src_root, &resolved, &dest_path)?;
            } else if resolved.is_file() {
                fs::copy(&resolved, &dest_path).map_err(|e| {
                    format!(
                        "Failed to copy static file '{}' -> '{}': {}",
                        resolved.display(),
                        dest_path.display(),
                        e
                    )
                })?;
                count += 1;
            }
        } else if file_type.is_dir() {
            count += copy_dir_recursive_inner(src_root, &path, &dest_path)?;
        } else if file_type.is_file() {
            fs::copy(&path, &dest_path).map_err(|e| {
                format!(
                    "Failed to copy static file '{}' -> '{}': {}",
                    path.display(),
                    dest_path.display(),
                    e
                )
            })?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<usize, String> {
    if !src.is_dir() {
        return Err(format!(
            "Static source directory '{}' does not exist or is not a directory",
            src.display()
        ));
    }
    let src_root = fs::canonicalize(src)
        .map_err(|e| format!("Failed to canonicalize '{}': {}", src.display(), e))?;
    copy_dir_recursive_inner(&src_root, &src_root, dst)
}

fn sorted_routes_for_staging(routes: &[StaticRouteConfig]) -> Result<Vec<StaticRouteConfig>, String> {
    let mut normalized = Vec::with_capacity(routes.len());
    for r in routes {
        normalized.push(StaticRouteConfig {
            path: validate_static_url_path(&r.path)?,
            dir: validate_static_dir(&r.dir)?,
            immutable: r.immutable,
            spa: r.spa,
        });
    }
    // Shortest path first so "/" is copied before more-specific overrides like "/_nuxt"
    normalized.sort_by_key(|r| r.path.len());
    Ok(normalized)
}

fn finalize_staging_dir(
    _instance_dir: &Path,
    releases_dir: &Path,
    version: &str,
    tmp_staging: &Path,
) -> Result<PathBuf, String> {
    let immutable_name = make_immutable_release_name(version);
    let final_dir = releases_dir.join(&immutable_name);
    fs::rename(tmp_staging, &final_dir).map_err(|e| {
        format!(
            "Failed to finalize immutable static release '{}': {}",
            final_dir.display(),
            e
        )
    })?;
    Ok(final_dir)
}

pub fn stage_static_release_from_dir_in_dir(
    instance_dir: &Path,
    version: &str,
    routes: &[StaticRouteConfig],
    source_root: &Path,
) -> Result<PathBuf, String> {
    validate_safe_identifier(version)?;
    let sorted = sorted_routes_for_staging(routes)?;
    if sorted.is_empty() {
        return Err("No static routes configured to stage".to_string());
    }

    let releases_dir = static_releases_dir_in_dir(instance_dir);
    fs::create_dir_all(&releases_dir).map_err(|e| {
        format!(
            "Failed to create static releases directory '{}': {}",
            releases_dir.display(),
            e
        )
    })?;

    let tmp_staging = releases_dir.join(format!(
        ".staging-{}-{}-{}",
        version,
        std::process::id(),
        next_seq()
    ));
    if tmp_staging.exists() {
        let _ = fs::remove_dir_all(&tmp_staging);
    }
    fs::create_dir_all(&tmp_staging).map_err(|e| {
        format!(
            "Failed to create static staging directory '{}': {}",
            tmp_staging.display(),
            e
        )
    })?;

    let canonical_source_root = fs::canonicalize(source_root).map_err(|e| {
        let _ = fs::remove_dir_all(&tmp_staging);
        format!(
            "Failed to canonicalize project directory '{}': {}",
            source_root.display(),
            e
        )
    })?;

    for route in &sorted {
        let src_dir = source_root.join(&route.dir);
        let canonical_src = match fs::canonicalize(&src_dir) {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp_staging);
                return Err(format!(
                    "Static route '{}' directory '{}' not found: {}",
                    route.path,
                    src_dir.display(),
                    e
                ));
            }
        };
        if !canonical_src.starts_with(&canonical_source_root) {
            let _ = fs::remove_dir_all(&tmp_staging);
            return Err(format!(
                "Static route '{}' directory '{}' escapes project root",
                route.path, route.dir
            ));
        }

        let dst_dir = if route.path == "/" {
            tmp_staging.clone()
        } else {
            tmp_staging.join(route.path.trim_start_matches('/'))
        };

        if let Err(err) = copy_dir_recursive(&canonical_src, &dst_dir) {
            let _ = fs::remove_dir_all(&tmp_staging);
            return Err(err);
        }
    }

    finalize_staging_dir(instance_dir, &releases_dir, version, &tmp_staging)
}

pub fn stage_static_release_from_dir(
    instance_id: &str,
    version: &str,
    routes: &[StaticRouteConfig],
    source_root: &Path,
) -> Result<PathBuf, String> {
    validate_safe_identifier(instance_id)?;
    stage_static_release_from_dir_in_dir(
        &get_instances_path().join(instance_id),
        version,
        routes,
        source_root,
    )
}

pub fn stage_static_release_from_image_in_dir(
    instance_dir: &Path,
    version: &str,
    routes: &[StaticRouteConfig],
    container_tool: &str,
    image: &str,
    workdir: &str,
) -> Result<PathBuf, String> {
    validate_safe_identifier(version)?;
    let sorted = sorted_routes_for_staging(routes)?;
    if sorted.is_empty() {
        return Err("No static routes configured to extract".to_string());
    }

    let releases_dir = static_releases_dir_in_dir(instance_dir);
    fs::create_dir_all(&releases_dir).map_err(|e| {
        format!(
            "Failed to create static releases directory '{}': {}",
            releases_dir.display(),
            e
        )
    })?;

    let tmp_staging = releases_dir.join(format!(
        ".staging-{}-{}-{}",
        version,
        std::process::id(),
        next_seq()
    ));
    if tmp_staging.exists() {
        let _ = fs::remove_dir_all(&tmp_staging);
    }
    fs::create_dir_all(&tmp_staging).map_err(|e| {
        format!(
            "Failed to create static staging directory '{}': {}",
            tmp_staging.display(),
            e
        )
    })?;

    let mut create_cmd = Command::new(container_tool);
    create_cmd.args(["create", image]);
    let (create_exit, create_timed_out, _dur, create_stdout, create_stderr, _trunc) =
        crate::system::tasks::run_command_with_timeout_and_capture(
            create_cmd,
            IMAGE_STAGE_CMD_TIMEOUT,
            64 * 1024,
            None,
            None,
            || {},
        )
        .map_err(|e| {
            let _ = fs::remove_dir_all(&tmp_staging);
            format!(
                "Failed to execute '{} create {}': {}",
                container_tool, image, e
            )
        })?;
    if create_timed_out {
        let _ = fs::remove_dir_all(&tmp_staging);
        return Err(format!(
            "Timed out after {}s running '{} create {}'",
            IMAGE_STAGE_CMD_TIMEOUT.as_secs(),
            container_tool,
            image
        ));
    }
    if create_exit != 0 {
        let _ = fs::remove_dir_all(&tmp_staging);
        return Err(format!(
            "Failed to create temp container from '{}': {}",
            image,
            create_stderr.trim()
        ));
    }

    let cid = create_stdout.trim().to_string();
    let base_workdir = workdir.trim_end_matches('/');

    let mut copy_err: Option<String> = None;
    for route in &sorted {
        let dst_dir = if route.path == "/" {
            tmp_staging.clone()
        } else {
            tmp_staging.join(route.path.trim_start_matches('/'))
        };
        if let Err(e) = fs::create_dir_all(&dst_dir) {
            copy_err = Some(format!(
                "Failed to create destination '{}': {}",
                dst_dir.display(),
                e
            ));
            break;
        }
        let src_spec = format!("{}:{}/{}/.", cid, base_workdir, route.dir);
        let mut cp_cmd = Command::new(container_tool);
        cp_cmd.arg("cp").arg(&src_spec).arg(&dst_dir);
        match crate::system::tasks::run_command_with_timeout_and_capture(
            cp_cmd,
            IMAGE_STAGE_CMD_TIMEOUT,
            64 * 1024,
            None,
            None,
            || {},
        ) {
            Ok((0, false, _, _, _, _)) => {}
            Ok((_, true, _, _, _, _)) => {
                copy_err = Some(format!(
                    "Timed out after {}s copying static route '{}' from image ({})",
                    IMAGE_STAGE_CMD_TIMEOUT.as_secs(),
                    route.path,
                    src_spec
                ));
                break;
            }
            Ok((_, false, _, _, stderr, _)) => {
                copy_err = Some(format!(
                    "Failed to copy static route '{}' from image ({}): {}",
                    route.path,
                    src_spec,
                    stderr.trim()
                ));
                break;
            }
            Err(e) => {
                copy_err = Some(format!(
                    "Failed to run '{} cp {}': {}",
                    container_tool, src_spec, e
                ));
                break;
            }
        }
    }

    // Always clean up temporary container with a bounded timeout
    let mut rm_cmd = Command::new(container_tool);
    rm_cmd.args(["rm", "-f", &cid]);
    let _ = crate::system::tasks::run_command_with_timeout_and_capture(
        rm_cmd,
        IMAGE_STAGE_RM_TIMEOUT,
        16 * 1024,
        None,
        None,
        || {},
    );

    if let Some(err) = copy_err {
        let _ = fs::remove_dir_all(&tmp_staging);
        return Err(err);
    }

    finalize_staging_dir(instance_dir, &releases_dir, version, &tmp_staging)
}

pub fn stage_static_release_from_image(
    instance_id: &str,
    version: &str,
    routes: &[StaticRouteConfig],
    container_tool: &str,
    image: &str,
    workdir: &str,
) -> Result<PathBuf, String> {
    validate_safe_identifier(instance_id)?;
    stage_static_release_from_image_in_dir(
        &get_instances_path().join(instance_id),
        version,
        routes,
        container_tool,
        image,
        workdir,
    )
}

fn replace_static_symlink(instance_dir: &Path, release_dir_name: &str) -> Result<PathBuf, String> {
    let link_path = static_link_path_in_dir(instance_dir);
    let tmp_link = instance_dir.join(format!(
        "static.tmp.{}.{}",
        std::process::id(),
        next_seq()
    ));
    let rel_target = PathBuf::from(STATIC_RELEASES_DIR_NAME).join(release_dir_name);

    if fs::symlink_metadata(&tmp_link).is_ok() {
        let _ = fs::remove_file(&tmp_link);
    }

    // If an old real directory sits at `static` (not a symlink), refuse to silently destroy it
    if let Ok(meta) = fs::symlink_metadata(&link_path) {
        if !meta.file_type().is_symlink() {
            return Err(format!(
                "Cannot atomically switch '{}': path exists and is not a symlink",
                link_path.display()
            ));
        }
    }

    std::os::unix::fs::symlink(&rel_target, &tmp_link).map_err(|e| {
        format!(
            "Failed to create temporary static symlink '{}' -> '{}': {}",
            tmp_link.display(),
            rel_target.display(),
            e
        )
    })?;

    fs::rename(&tmp_link, &link_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_link);
        format!(
            "Failed to atomically swap static symlink '{}': {}",
            link_path.display(),
            e
        )
    })?;

    Ok(link_path)
}

pub fn activate_static_release_in_dir(instance_dir: &Path, version: &str) -> Result<PathBuf, String> {
    validate_safe_identifier(version)?;
    let releases_dir = static_releases_dir_in_dir(instance_dir);
    let parked_staging = staging_dir_path(&releases_dir, version);

    // Promote legacy parked `.staging-<ver>` into a fresh immutable dir without ever moving the live dir aside.
    if parked_staging.is_dir() {
        let immutable_name = make_immutable_release_name(version);
        let immutable_dir = releases_dir.join(&immutable_name);
        fs::rename(&parked_staging, &immutable_dir).map_err(|e| {
            format!(
                "Failed to promote staged static release '{}' -> '{}': {}",
                parked_staging.display(),
                immutable_dir.display(),
                e
            )
        })?;
        return replace_static_symlink(instance_dir, &immutable_name);
    }

    if let Some(release_dir_name) = find_latest_release_dir_name(&releases_dir, version) {
        replace_static_symlink(instance_dir, &release_dir_name)
    } else {
        Err(format!(
            "Static release '{}' does not exist in '{}'",
            version,
            releases_dir.display()
        ))
    }
}

pub fn activate_static_release(instance_id: &str, version: &str) -> Result<PathBuf, String> {
    validate_safe_identifier(instance_id)?;
    activate_static_release_in_dir(&get_instances_path().join(instance_id), version)
}

pub fn cleanup_staged_static_release_in_dir(instance_dir: &Path, version: &str) {
    if validate_safe_identifier(version).is_err() {
        return;
    }
    let releases_dir = static_releases_dir_in_dir(instance_dir);
    let parked = staging_dir_path(&releases_dir, version);
    if parked.exists() {
        let _ = fs::remove_dir_all(&parked);
    }
    let active_dir_name = active_static_release_dir_name_in_dir(instance_dir);
    if let Ok(entries) = fs::read_dir(&releases_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            if active_dir_name.as_deref() == Some(name.as_str()) {
                continue;
            }
            if is_release_dir_for_version(&name, version) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

pub fn cleanup_staged_static_release(instance_id: &str, version: &str) {
    if validate_safe_identifier(instance_id).is_err() {
        return;
    }
    cleanup_staged_static_release_in_dir(&get_instances_path().join(instance_id), version);
}

pub fn rollback_static_release_in_dir(
    instance_dir: &Path,
    target_version: &str,
) -> Result<PathBuf, String> {
    validate_safe_identifier(target_version)?;
    let releases_dir = static_releases_dir_in_dir(instance_dir);
    let Some(release_dir_name) = find_latest_release_dir_name(&releases_dir, target_version) else {
        return Err(format!(
            "Cannot roll back: static release '{}' not found in '{}'",
            target_version,
            releases_dir.display()
        ));
    };
    replace_static_symlink(instance_dir, &release_dir_name)
}

pub fn rollback_static_release(instance_id: &str, target_version: &str) -> Result<PathBuf, String> {
    validate_safe_identifier(instance_id)?;
    rollback_static_release_in_dir(&get_instances_path().join(instance_id), target_version)
}

fn prune_stale_temp_dirs_in_dir(releases_dir: &Path, max_age: Duration) -> Vec<String> {
    let Ok(entries) = fs::read_dir(releases_dir) else {
        return Vec::new();
    };
    let now = SystemTime::now();
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(".staging-") && !name.starts_with(".prev-") {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        let age = now.duration_since(mtime).unwrap_or_default();
        if age >= max_age && fs::remove_dir_all(&path).is_ok() {
            removed.push(name);
        }
    }
    removed
}

fn prune_static_releases_with_temp_age(
    instance_dir: &Path,
    keep_count: usize,
    stale_temp_max_age: Duration,
) -> Vec<String> {
    let releases_dir = static_releases_dir_in_dir(instance_dir);
    let Ok(entries) = fs::read_dir(&releases_dir) else {
        return Vec::new();
    };
    let active_dir_name = active_static_release_dir_name_in_dir(instance_dir);
    let keep_inactive = if active_dir_name.is_some() {
        keep_count.saturating_sub(1)
    } else {
        keep_count
    };

    let mut inactive: Vec<(String, PathBuf, SystemTime)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if active_dir_name.as_deref() == Some(name.as_str()) {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        inactive.push((name, path, mtime));
    }

    // Newest first (prefer immutable (ts, seq) order when available, fallback to mtime)
    inactive.sort_by(|a, b| {
        let a_key = parse_immutable_release_name(&a.0).map(|(_, ts, seq)| (ts, seq));
        let b_key = parse_immutable_release_name(&b.0).map(|(_, ts, seq)| (ts, seq));
        match (a_key, b_key) {
            (Some(ak), Some(bk)) => bk.cmp(&ak),
            _ => b.2.cmp(&a.2),
        }
    });

    let mut removed = Vec::new();
    for (name, path, _) in inactive.into_iter().skip(keep_inactive) {
        if fs::remove_dir_all(&path).is_ok() {
            removed.push(name);
        }
    }
    removed.extend(prune_stale_temp_dirs_in_dir(&releases_dir, stale_temp_max_age));
    removed
}

pub fn prune_static_releases_in_dir(instance_dir: &Path, keep_count: usize) -> Vec<String> {
    prune_static_releases_with_temp_age(instance_dir, keep_count, STALE_TEMP_DIR_MAX_AGE)
}

pub fn prune_static_releases(instance_id: &str, keep_count: usize) -> Vec<String> {
    if validate_safe_identifier(instance_id).is_err() {
        return Vec::new();
    }
    prune_static_releases_in_dir(&get_instances_path().join(instance_id), keep_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aether-static-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_stage_activate_same_version_redeploy_and_rollback() {
        let root = temp_dir("lifecycle");
        let proj = root.join("proj");
        let inst = root.join("instance");
        fs::create_dir_all(proj.join("dist/_nuxt")).unwrap();
        fs::write(proj.join("dist/index.html"), "<h1>v1.0.0</h1>").unwrap();
        fs::write(proj.join("dist/_nuxt/app.js"), "console.log('v1');").unwrap();

        let routes = vec![
            StaticRouteConfig {
                path: "/_nuxt".to_string(),
                dir: "dist/_nuxt".to_string(),
                immutable: true,
                spa: false,
            },
            StaticRouteConfig {
                path: "/".to_string(),
                dir: "dist".to_string(),
                immutable: false,
                spa: true,
            },
        ];

        // Stage & activate v1.0.0 into an immutable <ver>-<ts>-<seq> directory
        stage_static_release_from_dir_in_dir(&inst, "1.0.0", &routes, &proj).unwrap();
        activate_static_release_in_dir(&inst, "1.0.0").unwrap();
        assert_eq!(active_static_version_in_dir(&inst).as_deref(), Some("1.0.0"));
        let first_link = fs::read_link(static_link_path_in_dir(&inst)).unwrap();
        let first_name = first_link.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            first_link.starts_with("static-releases") && first_name.starts_with("1.0.0-"),
            "Expected immutable release symlink, got {:?}",
            first_link
        );
        assert_eq!(
            fs::read_to_string(static_link_path_in_dir(&inst).join("index.html")).unwrap(),
            "<h1>v1.0.0</h1>"
        );
        assert_eq!(
            fs::read_to_string(static_link_path_in_dir(&inst).join("_nuxt/app.js")).unwrap(),
            "console.log('v1');"
        );

        // Same-version redeploy writes a brand new immutable dir and MUST NOT clobber active live files until activated
        fs::write(proj.join("dist/index.html"), "<h1>v1.0.0-rebuild</h1>").unwrap();
        let staged_rebuild =
            stage_static_release_from_dir_in_dir(&inst, "1.0.0", &routes, &proj).unwrap();
        assert_ne!(staged_rebuild.file_name().unwrap(), first_link.file_name().unwrap());
        assert_eq!(
            fs::read_to_string(static_link_path_in_dir(&inst).join("index.html")).unwrap(),
            "<h1>v1.0.0</h1>"
        );
        activate_static_release_in_dir(&inst, "1.0.0").unwrap();
        let second_link = fs::read_link(static_link_path_in_dir(&inst)).unwrap();
        assert_ne!(first_link, second_link, "Activation must atomically swap to new immutable dir");
        assert!(
            static_releases_dir_in_dir(&inst).join(&first_name).is_dir(),
            "Previous immutable dir must not be moved aside or clobbered during cutover"
        );
        assert_eq!(
            fs::read_to_string(static_link_path_in_dir(&inst).join("index.html")).unwrap(),
            "<h1>v1.0.0-rebuild</h1>"
        );

        // Stage v1.1.0, simulate failed rollout -> cleanup keeps v1.0.0 active
        fs::write(proj.join("dist/index.html"), "<h1>v1.1.0</h1>").unwrap();
        let staged_110 =
            stage_static_release_from_dir_in_dir(&inst, "1.1.0", &routes, &proj).unwrap();
        assert_eq!(active_static_version_in_dir(&inst).as_deref(), Some("1.0.0"));
        cleanup_staged_static_release_in_dir(&inst, "1.1.0");
        assert!(!staged_110.exists());
        assert_eq!(active_static_version_in_dir(&inst).as_deref(), Some("1.0.0"));

        // Stage & activate v1.2.0, then rollback to v1.0.0
        fs::write(proj.join("dist/index.html"), "<h1>v1.2.0</h1>").unwrap();
        stage_static_release_from_dir_in_dir(&inst, "1.2.0", &routes, &proj).unwrap();
        activate_static_release_in_dir(&inst, "1.2.0").unwrap();
        assert_eq!(active_static_version_in_dir(&inst).as_deref(), Some("1.2.0"));
        rollback_static_release_in_dir(&inst, "1.0.0").unwrap();
        assert_eq!(active_static_version_in_dir(&inst).as_deref(), Some("1.0.0"));
        assert_eq!(
            fs::read_to_string(static_link_path_in_dir(&inst).join("index.html")).unwrap(),
            "<h1>v1.0.0-rebuild</h1>"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_prune_keeps_active_and_newest_inactive() {
        let root = temp_dir("prune");
        let proj = root.join("proj");
        let inst = root.join("instance");
        fs::create_dir_all(proj.join("dist")).unwrap();
        let routes = vec![StaticRouteConfig {
            path: "/".to_string(),
            dir: "dist".to_string(),
            immutable: false,
            spa: true,
        }];

        let mut dirs = Vec::new();
        for ver in ["1.0.0", "1.1.0", "1.2.0", "1.3.0"] {
            fs::write(proj.join("dist/index.html"), ver).unwrap();
            let p = stage_static_release_from_dir_in_dir(&inst, ver, &routes, &proj).unwrap();
            dirs.push(p.file_name().unwrap().to_string_lossy().to_string());
            thread::sleep(Duration::from_millis(20));
        }
        // Keep active as oldest version (1.0.0) to prove prune never removes active
        activate_static_release_in_dir(&inst, "1.0.0").unwrap();

        let releases_dir = static_releases_dir_in_dir(&inst);
        let stale_staging = releases_dir.join(".staging-stale-123-0");
        let stale_prev = releases_dir.join(".prev-stale-123-0");
        fs::create_dir_all(&stale_staging).unwrap();
        fs::create_dir_all(&stale_prev).unwrap();

        // Default prune keeps fresh temp dirs intact while removing old release 1.1.0
        let removed = prune_static_releases_in_dir(&inst, 3);
        assert_eq!(removed, vec![dirs[1].clone()]);
        assert!(stale_staging.exists());
        assert!(stale_prev.exists());

        // Stale temp dirs exceeding max age are reclaimed
        let reclaimed = prune_static_releases_with_temp_age(&inst, 3, Duration::ZERO);
        assert!(reclaimed.iter().any(|n| n == ".staging-stale-123-0"));
        assert!(reclaimed.iter().any(|n| n == ".prev-stale-123-0"));
        assert!(!stale_staging.exists());
        assert!(!stale_prev.exists());

        let remaining = list_static_releases_in_dir(&inst);
        assert_eq!(remaining, vec![dirs[0].clone(), dirs[2].clone(), dirs[3].clone()]);
        assert_eq!(active_static_version_in_dir(&inst).as_deref(), Some("1.0.0"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rejects_traversal_and_escaping_symlink() {
        let root = temp_dir("security");
        let outside = root.join("secret.txt");
        let proj = root.join("proj");
        let inst = root.join("instance");
        fs::write(&outside, "top-secret").unwrap();
        fs::create_dir_all(proj.join("dist")).unwrap();
        std::os::unix::fs::symlink(&outside, proj.join("dist/leak.txt")).unwrap();

        let routes = vec![StaticRouteConfig {
            path: "/".to_string(),
            dir: "dist".to_string(),
            immutable: false,
            spa: false,
        }];
        assert!(stage_static_release_from_dir_in_dir(&inst, "../bad", &routes, &proj).is_err());
        assert!(stage_static_release_from_dir_in_dir(&inst, "1.0.0", &routes, &proj).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
