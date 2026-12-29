use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use aether_common::system::ingress::IngressSecurityHeaders;

/// Maximum distinct keys tracked per shard in the admission hit counter before halving decay runs.
pub const MAX_HIT_TRACKER_KEYS: usize = 8_192;

/// Number of independent lock shards backing [`HotFileCache`].
pub const CACHE_SHARDS: usize = 16;

/// Maximum entries retained in the short-TTL static path resolution cache.
pub const MAX_PATH_CACHE_ENTRIES: usize = 4_096;

/// Time-to-live for cached `canonicalize`/`metadata` static path resolutions.
pub const PATH_CACHE_TTL: Duration = Duration::from_secs(2);

/// Key identifying a cached static path lookup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StaticPathCacheKey {
    pub static_root: PathBuf,
    pub path_only: String,
    pub spa: bool,
}

/// Cached result of resolving a static URL path and checking its sidecars/metadata.
#[derive(Debug, Clone)]
pub struct CachedStaticPath {
    pub canonical_root: PathBuf,
    pub base_file: Option<PathBuf>,
    pub is_spa_fallback: bool,
    /// Sidecar entries ordered as `[.zst, .br, .gz]`: `(canonical_path, len, mtime_secs)`.
    pub sidecars: [Option<(PathBuf, u64, u64)>; 3],
    pub base_meta: Option<(u64, u64)>,
    pub cached_at: Instant,
}

/// Cache lookup key uniquely identifying a file representation (canonical path + encoding).
///
/// Use `""` for raw/identity bytes, `"zstd"`, `"br"`, or `"gzip"` for encoded representations.
/// Pre-compressed sidecars use their own canonical sidecar path (e.g. `app.js.zst`) so they
/// never collide with dynamically compressed entries keyed on the base path (`app.js`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HotFileCacheKey {
    pub canonical_path: PathBuf,
    pub encoding: &'static str,
}

impl HotFileCacheKey {
    pub fn new(canonical_path: PathBuf, encoding: &'static str) -> Self {
        Self {
            canonical_path,
            encoding,
        }
    }
}

/// Cached immutable payload and metadata for a hot static file representation.
#[derive(Debug, Clone)]
pub struct HotFileEntry {
    pub bytes: Arc<Vec<u8>>,
    pub content_type: &'static str,
    pub etag: String,
    pub mtime_secs: u64,
    pub raw_len: u64,
    pub encoding: Option<&'static str>,
    pub has_sidecar_or_compressible: bool,
}

/// Runtime configuration for [`HotFileCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotFileCacheConfig {
    pub enabled: bool,
    pub max_total_bytes: usize,
    pub max_file_bytes: usize,
    pub min_hits: u32,
}

impl HotFileCacheConfig {
    pub fn from_security(sec: &IngressSecurityHeaders) -> Self {
        Self {
            enabled: sec.static_cache_enabled,
            max_total_bytes: sec.static_cache_max_bytes,
            max_file_bytes: sec.static_cache_max_file_bytes,
            min_hits: sec.static_cache_min_hits.max(1),
        }
    }
}

impl Default for HotFileCacheConfig {
    fn default() -> Self {
        Self::from_security(&IngressSecurityHeaders::default())
    }
}

/// Point-in-time snapshot of [`HotFileCache`] utilization and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotFileCacheStats {
    pub entries: usize,
    pub used_bytes: usize,
    pub max_total_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub admitted: u64,
    pub evictions: u64,
}

struct CachedSlot {
    entry: HotFileEntry,
    last_access: u64,
}

struct HotFileShard {
    entries: HashMap<HotFileCacheKey, CachedSlot>,
    lru_order: BTreeMap<u64, HotFileCacheKey>,
    #[allow(dead_code)]
    access_seq: u64,
    hit_counts: HashMap<HotFileCacheKey, u32>,
}

impl HotFileShard {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            access_seq: 0,
            hit_counts: HashMap::new(),
        }
    }

    fn oldest_seq(&self) -> Option<u64> {
        self.lru_order.first_key_value().map(|(&seq, _)| seq)
    }

    fn record_hit_count(&mut self, key: &HotFileCacheKey) -> u32 {
        if let Some(count) = self.hit_counts.get_mut(key) {
            *count = count.saturating_add(1);
            return *count;
        }
        let per_shard_cap = (MAX_HIT_TRACKER_KEYS / CACHE_SHARDS).max(64);
        while self.hit_counts.len() >= per_shard_cap {
            self.hit_counts.retain(|_, c| {
                *c /= 2;
                *c > 0
            });
        }
        self.hit_counts.insert(key.clone(), 1);
        1
    }

    fn remove_entry(&mut self, key: &HotFileCacheKey) -> Option<usize> {
        let slot = self.entries.remove(key)?;
        self.lru_order.remove(&slot.last_access);
        Some(slot.entry.bytes.len())
    }

    fn evict_one_lru(&mut self) -> Option<usize> {
        let (_, oldest_key) = self.lru_order.pop_first()?;
        let slot = self.entries.remove(&oldest_key)?;
        Some(slot.entry.bytes.len())
    }

    fn clear_entries(&mut self) -> (usize, usize) {
        let count = self.entries.len();
        let bytes: usize = self.entries.values().map(|s| s.entry.bytes.len()).sum();
        self.entries.clear();
        self.lru_order.clear();
        (count, bytes)
    }
}

fn shard_index_for(key: &HotFileCacheKey) -> usize {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    (hasher.finish() as usize) % CACHE_SHARDS
}

fn is_size_eligible(cfg: &HotFileCacheConfig, byte_len: usize) -> bool {
    cfg.enabled
        && cfg.max_total_bytes > 0
        && byte_len <= cfg.max_file_bytes
        && byte_len <= cfg.max_total_bytes
}

/// Thread-safe, 16-way sharded, strictly bounded LRU RAM cache for hot static files with
/// hit-count admission filtering, bounded hit-tracker decay, and a 2s static path cache.
pub struct HotFileCache {
    cfg: RwLock<HotFileCacheConfig>,
    shards: [Mutex<HotFileShard>; CACHE_SHARDS],
    global_seq: AtomicU64,
    total_used_bytes: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    admitted: AtomicU64,
    evictions: AtomicU64,
    path_cache: RwLock<HashMap<StaticPathCacheKey, CachedStaticPath>>,
}

impl Default for HotFileCache {
    fn default() -> Self {
        Self::new(HotFileCacheConfig::default())
    }
}

impl HotFileCache {
    pub fn new(cfg: HotFileCacheConfig) -> Self {
        let normalized = HotFileCacheConfig {
            min_hits: cfg.min_hits.max(1),
            ..cfg
        };
        Self {
            cfg: RwLock::new(normalized),
            shards: std::array::from_fn(|_| Mutex::new(HotFileShard::new())),
            global_seq: AtomicU64::new(1),
            total_used_bytes: AtomicUsize::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            admitted: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            path_cache: RwLock::new(HashMap::new()),
        }
    }

    fn next_global_seq(&self) -> u64 {
        self.global_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Finds the shard holding the globally oldest LRU entry (never holding two locks at once)
    /// and evicts it.
    fn evict_globally_oldest(&self) -> Option<usize> {
        let mut best: Option<(u64, usize)> = None;
        for (idx, s) in self.shards.iter().enumerate() {
            let seq_opt = s.lock().unwrap_or_else(|p| p.into_inner()).oldest_seq();
            if let Some(seq) = seq_opt
                && best.is_none_or(|(b_seq, _)| seq < b_seq)
            {
                best = Some((seq, idx));
            }
        }
        let (_, victim_idx) = best?;
        let mut shard = self.shards[victim_idx]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        shard.evict_one_lru()
    }

    pub fn from_security(sec: &IngressSecurityHeaders) -> Self {
        Self::new(HotFileCacheConfig::from_security(sec))
    }

    fn cfg_snap(&self) -> HotFileCacheConfig {
        *self.cfg.read().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_enabled(&self) -> bool {
        let cfg = self.cfg_snap();
        cfg.enabled && cfg.max_total_bytes > 0
    }

    /// Returns a fresh cached static path resolution if present and within [`PATH_CACHE_TTL`].
    pub fn get_cached_path(
        &self,
        static_root: &std::path::Path,
        path_only: &str,
        spa: bool,
    ) -> Option<CachedStaticPath> {
        let key = StaticPathCacheKey {
            static_root: static_root.to_path_buf(),
            path_only: path_only.to_string(),
            spa,
        };
        let guard = self.path_cache.read().unwrap_or_else(|p| p.into_inner());
        let entry = guard.get(&key)?;
        if entry.cached_at.elapsed() <= PATH_CACHE_TTL {
            Some(entry.clone())
        } else {
            None
        }
    }

    /// Inserts a static path resolution into the bounded 2-second TTL cache.
    pub fn put_cached_path(
        &self,
        static_root: &std::path::Path,
        path_only: &str,
        spa: bool,
        value: CachedStaticPath,
    ) {
        let key = StaticPathCacheKey {
            static_root: static_root.to_path_buf(),
            path_only: path_only.to_string(),
            spa,
        };
        let mut guard = self.path_cache.write().unwrap_or_else(|p| p.into_inner());
        if guard.len() >= MAX_PATH_CACHE_ENTRIES && !guard.contains_key(&key) {
            guard.retain(|_, v| v.cached_at.elapsed() <= PATH_CACHE_TTL);
            if guard.len() >= MAX_PATH_CACHE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(key, value);
    }

    /// Clears the short-TTL static path resolution cache (called on route/config hot-reload).
    pub fn clear_path_cache(&self) {
        self.path_cache
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Returns `true` if `key` has met the admission threshold and `byte_len` fits
    /// within the configured per-file and total cache budgets.
    pub fn should_admit(&self, key: &HotFileCacheKey, byte_len: usize) -> bool {
        let cfg = self.cfg_snap();
        if !is_size_eligible(&cfg, byte_len) {
            return false;
        }
        let shard = self.shards[shard_index_for(key)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let hits = shard.hit_counts.get(key).copied().unwrap_or(0);
        hits >= cfg.min_hits
    }

    /// Increments the hit counter for `key` (with bounded halving decay) and returns
    /// the cached entry if present and still fresh for `(mtime_secs, raw_len)`.
    ///
    /// Stale entries are evicted immediately and return `None`.
    pub fn record_hit_and_get(
        &self,
        key: &HotFileCacheKey,
        mtime_secs: u64,
        raw_len: u64,
    ) -> Option<HotFileEntry> {
        let cfg = self.cfg_snap();
        if !cfg.enabled || cfg.max_total_bytes == 0 {
            return None;
        }

        let mut shard = self.shards[shard_index_for(key)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        shard.record_hit_count(key);

        let is_fresh = match shard.entries.get(key) {
            Some(slot) => slot.entry.mtime_secs == mtime_secs && slot.entry.raw_len == raw_len,
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };

        if !is_fresh {
            if let Some(freed) = shard.remove_entry(key) {
                self.total_used_bytes.fetch_sub(freed, Ordering::AcqRel);
            }
            self.evictions.fetch_add(1, Ordering::Relaxed);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let seq = self.next_global_seq();
        let slot = shard.entries.get_mut(key)?;
        let old_seq = slot.last_access;
        slot.last_access = seq;
        let cloned = slot.entry.clone();
        shard.lru_order.remove(&old_seq);
        shard.lru_order.insert(seq, key.clone());
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(cloned)
    }

    /// Admits `entry` under `key` when the cache is enabled, `entry.bytes.len()` fits
    /// within both `max_file_bytes` and `max_total_bytes`, and `key`'s hit count meets
    /// `min_hits`. Evicts least-recently-used entries until `entry` fits.
    pub fn maybe_admit(&self, key: HotFileCacheKey, entry: HotFileEntry) -> bool {
        let cfg = self.cfg_snap();
        let size = entry.bytes.len();
        if !is_size_eligible(&cfg, size) {
            return false;
        }

        let target_idx = shard_index_for(&key);
        {
            let mut shard = self.shards[target_idx]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let hits = shard.hit_counts.get(&key).copied().unwrap_or(0);
            if hits < cfg.min_hits {
                return false;
            }
            // Replacing an existing entry frees its previous footprint first.
            if let Some(freed) = shard.remove_entry(&key) {
                self.total_used_bytes.fetch_sub(freed, Ordering::AcqRel);
            }
        }

        // Evict true globally-oldest LRU entries (one shard lock at a time) until `size` fits.
        while self
            .total_used_bytes
            .load(Ordering::Acquire)
            .saturating_add(size)
            > cfg.max_total_bytes
        {
            let Some(freed) = self.evict_globally_oldest() else {
                return false;
            };
            self.total_used_bytes.fetch_sub(freed, Ordering::AcqRel);
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }

        // Final check and insert into target shard.
        let mut shard = self.shards[target_idx]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if self
            .total_used_bytes
            .load(Ordering::Acquire)
            .saturating_add(size)
            > cfg.max_total_bytes
        {
            return false;
        }
        if let Some(freed) = shard.remove_entry(&key) {
            self.total_used_bytes.fetch_sub(freed, Ordering::AcqRel);
        }
        let seq = self.next_global_seq();
        shard.lru_order.insert(seq, key.clone());
        shard.entries.insert(
            key,
            CachedSlot {
                entry,
                last_access: seq,
            },
        );
        self.total_used_bytes.fetch_add(size, Ordering::AcqRel);
        self.admitted.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Returns a snapshot of current cache occupancy and hit/eviction counters.
    pub fn stats(&self) -> HotFileCacheStats {
        let cfg = self.cfg_snap();
        let entries: usize = self
            .shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|p| p.into_inner()).entries.len())
            .sum();
        HotFileCacheStats {
            entries,
            used_bytes: self.total_used_bytes.load(Ordering::Acquire),
            max_total_bytes: cfg.max_total_bytes,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            admitted: self.admitted.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
        }
    }

    /// Updates cache configuration on hot-reload, clearing entries if disabled or
    /// evicting oversized/LRU entries if the memory budget shrank.
    pub fn reconfigure(&self, cfg: HotFileCacheConfig) {
        let normalized = HotFileCacheConfig {
            min_hits: cfg.min_hits.max(1),
            ..cfg
        };
        *self.cfg.write().unwrap_or_else(|p| p.into_inner()) = normalized;
        self.clear_path_cache();

        if !normalized.enabled || normalized.max_total_bytes == 0 {
            let mut total_removed = 0usize;
            for s in &self.shards {
                let mut shard = s.lock().unwrap_or_else(|p| p.into_inner());
                let (cnt, _) = shard.clear_entries();
                shard.hit_counts.clear();
                total_removed += cnt;
            }
            self.total_used_bytes.store(0, Ordering::Release);
            if total_removed > 0 {
                self.evictions
                    .fetch_add(total_removed as u64, Ordering::Relaxed);
            }
            return;
        }

        // Evict entries that exceed the new per-file limit first.
        for s in &self.shards {
            let mut shard = s.lock().unwrap_or_else(|p| p.into_inner());
            let oversized: Vec<HotFileCacheKey> = shard
                .entries
                .iter()
                .filter(|(_, slot)| slot.entry.bytes.len() > normalized.max_file_bytes)
                .map(|(k, _)| k.clone())
                .collect();
            for key in oversized {
                if let Some(freed) = shard.remove_entry(&key) {
                    self.total_used_bytes.fetch_sub(freed, Ordering::AcqRel);
                    self.evictions.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // Evict true globally-oldest LRU entries until total usage fits within the new budget.
        while self.total_used_bytes.load(Ordering::Acquire) > normalized.max_total_bytes {
            let Some(freed) = self.evict_globally_oldest() else {
                break;
            };
            self.total_used_bytes.fetch_sub(freed, Ordering::AcqRel);
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    fn hit_tracker_len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|p| p.into_inner()).hit_counts.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(size: usize, fill: u8, mtime_secs: u64, raw_len: u64) -> HotFileEntry {
        HotFileEntry {
            bytes: Arc::new(vec![fill; size]),
            content_type: "application/javascript; charset=utf-8",
            etag: format!("\"{:x}-{:x}\"", raw_len, mtime_secs),
            mtime_secs,
            raw_len,
            encoding: None,
            has_sidecar_or_compressible: true,
        }
    }

    #[test]
    fn admission_filter_requires_min_hits_and_caches_subsequent_reads() {
        let cache = HotFileCache::new(HotFileCacheConfig {
            enabled: true,
            max_total_bytes: 1024,
            max_file_bytes: 256,
            min_hits: 2,
        });
        let key = HotFileCacheKey::new(PathBuf::from("/www/app.js"), "");
        let entry = make_entry(64, b'a', 100, 64);

        // 1st hit: miss, not yet eligible for admission.
        assert!(cache.record_hit_and_get(&key, 100, 64).is_none());
        assert!(!cache.should_admit(&key, 64));
        assert!(!cache.maybe_admit(key.clone(), entry.clone()));
        assert_eq!(cache.stats().entries, 0);

        // 2nd hit: still miss, now meets min_hits == 2 and admits cleanly.
        assert!(cache.record_hit_and_get(&key, 100, 64).is_none());
        assert!(cache.should_admit(&key, 64));
        assert!(cache.maybe_admit(key.clone(), entry));
        assert_eq!(cache.stats().admitted, 1);
        assert_eq!(cache.stats().entries, 1);
        assert_eq!(cache.stats().used_bytes, 64);

        // 3rd hit: cache HIT returning cached Arc bytes.
        let hit = cache.record_hit_and_get(&key, 100, 64).unwrap();
        assert_eq!(hit.bytes.as_slice(), vec![b'a'; 64].as_slice());
        let st = cache.stats();
        assert_eq!(st.hits, 1);
        assert_eq!(st.misses, 2);
    }

    #[test]
    fn hit_tracker_stays_bounded_with_halving_decay() {
        let cache = HotFileCache::new(HotFileCacheConfig {
            enabled: true,
            max_total_bytes: 1024,
            max_file_bytes: 256,
            min_hits: 2,
        });

        for i in 0..(MAX_HIT_TRACKER_KEYS + 500) {
            let key = HotFileCacheKey::new(PathBuf::from(format!("/www/f-{}.js", i)), "");
            let _ = cache.record_hit_and_get(&key, 1, 10);
        }
        assert!(
            cache.hit_tracker_len() <= MAX_HIT_TRACKER_KEYS,
            "hit tracker exceeded bound: {}",
            cache.hit_tracker_len()
        );
    }

    #[test]
    fn lru_evicts_least_recently_used_entry_under_budget() {
        let cache = HotFileCache::new(HotFileCacheConfig {
            enabled: true,
            max_total_bytes: 200,
            max_file_bytes: 100,
            min_hits: 1,
        });
        let ka = HotFileCacheKey::new(PathBuf::from("/www/a.js"), "");
        let kb = HotFileCacheKey::new(PathBuf::from("/www/b.js"), "");
        let kc = HotFileCacheKey::new(PathBuf::from("/www/c.js"), "");

        assert!(cache.record_hit_and_get(&ka, 1, 100).is_none());
        assert!(cache.maybe_admit(ka.clone(), make_entry(100, b'A', 1, 100)));

        assert!(cache.record_hit_and_get(&kb, 1, 100).is_none());
        assert!(cache.maybe_admit(kb.clone(), make_entry(100, b'B', 1, 100)));
        assert_eq!(cache.stats().used_bytes, 200);

        // Touch A so B becomes the least-recently-used key.
        assert!(cache.record_hit_and_get(&ka, 1, 100).is_some());

        // Admit C (100 bytes) -> must evict B, keeping A and C.
        assert!(cache.record_hit_and_get(&kc, 1, 100).is_none());
        assert!(cache.maybe_admit(kc.clone(), make_entry(100, b'C', 1, 100)));
        assert_eq!(cache.stats().entries, 2);
        assert_eq!(cache.stats().used_bytes, 200);
        assert_eq!(cache.stats().evictions, 1);

        assert!(cache.record_hit_and_get(&ka, 1, 100).is_some());
        assert!(cache.record_hit_and_get(&kc, 1, 100).is_some());
        assert!(cache.record_hit_and_get(&kb, 1, 100).is_none());
    }

    #[test]
    fn bypasses_files_exceeding_max_file_bytes() {
        let cache = HotFileCache::new(HotFileCacheConfig {
            enabled: true,
            max_total_bytes: 1024,
            max_file_bytes: 128,
            min_hits: 1,
        });
        let key = HotFileCacheKey::new(PathBuf::from("/www/big.js"), "");
        assert!(cache.record_hit_and_get(&key, 1, 200).is_none());
        assert!(!cache.should_admit(&key, 200));
        assert!(!cache.maybe_admit(key, make_entry(200, b'x', 1, 200)));
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().used_bytes, 0);
    }

    #[test]
    fn invalidates_stale_entries_on_mtime_or_len_change() {
        let cache = HotFileCache::new(HotFileCacheConfig {
            enabled: true,
            max_total_bytes: 512,
            max_file_bytes: 256,
            min_hits: 1,
        });
        let key_mtime = HotFileCacheKey::new(PathBuf::from("/www/m.js"), "");
        let key_len = HotFileCacheKey::new(PathBuf::from("/www/l.js"), "");

        assert!(cache.record_hit_and_get(&key_mtime, 10, 50).is_none());
        assert!(cache.maybe_admit(key_mtime.clone(), make_entry(50, b'm', 10, 50)));
        assert!(cache.record_hit_and_get(&key_len, 20, 60).is_none());
        assert!(cache.maybe_admit(key_len.clone(), make_entry(60, b'l', 20, 60)));

        // Changed mtime evicts key_mtime.
        assert!(cache.record_hit_and_get(&key_mtime, 11, 50).is_none());
        // Changed raw_len evicts key_len.
        assert!(cache.record_hit_and_get(&key_len, 20, 61).is_none());
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().used_bytes, 0);
        assert_eq!(cache.stats().evictions, 2);
    }

    #[test]
    fn reconfigure_shrinks_budget_and_clears_when_disabled() {
        let cache = HotFileCache::new(HotFileCacheConfig {
            enabled: true,
            max_total_bytes: 300,
            max_file_bytes: 200,
            min_hits: 1,
        });
        let k1 = HotFileCacheKey::new(PathBuf::from("/www/1.js"), "");
        let k2 = HotFileCacheKey::new(PathBuf::from("/www/2.js"), "");
        let k3 = HotFileCacheKey::new(PathBuf::from("/www/3.js"), "");

        for (k, fill) in [(&k1, b'1'), (&k2, b'2'), (&k3, b'3')] {
            assert!(cache.record_hit_and_get(k, 1, 100).is_none());
            assert!(cache.maybe_admit(k.clone(), make_entry(100, fill, 1, 100)));
        }
        assert_eq!(cache.stats().used_bytes, 300);

        // Shrink total budget to 150 -> evicts k1 and k2 (LRU), keeps k3.
        cache.reconfigure(HotFileCacheConfig {
            enabled: true,
            max_total_bytes: 150,
            max_file_bytes: 200,
            min_hits: 1,
        });
        let st = cache.stats();
        assert_eq!(st.entries, 1);
        assert_eq!(st.used_bytes, 100);
        assert_eq!(st.max_total_bytes, 150);
        assert_eq!(st.evictions, 2);
        assert!(cache.record_hit_and_get(&k3, 1, 100).is_some());

        // Disable cache -> clears remaining entry and resets hit tracker.
        cache.reconfigure(HotFileCacheConfig {
            enabled: false,
            max_total_bytes: 150,
            max_file_bytes: 200,
            min_hits: 1,
        });
        let st2 = cache.stats();
        assert_eq!(st2.entries, 0);
        assert_eq!(st2.used_bytes, 0);
        assert_eq!(st2.evictions, 3);
        assert_eq!(cache.hit_tracker_len(), 0);
        assert!(!cache.is_enabled());
    }

    #[test]
    fn static_path_cache_stores_and_clears_on_reconfigure() {
        let cache = HotFileCache::default();
        let root = PathBuf::from("/tmp/static-root-test");
        assert!(cache.get_cached_path(&root, "/app.js", false).is_none());

        cache.put_cached_path(
            &root,
            "/app.js",
            false,
            CachedStaticPath {
                canonical_root: root.clone(),
                base_file: Some(root.join("app.js")),
                is_spa_fallback: false,
                sidecars: [None, None, None],
                base_meta: Some((123, 456)),
                cached_at: Instant::now(),
            },
        );
        let hit = cache.get_cached_path(&root, "/app.js", false).unwrap();
        assert_eq!(hit.base_meta, Some((123, 456)));

        cache.clear_path_cache();
        assert!(cache.get_cached_path(&root, "/app.js", false).is_none());
    }
}
