use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aether_common::system::ingress::IngressSecurityHeaders;

/// Maximum distinct keys tracked in the admission hit counter before halving decay runs.
pub const MAX_HIT_TRACKER_KEYS: usize = 8_192;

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
#[cfg(test)]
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

struct HotFileCacheInner {
    cfg: HotFileCacheConfig,
    entries: HashMap<HotFileCacheKey, CachedSlot>,
    lru_order: BTreeMap<u64, HotFileCacheKey>,
    access_seq: u64,
    used_bytes: usize,
    hit_counts: HashMap<HotFileCacheKey, u32>,
    hits: u64,
    misses: u64,
    admitted: u64,
    evictions: u64,
}

impl HotFileCacheInner {
    fn new(cfg: HotFileCacheConfig) -> Self {
        Self {
            cfg,
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            access_seq: 0,
            used_bytes: 0,
            hit_counts: HashMap::new(),
            hits: 0,
            misses: 0,
            admitted: 0,
            evictions: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    fn record_hit_count(&mut self, key: &HotFileCacheKey) -> u32 {
        if let Some(count) = self.hit_counts.get_mut(key) {
            *count = count.saturating_add(1);
            return *count;
        }
        while self.hit_counts.len() >= MAX_HIT_TRACKER_KEYS {
            self.hit_counts.retain(|_, c| {
                *c /= 2;
                *c > 0
            });
        }
        self.hit_counts.insert(key.clone(), 1);
        1
    }

    fn remove_entry(&mut self, key: &HotFileCacheKey) -> Option<CachedSlot> {
        let slot = self.entries.remove(key)?;
        self.lru_order.remove(&slot.last_access);
        self.used_bytes = self.used_bytes.saturating_sub(slot.entry.bytes.len());
        Some(slot)
    }

    fn evict_one_lru(&mut self) -> bool {
        let Some((_, oldest_key)) = self.lru_order.pop_first() else {
            return false;
        };
        if let Some(slot) = self.entries.remove(&oldest_key) {
            self.used_bytes = self.used_bytes.saturating_sub(slot.entry.bytes.len());
            self.evictions += 1;
            true
        } else {
            false
        }
    }

    fn clear_entries(&mut self) {
        let removed = self.entries.len() as u64;
        self.entries.clear();
        self.lru_order.clear();
        self.used_bytes = 0;
        self.evictions += removed;
    }

    fn is_size_eligible(&self, byte_len: usize) -> bool {
        self.cfg.enabled
            && self.cfg.max_total_bytes > 0
            && byte_len <= self.cfg.max_file_bytes
            && byte_len <= self.cfg.max_total_bytes
    }
}

/// Thread-safe, strictly bounded LRU RAM cache for hot static files with
/// hit-count admission filtering and bounded hit-tracker decay.
pub struct HotFileCache {
    inner: Mutex<HotFileCacheInner>,
}

impl Default for HotFileCache {
    fn default() -> Self {
        Self::new(HotFileCacheConfig::default())
    }
}

impl HotFileCache {
    pub fn new(cfg: HotFileCacheConfig) -> Self {
        Self {
            inner: Mutex::new(HotFileCacheInner::new(cfg)),
        }
    }

    pub fn from_security(sec: &IngressSecurityHeaders) -> Self {
        Self::new(HotFileCacheConfig::from_security(sec))
    }

    pub fn is_enabled(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.cfg.enabled && inner.cfg.max_total_bytes > 0
    }

    /// Returns `true` if `key` has met the admission threshold and `byte_len` fits
    /// within the configured per-file and total cache budgets.
    pub fn should_admit(&self, key: &HotFileCacheKey, byte_len: usize) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !inner.is_size_eligible(byte_len) {
            return false;
        }
        let hits = inner.hit_counts.get(key).copied().unwrap_or(0);
        hits >= inner.cfg.min_hits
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
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !inner.cfg.enabled || inner.cfg.max_total_bytes == 0 {
            return None;
        }

        inner.record_hit_count(key);

        let is_fresh = match inner.entries.get(key) {
            Some(slot) => slot.entry.mtime_secs == mtime_secs && slot.entry.raw_len == raw_len,
            None => {
                inner.misses += 1;
                return None;
            }
        };

        if !is_fresh {
            inner.remove_entry(key);
            inner.evictions += 1;
            inner.misses += 1;
            return None;
        }

        let seq = inner.next_seq();
        let slot = inner.entries.get_mut(key)?;
        let old_seq = slot.last_access;
        slot.last_access = seq;
        let cloned = slot.entry.clone();
        inner.lru_order.remove(&old_seq);
        inner.lru_order.insert(seq, key.clone());
        inner.hits += 1;
        Some(cloned)
    }

    /// Admits `entry` under `key` when the cache is enabled, `entry.bytes.len()` fits
    /// within both `max_file_bytes` and `max_total_bytes`, and `key`'s hit count meets
    /// `min_hits`. Evicts least-recently-used entries until `entry` fits.
    pub fn maybe_admit(&self, key: HotFileCacheKey, entry: HotFileEntry) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let size = entry.bytes.len();
        if !inner.is_size_eligible(size) {
            return false;
        }
        let hits = inner.hit_counts.get(&key).copied().unwrap_or(0);
        if hits < inner.cfg.min_hits {
            return false;
        }

        // Replacing an existing entry frees its previous footprint first.
        inner.remove_entry(&key);

        while inner.used_bytes.saturating_add(size) > inner.cfg.max_total_bytes {
            if !inner.evict_one_lru() {
                return false;
            }
        }

        let seq = inner.next_seq();
        inner.lru_order.insert(seq, key.clone());
        inner.entries.insert(
            key,
            CachedSlot {
                entry,
                last_access: seq,
            },
        );
        inner.used_bytes = inner.used_bytes.saturating_add(size);
        inner.admitted += 1;
        true
    }

    /// Returns a snapshot of current cache occupancy and hit/eviction counters.
    #[cfg(test)]
    pub fn stats(&self) -> HotFileCacheStats {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        HotFileCacheStats {
            entries: inner.entries.len(),
            used_bytes: inner.used_bytes,
            max_total_bytes: inner.cfg.max_total_bytes,
            hits: inner.hits,
            misses: inner.misses,
            admitted: inner.admitted,
            evictions: inner.evictions,
        }
    }

    /// Updates cache configuration on hot-reload, clearing entries if disabled or
    /// evicting oversized/LRU entries if the memory budget shrank.
    pub fn reconfigure(&self, cfg: HotFileCacheConfig) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.cfg = HotFileCacheConfig {
            min_hits: cfg.min_hits.max(1),
            ..cfg
        };
        if !inner.cfg.enabled || inner.cfg.max_total_bytes == 0 {
            inner.clear_entries();
            inner.hit_counts.clear();
            return;
        }

        // Evict entries that exceed the new per-file limit first.
        let oversized: Vec<HotFileCacheKey> = inner
            .entries
            .iter()
            .filter(|(_, slot)| slot.entry.bytes.len() > inner.cfg.max_file_bytes)
            .map(|(k, _)| k.clone())
            .collect();
        for key in oversized {
            if inner.remove_entry(&key).is_some() {
                inner.evictions += 1;
            }
        }

        // Evict LRU entries until total usage fits within the new budget.
        while inner.used_bytes > inner.cfg.max_total_bytes {
            if !inner.evict_one_lru() {
                break;
            }
        }
    }

    #[cfg(test)]
    fn hit_tracker_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .hit_counts
            .len()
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
}
