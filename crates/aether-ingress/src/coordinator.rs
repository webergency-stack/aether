use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use aether_common::system::ingress::normalize_ingress_host;
use aether_common::system::ingress_ipc::{
    IngressControlAck, IngressControlMsg, IngressRuntimeStats, IngressServiceState,
    MAX_IPC_FRAME_BYTES, encode_ipc_frame,
};
use webergency_stack_core::codec::{ConfigValue, FromJson, json as core_json};
use webergency_stack_core::net::{UnixListener, UnixStream};
use webergency_stack_core::rt;

use crate::cache::HotFileCache;
use crate::proxy::{ConnStream, RouteTable};

/// Maximum idle HTTP/1.1 keep-alive connections cached per upstream URL.
pub const UPSTREAM_POOL_MAX_IDLE_PER_HOST: usize = 16;

/// Maximum idle HTTP/1.1 keep-alive connections cached across all upstreams.
pub const UPSTREAM_POOL_MAX_IDLE_TOTAL: usize = 256;

/// Maximum time an idle upstream connection may sit in the pool before expiring.
pub const UPSTREAM_POOL_IDLE_TTL: Duration = Duration::from_secs(30);

struct PooledConn {
    stream: ConnStream,
    idle_since: Instant,
}

#[derive(Default)]
struct PoolInner {
    by_url: HashMap<String, Vec<PooledConn>>,
    total: usize,
}

/// Thread-safe idle HTTP/1.1 keep-alive connection pool for plain TCP local upstreams.
pub struct UpstreamPool {
    inner: Mutex<PoolInner>,
}

impl Default for UpstreamPool {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamPool {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(PoolInner::default()),
        }
    }

    /// Takes the most-recently-used non-expired, non-closed idle connection for `url`.
    pub fn take(&self, url: &str) -> Option<ConnStream> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut removed = 0usize;
        let mut chosen = None;
        let mut remove_bucket = false;
        if let Some(bucket) = inner.by_url.get_mut(url) {
            let before = bucket.len();
            bucket.retain(|c| c.idle_since.elapsed() <= UPSTREAM_POOL_IDLE_TTL);
            removed += before - bucket.len();
            while let Some(entry) = bucket.pop() {
                removed += 1;
                if entry.stream.is_idle_usable() {
                    chosen = Some(entry.stream);
                    break;
                }
            }
            remove_bucket = bucket.is_empty();
        }
        if remove_bucket {
            inner.by_url.remove(url);
        }
        inner.total = inner.total.saturating_sub(removed);
        chosen
    }

    /// Returns a clean, reusable plain-TCP upstream connection to the idle pool.
    pub fn put(&self, url: &str, stream: ConnStream) {
        if !stream.is_poolable() || !stream.is_idle_usable() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut removed = 0usize;
        if let Some(bucket) = inner.by_url.get_mut(url) {
            let before = bucket.len();
            bucket.retain(|c| c.idle_since.elapsed() <= UPSTREAM_POOL_IDLE_TTL);
            removed += before - bucket.len();
            if bucket.len() >= UPSTREAM_POOL_MAX_IDLE_PER_HOST {
                bucket.remove(0);
                removed += 1;
            }
        }
        inner.total = inner.total.saturating_sub(removed);
        if inner.total >= UPSTREAM_POOL_MAX_IDLE_TOTAL {
            return;
        }
        inner
            .by_url
            .entry(url.to_string())
            .or_default()
            .push(PooledConn {
                stream,
                idle_since: Instant::now(),
            });
        inner.total += 1;
    }

    /// Evicts all pooled idle connections for a single upstream URL.
    pub fn evict_url(&self, url: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(removed) = inner.by_url.remove(url) {
            inner.total = inner.total.saturating_sub(removed.len());
        }
    }

    /// Drops every pooled idle connection immediately.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.by_url.clear();
        inner.total = 0;
    }

    #[cfg(test)]
    pub fn idle_count(&self, url: &str) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .by_url
            .get(url)
            .map(|b| b.len())
            .unwrap_or(0)
    }
}

/// RAII guard decrementing `IngressCoordinator::active_connections` when a client task exits.
pub struct ActiveConnGuard {
    coord: Arc<IngressCoordinator>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.coord.active_connections.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.coord.drain_wait.notify_all();
        }
    }
}

/// Passive cooldown applied to an upstream URL after a retryable connection failure.
const UPSTREAM_DEGRADED_COOLDOWN: Duration = Duration::from_secs(2);

/// Maximum lifetime of a `Starting` / `Draining` / `Stopped` state entry before auto-expiring.
const SERVICE_STATE_MAX_AGE: Duration = Duration::from_secs(60);

/// Hard upper bound on per-host `VersionWait` entries to prevent unbounded memory growth
/// under wildcard routes / random Host headers.
const MAX_HOST_WAITERS: usize = 4096;

/// Race-free generation counter + async waker list guaranteeing zero lost wakeups.
pub struct VersionWait {
    state: Mutex<(u64, Vec<Waker>)>,
}

impl Default for VersionWait {
    fn default() -> Self {
        Self::new()
    }
}

impl VersionWait {
    pub fn new() -> Self {
        Self {
            state: Mutex::new((0, Vec::new())),
        }
    }

    pub fn version(&self) -> u64 {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).0
    }

    pub fn has_waiters(&self) -> bool {
        !self.state.lock().unwrap_or_else(|p| p.into_inner()).1.is_empty()
    }

    /// Increments the generation counter and wakes every waiting task.
    /// Returns the number of wakers notified.
    pub fn notify_all(&self) -> usize {
        let wakers: Vec<Waker> = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.0 = st.0.wrapping_add(1);
            std::mem::take(&mut st.1)
        };
        let count = wakers.len();
        for w in wakers {
            w.wake();
        }
        count
    }

    /// Resolves immediately if `current_version != seen`, otherwise waits until the next notification.
    pub fn wait_since(&self, seen: u64) -> impl Future<Output = u64> + '_ {
        struct WaitFuture<'a> {
            wait: &'a VersionWait,
            seen: u64,
        }

        impl Future for WaitFuture<'_> {
            type Output = u64;

            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
                let mut st = self.wait.state.lock().unwrap_or_else(|p| p.into_inner());
                if st.0 != self.seen {
                    return Poll::Ready(st.0);
                }
                let waker = cx.waker();
                if !st.1.iter().any(|existing| existing.will_wake(waker)) {
                    st.1.push(waker.clone());
                }
                Poll::Pending
            }
        }

        WaitFuture { wait: self, seen }
    }
}

/// RAII guard decrementing `IngressCoordinator::held_count` when a held request exits.
pub struct HeldRequestGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for HeldRequestGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Debug)]
struct ServiceLifecycleEntry {
    #[allow(dead_code)]
    instance_id: String,
    state: IngressServiceState,
    upstreams: Vec<String>,
    updated_at: Instant,
}

/// Shared runtime coordinator linking the Unix-socket control server,
/// route table hot-reloads, upstream passive health cooldowns, and held-request wakeups.
pub struct IngressCoordinator {
    routes: RwLock<Arc<RouteTable>>,
    service_states: RwLock<HashMap<String, ServiceLifecycleEntry>>,
    host_waits: RwLock<HashMap<String, Arc<VersionWait>>>,
    global_wait: Arc<VersionWait>,
    degraded_upstreams: RwLock<HashMap<String, Instant>>,
    held_count: AtomicUsize,
    control_rev: AtomicU64,
    total_retried: AtomicU64,
    total_held: AtomicU64,
    total_held_woken: AtomicU64,
    total_held_timed_out: AtomicU64,
    started_at: Instant,
    hot_cache: Arc<HotFileCache>,
    upstream_pool: Arc<UpstreamPool>,
    active_connections: AtomicUsize,
    shutting_down: AtomicBool,
    drain_wait: VersionWait,
}

impl IngressCoordinator {
    pub fn new(initial_routes: RouteTable, hot_cache: Arc<HotFileCache>) -> Self {
        Self {
            routes: RwLock::new(Arc::new(initial_routes)),
            service_states: RwLock::new(HashMap::new()),
            host_waits: RwLock::new(HashMap::new()),
            global_wait: Arc::new(VersionWait::new()),
            degraded_upstreams: RwLock::new(HashMap::new()),
            held_count: AtomicUsize::new(0),
            control_rev: AtomicU64::new(0),
            total_retried: AtomicU64::new(0),
            total_held: AtomicU64::new(0),
            total_held_woken: AtomicU64::new(0),
            total_held_timed_out: AtomicU64::new(0),
            started_at: Instant::now(),
            hot_cache,
            upstream_pool: Arc::new(UpstreamPool::new()),
            active_connections: AtomicUsize::new(0),
            shutting_down: AtomicBool::new(false),
            drain_wait: VersionWait::new(),
        }
    }

    pub fn upstream_pool(&self) -> &Arc<UpstreamPool> {
        &self.upstream_pool
    }

    pub fn track_connection(self: &Arc<Self>) -> ActiveConnGuard {
        self.active_connections.fetch_add(1, Ordering::AcqRel);
        ActiveConnGuard {
            coord: Arc::clone(self),
        }
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    /// Marks the ingress as draining, clears idle pooled upstream sockets, and wakes
    /// all held-request and drain waiters so shutdown proceeds promptly.
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.upstream_pool.clear();
        self.drain_wait.notify_all();
        self.global_wait.notify_all();
        let waiters: Vec<Arc<VersionWait>> = self
            .host_waits
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for w in waiters {
            w.notify_all();
        }
    }

    /// Waits up to `timeout` for all tracked client connections to finish draining.
    /// Returns the number of connections still active when returning.
    pub async fn wait_for_drain(&self, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        loop {
            let ver = self.drain_wait.version();
            let cur = self.active_connections();
            if cur == 0 {
                return 0;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return cur;
            }
            let _ = rt::timeout(rem, self.drain_wait.wait_since(ver)).await;
        }
    }

    #[cfg(test)]
    pub fn for_test(table: RouteTable) -> Arc<Self> {
        Arc::new(Self::new(table, Arc::new(HotFileCache::default())))
    }

    pub fn routes_snapshot(&self) -> Arc<RouteTable> {
        Arc::clone(&self.routes.read().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn control_rev(&self) -> u64 {
        self.control_rev.load(Ordering::Acquire)
    }

    /// Atomically swaps the live [`RouteTable`], clears stale `Stopped` entries for hosts
    /// now present in the new table, prunes expired cooldowns and idle waiters, and bumps
    /// `control_rev` WITHOUT waking waiters yet.
    pub fn replace_routes_quiet(&self, new_table: Arc<RouteTable>) {
        self.service_states
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|host, entry| {
                !(entry.state == IngressServiceState::Stopped
                    && new_table.match_route(host).is_some())
            });
        *self.routes.write().unwrap_or_else(|p| p.into_inner()) = new_table;
        self.control_rev.fetch_add(1, Ordering::AcqRel);

        let now = Instant::now();
        self.degraded_upstreams
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, exp| *exp > now);

        self.host_waits
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, w| Arc::strong_count(w) > 1 || w.has_waiters());
    }

    /// Atomically swaps the live [`RouteTable`] and wakes every held waiter so retries run immediately.
    pub fn replace_routes(&self, new_table: Arc<RouteTable>) -> usize {
        self.replace_routes_quiet(new_table);

        let mut woken = self.global_wait.notify_all();
        let waiters: Vec<Arc<VersionWait>> = self
            .host_waits
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        for w in waiters {
            woken += w.notify_all();
        }
        woken
    }

    /// Records a daemon-pushed lifecycle state without waking waiters yet, returning
    /// the normalized host list.
    pub fn set_service_state_quiet(
        &self,
        instance_id: String,
        hosts: &[String],
        state: IngressServiceState,
        upstreams: Vec<String>,
    ) -> Vec<String> {
        let now = Instant::now();
        let mut norm_hosts = Vec::with_capacity(hosts.len());
        for h in hosts {
            let nh = normalize_ingress_host(h);
            if !nh.is_empty() && !norm_hosts.contains(&nh) {
                norm_hosts.push(nh);
            }
        }

        if state == IngressServiceState::Stopped {
            for u in &upstreams {
                self.upstream_pool.evict_url(u);
            }
        }
        if state == IngressServiceState::Ready {
            let mut deg = self
                .degraded_upstreams
                .write()
                .unwrap_or_else(|p| p.into_inner());
            for u in &upstreams {
                deg.remove(u);
            }
        }

        {
            let mut states = self
                .service_states
                .write()
                .unwrap_or_else(|p| p.into_inner());
            for nh in &norm_hosts {
                if state == IngressServiceState::Stopped
                    && let Some(prev) = states.get(nh)
                {
                    for old_u in &prev.upstreams {
                        self.upstream_pool.evict_url(old_u);
                    }
                }
                let stored_upstreams = if state == IngressServiceState::Stopped {
                    Vec::new()
                } else {
                    upstreams.clone()
                };
                states.insert(
                    nh.clone(),
                    ServiceLifecycleEntry {
                        instance_id: instance_id.clone(),
                        state,
                        upstreams: stored_upstreams,
                        updated_at: now,
                    },
                );
            }
        }

        self.control_rev.fetch_add(1, Ordering::AcqRel);
        norm_hosts
    }

    /// Wakes all waiters registered for `norm_hosts` plus the fallback `global_wait`.
    pub fn wake_hosts(&self, norm_hosts: &[String]) -> usize {
        let mut woken = 0usize;
        let waiters: Vec<Arc<VersionWait>> = {
            let hw = self.host_waits.read().unwrap_or_else(|p| p.into_inner());
            norm_hosts
                .iter()
                .filter_map(|nh| hw.get(nh).cloned())
                .collect()
        };
        for w in waiters {
            woken += w.notify_all();
        }
        woken += self.global_wait.notify_all();
        woken
    }

    /// Records a daemon-pushed lifecycle state for one or more hosts and wakes waiters on
    /// `Ready` or `Stopped` transitions.
    #[cfg(test)]
    pub fn apply_service_state(
        &self,
        instance_id: String,
        hosts: &[String],
        state: IngressServiceState,
        upstreams: Vec<String>,
    ) -> usize {
        let norm_hosts = self.set_service_state_quiet(instance_id, hosts, state, upstreams);
        if matches!(state, IngressServiceState::Ready | IngressServiceState::Stopped) {
            self.wake_hosts(&norm_hosts)
        } else {
            0
        }
    }

    /// Returns the active lifecycle state and IPC-supplied upstreams for a normalized host,
    /// expiring stale `Starting`/`Draining`/`Stopped` markers automatically.
    pub fn host_state(&self, norm_host: &str) -> Option<(IngressServiceState, Vec<String>)> {
        let entry = self
            .service_states
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(norm_host)?
            .clone();
        if matches!(
            entry.state,
            IngressServiceState::Starting
                | IngressServiceState::Draining
                | IngressServiceState::Stopped
        ) && entry.updated_at.elapsed() > SERVICE_STATE_MAX_AGE
        {
            return None;
        }
        Some((entry.state, entry.upstreams))
    }

    /// Returns (creating if needed) the per-host [`VersionWait`], bounded to `MAX_HOST_WAITERS`.
    pub fn host_waiter(&self, norm_host: &str) -> Arc<VersionWait> {
        if let Some(w) = self
            .host_waits
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(norm_host)
            .cloned()
        {
            return w;
        }
        let mut map = self.host_waits.write().unwrap_or_else(|p| p.into_inner());
        if let Some(w) = map.get(norm_host).cloned() {
            return w;
        }
        if map.len() >= MAX_HOST_WAITERS {
            map.retain(|_, w| Arc::strong_count(w) > 1 || w.has_waiters());
        }
        if map.len() >= MAX_HOST_WAITERS {
            return Arc::clone(&self.global_wait);
        }
        Arc::clone(
            map.entry(norm_host.to_string())
                .or_insert_with(|| Arc::new(VersionWait::new())),
        )
    }

    #[cfg(test)]
    pub fn host_waiter_count(&self) -> usize {
        self.host_waits
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    /// Attempts to reserve a held-request slot under `max_held`.
    pub fn try_acquire_hold(&self, max_held: usize) -> Option<HeldRequestGuard<'_>> {
        if max_held == 0 {
            return None;
        }
        let res = self
            .held_count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < max_held {
                    Some(cur + 1)
                } else {
                    None
                }
            });
        if res.is_ok() {
            self.total_held.fetch_add(1, Ordering::Relaxed);
            Some(HeldRequestGuard {
                counter: &self.held_count,
            })
        } else {
            None
        }
    }

    pub fn mark_upstream_degraded(&self, url: &str) {
        self.upstream_pool.evict_url(url);
        self.degraded_upstreams
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(url.to_string(), Instant::now() + UPSTREAM_DEGRADED_COOLDOWN);
    }

    pub fn is_upstream_degraded(&self, url: &str) -> bool {
        let now = Instant::now();
        let guard = self
            .degraded_upstreams
            .read()
            .unwrap_or_else(|p| p.into_inner());
        match guard.get(url) {
            Some(exp) => *exp > now,
            None => false,
        }
    }

    pub fn clear_upstream_degraded(&self, url: &str) {
        let mut guard = self
            .degraded_upstreams
            .write()
            .unwrap_or_else(|p| p.into_inner());
        guard.remove(url);
    }

    pub fn record_retry(&self) {
        self.total_retried.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_held_woken(&self) {
        self.total_held_woken.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_held_timed_out(&self) {
        self.total_held_timed_out.fetch_add(1, Ordering::Relaxed);
    }

    pub fn runtime_stats(&self) -> IngressRuntimeStats {
        let cache_stats = self.hot_cache.stats();
        let active_routes = self.routes_snapshot().route_hosts().len();
        let mut starting_hosts: Vec<String> = self
            .service_states
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, e)| {
                e.state == IngressServiceState::Starting
                    && e.updated_at.elapsed() <= SERVICE_STATE_MAX_AGE
            })
            .map(|(h, _)| h.clone())
            .collect();
        starting_hosts.sort();

        IngressRuntimeStats {
            pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            control_rev: self.control_rev.load(Ordering::Acquire),
            active_routes,
            held_requests: self.held_count.load(Ordering::Acquire),
            total_retried: self.total_retried.load(Ordering::Relaxed),
            total_held: self.total_held.load(Ordering::Relaxed),
            total_held_woken: self.total_held_woken.load(Ordering::Relaxed),
            total_held_timed_out: self.total_held_timed_out.load(Ordering::Relaxed),
            hot_cache_entries: cache_stats.entries,
            hot_cache_bytes: cache_stats.used_bytes,
            hot_cache_hits: cache_stats.hits,
            starting_hosts,
        }
    }
}

#[cfg(unix)]
async fn read_exact_unix(stream: &mut UnixStream, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = stream.read(buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF on ingress control socket",
            ));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(unix)]
async fn write_all_unix(stream: &mut UnixStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = stream.write(buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "WriteZero on ingress control socket",
            ));
        }
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(unix)]
async fn read_ipc_frame_async(stream: &mut UnixStream) -> Result<Option<ConfigValue>, String> {
    let mut len_buf = [0u8; 4];
    let first = stream
        .read(&mut len_buf[..1])
        .await
        .map_err(|e| format!("IPC read error: {}", e))?;
    if first == 0 {
        return Ok(None);
    }
    read_exact_unix(stream, &mut len_buf[1..])
        .await
        .map_err(|e| format!("IPC length read error: {}", e))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(format!("Invalid IPC frame length {}", len));
    }
    let mut payload = vec![0u8; len];
    read_exact_unix(stream, &mut payload)
        .await
        .map_err(|e| format!("IPC payload read error: {}", e))?;
    let text = std::str::from_utf8(&payload)
        .map_err(|e| format!("IPC payload invalid UTF-8: {}", e))?;
    core_json::parse_json(text)
        .map(Some)
        .map_err(|e| format!("IPC JSON parse failed: {}", e))
}

#[cfg(unix)]
pub async fn run_control_server(
    socket_path: PathBuf,
    coordinator: Arc<IngressCoordinator>,
    reload_fn: Arc<dyn Fn(Option<String>, bool) -> usize + Send + Sync>,
    certs_fn: Arc<dyn Fn(&[String]) + Send + Sync>,
    shutdown: &'static AtomicBool,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&socket_path);

    let listener = UnixListener::bind(&socket_path).map_err(|e| {
        format!(
            "Failed binding ingress control socket '{}': {}",
            socket_path.display(),
            e
        )
    })?;
    let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
    eprintln!(
        "[aether-ingress] control socket listening at {}",
        socket_path.display()
    );

    while !shutdown.load(Ordering::Relaxed) {
        match rt::timeout(Duration::from_millis(500), listener.accept()).await {
            Ok(Ok(mut stream)) => {
                let coord = Arc::clone(&coordinator);
                let reload = Arc::clone(&reload_fn);
                let certs = Arc::clone(&certs_fn);
                rt::spawn(async move {
                    while let Ok(Some(raw)) =
                        rt::timeout(Duration::from_secs(300), read_ipc_frame_async(&mut stream))
                            .await
                            .unwrap_or(Ok(None))
                    {
                        let ack = match IngressControlMsg::from_json(&raw) {
                            Ok(IngressControlMsg::Ping) => IngressControlAck {
                                ok: true,
                                rev: coord.control_rev(),
                                woken: 0,
                                error: None,
                                stats: None,
                            },
                            Ok(IngressControlMsg::Status) => IngressControlAck {
                                ok: true,
                                rev: coord.control_rev(),
                                woken: 0,
                                error: None,
                                stats: Some(coord.runtime_stats()),
                            },
                            Ok(IngressControlMsg::Reload { reason }) => {
                                let woken = reload(reason, true);
                                IngressControlAck {
                                    ok: true,
                                    rev: coord.control_rev(),
                                    woken,
                                    error: None,
                                    stats: None,
                                }
                            }
                            Ok(IngressControlMsg::ServiceState {
                                instance_id,
                                hosts,
                                state,
                                upstreams,
                            }) => {
                                // 1. Update lifecycle state & clear degraded cooldowns FIRST (without waking).
                                let norm_hosts = coord.set_service_state_quiet(
                                    instance_id.clone(),
                                    &hosts,
                                    state,
                                    upstreams,
                                );
                                // 2. Refresh RouteTable quietly BEFORE waking waiters so they see
                                //    both updated state AND updated routes in a single wakeup.
                                let woken = if matches!(
                                    state,
                                    IngressServiceState::Ready | IngressServiceState::Stopped
                                ) {
                                    let _ = reload(
                                        Some(format!(
                                            "service_state:{}:{}",
                                            instance_id,
                                            state.as_str()
                                        )),
                                        false,
                                    );
                                    coord.wake_hosts(&norm_hosts)
                                } else {
                                    0
                                };
                                IngressControlAck {
                                    ok: true,
                                    rev: coord.control_rev(),
                                    woken,
                                    error: None,
                                    stats: None,
                                }
                            }
                            Ok(IngressControlMsg::CertsChanged { domains }) => {
                                let _ = reload(Some("certs_changed".to_string()), false);
                                certs(&domains);
                                IngressControlAck {
                                    ok: true,
                                    rev: coord.control_rev(),
                                    woken: 0,
                                    error: None,
                                    stats: None,
                                }
                            }
                            Err(e) => IngressControlAck {
                                ok: false,
                                rev: coord.control_rev(),
                                woken: 0,
                                error: Some(e.to_string()),
                                stats: None,
                            },
                        };

                        let Ok(frame) = encode_ipc_frame(&webergency_stack_core::codec::ToJson::to_json(&ack))
                        else {
                            break;
                        };
                        if write_all_unix(&mut stream, &frame).await.is_err() {
                            break;
                        }
                    }
                });
            }
            Ok(Err(e)) => {
                eprintln!("[aether-ingress] control socket accept error: {}", e);
                rt::sleep(Duration::from_millis(100)).await;
            }
            Err(_) => {}
        }
    }

    let _ = std::fs::remove_file(&socket_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_common::system::config::AetherConfig;
    use aether_common::system::ingress_ipc::send_ingress_control_msg_at;
    use std::path::Path;

    fn empty_table() -> RouteTable {
        RouteTable::build(
            &AetherConfig::default(),
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        )
    }

    #[test]
    fn version_wait_has_zero_lost_wakeups() {
        let vw = Arc::new(VersionWait::new());
        let seen = vw.version();
        assert_eq!(vw.notify_all(), 0);
        // Notification happened before wait_since(seen) -> resolves immediately.
        let v = rt::block_on(rt::timeout(Duration::from_millis(100), vw.wait_since(seen)))
            .expect("must not hang after prior notify");
        assert_eq!(v, seen + 1);
    }

    #[test]
    fn held_request_guard_enforces_cap_and_releases_on_drop() {
        let coord = IngressCoordinator::for_test(empty_table());
        let g1 = coord.try_acquire_hold(2).unwrap();
        let g2 = coord.try_acquire_hold(2).unwrap();
        assert!(coord.try_acquire_hold(2).is_none());
        assert_eq!(coord.runtime_stats().held_requests, 2);
        drop(g1);
        assert_eq!(coord.runtime_stats().held_requests, 1);
        let g3 = coord.try_acquire_hold(2).unwrap();
        assert_eq!(coord.runtime_stats().total_held, 3);
        drop(g2);
        drop(g3);
        assert_eq!(coord.runtime_stats().held_requests, 0);
    }

    #[test]
    fn degraded_upstream_cooldown_and_clear() {
        let coord = IngressCoordinator::for_test(empty_table());
        let url = "http://10.88.0.5:3000";
        assert!(!coord.is_upstream_degraded(url));
        coord.mark_upstream_degraded(url);
        assert!(coord.is_upstream_degraded(url));
        coord.clear_upstream_degraded(url);
        assert!(!coord.is_upstream_degraded(url));
    }

    #[cfg(unix)]
    #[test]
    fn control_server_handles_ping_status_reload_and_service_state() {
        static STOP: AtomicBool = AtomicBool::new(false);
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        STOP.store(false, Ordering::SeqCst);

        let sock_path = PathBuf::from(format!(
            "/tmp/aether-coord-{}-{}.sock",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&sock_path);

        let coord = IngressCoordinator::for_test(empty_table());
        let reloads = Arc::new(AtomicUsize::new(0));
        let certs_hits = Arc::new(AtomicUsize::new(0));

        let coord_srv = Arc::clone(&coord);
        let reloads_srv = Arc::clone(&reloads);
        let certs_srv = Arc::clone(&certs_hits);
        let sock_srv = sock_path.clone();

        let srv_thread = std::thread::spawn(move || {
            rt::block_on(async move {
                let r_fn: Arc<dyn Fn(Option<String>, bool) -> usize + Send + Sync> =
                    Arc::new(move |_, _| {
                        reloads_srv.fetch_add(1, Ordering::Relaxed);
                        0
                    });
                let c_fn: Arc<dyn Fn(&[String]) + Send + Sync> = Arc::new(move |doms| {
                    certs_srv.fetch_add(doms.len(), Ordering::Relaxed);
                });
                run_control_server(sock_srv, coord_srv, r_fn, c_fn, &STOP)
                    .await
                    .unwrap();
            });
        });

        for _ in 0..50 {
            if sock_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(sock_path.exists(), "control socket should be bound");

        let ping = send_ingress_control_msg_at(&sock_path, &IngressControlMsg::Ping).unwrap();
        assert!(ping.ok);

        let st_start = send_ingress_control_msg_at(
            &sock_path,
            &IngressControlMsg::ServiceState {
                instance_id: "api".to_string(),
                hosts: vec!["api.local".to_string()],
                state: IngressServiceState::Starting,
                upstreams: vec![],
            },
        )
        .unwrap();
        assert!(st_start.ok);
        assert_eq!(
            coord.host_state("api.local").map(|(s, _)| s),
            Some(IngressServiceState::Starting)
        );
        assert_eq!(coord.runtime_stats().starting_hosts, vec!["api.local"]);

        let st_ready = send_ingress_control_msg_at(
            &sock_path,
            &IngressControlMsg::ServiceState {
                instance_id: "api".to_string(),
                hosts: vec!["api.local".to_string()],
                state: IngressServiceState::Ready,
                upstreams: vec!["http://127.0.0.1:9001".to_string()],
            },
        )
        .unwrap();
        assert!(st_ready.ok);
        assert_eq!(
            coord.host_state("api.local"),
            Some((
                IngressServiceState::Ready,
                vec!["http://127.0.0.1:9001".to_string()]
            ))
        );
        assert!(reloads.load(Ordering::Relaxed) >= 1);

        let cert_ack = send_ingress_control_msg_at(
            &sock_path,
            &IngressControlMsg::CertsChanged {
                domains: vec!["a.local".to_string(), "b.local".to_string()],
            },
        )
        .unwrap();
        assert!(cert_ack.ok);
        assert_eq!(certs_hits.load(Ordering::Relaxed), 2);

        let status = send_ingress_control_msg_at(&sock_path, &IngressControlMsg::Status).unwrap();
        assert!(status.ok);
        let stats = status.stats.unwrap();
        assert!(stats.control_rev >= 2);
        assert!(stats.starting_hosts.is_empty());

        STOP.store(true, Ordering::SeqCst);
        srv_thread.join().unwrap();
        assert!(!sock_path.exists(), "socket should be removed on shutdown");
    }

    #[test]
    fn replace_routes_clears_stopped_for_live_hosts_and_prunes_idle_waiters() {
        use aether_common::system::ingress::IngressRoute;

        let coord = IngressCoordinator::for_test(empty_table());
        coord.apply_service_state(
            "api".to_string(),
            &["revived.local".to_string()],
            IngressServiceState::Stopped,
            vec![],
        );
        assert_eq!(
            coord.host_state("revived.local").map(|(s, _)| s),
            Some(IngressServiceState::Stopped)
        );

        // Register many idle host waiters to ensure pruning bounds memory.
        for i in 0..256 {
            let _ = coord.host_waiter(&format!("wild-{}.example.com", i));
        }
        assert!(coord.host_waiter_count() >= 256);

        let mut cfg = AetherConfig::default();
        cfg.ingress.routes.push(IngressRoute {
            host: "revived.local".to_string(),
            upstream: Some("http://127.0.0.1:9009".to_string()),
            ..IngressRoute::default()
        });
        let new_table = Arc::new(RouteTable::build(
            &cfg,
            Path::new("/nonexistent/instances"),
            Path::new("/nonexistent/instances.json"),
        ));
        coord.replace_routes(new_table);

        assert!(
            coord.host_state("revived.local").is_none(),
            "Stopped marker must clear when host reappears in RouteTable"
        );
        assert_eq!(
            coord.host_waiter_count(),
            0,
            "idle host waiters must be pruned on route reload"
        );

        // Even without a route reload, waiter map stays strictly bounded <= MAX_HOST_WAITERS.
        for i in 0..(MAX_HOST_WAITERS + 128) {
            let _ = coord.host_waiter(&format!("flood-{}.example.com", i));
        }
        assert!(coord.host_waiter_count() <= MAX_HOST_WAITERS);
    }
}
