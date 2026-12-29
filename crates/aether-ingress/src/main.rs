mod acme;
mod cache;
mod certs;
mod coordinator;
mod h2;
mod hpack;
mod proxy;
mod sni;
mod static_files;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use aether_common::system::config::{AetherConfig, get_config_path, validate_daemon_config};
use aether_common::system::ingress::{IngressCertMode, IngressSecurityHeaders};
use aether_common::system::yaml;
use webergency_stack_core::net::TcpListener as AsyncTcpListener;
use webergency_stack_core::net::tls::{
    GROUP_SECP256R1, GROUP_X25519, GROUP_X25519MLKEM768, ServerCertResolver,
    TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TlsAcceptor, TlsIdentityKey, TlsServerConfig,
};
use webergency_stack_core::rt;

use crate::acme::{ACME_RENEWAL_CHECK_INTERVAL_SECS, new_challenge_store, renew_domains_once};
use crate::cache::{HotFileCache, HotFileCacheConfig};
use crate::certs::IngressCertResolver;
use crate::coordinator::{IngressCoordinator, run_control_server};
use crate::proxy::{ConnStream, ProxyConfig, RouteTable, handle_http_connection};
use crate::sni::{peek_client_hello_sni, relay_tcp_bidirectional};

pub(crate) fn build_tls_server_config(
    boot_chain: Vec<Vec<u8>>,
    boot_key: impl Into<webergency_stack_core::net::tls::TlsIdentityKey>,
    resolver: Option<Arc<dyn ServerCertResolver>>,
    sec: &IngressSecurityHeaders,
) -> TlsServerConfig {
    let mut tls_cfg = TlsServerConfig::new(boot_chain, boot_key)
        .with_alpn_protocols(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .with_tls12(sec.tls_allow_v12)
        .with_prefer_server_ciphers(sec.tls_prefer_server_ciphers)
        .with_tls12_cipher_suites(vec![
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]);
    tls_cfg = if sec.tls_session_resumption {
        tls_cfg
            .with_session_tickets(true) // TLS 1.3 psk_dhe_ke rotating-STEK only (TLS 1.2 RFC 5077 stays off in core)
            .with_tls12_session_cache(
                sec.tls_session_cache_capacity,
                sec.tls_session_cache_ttl_secs,
            )
    } else {
        tls_cfg.with_session_resumption(false)
    };
    if let Some(res) = resolver {
        tls_cfg = tls_cfg.with_cert_resolver(res);
    }
    tls_cfg.preferred_cipher_suites = vec![
        TLS_AES_256_GCM_SHA384,
        TLS_CHACHA20_POLY1305_SHA256,
        TLS_AES_128_GCM_SHA256,
    ];
    tls_cfg.supported_groups = vec![
        GROUP_X25519MLKEM768,
        GROUP_X25519,
        GROUP_SECP256R1,
    ];
    tls_cfg
}

/// Maximum duration to wait for active client connections to drain on SIGTERM/SIGINT.
const GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TlsPolicySnapshot {
    pub tls_allow_v12: bool,
    pub tls_prefer_server_ciphers: bool,
    pub tls_session_resumption: bool,
    pub tls_session_cache_ttl_secs: u64,
    pub tls_session_cache_capacity: usize,
}

impl TlsPolicySnapshot {
    pub(crate) fn from_security(sec: &IngressSecurityHeaders) -> Self {
        Self {
            tls_allow_v12: sec.tls_allow_v12,
            tls_prefer_server_ciphers: sec.tls_prefer_server_ciphers,
            tls_session_resumption: sec.tls_session_resumption,
            tls_session_cache_ttl_secs: sec.tls_session_cache_ttl_secs,
            tls_session_cache_capacity: sec.tls_session_cache_capacity,
        }
    }
}

/// Rebuilds and atomically swaps `TlsAcceptor` ONLY when TLS policy toggles changed,
/// preserving live TLS 1.2/1.3 session caches during route/cert/header-only reloads.
pub(crate) fn maybe_reload_tls_acceptor(
    acceptor_lock: &RwLock<Arc<TlsAcceptor>>,
    policy_lock: &Mutex<TlsPolicySnapshot>,
    boot_chain: &[Vec<u8>],
    boot_key: &TlsIdentityKey,
    resolver: Option<Arc<dyn ServerCertResolver>>,
    sec: &IngressSecurityHeaders,
) -> bool {
    let next = TlsPolicySnapshot::from_security(sec);
    let mut current = policy_lock.lock().unwrap_or_else(|p| p.into_inner());
    if *current == next {
        return false;
    }
    let new_cfg = build_tls_server_config(boot_chain.to_vec(), boot_key.clone(), resolver, sec);
    *acceptor_lock.write().unwrap_or_else(|p| p.into_inner()) =
        Arc::new(TlsAcceptor::new(new_cfg));
    *current = next;
    true
}

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);

const SIGHUP: i32 = 1;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;

extern "C" fn handle_signal(_sig: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

extern "C" fn handle_reload_signal(_sig: i32) {
    // Async-signal-safe: single atomic flag flip, zero allocations or syscalls.
    RELOAD_REQUESTED.store(true, Ordering::Release);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }
    unsafe {
        let _ = signal(SIGHUP, handle_reload_signal);
        let _ = signal(SIGINT, handle_signal);
        let _ = signal(SIGTERM, handle_signal);
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

struct CliArgs {
    config_path: PathBuf,
    check_only: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut config_path = get_config_path();
    let mut check_only = false;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" => check_only = true,
            "--config" => {
                let path = args
                    .next()
                    .ok_or_else(|| "Missing path after --config".to_string())?;
                config_path = PathBuf::from(path);
            }
            "--help" | "-h" => {
                println!(
                    "aether-ingress — standalone pure-Rust TLS/SNI ingress proxy\n\n\
                     USAGE:\n  aether-ingress [--config <path>] [--check]\n\n\
                     OPTIONS:\n  --config <path>   Path to aether.yml (default: {})\n  --check           Validate configuration and print summary, then exit\n  -h, --help        Show this help message",
                    get_config_path().display()
                );
                std::process::exit(0);
            }
            other => return Err(format!("Unknown argument '{}'", other)),
        }
    }

    Ok(CliArgs {
        config_path,
        check_only,
    })
}

fn load_config_from_path(path: &Path) -> Result<AetherConfig, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading config '{}': {}", path.display(), e))?;
    let cfg: AetherConfig = yaml::from_yaml_str(&content)
        .map_err(|e| format!("Failed parsing config '{}': {}", path.display(), e))?;
    validate_daemon_config(&cfg)?;
    Ok(cfg)
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn registry_path_for(config: &AetherConfig) -> (PathBuf, PathBuf) {
    let instances_dir = PathBuf::from(&config.instances_path);
    let registry_path = instances_dir
        .parent()
        .map(|p| p.join("instances.json"))
        .unwrap_or_else(|| instances_dir.join("instances.json"));
    (instances_dir, registry_path)
}

fn print_check_summary(cfg: &AetherConfig, table: &RouteTable) {
    println!("Config OK");
    println!("  http_bind: {}", cfg.ingress.http_bind);
    println!("  https_bind: {}", cfg.ingress.https_bind);
    println!("  control_socket: {}", cfg.ingress.control_socket);
    println!(
        "  upstream_connect_timeout_ms: {}",
        cfg.ingress.upstream_connect_timeout_ms
    );
    println!(
        "  upstream_retry_attempts: {}",
        cfg.ingress.upstream_retry_attempts
    );
    println!(
        "  upstream_retry_backoff_ms: {}",
        cfg.ingress.upstream_retry_backoff_ms
    );
    println!(
        "  upstream_hold_timeout_secs: {}",
        cfg.ingress.upstream_hold_timeout_secs
    );
    println!(
        "  upstream_max_held_requests: {}",
        cfg.ingress.upstream_max_held_requests
    );
    println!("  cert_mode: {}", cfg.ingress.cert_mode.as_str());
    println!("  cert_storage_dir: {}", cfg.ingress.cert_storage_dir);
    println!("  custom_certs: {}", cfg.ingress.custom_certs.len());
    println!("  routes: {}", table.route_hosts().len());
    for host in table.route_hosts() {
        println!("    - {}", host);
    }
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[aether-ingress] {}", e);
            std::process::exit(1);
        }
    };

    let cfg = match load_config_from_path(&args.config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[aether-ingress] ERROR: {}", e);
            std::process::exit(1);
        }
    };

    let (instances_dir, registry_path) = registry_path_for(&cfg);
    let initial_table = RouteTable::build(&cfg, &instances_dir, &registry_path);

    if args.check_only {
        print_check_summary(&cfg, &initial_table);
        std::process::exit(0);
    }

    install_signal_handlers();

    let _ = webergency_stack_core::sys::raise_fd_limit(65_536);
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let runtime = match rt::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(32)
        .enable_all()
        .thread_name("ingress-worker")
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[aether-ingress] failed creating runtime: {}", e);
            std::process::exit(1);
        }
    };

    if let Err(e) = runtime.block_on(run_server(args.config_path, cfg, initial_table)) {
        eprintln!("[aether-ingress] fatal error: {}", e);
        std::process::exit(1);
    }
}

async fn run_server(
    config_path: PathBuf,
    initial_cfg: AetherConfig,
    initial_table: RouteTable,
) -> Result<(), String> {
    let resolver = Arc::new(IngressCertResolver::new(&initial_cfg.ingress)?);
    let challenge_store = new_challenge_store();
    let hot_cache = Arc::new(HotFileCache::from_security(&initial_cfg.ingress.security));
    let coordinator = Arc::new(IngressCoordinator::new(initial_table, Arc::clone(&hot_cache)));
    // Prevent random-SNI DoS keygen/disk exhaustion by minting Self-CA certs only for configured hosts.
    {
        let coord_for_cert = Arc::clone(&coordinator);
        resolver.set_allow_mint_predicate(Arc::new(move |host: &str| {
            host == "localhost" || coord_for_cert.routes_snapshot().match_route(host).is_some()
        }));
    }
    let live_cfg = Arc::new(RwLock::new(initial_cfg.clone()));

    let http_bind = initial_cfg.ingress.http_bind.clone();
    let https_bind = initial_cfg.ingress.https_bind.clone();
    let control_socket_path = {
        if let Ok(env_path) = std::env::var("AETHER_INGRESS_SOCKET")
            && !env_path.trim().is_empty()
        {
            PathBuf::from(env_path.trim())
        } else {
            PathBuf::from(&initial_cfg.ingress.control_socket)
        }
    };

    // Bootstrap default fallback identity for TlsServerConfig; actual SNI resolution
    // is handled dynamically by IngressCertResolver.
    let (boot_chain, boot_key) = resolver
        .mint_self_ca_cert("localhost")
        .or_else(|_| Err("Failed initializing TLS bootstrap identity".to_string()))?;
    let tls_cfg = build_tls_server_config(
        boot_chain.clone(),
        (*boot_key).clone(),
        Some(Arc::clone(&resolver) as Arc<dyn ServerCertResolver>),
        &initial_cfg.ingress.security,
    );
    let tls_acceptor = Arc::new(RwLock::new(Arc::new(TlsAcceptor::new(tls_cfg))));
    let tls_policy = Arc::new(Mutex::new(TlsPolicySnapshot::from_security(
        &initial_cfg.ingress.security,
    )));

    let reload_fn: Arc<dyn Fn(Option<String>, bool) -> usize + Send + Sync> = {
        let cfg_path = config_path.clone();
        let cfg_state = Arc::clone(&live_cfg);
        let coord_state = Arc::clone(&coordinator);
        let resolver_state = Arc::clone(&resolver);
        let hot_cache_state = Arc::clone(&hot_cache);
        let acceptor_state = Arc::clone(&tls_acceptor);
        let policy_state = Arc::clone(&tls_policy);
        let boot_chain_state = boot_chain.clone();
        let boot_key_state = (*boot_key).clone();
        Arc::new(move |reason: Option<String>, wake: bool| {
            match load_config_from_path(&cfg_path) {
                Ok(updated) => {
                    if let Err(e) = resolver_state.update_config(&updated.ingress) {
                        eprintln!("[aether-ingress] cert reload error: {}", e);
                    }
                    hot_cache_state.reconfigure(HotFileCacheConfig::from_security(
                        &updated.ingress.security,
                    ));
                    if maybe_reload_tls_acceptor(
                        &acceptor_state,
                        &policy_state,
                        &boot_chain_state,
                        &boot_key_state,
                        Some(Arc::clone(&resolver_state) as Arc<dyn ServerCertResolver>),
                        &updated.ingress.security,
                    ) {
                        eprintln!(
                            "[aether-ingress] hot-reloaded TLS policy (tls12={}, prefer_server_ciphers={}, resumption={})",
                            updated.ingress.security.tls_allow_v12,
                            updated.ingress.security.tls_prefer_server_ciphers,
                            updated.ingress.security.tls_session_resumption
                        );
                    }
                    *cfg_state.write().unwrap_or_else(|p| p.into_inner()) = updated;
                }
                Err(e) => eprintln!("[aether-ingress] config reload skipped: {}", e),
            }
            let cur_cfg_snap = cfg_state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let (inst_dir, reg_path) = registry_path_for(&cur_cfg_snap);
            let new_table = Arc::new(RouteTable::build(&cur_cfg_snap, &inst_dir, &reg_path));
            let woken = if wake {
                coord_state.replace_routes(new_table)
            } else {
                coord_state.replace_routes_quiet(new_table);
                0
            };
            hot_cache_state.clear_path_cache();
            let reloaded_custom = resolver_state.reload_custom_certs_if_changed();
            if reloaded_custom > 0 {
                eprintln!(
                    "[aether-ingress] hot-reloaded {} custom certificate(s)",
                    reloaded_custom
                );
            }
            if let Some(ref r) = reason {
                eprintln!(
                    "[aether-ingress] reload completed (reason={}, woken={})",
                    r, woken
                );
            }
            woken
        })
    };

    let certs_fn: Arc<dyn Fn(&[String]) + Send + Sync> = {
        let resolver_state = Arc::clone(&resolver);
        Arc::new(move |_domains: &[String]| {
            let reloaded = resolver_state.reload_custom_certs_if_changed();
            if reloaded > 0 {
                eprintln!(
                    "[aether-ingress] IPC hot-reloaded {} custom certificate(s)",
                    reloaded
                );
            }
        })
    };

    let http_listener = AsyncTcpListener::bind(&http_bind)
        .map_err(|e| format!("Failed binding HTTP listener '{}': {}", http_bind, e))?;
    let https_listener = AsyncTcpListener::bind(&https_bind)
        .map_err(|e| format!("Failed binding HTTPS listener '{}': {}", https_bind, e))?;

    let cert_summaries = resolver.list_cert_summaries();
    eprintln!(
        "[aether-ingress] listening HTTP={} HTTPS={} mode={} certs={}",
        http_bind,
        https_bind,
        resolver.cert_mode().as_str(),
        cert_summaries.len()
    );

    // 0. Framed Unix-domain-socket control server (daemon <-> ingress IPC)
    #[cfg(unix)]
    {
        let sock_path = control_socket_path.clone();
        let coord_ipc = Arc::clone(&coordinator);
        let reload_ipc = Arc::clone(&reload_fn);
        let certs_ipc = Arc::clone(&certs_fn);
        rt::spawn(async move {
            if let Err(e) =
                run_control_server(sock_path, coord_ipc, reload_ipc, certs_ipc, &SHUTDOWN_REQUESTED)
                    .await
            {
                eprintln!("[aether-ingress] control socket error: {}", e);
            }
        });
    }

    // 1. Hot-reload watcher for SIGHUP (<50ms) and routine aether.yml/instances.json/PEM mtime checks (2s)
    {
        let cfg_path = config_path.clone();
        let cfg_state = Arc::clone(&live_cfg);
        let coord_state = Arc::clone(&coordinator);
        let resolver_state = Arc::clone(&resolver);
        let reload_watch = Arc::clone(&reload_fn);
        rt::spawn(async move {
            let mut last_cfg_mtime = file_mtime(&cfg_path);
            let (_, init_reg) = registry_path_for(&initial_cfg);
            let mut last_reg_mtime = file_mtime(&init_reg);
            let mut ticks: u32 = 0;

            while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
                rt::sleep(Duration::from_millis(50)).await;
                ticks = ticks.wrapping_add(1);
                let sighup = RELOAD_REQUESTED.swap(false, Ordering::AcqRel);
                if !sighup && ticks % 40 != 0 {
                    continue;
                }

                let cur_cfg_mtime = file_mtime(&cfg_path);
                let mut rebuild = sighup;
                if cur_cfg_mtime != last_cfg_mtime {
                    last_cfg_mtime = cur_cfg_mtime;
                    rebuild = true;
                }

                let cur_cfg_snap = cfg_state
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                let (_, reg_path) = registry_path_for(&cur_cfg_snap);
                let cur_reg_mtime = file_mtime(&reg_path);
                if cur_reg_mtime != last_reg_mtime {
                    last_reg_mtime = cur_reg_mtime;
                    rebuild = true;
                }

                if rebuild {
                    let reason = if sighup {
                        Some("sighup".to_string())
                    } else {
                        None
                    };
                    let woken = reload_watch(reason, true);
                    if sighup {
                        eprintln!(
                            "[aether-ingress] SIGHUP instant reload completed (rev={}, woken={})",
                            coord_state.control_rev(),
                            woken
                        );
                    }
                } else {
                    let reloaded_custom = resolver_state.reload_custom_certs_if_changed();
                    if reloaded_custom > 0 {
                        eprintln!(
                            "[aether-ingress] hot-reloaded {} custom certificate(s)",
                            reloaded_custom
                        );
                    }
                }
            }
        });
    }

    // 2. ACME renewal background task (checks every 6h)
    {
        let cfg_state = Arc::clone(&live_cfg);
        let coord_state = Arc::clone(&coordinator);
        let resolver_state = Arc::clone(&resolver);
        let chall_state = Arc::clone(&challenge_store);
        rt::spawn(async move {
            while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
                let cfg_snap = cfg_state
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .ingress
                    .clone();
                if matches!(cfg_snap.cert_mode, IngressCertMode::Acme | IngressCertMode::Auto) {
                    let domains = coord_state.routes_snapshot().acme_domains();
                    let count =
                        renew_domains_once(&cfg_snap, &resolver_state, &chall_state, &domains).await;
                    if count > 0 {
                        eprintln!("[aether-ingress] renewed {} ACME certificate(s)", count);
                    }
                }
                let mut slept = 0u64;
                while slept < ACME_RENEWAL_CHECK_INTERVAL_SECS
                    && !SHUTDOWN_REQUESTED.load(Ordering::Relaxed)
                {
                    rt::sleep(Duration::from_secs(5)).await;
                    slept += 5;
                }
            }
        });
    }

    // 3. Plain HTTP (:80) listener task (ACME HTTP-01 + optional redirect to HTTPS)
    {
        let cfg_state = Arc::clone(&live_cfg);
        let coord_state = Arc::clone(&coordinator);
        let chall_state = Arc::clone(&challenge_store);
        let hot_cache_state = Arc::clone(&hot_cache);
        rt::spawn(async move {
            while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
                match rt::timeout(Duration::from_millis(250), http_listener.accept()).await {
                    Ok(Ok((sock, peer))) => {
                        let _ = sock.set_nodelay(true);
                        let coord = Arc::clone(&coord_state);
                        let chall = Arc::clone(&chall_state);
                        let pcfg = {
                            let c = cfg_state.read().unwrap_or_else(|p| p.into_inner());
                            ProxyConfig::from_ingress(
                                &c.ingress,
                                Arc::clone(&hot_cache_state),
                                c.ingress.redirect_http_to_https,
                            )
                        };
                        rt::spawn(async move {
                            let _conn_guard = coord.track_connection();
                            handle_http_connection(
                                ConnStream::Tcp(sock),
                                peer.ip().to_string(),
                                false,
                                coord,
                                chall,
                                pcfg,
                            )
                            .await;
                        });
                    }
                    Ok(Err(e)) => {
                        eprintln!("[aether-ingress] HTTP accept error: {}", e);
                        rt::sleep(Duration::from_millis(100)).await;
                    }
                    Err(_) => {}
                }
            }
        });
    }

    // 4. HTTPS (:443) SNI listener loop (L4 passthrough OR L7 TLS termination)
    while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
        match rt::timeout(Duration::from_millis(250), https_listener.accept()).await {
            Ok(Ok((sock, peer))) => {
                let _ = sock.set_nodelay(true);
                let coord = Arc::clone(&coordinator);
                let acceptor = Arc::clone(&tls_acceptor.read().unwrap_or_else(|p| p.into_inner()));
                let chall = Arc::clone(&challenge_store);
                let pcfg = {
                    let c = live_cfg.read().unwrap_or_else(|p| p.into_inner());
                    ProxyConfig::from_ingress(&c.ingress, Arc::clone(&hot_cache), false)
                };
                rt::spawn(async move {
                    let _conn_guard = coord.track_connection();
                    let routes_snap = coord.routes_snapshot();
                    if routes_snap.has_tls_passthrough() {
                        let sni = peek_client_hello_sni(&sock, Duration::from_secs(3)).await;
                        if let Some(ref host) = sni
                            && let Some(target) = routes_snap.tls_passthrough_target(host)
                        {
                            if let Err(e) = relay_tcp_bidirectional(sock, &target).await {
                                eprintln!(
                                    "[aether-ingress] L4 passthrough error for '{}' -> '{}': {}",
                                    host, target, e
                                );
                            }
                            return;
                        }
                    }

                    match acceptor.accept(sock).await {
                        Ok(tls_stream) => {
                            if tls_stream.negotiated_alpn.as_deref() == Some(b"h2") {
                                h2::handle_h2_connection(
                                    ConnStream::Tls(tls_stream),
                                    peer.ip().to_string(),
                                    true,
                                    coord,
                                    chall,
                                    pcfg,
                                )
                                .await;
                            } else {
                                handle_http_connection(
                                    ConnStream::Tls(tls_stream),
                                    peer.ip().to_string(),
                                    true,
                                    coord,
                                    chall,
                                    pcfg,
                                )
                                .await;
                            }
                        }
                        Err(e) => {
                            eprintln!("[aether-ingress] TLS accept error from {}: {}", peer, e);
                        }
                    }
                });
            }
            Ok(Err(e)) => {
                eprintln!("[aether-ingress] HTTPS accept error: {}", e);
                rt::sleep(Duration::from_millis(100)).await;
            }
            Err(_) => {}
        }
    }

    drop(https_listener);
    coordinator.begin_shutdown();
    let active = coordinator.active_connections();
    if active > 0 {
        eprintln!(
            "[aether-ingress] draining {} active connection(s) (timeout={}s)...",
            active,
            GRACEFUL_DRAIN_TIMEOUT.as_secs()
        );
        let remaining = coordinator.wait_for_drain(GRACEFUL_DRAIN_TIMEOUT).await;
        eprintln!("[aether-ingress] drain complete (remaining={})", remaining);
    }
    eprintln!("[aether-ingress] shutting down cleanly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener as StdTcpListener;
    use std::process::Command;
    use webergency_stack_core::security::crypto::p256::P256Keypair;
    use webergency_stack_core::security::crypto::x509::generate_self_signed_p256_cert;

    #[test]
    fn tls_server_config_builder_wires_tls12_toggle_and_cipher_suites() {
        let kp = P256Keypair::generate().unwrap();
        let (cert_der, _) = generate_self_signed_p256_cert("localhost", &["localhost"], &kp);

        let mut sec_on = IngressSecurityHeaders::default();
        sec_on.tls_allow_v12 = true;
        sec_on.tls_prefer_server_ciphers = false;
        sec_on.tls_session_tickets = false;
        sec_on.tls_session_resumption = true;
        let cfg_on = build_tls_server_config(vec![cert_der.clone()], kp.clone(), None, &sec_on);
        assert!(cfg_on.allow_tls12);
        assert!(!cfg_on.prefer_server_ciphers);
        // Legacy tls_session_tickets stays off for TLS 1.2 RFC 5077 in core;
        // tls_session_resumption enables TLS 1.3 rotating-STEK tickets and TLS 1.2 session cache.
        assert!(cfg_on.send_session_tickets);
        assert!(cfg_on.tls12_session_cache.is_some());
        assert_eq!(
            cfg_on.tls12_cipher_suites,
            vec![
                TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ]
        );

        let mut sec_off = sec_on.clone();
        sec_off.tls_allow_v12 = false;
        sec_off.tls_prefer_server_ciphers = true;
        sec_off.tls_session_resumption = false;
        let cfg_off = build_tls_server_config(vec![cert_der], kp, None, &sec_off);
        assert!(!cfg_off.allow_tls12);
        assert!(cfg_off.prefer_server_ciphers);
        assert!(!cfg_off.send_session_tickets);
        assert!(cfg_off.tls12_session_cache.is_none());

        // If OpenSSL is present, verify end-to-end TLS 1.2 accept vs reject wiring.
        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }

        let run_openssl_tls12 = |allow_tls12: bool| -> bool {
            let kp_srv = P256Keypair::generate().unwrap();
            let (cert_srv, _) =
                generate_self_signed_p256_cert("localhost", &["localhost"], &kp_srv);
            let mut sec = IngressSecurityHeaders::default();
            sec.tls_allow_v12 = allow_tls12;
            let cfg = build_tls_server_config(vec![cert_srv], kp_srv, None, &sec);

            let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let res = webergency_stack_core::net::tls::TlsStream::accept(stream, &cfg);
                if let Ok(mut tls) = res {
                    let mut buf = [0u8; 64];
                    let _ = tls.read(&mut buf);
                    let _ = tls.write_all(b"ok");
                    let _ = tls.flush();
                    true
                } else {
                    false
                }
            });

            let mut child = Command::new("openssl")
                .args([
                    "s_client",
                    "-connect",
                    &addr.to_string(),
                    "-tls1_2",
                    "-brief",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(b"ping\n");
            }
            let _ = child.wait();
            handle.join().unwrap()
        };

        assert!(run_openssl_tls12(true), "expected TLS 1.2 accepted when tls_allow_v12=true");
        assert!(!run_openssl_tls12(false), "expected TLS 1.2 rejected when tls_allow_v12=false");
    }

    #[test]
    fn tls_server_config_session_resumption_openssl_interop() {
        use std::process::Stdio;
        use std::time::UNIX_EPOCH;
        use webergency_stack_core::net::tls::{ResolvedServerCert, TlsIdentityKey, TlsStream};

        let openssl_ok = Command::new("openssl")
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !openssl_ok {
            return;
        }

        struct StaticResolver(ResolvedServerCert);
        impl ServerCertResolver for StaticResolver {
            fn resolve(&self, _server_name: Option<&str>) -> Option<ResolvedServerCert> {
                Some(self.0.clone())
            }
        }

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir = std::env::temp_dir().join(format!(
            "aether-ingress-tls-resume-{}-{}",
            std::process::id(),
            stamp
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let _guard = TempDirGuard(tmp_dir.clone());

        let kp = P256Keypair::generate().unwrap();
        let (cert_der, _) = generate_self_signed_p256_cert("localhost", &["localhost"], &kp);
        let resolver: Arc<dyn ServerCertResolver> = Arc::new(StaticResolver((
            vec![cert_der.clone()],
            Arc::new(TlsIdentityKey::from(kp.clone())),
        )));

        let run_one = |cfg: &TlsServerConfig, extra_args: Vec<String>| -> (bool, String) {
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();

            let cli_handle = std::thread::spawn(move || {
                let mut child = Command::new("openssl")
                    .arg("s_client")
                    .arg("-connect")
                    .arg(&addr)
                    .arg("-servername")
                    .arg("localhost")
                    .arg("-ign_eof")
                    .args(&extra_args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
                    let _ = stdin.flush();
                }
                child.wait_with_output().unwrap()
            });

            let (sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut tls = TlsStream::accept(sock, cfg).unwrap();
            let resumed = tls.is_resumed();
            let mut buf = [0u8; 256];
            let n = tls.read(&mut buf).unwrap();
            assert!(n > 0);
            tls.write_all(reply).unwrap();
            let _ = tls.send_close_notify();

            let output = cli_handle.join().unwrap();
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                combined.contains("OK"),
                "openssl s_client failed: status={:?}\n{}",
                output.status,
                combined
            );
            (resumed, combined)
        };

        // 1. Enabled (default): TLS 1.3 and TLS 1.2 both resume across connections.
        let mut sec_on = IngressSecurityHeaders::default();
        sec_on.tls_allow_v12 = true;
        sec_on.tls_session_resumption = true;
        sec_on.tls_session_tickets = false;
        let cfg_on = build_tls_server_config(
            vec![cert_der.clone()],
            kp.clone(),
            Some(Arc::clone(&resolver)),
            &sec_on,
        );

        let sess13_on = tmp_dir.join("tls13_on.pem").to_str().unwrap().to_string();
        let (r1, out1) = run_one(&cfg_on, vec!["-tls1_3".into(), "-sess_out".into(), sess13_on.clone()]);
        assert!(!r1, "TLS 1.3 initial handshake must not be resumed");
        assert!(out1.contains("New, TLSv1.3"), "TLS 1.3 initial output:\n{}", out1);

        let (r2, out2) = run_one(&cfg_on, vec!["-tls1_3".into(), "-sess_in".into(), sess13_on]);
        assert!(r2, "TLS 1.3 resumed handshake must report resumed=true");
        assert!(out2.contains("Reused, TLSv1.3"), "TLS 1.3 resumed output:\n{}", out2);

        let sess12_on = tmp_dir.join("tls12_on.pem").to_str().unwrap().to_string();
        let (r1, out1) = run_one(&cfg_on, vec!["-tls1_2".into(), "-sess_out".into(), sess12_on.clone()]);
        assert!(!r1, "TLS 1.2 initial handshake must not be resumed");
        assert!(out1.contains("New, TLSv1.2"), "TLS 1.2 initial output:\n{}", out1);

        let (r2, out2) = run_one(&cfg_on, vec!["-tls1_2".into(), "-sess_in".into(), sess12_on]);
        assert!(r2, "TLS 1.2 resumed handshake must report resumed=true");
        assert!(out2.contains("Reused, TLSv1.2"), "TLS 1.2 resumed output:\n{}", out2);

        // 2. Disabled: both TLS 1.3 and TLS 1.2 perform full handshakes (no reuse).
        let mut sec_off = sec_on;
        sec_off.tls_session_resumption = false;
        let cfg_off = build_tls_server_config(vec![cert_der], kp, Some(resolver), &sec_off);

        let sess13_off = tmp_dir.join("tls13_off.pem");
        let sess13_off_s = sess13_off.to_str().unwrap().to_string();
        let (r1, _) = run_one(&cfg_off, vec!["-tls1_3".into(), "-sess_out".into(), sess13_off_s.clone()]);
        assert!(!r1);
        if sess13_off.exists() {
            let (r2, out2) = run_one(&cfg_off, vec!["-tls1_3".into(), "-sess_in".into(), sess13_off_s]);
            assert!(!r2, "TLS 1.3 must not resume when tls_session_resumption=false");
            assert!(!out2.contains("Reused, TLSv1.3"), "unexpected TLS 1.3 reuse:\n{}", out2);
        }

        let sess12_off = tmp_dir.join("tls12_off.pem");
        let sess12_off_s = sess12_off.to_str().unwrap().to_string();
        let (r1, _) = run_one(&cfg_off, vec!["-tls1_2".into(), "-sess_out".into(), sess12_off_s.clone()]);
        assert!(!r1);
        if sess12_off.exists() {
            let (r2, out2) = run_one(&cfg_off, vec!["-tls1_2".into(), "-sess_in".into(), sess12_off_s]);
            assert!(!r2, "TLS 1.2 must not resume when tls_session_resumption=false");
            assert!(!out2.contains("Reused, TLSv1.2"), "unexpected TLS 1.2 reuse:\n{}", out2);
        }
    }

    #[test]
    fn live_tls_policy_reload_swaps_only_on_policy_change() {
        let kp = P256Keypair::generate().unwrap();
        let (cert_der, _) = generate_self_signed_p256_cert("localhost", &["localhost"], &kp);
        let boot_chain = vec![cert_der];
        let boot_key = TlsIdentityKey::from(kp);

        let mut sec = IngressSecurityHeaders::default();
        sec.tls_allow_v12 = true;
        sec.tls_session_resumption = true;

        let initial_cfg =
            build_tls_server_config(boot_chain.clone(), boot_key.clone(), None, &sec);
        let initial_arc = Arc::new(TlsAcceptor::new(initial_cfg));
        let acceptor_lock = RwLock::new(Arc::clone(&initial_arc));
        let policy_lock = Mutex::new(TlsPolicySnapshot::from_security(&sec));

        // Non-TLS change (e.g. referrer_policy / HSTS) must NOT swap acceptor or drop session cache.
        let mut sec_non_tls = sec.clone();
        sec_non_tls.hsts_max_age = 3600;
        sec_non_tls.referrer_policy = Some("no-referrer".to_string());
        assert!(!maybe_reload_tls_acceptor(
            &acceptor_lock,
            &policy_lock,
            &boot_chain,
            &boot_key,
            None,
            &sec_non_tls,
        ));
        assert!(Arc::ptr_eq(
            &initial_arc,
            &acceptor_lock.read().unwrap(),
        ));

        // TLS policy toggle MUST rebuild and swap acceptor.
        let mut sec_tls_changed = sec_non_tls.clone();
        sec_tls_changed.tls_allow_v12 = false;
        sec_tls_changed.tls_session_resumption = false;
        assert!(maybe_reload_tls_acceptor(
            &acceptor_lock,
            &policy_lock,
            &boot_chain,
            &boot_key,
            None,
            &sec_tls_changed,
        ));
        assert!(!Arc::ptr_eq(
            &initial_arc,
            &acceptor_lock.read().unwrap(),
        ));
        let snap = policy_lock.lock().unwrap().clone();
        assert!(!snap.tls_allow_v12);
        assert!(!snap.tls_session_resumption);

        // Repeating the same TLS policy must be a no-op again.
        let second_arc = Arc::clone(&acceptor_lock.read().unwrap());
        assert!(!maybe_reload_tls_acceptor(
            &acceptor_lock,
            &policy_lock,
            &boot_chain,
            &boot_key,
            None,
            &sec_tls_changed,
        ));
        assert!(Arc::ptr_eq(&second_arc, &acceptor_lock.read().unwrap()));
    }
}
