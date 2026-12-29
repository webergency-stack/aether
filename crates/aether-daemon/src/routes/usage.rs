#![allow(unused_parens)]

use crate::auth::{Caller, forbidden};
use crate::state::{DaemonState, read_state};
use crate::web::{IntoResponse, Json, Request, Response, State};
use aether_common::system;
use std::sync::{Arc, RwLock};
use webergency_stack_core::json;

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn query_param(req: &Request, key: &str) -> Option<String> {
    let q = req.uri().query()?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && percent_decode(k) == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn aggregate_global_quota(
    quota: &system::TaskQuotaTracker,
    summaries: &[system::TenantUsageSummary],
    policy: &system::TaskPolicy,
) -> webergency_stack_core::codec::ConfigValue {
    let mut tenants = std::collections::BTreeSet::new();
    for (t, _) in quota.all_tenant_active_sessions() {
        tenants.insert(t);
    }
    for s in summaries {
        tenants.insert(s.tenant_id.clone());
    }
    for t in policy.tenant_overrides.keys() {
        tenants.insert(t.clone());
    }

    let mut active_runs: u64 = 0;
    let mut active_sessions: u64 = 0;
    let mut reserved_cpu: f64 = 0.0;
    let mut reserved_memory_mb: u64 = 0;
    let mut runs_last_minute: u64 = 0;
    let mut global_active_runs: u64 = 0;

    for t in &tenants {
        let snap = quota.snapshot(t, policy);
        active_runs += snap.get("activeRuns").and_then(|v| v.as_u64()).unwrap_or(0);
        active_sessions += snap
            .get("activeSessions")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        reserved_cpu += snap
            .get("reservedCpu")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        reserved_memory_mb += snap
            .get("reservedMemoryMb")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        runs_last_minute += snap
            .get("runsLastMinute")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        global_active_runs = snap
            .get("globalActiveRuns")
            .and_then(|v| v.as_u64())
            .unwrap_or(global_active_runs);
    }

    if tenants.is_empty() {
        let base = quota.snapshot("default", policy);
        global_active_runs = base
            .get("globalActiveRuns")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
    }

    json!({
        "tenantId": "*",
        "activeRuns": active_runs,
        "maxConcurrentRuns": policy.max_global_concurrent_tasks,
        "activeSessions": active_sessions,
        "maxSessions": policy.max_tenant_sessions,
        "reservedCpu": reserved_cpu,
        "maxTotalCpu": policy.max_tenant_cpu,
        "reservedMemoryMb": reserved_memory_mb,
        "maxTotalMemoryMb": policy.max_tenant_memory_mb,
        "runsLastMinute": runs_last_minute,
        "runsPerMinuteLimit": policy.tenant_runs_per_minute,
        "globalActiveRuns": global_active_runs,
        "maxGlobalConcurrentRuns": policy.max_global_concurrent_tasks
    })
}

pub async fn handle_usage_summary(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    req: Request,
) -> Response {
    let requested_tenant = query_param(&req, "tenant").filter(|t| !t.trim().is_empty());
    let from_secs = query_param(&req, "from").and_then(|s| s.parse::<u64>().ok());
    let to_secs = query_param(&req, "to").and_then(|s| s.parse::<u64>().ok());

    let effective_filter = match requested_tenant {
        Some(t) => {
            if !caller.can_access_tenant(&t) {
                return forbidden();
            }
            Some(t)
        }
        None if caller.is_global_scope() => None,
        None => Some(caller.tenant_id().to_string()),
    };

    let (metering, quota) = {
        let s = read_state(&state);
        (s.metering.clone(), s.task_quota.clone())
    };
    let policy = system::load_daemon_config().task_policy;
    let summaries = metering.summarize(effective_filter.as_deref(), from_secs, to_secs);
    let quota_snap = match effective_filter.as_deref() {
        Some(t) => quota.snapshot(t, &policy),
        None => aggregate_global_quota(&quota, &summaries, &policy),
    };

    Json(json!({
        "success": true,
        "summaries": summaries,
        "quota": quota_snap
    }))
    .into_response()
}

pub async fn handle_usage_receipts(
    State(state): State<Arc<RwLock<DaemonState>>>,
    caller: Caller,
    req: Request,
) -> Response {
    let requested_tenant = query_param(&req, "tenant").filter(|t| !t.trim().is_empty());
    let limit = query_param(&req, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100);

    let effective_filter = match requested_tenant {
        Some(t) => {
            if !caller.can_access_tenant(&t) {
                return forbidden();
            }
            Some(t)
        }
        None if caller.is_global_scope() => None,
        None => Some(caller.tenant_id().to_string()),
    };

    let metering = read_state(&state).metering.clone();
    let receipts = metering.recent_receipts(effective_filter.as_deref(), limit);
    Json(json!({
        "success": true,
        "receipts": receipts
    }))
    .into_response()
}
