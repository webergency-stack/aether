#!/usr/bin/env bash
set -euo pipefail

AETHER_API_URL="${AETHER_API_URL:-http://127.0.0.1:8585}"
AETHER_API_URL="${AETHER_API_URL%/}"
AETHER_BIN="${AETHER_BIN:-/usr/local/bin/aether}"
AETHER_SMOKE_IMAGE="${AETHER_SMOKE_IMAGE:-docker.io/library/alpine:3.20}"
SKIP_RESTART="${SKIP_RESTART:-0}"
SKIP_SANDBOX="${SKIP_SANDBOX:-0}"

if [[ -z "${AETHER_AUTH_TOKEN:-}" && -r /etc/aether/auth.token ]]; then
  AETHER_AUTH_TOKEN="$(tr -d '[:space:]' < /etc/aether/auth.token)"
fi
AETHER_AUTH_TOKEN="${AETHER_AUTH_TOKEN:-}"

export AETHER_API_URL
if [[ -n "$AETHER_AUTH_TOKEN" ]]; then
  export AETHER_API_TOKEN="$AETHER_AUTH_TOKEN"
fi

# Tracking state for summary table & cleanup
declare -a RESULT_NAMES=()
declare -a RESULT_STATUS=()
declare -a RESULT_DETAILS=()
FAIL_COUNT=0
PASS_COUNT=0
SKIP_COUNT=0

declare -a CLEANUP_SCHEDULES=()
declare -a CLEANUP_JOBS=()
declare -a CLEANUP_CONTAINERS=()
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aether-smoke.XXXXXX")"
SMOKE_LISTENER_PID=""
SMOKE_ISOLATION="oci"

record_result() {
  local name="$1"
  local status="$2"
  local detail="$3"
  RESULT_NAMES+=("$name")
  RESULT_STATUS+=("$status")
  RESULT_DETAILS+=("$detail")
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
    SKIP) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
  esac
  printf '[%s] %s: %s\n' "$status" "$name" "$detail"
}

api_request() {
  local method="$1"
  local path="$2"
  local body="${3:-}"
  local out_file="$TMP_DIR/resp_body.json"
  local status_file="$TMP_DIR/resp_status.txt"
  local -a curl_args=(
    -sS
    -X "$method"
    -o "$out_file"
    -w "%{http_code}"
    --max-time 60
  )
  if [[ -n "$AETHER_AUTH_TOKEN" ]]; then
    curl_args+=(-H "Authorization: Bearer ${AETHER_AUTH_TOKEN}")
  fi
  if [[ -n "$body" ]]; then
    curl_args+=(-H "Content-Type: application/json" --data "$body")
  fi
  local code
  code="$(curl "${curl_args[@]}" "${AETHER_API_URL}${path}" 2>"$TMP_DIR/curl_err.txt" || echo "000")"
  printf '%s' "$code" > "$status_file"
  printf '%s' "$code"
}

cleanup() {
  set +e
  if [[ -n "$SMOKE_LISTENER_PID" ]]; then
    kill "$SMOKE_LISTENER_PID" >/dev/null 2>&1 || true
    wait "$SMOKE_LISTENER_PID" >/dev/null 2>&1 || true
  fi
  for sched_id in "${CLEANUP_SCHEDULES[@]:-}"; do
    [[ -n "$sched_id" ]] || continue
    api_request DELETE "/api/schedules/${sched_id}" >/dev/null 2>&1 || true
  done
  for job_id in "${CLEANUP_JOBS[@]:-}"; do
    [[ -n "$job_id" ]] || continue
    api_request POST "/api/jobs/${job_id}/cancel" >/dev/null 2>&1 || true
    api_request DELETE "/api/jobs/${job_id}" >/dev/null 2>&1 || true
  done
  local rt=""
  if command -v podman >/dev/null 2>&1; then
    rt="podman"
  elif command -v docker >/dev/null 2>&1; then
    rt="docker"
  fi
  if [[ -n "$rt" ]]; then
    for cname in "${CLEANUP_CONTAINERS[@]:-}"; do
      [[ -n "$cname" ]] || continue
      "$rt" rm -f "$cname" >/dev/null 2>&1 || true
    done
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

print_summary() {
  echo
  echo "================================================================================"
  printf '%-34s %-6s %s\n' "CHECK" "STATUS" "DETAIL"
  echo "--------------------------------------------------------------------------------"
  local i
  for i in "${!RESULT_NAMES[@]}"; do
    printf '%-34s %-6s %s\n' "${RESULT_NAMES[$i]}" "${RESULT_STATUS[$i]}" "${RESULT_DETAILS[$i]}"
  done
  echo "================================================================================"
  printf 'Summary: %d PASS, %d FAIL, %d SKIP (total %d)\n' \
    "$PASS_COUNT" "$FAIL_COUNT" "$SKIP_COUNT" "${#RESULT_NAMES[@]}"
}

# 1. Canonical layout & systemd unit
check_canonical_layout() {
  local issues=()
  local lib_dir="/usr/local/lib/aether"
  local bin_link="/usr/local/bin/aether"
  local unit="/etc/systemd/system/aether-daemon.service"
  local ingress_unit="/etc/systemd/system/aether-ingress.service"
  local bin
  for bin in aether-daemon aether-sandbox aether-cli aether-bundler aether-ingress; do
    if [[ ! -x "${lib_dir}/${bin}" ]]; then
      issues+=("missing/non-exec ${lib_dir}/${bin}")
    fi
  done
  if [[ ! -L "$bin_link" ]]; then
    issues+=("${bin_link} is not a symlink")
  else
    local target
    target="$(readlink -f "$bin_link" 2>/dev/null || readlink "$bin_link")"
    if [[ "$target" != "${lib_dir}/aether-cli" ]]; then
      issues+=("${bin_link} points to ${target} (expected ${lib_dir}/aether-cli)")
    fi
  fi
  if [[ ! -f "$unit" ]]; then
    issues+=("missing ${unit}")
  else
    if ! grep -qE '^KillMode=process([[:space:]]|$)' "$unit"; then
      issues+=("unit missing KillMode=process")
    fi
    if ! grep -qE '^Alias=.*aether\.service' "$unit"; then
      issues+=("unit missing Alias=aether.service")
    fi
    if grep -vE '^[[:space:]]*#' "$unit" | grep -qiE 'nginx|certbot|/etc/letsencrypt'; then
      issues+=("daemon unit still references nginx/certbot")
    fi
  fi
  if [[ ! -f "$ingress_unit" ]]; then
    issues+=("missing ${ingress_unit}")
  else
    if ! grep -qE '^ExecReload=/bin/kill -HUP \$MAINPID([[:space:]]|$)' "$ingress_unit"; then
      issues+=("ingress unit missing ExecReload=/bin/kill -HUP \$MAINPID")
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if ! systemctl is-active --quiet aether-ingress.service; then
      issues+=("aether-ingress.service is not active")
    fi
  fi
  if command -v nginx >/dev/null 2>&1; then
    issues+=("legacy binary nginx still installed")
  fi
  if command -v certbot >/dev/null 2>&1; then
    issues+=("legacy binary certbot still installed")
  fi
  if [[ -e /etc/nginx ]]; then
    issues+=("legacy directory /etc/nginx still exists")
  fi
  if [[ -e /etc/letsencrypt ]]; then
    issues+=("legacy directory /etc/letsencrypt still exists")
  fi
  if [[ ${#issues[@]} -eq 0 ]]; then
    record_result "1.canonical-layout" "PASS" "binaries, symlink, systemd units, aether-ingress active, nginx/certbot absent"
  else
    record_result "1.canonical-layout" "FAIL" "$(IFS='; '; echo "${issues[*]}")"
  fi
}

# 1b. Native aether-ingress live checks (HTTP/2, security headers, HTTP/1.1 Keep-Alive, TLS 1.2/1.3 resumption)
check_ingress_edge() {
  if ! command -v curl >/dev/null 2>&1; then
    record_result "1b.ingress-h2-headers" "SKIP" "curl not available"
    record_result "1c.ingress-h1-keepalive" "SKIP" "curl not available"
  else
    local hdr_file="$TMP_DIR/ingress_h2_headers.txt"
    local h2_err="$TMP_DIR/ingress_h2_err.txt"
    if curl --http2 -k -sS --max-time 10 -o /dev/null -D "$hdr_file" https://127.0.0.1/ 2>"$h2_err"; then
      local h2_res
      h2_res="$(python3 - "$hdr_file" <<'PY'
import sys
raw = open(sys.argv[1], "r", errors="replace").read()
lines = [l.rstrip("\r") for l in raw.splitlines() if l.strip()]
status_line = lines[0] if lines else ""
headers = {}
for line in lines[1:]:
    if ":" in line:
        k, v = line.split(":", 1)
        headers.setdefault(k.strip().lower(), []).append(v.strip())
missing = []
if not status_line.upper().startswith("HTTP/2"):
    missing.append(f"expected HTTP/2 status line, got '{status_line}'")
for req in ("strict-transport-security", "x-content-type-options", "referrer-policy", "permissions-policy"):
    if req not in headers:
        missing.append(f"missing {req}")
if "server" in headers:
    missing.append(f"server header leaked: {headers['server']}")
if missing:
    print("FAIL:" + "; ".join(missing))
else:
    print(f"PASS:{status_line}, hardened headers ok, no server header")
PY
)"
      if [[ "$h2_res" == PASS:* ]]; then
        record_result "1b.ingress-h2-headers" "PASS" "${h2_res#PASS:}"
      else
        record_result "1b.ingress-h2-headers" "FAIL" "${h2_res#FAIL:}"
      fi
    else
      record_result "1b.ingress-h2-headers" "FAIL" "curl --http2 failed: $(tr '\n' ' ' < "$h2_err")"
    fi

    local ka_file="$TMP_DIR/ingress_h1_ka.txt"
    if curl --http1.1 -k -sS -v --max-time 10 -o /dev/null https://127.0.0.1/ -o /dev/null https://127.0.0.1/ 2>"$ka_file"; then
      if grep -qiE 'Re-using existing connection|Reusing existing connection' "$ka_file"; then
        record_result "1c.ingress-h1-keepalive" "PASS" "HTTP/1.1 connection reused across 2 requests"
      elif grep -qiE '^< connection:.*keep-alive' "$ka_file"; then
        record_result "1c.ingress-h1-keepalive" "PASS" "HTTP/1.1 Connection: keep-alive advertised"
      else
        record_result "1c.ingress-h1-keepalive" "FAIL" "no connection reuse or keep-alive header observed"
      fi
    else
      record_result "1c.ingress-h1-keepalive" "FAIL" "curl --http1.1 failed"
    fi
  fi

  if ! command -v openssl >/dev/null 2>&1; then
    record_result "1d.ingress-tls-resumption" "SKIP" "openssl not available"
    return
  fi

  local tls_issues=()
  local tls_notes=()
  local proto
  for proto in tls1_2 tls1_3; do
    local sess_file="$TMP_DIR/${proto}_sess.pem"
    local out1="$TMP_DIR/${proto}_1.txt"
    local out2="$TMP_DIR/${proto}_2.txt"
    if ! { printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'; sleep 0.3; } | openssl s_client -connect 127.0.0.1:443 -servername localhost "-${proto}" -sess_out "$sess_file" >"$out1" 2>&1; then
      tls_issues+=("${proto} initial handshake failed")
      continue
    fi
    if [[ ! -s "$sess_file" ]]; then
      tls_issues+=("${proto} did not emit resumable session")
      continue
    fi
    if ! { printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'; sleep 0.3; } | openssl s_client -connect 127.0.0.1:443 -servername localhost "-${proto}" -sess_in "$sess_file" >"$out2" 2>&1; then
      tls_issues+=("${proto} resumed handshake failed")
      continue
    fi
    if grep -qiE 'Reused,|Reused[[:space:]]+TLS' "$out2"; then
      tls_notes+=("${proto}=reused")
    else
      tls_issues+=("${proto} session was not reused")
    fi
  done

  if [[ ${#tls_issues[@]} -eq 0 ]]; then
    record_result "1d.ingress-tls-resumption" "PASS" "$(IFS=', '; echo "${tls_notes[*]}")"
  else
    record_result "1d.ingress-tls-resumption" "FAIL" "$(IFS='; '; echo "${tls_issues[*]}")"
  fi

  # 1e. Live Brotli (Content-Encoding: br) negotiation & decompression over HTTPS
  local status_json_file="$TMP_DIR/ingress_status.json"
  local status_code
  status_code="$(api_request GET "/api/ingress/status")"
  if [[ "$status_code" == "200" ]]; then
    cp "$TMP_DIR/resp_body.json" "$status_json_file"
  else
    : > "$status_json_file"
  fi

  if ! command -v curl >/dev/null 2>&1; then
    record_result "1e.ingress-brotli" "SKIP" "curl not available"
  elif [[ ! -s "$status_json_file" ]]; then
    record_result "1e.ingress-brotli" "FAIL" "could not query GET /api/ingress/status (HTTP ${status_code}) to discover routes"
  else
    local br_res
    br_res="$(python3 - "$status_json_file" "$AETHER_AUTH_TOKEN" "$TMP_DIR" <<'PY'
import json, os, subprocess, sys

status_path, token, tmp_dir = sys.argv[1], sys.argv[2], sys.argv[3]
data = json.load(open(status_path))
routes = data.get("routes", []) or []

# Build ordered candidates: prefer daemon-backed routes (/api/doctor is >1.5 KiB JSON), then any route at /
candidates = []
seen = set()
daemon_hosts = []
other_hosts = []

# Also check /etc/aether/aether.yml for top-level domain if present
if os.path.isfile("/etc/aether/aether.yml"):
    for line in open("/etc/aether/aether.yml", "r", errors="replace"):
        s = line.strip()
        if s.startswith("domain:"):
            val = s.split(":", 1)[1].strip().strip("'\"")
            if val and not val.startswith("*"):
                daemon_hosts.append(val)

for r in routes:
    if not isinstance(r, dict):
        continue
    host = str(r.get("host", "")).strip()
    if not host or host.startswith("*"):
        continue
    up = str(r.get("upstream", "") or "")
    if "8585" in up or r.get("isDaemonControl"):
        daemon_hosts.append(host)
    else:
        other_hosts.append(host)

for h in daemon_hosts:
    key = (h, "/api/doctor", True)
    if key not in seen:
        seen.add(key)
        candidates.append(key)
for h in other_hosts + daemon_hosts:
    key = (h, "/", False)
    if key not in seen:
        seen.add(key)
        candidates.append(key)

if not candidates:
    print("SKIP:no non-wildcard HTTPS routes configured to test Brotli")
    sys.exit(0)

def parse_headers(path):
    raw = open(path, "r", errors="replace").read()
    blocks = [b for b in raw.split("\r\n\r\n") if b.strip()]
    if not blocks:
        blocks = [b for b in raw.split("\n\n") if b.strip()]
    lines = [l.rstrip("\r") for l in blocks[-1].splitlines() if l.strip()] if blocks else []
    status_line = lines[0] if lines else ""
    hdrs = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    return status_line, hdrs

errors = []
for host, path, use_auth in candidates:
    hdr_file = os.path.join(tmp_dir, "br_hdr.txt")
    raw_file = os.path.join(tmp_dir, "br_raw.bin")
    dec_file = os.path.join(tmp_dir, "br_dec.bin")
    cmd = [
        "curl", "--http2", "-k", "-sS", "--max-time", "10",
        "--resolve", f"{host}:443:127.0.0.1",
        "-H", "Accept-Encoding: br",
        "-D", hdr_file, "-o", raw_file,
    ]
    if use_auth and token:
        cmd.extend(["-H", f"Authorization: Bearer {token}"])
    cmd.append(f"https://{host}{path}")
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        errors.append(f"{host}{path}: curl rc={p.returncode}")
        continue
    status_line, hdrs = parse_headers(hdr_file)
    if " 200" not in status_line and not status_line.endswith(" 200"):
        errors.append(f"{host}{path}: {status_line}")
        continue
    ce = ", ".join(hdrs.get("content-encoding", [])).lower()
    if "br" not in [x.strip() for x in ce.split(",")]:
        errors.append(f"{host}{path}: content-encoding='{ce}' (expected br)")
        continue
    vary = ", ".join(hdrs.get("vary", [])).lower()
    if "accept-encoding" not in vary:
        print(f"FAIL:{host}{path} returned br without Vary: Accept-Encoding (vary='{vary}')")
        sys.exit(0)
    comp_len = os.path.getsize(raw_file)
    cmd_dec = [
        "curl", "--http2", "-k", "-sS", "--compressed", "--max-time", "10",
        "--resolve", f"{host}:443:127.0.0.1",
        "-H", "Accept-Encoding: br",
        "-o", dec_file,
    ]
    if use_auth and token:
        cmd_dec.extend(["-H", f"Authorization: Bearer {token}"])
    cmd_dec.append(f"https://{host}{path}")
    p2 = subprocess.run(cmd_dec, capture_output=True, text=True)
    if p2.returncode != 0:
        # Fallback to python/brotli CLI decompression if curl lacks brotli support
        if subprocess.run(["which", "brotli"], capture_output=True).returncode == 0:
            p3 = subprocess.run(["brotli", "-d", "-c", raw_file], capture_output=True)
            if p3.returncode != 0 or not p3.stdout:
                print(f"FAIL:{host}{path} returned br but brotli -d failed")
                sys.exit(0)
            dec_bytes = p3.stdout
        else:
            print(f"FAIL:{host}{path} returned br but curl --compressed failed: {p2.stderr.strip()}")
            sys.exit(0)
    else:
        dec_bytes = open(dec_file, "rb").read()
    if len(dec_bytes) <= comp_len:
        print(f"FAIL:{host}{path} br size ({comp_len}B) >= raw size ({len(dec_bytes)}B)")
        sys.exit(0)
    if path == "/api/doctor":
        try:
            json.loads(dec_bytes.decode("utf-8"))
        except Exception as e:
            print(f"FAIL:{host}{path} decompressed payload invalid JSON: {e}")
            sys.exit(0)
    print(f"PASS:{host}{path} br {comp_len}B < {len(dec_bytes)}B (Vary: Accept-Encoding)")
    sys.exit(0)

print("FAIL:" + "; ".join(errors[:5]))
PY
)"
    if [[ "$br_res" == PASS:* ]]; then
      record_result "1e.ingress-brotli" "PASS" "${br_res#PASS:}"
    elif [[ "$br_res" == SKIP:* ]]; then
      record_result "1e.ingress-brotli" "SKIP" "${br_res#SKIP:}"
    else
      record_result "1e.ingress-brotli" "FAIL" "${br_res#FAIL:}"
    fi
  fi

  # 1f. Daemon <-> Ingress framed Unix-socket IPC status
  if [[ "$status_code" != "200" || ! -s "$status_json_file" ]]; then
    record_result "1f.ingress-ipc-status" "FAIL" "GET /api/ingress/status returned HTTP ${status_code}"
  else
    local ipc_res
    ipc_res="$(python3 - "$status_json_file" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"FAIL:invalid JSON: {e}")
    sys.exit(0)
issues = []
rt_info = d.get("runtime")
if not isinstance(rt_info, dict):
    issues.append("missing runtime object")
else:
    if rt_info.get("connected") is not True:
        issues.append(f"runtime.connected={rt_info.get('connected')} (expected true)")
    pid = rt_info.get("pid")
    if not isinstance(pid, int) or pid <= 0:
        issues.append(f"invalid runtime.pid={pid}")
cfg = d.get("config")
if isinstance(cfg, dict) and "enabled" in cfg:
    issues.append("legacy config.enabled key still present")
if issues:
    print("FAIL:" + "; ".join(issues))
else:
    print(
        f"PASS:connected=true, pid={rt_info.get('pid')}, "
        f"routes={rt_info.get('activeRoutes', rt_info.get('active_routes', '?'))}, "
        f"rev={rt_info.get('controlRev', rt_info.get('control_rev', '?'))}"
    )
PY
)"
    if [[ "$ipc_res" == PASS:* ]]; then
      record_result "1f.ingress-ipc-status" "PASS" "${ipc_res#PASS:}"
    else
      record_result "1f.ingress-ipc-status" "FAIL" "${ipc_res#FAIL:}"
    fi
  fi
}

# 2. Daemon health
check_daemon_health() {
  local code
  code="$(api_request GET "/")"
  local root_ok="0"
  if [[ "$code" == "200" ]]; then
    root_ok="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print("1" if d.get("status") == "ok" else "0")
except Exception:
    print("0")
PY
)"
  fi

  local hcode
  hcode="$(api_request GET "/api/health")"
  if [[ "$root_ok" != "1" ]]; then
    record_result "2.daemon-health" "FAIL" "GET / returned HTTP ${code} (expected 200 status=ok)"
    return
  fi

  if [[ "$hcode" == "200" ]]; then
    record_result "2.daemon-health" "PASS" "GET / ok, GET /api/health HTTP 200"
  elif [[ "$hcode" == "404" ]]; then
    local scode
    scode="$(api_request GET "/api/state")"
    if [[ "$scode" == "200" ]]; then
      record_result "2.daemon-health" "PASS" "GET / ok, GET /api/state HTTP 200 (/api/health not mounted)"
    else
      record_result "2.daemon-health" "FAIL" "GET / ok, GET /api/health HTTP 404, GET /api/state HTTP ${scode}"
    fi
  else
    record_result "2.daemon-health" "FAIL" "GET / ok, GET /api/health returned HTTP ${hcode}"
  fi
}

# 3. aether doctor --json
check_doctor() {
  if [[ ! -x "$AETHER_BIN" ]]; then
    record_result "3.doctor" "FAIL" "CLI binary not executable: ${AETHER_BIN}"
    return
  fi
  local out_file="$TMP_DIR/doctor.json"
  if ! "$AETHER_BIN" doctor --json >"$out_file" 2>"$TMP_DIR/doctor.err"; then
    record_result "3.doctor" "FAIL" "command exited non-zero: $(tr '\n' ' ' < "$TMP_DIR/doctor.err")"
    return
  fi
  local summary
  summary="$(python3 - "$out_file" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"INVALID:{e}")
    sys.exit(0)
if not isinstance(d, dict):
    print("INVALID:expected JSON object")
    sys.exit(0)
overall = d.get("overall", "unknown")
checks = d.get("checks", [])
issues = [f"{c.get('name')}={c.get('status')}" for c in checks if isinstance(c, dict) and c.get("status") in ("warn", "fail")]
extra = (" | " + ", ".join(issues[:6])) if issues else ""
print(f"OK:overall={overall}, checks={len(checks)}{extra}")
PY
)"
  if [[ "$summary" == OK:* ]]; then
    record_result "3.doctor" "PASS" "${summary#OK:}"
  else
    record_result "3.doctor" "FAIL" "${summary#INVALID:}"
  fi
}

# 4. aether runtime status --json
check_runtime_status() {
  if [[ ! -x "$AETHER_BIN" ]]; then
    record_result "4.runtime-status" "FAIL" "CLI binary not executable: ${AETHER_BIN}"
    return
  fi
  local out_file="$TMP_DIR/runtime_status.json"
  if ! "$AETHER_BIN" runtime status --json >"$out_file" 2>"$TMP_DIR/runtime_status.err"; then
    record_result "4.runtime-status" "FAIL" "command exited non-zero: $(tr '\n' ' ' < "$TMP_DIR/runtime_status.err")"
    return
  fi
  local res
  res="$(python3 - "$out_file" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"FAIL:invalid JSON: {e}")
    sys.exit(0)
items = d if isinstance(d, list) else d.get("runtimes", d.get("statuses", []))
if not isinstance(items, list):
    print("FAIL:unexpected JSON shape")
    sys.exit(0)
names = [x.get("isolation") for x in items if isinstance(x, dict)]
missing = [r for r in ("oci", "gvisor", "krun") if r not in names]
has_kata = "kata" in names
gv = next((x for x in items if isinstance(x, dict) and x.get("isolation") == "gvisor"), {})
gv_ready = bool(gv.get("installed") and gv.get("registeredInConf"))
if missing:
    print(f"FAIL:missing runtimes {missing}; got {names}")
elif has_kata:
    print(f"FAIL:unexpected deprecated runtime 'kata' in {names}")
else:
    iso = "gvisor" if gv_ready else "oci"
    print(f"PASS:{iso}:runtimes={names}, gvisor_installed={bool(gv.get('installed'))}, gvisor_registered={bool(gv.get('registeredInConf'))}")
PY
)"
  if [[ "$res" == PASS:* ]]; then
    local rest="${res#PASS:}"
    SMOKE_ISOLATION="${rest%%:*}"
    local detail="${rest#*:}"
    if [[ "$SMOKE_ISOLATION" != "gvisor" ]]; then
      detail="${detail} (sandbox fallback: oci)"
    fi
    record_result "4.runtime-status" "PASS" "$detail"
  else
    record_result "4.runtime-status" "FAIL" "${res#FAIL:}"
  fi
}

# 5. Ephemeral sandbox smoke tests
run_task_json() {
  local payload="$1"
  local code
  code="$(api_request POST "/api/tasks/run" "$payload")"
  if [[ "$code" != "200" ]]; then
    return 1
  fi
  return 0
}

check_sandbox_smokes() {
  if [[ "$SKIP_SANDBOX" == "1" ]]; then
    record_result "5a.sandbox-offline" "SKIP" "SKIP_SANDBOX=1"
    record_result "5b.sandbox-allowlist" "SKIP" "SKIP_SANDBOX=1"
    record_result "5c.sandbox-ssrf-block" "SKIP" "SKIP_SANDBOX=1"
    record_result "5d.sandbox-secret-redaction" "SKIP" "SKIP_SANDBOX=1"
    return
  fi

  local iso_note="isolation=${SMOKE_ISOLATION}"
  if [[ "$SMOKE_ISOLATION" != "gvisor" ]]; then
    iso_note="isolation=oci (gvisor not installed)"
  fi

  # 5a. Offline run (no allowedDomains/allowedIPs)
  local payload_offline
  payload_offline="$(python3 - "$AETHER_SMOKE_IMAGE" "$SMOKE_ISOLATION" <<'PY'
import json, sys
print(json.dumps({
    "image": sys.argv[1],
    "isolation": sys.argv[2],
    "timeoutSeconds": 30,
    "command": ["sh", "-c", "echo smoke-offline-ok && (wget -q -T 3 -O - http://1.1.1.1 >/dev/null 2>&1 && echo EGRESS_LEAK || echo EGRESS_BLOCKED)"]
}))
PY
)"
  if run_task_json "$payload_offline"; then
    local st
    st="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
r = d.get("result", d)
out = str(r.get("stdout", ""))
if "smoke-offline-ok" in out and "EGRESS_BLOCKED" in out:
    print("PASS")
else:
    print(f"FAIL:exit={r.get('exitCode')} stdout={out.strip()[:120]} err={str(r.get('error',''))[:120]}")
PY
)"
    if [[ "$st" == "PASS" ]]; then
      record_result "5a.sandbox-offline" "PASS" "offline ok & egress blocked (${iso_note})"
    else
      record_result "5a.sandbox-offline" "FAIL" "${st#FAIL:}"
    fi
  else
    record_result "5a.sandbox-offline" "FAIL" "HTTP $(cat "$TMP_DIR/resp_status.txt"): $(head -c 160 "$TMP_DIR/resp_body.json")"
  fi

  # 5b. Allowlist egress
  local payload_allow
  payload_allow="$(python3 - "$AETHER_SMOKE_IMAGE" "$SMOKE_ISOLATION" <<'PY'
import json, sys
print(json.dumps({
    "image": sys.argv[1],
    "isolation": sys.argv[2],
    "timeoutSeconds": 30,
    "allowedDomains": ["example.com"],
    "command": ["sh", "-c", "wget -q -T 8 -O - http://example.com >/dev/null 2>&1 && echo ALLOW_OK || echo ALLOW_FAIL; wget -q -T 3 -O - http://1.1.1.1 >/dev/null 2>&1 && echo DENY_LEAK || echo DENY_OK"]
}))
PY
)"
  if run_task_json "$payload_allow"; then
    local st
    st="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
r = d.get("result", d)
out = str(r.get("stdout", ""))
if "ALLOW_OK" in out and "DENY_OK" in out:
    print("PASS")
else:
    print(f"FAIL:exit={r.get('exitCode')} stdout={out.strip()[:160]} stderr={str(r.get('stderr',''))[:120]}")
PY
)"
    if [[ "$st" == "PASS" ]]; then
      record_result "5b.sandbox-allowlist" "PASS" "example.com allowed & 1.1.1.1 denied (${iso_note})"
    else
      record_result "5b.sandbox-allowlist" "FAIL" "${st#FAIL:}"
    fi
  else
    record_result "5b.sandbox-allowlist" "FAIL" "HTTP $(cat "$TMP_DIR/resp_status.txt"): $(head -c 160 "$TMP_DIR/resp_body.json")"
  fi

  # 5c. SSRF block (169.254.169.254, 127.0.0.1, 10.0.0.1)
  local payload_ssrf
  payload_ssrf="$(python3 - "$AETHER_SMOKE_IMAGE" "$SMOKE_ISOLATION" <<'PY'
import json, sys
cmd = (
    "for ip in 169.254.169.254 127.0.0.1 10.0.0.1; do "
    "  wget -q -T 2 -O - http://$ip/ >/dev/null 2>&1 && echo LEAK:$ip || echo BLOCKED:$ip; "
    "done"
)
print(json.dumps({
    "image": sys.argv[1],
    "isolation": sys.argv[2],
    "timeoutSeconds": 30,
    "allowedIPs": ["169.254.169.254", "127.0.0.1", "10.0.0.1"],
    "command": ["sh", "-c", cmd]
}))
PY
)"
  if run_task_json "$payload_ssrf"; then
    local st
    st="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
r = d.get("result", d)
out = str(r.get("stdout", ""))
targets = ("169.254.169.254", "127.0.0.1", "10.0.0.1")
if all(f"BLOCKED:{t}" in out for t in targets) and "LEAK:" not in out:
    print("PASS")
else:
    # A daemon policy may reject private allowedIPs upfront as an HTTP/task error, which also blocks SSRF
    err = str(r.get("error", ""))
    if err and any(k in err.lower() for k in ("private", "blocked", "ssrf", "loopback", "metadata", "forbidden")):
        print(f"PASS:rejected upfront ({err[:80]})")
    else:
        print(f"FAIL:exit={r.get('exitCode')} stdout={out.strip()[:160]} err={err[:120]}")
PY
)"
    if [[ "$st" == PASS:* ]]; then
      record_result "5c.sandbox-ssrf-block" "PASS" "${st#PASS:}; blocked 169.254.169.254, 127.0.0.1, 10.0.0.1 (${iso_note})"
    elif [[ "$st" == "PASS" ]]; then
      record_result "5c.sandbox-ssrf-block" "PASS" "blocked 169.254.169.254, 127.0.0.1, 10.0.0.1 (${iso_note})"
    else
      record_result "5c.sandbox-ssrf-block" "FAIL" "${st#FAIL:}"
    fi
  else
    local code
    code="$(cat "$TMP_DIR/resp_status.txt")"
    local err_msg
    err_msg="$(tr '\n' ' ' < "$TMP_DIR/resp_body.json" | head -c 140)"
    if [[ "$code" == "400" || "$code" == "403" ]]; then
      record_result "5c.sandbox-ssrf-block" "PASS" "daemon rejected private allowedIPs upfront (HTTP ${code})"
    else
      record_result "5c.sandbox-ssrf-block" "FAIL" "HTTP ${code}: ${err_msg}"
    fi
  fi

  # 5d. Zero-secret proxy redaction test
  local dummy_secret="sk_smoke_secret_9f8e7d6c5b4a"
  local payload_secret
  payload_secret="$(python3 - "$AETHER_SMOKE_IMAGE" "$SMOKE_ISOLATION" "$dummy_secret" <<'PY'
import json, sys
print(json.dumps({
    "image": sys.argv[1],
    "isolation": sys.argv[2],
    "timeoutSeconds": 30,
    "allowedDomains": ["example.com"],
    "secretInjections": [{
        "envVar": "SMOKE_API_KEY",
        "secretValue": sys.argv[3],
        "allowedHosts": ["example.com"]
    }],
    "command": ["sh", "-c", "printf 'IN_ENV=%s\n' \"$SMOKE_API_KEY\""]
}))
PY
)"
  if run_task_json "$payload_secret"; then
    local st
    st="$(python3 - "$TMP_DIR/resp_body.json" "$dummy_secret" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
secret = sys.argv[2]
d = json.loads(raw)
r = d.get("result", d)
out = str(r.get("stdout", ""))
if secret in raw:
    print("FAIL:literal secret leaked in task response/output")
elif "IN_ENV=" in out and out.strip() != "IN_ENV=":
    print("PASS:placeholder injected & literal secret absent")
else:
    print(f"FAIL:unexpected env output: {out.strip()[:120]}")
PY
)"
    if [[ "$st" == PASS:* ]]; then
      record_result "5d.sandbox-secret-redaction" "PASS" "${st#PASS:} (${iso_note})"
    else
      record_result "5d.sandbox-secret-redaction" "FAIL" "${st#FAIL:}"
    fi
  else
    record_result "5d.sandbox-secret-redaction" "FAIL" "HTTP $(cat "$TMP_DIR/resp_status.txt"): $(head -c 160 "$TMP_DIR/resp_body.json")"
  fi
}

# 6. Async job lifecycle + usage/receipts
check_job_lifecycle() {
  local payload_quick
  payload_quick="$(python3 - "$AETHER_SMOKE_IMAGE" "$SMOKE_ISOLATION" <<'PY'
import json, sys
print(json.dumps({
    "image": sys.argv[1],
    "isolation": sys.argv[2],
    "timeoutSeconds": 30,
    "command": ["sh", "-c", "echo smoke-job-complete"]
}))
PY
)"
  local code
  code="$(api_request POST "/api/jobs" "$payload_quick")"
  if [[ "$code" != "200" && "$code" != "201" && "$code" != "202" ]]; then
    record_result "6.job-lifecycle" "FAIL" "submit quick job HTTP ${code}: $(head -c 140 "$TMP_DIR/resp_body.json")"
    return
  fi
  local job_id
  job_id="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
j = d.get("job", d)
print(j.get("id", ""))
PY
)"
  if [[ -z "$job_id" ]]; then
    record_result "6.job-lifecycle" "FAIL" "submit response missing job id"
    return
  fi
  CLEANUP_JOBS+=("$job_id")

  local final_status=""
  local attempt
  for attempt in $(seq 1 30); do
    code="$(api_request GET "/api/jobs/${job_id}")"
    if [[ "$code" == "200" ]]; then
      final_status="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
j = d.get("job", d)
print(j.get("status", ""))
PY
)"
      case "$final_status" in
        completed|succeeded|failed|cancelled|dead_letter) break ;;
      esac
    fi
    sleep 1
  done
  if [[ "$final_status" != "completed" && "$final_status" != "succeeded" ]]; then
    record_result "6.job-lifecycle" "FAIL" "quick job ${job_id} ended with status '${final_status}'"
    return
  fi

  local lcode
  lcode="$(api_request GET "/api/jobs/${job_id}/logs")"
  if [[ "$lcode" != "200" ]]; then
    record_result "6.job-lifecycle" "FAIL" "GET /api/jobs/${job_id}/logs returned HTTP ${lcode}"
    return
  fi

  # Submit sleeping job and cancel
  local payload_sleep
  payload_sleep="$(python3 - "$AETHER_SMOKE_IMAGE" "$SMOKE_ISOLATION" <<'PY'
import json, sys
print(json.dumps({
    "image": sys.argv[1],
    "isolation": sys.argv[2],
    "timeoutSeconds": 120,
    "command": ["sh", "-c", "sleep 60"]
}))
PY
)"
  code="$(api_request POST "/api/jobs" "$payload_sleep")"
  if [[ "$code" != "200" && "$code" != "201" && "$code" != "202" ]]; then
    record_result "6.job-lifecycle" "FAIL" "submit sleep job HTTP ${code}"
    return
  fi
  local sleep_id
  sleep_id="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
j = d.get("job", d)
print(j.get("id", ""))
PY
)"
  if [[ -z "$sleep_id" ]]; then
    record_result "6.job-lifecycle" "FAIL" "sleep job missing id"
    return
  fi
  CLEANUP_JOBS+=("$sleep_id")
  sleep 1
  local ccode
  ccode="$(api_request POST "/api/jobs/${sleep_id}/cancel")"
  if [[ "$ccode" != "200" && "$ccode" != "202" ]]; then
    record_result "6.job-lifecycle" "FAIL" "cancel job ${sleep_id} returned HTTP ${ccode}"
    return
  fi

  local ucode rcode
  ucode="$(api_request GET "/api/usage")"
  rcode="$(api_request GET "/api/receipts")"
  if [[ "$rcode" == "404" ]]; then
    rcode="$(api_request GET "/api/usage/receipts")"
  fi
  if [[ "$ucode" == "200" && "$rcode" == "200" ]]; then
    record_result "6.job-lifecycle" "PASS" "quick=${job_id}(${final_status}), logs ok, cancelled=${sleep_id}, usage & receipts HTTP 200"
  else
    record_result "6.job-lifecycle" "FAIL" "usage HTTP ${ucode}, receipts HTTP ${rcode}"
  fi
}

# 7. Timezone-aware cron schedule
check_schedule_lifecycle() {
  local sched_name="smoke-tz-$$"
  local out_file="$TMP_DIR/schedule_create.json"
  if [[ ! -x "$AETHER_BIN" ]]; then
    record_result "7.schedule-timezone" "FAIL" "CLI binary not executable: ${AETHER_BIN}"
    return
  fi
  if ! "$AETHER_BIN" schedule create \
      --name "$sched_name" \
      --cron "0 9 * * *" \
      --timezone "Europe/Prague" \
      --image "$AETHER_SMOKE_IMAGE" \
      --isolation "$SMOKE_ISOLATION" \
      --json \
      -- sh -c "echo smoke-sched-ok" >"$out_file" 2>"$TMP_DIR/schedule_create.err"; then
    record_result "7.schedule-timezone" "FAIL" "schedule create failed: $(tr '\n' ' ' < "$TMP_DIR/schedule_create.err")"
    return
  fi

  local parsed
  parsed="$(python3 - "$out_file" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
s = d.get("schedule", d)
print(f"{s.get('id','')}|{s.get('timezone','')}")
PY
)"
  local sched_id="${parsed%%|*}"
  local tz="${parsed#*|}"
  if [[ -z "$sched_id" ]]; then
    record_result "7.schedule-timezone" "FAIL" "created schedule missing id"
    return
  fi
  CLEANUP_SCHEDULES+=("$sched_id")

  if [[ "$tz" != "Europe/Prague" ]]; then
    record_result "7.schedule-timezone" "FAIL" "expected timezone 'Europe/Prague', got '${tz}'"
    return
  fi

  local pcode rcode tcode dcode
  pcode="$(api_request POST "/api/schedules/${sched_id}/pause")"
  rcode="$(api_request POST "/api/schedules/${sched_id}/resume")"
  tcode="$(api_request POST "/api/schedules/${sched_id}/trigger")"
  if [[ "$tcode" == "200" || "$tcode" == "201" || "$tcode" == "202" ]]; then
    local tjob
    tjob="$(python3 - "$TMP_DIR/resp_body.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    j = d.get("job", {})
    print(j.get("id", d.get("jobId", "")))
except Exception:
    print("")
PY
)"
    if [[ -n "$tjob" ]]; then
      CLEANUP_JOBS+=("$tjob")
    fi
  fi
  dcode="$(api_request DELETE "/api/schedules/${sched_id}")"
  if [[ "$pcode" == "200" && "$rcode" == "200" && ( "$tcode" == "200" || "$tcode" == "201" || "$tcode" == "202" ) && "$dcode" == "200" ]]; then
    # Remove from cleanup list since delete already succeeded
    local new_list=()
    local s
    for s in "${CLEANUP_SCHEDULES[@]}"; do
      [[ "$s" == "$sched_id" ]] || new_list+=("$s")
    done
    CLEANUP_SCHEDULES=("${new_list[@]:-}")
    record_result "7.schedule-timezone" "PASS" "id=${sched_id}, timezone=Europe/Prague, pause/resume/trigger/delete ok"
  else
    record_result "7.schedule-timezone" "FAIL" "pause=${pcode}, resume=${rcode}, trigger=${tcode}, delete=${dcode}"
  fi
}

# 8. aether gc --dry-run --json and aether gc --json
check_gc() {
  if [[ ! -x "$AETHER_BIN" ]]; then
    record_result "8.gc" "FAIL" "CLI binary not executable: ${AETHER_BIN}"
    return
  fi
  local dry_file="$TMP_DIR/gc_dry.json"
  local real_file="$TMP_DIR/gc_real.json"
  if ! "$AETHER_BIN" gc --dry-run --json >"$dry_file" 2>"$TMP_DIR/gc_dry.err"; then
    record_result "8.gc" "FAIL" "gc --dry-run failed: $(tr '\n' ' ' < "$TMP_DIR/gc_dry.err")"
    return
  fi
  if ! "$AETHER_BIN" gc --json >"$real_file" 2>"$TMP_DIR/gc_real.err"; then
    record_result "8.gc" "FAIL" "gc failed: $(tr '\n' ' ' < "$TMP_DIR/gc_real.err")"
    return
  fi
  local res
  res="$(python3 - "$dry_file" "$real_file" <<'PY'
import json, sys
try:
    dry = json.load(open(sys.argv[1]))
    real = json.load(open(sys.argv[2]))
except Exception as e:
    print(f"FAIL:invalid JSON: {e}")
    sys.exit(0)
if dry.get("dryRun") is not True:
    print("FAIL:dry-run response did not have dryRun=true")
elif real.get("dryRun") is not False:
    print("FAIL:gc response did not have dryRun=false")
elif dry.get("errors") or real.get("errors"):
    print(f"FAIL:errors dry={dry.get('errors')} real={real.get('errors')}")
else:
    print(f"PASS:dryRun freed={dry.get('freedBytes',0)}B, real freed={real.get('freedBytes',0)}B")
PY
)"
  if [[ "$res" == PASS:* ]]; then
    record_result "8.gc" "PASS" "${res#PASS:}"
  else
    record_result "8.gc" "FAIL" "${res#FAIL:}"
  fi
}

# 9. Daemon restart survival under KillMode=process
check_restart_survival() {
  if [[ "$SKIP_RESTART" == "1" ]]; then
    record_result "9.restart-survival" "SKIP" "SKIP_RESTART=1"
    return
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    record_result "9.restart-survival" "SKIP" "systemctl not available"
    return
  fi

  local before_containers="$TMP_DIR/containers_before.txt"
  local before_netns="$TMP_DIR/netns_before.txt"
  local after_containers="$TMP_DIR/containers_after.txt"
  local after_netns="$TMP_DIR/netns_after.txt"

  : > "$before_containers"
  : > "$before_netns"
  : > "$after_containers"
  : > "$after_netns"

  if command -v podman >/dev/null 2>&1; then
    podman ps --format '{{.Names}}' 2>/dev/null | sort -u > "$before_containers" || true
  fi
  if command -v ip >/dev/null 2>&1; then
    ip netns list 2>/dev/null | awk '{print $1}' | grep '^aether_ns_' | sort -u > "$before_netns" || true
  fi

  if ! systemctl restart aether-daemon.service; then
    record_result "9.restart-survival" "FAIL" "systemctl restart aether-daemon.service failed"
    return
  fi

  local healthy="0"
  local i
  for i in $(seq 1 30); do
    local code
    code="$(api_request GET "/")"
    if [[ "$code" == "200" ]]; then
      healthy="1"
      break
    fi
    sleep 1
  done
  if [[ "$healthy" != "1" ]]; then
    record_result "9.restart-survival" "FAIL" "daemon did not return HTTP 200 on GET / within 30s after restart"
    return
  fi

  if command -v podman >/dev/null 2>&1; then
    podman ps --format '{{.Names}}' 2>/dev/null | sort -u > "$after_containers" || true
  fi
  if command -v ip >/dev/null 2>&1; then
    ip netns list 2>/dev/null | awk '{print $1}' | grep '^aether_ns_' | sort -u > "$after_netns" || true
  fi

  local lost_c lost_n
  lost_c="$(comm -23 "$before_containers" "$after_containers" | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
  lost_n="$(comm -23 "$before_netns" "$after_netns" | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
  local c_count n_count
  c_count="$(wc -l < "$before_containers" | tr -d ' ')"
  n_count="$(wc -l < "$before_netns" | tr -d ' ')"

  if [[ -n "$lost_c" || -n "$lost_n" ]]; then
    record_result "9.restart-survival" "FAIL" "lost containers=[${lost_c}] netns=[${lost_n}]"
  else
    record_result "9.restart-survival" "PASS" "daemon healthy; survived containers=${c_count}, netns=${n_count}"
  fi
}

echo "Running Aether staging smoke tests against ${AETHER_API_URL} (image=${AETHER_SMOKE_IMAGE})"
check_canonical_layout
check_ingress_edge
check_daemon_health
check_doctor
check_runtime_status
check_sandbox_smokes
check_job_lifecycle
check_schedule_lifecycle
check_gc
check_restart_survival

print_summary
if [[ "$FAIL_COUNT" -gt 0 ]]; then
  exit 1
fi
exit 0
