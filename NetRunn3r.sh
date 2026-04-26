#!/usr/bin/env bash
# =============================================================================
# NetRunn3r.sh - Bug Bounty Recon Pipeline (Athena OS / WSL)
#
# Safety and efficiency principles:
# - Sequential by default; bounded parallelism only for non-redundant passive/active URL sources
# - Active stages are opt-in via --active (safer default)
# - Conservative rate limits, stage cooldowns, host/url caps
# - High-signal notifications via notify (Discord markdown friendly)
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

log()     { echo -e "${CYAN}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
err()     { echo -e "${RED}[x]${RESET} $*" >&2; }
banner()  { echo -e "\n${BOLD}${CYAN}==========================================${RESET}"; \
            echo -e "${BOLD}${CYAN}  $*${RESET}"; \
            echo -e "${BOLD}${CYAN}==========================================${RESET}\n"; }

DATE="$(date +%Y%m%d_%H%M%S)"

DOMAIN=""
WORDLIST="${HOME}/wordlists/common.txt"
OUTPUT_DIR=""
SCOPE_FILE=""

NOTIFY_PROVIDER_CONFIG="${HOME}/.config/notify/provider-config.yaml"

SKIP_CONTENT=false
SKIP_PARAMS=false
SKIP_SCREENSHOT=false
NUCLEI_ONLY=false
PASSIVE_ONLY=true
URL_PARALLEL=true
STRICT_SCOPE=true
FAST_PROBE=false

# Politeness / anti-ban defaults (tune for each program policy)
HTTPX_PORTS="80,443,8080,8000,8443,8888"
HTTPX_RL=150
HTTPX_THREADS=100
KATANA_DELAY=800
KATANA_RL=12
GAU_THREADS=5
ARJUN_THREADS=10
DALFOX_WORKERS=10
FFUF_RATE=50
NUCLEI_RATE=50
NUCLEI_BULK=25
KATANA_TIMEOUT_SEC=1800
GAU_TIMEOUT_PER_ROOT_SEC=240
WAYBACK_TIMEOUT_PER_ROOT_SEC=180

WAF_DETECTED=false
HISTORY_DIR="${HOME}/.recon_history"

MAX_LIVE_FOR_CONTENT=12
MAX_URLS_FOR_ACTIVE_SCAN=3000
MAX_LIVE_FOR_URL_DISCOVERY=250
MAX_ROOTS_FOR_ARCHIVE=30
SKIP_WAYBACK=false
PROGRESSIVE_STAGES=true
STAGE_COOLDOWN_MIN=2
STAGE_COOLDOWN_MAX=5

TMP_DIR=""
CURRENT_STAGE="init"
SCRIPT_STATUS="running"
SCRIPT_COMPLETED=false
REPORT_GENERATED=false
SMUGGLER_CMD=""
HTTPX_CMD=""
PARAM_SEEN_FILE=""
VULN_SEEN_FILE=""

usage() {
  echo ""
  echo "Usage: $0 -d <domain|*.domain> [options]"
  echo ""
  echo "Required:"
  echo "  -d, --domain          Root scope input (example: target.com or *.target.com)"
  echo ""
  echo "Optional:"
  echo "  -w, --wordlist        Wordlist path (default: ~/wordlists/common.txt)"
  echo "  -o, --output          Output dir (default: ./recon_<domain>_<date>)"
  echo "  --scope-file          Additional scope file (one domain/wildcard per line)"
  echo "  --active              Enable active stages (content, vuln scans, targeted checks)"
  echo "  --passive-only        Force passive mode"
  echo "  --skip-content        Skip content discovery"
  echo "  --skip-params         Skip parameter discovery"
  echo "  --skip-screenshot     Skip gowitness stage"
  echo "  --skip-wayback        Skip waybackpack in Stage 3"
  echo "  --nuclei-only         Run only nuclei in vuln stage"
  echo "  --no-parallel-url     Force sequential URL discovery (katana then gau)"
  echo "  --no-strict-scope     Do not enforce root-domain scope filtering"
  echo "  --fast-probe          Use aggressive httpx settings (RL=300, Ports=80,443)"
  echo "  --notify-config       Path to notify provider config"
  echo "  -h, --help            Show this help"
  echo ""
  echo "Notes:"
  echo "  - Active scanning is opt-in to reduce accidental rate-limit or ban risk."
  echo "  - Prefer conservative defaults and increase slowly per program policy."
  echo ""
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--domain)       DOMAIN="$2"; shift 2 ;;
    -w|--wordlist)     WORDLIST="$2"; shift 2 ;;
    -o|--output)       OUTPUT_DIR="$2"; shift 2 ;;
    --scope-file)      SCOPE_FILE="$2"; shift 2 ;;
    --active)          PASSIVE_ONLY=false; shift ;;
    --passive-only)    PASSIVE_ONLY=true; shift ;;
    --skip-content)    SKIP_CONTENT=true; shift ;;
    --skip-params)     SKIP_PARAMS=true; shift ;;
    --skip-screenshot) SKIP_SCREENSHOT=true; shift ;;
    --skip-wayback)    SKIP_WAYBACK=true; shift ;;
    --nuclei-only)     NUCLEI_ONLY=true; shift ;;
    --no-parallel-url) URL_PARALLEL=false; shift ;;
    --no-strict-scope) STRICT_SCOPE=false; shift ;;
    --fast-probe)      FAST_PROBE=true; shift ;;
    --notify-config)   NOTIFY_PROVIDER_CONFIG="$2"; shift 2 ;;
    -h|--help)         usage ;;
    *) err "Unknown argument: $1"; usage ;;
  esac
done

[[ -z "$DOMAIN" ]] && { err "Domain is required. Use -d target.com or -d '*.target.com'"; usage; }

normalize_domain() {
  local input="$1"
  input="${input,,}"
  input="${input#http://}"
  input="${input#https://}"
  input="${input#*.}"
  input="${input%%/*}"
  input="$(echo "$input" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  echo "$input"
}

safe_root="$(normalize_domain "$DOMAIN")"
[[ -z "$OUTPUT_DIR" ]] && OUTPUT_DIR="./recon_${safe_root}_${DATE}"
mkdir -p "${OUTPUT_DIR}"/{scope,subs,hosts,urls,content,params,vulns,screenshots,logs}
mkdir -p "$HISTORY_DIR"
PARAM_SEEN_FILE="${OUTPUT_DIR}/params/.seen_param_candidates.txt"
VULN_SEEN_FILE="${OUTPUT_DIR}/vulns/.seen_vuln_urls.txt"
touch "$PARAM_SEEN_FILE" "$VULN_SEEN_FILE"

LOG_FILE="${OUTPUT_DIR}/logs/run_${DATE}.log"
exec > >(tee -a "$LOG_FILE") 2>&1

TMP_DIR="$(mktemp -d -t bbp-automate-XXXXXX)"
cleanup() {
  [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]] && rm -rf "$TMP_DIR"
}

set_stage() {
  CURRENT_STAGE="$1"
}

cooldown() {
  local span=$((STAGE_COOLDOWN_MAX - STAGE_COOLDOWN_MIN + 1))
  local sec=$((RANDOM % span + STAGE_COOLDOWN_MIN))
  sleep "$sec"
}

cap_file_lines() {
  local file="$1"
  local cap="$2"
  if [[ -s "$file" ]]; then
    local n
    n=$(wc -l < "$file")
    if (( n > cap )); then
      warn "Capping ${file##*/} from ${n} to ${cap} lines for safety"
      head -n "$cap" "$file" > "${file}.cap"
      mv "${file}.cap" "$file"
    fi
  fi
}

safe_count() {
  local file="$1"
  if [[ -s "$file" ]]; then
    wc -l < "$file"
  else
    echo 0
  fi
}

safe_head() {
  local file="$1"
  local n="${2:-10}"
  if [[ -s "$file" ]]; then
    head -n "$n" "$file"
  fi
}

run_with_timeout() {
  local sec="$1"
  shift

  if command -v timeout &>/dev/null; then
    timeout "${sec}s" "$@"
  else
    "$@"
  fi
}

filter_unseen_lines() {
  local source_file="$1"
  local seen_file="$2"
  local out_file="$3"
  local cap="${4:-0}"

  if [[ ! -s "$source_file" ]]; then
    : > "$out_file"
    return
  fi

  if [[ -s "$seen_file" ]]; then
    awk 'NR==FNR{seen[$0]=1; next} !seen[$0]{print}' "$seen_file" "$source_file" > "$out_file"
  else
    cp "$source_file" "$out_file"
  fi

  if (( cap > 0 )); then
    cap_file_lines "$out_file" "$cap"
  fi

  if [[ -s "$out_file" ]]; then
    cat "$out_file" >> "$seen_file"
    sort -u "$seen_file" -o "$seen_file"
  fi
}

check_tools() {
  local required=(subfinder katana gau nuclei naabu)
  local optional_common=(notify amass assetfinder waybackpack gowitness interactsh-client corsy wafw00f s3scanner trufflehog)
  local optional_active=(ffuf arjun dalfox ghauri)
  local optional=("${optional_common[@]}")
  local missing_req=() missing_opt=()

  if ! "$PASSIVE_ONLY"; then
    optional+=("${optional_active[@]}")
  fi

  for t in "${required[@]}"; do
    command -v "$t" &>/dev/null || missing_req+=("$t")
  done
  for t in "${optional[@]}"; do
    command -v "$t" &>/dev/null || missing_opt+=("$t")
  done

  if [[ ${#missing_req[@]} -gt 0 ]]; then
    err "Missing required tools: ${missing_req[*]}"
    exit 1
  fi
  if [[ ${#missing_opt[@]} -gt 0 ]]; then
    warn "Optional tools missing (related stages may skip): ${missing_opt[*]}"
  fi
}

resolve_httpx_cmd() {
  local candidates=()

  if command -v httpx &>/dev/null; then
    candidates+=("$(command -v httpx)")
  fi
  candidates+=("${HOME}/.pdtm/go/bin/httpx" "${HOME}/go/bin/httpx")

  local c
  for c in "${candidates[@]}"; do
    [[ -x "$c" ]] || continue
    if "$c" -h 2>&1 | grep -qi "projectdiscovery"; then
      HTTPX_CMD="$c"
      return
    fi
  done

  HTTPX_CMD=""
}

resolve_smuggler_cmd() {
  if command -v smuggler &>/dev/null; then
    SMUGGLER_CMD="smuggler"
    return
  fi
  if command -v smuggler.py &>/dev/null; then
    SMUGGLER_CMD="smuggler.py"
    return
  fi
  if command -v zsh &>/dev/null && zsh -ic 'alias smuggler >/dev/null 2>&1' &>/dev/null; then
    SMUGGLER_CMD="__zsh_alias_smuggler__"
    return
  fi
  SMUGGLER_CMD=""
}

notify_send() {
  local title="$1"
  local body="$2"
  local severity="${3:-info}"
  local icon="ℹ️"
  local notify_id="recon"

  case "$severity" in
    critical) icon="🚨" ;;
    high)     icon="🔥" ;;
    medium)   icon="⚠️" ;;
    *)        icon="ℹ️" ;;
  esac

  local timestamp
  timestamp="$(date '+%Y-%m-%d %H:%M:%S')"

  local msg
  msg=$(cat <<EOF
### ${icon} ${title}
> **Target:** \`${DOMAIN}\`
> **Stage:** \`${CURRENT_STAGE}\`
> **Clock:** \`${timestamp}\`

${body}
EOF
)

  case "$CURRENT_STAGE" in
    startup|report-generation) notify_id="general" ;;
    scope-ingestion|live-host-validation|url-endpoint-discovery|triage|visual-recon) notify_id="recon" ;;
    passive-recon|content-discovery|parameter-discovery|js-analysis) notify_id="enum" ;;
    automated-vulnerability-scan|targeted-checks) notify_id="vuln" ;;
    *) notify_id="recon" ;;
  esac

  case "$severity" in
    critical|high) notify_id="vuln" ;;
  esac

  case "$title" in
    "Recon started"|"Recon complete"|"Pipeline terminated"|"Pipeline exited unexpectedly")
      notify_id="general"
      ;;
  esac

  if command -v notify &>/dev/null && [[ -f "$NOTIFY_PROVIDER_CONFIG" ]]; then
    printf '%s\n' "$msg" | notify -silent -bulk -provider-config "$NOTIFY_PROVIDER_CONFIG" -id "$notify_id" -char-limit 2000 || warn "notify failed for id=$notify_id title=$title"
    return
  fi

  warn "notify unavailable or provider config not found: $NOTIFY_PROVIDER_CONFIG"
}

resolve_notify_id() {
  local severity="${1:-info}"
  local title="${2:-}"
  local notify_id="recon"

  case "$CURRENT_STAGE" in
    startup|report-generation) notify_id="general" ;;
    scope-ingestion|live-host-validation|url-endpoint-discovery|triage|visual-recon) notify_id="recon" ;;
    passive-recon|content-discovery|parameter-discovery|js-analysis) notify_id="enum" ;;
    automated-vulnerability-scan|targeted-checks) notify_id="vuln" ;;
    *) notify_id="recon" ;;
  esac

  case "$severity" in
    critical|high) notify_id="vuln" ;;
  esac

  case "$title" in
    "Recon started"|"Recon complete"|"Pipeline terminated"|"Pipeline exited unexpectedly")
      notify_id="general"
      ;;
  esac

  echo "$notify_id"
}

notify_pipe_file() {
  local title="$1"
  local file="$2"
  local severity="${3:-info}"

  if [[ ! -s "$file" ]]; then
    return
  fi

  local count
  count=$(wc -l < "$file" 2>/dev/null || echo 0)
  notify_send "$title" "${count} result(s) in ${file##*/}" "$severity"

  if command -v notify &>/dev/null && [[ -f "$NOTIFY_PROVIDER_CONFIG" ]]; then
    local notify_id
    notify_id="$(resolve_notify_id "$severity" "$title")"
    {
      echo "### 📄 ${title}"
      echo "> **File:** \`${file##*/}\`"
      echo "> **Target:** \`${DOMAIN}\`"
      echo ""
      cat "$file"
      } | notify -silent -bulk -provider-config "$NOTIFY_PROVIDER_CONFIG" -id "$notify_id" -char-limit 2000 || warn "notify file push failed for ${file##*/}"
  fi
}

notify_result_snapshot() {
  local title="$1"
  local file="$2"
  local severity="${3:-info}"
  local max_lines="${4:-20}"
  local full_threshold="${5:-200}"

  if [[ ! -s "$file" ]]; then
    notify_send "$title" "No results generated (${file##*/})" "$severity"
    return
  fi

  local count
  count=$(safe_count "$file")

  local sample_file="${TMP_DIR}/sample_${RANDOM}.txt"
  {
    echo "### 📊 ${title}"
    echo "> **File:** \`${file##*/}\`"
    echo "> **Count:** \`${count}\`"
    echo ""
    echo "**Top ${max_lines}:**"
    echo '```'
    safe_head "$file" "$max_lines"
    echo '```'
  } > "$sample_file"

  notify_send "$title" "${count} result(s) in ${file##*/}" "$severity"

  if (( count <= full_threshold )); then
    notify_pipe_file "${title} (full)" "$file" "$severity"
  else
    notify_pipe_file "${title} (preview)" "$sample_file" "$severity"
  fi
}

handle_signal() {
  local sig="$1"
  SCRIPT_STATUS="terminated:${sig}"
  notify_send "Pipeline terminated" "Interrupted by signal \`${sig}\`. Last active stage: \`${CURRENT_STAGE}\`." "critical"
  exit 130
}

on_exit() {
  local code=$?

  if "$SCRIPT_COMPLETED"; then
    cleanup
    return
  fi

  if [[ "$SCRIPT_STATUS" == running ]]; then
    SCRIPT_STATUS="unexpected-exit:${code}"
    notify_send "Pipeline exited unexpectedly" "Exit code: \`${code}\`. Last active stage: \`${CURRENT_STAGE}\`." "high"
  fi

  if ! "$REPORT_GENERATED" && [[ -n "${OUTPUT_DIR:-}" && -d "${OUTPUT_DIR}" ]]; then
    warn "Generating partial report before exit (${SCRIPT_STATUS})"
    generate_report "partial" || warn "Partial report generation failed"
  fi

  cleanup
}

trap 'handle_signal INT' INT
trap 'handle_signal TERM' TERM
trap on_exit EXIT

ingest_scope() {
  set_stage "scope-ingestion"
  banner "STAGE 0 - Scope Ingestion"
  local out="${OUTPUT_DIR}/scope"
  local raw="${out}/raw_scope.txt"

  {
    echo "$DOMAIN"
    if [[ -n "$SCOPE_FILE" && -f "$SCOPE_FILE" ]]; then
      grep -vE '^\s*#|^\s*$' "$SCOPE_FILE" || true
    fi
  } | sed 's/[[:space:]]//g' | sort -u > "$raw"

  awk '{print tolower($0)}' "$raw" | sed 's#https\?://##; s#/.*##' > "${out}/scope_clean.txt"
  grep '^\*\.' "${out}/scope_clean.txt" | sort -u > "${out}/wildcards.txt" || true
  sed 's/^\*\.//' "${out}/scope_clean.txt" | sed 's/^\.//' | sort -u > "${out}/roots.txt"

  local roots_count wild_count
  roots_count=$(wc -l < "${out}/roots.txt" 2>/dev/null || echo 0)
  wild_count=$(wc -l < "${out}/wildcards.txt" 2>/dev/null || echo 0)

  success "Scope normalized: ${roots_count} root(s), ${wild_count} wildcard pattern(s)"
  notify_send "Scope loaded" "${roots_count} roots / ${wild_count} wildcards" "info"
}

stage_subdomain_enum() {
  set_stage "passive-recon"
  banner "STAGE 1 - Passive Recon"
  local roots="${OUTPUT_DIR}/scope/roots.txt"
  local out="${OUTPUT_DIR}/subs"

  if [[ ! -s "$roots" ]]; then
    warn "No roots available, skipping subdomain enumeration"
    return
  fi

  while IFS= read -r root; do
    [[ -z "$root" ]] && continue
    log "subfinder -> $root"
    subfinder -d "$root" -silent -all -o "${out}/subfinder_${root}.txt" 2>/dev/null || true

    if command -v amass &>/dev/null; then
      log "amass(passive) -> $root"
      amass enum -passive -d "$root" -timeout 10 -o "${out}/amass_${root}.txt" 2>/dev/null || true
    fi

    if command -v assetfinder &>/dev/null; then
      log "assetfinder -> $root"
      assetfinder --subs-only "$root" > "${out}/assetfinder_${root}.txt" 2>/dev/null || true
    fi
  done < "$roots"

  cat "${out}"/*.txt 2>/dev/null \
    | grep -E '^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$' \
    | sort -u > "${out}/all_subs_raw.txt"

  if "$STRICT_SCOPE"; then
    : > "${out}/all_subs.txt"
    while IFS= read -r root; do
      grep -iE "(^|\.)${root//./\\.}$" "${out}/all_subs_raw.txt" >> "${out}/all_subs.txt" || true
    done < "$roots"
    sort -u "${out}/all_subs.txt" -o "${out}/all_subs.txt"
  else
    cp "${out}/all_subs_raw.txt" "${out}/all_subs.txt"
  fi

  local count
  count=$(safe_count "${out}/all_subs.txt")
  success "Subdomain enumeration complete: ${count} unique assets"

  # Delta Recon Logic
  local history_file="${HISTORY_DIR}/${safe_root}_subs.txt"
  if [[ -f "$history_file" ]]; then
    local delta_file="${out}/new_subs.txt"
    grep -vFf "$history_file" "${out}/all_subs.txt" > "$delta_file" || true
    local new_count
    new_count=$(safe_count "$delta_file")
    if (( new_count > 0 )); then
      notify_send "New Subdomains Found" "🚨 ${new_count} new assets since last run!" "high"
      notify_result_snapshot "New assets" "$delta_file" "high" 20
    fi
  fi
  cat "${out}/all_subs.txt" >> "$history_file"
  sort -u "$history_file" -o "$history_file"

  notify_result_snapshot "Subdomains found" "${out}/all_subs.txt" "info" 25
}

stage_progressive_stream() {
  local host="$1"
  local stream_out="${OUTPUT_DIR}/urls/streaming_katana.txt"
  
  log "Stream-Crawl: starting on ${host}"
  # Run a fast katana crawl in background
  katana -u "$host" -silent -depth 1 -o "${TMP_DIR}/stream_$(echo $host | sed 's#https\?://##; s#/#_#g').txt" 2>/dev/null &
}

stage_live_hosts() {
  set_stage "live-host-validation"
  banner "STAGE 2 - Live Host Validation"
  local in="${OUTPUT_DIR}/subs/all_subs.txt"
  local out="${OUTPUT_DIR}/hosts"

  if [[ ! -s "$in" ]]; then
    warn "No subdomains found, skipping live host validation"
    return
  fi

  if "$FAST_PROBE"; then
    HTTPX_RL=300
    HTTPX_THREADS=200
    HTTPX_PORTS="80,443"
    warn "FAST_PROBE enabled: RL=300, Threads=200, Ports=80,443"
  fi

  log "httpx streaming live hosts to background tasks..."
  : > "${out}/live_urls.txt"
  
  # Stream httpx output to process hosts as they are found
  "$HTTPX_CMD" -l "$in" \
    -ports "$HTTPX_PORTS" \
    -silent -follow-redirects \
    -rl "$HTTPX_RL" \
    -t "$HTTPX_THREADS" \
    -retries 1 \
    -timeout 5 2>/dev/null | while read -r url; do
      echo "$url" >> "${out}/live_urls.txt"
      # Every 5 hosts, start a progressive crawl
      local current_count
      current_count=$(wc -l < "${out}/live_urls.txt")
      if (( current_count % 5 == 0 )); then
        stage_progressive_stream "$url"
      fi
    done

  local count
  count=$(safe_count "${out}/live_urls.txt")
  success "Live hosts found: ${count}. Background crawls initiated."
  notify_send "Live hosts" "${count} responsive hosts (Streaming active)" "info"
  cooldown
}

stage_service_discovery() {
  set_stage "service-discovery"
  banner "STAGE 3 - Service Discovery (Naabu)"
  local in="${OUTPUT_DIR}/subs/all_subs.txt"
  local out="${OUTPUT_DIR}/hosts"

  if [[ ! -s "$in" ]]; then
    warn "No subdomains, skipping service discovery"
    return
  fi

  log "Running naabu for port discovery (Top 100 ports)"
  naabu -l "$in" -top-ports 100 -silent -o "${out}/naabu_ports.txt" 2>/dev/null || true

  if [[ -s "${out}/naabu_ports.txt" ]]; then
    local port_count
    port_count=$(safe_count "${out}/naabu_ports.txt")
    success "Service discovery complete: ${port_count} open ports found"
    notify_send "Services Found" "📡 ${port_count} open services discovered (naabu)" "info"
    notify_result_snapshot "Open services" "${out}/naabu_ports.txt" "info" 15
  fi
  cooldown
}

stage_url_discovery() {
  set_stage "url-endpoint-discovery"
  banner "STAGE 4 - URL and Endpoint Discovery"
  local live="${OUTPUT_DIR}/hosts/live_urls.txt"
  local roots="${OUTPUT_DIR}/scope/roots.txt"
  local out="${OUTPUT_DIR}/urls"
  local live_count root_count
  live_count=$(safe_count "$live")
  root_count=$(safe_count "$roots")

  if [[ ! -s "$live" ]]; then
    warn "No live hosts, skipping URL discovery"
    return
  fi

  notify_send "Stage 4 started" "URL discovery from ${live_count} live hosts / ${root_count} roots" "info"

  local stage3_live_list="${TMP_DIR}/stage3_live_hosts.txt"
  head -n "$MAX_LIVE_FOR_URL_DISCOVERY" "$live" > "$stage3_live_list"
  if (( live_count > MAX_LIVE_FOR_URL_DISCOVERY )); then
    warn "Stage 4 capping live hosts from ${live_count} to ${MAX_LIVE_FOR_URL_DISCOVERY} for safety"
  fi

  if "$URL_PARALLEL"; then
    log "katana + gau in bounded parallel mode (complementary sources)"
    run_with_timeout "$KATANA_TIMEOUT_SEC" katana -list "$stage3_live_list" -silent -depth 2 -delay "$KATANA_DELAY" -rl "$KATANA_RL" -jc -o "${out}/katana.txt" >/dev/null 2>&1 &
    local katana_pid=$!

    : > "${out}/gau.txt"
    while IFS= read -r root; do
      [[ -z "$root" ]] && continue
      run_with_timeout "$GAU_TIMEOUT_PER_ROOT_SEC" gau --threads "$GAU_THREADS" --blacklist png,jpg,jpeg,gif,svg,ico,woff,woff2,css "$root" >> "${out}/gau.txt" 2>/dev/null || true
    done < "$roots" &
    local gau_pid=$!

    wait "$katana_pid" || true
    wait "$gau_pid" || true
  else
    log "katana then gau sequential mode"
    run_with_timeout "$KATANA_TIMEOUT_SEC" katana -list "$stage3_live_list" -silent -depth 2 -delay "$KATANA_DELAY" -rl "$KATANA_RL" -jc -o "${out}/katana.txt" >/dev/null 2>&1 || true
    : > "${out}/gau.txt"
    while IFS= read -r root; do
      [[ -z "$root" ]] && continue
      run_with_timeout "$GAU_TIMEOUT_PER_ROOT_SEC" gau --threads "$GAU_THREADS" --blacklist png,jpg,jpeg,gif,svg,ico,woff,woff2,css "$root" >> "${out}/gau.txt" 2>/dev/null || true
    done < "$roots"
  fi

  cat "${out}/katana.txt" "${out}/gau.txt" 2>/dev/null \
    | grep -Ev '\.(png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|css|mp3|mp4|zip|tar|gz)(\?|$)' \
    | sort -u > "${out}/all_urls.txt"

  cap_file_lines "${out}/all_urls.txt" 12000

  if "$PROGRESSIVE_STAGES" && ! "$PASSIVE_ONLY"; then
    local phase1_count
    phase1_count=$(safe_count "${out}/all_urls.txt")
    notify_send "Stage 4 progressive wave" "Launching early Stage 6/8/9 scan on ${phase1_count} URLs" "medium"
    stage_js_analysis
    stage_param_discovery
    stage_vuln_scan
    set_stage "url-endpoint-discovery"
  fi

  if "$SKIP_WAYBACK"; then
    warn "Skipping waybackpack in Stage 4 (--skip-wayback)"
  elif command -v waybackpack &>/dev/null; then
    notify_send "Stage 4 progress" "katana + gau phase completed, running waybackpack (bounded)" "info"
    : > "${out}/wayback.txt"
    head -n "$MAX_ROOTS_FOR_ARCHIVE" "$roots" > "${TMP_DIR}/stage3_archive_roots.txt"
    while IFS= read -r root; do
      [[ -z "$root" ]] && continue
      run_with_timeout "$WAYBACK_TIMEOUT_PER_ROOT_SEC" waybackpack "$root" --list --to-date "$(date +%Y%m%d)" >> "${out}/wayback.txt" 2>/dev/null || true
    done < "${TMP_DIR}/stage3_archive_roots.txt"
    if (( root_count > MAX_ROOTS_FOR_ARCHIVE )); then
      warn "Stage 4 archive roots capped from ${root_count} to ${MAX_ROOTS_FOR_ARCHIVE}"
    fi
  fi

  cat "${out}"/*.txt 2>/dev/null \
    | grep -Ev '\.(png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot|css|mp3|mp4|zip|tar|gz)(\?|$)' \
    | sort -u > "${out}/all_urls.txt"

  cap_file_lines "${out}/all_urls.txt" 12000

  local count
  count=$(safe_count "${out}/all_urls.txt")
  success "URLs discovered: ${count}"
  notify_send "URL corpus" "${count} unique URLs" "info"
  notify_result_snapshot "URL corpus generated" "${out}/all_urls.txt" "info" 25
  cooldown
}

stage_cloud_storage() {
  set_stage "cloud-storage"
  banner "STAGE 5 - Cloud Storage Enumeration"
  local roots="${OUTPUT_DIR}/scope/roots.txt"
  local out="${OUTPUT_DIR}/vulns"

  if [[ ! -s "$roots" ]]; then
    return
  fi

  log "Running s3scanner on root domains"
  s3scanner -bucket-file "$roots" 2>/dev/null | grep "\[found\]" > "${out}/s3_buckets.txt" || true

  if [[ -s "${out}/s3_buckets.txt" ]]; then
    local bucket_count
    bucket_count=$(safe_count "${out}/s3_buckets.txt")
    success "Cloud enumeration complete: ${bucket_count} buckets found"
    notify_send "Cloud Buckets" "☁️ ${bucket_count} storage buckets identified!" "medium"
    notify_result_snapshot "Discovered buckets" "${out}/s3_buckets.txt" "medium" 15
  fi
  cooldown
}

stage_js_analysis() {
  set_stage "js-analysis"
  banner "STAGE 6 - JS Analysis & Secret Discovery"
  local urls="${OUTPUT_DIR}/urls/all_urls.txt"
  local out="${OUTPUT_DIR}/vulns"

  if [[ ! -s "$urls" ]]; then
    warn "No URLs for JS analysis"
    return
  fi

  grep -Ei '\.js(\?|$)' "$urls" | sort -u > "${TMP_DIR}/js_files.txt" || true
  
  if [[ -s "${TMP_DIR}/js_files.txt" ]]; then
    local js_count
    js_count=$(wc -l < "${TMP_DIR}/js_files.txt")
    log "Analyzing ${js_count} JS files for secrets/endpoints"
    nuclei -l "${TMP_DIR}/js_files.txt" -tags token,exposure,secret -severity info,low,medium,high -rl "$NUCLEI_RATE" -o "${out}/js_secrets_nuclei.txt" 2>/dev/null || true
    
    if command -v trufflehog &>/dev/null; then
      log "Running trufflehog on JS endpoints"
      while IFS= read -r js_url; do
        trufflehog filesystem "${js_url}" --only-verified --json >> "${out}/trufflehog_secrets.json" 2>/dev/null || true
      done < "${TMP_DIR}/js_files.txt"
    fi

    if [[ -s "${out}/js_secrets_nuclei.txt" || -s "${out}/trufflehog_secrets.json" ]]; then
      notify_send "JS Secrets Found" "🔑 Potential exposures found in JS files (nuclei/trufflehog)" "high"
    fi
  fi
  cooldown
}

stage_content_discovery() {
  set_stage "content-discovery"
  banner "STAGE 7 - Content Discovery"
  local live="${OUTPUT_DIR}/hosts/live_urls.txt"
  local out="${OUTPUT_DIR}/content"

  if "$SKIP_CONTENT"; then
    warn "Skipping content discovery (--skip-content)"
    return
  fi
  if "$PASSIVE_ONLY"; then
    warn "Passive-only mode, skipping content discovery"
    return
  fi
  if [[ ! -s "$live" ]]; then
    warn "No live URLs, skipping content discovery"
    return
  fi
  if [[ ! -f "$WORDLIST" ]]; then
    warn "Wordlist missing: $WORDLIST"
    return
  fi
  if ! command -v ffuf &>/dev/null; then
    warn "ffuf missing, skipping content discovery"
    return
  fi

  head -n "$MAX_LIVE_FOR_CONTENT" "$live" > "${TMP_DIR}/content_targets.txt"
  log "Sequential ffuf over up to ${MAX_LIVE_FOR_CONTENT} hosts"

  while IFS= read -r target; do
    [[ -z "$target" ]] && continue
    local safe_name
    safe_name="$(echo "$target" | sed 's#https\?://##; s#[/:]#_#g')"

    ffuf -u "${target}/FUZZ" \
      -w "$WORDLIST" \
      -mc 200,201,204,301,302,307,401,403,405 \
      -rate "$FFUF_RATE" \
      -t 15 \
      -timeout 10 \
      -o "${out}/ffuf_${safe_name}.json" \
      -of json \
      -s 2>/dev/null || true

    sleep 2
  done < "${TMP_DIR}/content_targets.txt"

  success "Content discovery complete"
  cooldown
}

stage_param_discovery() {
  set_stage "parameter-discovery"
  banner "STAGE 8 - Parameter Discovery"
  local urls="${OUTPUT_DIR}/urls/all_urls.txt"
  local out="${OUTPUT_DIR}/params"

  if "$SKIP_PARAMS"; then
    warn "Skipping parameter discovery (--skip-params)"
    return
  fi
  if [[ ! -s "$urls" ]]; then
    warn "No URLs, skipping parameter discovery"
    return
  fi
  if ! command -v arjun &>/dev/null; then
    warn "arjun missing, skipping parameter discovery"
    return
  fi

  grep -E '(\?|&)[a-zA-Z0-9_]+(=|$)' "$urls" | sort -u > "${TMP_DIR}/param_candidates.txt" || true
  cap_file_lines "${TMP_DIR}/param_candidates.txt" 4000

  local param_input="${TMP_DIR}/param_candidates_to_scan.txt"
  if "$PROGRESSIVE_STAGES"; then
    filter_unseen_lines "${TMP_DIR}/param_candidates.txt" "$PARAM_SEEN_FILE" "$param_input" 2000
  else
    cp "${TMP_DIR}/param_candidates.txt" "$param_input"
  fi

  local count
  count=$(safe_count "$param_input")
  if (( count == 0 )); then
    success "No new parameterized URLs to process"
    return
  fi
  log "arjun against ${count} parameterized URLs"

  local batch_tag
  batch_tag="$(date +%H%M%S)_$RANDOM"
  local param_batch="${out}/params_${batch_tag}.json"
  arjun -i "$param_input" -t "$ARJUN_THREADS" --rate-limit 20 -o "$param_batch" 2>/dev/null || true
  if [[ -s "$param_batch" ]]; then
    cp "$param_batch" "${out}/params.json"
  fi
  success "Parameter discovery complete"
  notify_send "Parameter discovery done" "Processed ${count} candidate URLs" "info"
  cooldown
}

stage_vuln_scan() {
  set_stage "automated-vulnerability-scan"
  banner "STAGE 9 - Automated Vulnerability Scan"
  local urls="${OUTPUT_DIR}/urls/all_urls.txt"
  local out="${OUTPUT_DIR}/vulns"

  if "$PASSIVE_ONLY"; then
    warn "Passive-only mode, skipping active vuln scan"
    return
  fi
  if [[ ! -s "$urls" ]]; then
    warn "No URLs, skipping vuln scan"
    return
  fi

  local active_input="${TMP_DIR}/active_urls_to_scan.txt"
  if "$PROGRESSIVE_STAGES"; then
    filter_unseen_lines "$urls" "$VULN_SEEN_FILE" "$active_input" "$MAX_URLS_FOR_ACTIVE_SCAN"
  else
    cp "$urls" "$active_input"
    cap_file_lines "$active_input" "$MAX_URLS_FOR_ACTIVE_SCAN"
  fi

  local active_count
  active_count=$(safe_count "$active_input")
  if (( active_count == 0 )); then
    success "No new URLs for vuln scan"
    return
  fi

  local batch_tag
  batch_tag="$(date +%H%M%S)_$RANDOM"
  local nuclei_batch="${out}/nuclei_${batch_tag}.txt"

  log "nuclei first (broad coverage, moderate rate)"
  nuclei \
    -l "$active_input" \
    -t "${HOME}/nuclei-templates/" \
    -severity low,medium,high,critical \
    -rl "$NUCLEI_RATE" \
    -bulk-size "$NUCLEI_BULK" \
    -c 50 \
    -timeout 10 \
    -retries 1 \
    -o "$nuclei_batch" \
    2>/dev/null || true

  if [[ -s "$nuclei_batch" ]]; then
    cat "$nuclei_batch" >> "${out}/nuclei_all.txt"
    sort -u "${out}/nuclei_all.txt" -o "${out}/nuclei_all.txt"
    grep -Ei '\[(high|critical)\]' "$nuclei_batch" >> "${out}/nuclei_highcrit.txt" || true
    sort -u "${out}/nuclei_highcrit.txt" -o "${out}/nuclei_highcrit.txt" || true
  fi

  if [[ -s "${out}/nuclei_highcrit.txt" ]]; then
    local hc_count
    hc_count=$(wc -l < "${out}/nuclei_highcrit.txt")
    warn "nuclei high/critical findings: ${hc_count}"
    notify_send "nuclei high/critical" "${hc_count} findings in nuclei_highcrit.txt" "critical"
    notify_pipe_file "nuclei high/critical details" "${out}/nuclei_highcrit.txt" "critical"
  else
    success "nuclei complete with no high/critical hits"
  fi

  if "$NUCLEI_ONLY"; then
    warn "--nuclei-only enabled, skipping dalfox/ghauri"
    return
  fi

  grep '\?' "$active_input" | sort -u > "${TMP_DIR}/param_active_urls.txt" || true
  cap_file_lines "${TMP_DIR}/param_active_urls.txt" 1200

  if command -v dalfox &>/dev/null && [[ -s "${TMP_DIR}/param_active_urls.txt" ]]; then
    local dalfox_batch="${out}/xss_dalfox_${batch_tag}.txt"
    log "dalfox (parameterized URLs only)"
    dalfox file "${TMP_DIR}/param_active_urls.txt" --worker "$DALFOX_WORKERS" --delay 400 --timeout 10 --skip-bav -o "$dalfox_batch" 2>/dev/null || true
    if [[ -s "$dalfox_batch" ]]; then
      cat "$dalfox_batch" >> "${out}/xss_dalfox.txt"
      sort -u "${out}/xss_dalfox.txt" -o "${out}/xss_dalfox.txt" || true
      notify_send "dalfox hit(s)" "Potential XSS in xss_dalfox.txt" "high"
      notify_pipe_file "dalfox details" "${out}/xss_dalfox.txt" "high"
    fi
  fi

  cooldown

  if command -v ghauri &>/dev/null && [[ -s "${TMP_DIR}/param_active_urls.txt" ]]; then
    local ghauri_batch="${out}/sqli_ghauri_${batch_tag}.txt"
    log "ghauri (bounded list)"
    ghauri --list "${TMP_DIR}/param_active_urls.txt" --batch --level 1 --threads 2 --delay 1 --output "$ghauri_batch" 2>/dev/null || true
    if [[ -s "$ghauri_batch" ]]; then
      cat "$ghauri_batch" >> "${out}/sqli_ghauri.txt"
      notify_send "ghauri hit(s)" "Potential SQLi in sqli_ghauri.txt" "critical"
      notify_pipe_file "ghauri details" "${out}/sqli_ghauri.txt" "critical"
    fi
  fi
}

stage_targeted() {
  set_stage "targeted-checks"
  banner "STAGE 10 - Targeted Checks (Conditional)"
  local live_full="${OUTPUT_DIR}/hosts/live_full.txt"
  local urls="${OUTPUT_DIR}/urls/all_urls.txt"
  local out="${OUTPUT_DIR}/vulns"

  if "$PASSIVE_ONLY"; then
    warn "Passive-only mode, skipping targeted checks"
    return
  fi
  if [[ ! -s "$live_full" ]]; then
    return
  fi

  if command -v corsy &>/dev/null && grep -qi 'access-control|cors' "$live_full" 2>/dev/null; then
    log "Running corsy due to CORS fingerprints"
    awk '{print $1}' "$live_full" | head -n 60 | corsy -i /dev/stdin -t 3 > "${out}/cors_corsy.txt" 2>/dev/null || true
  fi

  if grep -qiE 'graphql|/gql|/api/graph' "$urls" 2>/dev/null; then
    grep -iE 'graphql|/gql|/api/graph' "$urls" | sort -u > "${out}/graphql_endpoints.txt" || true
    local gql_count
    gql_count=$(wc -l < "${out}/graphql_endpoints.txt" 2>/dev/null || echo 0)
    [[ "$gql_count" -gt 0 ]] && notify_send "GraphQL endpoints" "${gql_count} endpoints for manual review" "info"
  fi

  if [[ -n "$SMUGGLER_CMD" ]]; then
    head -n 8 "${OUTPUT_DIR}/hosts/live_urls.txt" | while IFS= read -r u; do
      if [[ "$SMUGGLER_CMD" == "__zsh_alias_smuggler__" ]]; then
        zsh -ic "smuggler -u '$u'" >> "${out}/smuggling.txt" 2>/dev/null || true
      else
        "$SMUGGLER_CMD" -u "$u" >> "${out}/smuggling.txt" 2>/dev/null || true
      fi
      sleep 1
    done
  fi
}

stage_screenshots() {
  set_stage "visual-recon"
  banner "STAGE 11 - Visual Recon"
  local live="${OUTPUT_DIR}/hosts/live_urls.txt"
  local out="${OUTPUT_DIR}/screenshots"

  if "$SKIP_SCREENSHOT"; then
    warn "Skipping visual recon (--skip-screenshot)"
    return
  fi
  if ! command -v gowitness &>/dev/null; then
    warn "gowitness missing, skipping screenshots"
    return
  fi
  if [[ ! -s "$live" ]]; then
    return
  fi

  head -n 150 "$live" > "${TMP_DIR}/shot_targets.txt"
  gowitness file -f "${TMP_DIR}/shot_targets.txt" --delay 2 --timeout 15 --threads 3 --screenshot-path "$out" 2>/dev/null || true
  success "Screenshots saved in ${out}/"
}

stage_triage() {
  set_stage "triage"
  banner "STAGE 12 - Triage and Signal Reduction"
  local urls="${OUTPUT_DIR}/urls/all_urls.txt"
  local out="${OUTPUT_DIR}/urls"

  if [[ ! -s "$urls" ]]; then
    warn "No URLs for triage"
    return
  fi

  local interesting_params='id|uid|user|admin|token|key|secret|pass|auth|redirect|url|next|return|file|path|cmd|exec|query|search|q|page|ref|callback|origin|host'
  grep -Ei "(\?|&)(${interesting_params})=" "$urls" | sort -u > "${out}/interesting_params.txt" || true
  grep -iE '(login|logout|signin|signup|register|admin|dashboard|account|profile|password|reset|api/v[0-9]|graphql|upload|import|export)' "$urls" | sort -u > "${out}/sensitive_endpoints.txt" || true
  grep ' 403' "${OUTPUT_DIR}/hosts/live_full.txt" | awk '{print $1}' > "${out}/forbidden_403.txt" || true

  local ip_count sp_count
  ip_count=$(safe_count "${out}/interesting_params.txt")
  sp_count=$(safe_count "${out}/sensitive_endpoints.txt")
  success "Triage complete: ${ip_count} interesting params, ${sp_count} sensitive endpoints"
  notify_send "Triage done" "${ip_count} interesting params | ${sp_count} sensitive endpoints" "info"
  notify_result_snapshot "Interesting parameters" "${out}/interesting_params.txt" "info" 20
  notify_result_snapshot "Sensitive endpoints" "${out}/sensitive_endpoints.txt" "info" 20
}

check_waf() {
  if "$PASSIVE_ONLY"; then return; fi
  local live="${OUTPUT_DIR}/hosts/live_urls.txt"
  if [[ ! -s "$live" ]]; then return; fi
  
  if command -v wafw00f &>/dev/null; then
    log "Checking for WAF to adjust politeness"
    local sample
    sample=$(head -n 3 "$live")
    for u in $sample; do
      if wafw00f "$u" 2>/dev/null | grep -qi "is behind"; then
        warn "WAF detected on $u. Enabling extra politeness mode."
        FFUF_RATE=10
        NUCLEI_RATE=10
        HTTPX_RL=20
        HTTPX_THREADS=15
        KATANA_DELAY=1500
        STAGE_COOLDOWN_MIN=5
        STAGE_COOLDOWN_MAX=10
        break
      fi
    done
  fi
}

generate_report() {
  local mode="${1:-final}"
  set_stage "report-generation"
  banner "FINAL REPORT"
  local report="${OUTPUT_DIR}/REPORT_${safe_root}_${DATE}.txt"
  local report_html="${OUTPUT_DIR}/REPORT_${safe_root}_${DATE}.html"
  local pipeline_status="${SCRIPT_STATUS}"
  local completion_label="Final"
  local notify_title="Recon complete"
  local snapshot_title="Final report generated"

  if [[ "$mode" != "final" ]]; then
    completion_label="Partial"
    notify_title="Recon partial report"
    snapshot_title="Partial report generated"
  fi

  local scope_roots scope_wild recon_subs recon_live recon_urls
  local vulns_hc vulns_all vulns_xss vulns_sqli
  local triage_ip triage_sensitive services_count cloud_buckets

  scope_roots=$(safe_count "${OUTPUT_DIR}/scope/roots.txt")
  scope_wild=$(safe_count "${OUTPUT_DIR}/scope/wildcards.txt")
  recon_subs=$(safe_count "${OUTPUT_DIR}/subs/all_subs.txt")
  recon_live=$(safe_count "${OUTPUT_DIR}/hosts/live_urls.txt")
  recon_urls=$(safe_count "${OUTPUT_DIR}/urls/all_urls.txt")
  vulns_hc=$(safe_count "${OUTPUT_DIR}/vulns/nuclei_highcrit.txt")
  vulns_all=$(safe_count "${OUTPUT_DIR}/vulns/nuclei_all.txt")
  vulns_xss=$(safe_count "${OUTPUT_DIR}/vulns/xss_dalfox.txt")
  vulns_sqli=$(safe_count "${OUTPUT_DIR}/vulns/sqli_ghauri.txt")
  triage_ip=$(safe_count "${OUTPUT_DIR}/urls/interesting_params.txt")
  triage_sensitive=$(safe_count "${OUTPUT_DIR}/urls/sensitive_endpoints.txt")
  services_count=$(safe_count "${OUTPUT_DIR}/hosts/naabu_ports.txt")
  cloud_buckets=$(safe_count "${OUTPUT_DIR}/vulns/s3_buckets.txt")

  {
    echo "============================================"
    echo "BBP AUTOMATE REPORT"
    echo "Generated: $(date)"
    echo "Report Type: ${completion_label}"
    echo "Pipeline Status: ${pipeline_status}"
    echo "Root Input: ${DOMAIN}"
    echo "Passive Only: ${PASSIVE_ONLY}"
    echo "============================================"
    echo ""
    echo "[Scope]"
    echo "roots:     ${scope_roots}"
    echo "wildcards: ${scope_wild}"
    echo ""
    echo "[Infrastructure]"
    echo "subdomains: ${recon_subs}"
    echo "live hosts: ${recon_live}"
    echo "open ports: ${services_count}"
    echo "S3 buckets: ${cloud_buckets}"
    echo ""
    echo "[Recon]"
    echo "urls:       ${recon_urls}"
    echo ""
    echo "[Vulns]"
    echo "nuclei high/critical: ${vulns_hc}"
    echo "nuclei all:           ${vulns_all}"
    echo "dalfox:               ${vulns_xss}"
    echo "ghauri:               ${vulns_sqli}"
    echo ""
    echo "[Manual Pivot Priorities]"
    echo "1) ${OUTPUT_DIR}/urls/sensitive_endpoints.txt"
    echo "2) ${OUTPUT_DIR}/urls/interesting_params.txt"
    echo "3) ${OUTPUT_DIR}/vulns/nuclei_highcrit.txt"
    echo "4) ${OUTPUT_DIR}/urls/forbidden_403.txt"
    echo ""
    echo "[Output Dir]"
    echo "${OUTPUT_DIR}/"
  } > "$report"

  {
    echo "<!doctype html>"
    echo "<html lang=\"en\">"
    echo "<head>"
    echo "  <meta charset=\"utf-8\">"
    echo "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    echo "  <title>BBP Automate Report - ${safe_root}</title>"
    echo "  <style>"
    echo "    :root{--bg:#090312;--bg2:#130625;--card:#120a24;--ink:#e8ecff;--muted:#aeb7df;--line:#3b1f6b;--neon:#00f5d4;--neon2:#ff4fd8;--warn:#ffd166;--danger:#ff5d8f;}"
    echo "    *{box-sizing:border-box;}"
    echo "    body{margin:0;background:radial-gradient(circle at 15% 10%,#241047 0%,var(--bg) 45%),linear-gradient(140deg,var(--bg),var(--bg2));color:var(--ink);font-family:'JetBrains Mono','Fira Code','Consolas',monospace;}"
    echo "    .wrap{max-width:1240px;margin:28px auto;padding:0 18px;}"
    echo "    .hero{background:linear-gradient(125deg,rgba(0,245,212,.16),rgba(255,79,216,.14));border:1px solid rgba(0,245,212,.35);box-shadow:0 0 0 1px rgba(255,79,216,.15) inset,0 12px 30px rgba(0,0,0,.35);color:var(--ink);border-radius:16px;padding:22px 24px;}"
    echo "    .hero h1{letter-spacing:.5px;text-shadow:0 0 12px rgba(0,245,212,.45);}"
    echo "    .meta{color:var(--muted);font-size:13px;margin-top:9px;}"
    echo "    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:16px 0 22px;}"
    echo "    .card{background:linear-gradient(180deg,rgba(255,255,255,.02),rgba(255,255,255,.00));border:1px solid var(--line);border-radius:12px;padding:14px 16px;box-shadow:0 0 24px rgba(0,0,0,.18);}" 
    echo "    .k{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.8px;}"
    echo "    .v{font-size:28px;font-weight:700;margin-top:8px;color:var(--neon);text-shadow:0 0 12px rgba(0,245,212,.3);}" 
    echo "    .sec{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:12px 0;box-shadow:0 0 24px rgba(0,0,0,.18);}"
    echo "    h1,h2,h3{margin:0;}"
    echo "    h2{font-size:17px;margin-bottom:10px;color:var(--neon2);text-shadow:0 0 10px rgba(255,79,216,.22);}"
    echo "    ul{margin:8px 0 0 18px;padding:0;}"
    echo "    li{margin:4px 0;color:var(--ink);}"
    echo "    code{background:#1d1134;border:1px solid #3a1f69;padding:2px 6px;border-radius:6px;color:#9fe8ff;}"
    echo "    .danger{color:var(--danger)!important;text-shadow:0 0 10px rgba(255,93,143,.35);}"
    echo "    .warn{color:var(--warn)!important;text-shadow:0 0 10px rgba(255,209,102,.25);}"
    echo "  </style>"
    echo "</head><body><div class=\"wrap\">"
    echo "<section class=\"hero\"><h1>BBP Automate Report</h1><div class=\"meta\">Type: ${completion_label} | Status: ${pipeline_status} | Target: ${DOMAIN} | Generated: $(date) | Passive only: ${PASSIVE_ONLY}</div></section>"
    echo "<section class=\"grid\">"
    echo "  <div class=\"card\"><div class=\"k\">Subdomains</div><div class=\"v\">${recon_subs}</div></div>"
    echo "  <div class=\"card\"><div class=\"k\">Services</div><div class=\"v\">${services_count}</div></div>"
    echo "  <div class=\"card\"><div class=\"k\">Cloud Buckets</div><div class=\"v\">${cloud_buckets}</div></div>"
    echo "  <div class=\"card\"><div class=\"k\">Nuclei High/Critical</div><div class=\"v danger\">${vulns_hc}</div></div>"
    echo "  <div class=\"card\"><div class=\"k\">Interesting Params</div><div class=\"v warn\">${triage_ip}</div></div>"
    echo "  <div class=\"card\"><div class=\"k\">Sensitive Endpoints</div><div class=\"v warn\">${triage_sensitive}</div></div>"
    echo "</section>"
    echo "<section class=\"sec\"><h2>Scope</h2><ul><li>Roots: <strong>${scope_roots}</strong></li><li>Wildcards: <strong>${scope_wild}</strong></li></ul></section>"
    echo "<section class=\"sec\"><h2>Vulnerability Summary</h2><ul><li>Nuclei all: <strong>${vulns_all}</strong></li><li>Nuclei high/critical: <strong>${vulns_hc}</strong></li><li>Dalfox hits: <strong>${vulns_xss}</strong></li><li>Ghauri hits: <strong>${vulns_sqli}</strong></li></ul></section>"
    echo "<section class=\"sec\"><h2>Manual Pivot Priorities</h2><ul><li><code>${OUTPUT_DIR}/urls/sensitive_endpoints.txt</code></li><li><code>${OUTPUT_DIR}/urls/interesting_params.txt</code></li><li><code>${OUTPUT_DIR}/vulns/nuclei_highcrit.txt</code></li><li><code>${OUTPUT_DIR}/urls/forbidden_403.txt</code></li></ul></section>"
    echo "<section class=\"sec\"><h2>Top Subdomains (20)</h2><ul>"
    while IFS= read -r line; do
      echo "<li>${line}</li>"
    done < <(safe_head "${OUTPUT_DIR}/subs/all_subs.txt" 20)
    echo "</ul></section>"
    echo "<section class=\"sec\"><h2>Top URLs (20)</h2><ul>"
    while IFS= read -r line; do
      echo "<li>${line}</li>"
    done < <(safe_head "${OUTPUT_DIR}/urls/all_urls.txt" 20)
    echo "</ul></section>"
    echo "</div></body></html>"
  } > "$report_html"

  REPORT_GENERATED=true

  cat "$report"
  notify_send "$notify_title" "Report: ${report##*/} | HTML: ${report_html##*/}" "info"
  notify_result_snapshot "$snapshot_title" "$report" "info" 35
}

main() {
  set_stage "startup"
  banner "NetRunn3r.sh"
  log "Target input: ${DOMAIN}"
  log "Output directory: ${OUTPUT_DIR}"
  log "Log file: ${LOG_FILE}"
  log "Mode: $([[ "$PASSIVE_ONLY" == true ]] && echo passive-only || echo active-enabled)"
  log "URL discovery mode: $([[ "$URL_PARALLEL" == true ]] && echo bounded-parallel || echo sequential)"
  log "Progressive stage handoff: $([[ "$PROGRESSIVE_STAGES" == true ]] && echo enabled || echo disabled)"

  check_tools
  resolve_httpx_cmd
  if [[ -z "$HTTPX_CMD" ]]; then
    err "ProjectDiscovery httpx not found. Current 'httpx' in PATH is likely a different tool (e.g. python httpx)."
    err "Install PD httpx and ensure it is available (example: ${HOME}/.pdtm/go/bin/httpx)."
    exit 1
  fi
  log "Using httpx command: $HTTPX_CMD"

  resolve_smuggler_cmd
  if [[ "$SMUGGLER_CMD" == "__zsh_alias_smuggler__" ]]; then
    log "Using smuggler via zsh alias"
  elif [[ -n "$SMUGGLER_CMD" ]]; then
    log "Using smuggler command: $SMUGGLER_CMD"
  else
    warn "smuggler not found in PATH or zsh alias (optional stage will be skipped)"
  fi
  notify_send "Recon started" "${DOMAIN} at $(date +%H:%M:%S)" "info"

  ingest_scope
  stage_subdomain_enum
  stage_live_hosts
  check_waf
  stage_service_discovery
  stage_url_discovery
  stage_cloud_storage
  stage_js_analysis
  stage_content_discovery
  stage_param_discovery
  stage_vuln_scan
  stage_targeted
  stage_screenshots
  stage_triage
  generate_report

  SCRIPT_STATUS="completed"
  SCRIPT_COMPLETED=true
  success "Pipeline complete. Output: ${OUTPUT_DIR}/"
}

main "$@"