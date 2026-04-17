#!/usr/bin/env bash
# common.sh — Shared utilities for WP Security tools
# Source this file: source "$(dirname "$0")/lib/common.sh"

set -euo pipefail

# ─── Colors ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m' # No Color

# ─── Logging ─────────────────────────────────────────────────────────────────
_timestamp() { date '+%Y-%m-%d %H:%M:%S'; }

log_info()    { echo -e "${DIM}[$(_timestamp)]${NC} ${BLUE}[INFO]${NC}    $*"; }
log_success() { echo -e "${DIM}[$(_timestamp)]${NC} ${GREEN}[OK]${NC}      $*"; }
log_warn()    { echo -e "${DIM}[$(_timestamp)]${NC} ${YELLOW}[WARN]${NC}    $*"; }
log_error()   { echo -e "${DIM}[$(_timestamp)]${NC} ${RED}[ERROR]${NC}   $*" >&2; }
log_header()  { echo -e "\n${BOLD}${CYAN}=== $* ===${NC}\n"; }
log_step()    { echo -e "${BOLD}>>>${NC} $*"; }

# ─── Script directory resolution ─────────────────────────────────────────────
# Call this from the main script to resolve SCRIPT_DIR and LIB_DIR
resolve_script_dir() {
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[1]}")" && pwd)"
    LIB_DIR="${SCRIPT_DIR}/lib"
    PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
}

# ─── Domain sanitization ────────────────────────────────────────────────────
# Strips protocol, trailing slash, www prefix, path components
sanitize_domain() {
    local domain="$1"
    domain="${domain#http://}"
    domain="${domain#https://}"
    domain="${domain%%/*}"
    domain="${domain#www.}"
    domain="${domain%.}"
    echo "$domain"
}

# ─── Interactive confirmation ────────────────────────────────────────────────
# Returns 0 if confirmed, 1 if denied
confirm_action() {
    local prompt="${1:-Continue?}"
    local default="${2:-n}"

    if [[ "${FORCE:-}" == "true" ]]; then
        return 0
    fi

    local yn_hint
    if [[ "$default" == "y" ]]; then
        yn_hint="[Y/n]"
    else
        yn_hint="[y/N]"
    fi

    echo -en "${YELLOW}${prompt} ${yn_hint}: ${NC}"
    read -r answer
    answer="${answer:-$default}"

    case "$answer" in
        [yY]|[yY][eE][sS]) return 0 ;;
        *) return 1 ;;
    esac
}

# ─── Authorization confirmation ──────────────────────────────────────────────
# MANDATORY before any active scanning
confirm_authorization() {
    local target="$1"
    echo ""
    echo -e "${BOLD}${RED}  AUTHORIZATION REQUIRED${NC}"
    echo ""
    echo "  You are about to perform a security scan against:"
    echo -e "  ${BOLD}$target${NC}"
    echo ""
    echo "  This must be authorized by the site owner or via a signed"
    echo "  penetration testing agreement or maintenance contract."
    echo ""
    echo -e "  ${YELLOW}Scanning without authorization is unauthorized access.${NC}"
    echo ""
    confirm_action "I confirm I have authorization to scan this target" || {
        log_error "Authorization denied — aborting."
        exit 1
    }
}

# ─── Credential loading ─────────────────────────────────────────────────────
# Loads WP Engine API credentials from ~/.claude/settings.json
# Sets WPE_API_USER and WPE_API_PASS
load_wpe_credentials() {
    local settings_file="$HOME/.claude/settings.json"

    if [[ ! -f "$settings_file" ]]; then
        log_error "Settings file not found: $settings_file"
        return 1
    fi

    # Try jq first, fall back to python3
    if command -v jq &>/dev/null; then
        WPE_API_USER=$(jq -r '.mcpServers.wpengine.env.WP_ENGINE_API_USERNAME // empty' "$settings_file")
        WPE_API_PASS=$(jq -r '.mcpServers.wpengine.env.WP_ENGINE_API_PASSWORD // empty' "$settings_file")
    elif command -v python3 &>/dev/null; then
        WPE_API_USER=$(python3 -c "
import json, sys
with open('$settings_file') as f:
    d = json.load(f)
print(d.get('mcpServers',{}).get('wpengine',{}).get('env',{}).get('WP_ENGINE_API_USERNAME',''))
")
        WPE_API_PASS=$(python3 -c "
import json, sys
with open('$settings_file') as f:
    d = json.load(f)
print(d.get('mcpServers',{}).get('wpengine',{}).get('env',{}).get('WP_ENGINE_API_PASSWORD',''))
")
    else
        log_error "Neither jq nor python3 available for JSON parsing"
        return 1
    fi

    if [[ -z "${WPE_API_USER:-}" || -z "${WPE_API_PASS:-}" ]]; then
        log_error "WP Engine API credentials not found in $settings_file"
        log_error "Expected path: .mcpServers.wpengine.env.WP_ENGINE_API_USERNAME"
        return 1
    fi

    export WPE_API_USER WPE_API_PASS
    log_info "WP Engine API credentials loaded"
}

# ─── Dependency checks ───────────────────────────────────────────────────────
require_commands() {
    local missing=()
    for cmd in "$@"; do
        if ! command -v "$cmd" &>/dev/null; then
            missing+=("$cmd")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required commands: ${missing[*]}"
        return 1
    fi
}

# ─── Date helpers ────────────────────────────────────────────────────────────
today_stamp() { date '+%Y-%m-%d'; }
now_stamp()   { date '+%Y-%m-%d_%H-%M-%S'; }

# ─── HTTP helpers ────────────────────────────────────────────────────────────
# Returns HTTP status code for a URL
http_status() {
    local url="$1"
    local timeout="${2:-10}"
    curl -s -o /dev/null -w '%{http_code}' --connect-timeout "$timeout" --max-time "$((timeout * 3))" -L "$url" 2>/dev/null || echo "000"
}

# Returns response headers for a URL (lowercase)
http_headers() {
    local url="$1"
    local timeout="${2:-10}"
    curl -s -I --connect-timeout "$timeout" --max-time "$((timeout * 3))" -L "$url" 2>/dev/null
}

# Fetch page body
http_body() {
    local url="$1"
    local timeout="${2:-10}"
    curl -s --connect-timeout "$timeout" --max-time "$((timeout * 3))" -L "$url" 2>/dev/null
}

# ─── Array/string helpers ────────────────────────────────────────────────────
# Join array elements with a delimiter
join_by() {
    local d="${1-}" f="${2-}"
    if shift 2; then
        printf '%s' "$f" "${@/#/$d}"
    fi
}

# Check if a value is in an array
in_array() {
    local needle="$1"; shift
    for item in "$@"; do
        [[ "$item" == "$needle" ]] && return 0
    done
    return 1
}

# ─── Temp file management ───────────────────────────────────────────────────
TMPFILES=()

make_temp() {
    local tmpfile
    tmpfile=$(mktemp)
    TMPFILES+=("$tmpfile")
    echo "$tmpfile"
}

cleanup_temps() {
    for f in "${TMPFILES[@]}"; do
        [[ -f "$f" ]] && rm -f "$f"
    done
}

trap cleanup_temps EXIT

# ─── Kali MCP availability ──────────────────────────────────────────────────
KALI_MCP_URL="${KALI_MCP_URL:-http://localhost:5000}"

kali_mcp_available() {
    curl -s --connect-timeout 2 --max-time 5 "${KALI_MCP_URL}/health" &>/dev/null
}

# ─── Usage helper ────────────────────────────────────────────────────────────
die_usage() {
    echo -e "${RED}Error:${NC} $1" >&2
    if [[ -n "${2:-}" ]]; then
        echo -e "\nUsage: $2" >&2
    fi
    exit 1
}
