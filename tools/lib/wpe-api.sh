#!/usr/bin/env bash
# wpe-api.sh — WP Engine REST API wrapper functions
# Requires: common.sh sourced first (for WPE_API_USER, WPE_API_PASS, logging)

WPE_API_BASE="https://api.wpengineapi.com/v1"

# -------------------------------------------------------------------
# Core API call with retry on 429
# Usage: wpe_api_call GET "/installs" [json_body]
# -------------------------------------------------------------------
wpe_api_call() {
    local method="$1" endpoint="$2" body="${3:-}"
    local url="${WPE_API_BASE}${endpoint}"
    local max_retries=3 retry=0 response http_code

    while [[ $retry -lt $max_retries ]]; do
        local tmpfile
        tmpfile=$(mktemp)

        if [[ -n "$body" ]]; then
            http_code=$(curl -s -o "$tmpfile" -w '%{http_code}' \
                -u "${WPE_API_USER}:${WPE_API_PASS}" \
                -X "$method" \
                -H "Content-Type: application/json" \
                -d "$body" \
                --connect-timeout 10 --max-time 30 \
                "$url" 2>/dev/null)
        else
            http_code=$(curl -s -o "$tmpfile" -w '%{http_code}' \
                -u "${WPE_API_USER}:${WPE_API_PASS}" \
                -X "$method" \
                --connect-timeout 10 --max-time 30 \
                "$url" 2>/dev/null)
        fi

        response=$(cat "$tmpfile")
        rm -f "$tmpfile"

        case "$http_code" in
            200|201|202|204)
                echo "$response"
                return 0
                ;;
            429)
                retry=$((retry + 1))
                local wait=$((retry * 2))
                log_warn "API rate limited (429). Waiting ${wait}s... (retry $retry/$max_retries)"
                sleep "$wait"
                ;;
            401)
                log_error "API authentication failed (401). Check credentials."
                return 1
                ;;
            500)
                log_warn "API returned 500 for $method $endpoint"
                echo "$response"
                return 2
                ;;
            *)
                log_error "API returned $http_code for $method $endpoint"
                echo "$response"
                return 1
                ;;
        esac
    done

    log_error "API call failed after $max_retries retries: $method $endpoint"
    return 1
}

# -------------------------------------------------------------------
# Find WP Engine install by domain or install name
# Sets: INSTALL_ID, INSTALL_NAME, PRIMARY_DOMAIN, PHP_VERSION, WP_VERSION, ACCOUNT_ID, ENVIRONMENT
# -------------------------------------------------------------------
wpe_find_install() {
    local search="$1"
    local offset=0 found=false

    log_info "Searching WP Engine installs for: $search"

    while true; do
        local response
        response=$(wpe_api_call GET "/installs?limit=100&offset=$offset") || return 1

        local count
        count=$(echo "$response" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('results',[])))" 2>/dev/null)

        if [[ "$count" == "0" ]]; then
            break
        fi

        # Search through results
        local match
        match=$(echo "$response" | python3 -c "
import json, sys
data = json.load(sys.stdin)
search = '$search'.lower()
for inst in data.get('results', []):
    name = inst.get('name', '').lower()
    domain = inst.get('primary_domain', '').lower()
    cname = inst.get('cname', '').lower()
    if search == name or search == domain or search in domain or search in name:
        print(json.dumps(inst))
        break
" 2>/dev/null)

        if [[ -n "$match" ]]; then
            INSTALL_ID=$(echo "$match" | python3 -c "import json,sys; print(json.load(sys.stdin)['id'])")
            INSTALL_NAME=$(echo "$match" | python3 -c "import json,sys; print(json.load(sys.stdin)['name'])")
            PRIMARY_DOMAIN=$(echo "$match" | python3 -c "import json,sys; print(json.load(sys.stdin).get('primary_domain',''))")
            PHP_VERSION=$(echo "$match" | python3 -c "import json,sys; print(json.load(sys.stdin).get('php_version',''))")
            WP_VERSION=$(echo "$match" | python3 -c "import json,sys; print(json.load(sys.stdin).get('wp_version',''))")
            ACCOUNT_ID=$(echo "$match" | python3 -c "import json,sys; print(json.load(sys.stdin).get('account',{}).get('id',''))")
            ENVIRONMENT=$(echo "$match" | python3 -c "import json,sys; print(json.load(sys.stdin).get('environment',''))")
            found=true
            break
        fi

        # Check if there are more pages
        local has_next
        has_next=$(echo "$response" | python3 -c "import json,sys; print('yes' if json.load(sys.stdin).get('next') else 'no')" 2>/dev/null)
        if [[ "$has_next" != "yes" ]]; then
            break
        fi

        offset=$((offset + 100))
    done

    if [[ "$found" == "true" ]]; then
        log_success "Found install: $INSTALL_NAME ($PRIMARY_DOMAIN)"
        log_info "  Install ID: $INSTALL_ID"
        log_info "  PHP: $PHP_VERSION | WP: $WP_VERSION | Env: $ENVIRONMENT"
        return 0
    else
        log_error "Install not found for: $search"
        return 1
    fi
}

# -------------------------------------------------------------------
# Create backup
# -------------------------------------------------------------------
wpe_create_backup() {
    local install_id="$1"
    local description="${2:-Pre-update backup $(date +%Y-%m-%d)}"

    log_info "Creating backup: $description"

    local response
    if response=$(wpe_api_call POST "/installs/${install_id}/backups" \
        "{\"description\":\"${description}\",\"notification_emails\":[]}"); then
        log_success "Backup created successfully"
        return 0
    else
        log_warn "Backup API returned error (WP Engine known issue)"
        log_warn "Relying on WP Engine automatic daily backups as fallback"
        return 0  # Non-fatal — WP Engine has daily backups
    fi
}

# -------------------------------------------------------------------
# Purge cache
# -------------------------------------------------------------------
wpe_purge_cache() {
    local install_id="$1"
    local cache_type="${2:-all}"

    log_info "Purging cache (type: $cache_type)..."

    local response
    if response=$(wpe_api_call POST "/installs/${install_id}/purge_cache" \
        "{\"type\":\"${cache_type}\"}"); then
        log_success "Cache purged"
    else
        if echo "$response" | grep -q "rate limited" 2>/dev/null; then
            log_warn "Cache purge rate limited — will clear naturally"
        else
            log_warn "Cache purge returned an error"
        fi
    fi
}

# -------------------------------------------------------------------
# Get domains for an install
# -------------------------------------------------------------------
wpe_get_domains() {
    local install_id="$1"
    wpe_api_call GET "/installs/${install_id}/domains"
}
