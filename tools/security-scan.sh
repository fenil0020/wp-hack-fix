#!/usr/bin/env bash
# security-scan.sh — Use Case 2: WordPress Security Scan & Hardening
# Usage: ./tools/security-scan.sh <domain> [options]
#
# Performs: recon, header analysis, SSL check, WP enumeration, hardening deployment

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
source "$SCRIPT_DIR/lib/wpe-api.sh"
source "$SCRIPT_DIR/lib/ssh-commands.sh"
source "$SCRIPT_DIR/lib/report-generator.sh"
source "$SCRIPT_DIR/lib/securitytrails.sh"

PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SITE_DIR="$PROJECT_ROOT/site"

# Findings arrays
declare -a REMEDIATION_LIST=()

# -------------------------------------------------------------------
# Usage
# -------------------------------------------------------------------
usage() {
    cat << EOF
${BOLD}WordPress Security Scan & Hardening Tool${NC}

Usage: $0 <domain> [options]

Options:
  --scan-only         Scan only, do not deploy hardening
  --harden-only       Deploy hardening only (skip scan)
  --skip-kali         Skip Kali MCP enhanced scans
  --skip-dns          Skip SecurityTrails DNS lookup
  --force             Skip confirmation prompts
  -h, --help          Show this help

Examples:
  $0 skyflex.au
  $0 example.com.au --scan-only
  $0 mysite.com --harden-only
EOF
    exit 0
}

# -------------------------------------------------------------------
# Parse arguments
# -------------------------------------------------------------------
TARGET=""
SCAN_ONLY=false
HARDEN_ONLY=false
SKIP_KALI=false
SKIP_DNS=false
FORCE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage ;;
        --scan-only) SCAN_ONLY=true; shift ;;
        --harden-only) HARDEN_ONLY=true; shift ;;
        --skip-kali) SKIP_KALI=true; shift ;;
        --skip-dns) SKIP_DNS=true; shift ;;
        --force) FORCE=true; shift ;;
        -*) die_usage "Unknown option: $1" "$0 <domain> [options]" ;;
        *) TARGET="$1"; shift ;;
    esac
done

[[ -z "$TARGET" ]] && die_usage "No target specified" "$0 <domain>"

export FORCE
DOMAIN=$(sanitize_domain "$TARGET")

# Track counts
COUNT_CRITICAL=0
COUNT_HIGH=0
COUNT_MEDIUM=0
COUNT_LOW=0
COUNT_INFO=0
REPORT_FILE=""
DNS_PHASE_RAN=false

# -------------------------------------------------------------------
# Finding tracker
# -------------------------------------------------------------------
track_finding() {
    local severity="$1" title="$2" detail="$3" remediation="${4:-}"

    case "$severity" in
        CRITICAL) COUNT_CRITICAL=$((COUNT_CRITICAL + 1)); log_error "[CRITICAL] $title" ;;
        HIGH)     COUNT_HIGH=$((COUNT_HIGH + 1)); log_error "[HIGH] $title" ;;
        MEDIUM)   COUNT_MEDIUM=$((COUNT_MEDIUM + 1)); log_warn "[MEDIUM] $title" ;;
        LOW)      COUNT_LOW=$((COUNT_LOW + 1)); log_info "[LOW] $title" ;;
        INFO)     COUNT_INFO=$((COUNT_INFO + 1)); log_success "[INFO] $title" ;;
    esac

    if [[ -n "$REPORT_FILE" ]]; then
        report_add_finding "$REPORT_FILE" "$severity" "$title" "$detail" "$remediation"
    fi

    if [[ -n "$remediation" && "$severity" != "INFO" ]]; then
        REMEDIATION_LIST+=("**[$severity]** $remediation")
    fi
}

# -------------------------------------------------------------------
# Phase 1: Passive Reconnaissance
# -------------------------------------------------------------------
scan_recon() {
    log_header "Phase 1: Reconnaissance"

    # Detect CMS
    local body headers
    body=$(http_body "https://$DOMAIN/?v=$(date +%s)")
    headers=$(http_headers "https://$DOMAIN/")

    # WordPress detection
    if echo "$body" | grep -q "wp-content\|wp-includes\|wp-json"; then
        log_success "CMS: WordPress detected"
        CMS="WordPress"
    else
        log_warn "WordPress fingerprint not found — site may not be WordPress"
        CMS="Unknown"
    fi

    # Hosting detection
    HOSTING="Unknown"
    if echo "$headers" | grep -qi "x-powered-by: WP Engine"; then
        HOSTING="WP Engine"
        log_info "Hosting: WP Engine"
    elif echo "$headers" | grep -qi "x-powered-by.*SiteGround"; then
        HOSTING="SiteGround"
        log_info "Hosting: SiteGround"
    fi

    # CDN/WAF detection
    CDN_WAF="None detected"
    if echo "$headers" | grep -qi "server: cloudflare"; then
        CDN_WAF="Cloudflare"
        log_info "CDN/WAF: Cloudflare"
    elif echo "$headers" | grep -qi "x-sucuri"; then
        CDN_WAF="Sucuri"
        log_info "CDN/WAF: Sucuri"
    fi

    # Web server
    WEB_SERVER=$(echo "$headers" | grep -i "^server:" | head -1 | sed 's/[Ss]erver: *//' | tr -d '\r')
    log_info "Web Server: ${WEB_SERVER:-Unknown}"

    # WordPress version from RSS
    WP_DETECTED_VERSION=""
    local rss_gen
    rss_gen=$(curl -s "https://$DOMAIN/feed/" --max-time 10 2>/dev/null | grep -oP '<generator>.*?</generator>' || echo "")
    if [[ -n "$rss_gen" ]]; then
        WP_DETECTED_VERSION=$(echo "$rss_gen" | grep -oP '[\d.]+' || echo "")
    fi

    # WordPress version from meta
    if [[ -z "$WP_DETECTED_VERSION" ]]; then
        WP_DETECTED_VERSION=$(echo "$body" | grep -oP 'content="WordPress [\d.]+"' | grep -oP '[\d.]+' | head -1 || echo "")
    fi

    if [[ -n "$WP_DETECTED_VERSION" ]]; then
        log_info "WordPress version: $WP_DETECTED_VERSION"
    fi
}

# -------------------------------------------------------------------
# Phase 2: SSL/TLS Check
# -------------------------------------------------------------------
scan_ssl() {
    log_header "Phase 2: SSL/TLS Assessment"

    local cert_info cert_text
    cert_info=$(echo | openssl s_client -servername "$DOMAIN" -connect "$DOMAIN:443" 2>/dev/null)
    cert_text=$(echo "$cert_info" | openssl x509 -noout -text 2>/dev/null)

    if [[ -z "$cert_text" ]]; then
        track_finding "CRITICAL" "SSL Certificate Missing" \
            "Could not retrieve SSL certificate for $DOMAIN" \
            "Install and configure SSL certificate immediately"
        return
    fi

    SSL_ISSUER=$(echo "$cert_text" | grep "Issuer:" | sed 's/.*Issuer: //' | tr -d '\r')
    SSL_NOT_BEFORE=$(echo "$cert_info" | openssl x509 -noout -startdate 2>/dev/null | sed 's/notBefore=//')
    SSL_NOT_AFTER=$(echo "$cert_info" | openssl x509 -noout -enddate 2>/dev/null | sed 's/notAfter=//')
    SSL_SIG=$(echo "$cert_text" | grep "Signature Algorithm:" | head -1 | sed 's/.*Signature Algorithm: //' | tr -d '\r')
    SSL_KEY=$(echo "$cert_text" | grep "Public-Key:" | sed 's/.*Public-Key: //' | tr -d '\r')
    SSL_SAN=$(echo "$cert_text" | grep -A1 "Subject Alternative Name:" | tail -1 | tr -d '\r' | xargs)

    log_info "Issuer: $SSL_ISSUER"
    log_info "Valid: $SSL_NOT_BEFORE — $SSL_NOT_AFTER"
    log_info "Algorithm: $SSL_SIG ($SSL_KEY)"
    log_info "SAN: $SSL_SAN"

    # Check expiry
    local expiry_epoch now_epoch days_remaining
    expiry_epoch=$(date -d "$SSL_NOT_AFTER" +%s 2>/dev/null || echo "0")
    now_epoch=$(date +%s)
    if [[ "$expiry_epoch" -gt 0 ]]; then
        days_remaining=$(( (expiry_epoch - now_epoch) / 86400 ))
        if [[ $days_remaining -lt 14 ]]; then
            track_finding "HIGH" "SSL Certificate Expiring in ${days_remaining} days" \
                "Certificate expires: $SSL_NOT_AFTER" \
                "Renew SSL certificate immediately"
        elif [[ $days_remaining -lt 30 ]]; then
            track_finding "MEDIUM" "SSL Certificate Expiring in ${days_remaining} days" \
                "Certificate expires: $SSL_NOT_AFTER" \
                "Plan SSL certificate renewal"
        else
            log_success "Certificate valid for $days_remaining days"
        fi
    fi
}

# -------------------------------------------------------------------
# Phase 3: Security Headers
# -------------------------------------------------------------------
scan_security_headers() {
    log_header "Phase 3: Security Headers"

    local headers
    headers=$(http_headers "https://$DOMAIN/?v=$(date +%s)")

    declare -A required_headers
    required_headers=(
        ["strict-transport-security"]="HSTS — Forces HTTPS"
        ["content-security-policy"]="CSP — XSS protection policy"
        ["x-frame-options"]="Clickjacking protection"
        ["x-content-type-options"]="MIME-sniffing protection"
        ["referrer-policy"]="Referrer leak control"
        ["permissions-policy"]="Browser feature restrictions"
    )

    local missing=0
    for header in "${!required_headers[@]}"; do
        if echo "$headers" | grep -qi "^${header}:"; then
            log_success "Present: $header"
        else
            missing=$((missing + 1))
            track_finding "HIGH" "Missing ${header} Header" \
                "${required_headers[$header]} — header not set" \
                "Add $header header via server config or mu-plugin"
        fi
    done

    if [[ $missing -eq 0 ]]; then
        track_finding "INFO" "All Security Headers Present" \
            "All 6 recommended security headers are configured" ""
    fi
}

# -------------------------------------------------------------------
# Phase 4: WordPress-Specific Checks
# -------------------------------------------------------------------
scan_wordpress() {
    log_header "Phase 4: WordPress Security Checks"

    # ─── Version disclosure ─────────────────────────────────────────
    log_info "Checking version disclosure..."

    # RSS feed generator
    local rss_gen
    rss_gen=$(curl -s "https://$DOMAIN/feed/" --max-time 10 2>/dev/null | grep -oP '<generator>.*?</generator>' || echo "")
    if [[ -n "$rss_gen" ]] && echo "$rss_gen" | grep -qP '[\d.]+'; then
        local ver
        ver=$(echo "$rss_gen" | grep -oP '[\d.]+')
        track_finding "HIGH" "WordPress Version Disclosed via RSS Feed" \
            "RSS feed generator tag reveals WordPress $ver" \
            "Remove generator tag: add_filter('the_generator', '__return_empty_string')"
    else
        log_success "No version in RSS feed generator"
    fi

    # Meta generator
    local body
    body=$(http_body "https://$DOMAIN/?v=$(date +%s)")
    if echo "$body" | grep -qP 'name="generator".*WordPress'; then
        track_finding "MEDIUM" "WordPress Version in Meta Generator Tag" \
            "HTML meta generator tag reveals WordPress version" \
            "Remove: remove_action('wp_head', 'wp_generator')"
    else
        log_success "No meta generator tag"
    fi

    # ─── User enumeration ──────────────────────────────────────────
    log_info "Checking user enumeration..."

    # REST API
    local users_response users_code
    users_response=$(curl -s "https://$DOMAIN/wp-json/wp/v2/users" --max-time 10 2>/dev/null)
    users_code=$(http_status "https://$DOMAIN/wp-json/wp/v2/users")

    if [[ "$users_code" == "200" ]] && echo "$users_response" | python3 -c "import json,sys; json.load(sys.stdin)[0]['slug']" &>/dev/null; then
        local user_count user_list has_admin
        user_count=$(echo "$users_response" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null)
        user_list=$(echo "$users_response" | python3 -c "
import json,sys
users = json.load(sys.stdin)
for u in users:
    admin = ' (SUPER ADMIN)' if u.get('is_super_admin') else ''
    print(f'  - {u[\"slug\"]} (ID {u[\"id\"]}){admin}')
" 2>/dev/null)
        has_admin=$(echo "$users_response" | python3 -c "import json,sys; print('yes' if any(u.get('is_super_admin') for u in json.load(sys.stdin)) else 'no')" 2>/dev/null)

        local severity="HIGH"
        [[ "$has_admin" == "yes" ]] && severity="CRITICAL"

        track_finding "$severity" "User Enumeration via REST API" \
            "$user_count users exposed at /wp-json/wp/v2/users including admin accounts:
$user_list" \
            "Deploy disable-rest-api-users.php mu-plugin"
    else
        track_finding "INFO" "REST API User Enumeration Blocked" \
            "/wp-json/wp/v2/users returns $users_code" ""
    fi

    # Author enumeration
    local author_code
    author_code=$(http_status "https://$DOMAIN/?author=1")
    if [[ "$author_code" == "301" || "$author_code" == "302" ]]; then
        track_finding "MEDIUM" "Author Enumeration via URL" \
            "/?author=1 redirects (HTTP $author_code) revealing usernames" \
            "Block author enumeration via htaccess or plugin"
    elif [[ "$author_code" == "403" ]]; then
        track_finding "INFO" "Author Enumeration Blocked" \
            "/?author=1 returns 403" ""
    fi

    # ─── XML-RPC ───────────────────────────────────────────────────
    log_info "Checking XML-RPC..."
    local xmlrpc_code
    xmlrpc_code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "https://$DOMAIN/xmlrpc.php" \
        -d '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>' \
        --max-time 10 2>/dev/null)

    if [[ "$xmlrpc_code" == "200" ]]; then
        track_finding "HIGH" "XML-RPC Enabled" \
            "XML-RPC endpoint is accessible and responding" \
            "Disable XML-RPC via plugin or server config"
    elif [[ "$xmlrpc_code" == "403" || "$xmlrpc_code" == "405" ]]; then
        track_finding "INFO" "XML-RPC Blocked" \
            "XML-RPC returns $xmlrpc_code" ""
    fi

    # ─── REST API index ────────────────────────────────────────────
    log_info "Checking REST API exposure..."
    local rest_code
    rest_code=$(http_status "https://$DOMAIN/wp-json/")
    if [[ "$rest_code" == "200" ]]; then
        track_finding "MEDIUM" "REST API Index Exposed" \
            "Full REST API index accessible at /wp-json/" \
            "Restrict REST API access for unauthenticated users"
    fi

    # ─── Login page ────────────────────────────────────────────────
    log_info "Checking login page..."
    local login_code
    login_code=$(http_status "https://$DOMAIN/wp-login.php")
    if [[ "$login_code" == "200" ]]; then
        track_finding "MEDIUM" "Default Login Page Accessible" \
            "/wp-login.php returns 200" \
            "Consider hiding or restricting the login page"
    elif [[ "$login_code" == "404" ]]; then
        track_finding "INFO" "Login Page Hidden" \
            "/wp-login.php returns 404 — login page renamed or restricted" ""
    fi
}

# -------------------------------------------------------------------
# Phase 5: Sensitive File Exposure
# -------------------------------------------------------------------
scan_sensitive_files() {
    log_header "Phase 5: Sensitive File Exposure"

    declare -A files
    files=(
        [".env"]="Environment variables (may contain secrets)"
        ["wp-config.php"]="WordPress configuration (database credentials)"
        ["wp-config.php.bak"]="WordPress config backup"
        [".htaccess"]="Server configuration"
        ["debug.log"]="Debug log (may contain sensitive info)"
        ["wp-content/debug.log"]="WordPress debug log"
        ["error_log"]="PHP error log"
        ["license.txt"]="WordPress license (confirms WP installation)"
        ["readme.html"]="WordPress readme (may reveal version)"
    )

    for file in "${!files[@]}"; do
        local code
        code=$(http_status "https://$DOMAIN/$file")
        local desc="${files[$file]}"

        if [[ "$code" == "200" ]]; then
            local severity="HIGH"
            [[ "$file" == "license.txt" || "$file" == "readme.html" ]] && severity="MEDIUM"
            track_finding "$severity" "Exposed: /$file" \
                "$desc — returns HTTP 200" \
                "Block access to /$file via server config or delete it"
        elif [[ "$code" == "403" ]]; then
            log_success "Blocked: /$file (403)"
        else
            log_success "Not accessible: /$file ($code)"
        fi
    done

    # Directory listing
    for dir in "wp-content/plugins/" "wp-content/themes/" "wp-content/uploads/"; do
        local code
        code=$(http_status "https://$DOMAIN/$dir")
        if [[ "$code" == "200" ]]; then
            # Check if it actually lists files
            local dir_body
            dir_body=$(http_body "https://$DOMAIN/$dir")
            if echo "$dir_body" | grep -qi "index of\|<li>"; then
                track_finding "MEDIUM" "Directory Listing Enabled: /$dir" \
                    "Directory contents are browsable" \
                    "Add 'Options -Indexes' to .htaccess or block in server config"
            fi
        fi
    done
}

# -------------------------------------------------------------------
# Phase 6: Plugin/Theme Enumeration
# -------------------------------------------------------------------
scan_plugins_themes() {
    log_header "Phase 6: Plugin & Theme Enumeration"

    local body
    body=$(http_body "https://$DOMAIN/?v=$(date +%s)")

    # Plugins
    log_info "Enumerating plugins from source..."
    DETECTED_PLUGINS=$(echo "$body" | grep -oP 'wp-content/plugins/[^/"]+' | sort -u | sed 's|wp-content/plugins/||')

    local plugin_count
    plugin_count=$(echo "$DETECTED_PLUGINS" | grep -c . || echo "0")
    log_info "Detected $plugin_count plugins from HTML source"

    echo "$DETECTED_PLUGINS" | while read -r plugin; do
        [[ -z "$plugin" ]] && continue
        log_info "  - $plugin"
    done

    # Themes
    DETECTED_THEMES=$(echo "$body" | grep -oP 'wp-content/themes/[^/"]+' | sort -u | sed 's|wp-content/themes/||')
    local theme_count
    theme_count=$(echo "$DETECTED_THEMES" | grep -c . || echo "0")
    log_info "Detected $theme_count themes from HTML source"

    # Version params in source
    local ver_count
    ver_count=$(echo "$body" | grep -oP '(src|href)="[^"]*\?ver=[^"]*"' | wc -l)
    if [[ "$ver_count" -gt 0 ]]; then
        track_finding "MEDIUM" "Plugin Version Strings in Source ($ver_count instances)" \
            "Plugin/theme versions leaked via ?ver= query strings" \
            "Strip version query strings from enqueued assets"
    else
        track_finding "INFO" "No Version Query Strings" \
            "No ?ver= parameters found in asset URLs" ""
    fi
}

# -------------------------------------------------------------------
# Phase 7: DNS Intelligence (SecurityTrails)
# -------------------------------------------------------------------
scan_dns_intelligence() {
    if [[ "$SKIP_DNS" == "true" ]]; then
        log_info "SecurityTrails DNS lookup skipped (--skip-dns)"
        return
    fi

    log_header "Phase 7: DNS Intelligence (SecurityTrails)"

    if ! load_st_credentials 2>/dev/null; then
        log_warn "SecurityTrails API key not configured — skipping DNS lookup"
        log_info "Set SECURITYTRAILS_API_KEY in ~/.claude/settings.json"
        return
    fi

    local ping_result
    ping_result=$(st_ping 2>/dev/null) || true
    if [[ "$ping_result" != "OK" ]]; then
        log_warn "SecurityTrails API unreachable — skipping DNS lookup"
        return
    fi

    # Current DNS records
    log_info "Fetching current DNS records..."
    st_print_current_dns "$DOMAIN" 2>/dev/null || true
    echo ""

    # Subdomains
    log_info "Enumerating subdomains..."
    local subs
    subs=$(st_subdomains "$DOMAIN" 2>/dev/null) || true
    if [[ -n "$subs" ]]; then
        local sub_count
        sub_count=$(echo "$subs" | head -1 | sed 's/SUBDOMAIN_COUNT://')
        log_info "Subdomains found: $sub_count"
        echo "$subs" | tail -n +2 | while IFS= read -r sub; do
            [[ -n "$sub" ]] && log_info "  ${sub}.${DOMAIN}"
        done
    fi
    echo ""

    # DNS History (A records — shows hosting provider changes)
    log_info "Fetching A record history..."
    st_print_dns_history "$DOMAIN" "a" 2>/dev/null || true
    echo ""

    # NS History
    log_info "Fetching NS record history..."
    st_print_dns_history "$DOMAIN" "ns" 2>/dev/null || true
    echo ""

    # Flag if domain has changed IPs frequently (potential compromise indicator)
    local a_history_count
    a_history_count=$(st_dns_history "$DOMAIN" "a" 2>/dev/null | wc -l)
    if [[ "$a_history_count" -gt 5 ]]; then
        track_finding "INFO" "Frequent DNS Changes" \
            "Domain has $a_history_count distinct A record periods — frequent hosting changes" ""
    fi

    DNS_PHASE_RAN=true
}

# -------------------------------------------------------------------
# Phase 8: Kali MCP Enhanced Scans (optional)
# -------------------------------------------------------------------
scan_kali_enhanced() {
    if [[ "$SKIP_KALI" == "true" ]]; then
        log_info "Kali MCP scans skipped (--skip-kali)"
        return
    fi

    if ! kali_mcp_available; then
        log_info "Kali MCP not available at $KALI_MCP_URL — skipping enhanced scans"
        log_info "Start Kali MCP on localhost:5000 for nmap, wpscan, nikto scans"
        return
    fi

    log_header "Phase 8: Enhanced Scans (Kali MCP)"

    # nmap
    log_info "Running nmap scan..."
    local nmap_result
    nmap_result=$(curl -s -X POST "$KALI_MCP_URL/api/tools/nmap" \
        -H "Content-Type: application/json" \
        -d "{\"target\":\"$DOMAIN\",\"scan_type\":\"-sV\",\"ports\":\"80,443,21,22,25,3306,8080,8443\"}" \
        --max-time 120 2>/dev/null)
    if [[ -n "$nmap_result" ]]; then
        log_success "nmap scan completed"
        echo "$nmap_result" | python3 -c "import json,sys; print(json.load(sys.stdin).get('result',{}).get('output','No output'))" 2>/dev/null | head -30
    fi

    # WPScan
    log_info "Running WPScan..."
    local wpscan_result
    wpscan_result=$(curl -s -X POST "$KALI_MCP_URL/api/tools/wpscan" \
        -H "Content-Type: application/json" \
        -d "{\"url\":\"https://$DOMAIN\",\"additional_args\":\"--enumerate vp,vt,u1-10 --random-user-agent\"}" \
        --max-time 180 2>/dev/null)
    if [[ -n "$wpscan_result" ]]; then
        log_success "WPScan completed"
    fi

    # Nikto
    log_info "Running Nikto scan..."
    local nikto_result
    nikto_result=$(curl -s -X POST "$KALI_MCP_URL/api/tools/nikto" \
        -H "Content-Type: application/json" \
        -d "{\"target\":\"https://$DOMAIN\"}" \
        --max-time 180 2>/dev/null)
    if [[ -n "$nikto_result" ]]; then
        log_success "Nikto scan completed"
    fi
}

# -------------------------------------------------------------------
# Phase 9: Hardening Deployment
# -------------------------------------------------------------------
deploy_hardening() {
    log_header "Phase 9: Hardening Deployment"

    # Try to resolve WP Engine install for SSH access
    load_wpe_credentials 2>/dev/null || true

    local has_ssh=false
    if [[ -n "${WPE_API_USER:-}" ]]; then
        if wpe_find_install "$DOMAIN" 2>/dev/null; then
            if ssh_test "$INSTALL_NAME" 2>/dev/null; then
                has_ssh=true
            fi
        fi
    fi

    if [[ "$has_ssh" != "true" ]]; then
        log_warn "No SSH access available — cannot deploy hardening automatically"
        log_info "Manual deployment required. Copy mu-plugins from $SITE_DIR/ to wp-content/mu-plugins/"
        return
    fi

    echo ""
    echo "  Available hardening mu-plugins:"
    echo "    1. disable-rest-api-users.php — Blocks user enumeration via REST API"
    echo "    2. security-hardening.php     — Security headers, version stripping, file blocking"
    echo ""

    if [[ "$FORCE" != "true" ]]; then
        confirm_action "Deploy hardening mu-plugins to $INSTALL_NAME?" || return
    fi

    deploy_mu_plugin "$INSTALL_NAME" "disable-rest-api-users.php"
    deploy_mu_plugin "$INSTALL_NAME" "security-hardening.php"

    # Cache flush
    wp_cache_flush "$INSTALL_NAME"
    wpe_purge_cache "$INSTALL_ID" "all"

    # ─── Post-hardening verification ────────────────────────────────
    log_header "Post-Hardening Verification"
    sleep 3  # Brief wait for cache to clear

    # Check REST API users blocked
    local users_after
    users_after=$(http_status "https://$DOMAIN/wp-json/wp/v2/users")
    if [[ "$users_after" == "404" || "$users_after" == "401" ]]; then
        log_success "REST API users endpoint: BLOCKED ($users_after)"
    else
        log_warn "REST API users endpoint: HTTP $users_after (may be cached)"
    fi

    # Check security headers on uncached request
    local headers_after
    headers_after=$(http_headers "https://$DOMAIN/?v=$(date +%s)")
    local headers_present=0
    for h in "strict-transport-security" "x-frame-options" "x-content-type-options" "referrer-policy" "permissions-policy" "content-security-policy"; do
        if echo "$headers_after" | grep -qi "^${h}:"; then
            headers_present=$((headers_present + 1))
        fi
    done
    log_success "Security headers present: $headers_present/6"

    # Verify site still works
    local site_status
    site_status=$(http_status "https://$DOMAIN/")
    if [[ "$site_status" == "200" ]]; then
        log_success "Site homepage: HTTP 200 OK"
    else
        log_error "Site homepage: HTTP $site_status — check CSP configuration!"
    fi
}

# -------------------------------------------------------------------
# Report generation
# -------------------------------------------------------------------
generate_security_report() {
    log_header "Generating Security Report"

    local report_name
    report_name=$(echo "$DOMAIN" | tr '.' '-' | tr '[:lower:]' '[:upper:]')
    REPORT_FILE="$PROJECT_ROOT/${report_name}-SECURITY-REPORT.md"

    report_init "$REPORT_FILE" "Security Audit Report: $DOMAIN" "$DOMAIN" "Security Audit"

    # Executive summary
    report_add_section "$REPORT_FILE" "Executive Summary"
    local total=$((COUNT_CRITICAL + COUNT_HIGH + COUNT_MEDIUM + COUNT_LOW + COUNT_INFO))
    report_add_text "$REPORT_FILE" "Security scan of $DOMAIN identified **$total findings**: $COUNT_CRITICAL critical, $COUNT_HIGH high, $COUNT_MEDIUM medium, $COUNT_LOW low, and $COUNT_INFO informational."

    # Infrastructure
    report_add_infrastructure "$REPORT_FILE" \
        "CMS=${CMS:-Unknown}" \
        "WordPress Version=${WP_DETECTED_VERSION:-Unknown}" \
        "Hosting=${HOSTING:-Unknown}" \
        "CDN/WAF=${CDN_WAF:-None}" \
        "Web Server=${WEB_SERVER:-Unknown}" \
        "SSL Issuer=${SSL_ISSUER:-Unknown}" \
        "SSL Validity=${SSL_NOT_BEFORE:-?} — ${SSL_NOT_AFTER:-?}" \
        "SSL Algorithm=${SSL_SIG:-Unknown} (${SSL_KEY:-?})"

    # Detected plugins
    if [[ -n "${DETECTED_PLUGINS:-}" ]]; then
        report_add_section "$REPORT_FILE" "Detected Plugins"
        report_add_text "$REPORT_FILE" "Plugins detected from HTML source analysis:"
        echo "$DETECTED_PLUGINS" | while read -r plugin; do
            [[ -z "$plugin" ]] && continue
            echo "- $plugin" >> "$REPORT_FILE"
        done
        echo "" >> "$REPORT_FILE"
    fi

    # DNS Intelligence (if phase ran)
    if [[ "${DNS_PHASE_RAN:-false}" == "true" ]]; then
        st_report_dns "$REPORT_FILE" "$DOMAIN" 2>/dev/null || true
    fi

    # Risk summary
    report_add_risk_summary "$REPORT_FILE" "$COUNT_CRITICAL" "$COUNT_HIGH" "$COUNT_MEDIUM" "$COUNT_LOW" "$COUNT_INFO"

    # Remediation checklist
    if [[ ${#REMEDIATION_LIST[@]} -gt 0 ]]; then
        report_add_remediation_checklist "$REPORT_FILE" "${REMEDIATION_LIST[@]}"
    fi

    report_finalize "$REPORT_FILE"
}

# -------------------------------------------------------------------
# Main workflow
# -------------------------------------------------------------------
main() {
    log_header "WordPress Security Scan Tool"
    echo "  Target: https://$DOMAIN"
    echo ""

    require_commands curl openssl python3

    # Authorization
    if [[ "$FORCE" != "true" ]]; then
        confirm_authorization "$DOMAIN"
    fi

    # Initialize report early so findings are written inline
    local report_name
    report_name=$(echo "$DOMAIN" | tr '.' '-' | tr '[:lower:]' '[:upper:]')
    REPORT_FILE="$PROJECT_ROOT/${report_name}-SECURITY-REPORT.md"

    if [[ "$HARDEN_ONLY" != "true" ]]; then
        # Run all scan phases
        scan_recon
        scan_ssl
        scan_security_headers
        scan_wordpress
        scan_sensitive_files
        scan_plugins_themes
        scan_dns_intelligence
        scan_kali_enhanced
    fi

    if [[ "$SCAN_ONLY" != "true" ]]; then
        deploy_hardening
    fi

    # Generate report
    generate_security_report

    # Final summary
    echo ""
    log_header "Scan Complete"
    echo "  Critical: $COUNT_CRITICAL"
    echo "  High:     $COUNT_HIGH"
    echo "  Medium:   $COUNT_MEDIUM"
    echo "  Low:      $COUNT_LOW"
    echo "  Info:     $COUNT_INFO"
    echo ""
    log_success "Report saved: $REPORT_FILE"
    echo ""
}

# -------------------------------------------------------------------
# Run
# -------------------------------------------------------------------
main
