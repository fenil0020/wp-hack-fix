#!/usr/bin/env bash
# dns-lookup.sh — DNS record lookup using SecurityTrails API
# Usage: ./tools/dns-lookup.sh <domain> [options]
#
# Retrieves current DNS records, historical DNS changes, and subdomains

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
source "$SCRIPT_DIR/lib/report-generator.sh"
source "$SCRIPT_DIR/lib/securitytrails.sh"

PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# -------------------------------------------------------------------
# Usage
# -------------------------------------------------------------------
usage() {
    cat << EOF
${BOLD}DNS Lookup Tool (SecurityTrails)${NC}

Usage: $0 <domain> [options]

Options:
  --current             Show current DNS records only
  --history [type]      Show DNS history (types: a, aaaa, mx, ns, txt, soa; default: all)
  --subdomains          Show subdomains only
  --report              Generate markdown report
  --all                 Show everything (default)
  -h, --help            Show this help

Examples:
  $0 skyflex.au
  $0 example.com --history a
  $0 example.com --subdomains
  $0 example.com --report
EOF
    exit 0
}

# -------------------------------------------------------------------
# Parse arguments
# -------------------------------------------------------------------
TARGET=""
MODE="all"
HISTORY_TYPE="all"
GENERATE_REPORT=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage ;;
        --current) MODE="current"; shift ;;
        --history)
            MODE="history"
            shift
            if [[ $# -gt 0 && ! "$1" =~ ^-- ]]; then
                HISTORY_TYPE="$1"; shift
            fi
            ;;
        --subdomains) MODE="subdomains"; shift ;;
        --report) GENERATE_REPORT=true; shift ;;
        --all) MODE="all"; shift ;;
        -*) die_usage "Unknown option: $1" "$0 <domain> [options]" ;;
        *) TARGET="$1"; shift ;;
    esac
done

[[ -z "$TARGET" ]] && die_usage "No domain specified" "$0 <domain> [options]"

# -------------------------------------------------------------------
# Main
# -------------------------------------------------------------------
main() {
    log_header "DNS Lookup Tool"

    require_commands curl python3

    local domain
    domain=$(sanitize_domain "$TARGET")

    load_st_credentials || exit 1

    # Verify connectivity
    local ping_result
    ping_result=$(st_ping 2>/dev/null) || true
    if [[ "$ping_result" != "OK" ]]; then
        log_error "SecurityTrails API connection failed"
        exit 1
    fi
    log_success "SecurityTrails API connected"

    echo ""
    log_info "Domain: ${BOLD}$domain${NC}"
    echo ""

    # ─── Current DNS ──────────────────────────────────────────────
    if [[ "$MODE" == "all" || "$MODE" == "current" ]]; then
        log_header "Current DNS Records"
        st_print_current_dns "$domain"
        echo ""
    fi

    # ─── Subdomains ───────────────────────────────────────────────
    if [[ "$MODE" == "all" || "$MODE" == "subdomains" ]]; then
        log_header "Subdomains"
        local subs
        subs=$(st_subdomains "$domain" 2>/dev/null) || true

        if [[ -n "$subs" ]]; then
            local count
            count=$(echo "$subs" | head -1 | sed 's/SUBDOMAIN_COUNT://')
            log_info "Total subdomains: $count"
            echo ""
            echo "$subs" | tail -n +2 | while IFS= read -r sub; do
                [[ -n "$sub" ]] && echo "  ${sub}.${domain}"
            done
            echo ""
        else
            log_info "No subdomains found"
        fi
    fi

    # ─── DNS History ──────────────────────────────────────────────
    if [[ "$MODE" == "all" || "$MODE" == "history" ]]; then
        if [[ "$HISTORY_TYPE" == "all" ]]; then
            for rtype in a aaaa mx ns txt soa; do
                log_header "DNS History: ${rtype^^} Records"
                st_print_dns_history "$domain" "$rtype" 2>/dev/null || true
                echo ""
            done
        else
            log_header "DNS History: ${HISTORY_TYPE^^} Records"
            st_print_dns_history "$domain" "$HISTORY_TYPE"
            echo ""
        fi
    fi

    # ─── Report generation ────────────────────────────────────────
    if [[ "$GENERATE_REPORT" == "true" ]]; then
        log_header "Generating Report"
        local report_name
        report_name=$(echo "$domain" | tr '.' '-' | tr '[:lower:]' '[:upper:]')
        local report_file="$PROJECT_ROOT/${report_name}-DNS-REPORT.md"

        report_init "$report_file" "DNS Intelligence Report: $domain" "$domain" "DNS Lookup"
        st_report_dns "$report_file" "$domain"
        report_finalize "$report_file"
    fi

    log_header "DNS Lookup Complete"
}

main
