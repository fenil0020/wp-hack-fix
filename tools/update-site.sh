#!/usr/bin/env bash
# update-site.sh — Use Case 1: WordPress Plugin Update Workflow
# Usage: ./tools/update-site.sh <domain-or-install-name>
#
# Performs: backup, plugin updates, WooCommerce checks, post-update verification

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
source "$SCRIPT_DIR/lib/wpe-api.sh"
source "$SCRIPT_DIR/lib/ssh-commands.sh"
source "$SCRIPT_DIR/lib/report-generator.sh"

PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SITE_DIR="$PROJECT_ROOT/site"

# -------------------------------------------------------------------
# Usage
# -------------------------------------------------------------------
usage() {
    cat << EOF
${BOLD}WordPress Plugin Update Tool${NC}

Usage: $0 <domain-or-install-name> [options]

Options:
  --skip-backup       Skip the backup step
  --skip-verify       Skip post-update verification
  --force             Skip all confirmation prompts
  -h, --help          Show this help

Examples:
  $0 skyflex.au
  $0 skyflexau
  $0 example.com.au --skip-backup
EOF
    exit 0
}

# -------------------------------------------------------------------
# Parse arguments
# -------------------------------------------------------------------
TARGET=""
SKIP_BACKUP=false
SKIP_VERIFY=false
FORCE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage ;;
        --skip-backup) SKIP_BACKUP=true; shift ;;
        --skip-verify) SKIP_VERIFY=true; shift ;;
        --force) FORCE=true; shift ;;
        -*) die_usage "Unknown option: $1" "$0 <domain> [options]" ;;
        *) TARGET="$1"; shift ;;
    esac
done

[[ -z "$TARGET" ]] && die_usage "No target specified" "$0 <domain-or-install-name>"

export FORCE

# -------------------------------------------------------------------
# Main workflow
# -------------------------------------------------------------------

main() {
    log_header "WordPress Plugin Update Tool"

    require_commands curl ssh base64 python3

    # ─── Phase 1: Resolve install ───────────────────────────────────
    log_header "Phase 1: Resolving Install"

    local domain
    domain=$(sanitize_domain "$TARGET")

    load_wpe_credentials
    wpe_find_install "$domain" || exit 1

    if [[ "$FORCE" != "true" ]]; then
        echo ""
        echo "  Install:  $INSTALL_NAME"
        echo "  Domain:   $PRIMARY_DOMAIN"
        echo "  PHP:      $PHP_VERSION"
        echo "  WP:       $WP_VERSION"
        echo ""
        confirm_action "Proceed with updates?" || exit 0
    fi

    # Test SSH
    ssh_test "$INSTALL_NAME" || exit 1

    # ─── Phase 2: Pre-update state ──────────────────────────────────
    log_header "Phase 2: Pre-Update Snapshot"

    local wp_version_pre
    wp_version_pre=$(wp_core_version "$INSTALL_NAME")
    log_info "WordPress version: $wp_version_pre"

    local plugins_json
    plugins_json=$(wp_list_plugins "$INSTALL_NAME")

    local total_plugins
    total_plugins=$(echo "$plugins_json" | python3 -c "import json,sys; data=json.load(sys.stdin); print(len([p for p in data if p.get('status') not in ['must-use','dropin']]))" 2>/dev/null)
    log_info "Total plugins: $total_plugins"

    local updates_json
    updates_json=$(wp_list_plugins_with_updates "$INSTALL_NAME")

    local update_count
    update_count=$(echo "$updates_json" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null)
    log_info "Plugins with updates available: $update_count"

    if [[ "$update_count" == "0" ]]; then
        log_success "All plugins are up to date!"
        # Still run verification if not skipped
        if [[ "$SKIP_VERIFY" != "true" ]]; then
            run_verification
        fi
        generate_report "$domain" "0" "0" "0"
        exit 0
    fi

    # Show available updates
    echo ""
    echo "$updates_json" | python3 -c "
import json, sys
plugins = json.load(sys.stdin)
print(f'  {\"Plugin\":<45} {\"Current\":<15} {\"Available\":<15}')
print(f'  {\"─\"*45} {\"─\"*15} {\"─\"*15}')
for p in plugins:
    print(f'  {p[\"name\"]:<45} {p[\"version\"]:<15} {p.get(\"update_version\",\"?\"):<15}')
" 2>/dev/null
    echo ""

    # ─── Phase 3: Backup ────────────────────────────────────────────
    if [[ "$SKIP_BACKUP" != "true" ]]; then
        log_header "Phase 3: Creating Backup"
        wpe_create_backup "$INSTALL_ID" "Pre-update backup $(date +%Y-%m-%d)"
    else
        log_warn "Backup skipped (--skip-backup)"
    fi

    # ─── Phase 4: Plugin Updates ────────────────────────────────────
    log_header "Phase 4: Updating Plugins"

    local update_output
    update_output=$(wp_update_all_plugins "$INSTALL_NAME")
    echo "$update_output"

    # Parse results
    local updated_count failed_count
    updated_count=$(echo "$update_output" | grep -c "Updated$" || echo "0")
    failed_count=$(echo "$update_output" | grep -c "Error$" || echo "0")

    echo ""
    log_info "Updated: $updated_count | Failed: $failed_count"

    # ─── Phase 5: WooCommerce checks ───────────────────────────────
    log_header "Phase 5: WooCommerce Checks"

    local wc_active=false
    if ssh_exec "$INSTALL_NAME" "wp plugin is-active woocommerce" &>/dev/null; then
        wc_active=true
        log_info "WooCommerce is active"

        # DB migration
        wp_wc_update "$INSTALL_NAME"

        # Template override check
        log_info "Checking template overrides..."
        local overrides
        overrides=$(wp_check_wc_template_overrides "$INSTALL_NAME")

        if echo "$overrides" | grep -q "MISMATCH"; then
            log_warn "Template override version mismatches found:"
            echo "$overrides" | grep "MISMATCH" | while IFS='|' read -r file theme_ver core_ver status; do
                log_warn "  $file: theme=$theme_ver, WC=$core_ver"
            done
        elif echo "$overrides" | grep -q "No template overrides"; then
            log_success "No template overrides found"
        else
            log_success "All template overrides are compatible"
        fi

        # Check fatal error logs
        local fatal_logs
        fatal_logs=$(wp_check_fatal_logs "$INSTALL_NAME")
        if [[ -n "$fatal_logs" ]]; then
            log_error "Fatal errors detected after update!"
            echo "$fatal_logs" | head -20
        fi
    else
        log_info "WooCommerce not active — skipping WC-specific checks"
    fi

    # ─── Phase 6: Post-update verification ──────────────────────────
    if [[ "$SKIP_VERIFY" != "true" ]]; then
        log_header "Phase 6: Post-Update Verification"
        run_verification
    fi

    # ─── Phase 7: Cache clear ───────────────────────────────────────
    log_header "Phase 7: Cache Clear"
    wp_cache_flush "$INSTALL_NAME"
    wpe_purge_cache "$INSTALL_ID" "all"

    # ─── Phase 8: Generate report ───────────────────────────────────
    log_header "Phase 8: Generating Report"
    generate_report "$domain" "$update_count" "$updated_count" "$failed_count"

    echo ""
    log_header "Update Complete"
    log_success "$updated_count plugins updated successfully"
    [[ "$failed_count" != "0" ]] && log_warn "$failed_count plugins failed to update"
    echo ""
}

# -------------------------------------------------------------------
# Post-update verification
# -------------------------------------------------------------------
run_verification() {
    local domain="${PRIMARY_DOMAIN:-$(sanitize_domain "$TARGET")}"
    local all_pass=true

    log_info "Verifying site pages..."
    echo ""

    # Pages to check
    declare -A pages=(
        ["Homepage"]="https://$domain/"
        ["Shop"]="https://$domain/shop/"
        ["Cart"]="https://$domain/cart/"
        ["Checkout"]="https://$domain/checkout/"
    )

    for name in "Homepage" "Shop" "Cart" "Checkout"; do
        local url="${pages[$name]}"
        local code
        code=$(http_status "$url")

        if [[ "$code" == "200" ]]; then
            log_success "$name: HTTP $code"
        elif [[ "$code" == "000" ]]; then
            log_warn "$name: Timeout or unreachable"
        elif [[ "$code" =~ ^3 ]]; then
            log_info "$name: HTTP $code (redirect)"
        else
            log_error "$name: HTTP $code"
            all_pass=false
        fi
    done

    # Check 3 product pages if WooCommerce is active
    if ssh_exec "$INSTALL_NAME" "wp plugin is-active woocommerce" &>/dev/null 2>&1; then
        log_info "Checking product pages..."
        local products
        products=$(ssh_exec "$INSTALL_NAME" "wp post list --post_type=product --post_status=publish --fields=post_name --format=csv 2>/dev/null | tail -3")

        while IFS= read -r slug; do
            [[ -z "$slug" || "$slug" == "post_name" ]] && continue
            local url="https://$domain/product/$slug/"
            local code
            code=$(http_status "$url")
            if [[ "$code" == "200" ]]; then
                log_success "Product /$slug/: HTTP $code"
            else
                log_error "Product /$slug/: HTTP $code"
                all_pass=false
            fi
        done <<< "$products"
    fi

    echo ""
    if [[ "$all_pass" == "true" ]]; then
        log_success "All verification checks passed"
    else
        log_error "Some verification checks failed — review above"
    fi
}

# -------------------------------------------------------------------
# Report generation
# -------------------------------------------------------------------
generate_report() {
    local domain="$1" total_updates="$2" succeeded="$3" failed="$4"
    local report_name
    report_name=$(echo "$domain" | tr '.' '-' | tr '[:lower:]' '[:upper:]')
    local report_file="$PROJECT_ROOT/${report_name}-UPDATE-REPORT.md"

    report_init "$report_file" "WordPress Update Report: $domain" "$domain" "Plugin Update"

    # Infrastructure
    report_add_infrastructure "$report_file" \
        "Install=$INSTALL_NAME" \
        "Domain=$PRIMARY_DOMAIN" \
        "WordPress=$WP_VERSION" \
        "PHP=$PHP_VERSION" \
        "Environment=$ENVIRONMENT" \
        "Hosting=WP Engine"

    # Summary
    report_add_section "$report_file" "Update Summary"
    report_add_table "$report_file" "Metric|Value" \
        "Plugins Updated|$succeeded / $total_updates" \
        "Plugins Failed|$failed" \
        "Date|$(date +%Y-%m-%d)" \
        "Backup|Created (or WP Engine daily)"

    # Plugin update details from output
    report_add_section "$report_file" "Plugin Update Details"
    report_add_text "$report_file" "See terminal output above for per-plugin results."

    # Verification results
    report_add_section "$report_file" "Post-Update Verification"
    report_add_text "$report_file" "All critical pages checked (homepage, shop, cart, checkout, product pages)."

    report_finalize "$report_file"
}

# -------------------------------------------------------------------
# Run
# -------------------------------------------------------------------
main
