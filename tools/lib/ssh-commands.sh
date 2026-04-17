#!/usr/bin/env bash
# ssh-commands.sh — SSH and WP-CLI wrappers for WP Engine
# Requires: common.sh sourced first

# -------------------------------------------------------------------
# Core SSH execution
# -------------------------------------------------------------------
ssh_exec() {
    local install_name="$1"; shift
    local cmd="$*"

    ssh -o StrictHostKeyChecking=accept-new \
        -o ConnectTimeout=10 \
        -o BatchMode=yes \
        -o LogLevel=ERROR \
        "${install_name}@${install_name}.ssh.wpengine.net" \
        "$cmd" 2>&1
}

# -------------------------------------------------------------------
# Test SSH connectivity
# -------------------------------------------------------------------
ssh_test() {
    local install_name="$1"
    log_info "Testing SSH connection to $install_name..."

    if ssh_exec "$install_name" "echo 'SSH_OK'" 2>/dev/null | grep -q "SSH_OK"; then
        log_success "SSH connection established"
        return 0
    else
        log_error "SSH connection failed to ${install_name}@${install_name}.ssh.wpengine.net"
        log_error "Ensure SSH key 'claude-code@wpengine' is registered on WP Engine"
        return 1
    fi
}

# -------------------------------------------------------------------
# File transfer (SCP doesn't work on WP Engine — use base64 pipe)
# -------------------------------------------------------------------
ssh_upload_file() {
    local install_name="$1" local_path="$2" remote_path="$3"

    if [[ ! -f "$local_path" ]]; then
        log_error "Local file not found: $local_path"
        return 1
    fi

    base64 < "$local_path" | ssh -o StrictHostKeyChecking=accept-new \
        -o ConnectTimeout=10 -o BatchMode=yes -o LogLevel=ERROR \
        "${install_name}@${install_name}.ssh.wpengine.net" \
        "base64 -d > $remote_path" 2>&1

    if [[ $? -eq 0 ]]; then
        log_success "Uploaded: $(basename "$local_path") -> $remote_path"
        return 0
    else
        log_error "Upload failed: $local_path"
        return 1
    fi
}

ssh_download_file() {
    local install_name="$1" remote_path="$2" local_path="$3"

    ssh -o StrictHostKeyChecking=accept-new \
        -o ConnectTimeout=10 -o BatchMode=yes -o LogLevel=ERROR \
        "${install_name}@${install_name}.ssh.wpengine.net" \
        "base64 < $remote_path" 2>/dev/null | base64 -d > "$local_path"
}

# -------------------------------------------------------------------
# WP-CLI wrappers
# -------------------------------------------------------------------

wp_core_version() {
    local install="$1"
    ssh_exec "$install" "wp core version"
}

wp_list_plugins() {
    local install="$1"
    ssh_exec "$install" "wp plugin list --format=json"
}

wp_list_plugins_with_updates() {
    local install="$1"
    ssh_exec "$install" "wp plugin list --update=available --format=json"
}

wp_update_all_plugins() {
    local install="$1"
    ssh_exec "$install" "wp plugin update --all --format=table"
}

wp_update_plugin() {
    local install="$1" plugin="$2"
    ssh_exec "$install" "wp plugin update $plugin --format=json"
}

wp_is_plugin_active() {
    local install="$1" plugin="$2"
    ssh_exec "$install" "wp plugin is-active $plugin" 2>/dev/null
    return $?
}

wp_list_mu_plugins() {
    local install="$1"
    ssh_exec "$install" "wp plugin list --status=must-use --format=table"
}

wp_cache_flush() {
    local install="$1"
    log_info "Flushing WP object cache..."
    local result
    result=$(ssh_exec "$install" "wp cache flush")
    if echo "$result" | grep -q "Success"; then
        log_success "WP object cache flushed"
    else
        log_warn "Cache flush result: $result"
    fi
}

wp_wc_update() {
    local install="$1"
    log_info "Running WooCommerce database migration..."
    local result
    result=$(ssh_exec "$install" "wp wc update 2>&1")
    echo "$result"
    if echo "$result" | grep -q "No updates required"; then
        log_success "WooCommerce DB already up to date"
    elif echo "$result" | grep -q "Success"; then
        log_success "WooCommerce DB migration completed"
    else
        log_warn "WooCommerce DB update result: $result"
    fi
}

wp_check_fatal_logs() {
    local install="$1"
    local today
    today=$(date +%Y-%m-%d)

    log_info "Checking WooCommerce fatal error logs..."

    local logs
    logs=$(ssh_exec "$install" "find /sites/$install/wp-content/uploads/wc-logs/ -name 'fatal-errors-${today}*' -exec cat {} \; 2>/dev/null")

    if [[ -z "$logs" ]]; then
        log_success "No fatal errors found in today's logs"
        echo ""
    else
        log_error "Fatal errors found!"
        echo "$logs"
    fi
}

wp_check_wc_template_overrides() {
    local install="$1"

    log_info "Checking WooCommerce template overrides..."

    local result
    result=$(ssh_exec "$install" 'wp eval "
if (!class_exists(\"WooCommerce\")) { echo \"WooCommerce not active\"; exit; }
\$core_path = WC()->plugin_path() . \"/templates/\";
\$theme_path = get_stylesheet_directory() . \"/woocommerce/\";
if (!is_dir(\$theme_path)) { echo \"No template overrides found\"; exit; }
\$overrides = [];
\$iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(\$theme_path));
foreach (\$iterator as \$file) {
    if (\$file->isFile() && \$file->getExtension() === \"php\") {
        \$content = file_get_contents(\$file->getPathname());
        if (preg_match(\"/@version\s+(\S+)/\", \$content, \$m)) {
            \$theme_ver = \$m[1];
            \$rel = str_replace(\$theme_path, \"\", \$file->getPathname());
            \$core_file = \$core_path . \$rel;
            \$core_ver = \"\";
            if (file_exists(\$core_file)) {
                \$core_content = file_get_contents(\$core_file);
                if (preg_match(\"/@version\s+(\S+)/\", \$core_content, \$cm)) {
                    \$core_ver = \$cm[1];
                }
            }
            \$status = (\$theme_ver === \$core_ver) ? \"OK\" : \"MISMATCH\";
            \$overrides[] = \$rel . \"|\" . \$theme_ver . \"|\" . \$core_ver . \"|\" . \$status;
        }
    }
}
echo implode(\"\n\", \$overrides);
" 2>&1')

    echo "$result"
}

# -------------------------------------------------------------------
# Deploy mu-plugin
# -------------------------------------------------------------------
deploy_mu_plugin() {
    local install_name="$1" plugin_file="$2"
    local local_path="${SITE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/site}/$plugin_file"
    local remote_path="/sites/$install_name/wp-content/mu-plugins/$plugin_file"

    if [[ ! -f "$local_path" ]]; then
        log_error "mu-plugin not found: $local_path"
        return 1
    fi

    # Check if already deployed
    local existing
    existing=$(ssh_exec "$install_name" "test -f $remote_path && echo EXISTS" 2>/dev/null)
    if echo "$existing" | grep -q "EXISTS"; then
        log_info "$plugin_file already deployed — skipping"
        return 0
    fi

    log_info "Deploying $plugin_file..."
    ssh_upload_file "$install_name" "$local_path" "$remote_path"

    # Verify in WordPress
    local mu_list
    mu_list=$(ssh_exec "$install_name" "wp plugin list --status=must-use --format=table")
    local plugin_name
    plugin_name="${plugin_file%.php}"
    if echo "$mu_list" | grep -q "$plugin_name"; then
        log_success "$plugin_file loaded by WordPress"
        return 0
    else
        log_warn "$plugin_file uploaded but not appearing in must-use list yet"
        return 0
    fi
}
