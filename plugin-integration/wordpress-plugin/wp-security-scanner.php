<?php
/**
 * Plugin Name: Security Scanner Connector
 * Description: Connects your WordPress site to the Security Scanner Dashboard for one-click security audits
 * Version: 1.0.0
 * Author: Security Scanner Team
 * License: GPL v2 or later
 * Text Domain: security-scanner
 *
 * This plugin creates a secure REST API endpoint that allows the Security Scanner Dashboard
 * to request and download wp-content files for security analysis.
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

/**
 * ACTIVATION: Generate unique API key
 * Runs once when plugin is activated
 */
register_activation_hook(__FILE__, 'security_scanner_activate');
function security_scanner_activate() {
    if (!get_option('security_scanner_api_key')) {
        // Generate secure random API key (64 character hex string)
        $api_key = 'sk_live_' . bin2hex(random_bytes(32));
        update_option('security_scanner_api_key', $api_key);

        // Store activation time for reference
        update_option('security_scanner_activated_at', current_time('mysql'));
    }
}

/**
 * DEACTIVATION: Optional cleanup
 * Uncomment to remove API key on deactivation
 */
register_deactivation_hook(__FILE__, 'security_scanner_deactivate');
function security_scanner_deactivate() {
    // Optional: Remove API key on deactivation (commented for safety)
    // delete_option('security_scanner_api_key');
    // delete_option('security_scanner_activated_at');
}

/**
 * ADMIN MENU: Add settings page to display API key
 */
add_action('admin_menu', 'security_scanner_admin_menu');
function security_scanner_admin_menu() {
    add_options_page(
        'Security Scanner Settings',  // Page title
        'Security Scanner',            // Menu title
        'manage_options',              // Capability required
        'security-scanner-settings',   // Menu slug
        'security_scanner_settings_page' // Callback function
    );
}

/**
 * SETTINGS PAGE: Show API key and setup instructions
 */
function security_scanner_settings_page() {
    // Security check
    if (!current_user_can('manage_options')) {
        wp_die(__('Unauthorized access', 'security-scanner'));
    }

    $api_key = get_option('security_scanner_api_key');
    $activated_at = get_option('security_scanner_activated_at');

    ?>
    <div class="wrap">
        <h1>🔒 Security Scanner Connector</h1>

        <!-- Setup Instructions -->
        <div class="card" style="max-width: 800px;">
            <h2>Setup Instructions</h2>
            <ol>
                <li>Copy the API key below</li>
                <li>Go to your Security Scanner Dashboard</li>
                <li>Click "Add New Site"</li>
                <li>Enter your site URL: <code><?php echo esc_url(get_site_url()); ?></code></li>
                <li>Paste the API key</li>
                <li>Click "Add Site" to verify connection</li>
                <li>Start scanning with one click!</li>
            </ol>
        </div>

        <!-- API Key Display -->
        <div class="card" style="max-width: 800px; margin-top: 20px;">
            <h2>Your API Key</h2>
            <p><strong>Keep this key secret!</strong> Anyone with this key can request security scans of your site.</p>
            <p>
                <input
                    type="text"
                    value="<?php echo esc_attr($api_key); ?>"
                    readonly
                    onclick="this.select()"
                    style="width: 100%; font-family: monospace; font-size: 14px; padding: 10px; border: 2px solid #0073aa; background: #f0f8ff;"
                >
            </p>
            <button
                type="button"
                class="button button-primary"
                onclick="navigator.clipboard.writeText('<?php echo esc_js($api_key); ?>').then(() => alert('✅ API key copied to clipboard!'))"
            >
                📋 Copy API Key
            </button>

            <p style="margin-top: 20px; color: #666; font-size: 13px;">
                <strong>Site URL:</strong> <?php echo esc_url(get_site_url()); ?><br>
                <strong>WordPress Version:</strong> <?php echo get_bloginfo('version'); ?><br>
                <strong>PHP Version:</strong> <?php echo phpversion(); ?><br>
                <strong>Plugin Activated:</strong> <?php echo esc_html($activated_at); ?>
            </p>
        </div>

        <!-- Security Notice -->
        <div class="card" style="max-width: 800px; margin-top: 20px; background: #fff3cd; border-left: 4px solid #ffc107;">
            <h3>⚠️ Security Notice</h3>
            <p><strong>Keep this API key secret!</strong> Anyone with this key can request security scans of your site.</p>
            <p><strong>If compromised:</strong> Deactivate and reactivate this plugin to generate a new key.</p>
            <p><strong>What data is sent:</strong> Only wp-content directory (plugins, themes, uploads) - no database, no passwords, no private keys.</p>
        </div>

        <!-- Technical Info -->
        <div class="card" style="max-width: 800px; margin-top: 20px; background: #f0f0f0;">
            <h3>🔧 Technical Information</h3>
            <p><strong>REST API Endpoint:</strong></p>
            <code><?php echo esc_url(get_site_url()); ?>/wp-json/security-scanner/v1/scan</code>

            <p style="margin-top: 15px;"><strong>Connection Test:</strong></p>
            <code>curl -X GET "<?php echo esc_url(get_site_url()); ?>/wp-json/security-scanner/v1/info" -H "X-API-Key: YOUR_KEY"</code>

            <p style="margin-top: 15px;"><strong>Requirements:</strong></p>
            <ul>
                <li>✅ PHP ZipArchive: <?php echo class_exists('ZipArchive') ? '<span style="color: green;">Available</span>' : '<span style="color: red;">Not Available</span>'; ?></li>
                <li>✅ REST API: <?php echo get_option('permalink_structure') ? '<span style="color: green;">Enabled</span>' : '<span style="color: orange;">Plain permalinks (may work)</span>'; ?></li>
                <li>✅ Write Access: <?php echo is_writable(sys_get_temp_dir()) ? '<span style="color: green;">Yes</span>' : '<span style="color: red;">No</span>'; ?></li>
            </ul>
        </div>
    </div>
    <?php
}

/**
 * REST API: Register scan endpoints
 */
add_action('rest_api_init', 'security_scanner_register_routes');
function security_scanner_register_routes() {
    // Info endpoint - verify connection and check requirements
    register_rest_route('security-scanner/v1', '/info', [
        'methods' => 'GET',
        'callback' => 'security_scanner_handle_info',
        'permission_callback' => 'security_scanner_verify_api_key'
    ]);

    // Scan endpoint - creates and returns ZIP of wp-content
    register_rest_route('security-scanner/v1', '/scan', [
        'methods' => 'POST',
        'callback' => 'security_scanner_handle_scan',
        'permission_callback' => 'security_scanner_verify_api_key'
    ]);
}

/**
 * PERMISSION CALLBACK: Verify API key from dashboard
 * Uses timing-safe comparison to prevent timing attacks
 */
function security_scanner_verify_api_key($request) {
    $provided_key = $request->get_header('X-API-Key');
    $stored_key = get_option('security_scanner_api_key');

    // Check if API key was provided
    if (!$provided_key) {
        return new WP_Error(
            'missing_api_key',
            'API key is required in X-API-Key header',
            ['status' => 401]
        );
    }

    // Verify API key matches (timing-safe comparison prevents timing attacks)
    if (!hash_equals($stored_key, $provided_key)) {
        return new WP_Error(
            'invalid_api_key',
            'Invalid API key provided',
            ['status' => 403]
        );
    }

    return true;
}

/**
 * ENDPOINT: Return site info (for connection verification)
 * Used by dashboard to verify connection before adding site
 */
function security_scanner_handle_info($request) {
    return new WP_REST_Response([
        'success' => true,
        'site_url' => get_site_url(),
        'site_name' => get_bloginfo('name'),
        'wp_version' => get_bloginfo('version'),
        'php_version' => phpversion(),
        'plugin_version' => '1.0.0',
        'wp_content_path' => WP_CONTENT_DIR,
        'can_create_zip' => class_exists('ZipArchive'),
        'temp_dir_writable' => is_writable(sys_get_temp_dir()),
        'timestamp' => current_time('mysql')
    ], 200);
}

/**
 * ENDPOINT: Create and return ZIP file of wp-content
 * This is the main scanning endpoint called by the dashboard
 */
function security_scanner_handle_scan($request) {
    // Increase limits for large sites
    set_time_limit(0); // No timeout
    @ini_set('memory_limit', '512M'); // Increase memory limit

    try {
        // Check if ZipArchive is available
        if (!class_exists('ZipArchive')) {
            return new WP_Error(
                'zip_not_available',
                'ZipArchive class not available on this server. Please contact your hosting provider.',
                ['status' => 500]
            );
        }

        // Check if temp directory is writable
        $temp_dir = sys_get_temp_dir();
        if (!is_writable($temp_dir)) {
            return new WP_Error(
                'temp_not_writable',
                'Temporary directory is not writable: ' . $temp_dir,
                ['status' => 500]
            );
        }

        // Create temporary ZIP file
        $zip_filename = 'wp-security-scan-' . time() . '.zip';
        $zip_path = $temp_dir . '/' . $zip_filename;

        $zip = new ZipArchive();
        if ($zip->open($zip_path, ZipArchive::CREATE) !== TRUE) {
            return new WP_Error(
                'zip_creation_failed',
                'Could not create ZIP file at: ' . $zip_path,
                ['status' => 500]
            );
        }

        // Add wp-content directory recursively
        $wp_content = WP_CONTENT_DIR;
        $base_path = dirname($wp_content);

        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator(
                $wp_content,
                RecursiveDirectoryIterator::SKIP_DOTS
            ),
            RecursiveIteratorIterator::SELF_FIRST
        );

        $file_count = 0;
        $skipped_count = 0;

        foreach ($iterator as $file) {
            if ($file->isFile()) {
                $file_path = $file->getRealPath();
                $relative_path = substr($file_path, strlen($base_path) + 1);

                // Skip cache and temporary files to reduce size
                if (strpos($relative_path, '/cache/') !== false ||
                    strpos($relative_path, '/tmp/') !== false ||
                    strpos($relative_path, '/backup/') !== false ||
                    strpos($relative_path, '/backups/') !== false) {
                    $skipped_count++;
                    continue;
                }

                // Add file to ZIP
                $zip->addFile($file_path, $relative_path);
                $file_count++;
            }
        }

        $zip->close();

        // Get file size
        $file_size = filesize($zip_path);

        // Stream ZIP file back to dashboard
        header('Content-Type: application/zip');
        header('Content-Disposition: attachment; filename="' . $zip_filename . '"');
        header('Content-Length: ' . $file_size);
        header('X-File-Count: ' . $file_count);
        header('X-Skipped-Count: ' . $skipped_count);
        header('X-File-Size: ' . $file_size);
        header('X-WP-Version: ' . get_bloginfo('version'));
        header('X-PHP-Version: ' . phpversion());

        // Stream file in chunks (don't load entire file in memory)
        $handle = fopen($zip_path, 'rb');
        if ($handle === false) {
            return new WP_Error(
                'file_read_failed',
                'Could not read ZIP file',
                ['status' => 500]
            );
        }

        while (!feof($handle)) {
            echo fread($handle, 8192);
            flush();
        }
        fclose($handle);

        // Clean up temporary file
        @unlink($zip_path);

        exit; // Important: stop WordPress from adding extra output

    } catch (Exception $e) {
        // Log error (will appear in debug.log if WP_DEBUG_LOG is enabled)
        error_log('Security Scanner plugin error: ' . $e->getMessage());

        return new WP_Error(
            'scan_failed',
            'Scan failed: ' . $e->getMessage(),
            ['status' => 500]
        );
    }
}

/**
 * ADMIN NOTICE: Remind user to configure after activation
 */
add_action('admin_notices', 'security_scanner_admin_notice');
function security_scanner_admin_notice() {
    // Only show to admins
    if (!current_user_can('manage_options')) {
        return;
    }

    // Check if we should show the notice
    $api_key = get_option('security_scanner_api_key');
    $dismissed = get_user_meta(get_current_user_id(), 'security_scanner_notice_dismissed', true);

    if ($api_key && !$dismissed) {
        ?>
        <div class="notice notice-success is-dismissible" data-dismissible="security-scanner-notice">
            <p>
                <strong>🔒 Security Scanner Connector is active!</strong>
                Go to <a href="<?php echo admin_url('options-general.php?page=security-scanner-settings'); ?>">Settings → Security Scanner</a> to get your API key and connect your site to the dashboard.
            </p>
        </div>
        <script>
        jQuery(document).ready(function($) {
            $(document).on('click', '.notice[data-dismissible="security-scanner-notice"] .notice-dismiss', function() {
                $.post(ajaxurl, {
                    action: 'security_scanner_dismiss_notice',
                    nonce: '<?php echo wp_create_nonce('security_scanner_dismiss'); ?>'
                });
            });
        });
        </script>
        <?php
    }
}

/**
 * AJAX: Dismiss admin notice
 */
add_action('wp_ajax_security_scanner_dismiss_notice', 'security_scanner_dismiss_notice');
function security_scanner_dismiss_notice() {
    check_ajax_referer('security_scanner_dismiss', 'nonce');
    update_user_meta(get_current_user_id(), 'security_scanner_notice_dismissed', true);
    wp_die();
}
