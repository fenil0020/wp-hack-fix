<?php
/**
 * Plugin Name: Security Hardening
 * Description: Adds security headers, removes version disclosure, blocks sensitive files, strips asset versions.
 * Version: 1.0.0
 * Author: WP Security Audit
 */

/**
 * 1. Security Headers
 * Adds HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
 */
add_action("send_headers", function () {
    if (is_admin()) {
        return;
    }

    header("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload");
    header("X-Frame-Options: SAMEORIGIN");
    header("X-Content-Type-Options: nosniff");
    header("Referrer-Policy: strict-origin-when-cross-origin");
    header("Permissions-Policy: camera=(), microphone=(), geolocation=()");
    header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *.tawk.to *.googletagmanager.com *.google.com *.gstatic.com; style-src 'self' 'unsafe-inline' fonts.googleapis.com; img-src 'self' data: *.gravatar.com *.wp.com *.tawk.to *.googletagmanager.com *.google-analytics.com; font-src 'self' data: fonts.gstatic.com; frame-src *.tawk.to *.google.com *.stripe.com; connect-src 'self' *.tawk.to wss://*.tawk.to *.google-analytics.com *.googletagmanager.com *.stripe.com;");
});

/**
 * 2. Remove WordPress Version Disclosure
 * Removes generator tag from head and RSS feeds.
 */
remove_action("wp_head", "wp_generator");
add_filter("the_generator", "__return_empty_string");

/**
 * 3. Block Sensitive Files (license.txt, readme.html)
 * Returns 403 for direct access to these files.
 */
add_action("template_redirect", function () {
    $request = isset($_SERVER["REQUEST_URI"]) ? $_SERVER["REQUEST_URI"] : "";
    $blocked = ["/license.txt", "/readme.html"];

    foreach ($blocked as $path) {
        if (strtolower(strtok($request, "?")) === $path) {
            status_header(403);
            exit("Forbidden");
        }
    }
});

/**
 * 4. Strip Version Query Strings from Scripts and Styles
 * Removes ?ver= parameters to prevent version fingerprinting.
 */
add_filter("style_loader_src", "skyflex_remove_ver_query", 10, 1);
add_filter("script_loader_src", "skyflex_remove_ver_query", 10, 1);

function skyflex_remove_ver_query($src) {
    if (strpos($src, "ver=")) {
        $src = remove_query_arg("ver", $src);
    }
    return $src;
}
