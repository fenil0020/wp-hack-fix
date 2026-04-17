<?php
/**
 * Plugin Name: Disable REST API Users Endpoint
 * Description: Blocks unauthenticated access to /wp-json/wp/v2/users to prevent user enumeration.
 * Version: 1.0.0
 * Author: WP Security Audit
 */

add_filter("rest_endpoints", function ($endpoints) {
    if (!is_user_logged_in()) {
        if (isset($endpoints["/wp/v2/users"])) {
            unset($endpoints["/wp/v2/users"]);
        }
        if (isset($endpoints["/wp/v2/users/(?P<id>[\\d]+)"])) {
            unset($endpoints["/wp/v2/users/(?P<id>[\\d]+)"]);
        }
    }
    return $endpoints;
});
