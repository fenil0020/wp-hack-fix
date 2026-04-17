=== Security Scanner Connector ===
Contributors: securityscannerteam
Tags: security, scanner, malware, vulnerability, audit
Requires at least: 5.0
Tested up to: 6.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Connects your WordPress site to the Security Scanner Dashboard for one-click comprehensive security audits.

== Description ==

Security Scanner Connector allows you to scan your WordPress site for security vulnerabilities, malware, and code issues with one click from a central dashboard.

**Features:**

* 🔍 One-click security scanning from central dashboard
* 🛡️ Detects malware, backdoors, and vulnerable code
* 🔌 Analyzes all installed plugins and themes
* 📊 Comprehensive security reports
* 🔐 Secure API key authentication
* ⚡ Fast setup (less than 5 minutes)
* 🌐 Works with any WordPress hosting

**What Gets Scanned:**

* Plugin code for vulnerabilities and malware
* Theme files for security issues
* Uploaded files for malicious content
* Configuration files for security weaknesses
* Authentication and permission issues
* SQL injection vulnerabilities
* Cross-site scripting (XSS) issues
* File inclusion vulnerabilities

**How It Works:**

1. Install and activate this plugin
2. Copy the API key from Settings → Security Scanner
3. Add your site to the Security Scanner Dashboard
4. Click "Scan" to run comprehensive security analysis
5. View detailed reports with fix recommendations

**Privacy & Security:**

* Only wp-content directory is scanned (plugins, themes, uploads)
* No database content is transmitted
* No passwords or credentials are sent
* API key uses secure authentication
* Files are encrypted during transfer (HTTPS)
* Temporary files are deleted after scan

== Installation ==

**Automatic Installation:**

1. Log in to your WordPress admin panel
2. Navigate to Plugins → Add New
3. Search for "Security Scanner Connector"
4. Click "Install Now" and then "Activate"

**Manual Installation:**

1. Download the plugin ZIP file
2. Log in to your WordPress admin panel
3. Navigate to Plugins → Add New → Upload Plugin
4. Choose the ZIP file and click "Install Now"
5. Click "Activate Plugin"

**After Installation:**

1. Go to Settings → Security Scanner
2. Copy your unique API key
3. Add your site to the Security Scanner Dashboard using the API key
4. Start scanning!

== Frequently Asked Questions ==

= Is this plugin free? =

Yes, the plugin is free and open source. You'll need access to a Security Scanner Dashboard instance (which may be hosted locally or as a SaaS service).

= What data does this plugin send? =

The plugin only sends your wp-content directory (plugins, themes, and uploads) to the scanner when you explicitly click "Scan". No database content, passwords, or credentials are transmitted.

= Is it safe to use? =

Yes! The plugin uses secure API key authentication, HTTPS encryption, and only responds to authorized scan requests. Your API key should be kept secret.

= Will this slow down my website? =

No. The plugin is completely passive until you trigger a scan. Scans run on-demand only and don't affect regular website performance.

= Can I scan multiple sites? =

Yes! Install the plugin on each WordPress site, and manage all of them from one Security Scanner Dashboard.

= What if my API key is compromised? =

Simply deactivate and reactivate the plugin to generate a new API key. The old key will no longer work.

= Does this work on shared hosting? =

Yes! The plugin works on all WordPress hosting environments, including shared hosting, VPS, and managed WordPress hosting.

= What PHP version is required? =

PHP 7.0 or higher is required. PHP 7.4+ is recommended for best performance.

== Screenshots ==

1. Settings page showing API key and setup instructions
2. Dashboard managing multiple WordPress sites
3. One-click scanning interface
4. Detailed security report with findings

== Changelog ==

= 1.0.0 - 2025-01-13 =
* Initial release
* REST API endpoints for scan requests
* Secure API key authentication
* ZIP file streaming for large sites
* Settings page with API key display
* Connection verification endpoint
* Admin notices for activation reminder

== Upgrade Notice ==

= 1.0.0 =
Initial release of Security Scanner Connector. Install now to enable one-click security scanning for your WordPress sites.

== Technical Details ==

**REST API Endpoints:**

* GET `/wp-json/security-scanner/v1/info` - Connection verification and site info
* POST `/wp-json/security-scanner/v1/scan` - Create and return ZIP of wp-content

**Authentication:**

All endpoints require the `X-API-Key` header with your unique API key.

**Requirements:**

* WordPress 5.0 or higher
* PHP 7.0 or higher
* PHP ZipArchive extension
* Writable temporary directory
* HTTPS recommended (for secure transmission)

**For Developers:**

Plugin source code is fully commented and follows WordPress coding standards. Contributions welcome!

== Support ==

For questions, issues, or feature requests, please visit the plugin support forum or contact the Security Scanner Dashboard administrator.
