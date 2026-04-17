# Security Scan & Hardening Runbook

## Purpose
Step-by-step guide for performing security audits on WordPress sites and deploying hardening measures.

## Quick Start
```bash
./tools/security-scan.sh <domain>
```

## Options
| Flag | Description |
|------|-------------|
| `--scan-only` | Scan only, do not deploy hardening |
| `--harden-only` | Deploy hardening only, skip scan |
| `--skip-kali` | Skip Kali MCP enhanced scans |
| `--force` | Skip confirmation prompts (still requires authorization) |

## Prerequisites
- `curl`, `openssl`, `python3` installed
- WP Engine API credentials in `~/.claude/settings.json` (for hardening deployment)
- SSH key registered on WP Engine (for hardening deployment)
- **Optional**: Kali MCP server on `localhost:5000` (for nmap, wpscan, nikto)

## Process

### Step 1: Authorization (MANDATORY)
- The script prompts for explicit authorization confirmation
- **Never skip this step** — scanning without authorization is unauthorized access
- Valid authorization: site owner, signed pentest agreement, maintenance contract

### Step 2: Passive Reconnaissance
All curl-based, no active scanning:
- CMS detection (WordPress fingerprints in HTML)
- Hosting provider (WP Engine, SiteGround from headers)
- CDN/WAF detection (Cloudflare, Sucuri from headers)
- Web server identification
- WordPress version detection (RSS feed, meta tags)

### Step 3: SSL/TLS Assessment
- Certificate validity, issuer, expiry date
- Key strength and signature algorithm
- Subject Alternative Names (SAN)
- **Alert**: Certificates expiring in < 14 days = HIGH, < 30 days = MEDIUM

### Step 4: Security Headers
Checks for 6 required headers:

| Header | Purpose | If Missing |
|--------|---------|------------|
| `Strict-Transport-Security` | Forces HTTPS | HIGH |
| `Content-Security-Policy` | XSS protection | HIGH |
| `X-Frame-Options` | Clickjacking protection | HIGH |
| `X-Content-Type-Options` | MIME-sniffing | HIGH |
| `Referrer-Policy` | Referrer leak control | HIGH |
| `Permissions-Policy` | Feature restrictions | HIGH |

### Step 5: WordPress-Specific Checks
- **Version disclosure**: RSS feed generator, meta tags, `?ver=` params
- **User enumeration**: REST API `/wp-json/wp/v2/users`, `?author=` URLs
- **XML-RPC**: POST to `/xmlrpc.php` — should return 403
- **REST API**: `/wp-json/` index exposure
- **Login page**: `/wp-login.php` accessibility

### Step 6: Sensitive File Exposure
Tests HTTP status for:
| File | Risk if Exposed |
|------|----------------|
| `.env` | Environment secrets |
| `wp-config.php` | Database credentials |
| `debug.log` | Sensitive debug info |
| `.htaccess` | Server configuration |
| `license.txt` | Confirms WordPress |
| `readme.html` | May reveal WP version |

Also checks directory listing on `/wp-content/plugins/`, `/themes/`, `/uploads/`.

### Step 7: Plugin & Theme Enumeration
- Extracts plugin names from HTML source (`wp-content/plugins/` paths)
- Extracts theme names similarly
- Counts `?ver=` parameters for version fingerprinting exposure

### Step 8: Enhanced Scans (Optional — Kali MCP)
If Kali MCP is running on `localhost:5000`:
- **nmap**: Port scan with version detection
- **WPScan**: WordPress vulnerability scanner with plugin/theme enumeration
- **Nikto**: Web server scanner

**Without Kali MCP**: All core checks still work via curl/openssl. Enhanced scans are supplementary.

To start Kali MCP:
```bash
python3 tools/kali-mcp/mcp_server.py --server http://localhost:5000
```

### Step 9: Hardening Deployment
Deploys mu-plugins to the target via SSH (WP Engine sites only):

**1. `disable-rest-api-users.php`**
- Blocks `/wp-json/wp/v2/users` for unauthenticated requests
- Logged-in admin users retain access

**2. `security-hardening.php`**
- Adds all 6 security headers
- Removes WordPress version from RSS feed and meta tags
- Strips `?ver=` query strings from scripts/styles
- Blocks access to `license.txt` and `readme.html`

**CSP Customization Warning:**
The default Content-Security-Policy includes domains for:
- Tawk.to (live chat)
- Google Tag Manager / Analytics
- Google reCAPTCHA
- Stripe (payment)

Sites using other services (Calendly, Facebook Pixel, BirdEye, etc.) will need CSP adjustments. Check browser console for CSP violations after deployment.

### Step 10: Post-Hardening Verification
- Verifies REST API users endpoint is blocked (404/401)
- Confirms security headers appear on uncached requests
- Checks homepage still loads (HTTP 200)

### Step 11: Report Generation
Generates `{DOMAIN}-SECURITY-REPORT.md` with:
- Executive summary
- Infrastructure overview
- Findings by severity (CRITICAL → INFO)
- Detected plugins
- Risk summary
- Priority remediation checklist

## Severity Rating Guide

| Severity | Criteria | Examples |
|----------|----------|----------|
| **CRITICAL** | Direct path to compromise | Admin user enumeration with super_admin flag, exposed wp-config.php |
| **HIGH** | Significant info disclosure or missing key protections | Missing security headers, version disclosure, XML-RPC enabled |
| **MEDIUM** | Information leakage or missing defense-in-depth | REST API index exposed, directory listing, version query strings |
| **LOW** | Minor issues | Cosmetic information leaks |
| **INFO** | Positive findings or observations | XML-RPC blocked, login hidden, headers present |

## Troubleshooting

### CSP Breaks Third-Party Scripts
1. Open browser DevTools → Console
2. Look for `Refused to load` errors
3. Add the blocked domain to the CSP in `security-hardening.php`
4. Re-upload the updated mu-plugin

Common domains to whitelist:
- Calendly: `assets.calendly.com calendly.com`
- Facebook: `connect.facebook.net www.facebook.com`
- BirdEye: `birdeye.com *.birdeye.com`
- LiveChat: `cdn.livechatinc.com`
- HubSpot: `js.hs-scripts.com *.hubspot.com`

### Site Not on WP Engine
The scan works on any WordPress site (curl-based checks). Only the hardening deployment requires WP Engine SSH access. For non-WP Engine sites:
1. Run with `--scan-only`
2. Manually copy mu-plugins to the server
3. Or provide SSH credentials via environment variables

### Rate Limiting by Cloudflare/WAF
If the WAF blocks requests:
- Space out checks (already built into the script)
- If blocked persistently, whitelist the scanning IP in Cloudflare
