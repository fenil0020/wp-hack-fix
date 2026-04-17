# WordPress Plugin Update Runbook

## Purpose
Step-by-step guide for updating WordPress plugins on WP Engine-hosted sites.

## Quick Start
```bash
./tools/update-site.sh <domain-or-install-name>
```

## Options
| Flag | Description |
|------|-------------|
| `--skip-backup` | Skip the pre-update backup step |
| `--skip-verify` | Skip post-update page verification |
| `--force` | Skip all confirmation prompts |

## Process

### Step 1: Identify the Install
The script resolves a domain or WP Engine install name to the actual install.
- Input can be a domain (`skyflex.au`) or install name (`skyflexau`)
- The script paginates through all WP Engine installs to find a match

**If install not found:**
- Verify the domain/name is correct
- Check that the site is hosted on WP Engine
- Confirm WP Engine API credentials in `~/.claude/settings.json`

### Step 2: Pre-Update Backup
- Creates a backup via WP Engine API
- **Known issue**: WP Engine backup API may return HTTP 500
- **Fallback**: WP Engine runs automatic daily backups — safe to proceed

### Step 3: Review Available Updates
- Lists all plugins with available updates (name, current version, available version)
- Premium plugins (e.g., Envato marketplace) may fail to update without license activation

**Decision point — Premium plugins:**
- `woocommerce-tm-extra-product-options`: Requires Envato license
- `wp-rocket`: Requires WP Rocket account license
- These will be logged as failures but are non-critical

### Step 4: Execute Updates
- Runs `wp plugin update --all` via WP-CLI over SSH
- Each plugin result is tracked: Updated, Failed, or Skipped
- Failed plugins do NOT stop the process

**If a plugin update breaks the site:**
1. Identify the failing plugin from error logs
2. Deactivate it: `ssh install@install.ssh.wpengine.net "wp plugin deactivate <plugin-name>"`
3. Restore from WP Engine backup if needed (via WP Engine dashboard)

### Step 5: WooCommerce Checks (if active)
WooCommerce sites need extra verification after updates.

**Database migration:**
- Runs `wp wc update` to apply any pending DB schema changes
- This is required after major WC version updates

**Template override compatibility:**
- Checks theme's `woocommerce/` template overrides against current WC version
- Compares `@version` tags in theme files vs WC core files
- `MISMATCH` means the theme template is outdated and may break

**Common WooCommerce breakage patterns:**
| Pattern | Cause | Fix |
|---------|-------|-----|
| `TypeError: call_user_func()` | PHP 8.4 strict callbacks | Add `is_callable()` check before `call_user_func()` |
| `max(): Argument must contain at least one element` | Empty array in sale badge calc | Check `!empty($array)` before `max()` |
| Product page 500 error | Outdated template override | Update theme template to match WC version |
| Variation images broken | `$variation_images` undefined | Initialize variable before use |

### Step 6: Post-Update Verification
Checks these pages return HTTP 200:
- Homepage (`/`)
- Shop page (`/shop/`)
- 3 random product pages
- Cart (`/cart/`)
- Checkout (`/checkout/`)

Also checks `wc-logs/fatal-errors-*.log` for new fatal errors.

**If verification fails:**
1. Check the specific failing page in a browser
2. Check WooCommerce fatal error logs
3. Check PHP error logs on the server
4. The most common cause is outdated theme template overrides

### Step 7: Cache Clearing
Order matters:
1. WP object cache (`wp cache flush`)
2. WP Engine page/CDN cache (via API)
3. **Note**: WP Engine cache purge has rate limiting — one purge per ~10 minutes

### Step 8: Report Generation
- Generates `{DOMAIN}-UPDATE-REPORT.md` in the project root
- Contains: infrastructure info, update summary, per-plugin results, verification status

## Troubleshooting

### SSH Connection Fails
```
Error: SSH connection failed to install@install.ssh.wpengine.net
```
- Verify SSH key `claude-code@wpengine` is registered on WP Engine
- Test manually: `ssh -v install@install.ssh.wpengine.net "echo test"`
- Check WP Engine portal → SSH Keys section

### WP Engine API Returns 401
- Credentials may have expired
- Regenerate in WP Engine Portal → API Access
- Update `~/.claude/settings.json` with new credentials

### Site Down After Update
1. SSH in and deactivate the last updated plugin
2. Check WP Engine dashboard for restore-from-backup option
3. Review `wp-content/uploads/wc-logs/fatal-errors-*.log`
