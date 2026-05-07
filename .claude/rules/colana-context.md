# Project Context (Colana Multi-Agent)

This project uses Colana for multi-agent orchestration. Multiple AI coding
agents (Claude, Codex, Gemini, Copilot, Aider) may work on this project.

When updating project context (tech stack, architecture, conventions, file
structure), update AGENTS.md in the project root. Write in agent-neutral
language so all agents can understand it.

---

Security Scan Workflow

  - Always start Kali MCP before running security scans
  - Never scan a target without explicit authorization confirmation
  - Deploy hardening mu-plugins after every scan (not just scan-only)
  - Always purge WP Engine cache after deploying mu-plugins
  - Customize CSP per-site based on external domains found in homepage HTML

  WP Engine SSH

  - SCP does not work on WP Engine — use base64 pipe over SSH for file transfers
  - Always use `ssh -T` (no pseudo-terminal) for non-interactive commands
  - WP-CLI path: `wp` is available globally on WP Engine SSH
  - Quoting PHP in SSH commands is fragile — write to local temp file and base64 pipe instead

  Plugin Updates

  - Premium plugins (Smart Slider, WonderPlugin, WP Rocket) may fail without active licenses — log as failure, don't block
  - After updating plugins, always verify homepage + 2-3 inner pages return HTTP 200
  - If a plugin causes 500 errors, disable by renaming the directory (append .disabled)
  - Check WooCommerce template overrides after WC updates (@version tag mismatches)

  PHP Compatibility

  - PHP 7.4 sites: watch for $var{0} curly brace syntax (deprecated 7.4, removed 8.0)
  - PHP 8.4 sites: call_user_func() throws TypeError for invalid callbacks
  - Always note PHP version in reports — EOL versions are CRITICAL findings

  Report Generation

  - Always generate/update {DOMAIN}-SECURITY-REPORT.md after scans
  - Include all findings with severity ratings (CRITICAL/HIGH/MEDIUM/LOW/INFO)
  - Mark remediated items with status
  - Include full plugin list with versions after updates

  Runbook References

  - Runbook 1: MALWARE-VULN-SCAN-RUNBOOK.md (read-only scan, no changes)
  - Runbook 2: SECURITY-SCAN-RUNBOOK.md (scan + hardening deployment)
  - Runbook 3: UPDATE-RUNBOOK.md (plugin update workflow)
