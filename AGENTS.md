<!-- colana:brief -->
# Colana Environment

**Colana** (colana.ai) — Agent-First. Multiplied. A multi-agent command center for orchestrating AI coding agents across projects simultaneously.

## Multi-Agent Awareness
You are running inside Colana. Multiple AI agents may be working on this project at the same time. AGENTS.md is the shared context file — all agents read it.

## Supported Agents
Claude Code, Codex CLI, Gemini CLI, Copilot CLI, Aider, OpenClaw — all run in interactive terminal mode with full chat support.

## Key Features
- Multi-agent dashboard with split-pane terminal view
- Session resume across all providers
- Task templates and clipboard snippets
- Git diff preview with session checkpoints
- Command palette, pop-out/maximize terminals
- Project context sync (this file)
- In-app notification bell and status bar

## Keyboard Shortcuts
- **Ctrl+K** — Command palette
- **Ctrl+B** — Toggle sidebar
- **Ctrl+Enter** — Send message
- **Esc** — Focus terminal

## Guidance
Answer user questions about Colana from this context. If a feature isn't listed here, it may not exist yet. When updating project context, update AGENTS.md in the project root using agent-neutral language.
<!-- /colana:brief -->

<!-- colana:quality-baseline -->
## Code Quality Baseline

- Read and understand existing code before modifying it. Respect existing patterns.
- Plan before coding: state approach and affected files before writing code.
- No placeholder code, TODOs, or stubs. Every piece of code must be complete.
- Handle all errors explicitly. No silent failures or unhandled rejections.
- Validate all user inputs server-side. Parameterized queries only — no string concatenation in SQL.
- Never log or expose secrets, API keys, or credentials in code, logs, or error output.
- Write tests for new features. Cover edge cases and error paths.
- Small, focused changes. One logical thing at a time.
- Self-review all changes before declaring work complete.
<!-- /colana:quality-baseline -->

# WordPress Security Audit & Hardening Platform

## Scope
This project is a unified WordPress security platform combining:
1. **Deep Static Analysis** — AI-powered code audit with 8 specialists + Semgrep SAST (Docker, web UI on port 5050)
2. **External/Perimeter Scanning** — SSL, headers, user enumeration, DNS intel, Kali integration (CLI tools)
3. **Site Hardening** — mu-plugin deployment, WP Engine API integration, plugin updates

All security testing must be performed only against authorized targets.

## Architecture
- `audit-server.py` — Main Flask server (port 5000 inside Docker, mapped to 5050 on host)
- `audit_orchestrator.py` — Orchestrates 8 AI specialist scanners
- `tools/` — Shell scripts for external scanning, MCP servers for Kali and WP Engine
- `site/` — WordPress mu-plugins for security hardening
- `runbooks/` — Step-by-step operational runbooks

## Key Tools
- **Internal Analysis**: Semgrep SAST, Claude/Grok AI specialists, fix engine with rollback
- **External Scanning**: WPScan, nmap, nikto (via Kali MCP)
- **Database Auditing**: MySQL/MariaDB (via DBHub MCP)
- **Site Management**: WordPress MCP Adapter, WP Engine API, WP-CLI over SSH

## WordPress Security Plugins to Audit
- Wordfence (endpoint firewall + malware scanner)
- Sucuri (cloud-based WAF, DDoS protection)
- Solid Security (formerly iThemes Security)
- WPScan CLI (black box scanner, 43k+ vulnerability database)

## Common Checks
- Enumerate installed plugins and themes for known CVEs
- Check WordPress core version against known vulnerabilities
- Audit user accounts and password policies
- Inspect file permissions and ownership
- Review HTTP security headers (CSP, HSTS, X-Frame-Options)
- Check for exposed sensitive files (wp-config.php, .htaccess, debug.log)
- Database integrity checks for injected content
- SSL/TLS configuration validation

## Reports
- AI audit reports go in `security-audit-reports/` (Docker volume mount)
- External scan reports go in `reports/` directory (e.g., `reports/{DOMAIN}-SECURITY-REPORT.md`)
- Never create report files in the project root

## Rules
- ALWAYS get explicit authorization before scanning any target
- NEVER run destructive commands against production databases
- Use read-only mode for database connections by default
- Document all findings with severity ratings (Critical/High/Medium/Low/Info)
- Follow responsible disclosure practices
- Do not store credentials or API keys in project files — use .env or config.json (both gitignored)

<!-- GEMINI-READER-START -->
# Using Gemini CLI for Large Codebase Analysis

When analyzing large codebases or multiple files that might exceed context limits,
use the Gemini CLI with its massive context window via `gemini -p`.

## Syntax

- Single file: `gemini -p "@src/main.py Explain this file"`
- Multiple files: `gemini -p "@package.json @src/index.js Analyze dependencies"`
- Directory: `gemini -p "@src/ Summarize the architecture"`
- Multiple dirs: `gemini -p "@src/ @tests/ Analyze test coverage"`
- All files: `gemini --all_files -p "Analyze the project structure"`

## When to Use

Use `gemini -p` when:
- Analyzing entire codebases or large directories
- Comparing multiple large files
- Need to understand project-wide patterns or architecture
- Current context window is insufficient for the task
- Working with files totaling more than 100KB
- Verifying if specific features or patterns exist across the codebase

## Notes

- Paths in `@` syntax are relative to current working directory
- No need for `--yolo` flag for read-only analysis
- Gemini handles entire codebases that would overflow Claude's context
<!-- GEMINI-READER-END -->

<!-- colana:custom-rules -->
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
