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
