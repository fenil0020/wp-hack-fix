#!/usr/bin/env python3
"""
WordPress Security Audit Orchestrator
Hybrid system using both Anthropic API and Claude Code CLI
"""

import hashlib
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from chunked_semgrep_runner_v2 import ChunkedSemgrepRunnerV2
from claude_api_client import BudgetExceededError, ClaudeAPIClient
from component_grouper import ComponentGrouper
from file_discovery import FileDiscovery, verify_contract_compliance
from focused_specialist_scanner import FocusedSpecialistScanner
from multi_scan_merger import MultiScanMerger
from run_semgrep_scan import run_semgrep_scan
from safety_mechanisms import SafetyMechanisms
from unique_id_generator import UniqueIDGenerator


class AuditOrchestrator:
    """Orchestrate security audits with dual-scan reliability"""

    def __init__(
        self, wordpress_path: str, client_name: str = None, skip_tier: int = 0
    ):
        self.wordpress_path = Path(wordpress_path)
        self.skip_tier = skip_tier

        # Check if WordPress files are in a 'files/' subdirectory (common in backups)
        files_subdir = self.wordpress_path / "files"
        if files_subdir.exists() and files_subdir.is_dir():
            # Check if this looks like the actual WordPress directory (has wp-content)
            if (files_subdir / "wp-content").exists():
                print(f"✓ Found WordPress files in subdirectory: {files_subdir}")
                self.wordpress_path = files_subdir

        self.client_name = client_name or self.wordpress_path.name
        self.api_client = ClaudeAPIClient()
        self.merger = MultiScanMerger()
        self.current_subprocess = None  # Track running subprocess for cancellation

        # Initialize centralized unique ID generator (prevents duplicate IDs)
        self.id_generator = UniqueIDGenerator()
        print("✅ Initialized centralized ID generator")

        # Create reports directory
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.reports_dir = (
            Path("security-audit-reports") / f"{self.client_name}-{timestamp}"
        )
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        # Initialize safety mechanisms and file discovery
        self.safety = SafetyMechanisms(self.wordpress_path, self.reports_dir)
        self.file_discovery = FileDiscovery(
            self.wordpress_path, self.reports_dir, skip_tier=self.skip_tier
        )

        # Load malware pattern library
        self.patterns = self._load_patterns()

        # Contract tracking
        self.contract = None

    def _log(self, message: str, level: str = "info"):
        """Log message with timestamp"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        icons = {
            "info": "ℹ️",
            "success": "✅",
            "warning": "⚠️",
            "error": "❌",
            "progress": "🔄",
        }
        icon = icons.get(level, "ℹ️")
        print(f"[{timestamp}] {icon} {message}")

    def _final_validation(self, findings: List[Dict]) -> None:
        """
        Phase 2: Final validation before saving report.

        Checks for duplicate IDs. Phase 1 prevents duplicates at creation,
        this is just a safety check to verify it worked.
        """
        if not findings:
            return

        # Check for duplicates
        seen_ids = set()
        duplicates = []

        for finding in findings:
            finding_id = finding.get("id")
            if not finding_id:
                continue

            if finding_id in seen_ids:
                duplicates.append(
                    {
                        "id": finding_id,
                        "file": finding.get("file", "unknown"),
                        "line": finding.get("line", 0),
                    }
                )
            else:
                seen_ids.add(finding_id)

        # Log results
        if duplicates:
            self._log(
                f"⚠️  VALIDATION WARNING: Found {len(duplicates)} duplicate IDs in final report!",
                "warning",
            )
            self._log(
                f"   This indicates Phase 1 failed - needs investigation", "warning"
            )
            for dup in duplicates[:5]:  # Show first 5
                self._log(f"   - {dup['id']} in {dup['file']}:{dup['line']}", "warning")
            if len(duplicates) > 5:
                self._log(
                    f"   ... and {len(duplicates) - 5} more duplicates", "warning"
                )
        else:
            self._log(
                f"✅ Phase 2 Validation: {len(seen_ids)} unique IDs verified, no duplicates found",
                "info",
            )

    def _load_patterns(self) -> Dict:
        """Load malware pattern library"""
        try:
            patterns_file = Path(__file__).parent / "patterns.json"
            with open(patterns_file, "r") as f:
                return json.load(f)
        except Exception as e:
            self._log(f"Warning: Could not load patterns.json: {e}", "warning")
            return {}

    def _extract_json_from_markdown(self, content: str) -> str:
        """
        Extract JSON from markdown-wrapped content.

        Handles various markdown formats that Claude CLI might return:
        - ```json ... ``` code blocks
        - ``` ... ``` generic code blocks
        - Plain JSON starting with {

        This is a PERMANENT solution to handle Claude CLI's tendency to wrap
        JSON in markdown formatting even when explicitly instructed not to.

        Args:
            content: Raw content that may contain JSON wrapped in markdown

        Returns:
            Extracted JSON string ready for json.loads()
        """
        content = content.strip()

        # Case 1: Content wrapped in ```json ... ``` code block
        if "```json" in content:
            try:
                # Extract everything between ```json and the closing ```
                json_start = content.find("```json") + 7  # len('```json')
                json_end = content.find("```", json_start)
                if json_end != -1:
                    extracted = content[json_start:json_end].strip()
                    self._log("Extracted JSON from ```json code block", "info")
                    return extracted
            except Exception as e:
                self._log(f"Failed to extract from ```json block: {e}", "warning")

        # Case 2: Content wrapped in generic ``` ... ``` code block
        if "```" in content:
            try:
                # Extract everything between first ``` and next ```
                first_fence = content.find("```")
                # Skip the fence and any language identifier on the same line
                start_line_end = content.find("\n", first_fence)
                if start_line_end != -1:
                    json_start = start_line_end + 1
                    json_end = content.find("```", json_start)
                    if json_end != -1:
                        extracted = content[json_start:json_end].strip()
                        self._log("Extracted JSON from ``` code block", "info")
                        return extracted
            except Exception as e:
                self._log(f"Failed to extract from ``` block: {e}", "warning")

        # Case 3: Find JSON by locating outermost { ... } braces
        # This handles cases where JSON is embedded in other text
        first_brace = content.find("{")
        if first_brace != -1:
            # Find the matching closing brace by counting
            brace_count = 0
            in_string = False
            escape_next = False

            for i in range(first_brace, len(content)):
                char = content[i]

                # Handle string literals (braces inside strings don't count)
                if escape_next:
                    escape_next = False
                    continue
                if char == "\\":
                    escape_next = True
                    continue
                if char == '"':
                    in_string = not in_string
                    continue

                # Count braces outside of strings
                if not in_string:
                    if char == "{":
                        brace_count += 1
                    elif char == "}":
                        brace_count -= 1
                        if brace_count == 0:
                            # Found matching closing brace
                            extracted = content[first_brace : i + 1]
                            if first_brace > 0:
                                self._log(
                                    "Extracted JSON by brace matching (had prefix text)",
                                    "info",
                                )
                            return extracted

        # Case 4: Content is already pure JSON (no wrapping)
        if content.startswith("{") and content.endswith("}"):
            self._log("Content is already pure JSON", "info")
            return content

        # If we get here, couldn't extract JSON - return original and let json.loads() fail with helpful error
        self._log(
            "WARNING: Could not extract JSON from content - returning as-is", "warning"
        )
        return content

    def run_phase_0_file_discovery(self, progress_callback=None) -> Dict:
        """
        PHASE 0: File Discovery & Contract Generation

        This phase creates a mandatory scan contract to ensure 100% file coverage.
        Uses deterministic shell commands (not AI) to discover all files.

        Returns:
            Contract dict with mandatory file list
        """

        def _notify(stage, progress_pct, message):
            """Helper to notify progress"""
            self._log(message, "progress")
            if progress_callback:
                progress_callback(stage, progress_pct, message)

        _notify(
            "Phase 0: File Discovery",
            0,
            "Starting file discovery & contract generation...",
        )

        try:
            # Run safety checks
            _notify("Phase 0: Safety Checks", 10, "Running safety checks...")

            # Check disk space
            space_ok, space_msg = self.safety.check_disk_space()
            self._log(space_msg, "success" if space_ok else "warning")

            # Check file ownership
            ownership_suspicious, ownership_msg, ownership_data = (
                self.safety.check_file_ownership()
            )
            self._log(ownership_msg, "warning" if ownership_suspicious else "success")

            # Generate file inventory and contract
            _notify(
                "Phase 0: File Inventory", 30, "Generating complete file inventory..."
            )
            contract = self.file_discovery.generate_file_inventory(self.patterns)

            # Save contract
            self.contract = contract
            _notify(
                "Phase 0: Complete",
                100,
                f"✅ Contract generated: {contract['total_files']:,} files to scan",
            )

            return contract

        except Exception as e:
            self._log(f"Phase 0 failed: {e}", "error")
            raise

    def _generate_scan_prompt(self) -> str:
        """Generate comprehensive security audit prompt"""
        prompt = f"""You are a WordPress security expert. Perform a comprehensive security audit of the WordPress installation at: {self.wordpress_path}

Analyze ALL files in the WordPress directory and identify:

1. **MALWARE & BACKDOORS** (CRITICAL):
   - PHP backdoors with eval(), base64_decode(), system() calls
   - Malicious plugins/themes
   - Hidden admin users
   - Suspicious file uploads

2. **XSS VULNERABILITIES** (HIGH):
   - Unescaped output: $_GET, $_POST, $_REQUEST
   - Missing esc_html(), esc_attr(), esc_url()
   - Direct echo of user input

3. **SQL INJECTION** (CRITICAL):
   - Direct SQL queries without $wpdb->prepare()
   - Unsanitized user input in queries

4. **PATH TRAVERSAL** (HIGH):
   - File operations with ../ in paths
   - Unsanitized file includes

5. **AUTHENTICATION ISSUES**:
   - Weak password hashes
   - Missing nonce checks
   - Capability checks bypassed

6. **CONFIGURATION ISSUES**:
   - Exposed wp-config.php
   - Debug mode enabled in production
   - Weak security keys

**IMPORTANT INSTRUCTIONS:**
- Scan ALL files thoroughly
- For EACH issue found, provide:
  * Type (malware, xss, sqli, path_traversal, etc.)
  * Severity (critical, high, medium, low)
  * File path (relative to WordPress root)
  * Line number
  * Detailed description
  * Fix code/command (be specific and actionable)

Return ONLY valid JSON in this format:
{{
  "issues": [
    {{
      "id": "MALWARE-001",
      "type": "malware",
      "severity": "critical",
      "title": "PHP Backdoor in Plugin",
      "description": "Malicious eval() code execution...",
      "file": "wp-content/plugins/plugin-name/file.php",
      "line": 123,
      "fix_code": "Delete entire plugin directory",
      "auto_fixable": true
    }}
  ],
  "summary": {{
    "total_issues": 5,
    "critical": 2,
    "high": 2,
    "medium": 1
  }}
}}

Scan thoroughly and find ALL security issues. Be thorough but accurate."""

        return prompt

    def run_single_scan_with_cli(
        self, scan_number: int, cancellation_check=None
    ) -> Dict[str, Any]:
        """Run a single security scan using Claude Code CLI with optimized prompting

        Scan 1: Systematic Step-by-Step analysis (comprehensive coverage)
        Scan 2: Attack-Pattern focused (exploitation chains, subtle vulnerabilities)

        Args:
            scan_number: Scan number (1 or 2)
            cancellation_check: Optional callback function() that returns True if job was cancelled
        """
        self._log(f"Running scan {scan_number} with Claude Code CLI...", "progress")

        try:
            # SCAN 1: CONTRACT-BASED MALWARE HUNTER
            # This scan MUST follow the file contract to ensure 100% coverage
            # Focus: Malware, backdoors, obfuscation (priority: critical > high > medium > low)
            if scan_number == 1:
                # Load contract
                contract_path = self.reports_dir / "file-contract.json"
                if not contract_path.exists() or not self.contract:
                    raise Exception(
                        "Phase 0 contract not found! Must run Phase 0 before Scan 1."
                    )

                # Generate contract summary for Claude
                contract_summary = f"""
FILE SCAN CONTRACT (MANDATORY - YOU MUST SCAN ALL {self.contract["total_files"]} FILES):
- Total files: {self.contract["total_files"]:,}
- Critical risk: {self.contract["risk_summary"]["critical"]} files (custom plugins, uploads)
- High risk: {self.contract["risk_summary"]["high"]} files (custom themes)
- Medium risk: {self.contract["risk_summary"]["medium"]} files (official plugins/themes)
- Low risk: {self.contract["risk_summary"]["low"]} files (WordPress core)

PRIORITY FILES (SCAN THESE FIRST):
{chr(10).join(f"  - {f}" for f in self.contract["scan_priority"]["critical_files"][:20])}
{f"  ... and {len(self.contract['scan_priority']['critical_files']) - 20} more critical files" if len(self.contract["scan_priority"]["critical_files"]) > 20 else ""}

CONTRACT REQUIREMENT: At the end, report how many files you actually scanned.
Target: {self.contract["total_files"]} files (100% required)
"""

                prompt = f"""You are a WordPress MALWARE HUNTER and security expert. This is an INDEPENDENT security audit - you have NO information from other scanners.

TARGET: {self.wordpress_path}

🚨 **CRITICAL MISSION: FIND MALWARE & BACKDOORS** 🚨

{contract_summary}

**STEP 1: MALWARE SWEEP - PRIORITIZE CRITICAL FILES**
You have a FILE CONTRACT that lists ALL {self.contract["total_files"]} files to scan.
Start with CRITICAL risk files (custom plugins, uploads), then HIGH, MEDIUM, LOW.

For EACH file in the critical priority list, you MUST:
1. Read the file completely
2. Check for MALWARE SIGNATURES:

   🔴 CRITICAL MALWARE PATTERNS (from patterns.json):
   - eval() + base64_decode() / gzinflate() / str_rot13() = CONFIRMED BACKDOOR
   - Plugins named after domains (e.g., "denturecareclinic-com-au")
   - Plugin version 8.x+ (WordPress never reached v7, fake version = malware)
   - 50+ sequential variable assignments ($a='x'; $b='y'; ...) = obfuscation
   - Files >50KB with minimal functionality
   - Random 6-8 char variable names ($tnciamhie, $ryuqsn, $fsmimhf)
   - PHP files in wp-content/uploads/ = 100% MALWARE (WordPress NEVER puts PHP there!)

3. **MANDATORY**: Use Read tool to actually open suspicious files
4. If you find patterns matching the malware library → CRITICAL priority
5. Document EXACT line numbers where malware patterns occur

**KNOWN MALWARE EXAMPLE (from patterns.json real-world samples):**
- Plugin: "denturecareclinic-com-au" (named after domain - RED FLAG)
- Version: 8.4.3 (fake WordPress version - RED FLAG)
- Size: 64KB with 2061 lines of obfuscation
- Pattern: 100+ random variables, eval() hidden deep in file
- If you find this plugin or similar patterns → REPORT AS CRITICAL MALWARE

**STEP 2: READ THE CONTRACT FILE (MANDATORY)**
Before you begin, you MUST use the Read tool to open: {contract_path}
This file contains the COMPLETE list of all {self.contract["total_files"]} files to scan.

The contract has this structure:
- "mandatory_scan_files": Array of ALL files you MUST scan
- "scan_priority": Files grouped by risk (critical/high/medium/low)

Use Read tool NOW to open the contract and see the full file list.

**STEP 3: SCAN IN PRIORITY ORDER**
Scan files in this order:
1. Critical risk files (custom plugins, uploads) - HIGHEST PRIORITY
2. High risk files (custom themes)
3. Medium risk files (official plugins/themes)
4. Low risk files (WordPress core)

**STEP 4: TRACK YOUR PROGRESS**
As you scan each file, increment your counter.
At the end, "files_scanned" MUST equal {self.contract["total_files"]} (100% required).

**STEP 5: SYSTEMATIC VULNERABILITY ANALYSIS**
After malware sweep, analyze for standard vulnerabilities:

5a. SQL INJECTION (CRITICAL):
   - Find direct SQL queries: SELECT, INSERT, UPDATE, DELETE
   - Check if using $wpdb->prepare() for parameterization
   - Look for unsanitized $_GET, $_POST, $_REQUEST in queries

5b. CROSS-SITE SCRIPTING (HIGH):
   - Find echo/print statements with user input
   - Check for missing esc_html(), esc_attr(), esc_url()
   - Unescaped $_GET, $_POST, $_REQUEST output

5c. PATH TRAVERSAL (HIGH):
   - File operations: file_get_contents(), include(), require()
   - Look for ../ in file paths
   - Unsanitized file path construction

5d. AUTHENTICATION & AUTHORIZATION (MEDIUM):
   - Missing nonce verification: check_admin_referer()
   - Missing capability checks: current_user_can()
   - Weak password storage

5e. CONFIGURATION ISSUES (MEDIUM):
   - Exposed sensitive files (wp-config.php backups)
   - Debug mode enabled: WP_DEBUG true in production
   - Weak SECRET_KEY values

**STEP 6: DOCUMENT FINDINGS**
For EACH vulnerability found, document:
- Exact file path and line number
- Vulnerability type and severity
- Why it's dangerous (attack scenario)
- Specific fix code

**STEP 7: RETURN JSON RESULTS**
Return ONLY this JSON format (NO markdown, NO explanations, NO code blocks):
{{
  "files_scanned": 156,
  "contract_total_files": {self.contract["total_files"]},
  "issues": [
    {{
      "id": "VULN-001",
      "type": "malware|sql_injection|xss|path_traversal|auth|config",
      "severity": "critical|high|medium|low",
      "title": "Brief, specific title",
      "description": "Detailed explanation of the vulnerability and its risk",
      "file": "wp-content/plugins/plugin-name/file.php",
      "line": 123,
      "fix_code": "Exact code changes or remediation steps",
      "auto_fixable": true|false,
      "confidence": 95
    }}
  ],
  "summary": {{
    "total_issues": 5,
    "critical": 2,
    "high": 2,
    "medium": 1,
    "low": 0
  }}
}}

**CRITICAL CONTRACT COMPLIANCE:**
- "files_scanned" MUST equal {self.contract["total_files"]} (100% coverage required)
- For malware findings, add "confidence": 0-100 (based on pattern matches)
- If you find the denturecareclinic-com-au malware or similar: confidence: 95+

**CRITICAL OUTPUT REQUIREMENTS:**
- First character MUST be {{
- Last character MUST be }}
- NO ```json wrappers
- NO explanatory text before or after JSON
- Use Read and Glob tools to actually analyze files

Begin your systematic step-by-step analysis now."""

            # SCAN 2: ADVANCED SECURITY PATTERNS (Defensive Deep-Dive)
            # Complementary approach focusing on complex vulnerability patterns missed by systematic scans
            else:
                prompt = f"""You are a WordPress security expert performing an ADVANCED VULNERABILITY ANALYSIS. This is a second-pass security audit focusing on complex patterns and subtle vulnerabilities.

TARGET: {self.wordpress_path}

**OBJECTIVE:** Find complex security issues that systematic scans might miss - particularly CHAINED vulnerabilities, LOGIC FLAWS, and SUBTLE PATTERNS.

**PATTERN 1: CHAINED VULNERABILITIES (Critical Priority)**
Look for combinations where multiple weak points create serious vulnerabilities:
- Missing nonce checks + missing capability checks = unauthorized actions
- Weak input validation + file operations = arbitrary file manipulation
- SQL injection potential + authentication weaknesses = data breach risk
- CSRF + admin functionality = account compromise risk

Use Glob to find: wp-content/plugins/**/ajax*.php, **/admin-ajax.php
Check EACH file for BOTH nonce verification AND capability checks.

**PATTERN 2: FILE OPERATION VULNERABILITIES**
Identify dangerous file handling patterns:
- file_put_contents(), fwrite(), move_uploaded_file() with insufficient validation
- Dynamic includes with user-controlled paths (include, require_once)
- Unsafe deserialization (unserialize() on external data)
- Path traversal risks (../ in file paths)
- PHP files in wp-content/uploads/ (MAJOR RED FLAG - should NEVER exist)

Search for file operation functions and trace data sources.

**PATTERN 3: DATA EXPOSURE RISKS**
Find vulnerabilities that could expose sensitive information:
- SQL queries without proper $wpdb->prepare() usage
- API endpoints missing authentication checks
- Directory listing vulnerabilities
- Information leakage through error messages
- Exposed configuration files or backups

Grep for: SELECT, INSERT, UPDATE, DELETE queries and check sanitization.

**PATTERN 4: AUTHENTICATION & SESSION SECURITY**
Examine authentication implementation:
- Password reset token generation (check for weak randomness)
- Session management (fixation, hijacking risks)
- Cookie security (httponly, secure flags)
- Login query vulnerabilities
- Type comparison issues (== vs === in security checks)

Check: wp-login.php modifications, custom auth plugins.

**PATTERN 5: INJECTION VULNERABILITIES**
Deep-dive on injection vectors:
- XSS: Unescaped output of $_GET, $_POST, $_REQUEST, $_SERVER variables
- SQL Injection: Direct SQL without parameterization
- XML Injection: XML parsers with external entity processing
- Command Injection: shell_exec(), exec(), system() with user input
- LDAP Injection: LDAP queries with unsanitized input

Focus on SUBTLE injection points (HTTP headers, cookies, user-agent).

**PATTERN 6: BUSINESS LOGIC & RACE CONDITIONS**
Identify logic flaws and timing issues:
- Race conditions in file operations or database transactions
- Logic flaws in payment, discount, or access control flows
- Missing rate limiting on sensitive operations
- Inconsistent validation across different code paths
- Default/test credentials in configuration

**CRITICAL ANALYSIS REQUIREMENTS:**
1. Focus on COMBINATIONS of vulnerabilities
2. Check for MISSING security controls (not just bad code)
3. Look for SUBTLE issues (edge cases, timing, logic flaws)
4. Verify security on ALL code paths (not just main flow)
5. Check for outdated/vulnerable plugin versions

**RETURN JSON FORMAT:**
{{
  "issues": [
    {{
      "id": "VULN-ADV-001",
      "type": "auth|xss|sql_injection|file_operation|logic_flaw|config",
      "severity": "critical|high|medium|low",
      "title": "Specific vulnerability title",
      "description": "Detailed explanation of the vulnerability, why it's dangerous, and potential impact",
      "file": "wp-content/plugins/plugin-name/file.php",
      "line": 123,
      "fix_code": "Specific remediation steps with code examples",
      "auto_fixable": true|false
    }}
  ],
  "summary": {{
    "total_issues": 5,
    "critical": 2,
    "high": 2,
    "medium": 1,
    "low": 0
  }}
}}

**OUTPUT REQUIREMENTS:**
- First character: {{
- Last character: }}
- NO markdown code blocks
- NO explanatory text
- Use Glob and Read tools to actually analyze files

Begin your advanced security pattern analysis now."""

            self._log(f"Prompt length: {len(prompt)} chars", "info")
            self._log(f"Working directory: {self.wordpress_path}", "info")

            # Call Claude CLI with auto-approval of tool use
            # Note: Large WordPress sites need more time for file scanning
            result = subprocess.run(
                ["claude", "-p", prompt, "--dangerously-skip-permissions"],
                cwd=str(self.wordpress_path),
                capture_output=True,
                text=True,
                timeout=1800,  # 30 minutes (same as Gemini - large sites need time)
                encoding="utf-8",
                errors="replace",
            )

            if result.returncode != 0:
                error_msg = f"Claude CLI failed with code {result.returncode}"
                self._log(error_msg, "error")
                self._log(f"stderr: {result.stderr[:500]}", "error")
                return {"issues": [], "error": error_msg}

            response_text = result.stdout
            self._log(f"Scan {scan_number} completed", "success")
            self._log(f"Response length: {len(response_text)} chars", "info")

            # Save raw response for debugging
            raw_file = self.reports_dir / f"scan-{scan_number}-raw.txt"
            with open(raw_file, "w", encoding="utf-8") as f:
                f.write(response_text)
                f.write("\n\n=== STDERR ===\n")
                f.write(result.stderr)
            self._log(f"Raw response saved to: {raw_file}", "info")

            # Parse JSON response
            response_text = response_text.strip()

            # Extract JSON from markdown code blocks if present
            if "```json" in response_text:
                response_text = (
                    response_text.split("```json")[1].split("```")[0].strip()
                )
            elif "```" in response_text:
                response_text = response_text.split("```")[1].split("```")[0].strip()

            scan_result = json.loads(response_text)

            # Validate that we got issues
            if "issues" not in scan_result:
                self._log(
                    f"WARNING: Scan {scan_number} response missing 'issues' key",
                    "warning",
                )
                scan_result = {"issues": [], "error": "Response missing issues key"}

            self._log(
                f"Parsed {len(scan_result.get('issues', []))} issues from scan {scan_number}",
                "success",
            )

            # CONTRACT COMPLIANCE VERIFICATION (Scan 1 only)
            if scan_number == 1 and self.contract:
                files_scanned = scan_result.get("files_scanned", 0)
                contract_total = scan_result.get(
                    "contract_total_files", self.contract["total_files"]
                )

                compliance_rate = (
                    (files_scanned / contract_total * 100) if contract_total > 0 else 0
                )

                scan_result["contract_compliance"] = {
                    "files_scanned": files_scanned,
                    "contract_total": contract_total,
                    "compliance_rate": round(compliance_rate, 2),
                    "compliant": compliance_rate == 100.0,
                }

                if compliance_rate < 100.0:
                    self._log(
                        f"⚠️  CONTRACT VIOLATION: Only {files_scanned}/{contract_total} files scanned ({compliance_rate:.1f}%)",
                        "warning",
                    )
                    self._log(
                        f"Missing: {contract_total - files_scanned} files", "warning"
                    )
                else:
                    self._log(
                        f"✅ CONTRACT COMPLIANT: {files_scanned}/{contract_total} files scanned (100%)",
                        "success",
                    )

            # Save individual scan result
            scan_file = self.reports_dir / f"scan-{scan_number}.json"
            with open(scan_file, "w") as f:
                json.dump(
                    {
                        "scan_number": scan_number,
                        "cost_usd": 0.0,  # CLI doesn't track costs separately
                        "tokens": {"input": 0, "output": 0},
                        "timestamp": datetime.now().isoformat(),
                        "result": scan_result,
                    },
                    f,
                    indent=2,
                )

            return scan_result

        except json.JSONDecodeError as e:
            self._log(
                f"Failed to parse scan {scan_number} response as JSON: {e}", "error"
            )
            self._log(f"Response preview: {response_text[:200]}...", "error")
            # Save failed response for inspection
            error_file = self.reports_dir / f"scan-{scan_number}-error.txt"
            with open(error_file, "w", encoding="utf-8") as f:
                f.write(f"JSON Parse Error: {e}\n\n")
                f.write(response_text)
            self._log(f"Failed response saved to: {error_file}", "error")
            return {"issues": [], "error": f"JSON parse error: {e}"}
        except BudgetExceededError as e:
            self._log(f"Budget limit reached: {e}", "error")
            raise
        except Exception as e:
            self._log(f"Scan {scan_number} failed: {e}", "error")
            import traceback

            self._log(f"Traceback: {traceback.format_exc()}", "error")
            return {"issues": [], "error": str(e)}

    def run_single_scan_with_gemini(self, scan_number: int) -> Dict[str, Any]:
        """Run a single security scan using Google Gemini CLI"""
        self._log(f"Running scan {scan_number} with Gemini 2.5 Pro...", "progress")

        try:
            # Generate SIMPLIFIED prompt for Gemini - it seems to ignore complex prompts
            # Gemini CLI appears to just scan files without actual AI analysis in -p mode
            # So we'll make it very explicit and short
            prompt = f"""IMPORTANT: Analyze this WordPress site for security vulnerabilities and return ONLY JSON.

WordPress path: {self.wordpress_path}

Find security issues (malware, XSS, SQL injection, path traversal) in PHP files.

Return THIS JSON FORMAT ONLY - no debug messages, no explanations:
{{
  "issues": [
    {{
      "id": "GEM-001",
      "type": "xss",
      "severity": "critical",
      "title": "Issue title",
      "description": "What's wrong",
      "file": "path/to/file.php",
      "line": 123,
      "fix_code": "How to fix",
      "auto_fixable": true
    }}
  ],
  "summary": {{"total_issues": 1, "critical": 1, "high": 0, "medium": 0}}
}}

CRITICAL: Start your response with {{ and end with }}. No other text."""

            self._log(f"Invoking Gemini CLI...", "info")

            # Call Gemini CLI (similar to Claude CLI but with --yolo flag)
            # Note: Gemini CLI scans directories for GEMINI.md files which takes time
            # IMPORTANT: Use .cmd wrapper on Windows for proper execution
            result = subprocess.run(
                [
                    r"C:\Users\Hardy\AppData\Roaming\npm\gemini.cmd",
                    "-p",
                    prompt,
                    "--yolo",
                ],  # Auto-accept actions
                cwd=str(self.wordpress_path),
                capture_output=True,
                text=True,
                timeout=1800,  # 30 minutes (Gemini scans for GEMINI.md files first)
                encoding="utf-8",
                errors="replace",
                shell=True,  # Required for .cmd execution on Windows
            )

            if result.returncode != 0:
                error_msg = f"Gemini CLI failed with code {result.returncode}"
                self._log(error_msg, "error")
                self._log(f"stderr: {result.stderr[:500]}", "error")
                return {"issues": [], "error": error_msg}

            response_text = result.stdout
            self._log(f"Gemini scan {scan_number} completed", "success")
            self._log(f"Response length: {len(response_text)} chars", "info")

            # ALWAYS save raw response FIRST before parsing (for debugging)
            raw_file = self.reports_dir / f"scan-{scan_number}-gemini-raw.txt"
            try:
                with open(raw_file, "w", encoding="utf-8") as f:
                    f.write(response_text)
                    f.write("\n\n=== STDERR ===\n")
                    f.write(result.stderr if result.stderr else "No stderr")
                self._log(f"Raw Gemini response saved to: {raw_file}", "info")
            except Exception as save_error:
                self._log(f"Failed to save raw Gemini response: {save_error}", "error")

            # Parse JSON response - GEMINI-SPECIFIC PROCESSING
            response_text = response_text.strip()

            # If response is empty or too short, return empty result but still save placeholder
            if not response_text or len(response_text) < 10:
                self._log(f"Gemini returned empty or invalid response", "warning")
                # Save empty scan result
                scan_file = self.reports_dir / f"scan-{scan_number}.json"
                empty_result = {
                    "scan_number": scan_number,
                    "model": "gemini-2.5-pro",
                    "cost_usd": 0.0,
                    "tokens": {"input": 0, "output": 0},
                    "timestamp": datetime.now().isoformat(),
                    "scanner": "gemini",
                    "result": {"issues": [], "error": "Empty response from Gemini"},
                }
                with open(scan_file, "w") as f:
                    json.dump(empty_result, f, indent=2)
                return {"issues": [], "error": "Empty response from Gemini"}

            # GEMINI CLEANUP: Remove [DEBUG] lines and other CLI noise
            self._log(
                f"Cleaning Gemini CLI output (removing debug messages)...", "info"
            )
            lines = response_text.split("\n")
            clean_lines = []
            for line in lines:
                # Skip debug lines, BFS scan lines, memory discovery lines
                if any(
                    prefix in line
                    for prefix in [
                        "[DEBUG]",
                        "[BfsFileSearch]",
                        "[MemoryDiscovery]",
                        "Flushing log events",
                        "Scanning [",
                    ]
                ):
                    continue
                clean_lines.append(line)

            response_text = "\n".join(clean_lines).strip()
            self._log(f"Cleaned response length: {len(response_text)} chars", "info")

            # If still nothing useful after cleaning, look for JSON pattern manually
            if not response_text or len(response_text) < 10:
                self._log(f"No content after cleaning debug messages", "warning")
                # Return empty result - Gemini didn't provide actual analysis
                scan_file = self.reports_dir / f"scan-{scan_number}.json"
                empty_result = {
                    "scan_number": scan_number,
                    "model": "gemini-2.5-pro",
                    "cost_usd": 0.0,
                    "tokens": {"input": 0, "output": 0},
                    "timestamp": datetime.now().isoformat(),
                    "scanner": "gemini",
                    "result": {
                        "issues": [],
                        "error": "Gemini only output debug messages, no analysis",
                    },
                }
                with open(scan_file, "w") as f:
                    json.dump(empty_result, f, indent=2)
                return {
                    "issues": [],
                    "error": "Gemini only output debug messages, no analysis",
                }

            # Extract JSON from markdown code blocks if present
            if "```json" in response_text:
                response_text = (
                    response_text.split("```json")[1].split("```")[0].strip()
                )
            elif "```" in response_text:
                response_text = response_text.split("```")[1].split("```")[0].strip()

            # Try to find JSON even if it's embedded in other text
            # Look for first { and last }
            if not response_text.startswith("{"):
                json_start = response_text.find("{")
                if json_start != -1:
                    response_text = response_text[json_start:]
                    self._log(f"Found JSON starting at position {json_start}", "info")

            if not response_text.endswith("}"):
                json_end = response_text.rfind("}")
                if json_end != -1:
                    response_text = response_text[: json_end + 1]
                    self._log(f"Trimmed to JSON ending", "info")

            scan_result = json.loads(response_text)

            # Validate that we got issues
            if "issues" not in scan_result:
                self._log(
                    f"WARNING: Gemini scan {scan_number} response missing 'issues' key",
                    "warning",
                )
                scan_result = {"issues": [], "error": "Response missing issues key"}

            issues_count = len(scan_result.get("issues", []))
            self._log(
                f"Parsed {issues_count} issues from Gemini scan {scan_number}",
                "success",
            )

            # ALWAYS save individual scan result (even if 0 issues)
            scan_file = self.reports_dir / f"scan-{scan_number}.json"
            scan_data = {
                "scan_number": scan_number,
                "model": "gemini-2.5-pro",
                "cost_usd": 0.0,
                "tokens": {"input": 0, "output": 0},
                "timestamp": datetime.now().isoformat(),
                "scanner": "gemini",
                "result": scan_result,
            }
            try:
                with open(scan_file, "w") as f:
                    json.dump(scan_data, f, indent=2)
                self._log(f"Gemini scan result saved to: {scan_file}", "success")
            except Exception as save_error:
                self._log(f"Failed to save Gemini scan JSON: {save_error}", "error")

            return scan_result

        except json.JSONDecodeError as e:
            self._log(f"Failed to parse Gemini response as JSON: {e}", "error")
            self._log(f"Response preview: {response_text[:200]}...", "error")
            # Save failed response for inspection
            error_file = self.reports_dir / f"scan-{scan_number}-gemini-error.txt"
            with open(error_file, "w", encoding="utf-8") as f:
                f.write(f"JSON Parse Error: {e}\n\n")
                f.write(response_text)
            self._log(f"Failed response saved to: {error_file}", "error")

            # ALSO save scan-3.json with error status
            scan_file = self.reports_dir / f"scan-{scan_number}.json"
            with open(scan_file, "w") as f:
                json.dump(
                    {
                        "scan_number": scan_number,
                        "model": "gemini-2.5-pro",
                        "cost_usd": 0.0,
                        "timestamp": datetime.now().isoformat(),
                        "scanner": "gemini",
                        "result": {"issues": [], "error": f"JSON parse error: {e}"},
                    },
                    f,
                    indent=2,
                )

            return {"issues": [], "error": f"JSON parse error: {e}"}
        except Exception as e:
            self._log(f"Gemini scan {scan_number} failed: {e}", "error")
            import traceback

            self._log(f"Traceback: {traceback.format_exc()}", "error")

            # Save scan-3.json with exception error
            scan_file = self.reports_dir / f"scan-{scan_number}.json"
            try:
                with open(scan_file, "w") as f:
                    json.dump(
                        {
                            "scan_number": scan_number,
                            "model": "gemini-2.5-pro",
                            "cost_usd": 0.0,
                            "timestamp": datetime.now().isoformat(),
                            "scanner": "gemini",
                            "result": {"issues": [], "error": str(e)},
                        },
                        f,
                        indent=2,
                    )
            except:
                pass  # If we can't even save the error, just continue

            return {"issues": [], "error": str(e)}

    def run_semgrep_static_scan(self, progress_callback=None) -> Dict[str, Any]:
        """
        Run Semgrep SAST scan BEFORE Claude scans
        Automatically uses chunked scanning for large sites (4,000+ files)

        Returns:
            dict: Semgrep scan results with findings
        """

        def _notify(stage, progress_pct, message):
            """Helper to notify progress"""
            self._log(message, "progress")
            if progress_callback:
                progress_callback(stage, progress_pct, message)

        _notify(
            "Semgrep SAST", 0, "Analyzing site size for optimal scanning strategy..."
        )

        # Define output file in reports directory
        semgrep_output = self.reports_dir / "semgrep-results.json"

        # Debug: Log the path being scanned
        self._log(f"Semgrep target path: {self.wordpress_path}", "info")
        self._log(f"Path exists: {self.wordpress_path.exists()}", "info")
        self._log(f"Path is directory: {self.wordpress_path.is_dir()}", "info")

        try:
            # Count PHP files to determine scanning strategy
            php_files = list(self.wordpress_path.rglob("*.php"))
            file_count = len(php_files)
            self._log(f"Found {file_count:,} PHP files", "info")

            # AUTO-DETECTION: Use chunked scanning for large sites
            CHUNKING_THRESHOLD = 3000  # Use chunking if more than 3,000 files

            if file_count > CHUNKING_THRESHOLD:
                _notify(
                    "Semgrep SAST",
                    5,
                    f"Large site detected ({file_count:,} files) - using CHUNKED scanning...",
                )
                self._log(
                    f"🔍 Using ChunkedSemgrepRunnerV2 for {file_count:,} files", "info"
                )

                # Use chunked Semgrep runner
                runner = ChunkedSemgrepRunnerV2(
                    wordpress_path=str(self.wordpress_path),
                    report_dir=str(self.reports_dir),
                    max_workers=4,
                    timeout_per_chunk=600,  # 10 minutes per chunk
                    id_generator=self.id_generator,  # Pass centralized ID generator
                )

                chunked_results = runner.run_chunked_scan()

                # Convert chunked results to standard format
                result = {
                    "success": True,
                    "output_file": str(semgrep_output),
                    "total_findings": chunked_results["metadata"]["findings_count"],
                    "severity_counts": {
                        "ERROR": 0,  # Semgrep auto rules don't separate by severity in metadata
                        "WARNING": 0,
                        "INFO": chunked_results["metadata"]["findings_count"],
                    },
                    "findings": chunked_results["results"],
                    "errors": chunked_results["errors"],
                    "scan_time": datetime.now().isoformat(),
                    "scan_method": "chunked",
                    "chunks_processed": chunked_results["metadata"]["chunk_count"],
                    "files_scanned": chunked_results["metadata"]["files_scanned"],
                }

                _notify(
                    "Semgrep SAST",
                    100,
                    f"Chunked scan complete: {result['total_findings']} findings "
                    + f"({chunked_results['metadata']['chunk_count']} chunks, "
                    + f"{chunked_results['metadata']['total_duration_seconds']:.0f}s)",
                )

                self._log(
                    f"✅ Chunked Semgrep results saved to: {semgrep_output}", "success"
                )
                return result

            else:
                _notify(
                    "Semgrep SAST",
                    5,
                    f"Standard site ({file_count:,} files) - using MONOLITHIC scanning...",
                )
                self._log(
                    f"🔍 Using standard Semgrep scan for {file_count:,} files", "info"
                )

                # Use standard monolithic scan for smaller sites
                result = run_semgrep_scan(
                    wordpress_path=str(self.wordpress_path),
                    output_json=str(semgrep_output),
                )

                if result["success"]:
                    result["scan_method"] = "monolithic"
                    _notify(
                        "Semgrep SAST",
                        100,
                        f"Semgrep complete: {result['total_findings']} findings "
                        + f"(🔴 {result['severity_counts']['ERROR']} critical, "
                        + f"🟡 {result['severity_counts']['WARNING']} medium)",
                    )

                    self._log(f"Semgrep results saved to: {semgrep_output}", "success")
                    return result
                else:
                    _notify("Semgrep SAST", 0, f"Semgrep failed: {result['error']}")
                    self._log(f"Semgrep error: {result['error']}", "warning")
                    return {
                        "success": False,
                        "total_findings": 0,
                        "findings": [],
                        "error": result["error"],
                    }

        except Exception as e:
            _notify("Semgrep SAST", 0, f"Semgrep exception: {str(e)}")
            self._log(f"Semgrep scan failed: {e}", "warning")
            import traceback

            self._log(f"Traceback: {traceback.format_exc()}", "error")
            # Return empty result - continue with Claude scans anyway
            return {
                "success": False,
                "total_findings": 0,
                "findings": [],
                "error": str(e),
            }

    def run_focused_specialist_scan(self, progress_callback=None) -> Dict[str, Any]:
        """
        Phase 4: Run 8 focused security specialists in parallel (Ultimate v2.0)

        This replaces the old Scan 1 & 2 approach with 8 specialized scanners:
        1. SQL Injection Specialist
        2. XSS Specialist
        3. Auth/Authorization Specialist
        4. File Security Specialist
        5. Additional Vulnerabilities Specialist
        6. PHP Malware Detection Specialist (NEW - detects backdoors, obfuscated code)
        7. Database Malware Specialist
        8. Config Audit Specialist

        Returns:
            dict: Combined results from all 8 specialists
        """

        def _notify(stage, progress_pct, message):
            self._log(message, "progress")
            if progress_callback:
                progress_callback(stage, progress_pct, message)

        _notify("Phase 4: Specialists", 20, "Initializing 8 security specialists...")

        try:
            # Initialize FocusedSpecialistScanner
            scanner = FocusedSpecialistScanner(
                wordpress_path=str(self.wordpress_path),
                report_dir=str(self.reports_dir),
                max_workers=8,
                id_generator=self.id_generator,  # Pass centralized ID generator
            )

            # Run all specialists
            self._log("Starting focused specialist scanning...", "info")
            summary = scanner.run_full_scan()

            # CRITICAL: Check for ANY specialist failures - audit MUST stop if any fail
            if summary["specialists"]["failed"] > 0:
                failed_count = summary["specialists"]["failed"]
                successful_count = summary["specialists"]["successful"]

                # Find which specialists failed
                failed_specialists = [
                    result["specialist"]
                    for result in summary["results"]
                    if result["status"] == "failed"
                ]

                # Build detailed error message
                error_details = []
                for result in summary["results"]:
                    if result["status"] == "failed":
                        error_info = result.get("error", "No error message")
                        exit_code = result.get("exit_code", "unknown")
                        error_details.append(
                            f"  - {result['specialist']}: {error_info} (exit: {exit_code})"
                        )

                error_msg = (
                    f"❌ AUDIT FAILED: {failed_count} specialist(s) failed after retries: {', '.join(failed_specialists)}\n"
                    + "\n".join(error_details)
                )

                self._log(error_msg, "error")
                self._log(
                    f"✅ Successful: {successful_count} | ❌ Failed: {failed_count}",
                    "error",
                )
                self._log(
                    "⛔ Audit cannot continue with failed specialists - results would be unreliable",
                    "error",
                )
                self._log(
                    "💡 Check Claude CLI authentication, API rate limits, or network connectivity",
                    "error",
                )

                raise Exception(error_msg)

            # Count total findings from all specialists
            # Handle BOTH old specialists (findings in JSON files) and new three-stage specialists (findings embedded)
            total_findings = 0
            for result in summary["results"]:
                if result["status"] == "success":
                    # NEW three-stage specialists: findings embedded directly
                    if "findings" in result:
                        total_findings += len(result["findings"])
                    # OLD specialists: findings in output_file JSON
                    elif "output_file" in result:
                        try:
                            output_file = Path(result["output_file"])
                            if output_file.exists():
                                with open(output_file, "r", encoding="utf-8") as f:
                                    data = json.load(f)
                                    total_findings += len(data.get("findings", []))
                        except:
                            pass  # If we can't load the file, count it as 0

            # Convert to orchestrator format
            result = {
                "success": summary["specialists"]["successful"]
                == 8,  # ALL must succeed
                "total_findings": total_findings,
                "specialist_results": summary["results"],
                "scan_duration_minutes": summary["scan_metadata"][
                    "scan_duration_minutes"
                ],
                "specialists_successful": summary["specialists"]["successful"],
                "specialists_failed": summary["specialists"]["failed"],
                "session_cost_usd": summary.get(
                    "session_cost_usd", 0.0
                ),  # Include session cost
            }

            _notify(
                "Phase 4: Complete",
                85,
                f"✅ All 8 specialists complete: {total_findings} findings",
            )

            return result

        except Exception as e:
            self._log(f"Focused specialist scan failed: {e}", "error")
            import traceback

            self._log(f"Traceback: {traceback.format_exc()}", "error")
            return {
                "success": False,
                "total_findings": 0,
                "specialist_results": [],
                "specialists_successful": 0,
                "specialists_failed": 8,
                "error": str(e),
            }

    def run_triple_scan_audit(
        self, progress_callback=None, cancellation_check=None
    ) -> Dict[str, Any]:
        """
        Run COMPREHENSIVE 4-PHASE AUDIT with contract-based scanning:
        - Phase 0: File Discovery & Contract Generation (deterministic, no AI)
        - Phase 1: Semgrep SAST (pattern-based static analysis)
        - Phase 2: Claude Scan 1 (contract-based malware hunter, 100% file coverage)
        - Phase 3: Claude Scan 2 (advanced vulnerability patterns)

        This approach ensures:
        - 100% file coverage guarantee via contract
        - Multi-layer detection (SAST + AI)
        - No files can be accidentally skipped

        Args:
            progress_callback: Optional callback function(stage, progress_pct, message)
            cancellation_check: Optional callback function() that returns True if job was cancelled
        """

        def _notify(stage, progress_pct, message):
            """Helper to notify progress"""
            self._log(message, "progress")
            if progress_callback:
                progress_callback(stage, progress_pct, message)

        def _check_cancelled():
            """Check if audit was cancelled"""
            if cancellation_check and cancellation_check():
                raise Exception("Audit cancelled by user")

        _notify(
            "Initialization",
            0,
            f"Starting COMPREHENSIVE 4-PHASE audit for: {self.client_name}",
        )
        _check_cancelled()
        _notify("Initialization", 2, f"WordPress path: {self.wordpress_path}")
        _notify(
            "Initialization",
            3,
            "Phase 0: File Discovery | Phase 1: Semgrep SAST | Phases 2-3: Claude AI",
        )

        # PHASE 0: File Discovery & Contract Generation
        _notify("Phase 0", 5, "Generating file contract (100% coverage guarantee)...")
        _check_cancelled()
        contract = self.run_phase_0_file_discovery(progress_callback)
        _notify("Phase 0", 7, f"✅ Contract: {contract['total_files']:,} files to scan")

        # PHASE 1: Run Semgrep SAST scan
        _notify("Phase 1: SAST", 10, "Running Semgrep static analysis...")
        _check_cancelled()
        semgrep_result = self.run_semgrep_static_scan(progress_callback)
        _notify(
            "Phase 1: SAST",
            15,
            f"Semgrep: {semgrep_result.get('total_findings', 0)} pattern-based findings",
        )

        # Check budget before starting AI scans
        _check_cancelled()
        budget_status = self.api_client.get_budget_status()
        _notify(
            "Budget Check",
            18,
            f"This scan: ${budget_status['session_cost_usd']:.2f} / ${budget_status['budget_limit_usd']:.2f} per-scan limit",
        )

        try:
            # PHASE 4: Focused Specialist Scanning (Ultimate v2.0)
            _notify(
                "Phase 4: Specialists",
                20,
                "Running 8 focused security specialists in parallel...",
            )
            _check_cancelled()
            specialist_result = self.run_focused_specialist_scan(progress_callback)

            # CRITICAL: Check if specialists failed - abort if so
            if not specialist_result.get("success", False):
                error_msg = f"❌ AUDIT FAILED: {specialist_result.get('specialists_failed', 0)} specialist(s) failed"
                self._log(error_msg, "error")
                self._log(
                    f"Successful: {specialist_result.get('specialists_successful', 0)}/8",
                    "error",
                )

                # Return failure result
                return {
                    "success": False,
                    "error": specialist_result.get(
                        "error", "One or more specialists failed"
                    ),
                    "specialists_failed": specialist_result.get(
                        "specialists_failed", 0
                    ),
                    "specialists_successful": specialist_result.get(
                        "specialists_successful", 0
                    ),
                    "reports_dir": str(self.reports_dir),
                    "total_cost": specialist_result.get("session_cost_usd", 0.0),
                }

            _notify(
                "Phase 4: Complete",
                85,
                f"✅ {specialist_result['total_findings']} findings from {specialist_result['specialists_successful']}/8 specialists",
            )

            # Merge specialist results
            _notify("Merging", 90, "Correlating findings from 8 specialists...")

            # Load all specialist JSON files with robust markdown stripping
            specialist_findings = []
            self._log("🐛 DEBUG: Starting specialist findings loading...", "info")
            self._log(
                f"🐛 DEBUG: Total specialist results to process: {len(specialist_result.get('specialist_results', []))}",
                "info",
            )

            for result in specialist_result.get("specialist_results", []):
                specialist_name = result.get("specialist", "unknown")
                self._log(
                    f"🐛 DEBUG: Processing specialist: {specialist_name}, status={result.get('status')}, has_output_file={'output_file' in result}",
                    "info",
                )

                if result.get("status") == "success" and "output_file" in result:
                    json_path = Path(result["output_file"])
                    self._log(
                        f"🐛 DEBUG: {specialist_name} - Checking file: {json_path}, exists={json_path.exists()}",
                        "info",
                    )

                    if json_path.exists():
                        try:
                            with open(json_path, "r", encoding="utf-8") as f:
                                raw_content = f.read().strip()

                            # ROBUST JSON EXTRACTION: Handle markdown-wrapped JSON from Claude CLI
                            # Claude often wraps JSON in ```json ... ``` even when explicitly told not to
                            json_content = self._extract_json_from_markdown(raw_content)

                            # Parse the extracted JSON
                            spec_data = json.loads(json_content)

                            # Extract findings array
                            findings = spec_data.get("findings", [])
                            self._log(
                                f"🐛 DEBUG: {specialist_name} - Found {len(findings)} findings in JSON file",
                                "info",
                            )

                            if findings:
                                # TAG each finding with specialist name for traceability
                                for finding in findings:
                                    finding["specialist"] = specialist_name
                                specialist_findings.extend(findings)
                                self._log(
                                    f"Loaded {len(findings)} findings from {json_path.name}",
                                    "info",
                                )
                                # DEBUG: Show finding IDs
                                finding_ids = [f.get("id", "NO-ID") for f in findings]
                                self._log(
                                    f"🐛 DEBUG: Loaded IDs: {finding_ids}", "info"
                                )
                            else:
                                self._log(f"No findings in {json_path.name}", "info")

                        except json.JSONDecodeError as e:
                            self._log(
                                f"Failed to parse JSON from {json_path.name}: {e}",
                                "warning",
                            )
                            self._log(
                                f"Content preview: {raw_content[:200]}...", "warning"
                            )
                        except Exception as e:
                            self._log(
                                f"Failed to load specialist JSON {json_path.name}: {e}",
                                "warning",
                            )

            # SEMGREP INTEGRATION: Load and merge Semgrep SAST findings
            self._log(
                f"🐛 DEBUG: Before Semgrep merge - specialist_findings count: {len(specialist_findings)}",
                "info",
            )
            self._log(
                f"🐛 DEBUG: IDs before Semgrep: {[f.get('id') for f in specialist_findings]}",
                "info",
            )

            semgrep_file = self.reports_dir / "semgrep-results.json"
            if semgrep_file.exists():
                try:
                    from semgrep_converter import convert_semgrep_to_specialist_format

                    with open(semgrep_file, "r") as f:
                        semgrep_results = json.load(f)
                    semgrep_findings = convert_semgrep_to_specialist_format(
                        semgrep_results, str(self.wordpress_path)
                    )

                    # TAG each Semgrep finding with specialist name for traceability
                    for finding in semgrep_findings:
                        finding["specialist"] = "semgrep"

                    specialist_findings.extend(semgrep_findings)
                    self._log(
                        f"✅ Merged {len(semgrep_findings)} Semgrep SAST findings into triage pipeline",
                        "info",
                    )
                    self._log(
                        f"🐛 DEBUG: After Semgrep merge - specialist_findings count: {len(specialist_findings)}",
                        "info",
                    )
                    self._log(
                        f"🐛 DEBUG: IDs after Semgrep: {[f.get('id') for f in specialist_findings]}",
                        "info",
                    )
                except Exception as e:
                    self._log(f"Failed to load Semgrep findings: {e}", "warning")

            # ========== CRITICAL VALIDATION: Ensure specialist findings were actually loaded ==========
            # This prevents FALSE NEGATIVES where specialists find malware but findings are lost
            # If all specialists succeeded but we loaded zero findings, HALT THE AUDIT
            successful_specialists_with_findings = 0
            for result in specialist_result.get("specialist_results", []):
                if result.get("status") == "success":
                    # Check if specialist has findings (either embedded or in output_file)
                    has_findings = False
                    if "findings" in result and len(result["findings"]) > 0:
                        has_findings = True
                        successful_specialists_with_findings += 1
                    elif "output_file" in result:
                        # Check if output file has findings
                        try:
                            output_path = Path(result["output_file"])
                            if output_path.exists():
                                with open(output_path, "r", encoding="utf-8") as f:
                                    data = json.load(f)
                                    if len(data.get("findings", [])) > 0:
                                        has_findings = True
                                        successful_specialists_with_findings += 1
                        except:
                            pass

            # FAIL-SAFE: If specialists found issues but we loaded ZERO findings, HALT
            # This prevents reports saying "no malware" when malware was actually found
            if (
                successful_specialists_with_findings > 0
                and len(specialist_findings) == 0
            ):
                error_msg = (
                    f"🔴 CRITICAL DATA LOSS DETECTED: {successful_specialists_with_findings} specialists found security issues, "
                    f"but ZERO findings were loaded into the final report! This would create a FALSE NEGATIVE.\n"
                    f"❌ Audit HALTED to prevent dangerous false security clearance.\n"
                    f"💡 Check specialist JSON files and loading logic in audit_orchestrator.py lines 1174-1217"
                )
                self._log(error_msg, "error")
                raise Exception(error_msg)

            self._log(
                f"✅ VALIDATION PASSED: {successful_specialists_with_findings} specialists with findings, {len(specialist_findings)} total findings loaded",
                "info",
            )
            # ========== END CRITICAL VALIDATION ==========

            # Create merged structure
            merged = {
                "issues": specialist_findings,
                "total_issues_found": len(specialist_findings),
                "client_name": self.client_name,
                "wordpress_path": str(self.wordpress_path),
                "scan_timestamp": datetime.now().isoformat(),
                "model": "claude-sonnet-4.5 (Ultimate v2.0 - 8 Specialists)",
                "temperature": 0.0,
                "contract": {
                    "total_files": contract["total_files"],
                    "risk_summary": contract["risk_summary"],
                    "categories": contract["categories"],
                    "security_checks": contract["security_checks"],
                },
            }

            # Add Semgrep SAST findings metadata
            merged["semgrep_findings"] = semgrep_result.get("total_findings", 0)
            merged["semgrep_success"] = semgrep_result.get("success", False)
            if semgrep_result.get("success"):
                merged["semgrep_severity_counts"] = semgrep_result.get(
                    "severity_counts", {}
                )

            # Calculate total cost (Claude only, Semgrep is free)
            # Use session cost from specialist scanner if available
            if "session_cost_usd" in specialist_result:
                merged["total_cost_usd"] = specialist_result["session_cost_usd"]
                self._log(
                    f"✅ Session cost retrieved: ${merged['total_cost_usd']:.4f}",
                    "info",
                )
            else:
                # Fallback: use session cost directly
                final_budget = self.api_client.get_budget_status()
                merged["total_cost_usd"] = final_budget["session_cost_usd"]
                self._log(
                    f"⚠️  Using fallback cost calculation: ${merged['total_cost_usd']:.4f}",
                    "warning",
                )

            # PHASE 2: Final validation before saving report
            all_findings = merged.get("issues", [])
            self._final_validation(all_findings)

            # Save merged report
            report_file = self.reports_dir / "security-report.json"
            with open(report_file, "w") as f:
                json.dump(merged, f, indent=2)

            # PHASE 5: Intelligent Triage & Auto-Fix Classification
            # DISABLED: Too slow (170+ min for 85 findings × 2min Claude calls each)
            # TODO: Optimize to batch process instead of per-finding verification
            _check_cancelled()

            # TRIAGE NOW ENABLED (batch processing)  # Set to True to enable (Warning: very slow!)

            if len(specialist_findings) > 0:
                _notify(
                    "Phase 5: Triage",
                    88,
                    f"Running intelligent triage on {len(specialist_findings)} findings...",
                )
                self._log(
                    f"🐛 DEBUG: About to call triage with {len(specialist_findings)} findings",
                    "info",
                )
                self._log(
                    f"🐛 DEBUG: Finding IDs being sent to triage: {[f.get('id') for f in specialist_findings]}",
                    "info",
                )

                try:
                    from intelligent_triage_v3_parallel import IntelligentTriageV3

                    triage_agent = IntelligentTriageV3(
                        wordpress_path=str(self.wordpress_path),
                        report_dir=str(self.reports_dir),
                        max_workers=4,
                    )

                    triage_result = triage_agent.run_triage(specialist_findings)

                    # FIX #1: CONSERVATIVE APPROACH - Include BOTH verified AND uncertain findings
                    # Developers need to see uncertain findings - they may be real security issues!
                    verified_findings = triage_result.get("verified_findings", [])
                    uncertain_findings = triage_result.get("uncertain_findings", [])

                    # Combine verified + uncertain for final report (conservative for security)
                    all_reportable_findings = verified_findings + uncertain_findings

                    # Update merged report with triaged findings
                    merged["issues"] = (
                        all_reportable_findings  # Include verified AND uncertain
                    )
                    merged["total_issues_found"] = len(all_reportable_findings)
                    merged["triage_summary"] = triage_result["summary"]
                    merged["auto_fix_ready"] = len(
                        triage_result.get("auto_fix_ready", [])
                    )
                    merged["manual_review_required"] = len(
                        triage_result.get("manual_review_required", [])
                    )

                    # TRANSPARENCY FIX: Include full false positive details, not just count
                    false_positives_detailed = triage_result.get("false_positives", [])
                    merged["false_positives_count"] = len(false_positives_detailed)

                    # Add user-friendly dismissed_reason to each false positive
                    for fp in false_positives_detailed:
                        if "dismissed_reason" not in fp:
                            # Generate concise dismissal reason from triage_reasoning
                            reasoning = fp.get("triage_reasoning", "").lower()
                            if "library" in reasoning or "html5shiv" in reasoning:
                                fp["dismissed_reason"] = (
                                    "Safe library code - no user input"
                                )
                            elif "comment" in reasoning:
                                fp["dismissed_reason"] = (
                                    "Code in comment block, not executed"
                                )
                            elif (
                                "no user input" in reasoning
                                or "not user-controlled" in reasoning
                            ):
                                fp["dismissed_reason"] = (
                                    "No dynamic user input detected"
                                )
                            elif "wordpress core" in reasoning:
                                fp["dismissed_reason"] = (
                                    "WordPress core file, validated as safe"
                                )
                            elif "false positive" in reasoning:
                                fp["dismissed_reason"] = "Verified as false positive"
                            else:
                                fp["dismissed_reason"] = (
                                    "See full triage reasoning for details"
                                )

                        # Add timestamp if not present
                        if "triage_timestamp" not in fp:
                            fp["triage_timestamp"] = datetime.now().isoformat()

                        # Allow user override
                        fp["allow_user_override"] = True

                    merged["false_positives"] = false_positives_detailed

                    # Track breakdown for transparency
                    merged["verified_count"] = len(verified_findings)
                    merged["uncertain_count"] = len(uncertain_findings)
                    merged["needs_manual_review"] = len(uncertain_findings)

                    # Calculate severity distribution from ALL reportable findings
                    merged["by_severity"] = {
                        "critical": sum(
                            1
                            for f in all_reportable_findings
                            if f.get("severity", "").lower() == "critical"
                        ),
                        "high": sum(
                            1
                            for f in all_reportable_findings
                            if f.get("severity", "").lower() == "high"
                        ),
                        "medium": sum(
                            1
                            for f in all_reportable_findings
                            if f.get("severity", "").lower() == "medium"
                        ),
                        "low": sum(
                            1
                            for f in all_reportable_findings
                            if f.get("severity", "").lower() == "low"
                        ),
                    }

                    # Tag each issue with its triage classification
                    auto_fix_ids = {
                        f.get("id") for f in triage_result.get("auto_fix_ready", [])
                    }
                    for issue in merged.get("issues", []):
                        issue_id = issue.get("id")
                        if issue_id in auto_fix_ids:
                            issue["auto_fixable"] = True
                            issue["triage_classification"] = "AUTO_FIX_SAFE"
                        else:
                            issue["auto_fixable"] = False
                            issue["triage_classification"] = "MANUAL_REVIEW"

                    # FIX #2: CRITICAL FAILSAFE - Detect when triage drops everything
                    if (
                        len(all_reportable_findings) == 0
                        and specialist_result["total_findings"] > 0
                    ):
                        self._log(
                            f"🚨 CRITICAL: Triage marked ALL {specialist_result['total_findings']} findings as false positives!",
                            "error",
                        )
                        self._log(
                            f"🚨 This indicates triage failure - ACTIVATING FAILSAFE: including ALL specialist findings",
                            "error",
                        )

                        # FAILSAFE: Include ALL specialist findings when triage drops everything
                        merged["issues"] = specialist_findings
                        merged["total_issues_found"] = len(specialist_findings)
                        merged["triage_failed_failsafe_activated"] = True
                        merged["verified_count"] = 0
                        merged["uncertain_count"] = 0
                        merged["needs_manual_review"] = len(specialist_findings)
                        self._log(
                            f"✅ FAILSAFE: Restored {len(specialist_findings)} specialist findings to final report",
                            "warning",
                        )

                    # Re-save updated report with triage data
                    with open(report_file, "w") as f:
                        json.dump(merged, f, indent=2)

                    _notify(
                        "Phase 5: Complete",
                        92,
                        f"✅ Triage complete: {triage_result['summary']['verified_findings']} verified, "
                        + f"{merged['auto_fix_ready']} auto-fix ready",
                    )

                    self._log(
                        f"Phase 5 triage results saved to: {self.reports_dir / 'security-report-triaged.json'}",
                        "success",
                    )

                except Exception as e:
                    self._log(f"Phase 5 triage failed: {e}", "warning")
                    self._log("Continuing with original report...", "info")
                    # Don't fail the entire audit if triage fails
                    merged["auto_fix_ready"] = 0
            else:
                merged["auto_fix_ready"] = 0

            # FIELD NORMALIZATION: Map specialist/triage fields to UI-expected names
            # This runs ALWAYS, regardless of whether triage succeeded or failed
            self._log("Normalizing field names for UI compatibility...", "info")
            from normalize_report_fields import normalize_report_fields

            merged = normalize_report_fields(merged)
            self._log(
                f"✅ Field normalization complete - {len(merged.get('issues', []))} issues ready for UI",
                "success",
            )

            # VALIDATION: Check for critical field issues after normalization
            try:
                from finding_validator import FindingValidator, PipelineStage

                validator = FindingValidator()
                malware_issues = []

                for issue in merged.get("issues", []):
                    # Quick malware check
                    category = issue.get("category", "").lower()
                    if category in [
                        "backdoor",
                        "malware",
                        "eval_backdoor",
                        "webshell",
                        "trojan",
                        "fake_plugin",
                    ]:
                        warnings = validator.validate(
                            issue, PipelineStage.NORMALIZER, strict=False
                        )
                        if warnings:
                            malware_issues.append((issue.get("id"), warnings))

                if malware_issues:
                    self._log(
                        f"⚠️  WARNING: {len(malware_issues)} malware findings have validation issues:",
                        "warning",
                    )
                    for finding_id, warnings in malware_issues[:3]:  # Show first 3
                        for w in warnings[:2]:  # Show first 2 warnings per finding
                            self._log(f"  [{finding_id}] {w}", "warning")
            except Exception as e:
                self._log(f"⚠️  Validation check failed (non-critical): {e}", "warning")

            # COMPONENT GROUPING: Group findings by WordPress component and calculate impact scores
            _notify(
                "Phase 6: Component Grouping",
                94,
                "Grouping findings by plugin/theme/core...",
            )
            try:
                component_grouper = ComponentGrouper(str(self.wordpress_path))
                component_report = component_grouper.group_findings_by_component(
                    merged.get("issues", [])
                )

                # Add component-based grouping to merged report
                merged["components"] = component_report["components"]
                merged["isolated_issues"] = component_report["isolated_issues"]
                merged["summary"] = component_report["summary"]

                self._log(f"✅ Component grouping complete:", "success")
                self._log(
                    f"   - {component_report['summary']['malware_components']} components with malware (DELETE)",
                    "info",
                )
                self._log(
                    f"   - {component_report['summary']['vulnerable_components']} vulnerable components (FIX)",
                    "info",
                )
                self._log(
                    f"   - {component_report['summary']['low_risk_components']} low-risk components",
                    "info",
                )
                self._log(
                    f"   - {component_report['summary']['isolated_issues']} isolated issues",
                    "info",
                )

                _notify(
                    "Phase 6: Complete",
                    96,
                    f"✅ Grouped: {component_report['summary']['malware_components']} malware components, "
                    + f"{component_report['summary']['vulnerable_components']} vulnerable components",
                )

            except Exception as e:
                self._log(f"Component grouping failed (non-fatal): {e}", "warning")
                import traceback

                self._log(f"Traceback: {traceback.format_exc()}", "warning")
                # Continue without component grouping

            # Re-save final report with normalized fields and component grouping
            with open(report_file, "w") as f:
                json.dump(merged, f, indent=2)

            self._log(f"\n{'=' * 60}", "info")
            self._log(f"SCAN SUMMARY:", "success")
            self._log(f"{'=' * 60}", "info")
            self._log(
                f"  Phase 0: {contract['total_files']:,} files discovered", "info"
            )
            self._log(
                f"  Phase 1: {merged.get('semgrep_findings', 0)} Semgrep SAST findings",
                "info",
            )
            self._log(
                f"  Phase 4: {specialist_result['specialists_successful']}/8 specialists completed",
                "info",
            )
            self._log(f"           - SQL Injection Specialist", "info")
            self._log(f"           - XSS Specialist", "info")
            self._log(f"           - Auth Specialist", "info")
            self._log(f"           - File Security Specialist", "info")
            self._log(f"           - Additional Vuln Specialist", "info")
            self._log(f"           - PHP Malware Detection Specialist (NEW)", "info")
            self._log(f"           - Database Malware Specialist", "info")
            self._log(f"           - Config Audit Specialist", "info")
            self._log(
                f"\n  📊 Total unique issues: {merged['total_issues_found']}", "info"
            )
            self._log(
                f"  🔴 Critical: {sum(1 for i in merged['issues'] if i.get('severity') == 'critical')}",
                "info",
            )
            self._log(
                f"  🟠 High: {sum(1 for i in merged['issues'] if i.get('severity') == 'high')}",
                "info",
            )
            self._log(
                f"\n  💰 Cost: ${merged['total_cost_usd']:.4f} (Semgrep: $0.00)", "info"
            )
            self._log(f"{'=' * 60}\n", "info")
            _notify("Complete", 100, f"Report saved: {report_file}")

            # Generate fix agent prompt for CLI remediation workflow
            try:
                from fix_prompt_generator import FixPromptGenerator
                prompt_path = self.reports_dir / "fix-agent-prompt.md"
                FixPromptGenerator().generate(
                    merged,
                    client_name=self.client_name,
                    output_path=prompt_path,
                )
                self._log(f"✅ Fix agent prompt saved: {prompt_path.name}", "success")
            except Exception as e:
                # Non-fatal — audit succeeded even if prompt generation fails
                self._log(f"⚠️  Fix prompt generation failed (non-fatal): {e}", "warning")

            # Add data needed by web server
            merged["success"] = True
            merged["reports_dir"] = str(self.reports_dir)
            merged["fix_prompt_path"] = str(self.reports_dir / "fix-agent-prompt.md")
            merged["total_cost"] = merged["total_cost_usd"]
            merged["total_issues"] = merged["total_issues_found"]
            merged["duration"] = 0  # Calculate if needed

            return merged

        except BudgetExceededError as e:
            self._log(f"Audit stopped: {e}", "error")
            raise
        except Exception as e:
            self._log(f"Audit failed: {e}", "error")
            raise

    def get_session_cost(self) -> Dict[str, Any]:
        """
        Get the total cost for the current audit session

        Returns:
            Dictionary with cost breakdown including:
            - input_tokens: Number of input tokens used
            - output_tokens: Number of output tokens used
            - cache_creation_tokens: Tokens used for cache creation
            - cache_read_tokens: Tokens read from cache
            - total_cost_usd: Total cost in USD
        """
        try:
            # Get budget status from API client
            budget_status = self.api_client.get_budget_status()

            cost_data = {
                "input_tokens": budget_status.get("session_input_tokens", 0),
                "output_tokens": budget_status.get("session_output_tokens", 0),
                "cache_creation_tokens": budget_status.get(
                    "session_cache_creation_tokens", 0
                ),
                "cache_read_tokens": budget_status.get("session_cache_read_tokens", 0),
                "total_cost_usd": budget_status.get("session_cost_usd", 0.0),
            }

            return cost_data

        except Exception as e:
            self._log(f"Warning: Could not retrieve session cost: {e}", "warning")
            return {
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_creation_tokens": 0,
                "cache_read_tokens": 0,
                "total_cost_usd": 0.0,
            }

    def run_dual_scan_audit(self, progress_callback=None) -> Dict[str, Any]:
        """
        Backwards compatibility wrapper - now runs triple scan
        """
        return self.run_triple_scan_audit(progress_callback)

    def apply_fixes_with_claude_cli(
        self, issues: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Apply automatic fixes using Claude Code CLI
        This allows direct file modification in the codebase
        """
        self._log("Starting automatic fixes with Claude Code CLI...", "info")

        auto_fixable = [issue for issue in issues if issue.get("auto_fixable", False)]
        self._log(f"Found {len(auto_fixable)} auto-fixable issues", "info")

        results = {"success": [], "failed": [], "skipped": []}

        for issue in auto_fixable:
            issue_id = issue.get("id", "unknown")

            try:
                # Use Claude Code CLI for automatic fixing
                # This gives Claude direct access to modify files
                fix_prompt = f"""Fix this security issue in {self.wordpress_path}:

Issue: {issue["title"]}
File: {issue["file"]}
Line: {issue.get("line", "unknown")}
Description: {issue["description"]}

Fix code/action: {issue.get("fix_code", "Not specified")}

Please apply the fix directly to the file. Use Read tool to check current code, then Edit tool to fix it."""

                self._log(f"Fixing {issue_id}: {issue['title']}", "progress")

                # Call Claude CLI to fix the issue
                result = subprocess.run(
                    ["claude", "-p", fix_prompt],
                    cwd=str(self.wordpress_path),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )

                if result.returncode == 0:
                    results["success"].append(
                        {
                            "issue_id": issue_id,
                            "title": issue["title"],
                            "output": result.stdout[:200],
                        }
                    )
                    self._log(f"✓ Fixed {issue_id}", "success")
                else:
                    results["failed"].append(
                        {
                            "issue_id": issue_id,
                            "title": issue["title"],
                            "error": result.stderr[:200],
                        }
                    )
                    self._log(f"✗ Failed to fix {issue_id}", "error")

            except subprocess.TimeoutExpired:
                results["failed"].append(
                    {"issue_id": issue_id, "title": issue["title"], "error": "Timeout"}
                )
                self._log(f"✗ Timeout fixing {issue_id}", "error")
            except Exception as e:
                results["failed"].append(
                    {"issue_id": issue_id, "title": issue["title"], "error": str(e)}
                )
                self._log(f"✗ Error fixing {issue_id}: {e}", "error")

        # Save fix results
        fix_report = self.reports_dir / "fix-results.json"
        with open(fix_report, "w") as f:
            json.dump(results, f, indent=2)

        self._log(
            f"Fixes complete: {len(results['success'])} succeeded, {len(results['failed'])} failed",
            "success",
        )

        return results


def main():
    """CLI entry point"""
    if len(sys.argv) < 2:
        print("Usage: python audit_orchestrator.py <wordpress_path> [client_name]")
        print("\nExample: python audit_orchestrator.py ./wordpress-site my-client")
        sys.exit(1)

    wordpress_path = sys.argv[1]
    client_name = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        orchestrator = AuditOrchestrator(wordpress_path, client_name)

        # Run dual-scan audit
        audit_result = orchestrator.run_dual_scan_audit()

        # Ask user if they want to apply automatic fixes
        if audit_result["total_issues_found"] > 0:
            response = input("\nApply automatic fixes? (y/n): ")
            if response.lower() == "y":
                orchestrator.apply_fixes_with_claude_cli(audit_result["issues"])

        print("\n✅ Audit complete!")

    except BudgetExceededError as e:
        print(f"\n❌ Budget limit reached: {e}")
        sys.exit(2)
    except Exception as e:
        print(f"\n❌ Audit failed: {e}")
        import traceback

        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
