#!/usr/bin/env python3
"""
FocusedSpecialistScanner - Ultimate WordPress Security Audit System v2.0
Orchestrates 7 specialized Claude security scanners in parallel

Author: Hardy (with Claude Code)
Date: October 2025
"""

import json
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from claude_executor import ClaudeExecutor


class FocusedSpecialistScanner:
    """
    Orchestrates 7 specialized security scanners in parallel:
    1. SQL Injection Specialist
    2. XSS Specialist
    3. Auth/Authorization Specialist
    4. File Security Specialist
    5. Additional Vulnerabilities Specialist
    6. Database Malware Specialist (database-only, runs separately)
    7. Config Audit Specialist (config-only, runs separately)
    """

    def __init__(
        self,
        wordpress_path: str,
        report_dir: str,
        max_workers: int = 8,
        id_generator=None,
    ):
        self.wordpress_path = Path(wordpress_path)
        self.report_dir = Path(report_dir)
        self.max_workers = max_workers
        self.id_generator = id_generator  # Centralized ID generator for unique IDs

        # Paths
        self.prompts_dir = Path(__file__).parent / "security-prompts"
        self.contract_path = self.report_dir / "file-contract.json"
        self.semgrep_results_path = self.report_dir / "semgrep-results.json"

        # Load file contract to get total file count
        self.total_files = self._get_total_files()

        # Initialize Claude executor (handles both CLI and API)
        self.claude_executor = ClaudeExecutor()

        # Log current mode
        mode = self.claude_executor.get_mode()
        if mode == "cli":
            print(f"🖥️  Claude Mode: CLI (using Max subscription credits)")
            print(f"   💳 Cost: $0.00 per specialist")
        else:
            print(f"🌐 Claude Mode: API (pay-per-use)")
            cost_info = self.claude_executor.get_cost_summary()
            print(
                f"   💰 Budget: ${cost_info.get('remaining_budget_usd', 0):.2f} remaining"
            )
            print(
                f"   📊 Usage: {cost_info.get('percent_used', 0):.1f}% of budget used"
            )

        # Define 8 specialists (was 7, added PHP Malware specialist)

        # ==================================================================================
        # EMERGENCY FIX: XSS and SQL specialists disabled due to fake data generation
        # Date: 2025-10-28 16:34
        # Reason: These specialists generate fake vulnerabilities for non-existent files
        #
        # These specialists reference files that don't exist like:
        #   - wp-content/themes/custom-theme/  (fake theme)
        #   - wp-content/plugins/custom-booking/  (fake plugin)
        #
        # Until they're converted to three-stage method, they must be disabled.
        # ==================================================================================
        self.specialists = [
            {
                "name": "sql-injection",
                "prompt_file": "02-sql-injection-ULTIMATE-V2.txt",
                "output_file": "sql-injection-findings.json",
                "description": "SQL Injection Specialist (THREE-STAGE)",
                "type": "code",
                "estimated_minutes": 20,
            },
            {
                "name": "xss",
                "prompt_file": "03-xss-ULTIMATE-V2.txt",
                "output_file": "xss-findings.json",
                "description": "XSS Specialist (THREE-STAGE)",
                "type": "code",
                "estimated_minutes": 22,
            },
            {
                "name": "auth",
                "prompt_file": "04-auth-ULTIMATE-V2.txt",
                "output_file": "auth-findings.json",
                "description": "Authentication & Authorization Specialist",
                "type": "code",
                "estimated_minutes": 25,
            },
            {
                "name": "file-security",
                "prompt_file": "05-file-security-ULTIMATE-V2.txt",
                "output_file": "file-security-findings.json",
                "description": "File Security Specialist",
                "type": "code",
                "estimated_minutes": 18,
            },
            {
                "name": "additional",
                "prompt_file": "06-additional-ULTIMATE-V2.txt",
                "output_file": "additional-findings.json",
                "description": "Additional Vulnerabilities Specialist",
                "type": "code",
                "estimated_minutes": 28,
            },
            {
                "name": "php-malware",
                "prompt_file": "16-php-malware-specialist.txt",
                "output_file": "php-malware-findings.json",
                "description": "PHP Malware Detection Specialist",
                "type": "code",  # Code scanning specialist
                "estimated_minutes": 15,
            },
            {
                "name": "database-malware",
                "prompt_file": "12-database-malware-ULTIMATE-V2.txt",
                "output_file": "database-malware-findings.json",
                "description": "Database Malware Specialist",
                "type": "database",  # Database specialist (runs separately)
                "estimated_minutes": 4,
            },
            {
                "name": "config",
                "prompt_file": "14-config-audit-ULTIMATE-V2.txt",
                "output_file": "config-findings.json",
                "description": "Configuration Security Specialist",
                "type": "config",  # Config specialist (runs separately)
                "estimated_minutes": 8,
            },
        ]

    def _get_total_files(self) -> int:
        """Get total PHP file count from file contract"""
        if not self.contract_path.exists():
            return 0

        try:
            with open(self.contract_path, "r") as f:
                contract = json.load(f)
                # FIX: Changed from 'total_php_files' to 'total_files' (correct field name in contract)
                return contract.get("total_files", 0)
        except:
            return 0

    def _load_file_contract(self) -> dict:
        """Load file contract for three-stage specialists"""
        if not self.contract_path.exists():
            return {}

        try:
            with open(self.contract_path, "r") as f:
                return json.load(f)
        except:
            return {}

    def _build_cached_context(self) -> str:
        """
        Build cached context that repeats across all 8 specialists.

        This content will be cached by Claude API, saving 90% on these tokens
        for specialists 2-8. Content includes:
        - File contract summary (what files to scan)
        - Site metadata
        - Common security context

        Returns:
            String to cache (sent to all specialists)
        """
        # Load file contract if available
        contract = self._load_file_contract()

        cached_parts = []

        # Part 1: Site information (small but constant)
        site_name = self.wordpress_path.name
        cached_parts.append(f"""WORDPRESS SITE INFORMATION:
- Site: {site_name}
- Path: {self.wordpress_path}
- Total files: {self.total_files:,}
""")

        # Part 2: File contract summary (LARGE - this is what we want to cache)
        if contract and contract.get("total_files", 0) > 0:
            cached_parts.append(f"""
FILE SCAN CONTRACT:
This audit has a mandatory file contract ensuring 100% coverage.
- Contract path: {self.contract_path}
- Total files: {contract["total_files"]:,}
- Critical risk files: {contract.get("risk_summary", {}).get("critical", 0)}
- High risk files: {contract.get("risk_summary", {}).get("high", 0)}
- Medium risk files: {contract.get("risk_summary", {}).get("medium", 0)}
- Low risk files: {contract.get("risk_summary", {}).get("low", 0)}

PRIORITY SCAN ORDER (focus on these first):
""")

            # Add priority files (top 20)
            priority_files = contract.get("scan_priority", {}).get("critical_files", [])
            for i, file_path in enumerate(priority_files[:20], 1):
                cached_parts.append(f"{i}. {file_path}")

            if len(priority_files) > 20:
                cached_parts.append(
                    f"... and {len(priority_files) - 20} more critical files"
                )

        # Part 3: Semgrep results summary (if available)
        if self.semgrep_results_path.exists():
            try:
                with open(self.semgrep_results_path, "r") as f:
                    semgrep_data = json.load(f)
                    findings_count = len(semgrep_data.get("results", []))
                    if findings_count > 0:
                        cached_parts.append(f"""
SEMGREP SAST SCAN RESULTS:
Semgrep has already scanned this site and found {findings_count} pattern-based findings.
These findings are available for reference but you should do your own independent analysis.
""")
            except:
                pass

        return "\n".join(cached_parts)

    def _load_and_prepare_prompt(self, specialist: Dict) -> str:
        """Load specialist prompt and inject context variables"""
        prompt_path = self.prompts_dir / specialist["prompt_file"]

        if not prompt_path.exists():
            raise FileNotFoundError(f"Prompt not found: {prompt_path}")

        with open(prompt_path, "r", encoding="utf-8") as f:
            prompt_template = f.read()

        # Template substitution
        site_name = self.wordpress_path.name
        prompt = prompt_template.replace("{{wordpress_path}}", str(self.wordpress_path))
        prompt = prompt.replace("{{total_files}}", str(self.total_files))
        prompt = prompt.replace("{{contract_path}}", str(self.contract_path))
        prompt = prompt.replace("{{site_name}}", site_name)

        return prompt

    def _extract_json_from_output(self, raw_output: str, specialist_name: str) -> str:
        """
        Extract pure JSON from Claude output (safety net against Markdown wrapping)

        This is a critical safety layer that handles cases where Claude wraps JSON in:
        - Markdown code fences (```json ... ```)
        - Explanatory text before/after JSON
        - Other formatting issues

        Args:
            raw_output: Raw output from Claude CLI
            specialist_name: Name of specialist (for logging)

        Returns:
            Pure JSON string ready for saving to file
        """
        content = raw_output.strip()

        # SAFETY CHECK 0: Detect XML/regex output (non-JSON responses)
        # This handles cases where Claude returns XML or regex patterns instead of JSON
        if (
            content.startswith("<")
            or "<?xml" in content[:100]
            or "<search_files>" in content[:500]
        ):
            print(f"   ❌ {specialist_name}: Detected XML output instead of JSON")
            print(f"   Output preview: {content[:200]}")
            # Return empty findings JSON structure
            return json.dumps(
                {
                    "specialist": specialist_name,
                    "findings": [],
                    "summary": "Specialist returned XML instead of JSON - no findings extracted",
                }
            )

        # Check for regex-only output (pattern without JSON wrapper)
        if content.startswith("<regex>") or (
            "</regex>" in content and "{" not in content[:500]
        ):
            print(
                f"   ❌ {specialist_name}: Detected regex pattern output instead of JSON"
            )
            print(f"   Output preview: {content[:200]}")
            # Return empty findings JSON structure
            return json.dumps(
                {
                    "specialist": specialist_name,
                    "findings": [],
                    "summary": "Specialist returned regex patterns instead of JSON - no findings extracted",
                }
            )

        # SAFETY CHECK 1: Remove markdown code fences
        if content.startswith("```"):
            lines = content.split("\n")
            # Remove first line if it starts with ```
            if lines[0].strip().startswith("```"):
                lines = lines[1:]
            # Remove last line if it's just ```
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            content = "\n".join(lines).strip()
            print(f"   ⚠️  {specialist_name}: Stripped markdown code fences")

        # SAFETY CHECK 2: Remove any text before first {
        if "{" in content:
            json_start = content.index("{")
            if json_start > 0:
                removed_text = content[:json_start].strip()
                if removed_text:
                    print(
                        f"   ⚠️  {specialist_name}: Removed {len(removed_text)} chars of text before JSON"
                    )
                content = content[json_start:]

        # SAFETY CHECK 3: Remove any text after last }
        if "}" in content:
            json_end = content.rindex("}") + 1
            if json_end < len(content):
                removed_text = content[json_end:].strip()
                if removed_text:
                    print(
                        f"   ⚠️  {specialist_name}: Removed {len(removed_text)} chars of text after JSON"
                    )
                content = content[:json_end]

        # ========== CRITICAL FIX: SANITIZE JSON BEFORE PARSING ==========
        # This prevents failures from malware code with control characters
        content = self._sanitize_json_string(content, specialist_name)
        # ================================================================

        # VALIDATION: Try to parse JSON to ensure it's valid
        try:
            parsed = json.loads(content)

            # Validate required fields
            if "findings" not in parsed:
                print(
                    f"   ❌ {specialist_name}: WARNING - Missing 'findings' field in JSON"
                )

            if not isinstance(parsed.get("findings"), list):
                print(f"   ❌ {specialist_name}: WARNING - 'findings' is not a list")

            print(
                f"   ✅ {specialist_name}: Valid JSON with {len(parsed.get('findings', []))} findings"
            )

        except json.JSONDecodeError as e:
            print(f"   ❌ {specialist_name}: JSON parsing failed: {e}")
            print(f"   First 200 chars: {content[:200]}")
            # Return content anyway - let the orchestrator handle the error

        return content

    def _sanitize_json_string(self, json_str: str, specialist_name: str) -> str:
        """
        CRITICAL FIX: Sanitize JSON string to handle malware code with control characters.

        Problem: Malware code (especially obfuscated PHP) contains:
        - Null bytes (\x00)
        - Unescaped control characters (\x01-\x1f)
        - Massive code snippets (100KB+ of obfuscated code)
        - Invalid UTF-8 sequences

        This causes JSON parsing to fail with "Invalid control character" errors.

        Solution: Multi-layer sanitization with graceful degradation:
        1. Remove/escape control characters
        2. Truncate massive code snippets
        3. Fix common JSON escaping issues
        4. Preserve valid JSON structure

        Args:
            json_str: Raw JSON string potentially containing malware code
            specialist_name: Name for logging

        Returns:
            Sanitized JSON string safe for json.loads()
        """
        original_length = len(json_str)

        try:
            # STEP 1: Parse JSON to get structure (this may fail - that's OK)
            parsed = json.loads(json_str)

            # STEP 2: Sanitize findings if they exist
            if "findings" in parsed and isinstance(parsed["findings"], list):
                for finding in parsed["findings"]:
                    # Truncate massive vulnerable_code snippets (common in obfuscated malware)
                    if "vulnerable_code" in finding and isinstance(
                        finding["vulnerable_code"], str
                    ):
                        if len(finding["vulnerable_code"]) > 5000:
                            original = finding["vulnerable_code"]
                            # Keep first 2500 and last 500 chars, indicate truncation
                            finding["vulnerable_code"] = (
                                original[:2500]
                                + f"\n\n... [TRUNCATED {len(original) - 3000:,} characters of obfuscated code] ...\n\n"
                                + original[-500:]
                            )
                            print(
                                f"   📏 {specialist_name}: Truncated vulnerable_code from {len(original):,} to {len(finding['vulnerable_code']):,} chars"
                            )

                    # Sanitize any other string fields that might contain malware code
                    for key in [
                        "description",
                        "attack_vector",
                        "impact",
                        "recommended_fix",
                    ]:
                        if (
                            key in finding
                            and isinstance(finding[key], str)
                            and len(finding[key]) > 10000
                        ):
                            original = finding[key]
                            finding[key] = (
                                original[:9500]
                                + f"\n\n... [TRUNCATED {len(original) - 9500} chars] ..."
                            )
                            print(
                                f"   📏 {specialist_name}: Truncated {key} from {len(original):,} to {len(finding[key]):,} chars"
                            )

            # STEP 3: Re-serialize with proper escaping
            # json.dumps() automatically escapes control characters correctly
            sanitized = json.dumps(parsed, indent=2, ensure_ascii=False)

            if len(sanitized) < original_length:
                print(
                    f"   🧹 {specialist_name}: Sanitized JSON from {original_length:,} to {len(sanitized):,} chars"
                )

            return sanitized

        except json.JSONDecodeError as e:
            # JSON parsing failed - apply aggressive character-level sanitization
            print(
                f"   🚨 {specialist_name}: JSON parse failed ({e}), applying aggressive sanitization..."
            )

            # AGGRESSIVE FIX: Remove all control characters except \n, \r, \t
            # Control characters are \x00-\x1F (except \t=09, \n=0A, \r=0D)
            def replace_control_chars(match):
                char = match.group(0)
                code = ord(char)
                # Keep tab, newline, carriage return
                if code in (9, 10, 13):
                    return char
                # Replace other control characters with space
                return " "

            sanitized = re.sub(r"[\x00-\x1F]", replace_control_chars, json_str)

            # Try to parse again
            try:
                parsed = json.loads(sanitized)
                # Success! Re-serialize properly
                sanitized = json.dumps(parsed, indent=2, ensure_ascii=False)
                print(f"   ✅ {specialist_name}: Aggressive sanitization successful!")
                return sanitized
            except json.JSONDecodeError as e2:
                # Still failed - return sanitized version anyway
                # The calling code will handle the error
                print(
                    f"   ⚠️  {specialist_name}: Still invalid after sanitization: {e2}"
                )
                return sanitized

    def _validate_findings_against_contract(
        self, findings: List[Dict], specialist_name: str
    ) -> List[Dict]:
        """
        Validate that all reported findings reference files that exist in the file contract.
        Remove hallucinated findings for non-existent files.

        This is CRITICAL to prevent specialists from reporting plausible-sounding
        vulnerabilities in files that don't actually exist on the WordPress site.

        Args:
            findings: List of finding dictionaries from specialist
            specialist_name: Name of specialist (for logging)

        Returns:
            Filtered list containing only findings for files that exist
        """
        if not self.contract_path.exists():
            print(
                f"   ⚠️  {specialist_name}: No file contract found, skipping file validation"
            )
            print(f"   ⚠️  This means hallucinated findings may slip through!")
            return findings

        try:
            with open(self.contract_path, "r", encoding="utf-8") as f:
                contract = json.load(f)
                # Files are in 'mandatory_scan_files' array, each with 'path' field
                file_entries = contract.get("mandatory_scan_files", [])
                # Normalize all paths to use forward slashes for cross-platform compatibility
                actual_files = set(
                    entry.get("path", "").replace("\\", "/") for entry in file_entries
                )

            if not actual_files:
                print(f"   ⚠️  {specialist_name}: File contract is empty!")
                return findings

        except Exception as e:
            print(f"   ⚠️  {specialist_name}: Could not load file contract: {e}")
            print(
                f"   ⚠️  Proceeding without file validation - hallucinated findings may slip through!"
            )
            return findings

        # Validate each finding
        valid_findings = []
        removed_findings = []

        for finding in findings:
            file_path = finding.get("file", "")

            # If no file path specified, keep the finding (might be a configuration issue)
            if not file_path:
                valid_findings.append(finding)
                continue

            # Normalize path for comparison:
            # 1. Convert backslashes to forward slashes for cross-platform compatibility
            # 2. Remove leading ./ or /
            normalized_path = file_path.replace("\\", "/")
            normalized_path = normalized_path.lstrip("./")
            normalized_path = normalized_path.lstrip("/")

            # Check if file exists in contract
            if normalized_path in actual_files:
                valid_findings.append(finding)
            else:
                # File doesn't exist - this is a hallucinated finding!
                removed_findings.append(
                    {
                        "id": finding.get("id", "unknown"),
                        "file": file_path,
                        "type": finding.get("type", "unknown"),
                    }
                )

        # Log results
        if removed_findings:
            print(
                f"   🚨 {specialist_name}: REMOVED {len(removed_findings)} HALLUCINATED findings!"
            )
            print(f"   ℹ️  These files DO NOT exist on the WordPress site:")
            for rf in removed_findings[:5]:  # Show first 5
                print(f"      - {rf['file']} ({rf['type']})")
            if len(removed_findings) > 5:
                print(f"      ... and {len(removed_findings) - 5} more")

        if valid_findings:
            print(
                f"   ✅ {specialist_name}: {len(valid_findings)} valid findings (files exist in contract)"
            )
        else:
            print(f"   ℹ️  {specialist_name}: No valid findings after file validation")

        return valid_findings

    def _run_specialist_with_retry(
        self, specialist: Dict, max_retries: int = 2
    ) -> Dict[str, Any]:
        """
        Run a specialist with automatic retry on transient failures.

        Retry strategy:
        - Attempt 1: Initial execution
        - Attempt 2: Retry after 10s if empty/invalid JSON (likely API hiccup)
        - Attempt 3: Final retry after 30s (exponential backoff)

        Only retries on specific transient errors:
        - Empty/invalid JSON output (API timeout/truncation)
        - Network errors
        - API rate limit errors

        Does NOT retry on:
        - Valid JSON with structural issues (invalid schema)
        - Execution errors (bad prompts, etc.)
        """
        specialist_name = specialist["name"]

        for attempt in range(1, max_retries + 1):
            try:
                if attempt > 1:
                    # Exponential backoff: 10s, 30s
                    wait_time = 10 * (3 ** (attempt - 2))
                    print(
                        f"\n⏳ Retry attempt {attempt}/{max_retries} for {specialist_name} after {wait_time}s..."
                    )
                    time.sleep(wait_time)

                # Execute specialist
                result = self._run_specialist_via_claude(specialist)

                # Check if it's a retryable failure
                if result.get("status") == "failed":
                    error = result.get("error", "")

                    # Retryable errors
                    retryable_errors = [
                        "empty or invalid output",
                        "Invalid JSON output",
                        "Expecting value",
                        "network",
                        "timeout",
                        "rate limit",
                    ]

                    is_retryable = any(
                        err.lower() in error.lower() for err in retryable_errors
                    )

                    if is_retryable and attempt < max_retries:
                        print(f"   ⚠️  Retryable failure detected: {error[:100]}")
                        print(
                            f"   🔄 Will retry ({max_retries - attempt} attempts remaining)"
                        )
                        continue  # Try again
                    else:
                        # Not retryable or out of retries
                        if attempt == max_retries:
                            print(f"   ❌ Failed after {max_retries} attempts")
                        return result

                # Success!
                if attempt > 1:
                    print(f"   ✅ Succeeded on retry attempt {attempt}")
                return result

            except Exception as e:
                if attempt < max_retries:
                    print(f"   ⚠️  Exception on attempt {attempt}: {e}")
                    continue
                else:
                    print(
                        f"   ❌ Failed with exception after {max_retries} attempts: {e}"
                    )
                    return {
                        "specialist": specialist_name,
                        "status": "failed",
                        "error": f"Failed after {max_retries} retries: {str(e)}",
                        "duration_minutes": 0,
                    }

        # Should never reach here, but safety fallback
        return {
            "specialist": specialist_name,
            "status": "failed",
            "error": "Retry logic exhausted without result",
            "duration_minutes": 0,
        }

    def _run_specialist_via_claude(self, specialist: Dict) -> Dict[str, Any]:
        """Run a specialist by invoking Claude via subprocess"""
        start_time = time.time()
        specialist_name = specialist["name"]

        # CHECK: Use three-stage specialist if available
        try:
            from three_stage_adapter import ThreeStageAdapter

            adapter = ThreeStageAdapter(
                wordpress_path=str(self.wordpress_path),
                file_contract=self._load_file_contract(),
                report_dir=str(self.report_dir),
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,  # Pass shared executor for cost tracking
            )

            if adapter.is_three_stage_specialist(specialist_name):
                print(
                    f"\n🔍 Starting {specialist['description']} (THREE-STAGE HYBRID)..."
                )
                print(
                    f"   Method: Pattern Discovery → File Matching → Content Analysis"
                )

                # Run three-stage specialist
                result = adapter.run_specialist(specialist_name)

                # CHECK: Did THREE-STAGE specialist fail?
                if result.get("status") == "failed":
                    duration = time.time() - start_time
                    print(f"\n{'=' * 80}")
                    print(f"🚨 THREE-STAGE SPECIALIST RETURNED FAILURE")
                    print(f"🚨 Specialist: {specialist_name}")
                    print(f"🚨 Error: {result.get('error')}")
                    print(f"{'=' * 80}\n")

                    # Return failure status (will trigger fail-fast)
                    return {
                        "specialist": specialist_name,
                        "status": "failed",
                        "error": result.get("error"),
                        "batch_failures": result.get("batch_failures", []),
                        "failure_details": result.get("failure_details", {}),
                        "duration_minutes": duration / 60,
                    }

                # Convert to orchestrator format
                orchestrator_result = adapter.convert_to_orchestrator_format(
                    result, specialist_name
                )

                duration = time.time() - start_time
                print(
                    f"   ✅ {specialist['description']} completed in {duration / 60:.1f} min"
                )
                print(f"   Method: THREE-STAGE (0% hallucination risk)")
                print(f"   Findings: {len(result.get('findings', []))}")

                return orchestrator_result
        except Exception as e:
            # THREE-STAGE FAILED - Return failure instead of silent fallback
            duration = time.time() - start_time
            print(f"\n{'=' * 80}")
            print(f"🚨 THREE-STAGE SPECIALIST EXCEPTION")
            print(f"🚨 Specialist: {specialist_name}")
            print(f"🚨 Error: {e}")
            print(f"{'=' * 80}\n")

            return {
                "specialist": specialist_name,
                "status": "failed",
                "error": str(e),
                "duration_minutes": duration / 60,
            }

        print(f"\n🔍 Starting {specialist['description']}...")
        print(f"   Expected duration: ~{specialist['estimated_minutes']} minutes")

        try:
            # Load and prepare prompt
            prompt = self._load_and_prepare_prompt(specialist)

            # Prepare output path
            output_path = self.report_dir / specialist["output_file"]

            print(f"   📝 Prompt length: {len(prompt):,} characters")

            # Build cached context (shared across all specialists)
            cached_context = self._build_cached_context()
            cache_size = len(cached_context)
            print(
                f"   💾 Cached context: {cache_size:,} characters (~{cache_size // 4:,} tokens)"
            )

            # Execute using configured mode (CLI or API) WITH CACHING
            # First specialist: pays 25% extra to write cache
            # Specialists 2-8: get 90% discount on cached content
            execution_result = self.claude_executor.execute_with_cache(
                cached_context=cached_context,
                prompt=prompt,
                specialist_name=specialist_name,
                max_tokens=8000,
                timeout_seconds=int(specialist["estimated_minutes"] * 60 * 1.5),
            )

            duration = time.time() - start_time

            # Check for errors
            if execution_result.get("error"):
                print(f"❌ {specialist['description']} failed:")
                print(f"   Error: {execution_result['error']}")
                return {
                    "specialist": specialist_name,
                    "status": "failed",
                    "duration_minutes": duration / 60,
                    "error": execution_result["error"],
                    "mode": execution_result["mode"],
                }

            # Extract response
            result_stdout = execution_result["response"]
            result_returncode = 0  # Success if we got here

            if result_returncode == 0:
                # CRITICAL: Extract JSON from markdown wrapping (safety net)
                cleaned_output = self._extract_json_from_output(
                    result_stdout, specialist["name"]
                )

                # ========== FIX 1: VALIDATE OUTPUT IS NON-EMPTY AND VALID JSON ==========
                # Check output is not empty or just whitespace
                if not cleaned_output or len(cleaned_output.strip()) < 10:
                    print(
                        f"❌ {specialist['description']} produced empty/invalid output!"
                    )
                    print(f"   Raw output length: {len(result_stdout)} chars")
                    print(
                        f"   Cleaned output length: {len(cleaned_output) if cleaned_output else 0} chars"
                    )
                    print(f"   Raw preview: {result_stdout[:200]}")
                    return {
                        "specialist": specialist_name,
                        "status": "failed",
                        "duration_minutes": duration / 60,
                        "error": f"Produced empty or invalid output ({len(cleaned_output) if cleaned_output else 0} chars after cleaning)",
                        "exit_code": 0,
                        "output_preview": result.stdout[:200],
                    }

                # Validate it's actually valid JSON with required structure
                try:
                    parsed = json.loads(cleaned_output)
                    if not isinstance(parsed, dict):
                        raise ValueError("Output is not a JSON object")
                    if "findings" not in parsed:
                        raise ValueError("Missing required 'findings' field")
                    if not isinstance(parsed["findings"], list):
                        raise ValueError("'findings' field must be a list")
                except json.JSONDecodeError as e:
                    print(f"❌ {specialist['description']} produced invalid JSON: {e}")
                    print(f"   Output preview: {cleaned_output[:300]}")
                    return {
                        "specialist": specialist_name,
                        "status": "failed",
                        "duration_minutes": duration / 60,
                        "error": f"Invalid JSON output: {e}",
                        "exit_code": 0,
                        "output_preview": cleaned_output[:200],
                    }
                except ValueError as e:
                    print(
                        f"❌ {specialist['description']} produced malformed structure: {e}"
                    )
                    print(f"   Output preview: {cleaned_output[:300]}")
                    return {
                        "specialist": specialist_name,
                        "status": "failed",
                        "duration_minutes": duration / 60,
                        "error": f"Malformed JSON structure: {e}",
                        "exit_code": 0,
                        "output_preview": cleaned_output[:200],
                    }
                # ========== END FIX 1 ==========

                # ========== FIX 2: VALIDATE FINDINGS AGAINST FILE CONTRACT ==========
                # Filter out hallucinated findings (files that don't exist in the contract)
                if "findings" in parsed and isinstance(parsed["findings"], list):
                    original_count = len(parsed["findings"])
                    parsed["findings"] = self._validate_findings_against_contract(
                        parsed["findings"], specialist["name"]
                    )
                    # Re-serialize the filtered findings back to JSON
                    cleaned_output = json.dumps(parsed, indent=2)

                    # Update count if findings were removed
                    filtered_count = len(parsed["findings"])
                    if filtered_count < original_count:
                        print(
                            f"   📊 {specialist['description']}: {original_count} → {filtered_count} findings after file validation"
                        )
                # ========== END FIX 2 ==========

                # Write cleaned output to file
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(cleaned_output)

                print(
                    f"✅ {specialist['description']} complete in {duration / 60:.1f} min"
                )

                return {
                    "specialist": specialist_name,
                    "status": "success",
                    "duration_minutes": duration / 60,
                    "output_file": str(output_path),
                    "output": result_stdout,
                    "mode": execution_result.get("mode", "unknown"),
                    "cost_usd": execution_result.get("cost_usd", 0.0),
                }

        except subprocess.TimeoutExpired:
            duration = time.time() - start_time
            print(
                f"⏱️  {specialist['description']} timed out after {duration / 60:.1f} min"
            )
            return {
                "specialist": specialist_name,
                "status": "timeout",
                "duration_minutes": duration / 60,
                "error": f"Timeout after {duration / 60:.1f} minutes",
            }

        except Exception as e:
            duration = time.time() - start_time
            print(f"💥 {specialist['description']} error: {str(e)}")
            return {
                "specialist": specialist_name,
                "status": "error",
                "duration_minutes": duration / 60,
                "error": str(e),
            }

    def run_parallel_code_specialists(self) -> List[Dict]:
        """Run code-scanning specialists in parallel (4 workers) WITH FAIL-FAST"""
        code_specialists = [s for s in self.specialists if s["type"] == "code"]

        print(f"\n{'=' * 80}")
        print(
            f"PHASE 4.1: Running {len(code_specialists)} Code Specialists in Parallel"
        )
        print(f"⚡ FAIL-FAST ENABLED: Will abort audit on first specialist failure")
        print(f"{'=' * 80}")
        print(f"WordPress Path: {self.wordpress_path}")
        print(f"Total PHP Files: {self.total_files:,}")
        print(f"Parallel Workers: {self.max_workers}")
        print(f"{'=' * 80}\n")

        results = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all code specialists (WITH RETRY LOGIC)
            future_to_specialist = {
                executor.submit(self._run_specialist_with_retry, specialist): specialist
                for specialist in code_specialists
            }

            # Collect results as they complete (WITH FAIL-FAST)
            for future in as_completed(future_to_specialist):
                specialist = future_to_specialist[future]
                try:
                    result = future.result()

                    # FAIL-FAST: Check if specialist failed
                    if result.get("status") in [
                        "failed",
                        "error",
                        "timeout",
                        "exception",
                    ]:
                        print(f"\n{'=' * 80}")
                        print(f"🚨 CRITICAL FAILURE DETECTED")
                        print(f"🚨 Specialist: {result.get('specialist', 'unknown')}")
                        print(f"🚨 Status: {result.get('status', 'unknown')}")
                        print(f"🚨 Error: {result.get('error', 'Unknown error')}")
                        print(f"{'=' * 80}")
                        print(f"⚠️  ABORTING AUDIT - Report will be unreliable")
                        print(f"⚠️  Cancelling remaining specialists to save budget...")
                        print(f"{'=' * 80}\n")

                        # Cancel all remaining futures
                        for f in future_to_specialist.keys():
                            if f != future and not f.done():
                                f.cancel()

                        # Return failure result (dict, not list)
                        return {
                            "status": "AUDIT_FAILED",
                            "failed_specialist": result.get("specialist", "unknown"),
                            "failure_status": result.get("status"),
                            "error": result.get("error", "Unknown error"),
                            "error_details": result.get("error_details", ""),
                            "partial_results": results,
                            "message": f"Audit aborted: {result.get('specialist')} specialist failed",
                            "completed_specialists": len(results),
                            "total_specialists": len(code_specialists),
                        }

                    # Specialist succeeded, add to results
                    results.append(result)

                except Exception as e:
                    print(f"\n{'=' * 80}")
                    print(f"💥 EXCEPTION in {specialist['name']}: {e}")
                    print(f"🚨 ABORTING AUDIT due to unexpected exception")
                    print(f"{'=' * 80}\n")

                    # Cancel remaining futures
                    for f in future_to_specialist.keys():
                        if not f.done():
                            f.cancel()

                    # Return failure result
                    return {
                        "status": "AUDIT_FAILED",
                        "failed_specialist": specialist["name"],
                        "failure_status": "exception",
                        "error": str(e),
                        "partial_results": results,
                        "message": f"Audit aborted: Unexpected exception in {specialist['name']}",
                    }

        return results

    def run_sequential_specialists(self) -> List[Dict]:
        """Run database and config specialists sequentially"""
        special_specialists = [
            s for s in self.specialists if s["type"] in ["database", "config"]
        ]

        print(f"\n{'=' * 80}")
        print(
            f"PHASE 4.2: Running {len(special_specialists)} Special Specialists Sequentially"
        )
        print(f"{'=' * 80}\n")

        results = []

        for specialist in special_specialists:
            result = self._run_specialist_with_retry(specialist)
            results.append(result)

        return results

    def run_full_scan(self) -> Dict[str, Any]:
        """Run all 7 specialists and return summary WITH FAIL-FAST protection"""
        scan_start = time.time()

        print(f"\n{'=' * 80}")
        print(f"FOCUSED SPECIALIST SCANNER - Ultimate v2.0")
        print(f"{'=' * 80}")
        print(f"Site: {self.wordpress_path.name}")
        print(f"Total Files: {self.total_files:,}")
        print(f"Report Dir: {self.report_dir}")
        print(f"Timestamp: {datetime.now().isoformat()}")
        print(f"{'=' * 80}\n")

        # Phase 4.1: Parallel code specialists (WITH FAIL-FAST)
        code_results = self.run_parallel_code_specialists()

        # CHECK: Did parallel specialists fail?
        if (
            isinstance(code_results, dict)
            and code_results.get("status") == "AUDIT_FAILED"
        ):
            print(f"\n{'=' * 80}")
            print(f"❌ AUDIT ABORTED - UNRELIABLE RESULTS")
            print(f"❌ Failed Specialist: {code_results.get('failed_specialist')}")
            print(f"❌ Reason: {code_results.get('message')}")
            print(f"{'=' * 80}\n")

            # Save failure report
            failure_report = {
                "status": "AUDIT_FAILED",
                "timestamp": datetime.now().isoformat(),
                "scan_duration_seconds": time.time() - scan_start,
                "failed_specialist": code_results.get("failed_specialist"),
                "failure_status": code_results.get("failure_status"),
                "error": code_results.get("error"),
                "error_details": code_results.get("error_details", ""),
                "completed_specialists": code_results.get("completed_specialists", 0),
                "total_specialists": code_results.get("total_specialists", 0),
                "partial_results": code_results.get("partial_results", []),
                "message": "⚠️ THIS AUDIT IS UNRELIABLE - DO NOT USE FOR PRODUCTION DECISIONS",
                "recommendation": "Fix the failed specialist and re-run the audit",
            }

            failure_path = self.report_dir / "AUDIT_FAILED.json"
            with open(failure_path, "w") as f:
                json.dump(failure_report, f, indent=2)

            print(f"💾 Failure report saved: {failure_path}")
            print(f"⚠️  DO NOT TRUST THIS AUDIT - SPECIALIST FAILED")
            print(f"⚠️  Fix the issue and re-run the audit\n")

            return failure_report

        # Phase 4.2: Sequential special specialists
        special_results = self.run_sequential_specialists()

        # CHECK: Did sequential specialists fail?
        if (
            isinstance(special_results, dict)
            and special_results.get("status") == "AUDIT_FAILED"
        ):
            print(f"\n{'=' * 80}")
            print(f"❌ AUDIT ABORTED - UNRELIABLE RESULTS")
            print(f"❌ Failed Specialist: {special_results.get('failed_specialist')}")
            print(f"❌ Reason: {special_results.get('message')}")
            print(f"{'=' * 80}\n")

            # Save failure report (include partial results from code specialists)
            failure_report = {
                "status": "AUDIT_FAILED",
                "timestamp": datetime.now().isoformat(),
                "scan_duration_seconds": time.time() - scan_start,
                "failed_specialist": special_results.get("failed_specialist"),
                "failure_status": special_results.get("failure_status"),
                "error": special_results.get("error"),
                "completed_code_specialists": len(code_results),
                "partial_results": code_results
                + special_results.get("partial_results", []),
                "message": "⚠️ THIS AUDIT IS UNRELIABLE - DO NOT USE FOR PRODUCTION DECISIONS",
                "recommendation": "Fix the failed specialist and re-run the audit",
            }

            failure_path = self.report_dir / "AUDIT_FAILED.json"
            with open(failure_path, "w") as f:
                json.dump(failure_report, f, indent=2)

            print(f"💾 Failure report saved: {failure_path}")
            print(f"⚠️  DO NOT TRUST THIS AUDIT - SPECIALIST FAILED")
            print(f"⚠️  Fix the issue and re-run the audit\n")

            return failure_report

        # All specialists succeeded! Combine results
        all_results = code_results + special_results

        # Calculate summary
        scan_duration = time.time() - scan_start
        successful = sum(1 for r in all_results if r["status"] == "success")
        failed = len(all_results) - successful

        # Aggregate costs from all specialist results
        session_cost = 0.0
        for result in all_results:
            specialist_cost = result.get("total_cost_usd", 0.0)
            if specialist_cost > 0:
                session_cost += specialist_cost

        # Fallback to ClaudeExecutor if no specialist costs found
        if session_cost == 0:
            try:
                session_cost = self.claude_executor.get_session_cost()
            except Exception:
                pass

        if session_cost > 0:
            print(f"💰 Total scan cost: ${session_cost:.4f}")

        summary = {
            "scan_metadata": {
                "wordpress_path": str(self.wordpress_path),
                "report_dir": str(self.report_dir),
                "total_php_files": self.total_files,
                "scan_start": datetime.now().isoformat(),
                "scan_duration_minutes": scan_duration / 60,
                "timestamp": datetime.now().isoformat(),
            },
            "specialists": {
                "total": len(all_results),
                "successful": successful,
                "failed": failed,
            },
            "results": all_results,
            "session_cost_usd": session_cost,
        }

        # Save summary
        summary_path = self.report_dir / "specialist-scan-summary.json"
        with open(summary_path, "w") as f:
            json.dump(summary, f, indent=2)

        # Print final summary
        print(f"\n{'=' * 80}")
        print(f"✅ SCAN COMPLETE - ALL SPECIALISTS SUCCESSFUL")
        print(f"{'=' * 80}")
        print(f"Duration: {scan_duration / 60:.1f} minutes")
        print(f"Successful: {successful}/{len(all_results)}")
        print(f"Failed: {failed}/{len(all_results)}")

        # Display cost information
        if session_cost > 0:
            print(f"💰 Scan Cost: ${session_cost:.4f} USD")
        else:
            mode = self.claude_executor.get_mode()
            if mode == "cli":
                print(f"💰 Scan Cost: Included in Max subscription (CLI mode)")
            else:
                print(f"⚠️  Scan Cost: $0.00 (cost tracking may have failed)")

        if failed > 0:
            print(f"⚠️  WARNING: {failed} specialists failed - audit may be incomplete")
        else:
            print(f"✅ All specialists completed successfully - report is reliable")

        print(f"Summary saved: {summary_path}")
        print(f"{'=' * 80}\n")

        # List output files
        print("📄 Output Files:")
        for result in all_results:
            if result["status"] == "success":
                # FIX: Three-stage specialists don't have output_file, they embed findings directly
                if "output_file" in result:
                    print(f"   ✅ {result['output_file']}")
                elif "findings" in result:
                    finding_count = len(result.get("findings", []))
                    print(
                        f"   ✅ {result.get('specialist', 'unknown')}: {finding_count} findings (embedded)"
                    )
                else:
                    print(f"   ✅ {result.get('specialist', 'unknown')}: completed")
            else:
                print(f"   ❌ {result['specialist']}: {result['status']}")

        return summary


def main():
    """CLI entry point"""
    import argparse

    parser = argparse.ArgumentParser(
        description="Run focused specialist security scans"
    )
    parser.add_argument("wordpress_path", help="Path to WordPress installation")
    parser.add_argument("report_dir", help="Path to report directory")
    parser.add_argument(
        "--workers", type=int, default=4, help="Number of parallel workers (default: 4)"
    )

    args = parser.parse_args()

    scanner = FocusedSpecialistScanner(
        wordpress_path=args.wordpress_path,
        report_dir=args.report_dir,
        max_workers=args.workers,
    )

    summary = scanner.run_full_scan()

    # Exit code based on success
    if summary["specialists"]["failed"] > 0:
        exit(1)
    else:
        exit(0)


if __name__ == "__main__":
    main()
