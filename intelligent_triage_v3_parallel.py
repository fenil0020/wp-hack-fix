#!/usr/bin/env python3
"""
Intelligent Triage Agent V3 - Parallel Deep Verification with Code Context

ARCHITECTURE:
Phase 1: Deduplication (1 Claude call) - 134 → ~120 unique
Phase 2: Parallel Deep Verification (12 Claude calls, 4 parallel) - WITH CODE SNIPPETS
Phase 3: Auto-fix Classification (1 Claude call) - CONFIRMED findings only

KEY IMPROVEMENT: Phase 2 agents see ACTUAL VULNERABLE CODE, not just descriptions.
This eliminates "UNCERTAIN" verdicts caused by lack of context.
"""

import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List


class IntelligentTriageV3:
    """Phase 5: Intelligent Triage with Parallel Deep Verification"""

    def __init__(self, wordpress_path: str, report_dir: str, max_workers: int = 4):
        self.wordpress_path = Path(wordpress_path)
        self.report_dir = Path(report_dir)
        self.max_workers = max_workers

        # Paths
        self.prompts_dir = Path(__file__).parent / "security-prompts"
        self.final_triage_report = self.report_dir / "security-report-triaged.json"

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

    def _normalize_severity(self, severity) -> int:
        """
        Normalize severity/confidence to numeric value (0-100).
        Handles both string and numeric formats.

        Args:
            severity: Can be string ("low", "medium", "high", "critical")
                      or numeric (0-100)

        Returns:
            Numeric severity value (0-100)
        """
        # If already numeric, return as-is
        if isinstance(severity, (int, float)):
            return int(severity)

        # If string, convert to numeric
        severity_map = {
            "info": 30,
            "low": 40,
            "medium": 60,
            "high": 80,
            "critical": 100,
        }

        # Handle case-insensitive lookup
        severity_str = str(severity).lower().strip()
        return severity_map.get(severity_str, 50)  # Default to medium

    def _invoke_claude_cli(self, prompt: str, timeout: int = 300) -> str:
        """Invoke Claude CLI with prompt via stdin"""
        try:
            process = subprocess.Popen(
                ["claude", "-"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )

            stdout, stderr = process.communicate(input=prompt, timeout=timeout)

            if process.returncode != 0:
                self._log(f"Claude CLI error: {stderr}", "error")
                return None

            return stdout.strip()

        except subprocess.TimeoutExpired:
            process.kill()
            self._log(f"Claude CLI timeout after {timeout}s", "error")
            return None
        except Exception as e:
            self._log(f"Claude CLI invocation failed: {e}", "error")
            return None

    def _invoke_claude_api(self, prompt: str, timeout: int = 300) -> str:
        """Invoke Claude via API"""
        try:
            # Load API configuration
            config_path = Path(__file__).parent / "config.json"
            with open(config_path, "r") as f:
                config = json.load(f)

            api_key = config.get("anthropic_api_key", "")
            model = config.get("model", "claude-sonnet-4-5-20250514")

            if not api_key:
                self._log("No API key found in config", "error")
                return None

            # Import anthropic (must be installed: pip install anthropic)
            try:
                from anthropic import Anthropic
            except ImportError:
                self._log(
                    "anthropic package not installed. Run: pip install anthropic",
                    "error",
                )
                return None

            client = Anthropic(api_key=api_key)

            # Use prefill to guarantee JSON output (Claude best practice)
            # This prevents markdown wrapping and ensures consistent JSON format
            response = client.messages.create(
                model=model,
                max_tokens=8000,
                messages=[
                    {"role": "user", "content": prompt},
                    {"role": "assistant", "content": "{"},  # Prefill with opening brace
                ],
            )

            # Prepend the opening brace that was prefilled
            return "{" + response.content[0].text

        except Exception as e:
            self._log(f"Claude API invocation failed: {e}", "error")
            return None

    def _invoke_claude(self, prompt: str, timeout: int = 300) -> str:
        """Invoke Claude via CLI or API based on config"""
        # Load config to determine mode
        try:
            config_path = Path(__file__).parent / "config.json"
            if config_path.exists():
                with open(config_path, "r") as f:
                    config = json.load(f)
                    mode = config.get("claude_mode", "cli")
            else:
                mode = "cli"  # Default to CLI
        except Exception as e:
            self._log(f"Failed to read config, defaulting to CLI: {e}", "warning")
            mode = "cli"

        if mode == "api":
            return self._invoke_claude_api(prompt, timeout)
        else:
            return self._invoke_claude_cli(prompt, timeout)

    def _normalize_code(self, code: str) -> str:
        """
        Normalize code for pattern matching by removing comments, whitespace variations

        Args:
            code: Raw code string

        Returns:
            Normalized code string for comparison
        """
        # Remove single-line comments
        code = re.sub(r"//.*?$", "", code, flags=re.MULTILINE)
        # Remove multi-line comments
        code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
        # Remove PHP comments (#)
        code = re.sub(r"#.*?$", "", code, flags=re.MULTILINE)
        # Normalize whitespace
        code = " ".join(code.split())
        return code.lower().strip()

    def _is_comment_or_blank(self, line: str) -> tuple[bool, str]:
        """
        Check if a line is a comment or blank line

        Args:
            line: Line content to check

        Returns:
            (is_comment_or_blank, line_type) - line_type is "comment", "blank", or "code"
        """
        stripped = line.strip()

        if not stripped:
            return (True, "blank")

        # Check for comment patterns
        if stripped.startswith("//") or stripped.startswith("#"):
            return (True, "comment")

        if stripped.startswith("/*") or stripped.startswith("*"):
            return (True, "comment")

        return (False, "code")

    def _search_vulnerable_code_in_file(
        self, file_path: str, vulnerable_code: str, search_radius: int = 50
    ) -> tuple[bool, int, str]:
        """
        Search for vulnerable code pattern in file (when line number is wrong)

        Args:
            file_path: Path to file (relative to wordpress_path)
            vulnerable_code: Reported vulnerable code to search for
            search_radius: How many lines to search around reported location

        Returns:
            (found, actual_line_number, context) or (False, -1, error_msg)
        """
        try:
            full_path = self.wordpress_path / file_path
            if not full_path.exists():
                return (False, -1, f"File not found: {file_path}")

            with open(full_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()

            # Normalize the vulnerable code pattern for matching
            normalized_target = self._normalize_code(vulnerable_code)

            # Search through file
            for i, line in enumerate(lines, 1):
                normalized_line = self._normalize_code(line)

                # Check if this line contains the vulnerable pattern
                if normalized_target and normalized_target in normalized_line:
                    return (True, i, f"Found vulnerable pattern at line {i}")

                # Also check for partial matches (for multi-line code)
                if (
                    len(normalized_target) > 20
                    and normalized_target[:20] in normalized_line
                ):
                    return (True, i, f"Found partial match at line {i}")

            return (False, -1, "Vulnerable code pattern not found in file")

        except Exception as e:
            return (False, -1, f"Error searching file: {e}")

    def _pre_verify_finding(self, finding: Dict) -> Dict:
        """
        Pre-verification checks to detect issues BEFORE calling Claude

        This catches common problems:
        - Reported line is a comment/blank line
        - Vulnerable code doesn't match reported line
        - File doesn't exist

        Returns:
            Finding enriched with pre_verification_warning if issues detected
        """
        file_path = finding.get("file", "")
        line_number = finding.get("line")
        vulnerable_code = finding.get("vulnerable_code", "")

        warnings = []

        try:
            # Check if it's a pattern path (merged findings)
            if "[" in file_path and "|" in file_path and "]" in file_path:
                warnings.append(
                    {
                        "type": "merged_finding",
                        "message": "This is a merged finding representing multiple files",
                    }
                )
                return {**finding, "pre_verification_warnings": warnings}

            full_path = self.wordpress_path / file_path
            if not full_path.exists():
                warnings.append(
                    {
                        "type": "file_not_found",
                        "message": f"File does not exist: {file_path}",
                    }
                )
                return {**finding, "pre_verification_warnings": warnings}

            # Read the file
            with open(full_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()

            # Check if line number is valid
            if line_number and (line_number < 1 or line_number > len(lines)):
                warnings.append(
                    {
                        "type": "invalid_line_number",
                        "message": f"Line {line_number} is out of range (file has {len(lines)} lines)",
                    }
                )
                return {**finding, "pre_verification_warnings": warnings}

            # Check if reported line is a comment or blank
            if line_number:
                actual_line = lines[line_number - 1]
                is_comment, line_type = self._is_comment_or_blank(actual_line)

                if is_comment:
                    warnings.append(
                        {
                            "type": "line_is_" + line_type,
                            "message": f"Reported line {line_number} is a {line_type} line: '{actual_line.strip()}'",
                            "actual_line": actual_line.strip(),
                        }
                    )

                    # Try to find the actual vulnerable code
                    if vulnerable_code:
                        found, actual_line_num, context = (
                            self._search_vulnerable_code_in_file(
                                file_path, vulnerable_code, search_radius=50
                            )
                        )
                        if found:
                            warnings.append(
                                {
                                    "type": "code_found_elsewhere",
                                    "message": f"Vulnerable code found at line {actual_line_num} instead",
                                    "suggested_line": actual_line_num,
                                    "context": context,
                                }
                            )
                        else:
                            warnings.append(
                                {
                                    "type": "code_not_found",
                                    "message": context,
                                }
                            )

        except Exception as e:
            warnings.append(
                {
                    "type": "pre_verification_error",
                    "message": f"Error during pre-verification: {e}",
                }
            )

        if warnings:
            return {**finding, "pre_verification_warnings": warnings}

        return finding

    def _extract_code_snippet(
        self, file_path: str, line_number: int = None, context_lines: int = 20
    ) -> str:
        """
        Extract code snippet from file for verification

        Args:
            file_path: Path to file (relative to wordpress_path)
            line_number: Specific line number to focus on
            context_lines: Number of lines before/after to include
        """
        try:
            # FIX: Detect if this is a PATTERN PATH from deduplication (e.g., "path/[file1|file2|file3]/index.php")
            # Pattern paths use brackets and pipes to represent multiple merged findings
            # These cannot be read as literal file paths
            if "[" in file_path and "|" in file_path and "]" in file_path:
                return f"[Merged finding - pattern path: {file_path}]\n\nThis represents MULTIPLE files that were merged during deduplication. Each individual file in the pattern was found by specialists. Pattern paths indicate consistent vulnerability across multiple components."

            full_path = self.wordpress_path / file_path
            if not full_path.exists():
                return f"[File not found: {file_path}]"

            with open(full_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()

            if line_number is None:
                # Return first N lines if no specific line mentioned
                snippet = "".join(lines[:50])
                return f"```php\n{snippet}\n```\n[Showing first 50 lines of {len(lines)} total]"

            # Extract context around specific line
            start = max(0, line_number - context_lines)
            end = min(len(lines), line_number + context_lines)

            snippet_lines = []
            for i in range(start, end):
                prefix = ">>>" if i == line_number - 1 else "   "
                snippet_lines.append(f"{prefix} {i + 1:4d} | {lines[i]}")

            snippet = "".join(snippet_lines)
            return f"```php\n{snippet}```\n[Lines {start + 1}-{end} of {len(lines)} total. Line {line_number} marked with >>>]"

        except Exception as e:
            return f"[Error reading {file_path}: {e}]"

    def run_triage(self, raw_findings: List[Dict]) -> Dict:
        """
        Run 3-phase triage with parallel deep verification

        PHASE 1: Deduplication (1 call) - 134 → ~120
        PHASE 2: Parallel Verification (12 calls, 4 parallel) - WITH CODE
        PHASE 3: Classification (1 call) - Auto-fix safety
        """
        self._log("=" * 80, "info")
        self._log("PHASE 5: INTELLIGENT TRIAGE V3 (PARALLEL DEEP VERIFICATION)", "info")
        self._log("=" * 80, "info")
        self._log(f"Input: {len(raw_findings)} findings", "info")
        self._log(
            "Strategy: Dedup → Parallel verification WITH CODE → Classification", "info"
        )
        self._log("", "info")

        start_time = time.time()

        # PHASE 1: DEDUPLICATION
        self._log("[PHASE 1/3] Deduplication...", "progress")
        unique_findings = self._run_deduplication(raw_findings)

        if not unique_findings:
            self._log("Deduplication failed", "error")
            return self._create_error_result("Deduplication failed")

        dedup_time = (time.time() - start_time) / 60
        self._log(
            f"  Deduplicated: {len(raw_findings)} → {len(unique_findings)} unique ({dedup_time:.1f} min)",
            "success",
        )
        self._log("", "info")

        # PHASE 2: PARALLEL DEEP VERIFICATION WITH CODE CONTEXT
        phase2_start = time.time()
        self._log(
            "[PHASE 2/3] Parallel Deep Verification (with code snippets)...", "progress"
        )
        verified_findings = self._run_parallel_verification(unique_findings)

        # Separate by status
        confirmed = [
            f for f in verified_findings if f.get("verification_status") == "CONFIRMED"
        ]
        false_positives = [
            f
            for f in verified_findings
            if f.get("verification_status") == "FALSE_POSITIVE"
        ]
        uncertain = [
            f for f in verified_findings if f.get("verification_status") == "UNCERTAIN"
        ]

        phase2_time = (time.time() - phase2_start) / 60
        self._log(
            f"  Verified: {len(confirmed)} confirmed, {len(false_positives)} false positives, {len(uncertain)} uncertain ({phase2_time:.1f} min)",
            "success",
        )
        self._log("", "info")

        # PHASE 3: AUTO-FIX CLASSIFICATION (only for confirmed findings)
        phase3_start = time.time()
        self._log("[PHASE 3/3] Auto-fix Classification...", "progress")
        classified_findings = self._run_classification(confirmed)

        # Separate by auto-fix classification
        auto_fix_safe = [
            f
            for f in classified_findings
            if f.get("auto_fix_classification") == "AUTO_FIX_SAFE"
        ]
        manual_review = [
            f
            for f in classified_findings
            if f.get("auto_fix_classification") == "MANUAL_REVIEW"
        ]
        do_not_fix = [
            f
            for f in classified_findings
            if f.get("auto_fix_classification") == "DO_NOT_AUTO_FIX"
        ]

        phase3_time = (time.time() - phase3_start) / 60
        self._log(
            f"  Classified: {len(auto_fix_safe)} auto-fix, {len(manual_review)} manual review, {len(do_not_fix)} do not fix ({phase3_time:.1f} min)",
            "success",
        )
        self._log("", "info")

        # Calculate total time
        total_time_minutes = (time.time() - start_time) / 60

        # COMPONENT GROUPING: Run on TRIAGED findings (verified + uncertain)
        # This ensures component grouping reflects only real vulnerabilities, not false positives
        components = {}
        isolated_issues = []

        try:
            self._log("  Running component grouping on triaged findings...", "info")
            from component_grouper import ComponentGrouper

            component_grouper = ComponentGrouper(str(self.wordpress_path))

            # Group ONLY verified findings (confirmed vulnerabilities)
            # Uncertain findings need manual review, so group them too
            all_verified_findings = confirmed + uncertain

            component_report = component_grouper.group_findings_by_component(
                all_verified_findings
            )

            components = component_report.get("components", {})
            isolated_issues = component_report.get("isolated_issues", [])

            self._log(
                f"  ✅ Component grouping complete: {len(components.get('malware', []))} malware, "
                f"{len(components.get('vulnerable', []))} vulnerable, "
                f"{len(components.get('low_risk', []))} low_risk",
                "success",
            )

            # VALIDATION: Ensure component grouping integrity
            component_summary = component_report.get("summary", {})
            total_grouped = component_summary.get("total_issues", 0)
            expected_count = len(confirmed) + len(uncertain)

            if total_grouped != expected_count:
                self._log(
                    f"  ⚠️  WARNING: Component grouping count mismatch! "
                    f"Expected {expected_count}, got {total_grouped}",
                    "warning",
                )

            # Validate verified/uncertain counts match
            total_verified_in_components = component_summary.get("total_verified", 0)
            total_uncertain_in_components = component_summary.get("total_uncertain", 0)

            if total_verified_in_components != len(confirmed):
                self._log(
                    f"  ⚠️  WARNING: Verified count mismatch! "
                    f"Expected {len(confirmed)}, got {total_verified_in_components}",
                    "warning",
                )

            if total_uncertain_in_components != len(uncertain):
                self._log(
                    f"  ⚠️  WARNING: Uncertain count mismatch! "
                    f"Expected {len(uncertain)}, got {total_uncertain_in_components}",
                    "warning",
                )

        except Exception as e:
            self._log(
                f"  Warning: Component grouping failed (non-fatal): {e}",
                "warning",
            )
            # Continue with empty component data

        # Create final triage report
        triage_report = {
            "triage_metadata": {
                "timestamp": datetime.now().isoformat(),
                "total_time_minutes": round(total_time_minutes, 2),
                "wordpress_path": str(self.wordpress_path),
                "version": "V3_PARALLEL_DEEP_VERIFICATION",
            },
            "summary": {
                "original_findings": len(raw_findings),
                "after_deduplication": len(unique_findings),
                "duplicates_removed": len(raw_findings) - len(unique_findings),
                "verified_findings": len(confirmed),
                "false_positives": len(false_positives),
                "uncertain": len(uncertain),
                "auto_fix_safe": len(auto_fix_safe),
                "manual_review": len(manual_review),
                "do_not_auto_fix": len(do_not_fix),
                "efficiency_gain_percent": round(
                    (len(raw_findings) - len(unique_findings))
                    / len(raw_findings)
                    * 100,
                    1,
                )
                if raw_findings
                else 0,
                # Component counts for UI display
                "malware_components": len(components.get("malware", [])),
                "vulnerable_components": len(components.get("vulnerable", [])),
                "low_risk_components": len(components.get("low_risk", [])),
                # TRANSPARENCY: Include component summary from grouper
                "component_summary": component_report.get("summary", {}),
            },
            "verified_findings": classified_findings,
            "false_positives": false_positives,
            "uncertain_findings": uncertain,
            "auto_fix_ready": auto_fix_safe,
            "manual_review_required": manual_review,
            "do_not_auto_fix": do_not_fix,
            "action_plan": None,
            # CRITICAL: Preserve component grouping data from original report
            "components": components,
            "isolated_issues": isolated_issues,
        }

        # Save final triage report
        with open(self.final_triage_report, "w", encoding="utf-8") as f:
            json.dump(triage_report, f, indent=2)

        self._log("=" * 80, "info")
        self._log("PHASE 5 COMPLETE!", "success")
        self._log("=" * 80, "info")
        self._log(f"Results:", "info")
        self._log(f"  Original: {len(raw_findings)} findings", "info")
        self._log(
            f"  Unique: {len(unique_findings)} (↓{triage_report['summary']['efficiency_gain_percent']}%)",
            "info",
        )
        self._log(f"  Confirmed: {len(confirmed)} verified", "info")
        self._log(
            f"  Auto-fix ready: {len(auto_fix_safe)} ({round(len(auto_fix_safe) / len(confirmed) * 100 if confirmed else 0, 1)}%)",
            "info",
        )
        self._log(f"  Total time: {round(total_time_minutes, 1)} minutes", "info")
        self._log("", "info")

        return triage_report

    def _run_deduplication(self, raw_findings: List[Dict]) -> List[Dict]:
        """
        PHASE 1: Deterministic Client-Side Deduplication

        Strategy:
        1. Group by (file, line, vulnerability_type) - these define a unique vulnerability
        2. Merge findings with same key (keep first, note duplicates)
        3. Fast, reliable, deterministic - no AI needed
        """
        if not raw_findings:
            return raw_findings

        self._log(
            f"  Running client-side deduplication on {len(raw_findings)} findings...",
            "progress",
        )

        # Group findings by unique key: (file, line, category/type)
        seen = {}
        unique_findings = []
        duplicates_removed = 0

        for finding in raw_findings:
            # Create unique key from file, line, and vulnerability type
            file_path = finding.get("file", "unknown")
            line = finding.get("line", 0)

            # Determine vulnerability type from multiple possible fields
            vuln_type = (
                finding.get("category")
                or finding.get("type")
                or finding.get("specialist")
                or finding.get("id", "").split("-")[0]  # e.g., "SQLi-001" -> "SQLi"
            )

            # Create composite key
            key = (file_path, line, vuln_type)

            if key not in seen:
                # First occurrence - keep it
                seen[key] = finding
                unique_findings.append(finding)
            else:
                # Duplicate found - track it
                duplicates_removed += 1
                original = seen[key]

                # Merge information from duplicate into original
                if "duplicate_ids" not in original:
                    original["duplicate_ids"] = []

                duplicate_id = finding.get("id", "UNKNOWN")
                original["duplicate_ids"].append(duplicate_id)

                # Log the duplicate
                self._log(
                    f"    Duplicate: {finding.get('id')} at {file_path}:{line} "
                    f"(same as {original.get('id')})",
                    "info",
                )

        self._log(
            f"  ✅ Deduplication: {len(raw_findings)} → {len(unique_findings)} unique "
            f"({duplicates_removed} duplicates removed)",
            "success",
        )

        # Save deduplication report for transparency
        debug_file = self.report_dir / "deduplication-report.json"
        try:
            with open(debug_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "method": "client-side-deterministic",
                        "input_count": len(raw_findings),
                        "output_count": len(unique_findings),
                        "duplicates_removed": duplicates_removed,
                        "duplicate_groups": [
                            {
                                "original_id": f.get("id"),
                                "file": f.get("file"),
                                "line": f.get("line"),
                                "duplicate_ids": f.get("duplicate_ids", []),
                            }
                            for f in unique_findings
                            if "duplicate_ids" in f
                        ],
                    },
                    f,
                    indent=2,
                )
        except Exception as e:
            self._log(f"Failed to save deduplication report: {e}", "warning")

        return unique_findings

    def _run_deduplication_AI_BACKUP(self, raw_findings: List[Dict]) -> List[Dict]:
        """
        BACKUP: AI-based deduplication (DISABLED - replaced by deterministic client-side)

        This was causing issues with large finding sets (truncation).
        Kept for reference only.
        """
        # Load deduplication prompt
        prompt_path = self.prompts_dir / "15-deduplication-specialist.txt"
        if not prompt_path.exists():
            self._log(f"Deduplication prompt not found: {prompt_path}", "warning")
            return raw_findings

        with open(prompt_path, "r", encoding="utf-8") as f:
            prompt_template = f.read()

        # Prepare prompt
        findings_json = json.dumps(raw_findings, indent=2)
        prompt = prompt_template.replace("{{wordpress_path}}", str(self.wordpress_path))
        prompt += f"\n\nFINDINGS TO DEDUPLICATE:\n{findings_json}\n"

        self._log(
            f"  Invoking Claude for deduplication of {len(raw_findings)} findings...",
            "progress",
        )
        response = self._invoke_claude(prompt, timeout=600)

        # CRITICAL DEBUG: Save all dedup responses for quality analysis
        debug_file = self.report_dir / "debug_deduplication_response.txt"
        try:
            with open(debug_file, "w", encoding="utf-8") as f:
                f.write("=== DEDUPLICATION AGENT EXECUTION REPORT ===\n\n")
                f.write(f"Input Findings: {len(raw_findings)}\n")
                f.write(f"Response Received: {response is not None}\n")
                f.write(
                    f"Response Length: {len(response) if response else 0} chars\n\n"
                )
                if response:
                    f.write("=== RAW CLAUDE RESPONSE ===\n")
                    f.write(response)
                    f.write("\n\n")
                else:
                    f.write("!!! RESPONSE WAS EMPTY OR NONE !!!\n")
        except Exception as e:
            self._log(f"Failed to save dedup debug file: {e}", "warning")

        if not response:
            self._log("  Dedup agent returned empty response", "error")
            return raw_findings

        # Parse response
        try:
            # Extract JSON from markdown-wrapped response
            json_content = response.strip()

            # Remove markdown code fences if present
            if "```json" in json_content:
                json_start = json_content.find("```json") + 7
                json_end = json_content.find("```", json_start)
                if json_end != -1:
                    json_content = json_content[json_start:json_end].strip()
            elif json_content.startswith("```"):
                # Generic code fence
                first_newline = json_content.find("\n")
                if first_newline != -1:
                    json_content = json_content[first_newline + 1 :]
                    json_end = json_content.find("```")
                    if json_end != -1:
                        json_content = json_content[:json_end].strip()

            # DEBUG: Save extraction result
            with open(debug_file, "a", encoding="utf-8") as f:
                f.write("=== JSON EXTRACTION RESULT ===\n")
                f.write(f"Extracted: {json_content is not None}\n")
                f.write(
                    f"Extraction Length: {len(json_content) if json_content else 0} chars\n"
                )
                f.write(
                    f"First 200 chars: {json_content[:200] if json_content else 'EMPTY'}\n\n"
                )

            parsed = json.loads(json_content)

            # DEBUG: Save parsed structure
            with open(debug_file, "a", encoding="utf-8") as f:
                f.write("=== PARSED JSON STRUCTURE ===\n")
                f.write(f"Keys Found: {list(parsed.keys())}\n")
                f.write(f"Parsing: SUCCESS\n\n")

            # Support multiple field names that Claude might use
            if "unique_findings" in parsed:
                output_count = len(parsed["unique_findings"])
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write(f"=== DEDUPLICATION RESULT ===\n")
                    f.write(f"Output Findings: {output_count}\n")
                    f.write(f"Duplicates Removed: {len(raw_findings) - output_count}\n")
                    f.write(f"Status: SUCCESS\n")
                return parsed["unique_findings"]
            elif "deduplicated_findings" in parsed:
                # FIX: Claude often returns this field name - accept it!
                output_count = len(parsed["deduplicated_findings"])
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write(f"=== DEDUPLICATION RESULT ===\n")
                    f.write(f"Output Findings: {output_count}\n")
                    f.write(f"Duplicates Removed: {len(raw_findings) - output_count}\n")
                    f.write(f"Status: SUCCESS (using 'deduplicated_findings')\n")
                self._log(
                    f"  Deduplicated: {len(raw_findings)} → {output_count} unique ({len(raw_findings) - output_count} duplicates removed)",
                    "success",
                )
                return parsed["deduplicated_findings"]
            elif "findings" in parsed:
                output_count = len(parsed["findings"])
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write(f"=== DEDUPLICATION RESULT ===\n")
                    f.write(f"Output Findings: {output_count}\n")
                    f.write(f"Duplicates Removed: {len(raw_findings) - output_count}\n")
                    f.write(f"Status: SUCCESS (using 'findings')\n")
                return parsed["findings"]
            else:
                self._log(
                    f"Unexpected dedup response format: {list(parsed.keys())}",
                    "warning",
                )
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write(f"=== DEDUPLICATION RESULT ===\n")
                    f.write(f"Status: FAILED - Unexpected format\n")
                    f.write(
                        f"Expected keys: 'unique_findings', 'deduplicated_findings', or 'findings'\n"
                    )
                    f.write(f"Actual keys: {list(parsed.keys())}\n")
                return raw_findings

        except Exception as e:
            self._log(f"  Deduplication parsing failed: {e}", "error")
            with open(debug_file, "a", encoding="utf-8") as f:
                f.write(f"=== DEDUPLICATION RESULT ===\n")
                f.write(f"Status: FAILED - Exception\n")
                f.write(f"Error: {str(e)}\n")
            return raw_findings

    def _run_parallel_verification(self, unique_findings: List[Dict]) -> List[Dict]:
        """
        PHASE 2: Parallel deep verification WITH CODE CONTEXT

        Split findings into batches of 10, verify each batch in parallel
        """
        batch_size = 10
        batches = [
            unique_findings[i : i + batch_size]
            for i in range(0, len(unique_findings), batch_size)
        ]

        self._log(
            f"  Split into {len(batches)} batches of ~{batch_size} findings each",
            "info",
        )
        self._log(
            f"  Running {self.max_workers} verification agents in parallel...",
            "progress",
        )

        verified_results = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all batch verification tasks
            future_to_batch = {
                executor.submit(self._verify_batch, batch, batch_idx): batch_idx
                for batch_idx, batch in enumerate(batches)
            }

            # Collect results as they complete
            completed = 0
            for future in as_completed(future_to_batch):
                batch_idx = future_to_batch[future]
                try:
                    batch_results = future.result()
                    verified_results.extend(batch_results)
                    completed += 1
                    self._log(
                        f"    Batch {batch_idx + 1}/{len(batches)} complete ({completed}/{len(batches)} total)",
                        "info",
                    )
                except Exception as e:
                    self._log(f"    Batch {batch_idx + 1} failed: {e}", "error")
                    # Add findings as UNCERTAIN on failure
                    batch = batches[batch_idx]
                    verified_results.extend(
                        [
                            {
                                **finding,
                                "verification_status": "UNCERTAIN",
                                "verification_confidence": 0,
                                "reasoning": f"Verification failed: {e}",
                            }
                            for finding in batch
                        ]
                    )

        return verified_results

    def _verify_batch(self, batch: List[Dict], batch_idx: int) -> List[Dict]:
        """
        Verify a batch of ~10 findings WITH CODE SNIPPETS

        This is the KEY IMPROVEMENT - agent sees actual vulnerable code!
        ENHANCED: Now includes pre-verification checks to detect line number issues
        """
        # PHASE 1: Pre-verification checks (detect line number issues)
        enriched_batch = []
        pre_verification_stats = {
            "line_is_comment": 0,
            "line_is_blank": 0,
            "code_found_elsewhere": 0,
            "code_not_found": 0,
            "total_warnings": 0,
        }

        for finding in batch:
            # Run pre-verification to detect common issues
            pre_verified_finding = self._pre_verify_finding(finding)

            file_path = pre_verified_finding.get("file", "")
            line = pre_verified_finding.get("line")

            # Check if pre-verification found issues
            warnings = pre_verified_finding.get("pre_verification_warnings", [])

            # Track statistics
            if warnings:
                pre_verification_stats["total_warnings"] += len(warnings)
                for warning in warnings:
                    warning_type = warning.get("type", "")
                    if warning_type in pre_verification_stats:
                        pre_verification_stats[warning_type] += 1

            # If line is comment/blank but code found elsewhere, use the corrected line
            adjusted_line = line
            for warning in warnings:
                if warning.get("type") == "code_found_elsewhere":
                    adjusted_line = warning.get("suggested_line", line)
                    # Log the correction
                    self._log(
                        f"    ⚠️  {finding.get('id', 'Unknown')}: Line {line} → {adjusted_line} (found actual code)",
                        "warning",
                    )
                    break

            # Extract code snippet (using adjusted line if found)
            code_snippet = self._extract_code_snippet(
                file_path, adjusted_line, context_lines=15
            )

            enriched_finding = {**pre_verified_finding, "code_snippet": code_snippet}
            enriched_batch.append(enriched_finding)

        # Log pre-verification summary
        if pre_verification_stats["total_warnings"] > 0:
            self._log(
                f"  Pre-verification warnings: {pre_verification_stats['total_warnings']} "
                f"(comment: {pre_verification_stats['line_is_comment']}, "
                f"blank: {pre_verification_stats['line_is_blank']}, "
                f"found elsewhere: {pre_verification_stats['code_found_elsewhere']}, "
                f"not found: {pre_verification_stats['code_not_found']})",
                "info",
            )

        # Create verification prompt
        prompt = f"""You are a CONSERVATIVE security verification expert. Your task is to verify {len(batch)} security findings.

🔒 SECURITY-FIRST PHILOSOPHY:
When in doubt about a security finding, DEFAULT TO CONFIRMED.
It's better to show developers a potential issue than miss a real vulnerability.

CRITICAL: You have been provided with ACTUAL CODE SNIPPETS from the files. Use these to make accurate verdicts.

⚠️ PRE-VERIFICATION WARNINGS:
Some findings have pre_verification_warnings that indicate line number issues:
- "line_is_comment" or "line_is_blank": The specialist reported a line that is a comment/blank
- "code_found_elsewhere": The actual vulnerable code was found at a different line
- "code_not_found": The vulnerable code pattern was not found in the file

🔒 HANDLING LINE NUMBER ISSUES (CONSERVATIVE APPROACH):
When a finding has pre_verification_warnings:
1. **DEFAULT TO CONFIRMED or UNCERTAIN** - DO NOT mark as FALSE_POSITIVE unless code is clearly safe
2. If "code_found_elsewhere" warning exists, the code snippet has been adjusted to show the actual location
3. If "code_not_found" warning exists, be VERY CONSERVATIVE:
   - The specialist may have found a real vulnerability but with wrong line numbers
   - Mark as UNCERTAIN (not FALSE_POSITIVE) unless you can definitively prove it's safe
   - Explain in reasoning that manual developer review is needed
4. **NEVER mark as FALSE_POSITIVE just because of a line mismatch**

For EACH finding - YOU MUST PROVIDE STEP-BY-STEP ANALYSIS:
1. Check if finding has pre_verification_warnings - if yes, follow conservative approach above
2. Read the code snippet carefully
3. **REQUIRED STEP-BY-STEP THINKING** (you MUST provide ALL steps):
   a) What does the code snippet show?
   b) What vulnerability indicators are present?
   c) Are there any security protections visible (escaping, sanitization, capability checks)?
   d) If there are pre_verification_warnings, how does this affect the assessment?
   e) What is your confidence level and WHY?
   f) Final classification with reasoning
4. Provide verification_status: "CONFIRMED" | "FALSE_POSITIVE" | "UNCERTAIN"
5. Provide verification_confidence: 0-100
6. Provide reasoning: Your complete step-by-step analysis from step 3 (minimum 4 sentences)

🔒 CONSERVATIVE GUIDELINES (SECURITY-FIRST):

**CONFIRMED** (50-100% confidence) - DEFAULT WHEN UNSURE:
- You can SEE potentially vulnerable code in the snippet
- SQL injection: Direct concatenation, questionable prepare() usage, dynamic table/column names
- XSS: Output without CLEAR escaping (esc_html, esc_attr, esc_js, esc_url)
- Malware: base64_decode, eval, create_function, suspicious obfuscation
- Auth bypass: Missing/unclear capability checks or nonce verification
- File operations: User-controlled paths, missing sanitization
- **ANY security concern visible in the code**
- **Findings with pre_verification_warnings but visible security concerns**
- **WHEN IN DOUBT, mark as CONFIRMED** (let developers verify)

**FALSE_POSITIVE** (95-100% confidence) - ONLY OBVIOUS SAFE CASES:
- Code is CLEARLY and OBVIOUSLY properly sanitized/escaped
- Definite false alarm (e.g., hardcoded test data in comments, example code)
- Context CLEARLY shows it's safe (strict admin-only with proper checks, constants only)
- **IMPORTANT:** Only use this when you are HIGHLY CONFIDENT (>95%) it's safe
- **Requires substantial reasoning explaining WHY you're confident**
- **NEVER use for findings with pre_verification_warnings unless absolutely certain**

**UNCERTAIN** (40-60% confidence) - USE FOR LINE NUMBER ISSUES:
- Code snippet is incomplete/truncated AND shows NO vulnerability indicators
- Genuinely cannot determine without seeing imports or other files
- **Findings with "code_not_found" pre_verification_warnings** (specialist may be right but we can't confirm)
- **Findings with line_is_comment/blank warnings where actual code is unclear**
- **Use for cases where line numbers don't match and we need manual developer review**
- **Requires explanation of what specific information is missing**

⚠️ CRITICAL OUTPUT FORMAT REQUIREMENTS ⚠️

YOU MUST OUTPUT **ONLY** VALID JSON - NOTHING ELSE!

❌ DO NOT OUTPUT:
- Markdown formatting (## headings, **bold**, bullet points, etc.)
- Explanatory text before or after the JSON
- "Here's the verification report..." or similar prose
- Status messages like "## 🔒 SECURITY VERIFICATION COMPLETE"
- Any text outside the JSON structure

✅ CORRECT OUTPUT:
{{
  "findings": [
    {{
      "id": "original-finding-id",
      "verification_status": "CONFIRMED",
      "verification_confidence": 95,
      "reasoning": "Line 47 shows direct SQL concatenation of $_GET['id'] without prepare(). Clear SQL injection."
    }}
  ]
}}

❌ WRONG OUTPUT (DO NOT DO THIS):
## Security Verification Complete
The findings have been verified...
{{
  "findings": [...]
}}

⚠️ YOUR ENTIRE RESPONSE MUST BE PARSEABLE AS JSON. START WITH {{ AND END WITH }}.
⚠️ ANY TEXT OUTSIDE THE JSON WILL CAUSE SYSTEM FAILURE AND MARK ALL FINDINGS AS UNCERTAIN.

FINDINGS TO VERIFY (with code snippets):
{json.dumps(enriched_batch, indent=2)}

REMINDER: Output ONLY the JSON object. No markdown. No explanations. Just the JSON.
"""

        response = self._invoke_claude(prompt, timeout=300)

        if not response:
            # Fallback: mark all as UNCERTAIN
            self._log(
                f"  Batch {batch_idx + 1}: Empty response from Claude CLI", "warning"
            )
            return [
                {
                    **finding,
                    "verification_status": "UNCERTAIN",
                    "verification_confidence": 0,
                    "triage_reasoning": "Verification timeout - Claude CLI returned empty response",
                }
                for finding in batch
            ]

        # Parse response
        try:
            from audit_orchestrator import AuditOrchestrator

            temp_orch = AuditOrchestrator(".", "temp")
            json_content = temp_orch._extract_json_from_markdown(response)

            # CRITICAL DEBUG: Save ALL batch responses for quality analysis
            debug_file = self.report_dir / f"debug_batch_{batch_idx + 1}_response.txt"
            try:
                with open(debug_file, "w", encoding="utf-8") as f:
                    f.write(
                        f"=== VERIFICATION BATCH {batch_idx + 1} EXECUTION REPORT ===\n\n"
                    )
                    f.write(f"Batch Size: {len(batch)} findings\n")
                    f.write(f"Response Received: {response is not None}\n")
                    f.write(f"Response Length: {len(response)} chars\n\n")
                    f.write("=== RAW CLAUDE RESPONSE ===\n")
                    f.write(response)
                    f.write("\n\n=== JSON EXTRACTION RESULT ===\n")
                    f.write(f"Extracted: {json_content is not None}\n")
                    f.write(
                        f"Extraction Length: {len(json_content) if json_content else 0} chars\n"
                    )
                    if not json_content or json_content.strip() == "":
                        f.write("!!! EXTRACTION FAILED - EMPTY RESULT !!!\n")
                    f.write("\n")
            except Exception as e:
                self._log(
                    f"Failed to save batch {batch_idx + 1} debug file: {e}", "warning"
                )

            parsed = json.loads(json_content)
            verified_findings = parsed.get("findings", [])

            # Merge verification results back with original findings
            result = []
            for orig_finding in batch:
                # Find matching verified finding
                verified = next(
                    (
                        v
                        for v in verified_findings
                        if v.get("id") == orig_finding.get("id")
                    ),
                    None,
                )

                if verified:
                    # CRITICAL FIX: Preserve specialist confidence for malware/backdoors
                    # Specialists like PHP Malware Detection have forensic analysis with 95-100% confidence
                    # Triage agent should NOT override this - it should preserve and validate it

                    original_confidence = orig_finding.get(
                        "confidence"
                    )  # From specialist
                    original_category = orig_finding.get("category", "").lower()
                    original_suspicion = orig_finding.get("suspicion_score", 0)

                    # Check if this is a high-confidence malware/backdoor finding
                    is_high_confidence_malware = (
                        original_confidence is not None
                        and self._normalize_severity(original_confidence) >= 95
                        and original_category
                        in [
                            "backdoor",
                            "malware",
                            "eval_backdoor",
                            "webshell",
                            "trojan",
                            "fake_plugin",
                        ]
                    )

                    if is_high_confidence_malware:
                        # PRESERVE specialist confidence and force CONFIRMED status
                        status = "CONFIRMED"
                        confidence = original_confidence  # USE SPECIALIST CONFIDENCE!
                        reasoning = (
                            f"Malware specialist identified with {original_confidence}% confidence. Category: {original_category}. "
                            + f"Suspicion indicators: {orig_finding.get('suspicion_score', 'N/A')}/100. "
                            + f"This is confirmed malware based on forensic analysis by the specialist."
                        )

                        self._log(
                            f"✓ Preserved {orig_finding.get('id')}: Malware with {original_confidence}% confidence → CONFIRMED",
                            "success",
                        )
                    else:
                        # Normal triage flow for non-malware findings
                        status = verified.get(
                            "verification_status", "CONFIRMED"
                        )  # DEFAULT TO CONFIRMED
                        confidence = verified.get("verification_confidence", 60)
                        reasoning = verified.get("reasoning", "")

                        # CRITICAL VALIDATION: Reasoning must be substantial (min 20 chars)
                        if not reasoning or len(reasoning.strip()) < 20:
                            # Missing or too-short reasoning - FORCE TO CONFIRMED for security
                            self._log(
                                f"⚠️  Finding {orig_finding.get('id')}: Missing/weak reasoning - forcing to CONFIRMED",
                                "warning",
                            )
                            status = "CONFIRMED"
                            confidence = max(confidence, 60)  # Minimum 60% confidence
                            reasoning = f"[AUTO-CONFIRMED: Insufficient triage reasoning provided. Original status: {verified.get('verification_status', 'N/A')}. For security, defaulting to CONFIRMED for developer review.]"

                    result.append(
                        {
                            **orig_finding,
                            "verification_status": status,
                            "verification_confidence": confidence,
                            "triage_reasoning": reasoning,  # Use triage_reasoning for clarity
                        }
                    )
                else:
                    # No verification result found - DEFAULT TO CONFIRMED
                    result.append(
                        {
                            **orig_finding,
                            "verification_status": "CONFIRMED",  # CONSERVATIVE - default to CONFIRMED
                            "verification_confidence": 50,
                            "triage_reasoning": "[AUTO-CONFIRMED: No verification result found from triage agent. For security, defaulting to CONFIRMED for developer review.]",
                        }
                    )

            return result

        except Exception as e:
            # Track retry attempts using batch_idx encoding (add 1000 per retry)
            retry_attempt = batch_idx // 1000 if batch_idx >= 1000 else 0
            actual_batch_idx = batch_idx % 1000
            MAX_RETRIES = 2

            self._log(
                f"  Batch {actual_batch_idx + 1} parsing failed (attempt {retry_attempt + 1}/{MAX_RETRIES + 1}): {e}",
                "error",
            )

            # DEBUG: Save exception details
            debug_file = (
                self.report_dir / f"debug_batch_{actual_batch_idx + 1}_response.txt"
            )
            try:
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write(f"=== PARSING RESULT (Attempt {retry_attempt + 1}) ===\n")
                    f.write(f"Status: FAILED\n")
                    f.write(f"Exception Type: {type(e).__name__}\n")
                    f.write(f"Exception Message: {str(e)}\n")
            except:
                pass

            # RETRY LOGIC: Retry before falling back
            if retry_attempt < MAX_RETRIES:
                self._log(
                    f"  🔄 Retrying batch {actual_batch_idx + 1}... (attempt {retry_attempt + 2}/{MAX_RETRIES + 1})",
                    "info",
                )
                time.sleep(2)
                # Encode retry attempt in batch_idx
                return self._verify_batch(
                    batch, (retry_attempt + 1) * 1000 + actual_batch_idx
                )

            self._log(
                f"  ⚠️ Batch {actual_batch_idx + 1} failed after {MAX_RETRIES + 1} attempts, applying fallback",
                "warning",
            )

            try:
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write(
                        f"\nFallback: Applying malware preservation logic after {MAX_RETRIES + 1} failed attempts\n"
                    )
            except:
                pass

            # CRITICAL FIX: When batch parsing fails, preserve malware specialist confidence
            # Don't downgrade 100% malware to 0% just because JSON parsing failed!
            result = []
            malware_preserved = 0
            uncertain_count = 0

            for finding in batch:
                original_confidence = finding.get("confidence", 0)
                original_category = finding.get("category", "").lower()

                # Check if this is high-confidence malware
                is_malware = self._normalize_severity(
                    original_confidence
                ) >= 95 and original_category in [
                    "backdoor",
                    "malware",
                    "eval_backdoor",
                    "webshell",
                    "trojan",
                    "fake_plugin",
                    "suspicious_file",
                ]

                if is_malware:
                    # Malware: Preserve specialist confidence and mark CONFIRMED
                    malware_preserved += 1
                    result.append(
                        {
                            **finding,
                            "verification_status": "CONFIRMED",
                            "verification_confidence": original_confidence,  # PRESERVE specialist confidence
                            "triage_reasoning": f"[FALLBACK: Batch parsing failed, but malware specialist identified with {original_confidence}% confidence. Defaulting to CONFIRMED for security.]",
                        }
                    )
                else:
                    # Non-malware: Mark UNCERTAIN due to parse error
                    uncertain_count += 1
                    result.append(
                        {
                            **finding,
                            "verification_status": "UNCERTAIN",
                            "verification_confidence": 0,
                            "triage_reasoning": f"Parse error: {e}",
                        }
                    )

            # DEBUG: Log fallback stats
            try:
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write(f"\n=== FALLBACK RESULTS ===\n")
                    f.write(f"Total findings: {len(batch)}\n")
                    f.write(f"Malware preserved: {malware_preserved}\n")
                    f.write(f"Marked uncertain: {uncertain_count}\n")
            except:
                pass

            return result

    def _run_classification(self, confirmed_findings: List[Dict]) -> List[Dict]:
        """
        PHASE 3: Auto-fix classification (only for confirmed findings)

        Much simpler now - only classifying real vulnerabilities!
        """
        if not confirmed_findings:
            return []

        prompt = f"""You are an auto-fix classification expert. Classify {len(confirmed_findings)} CONFIRMED vulnerabilities.

For EACH finding, determine auto-fix safety:

AUTO_FIX_SAFE:
- **MALWARE/BACKDOOR: ALWAYS AUTO_FIX_SAFE** (delete infected file/plugin/theme)
- **VULNERABLE PLUGIN/THEME WITH CRITICAL VULNS: AUTO_FIX_SAFE** (delete entire component)
- Simple code fix (add sanitization, escaping, validation)
- Clear, deterministic solution
- Low risk

MANUAL_REVIEW:
- Requires business logic understanding
- May affect functionality
- Needs human judgment

DO_NOT_AUTO_FIX:
- Core WordPress files
- Complex refactoring needed
- High risk of breaking site

⚠️ CRITICAL OUTPUT FORMAT REQUIREMENTS ⚠️

YOU MUST OUTPUT **ONLY** VALID JSON - NOTHING ELSE!

❌ DO NOT OUTPUT:
- Markdown formatting (## headings, **bold**, bullet points, etc.)
- Explanatory text before or after the JSON
- "Here's the classification..." or similar prose
- Status messages or summaries
- Any text outside the JSON structure

✅ CORRECT OUTPUT:
{{
  "findings": [
    {{
      "id": "original-id",
      "auto_fix_classification": "AUTO_FIX_SAFE",
      "auto_fix_confidence": 100,
      "auto_fix_reasoning": "Malicious backdoor theme. Safe to delete entire theme."
    }}
  ]
}}

⚠️ YOUR ENTIRE RESPONSE MUST BE PARSEABLE AS JSON. START WITH {{ AND END WITH }}.
⚠️ ANY TEXT OUTSIDE THE JSON WILL CAUSE SYSTEM FAILURE.

CONFIRMED FINDINGS TO CLASSIFY:
{json.dumps(confirmed_findings, indent=2)}

REMINDER: Output ONLY the JSON object. No markdown. No explanations. Just the JSON.
"""

        response = self._invoke_claude(prompt, timeout=600)

        # CRITICAL DEBUG: Save classification response for quality analysis
        debug_file = self.report_dir / "debug_classification_response.txt"
        try:
            with open(debug_file, "w", encoding="utf-8") as f:
                f.write("=== CLASSIFICATION AGENT EXECUTION REPORT ===\n\n")
                f.write(f"Input Findings (CONFIRMED only): {len(confirmed_findings)}\n")
                f.write(f"Response Received: {response is not None}\n")
                f.write(
                    f"Response Length: {len(response) if response else 0} chars\n\n"
                )
                if response:
                    f.write("=== RAW CLAUDE RESPONSE ===\n")
                    f.write(response)
                    f.write("\n\n")
                else:
                    f.write("!!! RESPONSE WAS EMPTY OR NONE !!!\n")
        except Exception as e:
            self._log(f"Failed to save classification debug file: {e}", "warning")

        if not response:
            self._log("  Classification agent returned empty response", "error")
            return confirmed_findings

        try:
            # Extract JSON from markdown-wrapped response
            json_content = response.strip()

            # Remove markdown code fences if present
            if "```json" in json_content:
                json_start = json_content.find("```json") + 7
                json_end = json_content.find("```", json_start)
                if json_end != -1:
                    json_content = json_content[json_start:json_end].strip()
            elif json_content.startswith("```"):
                # Generic code fence
                first_newline = json_content.find("\n")
                if first_newline != -1:
                    json_content = json_content[first_newline + 1 :]
                    json_end = json_content.find("```")
                    if json_end != -1:
                        json_content = json_content[:json_end].strip()

            # DEBUG: Save extraction result
            with open(debug_file, "a", encoding="utf-8") as f:
                f.write("=== JSON EXTRACTION RESULT ===\n")
                f.write(f"Extracted: {json_content is not None}\n")
                f.write(
                    f"Extraction Length: {len(json_content) if json_content else 0} chars\n"
                )
                f.write(
                    f"First 500 chars: {json_content[:500] if json_content else 'EMPTY'}\n\n"
                )

            parsed = json.loads(json_content)

            # DEBUG: Save parsed structure
            with open(debug_file, "a", encoding="utf-8") as f:
                f.write("=== PARSED JSON STRUCTURE ===\n")
                f.write(f"Keys Found: {list(parsed.keys())}\n")
                f.write(f"Parsing: SUCCESS\n\n")

            classified = parsed.get("findings", [])

            # Merge classification back with confirmed findings
            result = []
            for orig_finding in confirmed_findings:
                classified_finding = next(
                    (c for c in classified if c.get("id") == orig_finding.get("id")),
                    None,
                )

                # CRITICAL FIX: Force malware/backdoor to DELETE_IMMEDIATELY classification
                original_category = orig_finding.get("category", "").lower()
                original_confidence = orig_finding.get("confidence", 0)
                is_confirmed_malware = self._normalize_severity(
                    original_confidence
                ) >= 95 and original_category in [
                    "backdoor",
                    "malware",
                    "eval_backdoor",
                    "webshell",
                    "trojan",
                    "fake_plugin",
                    "suspicious_file",
                ]

                if is_confirmed_malware:
                    # Malware ALWAYS gets DELETE_IMMEDIATELY classification
                    result.append(
                        {
                            **orig_finding,
                            "auto_fix_classification": "AUTO_FIX_SAFE",  # Malware deletion IS auto-fixable
                            "triage_classification": "AUTO_FIX_SAFE",  # Ensure consistent classification
                            "auto_fix_confidence": 100,
                            "auto_fix_reasoning": f"Confirmed malware ({original_category}) with {original_confidence}% confidence. Entire component must be deleted immediately. Safe to auto-delete confirmed malware.",
                            "auto_fixable": True,  # FIX: Malware deletion IS auto-fixable (rm -rf malware-plugin/)
                            "requires_deletion": True,  # Special flag for UI
                        }
                    )
                elif classified_finding:
                    result.append(
                        {
                            **orig_finding,
                            "auto_fix_classification": classified_finding.get(
                                "auto_fix_classification", "MANUAL_REVIEW"
                            ),
                            "auto_fix_confidence": classified_finding.get(
                                "auto_fix_confidence", 50
                            ),
                            "auto_fix_reasoning": classified_finding.get(
                                "auto_fix_reasoning", "No reasoning"
                            ),
                        }
                    )
                else:
                    result.append(
                        {
                            **orig_finding,
                            "auto_fix_classification": "MANUAL_REVIEW",
                            "auto_fix_confidence": 50,
                            "auto_fix_reasoning": "No classification result",
                        }
                    )

            return result

        except Exception as e:
            self._log(f"  Classification parsing failed: {e}", "error")

            # DEBUG: Save exception details
            try:
                with open(debug_file, "a", encoding="utf-8") as f:
                    f.write("=== CLASSIFICATION RESULT ===\n")
                    f.write(f"Status: FAILED\n")
                    f.write(f"Exception Type: {type(e).__name__}\n")
                    f.write(f"Exception Message: {str(e)}\n")
            except:
                pass

            return confirmed_findings

    def _create_error_result(self, error_msg: str) -> Dict:
        """Create error result when triage fails"""
        return {
            "triage_metadata": {
                "timestamp": datetime.now().isoformat(),
                "error": error_msg,
            },
            "summary": {
                "original_findings": 0,
                "verified_findings": 0,
                "auto_fix_safe": 0,
            },
            "verified_findings": [],
            "auto_fix_ready": [],
        }


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(
            "Usage: python intelligent_triage_v3_parallel.py <wordpress_path> <report_dir>"
        )
        sys.exit(1)

    wordpress_path = sys.argv[1]
    report_dir = sys.argv[2]

    # Load specialist findings
    import glob

    specialist_files = glob.glob(f"{report_dir}/*-findings.json")

    all_findings = []
    for file_path in specialist_files:
        with open(file_path, "r", encoding="utf-8") as f:
            specialist_data = json.load(f)
            findings = specialist_data.get("findings", [])
            all_findings.extend(findings)

    print(
        f"Loaded {len(all_findings)} findings from {len(specialist_files)} specialists"
    )

    # Run triage
    agent = IntelligentTriageV3(wordpress_path, report_dir, max_workers=4)
    result = agent.run_triage(all_findings)

    print(f"\n✅ Triage complete! Results saved to: {agent.final_triage_report}")
