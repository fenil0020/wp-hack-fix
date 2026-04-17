#!/usr/bin/env python3
"""
THREE-STAGE AUTH SPECIALIST
============================
Reduces hallucination rate from 92% to <5% while maintaining detection accuracy.

Uses hybrid architecture:
  Stage 1: AI discovers generic auth vulnerability patterns
  Stage 2: Python matches patterns to REAL files (deterministic)
  Stage 3: AI analyzes actual file contents (content-based)

Author: Hardy (with Claude Code)
Date: October 2025
"""

import json
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from three_stage_specialist_batched import ThreeStageSpecialistBatched


class AuthThreeStageSpecialist(ThreeStageSpecialistBatched):
    """
    Three-stage auth specialist with <5% hallucination rate.

    Detects:
    - Authentication bypass (missing is_user_logged_in checks)
    - Authorization bypass (missing current_user_can checks)
    - CSRF vulnerabilities (missing nonce verification)
    - Unprotected AJAX handlers
    - Unprotected REST API endpoints
    """

    def __init__(
        self,
        wordpress_path: str,
        file_contract: dict,
        report_dir: str,
        id_generator=None,
        claude_executor=None,
    ):
        super().__init__(
            specialist_name="auth",
            wordpress_path=wordpress_path,
            file_contract=file_contract,
            report_dir=report_dir,
            id_generator=id_generator,
            claude_executor=claude_executor,
        )

    def _build_pattern_discovery_prompt(self) -> str:
        """
        Build Stage 1 prompt for discovering generic auth vulnerability patterns.

        CRITICAL: No specific filenames - only generic patterns!
        """
        return f"""
=================================================================================
THREE-STAGE AUTH SPECIALIST - STAGE 1: PATTERN DISCOVERY
=================================================================================

You are a WordPress security expert specializing in authentication and authorization vulnerabilities.

TASK: Define GENERIC vulnerability patterns for WordPress auth issues.

CRITICAL CONSTRAINTS:
DO NOT invent specific filenames or paths
DO NOT guess what files might exist
DO describe WHERE vulnerabilities typically occur (using glob patterns)
DO describe WHAT code signatures indicate vulnerabilities

TARGET VULNERABILITIES:
1. Authentication Bypass - Missing is_user_logged_in() checks
2. Authorization Bypass - Missing current_user_can() checks
3. CSRF - Missing nonce verification in forms/AJAX
4. Unprotected AJAX handlers - No check_ajax_referer()
5. Unprotected REST endpoints - No permission_callback

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "patterns": [
    {{
      "id": "AUTH-PATTERN-001",
      "vulnerability_type": "CSRF in AJAX handlers",
      "description": "AJAX endpoints missing nonce verification",
      "file_patterns": [
        "**/ajax/*.php",
        "**/*ajax*.php",
        "**/*-ajax.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "add_action('wp_ajax_",
            "add_action(\\"wp_ajax_",
            "$_POST",
            "$_GET"
          ],
          "negative_indicators": [
            "check_ajax_referer",
            "wp_verify_nonce"
          ],
          "description": "AJAX handler with POST/GET but no nonce check"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "AUTH-PATTERN-002",
      "vulnerability_type": "Missing capability checks",
      "description": "Admin actions without user capability verification",
      "file_patterns": [
        "**/admin/*.php",
        "**/*admin*.php",
        "**/includes/admin*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "add_action('admin_",
            "update_option",
            "delete_option",
            "$_POST"
          ],
          "negative_indicators": [
            "current_user_can",
            "is_admin"
          ],
          "description": "Admin handler modifying options without capability check"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "AUTH-PATTERN-003",
      "vulnerability_type": "Unprotected REST endpoints",
      "description": "REST API endpoints without permission callbacks",
      "file_patterns": [
        "**/api/*.php",
        "**/*api*.php",
        "**/*rest*.php",
        "**/includes/*route*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "register_rest_route"
          ],
          "negative_indicators": [
            "permission_callback"
          ],
          "description": "REST route without permission_callback parameter"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "AUTH-PATTERN-004",
      "vulnerability_type": "Missing authentication in user handlers",
      "description": "User data modification without authentication",
      "file_patterns": [
        "**/*user*.php",
        "**/*profile*.php",
        "**/*account*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "update_user_meta",
            "wp_update_user",
            "$_POST"
          ],
          "negative_indicators": [
            "is_user_logged_in",
            "current_user_can"
          ],
          "description": "User data modification without authentication check"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "AUTH-PATTERN-005",
      "vulnerability_type": "CSRF in form handlers",
      "description": "Form submission without nonce verification",
      "file_patterns": [
        "**/*settings*.php",
        "**/*options*.php",
        "**/*config*.php",
        "**/admin/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "if.*isset.*$_POST",
            "if.*$_POST",
            "update_option",
            "add_option"
          ],
          "negative_indicators": [
            "wp_verify_nonce",
            "check_admin_referer"
          ],
          "description": "POST handler without nonce verification"
        }}
      ],
      "severity": "HIGH"
    }}
  ]
}}

CRITICAL INSTRUCTIONS:
1. Return ONLY valid JSON (no markdown, no explanations)
2. Use glob patterns like "**/ajax/*.php" (NOT specific files like "plugin-x/ajax.php")
3. Code signatures describe WHAT to look for (NOT WHERE in specific files)
4. Focus on common WordPress auth patterns
5. Include 5-10 patterns covering main auth vulnerability types

Start JSON response now:
"""

    def _build_content_analysis_prompt(self, files: list) -> str:
        """
        Build Stage 3 prompt for analyzing actual file contents.

        This is like PHP Malware specialist - can ONLY report what it sees in actual code.
        """
        # Build file content blocks
        file_blocks = []
        for file_info in files:
            file_blocks.append(f"""
{"=" * 80}
FILE: {file_info["file"]}
PATTERN: {file_info["pattern_id"]} - {file_info["pattern"].get("vulnerability_type", "Unknown")}
LOOKING FOR: {file_info["pattern"].get("description", "Unknown")}
{"=" * 80}

{file_info["content"]}
""")

        files_content = "\n\n".join(file_blocks)

        return f"""
=================================================================================
THREE-STAGE AUTH SPECIALIST - STAGE 3: CONTENT ANALYSIS
=================================================================================

You are analyzing REAL file contents for authentication/authorization vulnerabilities.

FILES TO ANALYZE: {len(files)}

CRITICAL INSTRUCTIONS:
You have the ACTUAL file contents below - analyze them thoroughly
Report ALL authentication vulnerabilities you find in the code provided
Include EXACT code snippets from the files (with line context)
If a file has proper security checks, report NO finding for it

VULNERABILITY TYPES TO CHECK:
1. Authentication Bypass - Missing is_user_logged_in() checks
2. Authorization Bypass - Missing current_user_can() checks
3. CSRF - Missing wp_verify_nonce() or check_ajax_referer()
4. Unprotected AJAX - add_action('wp_ajax_') without nonce check
5. Unprotected REST - register_rest_route without permission_callback

FILE CONTENTS:
{files_content}

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "findings": [
    {{
      "id": "AUTH-001",
      "category": "authentication_bypass|authorization_bypass|csrf|ajax_security|rest_api_security",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "title": "Brief vulnerability title",
      "file": "exact/path/from/above.php",
      "line": 123,
      "function": "vulnerable_function_name",
      "vulnerable_code": "COMPLETE code context showing the vulnerability - include as many lines as needed to show the full function/code block with line numbers (quality over brevity)",
      "issue": "What security check is missing",
      "attack_scenario": "How this can be exploited",
      "fix": "Specific code fix needed",
      "references": ["CWE-XXX", "OWASP-XXX"]
    }}
  ]
}}

VALIDATION BEFORE RESPONDING:
Only report files analyzed above (check file path matches)
Only report code you literally see in the content
Include exact vulnerable_code snippets (not examples)
If no vulnerabilities found, return {{"findings": []}}

CRITICAL: How to extract vulnerable_code properly:
1. Identify the EXACT line number where the vulnerability exists
2. Extract the COMPLETE function or code block containing the vulnerability
3. Include sufficient context (±15-20 lines or entire function) to understand the issue
4. Include line numbers in the format "Line X: code here"
5. Ensure the reported line number actually contains the vulnerable pattern
6. If the vulnerability spans multiple lines, include ALL relevant lines
7. Quality over brevity - include as much context as needed to verify the vulnerability
8. Example format:
   Line 110: function save_data() {{
   Line 111:     // Get user input
   Line 112:     $data = $_POST['user_data'];
   Line 113:     // No validation or sanitization! ← VULNERABILITY
   Line 114:     update_option('settings', $data);
   Line 115:     return true;
   Line 116: }}
9. Do NOT report a line number if that line is a comment or unrelated code
10. Do NOT truncate code mid-function - include complete context

SEVERITY GUIDELINES:
- CRITICAL: Authentication bypass, privilege escalation, public admin access
- HIGH: CSRF on sensitive actions, missing nonce on AJAX
- MEDIUM: CSRF on non-critical actions
- LOW: Missing nonce on read-only operations

Return ONLY pure JSON (no markdown, no explanations):
"""


def main():
    """Test runner for auth three-stage specialist"""
    import argparse

    parser = argparse.ArgumentParser(description="Three-Stage Auth Specialist")
    parser.add_argument("wordpress_path", help="Path to WordPress installation")
    parser.add_argument("report_dir", help="Directory for reports")
    args = parser.parse_args()

    wordpress_path = args.wordpress_path
    report_dir = args.report_dir

    # Load file contract
    contract_path = Path(report_dir) / "file-contract.json"
    if not contract_path.exists():
        print(f"❌ File contract not found: {contract_path}")
        sys.exit(1)

    with open(contract_path) as f:
        file_contract = json.load(f)

    # Run specialist
    specialist = AuthThreeStageSpecialist(
        wordpress_path=wordpress_path,
        file_contract=file_contract,
        report_dir=report_dir,
    )

    report = specialist.run()

    # Save report
    output_file = Path(report_dir) / "auth-findings.json"
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\n✅ Report saved to: {output_file}")
    print(f"   Findings: {len(report['findings'])}")
    print(f"   Method: {report['scan_metadata']['method']}")


if __name__ == "__main__":
    main()
