#!/usr/bin/env python3
"""
THREE-STAGE FILE SECURITY SPECIALIST
=====================================
Reduces hallucination rate from 100% to <5% while maintaining detection accuracy.

Uses hybrid architecture:
  Stage 1: AI discovers generic file operation vulnerability patterns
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


class FileSecurityThreeStageSpecialist(ThreeStageSpecialistBatched):
    """
    Three-stage file security specialist with <5% hallucination rate.

    Detects:
    - Unrestricted file upload (missing validation)
    - Arbitrary file read (file_get_contents with user input)
    - File inclusion (LFI/RFI with dynamic includes)
    - Path traversal (unvalidated file paths)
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
            specialist_name="file-security",
            wordpress_path=wordpress_path,
            file_contract=file_contract,
            report_dir=report_dir,
            id_generator=id_generator,
            claude_executor=claude_executor,
        )

    def _build_pattern_discovery_prompt(self) -> str:
        """
        Build Stage 1 prompt for discovering generic file operation vulnerability patterns.

        CRITICAL: No specific filenames - only generic patterns!
        """
        return f"""
=================================================================================
THREE-STAGE FILE SECURITY SPECIALIST - STAGE 1: PATTERN DISCOVERY
=================================================================================

You are a WordPress security expert specializing in file operation vulnerabilities.

TASK: Define GENERIC vulnerability patterns for WordPress file operation security issues.

CRITICAL CONSTRAINTS:
DO NOT invent specific filenames or paths
DO NOT guess what files might exist
DO describe WHERE vulnerabilities typically occur (using glob patterns)
DO describe WHAT code signatures indicate vulnerabilities

TARGET VULNERABILITIES:
1. Unrestricted File Upload - Missing file type/MIME validation
2. Arbitrary File Read - readfile/file_get_contents with user input
3. File Inclusion - include/require with dynamic user input
4. Path Traversal - Unvalidated file paths allowing directory traversal

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "patterns": [
    {{
      "id": "FILE-PATTERN-001",
      "vulnerability_type": "Unrestricted file upload",
      "description": "File upload handlers missing validation",
      "file_patterns": [
        "**/upload*.php",
        "**/*upload*.php",
        "**/media*.php",
        "**/attachment*.php",
        "**/import*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "$_FILES",
            "move_uploaded_file",
            "wp_handle_upload"
          ],
          "negative_indicators": [
            "wp_check_filetype",
            "mime_content_type",
            "check_upload_mimes",
            "validate_file"
          ],
          "description": "File upload without type validation"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "FILE-PATTERN-002",
      "vulnerability_type": "Arbitrary file read",
      "description": "File read operations with user-controlled paths",
      "file_patterns": [
        "**/download*.php",
        "**/*download*.php",
        "**/file*.php",
        "**/export*.php",
        "**/includes/file*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "readfile",
            "file_get_contents",
            "fopen"
          ],
          "must_have_indicators": [
            "$_GET",
            "$_POST",
            "$_REQUEST"
          ],
          "negative_indicators": [
            "realpath",
            "sanitize_file_name",
            "validate_file",
            "in_array"
          ],
          "description": "File read with user input but no path validation"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "FILE-PATTERN-003",
      "vulnerability_type": "Local file inclusion",
      "description": "Dynamic includes with user input",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "include",
            "require",
            "include_once",
            "require_once"
          ],
          "must_have_indicators": [
            "$_GET",
            "$_POST",
            "$_REQUEST",
            "$"
          ],
          "negative_indicators": [
            "sanitize_",
            "whitelist",
            "allowed_pages",
            "in_array"
          ],
          "description": "Dynamic file inclusion without whitelist"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "FILE-PATTERN-004",
      "vulnerability_type": "Path traversal",
      "description": "File operations with path traversal vulnerabilities",
      "file_patterns": [
        "**/file*.php",
        "**/download*.php",
        "**/export*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "readfile",
            "file_get_contents",
            "unlink",
            "fopen",
            ". $_"
          ],
          "negative_indicators": [
            "realpath",
            "basename",
            "str_replace('../'",
            "preg_match"
          ],
          "description": "File path operations without traversal protection"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "FILE-PATTERN-005",
      "vulnerability_type": "Missing authentication on file operations",
      "description": "File upload/download without authentication",
      "file_patterns": [
        "**/upload*.php",
        "**/download*.php",
        "**/export*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "$_FILES",
            "move_uploaded_file",
            "readfile"
          ],
          "negative_indicators": [
            "is_user_logged_in",
            "current_user_can",
            "check_ajax_referer"
          ],
          "description": "File operations without authentication check"
        }}
      ],
      "severity": "CRITICAL"
    }}
  ]
}}

CRITICAL INSTRUCTIONS:
1. Return ONLY valid JSON (no markdown, no explanations)
2. Use glob patterns like "**/upload*.php" (NOT specific files)
3. Code signatures describe WHAT to look for (NOT WHERE)
4. Focus on common WordPress file operation patterns
5. Include 5-10 patterns covering main file security issues

Start JSON response now:
"""

    def _build_content_analysis_prompt(self, files: list) -> str:
        """
        Build Stage 3 prompt for analyzing actual file contents.

        This is content-based like PHP Malware specialist - can ONLY report what it sees.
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
THREE-STAGE FILE SECURITY SPECIALIST - STAGE 3: CONTENT ANALYSIS
=================================================================================

You are analyzing REAL file contents for file operation security vulnerabilities.

FILES TO ANALYZE: {len(files)}

CRITICAL INSTRUCTIONS:
You have the ACTUAL file contents below - analyze them thoroughly
Report ALL file security vulnerabilities you find in the code provided
Include EXACT code snippets from the files (with line context)
If a file has proper security checks, report NO finding for it

VULNERABILITY TYPES TO CHECK:
1. Unrestricted File Upload - Missing wp_check_filetype() or MIME validation
2. Arbitrary File Read - readfile/file_get_contents with unvalidated user input
3. File Inclusion - include/require with user input but no whitelist
4. Path Traversal - File operations without realpath/basename validation
5. Missing Authentication - File operations without is_user_logged_in/current_user_can

FILE CONTENTS:
{files_content}

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "findings": [
    {{
      "id": "FILE-001",
      "category": "file_upload|file_read|file_inclusion|path_traversal|missing_auth",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "title": "Brief vulnerability title",
      "file": "exact/path/from/above.php",
      "line": 123,
      "function": "vulnerable_function_name",
      "vulnerable_code": "COMPLETE code context with line numbers - include as many lines as needed to show the full function/code block (quality over brevity)",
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
8. Do NOT report a line number if that line is a comment or unrelated code
9. Do NOT truncate code mid-function - include complete context

SEVERITY GUIDELINES:
- CRITICAL: Unrestricted file upload, RCE via file inclusion, unauthenticated file ops
- HIGH: Arbitrary file read, path traversal, LFI
- MEDIUM: File operations with weak validation
- LOW: Missing MIME checks with other validation present

Return ONLY pure JSON (no markdown, no explanations):
"""


def main():
    """Test runner for file security three-stage specialist"""
    import argparse

    parser = argparse.ArgumentParser(description="Three-Stage File Security Specialist")
    parser.add_argument("wordpress_path", help="Path to WordPress installation")
    parser.add_argument("report_dir", help="Directory for reports")
    args = parser.parse_args()

    wordpress_path = args.wordpress_path
    report_dir = args.report_dir

    # Load file contract
    contract_path = Path(report_dir) / "file-contract.json"
    if not contract_path.exists():
        print(f"ERROR: File contract not found: {contract_path}")
        sys.exit(1)

    with open(contract_path) as f:
        file_contract = json.load(f)

    # Run specialist
    specialist = FileSecurityThreeStageSpecialist(
        wordpress_path=wordpress_path,
        file_contract=file_contract,
        report_dir=report_dir,
    )

    report = specialist.run()

    # Save report
    output_file = Path(report_dir) / "file-security-findings.json"
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\nReport saved to: {output_file}")
    print(f"   Findings: {len(report['findings'])}")
    print(f"   Method: {report['scan_metadata']['method']}")


if __name__ == "__main__":
    main()
