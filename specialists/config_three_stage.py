#!/usr/bin/env python3
"""
THREE-STAGE CONFIG SECURITY SPECIALIST
=======================================
Reduces hallucination rate from 100% to <5% while maintaining detection accuracy.

Uses hybrid architecture:
  Stage 1: AI discovers generic configuration vulnerability patterns
  Stage 2: Python matches patterns to REAL config files (deterministic)
  Stage 3: AI analyzes actual config file contents (content-based)

Focuses on configuration, NOT code scanning:
- wp-config.php security settings
- .htaccess hardening
- File permissions and dangerous files
- Security headers

Author: Hardy (with Claude Code)
Date: October 2025
"""

import json
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from three_stage_specialist_batched import ThreeStageSpecialistBatched


class ConfigThreeStageSpecialist(ThreeStageSpecialistBatched):
    """
    Three-stage config security specialist with <5% hallucination rate.

    Detects:
    - wp-config.php misconfigurations (debug mode, weak keys, missing hardening)
    - .htaccess issues (directory browsing, PHP execution in uploads)
    - Dangerous files (phpinfo.php, .git, backups, test files)
    - Missing security headers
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
            specialist_name="config",
            wordpress_path=wordpress_path,
            file_contract=file_contract,
            report_dir=report_dir,
            id_generator=id_generator,
            claude_executor=claude_executor,
        )

    def _build_pattern_discovery_prompt(self) -> str:
        """
        Build Stage 1 prompt for discovering generic configuration vulnerability patterns.

        CRITICAL: No specific filenames except standard WordPress config files!
        """
        return f"""
=================================================================================
THREE-STAGE CONFIG SECURITY SPECIALIST - STAGE 1: PATTERN DISCOVERY
=================================================================================

You are a WordPress security expert specializing in configuration hardening.

TASK: Define GENERIC configuration vulnerability patterns for WordPress sites.

CRITICAL CONSTRAINTS:
DO describe standard WordPress config file patterns (wp-config.php, .htaccess)
DO describe WHAT configuration issues to look for
DO NOT invent non-standard config file paths
Focus on CONFIGURATION files, NOT code files

TARGET VULNERABILITIES:
1. wp-config.php misconfigurations (debug mode, weak keys, missing hardening)
2. .htaccess issues (directory browsing enabled, PHP execution in uploads)
3. Dangerous files (phpinfo.php, .git folders, backup files, test scripts)
4. Missing security features (DISALLOW_FILE_EDIT, SSL enforcement)

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "patterns": [
    {{
      "id": "CFG-PATTERN-001",
      "vulnerability_type": "wp-config.php misconfigurations",
      "description": "Debug mode or weak security settings",
      "file_patterns": [
        "**/wp-config.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "WP_DEBUG",
            "true"
          ],
          "description": "Debug mode enabled in production"
        }},
        {{
          "positive_indicators": [
            "AUTH_KEY",
            "put your unique phrase here"
          ],
          "description": "Default security keys not changed"
        }},
        {{
          "negative_indicators": [
            "DISALLOW_FILE_EDIT"
          ],
          "description": "Missing file editing protection"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "CFG-PATTERN-002",
      "vulnerability_type": ".htaccess security issues",
      "description": "Missing security hardening in .htaccess",
      "file_patterns": [
        "**/.htaccess",
        "**/wp-content/uploads/.htaccess"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "Options +Indexes"
          ],
          "description": "Directory browsing enabled"
        }},
        {{
          "negative_indicators": [
            "php_flag engine off",
            "deny from all"
          ],
          "description": "PHP execution not blocked in uploads"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "CFG-PATTERN-003",
      "vulnerability_type": "Dangerous files present",
      "description": "Files that should not exist in production",
      "file_patterns": [
        "**/phpinfo.php",
        "**/info.php",
        "**/test.php",
        "**/.git/**",
        "**/.svn/**",
        "**/*.sql",
        "**/*.bak",
        "**/*.old"
      ],
      "code_signatures": [
        {{
          "description": "File exists (no content analysis needed)"
        }}
      ],
      "severity": "MEDIUM"
    }},
    {{
      "id": "CFG-PATTERN-004",
      "vulnerability_type": "Missing SSL enforcement",
      "description": "HTTPS not enforced in configuration",
      "file_patterns": [
        "**/wp-config.php",
        "**/.htaccess"
      ],
      "code_signatures": [
        {{
          "negative_indicators": [
            "FORCE_SSL_ADMIN",
            "RewriteCond %{{HTTPS}} off"
          ],
          "description": "SSL not enforced"
        }}
      ],
      "severity": "MEDIUM"
    }},
    {{
      "id": "CFG-PATTERN-005",
      "vulnerability_type": "Missing file editing protection",
      "description": "Theme and plugin editors not disabled",
      "file_patterns": [
        "**/wp-config.php"
      ],
      "code_signatures": [
        {{
          "negative_indicators": [
            "DISALLOW_FILE_EDIT"
          ],
          "description": "Theme/plugin editors not disabled"
        }}
      ],
      "severity": "MEDIUM"
    }}
  ]
}}

CRITICAL INSTRUCTIONS:
1. Return ONLY valid JSON (no markdown, no explanations)
2. Focus on standard WordPress config files (wp-config.php, .htaccess)
3. Look for configuration issues, NOT code vulnerabilities
4. Include 5-8 patterns covering main config security issues

Start JSON response now:
"""

    def _build_content_analysis_prompt(self, files: list) -> str:
        """
        Build Stage 3 prompt for analyzing actual configuration file contents.

        This is content-based - can ONLY report what it sees in actual config files.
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
THREE-STAGE CONFIG SECURITY SPECIALIST - STAGE 3: CONTENT ANALYSIS
=================================================================================

You are analyzing REAL configuration file contents for security issues.

FILES TO ANALYZE: {len(files)}

CRITICAL INSTRUCTIONS:
You have the ACTUAL file contents below
ONLY report configuration issues you SEE in the files
Include EXACT configuration snippets
If a file has proper security settings, report NO finding for it

CONFIGURATION ISSUES TO CHECK:
1. wp-config.php - WP_DEBUG true, default security keys, missing DISALLOW_FILE_EDIT
2. .htaccess - Directory browsing enabled, PHP execution not blocked in uploads
3. Dangerous files - phpinfo.php, .git, backup files exist
4. Missing hardening - No SSL enforcement, no security headers

FILE CONTENTS:
{files_content}

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "findings": [
    {{
      "id": "CFG-001",
      "category": "wp_config|htaccess|dangerous_files|missing_hardening",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "title": "Brief configuration issue title",
      "file": "exact/path/from/above",
      "line": 123,
      "setting": "configuration_setting_name",
      "vulnerable_code": "COMPLETE config context with line numbers - include as many lines as needed for verification (quality over brevity)",
      "issue": "What is misconfigured",
      "impact": "Security impact",
      "fix": "Specific configuration fix needed",
      "references": ["CWE-XXX", "OWASP-XXX"]
    }}
  ]
}}

VALIDATION BEFORE RESPONDING:
Only report files analyzed above (check file path matches)
Only report configuration you literally see in the content
Include exact vulnerable_code snippets (not examples)
If no misconfigurations found, return {{"findings": []}}

CRITICAL: How to extract vulnerable_code properly:
1. Identify the EXACT line number where the misconfiguration exists
2. Extract complete context around the setting (±10-15 lines)
3. Include line numbers in the format "Line X: code here"
4. Ensure the reported line number actually contains the misconfigured setting
5. Include surrounding context to understand the configuration
6. Quality over brevity - include as much context as needed to verify the issue
7. Example format:
   Line 45: // Security settings
   Line 46: define('WP_DEBUG', true);  // ← MISCONFIGURATION
   Line 47: define('WP_DEBUG_LOG', true);
   Line 48: define('WP_DEBUG_DISPLAY', true);
8. Do NOT report a line number if that line is a comment or unrelated

SEVERITY GUIDELINES:
- CRITICAL: Debug mode enabled, default security keys in production
- HIGH: Missing critical hardening (DISALLOW_FILE_EDIT, SSL enforcement)
- MEDIUM: Dangerous files present, directory browsing enabled
- LOW: Minor configuration improvements

Return ONLY pure JSON (no markdown, no explanations):
"""


def main():
    """Test runner for config security three-stage specialist"""
    import argparse

    parser = argparse.ArgumentParser(
        description="Three-Stage Config Security Specialist"
    )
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
    specialist = ConfigThreeStageSpecialist(
        wordpress_path=wordpress_path,
        file_contract=file_contract,
        report_dir=report_dir,
    )

    report = specialist.run()

    # Save report
    output_file = Path(report_dir) / "config-findings.json"
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\nReport saved to: {output_file}")
    print(f"   Findings: {len(report['findings'])}")
    print(f"   Method: {report['scan_metadata']['method']}")


if __name__ == "__main__":
    main()
