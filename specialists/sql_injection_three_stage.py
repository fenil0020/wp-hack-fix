#!/usr/bin/env python3
"""
THREE-STAGE SQL INJECTION SPECIALIST
=====================================
Reduces hallucination rate from 100% to <5% while maintaining detection accuracy.

Uses hybrid architecture:
  Stage 1: AI discovers generic SQL injection vulnerability patterns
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


class SQLInjectionThreeStageSpecialist(ThreeStageSpecialistBatched):
    """
    Three-stage SQL injection specialist with <5% hallucination rate.

    Detects:
    - Direct concatenation of user input in SQL queries
    - Missing $wpdb->prepare() usage
    - Unsafe ORDER BY / LIMIT clauses
    - Dynamic table names from user input
    - IN clause with unsanitized arrays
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
            specialist_name="sql-injection",
            wordpress_path=wordpress_path,
            file_contract=file_contract,
            report_dir=report_dir,
            id_generator=id_generator,
            claude_executor=claude_executor,
        )

    def _build_pattern_discovery_prompt(self) -> str:
        """
        Build Stage 1 prompt for discovering generic SQL injection vulnerability patterns.

        CRITICAL: No specific filenames - only generic patterns!
        """
        return f"""
=================================================================================
THREE-STAGE SQL INJECTION SPECIALIST - STAGE 1: PATTERN DISCOVERY
=================================================================================

You are a WordPress security expert specializing in SQL injection vulnerabilities.

TASK: Define GENERIC vulnerability patterns for WordPress SQL injection issues.

CRITICAL CONSTRAINTS:
DO NOT invent specific filenames or paths
DO NOT guess what files might exist
DO describe WHERE vulnerabilities typically occur (using glob patterns)
DO describe WHAT code signatures indicate vulnerabilities

TARGET VULNERABILITIES:
1. Direct concatenation - User input concatenated into SQL queries
2. Missing $wpdb->prepare() - Queries using string interpolation instead of prepare()
3. Dynamic ORDER BY - User-controlled ORDER BY clauses
4. Dynamic table names - User input in table names
5. IN clause issues - Arrays imploded without sanitization
6. LIKE clause issues - LIKE without $wpdb->esc_like()

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "patterns": [
    {{
      "id": "SQL-PATTERN-001",
      "vulnerability_type": "Direct concatenation in WHERE clause",
      "description": "$_GET/$_POST concatenated directly into SQL query",
      "file_patterns": [
        "**/*.php",
        "**/admin/*.php",
        "**/includes/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "$wpdb->query",
            "$_GET",
            "$_POST",
            "WHERE"
          ],
          "negative_indicators": [
            "$wpdb->prepare"
          ],
          "description": "SQL query with user input but no prepare() call"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "SQL-PATTERN-002",
      "vulnerability_type": "Missing prepare() in SELECT",
      "description": "$wpdb->get_results without prepare()",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "$wpdb->get_results",
            "$_",
            "SELECT"
          ],
          "negative_indicators": [
            "$wpdb->prepare"
          ],
          "description": "get_results with variable interpolation instead of prepare()"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "SQL-PATTERN-003",
      "vulnerability_type": "Missing prepare() in UPDATE",
      "description": "$wpdb->query with UPDATE but no prepare()",
      "file_patterns": [
        "**/*.php",
        "**/admin/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "$wpdb->query",
            "UPDATE",
            "$_POST"
          ],
          "negative_indicators": [
            "$wpdb->prepare"
          ],
          "description": "UPDATE query with POST data but no prepare()"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "SQL-PATTERN-004",
      "vulnerability_type": "Missing prepare() in DELETE",
      "description": "$wpdb->query with DELETE but no prepare()",
      "file_patterns": [
        "**/*.php",
        "**/admin/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "$wpdb->query",
            "DELETE",
            "$_"
          ],
          "negative_indicators": [
            "$wpdb->prepare"
          ],
          "description": "DELETE query with user input but no prepare()"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "SQL-PATTERN-005",
      "vulnerability_type": "Unsafe ORDER BY clause",
      "description": "User input in ORDER BY without whitelist",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "ORDER BY",
            "$_GET",
            "$wpdb"
          ],
          "negative_indicators": [
            "in_array",
            "switch",
            "$allowed"
          ],
          "description": "ORDER BY with user input but no column whitelist"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "SQL-PATTERN-006",
      "vulnerability_type": "Dynamic table names",
      "description": "User input used as table name",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "$wpdb->prefix",
            "$_GET",
            "$_POST",
            "FROM"
          ],
          "negative_indicators": [
            "in_array",
            "$allowed_tables"
          ],
          "description": "Table name from user input without whitelist"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "SQL-PATTERN-007",
      "vulnerability_type": "Unsafe IN clause",
      "description": "Array imploded in IN clause without sanitization",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "IN (",
            "implode",
            "$_POST",
            "$wpdb->query"
          ],
          "negative_indicators": [
            "absint",
            "array_map",
            "$wpdb->prepare"
          ],
          "description": "IN clause with implode but no sanitization"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "SQL-PATTERN-008",
      "vulnerability_type": "LIKE without esc_like",
      "description": "LIKE clause without $wpdb->esc_like()",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "LIKE",
            "$_",
            "$wpdb"
          ],
          "negative_indicators": [
            "esc_like",
            "$wpdb->prepare"
          ],
          "description": "LIKE with user input but no esc_like()"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "SQL-PATTERN-009",
      "vulnerability_type": "Raw mysqli_query",
      "description": "mysqli_query with user input instead of prepared statements",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "mysqli_query",
            "$_GET",
            "$_POST"
          ],
          "negative_indicators": [
            "mysqli_prepare",
            "mysqli_stmt_"
          ],
          "description": "mysqli_query with concatenated user input"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "SQL-PATTERN-010",
      "vulnerability_type": "String interpolation in queries",
      "description": "Variable interpolation in SQL strings",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "\\\"SELECT",
            "{{$",
            "$wpdb"
          ],
          "negative_indicators": [
            "$wpdb->prepare"
          ],
          "description": "Variable interpolation in SQL query string"
        }}
      ],
      "severity": "CRITICAL"
    }}
  ]
}}

REMEMBER:
- These are GENERIC patterns, not specific files
- Use glob patterns like **/*.php, not specific paths
- Describe code signatures (what to look for), not actual files
- Stage 2 will match these patterns to REAL files
- Stage 3 will analyze REAL file contents

Generate the JSON patterns now:
"""

    def _build_content_analysis_prompt(self, files: list) -> str:
        """
        Build Stage 3 prompt for analyzing actual file contents.

        Args:
            files: List of files with content already read

        Returns:
            Prompt for content analysis
        """
        # Build file content blocks (like Auth specialist)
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
THREE-STAGE SQL INJECTION SPECIALIST - STAGE 3: CONTENT ANALYSIS
=================================================================================

You are analyzing REAL file contents for SQL injection vulnerabilities.

FILES TO ANALYZE: {len(files)}

CRITICAL INSTRUCTIONS:
You have the ACTUAL file contents below - analyze them thoroughly
Report ALL SQL injection vulnerabilities you find in the code provided
Include COMPLETE code context with line numbers to allow verification
Do NOT report false positives - if a file uses $wpdb->prepare() or proper sanitization, skip it

CRITICAL: How to extract vulnerable_code properly:
1. Identify the EXACT line number where the SQL injection vulnerability exists
2. Extract the COMPLETE function or code block containing the vulnerable query
3. Include sufficient context (±15-20 lines or entire function) to understand the issue
4. Include line numbers in the format "Line X: code here"
5. Ensure the reported line number actually contains the vulnerable SQL pattern
6. If the vulnerability spans multiple lines, include ALL relevant lines
7. Quality over brevity - include as much context as needed to verify the vulnerability
8. Show the complete SQL query construction, including variable assignments
9. Example format:
   Line 65: function delete_booking() {{{{
   Line 66:     $booking_id = $_POST['booking_id'];  // User input
   Line 67:     $sql = "DELETE FROM {{{{$wpdb->prefix}}}}bookings WHERE id = " . $booking_id;  // ← SQLi VULNERABILITY
   Line 68:     $wpdb->query($sql);
   Line 69: }}}}
10. Do NOT report a line number if that line is a comment or unrelated code
11. Do NOT truncate code mid-function - include complete context

VULNERABILITY TYPES TO CHECK:
1. Direct Concatenation - User input directly in SQL query string
2. Missing prepare() - $wpdb->query without prepare() when using variables
3. Unsafe Sanitization - Using addslashes() or mysql_real_escape_string() instead of prepare()
4. Type Juggling - String variables in numeric context without intval/absint
5. LIKE Injection - Unescaped % or _ wildcards in LIKE clauses

FILE CONTENTS:
{files_content}

OUTPUT FORMAT: Pure JSON with this structure:

{{{{
  "findings": [
    {{{{
      "id": "SQLi-001",
      "severity": "CRITICAL",
      "title": "Direct user input concatenation in WHERE clause",
      "file": "wp-content/plugins/actual-plugin/query.php",
      "line": 67,
      "vulnerable_code": "Line 65: function delete_booking() {{{{{{{{\\nLine 66:     $booking_id = $_POST['booking_id'];\\nLine 67:     $wpdb->query(\\\\"DELETE FROM {{{{{{{{$wpdb->prefix}}}}}}}}bookings WHERE id = \\\\" . $booking_id);  // ← SQLi VULNERABILITY\\nLine 68: }}}}}}}}",
      "attack_vector": "POST booking_id=1 OR 1=1-- allows deletion of all records",
      "impact": "Complete database compromise, data deletion, credential theft",
      "recommended_fix": "$booking_id = absint($_POST['booking_id']); if ($booking_id > 0) {{{{{{{{ $wpdb->query($wpdb->prepare(\\\\"DELETE FROM {{{{{{{{$wpdb->prefix}}}}}}}}bookings WHERE id = %d\\\\", $booking_id)); }}}}}}}}",
      "category": "direct_concatenation"
    }}}}
  ]
}}}}

SEVERITY GUIDELINES:
- CRITICAL: Direct concatenation, auth bypass, data deletion
- HIGH: Injection with data exfiltration potential
- MEDIUM: Injection requiring special conditions
- LOW: Injection in rarely-accessed code

Begin analysis. Return ONLY the JSON object, no other text:
"""


if __name__ == "__main__":
    # Test the specialist
    import sys

    if len(sys.argv) < 3:
        print(
            "Usage: python sql_injection_three_stage.py <wordpress_path> <report_dir>"
        )
        sys.exit(1)

    wordpress_path = sys.argv[1]
    report_dir = sys.argv[2]

    # Load file contract
    contract_path = Path(report_dir) / "file-contract.json"
    if contract_path.exists():
        with open(contract_path) as f:
            file_contract = json.load(f)
    else:
        file_contract = {}

    # Run specialist
    specialist = SQLInjectionThreeStageSpecialist(
        wordpress_path=wordpress_path,
        file_contract=file_contract,
        report_dir=report_dir,
    )

    result = specialist.run()

    print(f"\n✅ SQL Injection Specialist Complete")
    print(f"   Findings: {len(result.get('findings', []))}")
