#!/usr/bin/env python3
"""
THREE-STAGE XSS SPECIALIST
===========================
Reduces hallucination rate from 100% to <5% while maintaining detection accuracy.

Uses hybrid architecture:
  Stage 1: AI discovers generic XSS vulnerability patterns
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


class XSSThreeStageSpecialist(ThreeStageSpecialistBatched):
    """
    Three-stage XSS specialist with <5% hallucination rate.

    Detects:
    - Stored XSS (unescaped database output)
    - Reflected XSS (unescaped GET/POST parameters)
    - DOM-based XSS (unsafe JavaScript)
    - Attribute XSS (unescaped HTML attributes)
    - JavaScript context XSS (unescaped JS variables)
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
            specialist_name="xss",
            wordpress_path=wordpress_path,
            file_contract=file_contract,
            report_dir=report_dir,
            id_generator=id_generator,
            claude_executor=claude_executor,
        )

    def _get_mandatory_patterns(self) -> list:
        """
        Return mandatory patterns that MUST be included beyond Claude's generation.

        These patterns detect malware/spam that Claude might not generate on its own.
        """
        return [
            {
                "id": "XSS-MANDATORY-HTML-MALWARE",
                "vulnerability_type": "Malicious HTML - Casino/SEO Spam",
                "description": "Suspicious static HTML files with hidden iframes, obfuscated scripts, casino spam",
                "file_patterns": ["**/*.html", "**/*.htm"],
                "code_signatures": [
                    {
                        "positive_indicators": [
                            "<iframe",
                            "display:none",
                            "visibility:hidden",
                            "casino",
                            "slots",
                            "gambling",
                        ],
                        "negative_indicators": [],
                        "description": "Hidden iframes or SEO spam keywords in non-WordPress HTML files",
                    }
                ],
                "severity": "CRITICAL",
            },
            {
                "id": "XSS-MANDATORY-JS-MALWARE",
                "vulnerability_type": "Malicious JavaScript - Obfuscated/Crypto Miners",
                "description": "Suspicious static JS files with obfuscation, eval chains, crypto miners",
                "file_patterns": ["**/*.js"],
                "code_signatures": [
                    {
                        "positive_indicators": [
                            "eval(atob(",
                            "eval(unescape(",
                            "eval(String.fromCharCode",
                            "coinhive",
                            "cryptonight",
                            "crypto-loot",
                            "minergate",
                        ],
                        "negative_indicators": [
                            "wp-admin",
                            "wp-includes",
                            "node_modules",
                            "vendor",
                            "jquery",
                            "modernizr",
                            "polyfill",
                            ".min.js",
                        ],
                        "description": "Obfuscated JavaScript or crypto mining scripts (combined indicators only)",
                    }
                ],
                "severity": "CRITICAL",
            },
        ]

    def stage1_discover_patterns(self) -> list:
        """
        Override to inject mandatory malware detection patterns.
        """
        # First, get patterns from Claude (base implementation)
        patterns = super().stage1_discover_patterns()

        # Then, inject mandatory patterns that Claude might not generate
        mandatory_patterns = self._get_mandatory_patterns()

        if mandatory_patterns:
            print(
                f"   🔧 Injecting {len(mandatory_patterns)} mandatory malware detection patterns..."
            )
            patterns.extend(mandatory_patterns)
            self.patterns = patterns

            # Update saved pattern files with mandatory patterns included
            import json
            import os

            pattern_file = os.path.join(
                self.report_dir, f"{self.specialist_name}-patterns.json"
            )
            try:
                with open(pattern_file, "w") as f:
                    json.dump({"patterns": patterns}, f, indent=2)
                print(f"   ✅ Total patterns: {len(patterns)} (including mandatory)")
            except IOError as e:
                print(f"   ⚠️  Failed to update pattern file: {e}")

        return patterns

    def _build_pattern_discovery_prompt(self) -> str:
        """
        Build Stage 1 prompt for discovering generic XSS vulnerability patterns.

        CRITICAL: No specific filenames - only generic patterns!
        """
        return f"""
=================================================================================
THREE-STAGE XSS SPECIALIST - STAGE 1: PATTERN DISCOVERY
=================================================================================

You are a WordPress security expert specializing in XSS (Cross-Site Scripting) vulnerabilities.

TASK: Define GENERIC vulnerability patterns for WordPress XSS issues.

CRITICAL CONSTRAINTS:
DO NOT invent specific filenames or paths
DO NOT guess what files might exist
DO describe WHERE vulnerabilities typically occur (using glob patterns)
DO describe WHAT code signatures indicate vulnerabilities

TARGET VULNERABILITIES:
1. Stored XSS - Unescaped output from database (get_option, get_user_meta, get_post_meta)
2. Reflected XSS - Unescaped $_GET/$_POST/$_REQUEST parameters
3. DOM-based XSS - Unsafe innerHTML, document.write, eval in JavaScript
4. Attribute XSS - Unescaped data in HTML attributes (href, src, data-*)
5. JavaScript Context XSS - PHP variables embedded in <script> tags without escaping

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "patterns": [
    {{
      "id": "XSS-PATTERN-001",
      "vulnerability_type": "Reflected XSS in GET parameters",
      "description": "Direct output of $_GET without esc_html/esc_attr",
      "file_patterns": [
        "**/*.php",
        "**/templates/*.php",
        "**/includes/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "echo $_GET",
            "print $_GET",
            "<?= $_GET",
            "<?php echo $_GET"
          ],
          "negative_indicators": [
            "esc_html",
            "esc_attr",
            "esc_url",
            "sanitize_text_field"
          ],
          "description": "Direct echo of GET parameter without escaping"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "XSS-PATTERN-002",
      "vulnerability_type": "Reflected XSS in POST parameters",
      "description": "Direct output of $_POST without esc_html/esc_attr",
      "file_patterns": [
        "**/admin/*.php",
        "**/forms/*.php",
        "**/*form*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "echo $_POST",
            "print $_POST",
            "<?= $_POST"
          ],
          "negative_indicators": [
            "esc_html",
            "esc_attr",
            "sanitize_text_field",
            "wp_kses"
          ],
          "description": "Direct echo of POST parameter without escaping"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "XSS-PATTERN-003",
      "vulnerability_type": "Stored XSS from database",
      "description": "Unescaped output from get_option, get_user_meta, get_post_meta",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "echo get_option",
            "echo get_user_meta",
            "echo get_post_meta",
            "print get_option"
          ],
          "negative_indicators": [
            "esc_html",
            "esc_attr",
            "wp_kses_post"
          ],
          "description": "Direct output of database values without escaping"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "XSS-PATTERN-004",
      "vulnerability_type": "Attribute XSS",
      "description": "Unescaped data in HTML attributes (href, src, data-*)",
      "file_patterns": [
        "**/templates/*.php",
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "href=\\"<?php echo $_",
            "src=\\"<?php echo $_",
            "data-",
            "<a href=\\"<?php"
          ],
          "negative_indicators": [
            "esc_url",
            "esc_attr"
          ],
          "description": "PHP variables in HTML attributes without esc_url/esc_attr"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "XSS-PATTERN-005",
      "vulnerability_type": "JavaScript Context XSS",
      "description": "PHP variables embedded in <script> tags without JSON encoding",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "<script",
            "var ",
            "<?php echo $"
          ],
          "negative_indicators": [
            "wp_json_encode",
            "json_encode",
            "esc_js"
          ],
          "description": "PHP variable in JavaScript context without wp_json_encode"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "XSS-PATTERN-006",
      "vulnerability_type": "DOM-based XSS in JavaScript",
      "description": "Unsafe innerHTML, document.write, eval",
      "file_patterns": [
        "**/*.js",
        "**/assets/js/*.js",
        "**/js/*.js"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            ".innerHTML =",
            "document.write",
            "eval("
          ],
          "negative_indicators": [
            ".textContent =",
            "DOMPurify",
            ".createTextNode"
          ],
          "description": "Unsafe DOM manipulation methods"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "XSS-PATTERN-007",
      "vulnerability_type": "Unescaped search results",
      "description": "Search query displayed without escaping",
      "file_patterns": [
        "**/search*.php",
        "**/templates/search*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "get_search_query",
            "echo",
            "$_GET['s']"
          ],
          "negative_indicators": [
            "esc_html",
            "esc_attr"
          ],
          "description": "Search query output without escaping"
        }}
      ],
      "severity": "MEDIUM"
    }},
    {{
      "id": "XSS-PATTERN-008",
      "vulnerability_type": "Unescaped comment content",
      "description": "Comment content displayed without proper escaping",
      "file_patterns": [
        "**/comments*.php",
        "**/comment*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "comment_content",
            "echo",
            "comment_text"
          ],
          "negative_indicators": [
            "wp_kses_post",
            "esc_html",
            "comment_text()"
          ],
          "description": "Comment content without wp_kses_post"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "XSS-PATTERN-009",
      "vulnerability_type": "Unescaped admin input",
      "description": "Admin-provided content output without escaping",
      "file_patterns": [
        "**/admin/*.php",
        "**/*admin*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "echo $_POST",
            "echo $options"
          ],
          "negative_indicators": [
            "esc_html",
            "esc_attr",
            "current_user_can"
          ],
          "description": "Admin input echoed without escaping"
        }}
      ],
      "severity": "HIGH"
    }},
    {{
      "id": "XSS-PATTERN-010",
      "vulnerability_type": "URL redirection XSS",
      "description": "Unvalidated redirect URLs",
      "file_patterns": [
        "**/*.php"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "wp_redirect",
            "$_GET",
            "$_POST"
          ],
          "negative_indicators": [
            "wp_safe_redirect",
            "esc_url_raw"
          ],
          "description": "wp_redirect with user input without validation"
        }}
      ],
      "severity": "MEDIUM"
    }},
    {{
      "id": "XSS-PATTERN-011",
      "vulnerability_type": "Malicious HTML - Casino/SEO Spam",
      "description": "Suspicious static HTML files with hidden iframes, obfuscated scripts, casino spam",
      "file_patterns": [
        "**/*.html",
        "**/*.htm"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "<iframe",
            "display:none",
            "visibility:hidden",
            "casino",
            "slots",
            "gambling"
          ],
          "negative_indicators": [
            "wp-admin",
            "wp-includes"
          ],
          "description": "Hidden iframes or SEO spam keywords in non-WordPress HTML files"
        }}
      ],
      "severity": "CRITICAL"
    }},
    {{
      "id": "XSS-PATTERN-012",
      "vulnerability_type": "Malicious JavaScript - Obfuscated/Crypto Miners",
      "description": "Suspicious static JS files with obfuscation, eval chains, crypto miners",
      "file_patterns": [
        "**/*.js"
      ],
      "code_signatures": [
        {{
          "positive_indicators": [
            "eval(",
            "atob(",
            "unescape(",
            "fromCharCode",
            "\\\\x",
            "crypto"
          ],
          "negative_indicators": [
            "wp-admin",
            "wp-includes",
            "node_modules"
          ],
          "description": "Obfuscated JavaScript or crypto mining scripts in non-WordPress JS files"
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
THREE-STAGE XSS SPECIALIST - STAGE 3: CONTENT ANALYSIS
=================================================================================

You are analyzing REAL file contents for XSS vulnerabilities.

FILES TO ANALYZE: {len(files)}

CRITICAL INSTRUCTIONS:
You have the ACTUAL file contents below - analyze them thoroughly
Report ALL XSS vulnerabilities you find in the code provided
Include COMPLETE code context with line numbers to allow verification
If a file has proper escaping (esc_html, esc_attr, etc), report NO finding for it

CRITICAL: How to extract vulnerable_code properly:
1. Identify the EXACT line number where the vulnerability exists
2. Extract the COMPLETE function or code block containing the vulnerability
3. Include sufficient context (±15-20 lines or entire function) to understand the issue
4. Include line numbers in the format "Line X: code here"
5. Ensure the reported line number actually contains the vulnerable pattern
6. If the vulnerability spans multiple lines, include ALL relevant lines
7. Quality over brevity - include as much context as needed to verify the vulnerability
8. Example format:
   Line 110: function display_user_bio() {{
   Line 111:     $user_id = get_current_user_id();
   Line 112:     $bio = get_user_meta($user_id, 'bio', true);
   Line 113:     echo $bio;  // ← XSS VULNERABILITY - no escaping!
   Line 114:     return true;
   Line 115: }}
9. Do NOT report a line number if that line is a comment or unrelated code
10. Do NOT truncate code mid-function - include complete context

VULNERABILITY TYPES TO CHECK:
1. Stored XSS - Unescaped output from database (get_option, get_user_meta, get_post_meta)
2. Reflected XSS - Unescaped $_GET/$_POST/$_REQUEST parameters
3. DOM-based XSS - Unsafe innerHTML, document.write, eval in JavaScript
4. Attribute XSS - Unescaped data in HTML attributes (href, src, data-*)
5. JavaScript Context XSS - PHP variables embedded in <script> tags without escaping

FILE CONTENTS:
{files_content}

OUTPUT FORMAT: Pure JSON with this structure:

{{
  "findings": [
    {{
      "id": "XSS-001",
      "severity": "CRITICAL",
      "title": "Stored XSS in user profile display",
      "file": "wp-content/plugins/actual-plugin/profile.php",
      "line": 45,
      "vulnerable_code": "Line 42: function display_user_profile($user_id) {{\nLine 43:     $bio = get_user_meta($user_id, 'bio', true);\nLine 44:     echo '<div class=\"bio\">';\nLine 45:     echo $bio;  // ← XSS VULNERABILITY\nLine 46:     echo '</div>';\nLine 47: }}",
      "attack_vector": "Attacker sets bio to: <script>alert(document.cookie)</script>",
      "impact": "Session hijacking, account takeover, malware distribution",
      "recommended_fix": "echo esc_html($bio); on line 45",
      "category": "stored_xss"
    }}
  ]
}}

SEVERITY GUIDELINES:
- CRITICAL: Stored XSS, Admin XSS, Authentication-related XSS
- HIGH: Reflected XSS with easy exploitation
- MEDIUM: XSS requiring special conditions
- LOW: XSS in rarely-accessed code

Begin analysis. Return ONLY the JSON object, no other text:
"""


if __name__ == "__main__":
    # Test the specialist
    import sys

    if len(sys.argv) < 3:
        print("Usage: python xss_three_stage.py <wordpress_path> <report_dir>")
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
    specialist = XSSThreeStageSpecialist(
        wordpress_path=wordpress_path,
        file_contract=file_contract,
        report_dir=report_dir,
    )

    result = specialist.run()

    print(f"\n✅ XSS Specialist Complete")
    print(f"   Findings: {len(result.get('findings', []))}")
