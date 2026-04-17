#!/usr/bin/env python3
"""
Field Normalization Utility

Normalizes specialist/triage field names to UI-expected schema.

Specialist fields → UI fields mapping:
- impact + issue → description
- recommended_fix → recommendation
- attack_vector, vulnerable_code preserved as-is
"""

import json
import re
from pathlib import Path
from typing import Dict, List


def extract_component_info(file_path: str) -> tuple:
    """
    Extract component_name and component_type from WordPress file path.

    Args:
        file_path: Path like "wp-content/plugins/my-plugin/file.php"

    Returns:
        (component_name, component_type) or (None, None) if not in plugin/theme
    """
    if not file_path:
        return None, None

    # Normalize path separators
    file_path = file_path.replace('\\', '/')

    # Plugin pattern: wp-content/plugins/plugin-name/...
    plugin_match = re.search(r'wp-content/plugins/([^/]+)', file_path)
    if plugin_match:
        return plugin_match.group(1), 'plugin'

    # Theme pattern: wp-content/themes/theme-name/...
    theme_match = re.search(r'wp-content/themes/([^/]+)', file_path)
    if theme_match:
        return theme_match.group(1), 'theme'

    # MU-Plugin pattern: wp-content/mu-plugins/...
    mu_plugin_match = re.search(r'wp-content/mu-plugins/([^/]+)', file_path)
    if mu_plugin_match:
        return mu_plugin_match.group(1), 'mu-plugin'

    # Core files: wp-includes/... or wp-admin/...
    if 'wp-includes/' in file_path or 'wp-admin/' in file_path:
        return 'wordpress-core', 'core'

    return None, None


def normalize_issue_fields(issue: Dict) -> Dict:
    """
    Normalize a single issue's field names to match UI expectations.

    Returns the same issue dict with added/normalized fields.
    """
    # FIELD 0: confidence → specialist_confidence (CRITICAL FIX!)
    # Specialist uses deprecated 'confidence' field, must convert to 'specialist_confidence'
    if 'confidence' in issue and 'specialist_confidence' not in issue:
        issue['specialist_confidence'] = issue['confidence']
        # Keep 'confidence' for backwards compatibility, but specialist_confidence takes precedence

    # FIELD 0.5: component_name and component_type extraction (CRITICAL FIX!)
    # Extract component metadata from file path if not already set
    if (not issue.get('component_name') or not issue.get('component_type')) and issue.get('file'):
        component_name, component_type = extract_component_info(issue['file'])
        if component_name and not issue.get('component_name'):
            issue['component_name'] = component_name
        if component_type and not issue.get('component_type'):
            issue['component_type'] = component_type

    # FIELD 1: description
    # Build rich description from title, impact, issue, and vulnerable_code
    if 'description' not in issue or not issue.get('description'):
        desc_parts = []

        if issue.get('title'):
            desc_parts.append(issue['title'])

        if issue.get('impact'):
            desc_parts.append(f"\n\n**IMPACT:**\n{issue['impact']}")

        if issue.get('issue'):
            desc_parts.append(f"\n\n**DETAILS:**\n{issue['issue']}")

        if issue.get('attack_scenario'):
            desc_parts.append(f"\n\n**ATTACK SCENARIO:**\n{issue['attack_scenario']}")

        if issue.get('vulnerable_code'):
            code = issue['vulnerable_code']
            if len(code) < 500:  # Only include if reasonably short
                desc_parts.append(f"\n\n**VULNERABLE CODE:**\n```\n{code}\n```")

        issue['description'] = ''.join(desc_parts) if desc_parts else 'Security vulnerability detected'

    # FIELD 2: recommendation
    # Map from recommended_fix, fix, or auto_fix_reasoning
    if 'recommendation' not in issue or not issue.get('recommendation'):
        if issue.get('recommended_fix'):
            issue['recommendation'] = issue['recommended_fix']
        elif issue.get('fix'):  # Some specialists use 'fix' instead of 'recommended_fix'
            issue['recommendation'] = issue['fix']
        elif issue.get('auto_fix_reasoning'):
            issue['recommendation'] = issue['auto_fix_reasoning']
        else:
            # Generate basic recommendation
            severity = issue.get('severity', 'security').upper()
            file_path = issue.get('file', 'the affected file')
            issue['recommendation'] = f"Review and remediate this {severity} vulnerability in {file_path}. Consult security best practices and apply appropriate fixes."

    # Keep all original specialist fields for reference
    # (impact, recommended_fix, vulnerable_code, attack_vector, etc.)

    return issue


def normalize_report_fields(report: Dict) -> Dict:
    """
    Normalize all issues in a security report.

    Args:
        report: Security report dict with 'issues' array

    Returns:
        Modified report with normalized issue fields
    """
    if 'issues' in report and isinstance(report['issues'], list):
        for issue in report['issues']:
            normalize_issue_fields(issue)

    return report


def normalize_report_file(report_file_path: str) -> bool:
    """
    Load, normalize, and save a security report file in-place.

    Args:
        report_file_path: Path to security-report.json

    Returns:
        True if successful, False otherwise
    """
    try:
        report_path = Path(report_file_path)

        if not report_path.exists():
            print(f"ERROR: Report file not found: {report_file_path}")
            return False

        # Load report
        with open(report_path, 'r', encoding='utf-8') as f:
            report = json.load(f)

        # Normalize fields
        report = normalize_report_fields(report)

        # Save back
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2)

        issue_count = len(report.get('issues', []))
        print(f"✅ Normalized {issue_count} issues in {report_file_path}")
        return True

    except Exception as e:
        print(f"ERROR normalizing report: {e}")
        return False


if __name__ == '__main__':
    import sys

    if len(sys.argv) < 2:
        print("Usage: python normalize_report_fields.py <path-to-security-report.json>")
        sys.exit(1)

    report_file = sys.argv[1]
    success = normalize_report_file(report_file)
    sys.exit(0 if success else 1)
