#!/usr/bin/env python3
"""
Multi-Scan Merger - Runs multiple scans and merges unique issues
Ensures no security issues are missed due to AI non-determinism
"""

import json
import hashlib
from typing import List, Dict, Any
from pathlib import Path


class MultiScanMerger:
    """Merge results from multiple security scans"""

    def __init__(self):
        pass

    def _normalize_issue(self, issue: Dict[str, Any]) -> str:
        """
        Create a normalized fingerprint for an issue to detect duplicates

        Uses: type, severity, file, line, and key parts of description
        """
        fingerprint_parts = [
            issue.get('type', '').lower(),
            issue.get('severity', '').lower(),
            issue.get('file', '').replace('\\', '/'),
            str(issue.get('line', '')),
            # First 100 chars of description (normalized)
            issue.get('description', '')[:100].lower().strip()
        ]

        fingerprint_str = '|'.join(fingerprint_parts)
        return hashlib.md5(fingerprint_str.encode()).hexdigest()

    def merge_scans(self, scan_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Merge multiple scan results into one comprehensive report

        Args:
            scan_results: List of scan result dicts, each containing 'issues'

        Returns:
            Merged result with deduplicated issues and metadata
        """
        if not scan_results:
            return {'issues': [], 'scans_merged': 0}

        # Filter out failed scans (those with 'error' key and no issues)
        successful_scans = [
            scan for scan in scan_results
            if not (scan.get('error') and len(scan.get('issues', [])) == 0)
        ]

        if not successful_scans:
            return {'issues': [], 'scans_merged': 0, 'error': 'All scans failed'}

        # Track unique issues by fingerprint
        unique_issues = {}
        issue_seen_count = {}  # How many scans found this issue

        for scan_idx, scan in enumerate(successful_scans):
            issues = scan.get('issues', [])

            for issue in issues:
                fingerprint = self._normalize_issue(issue)

                if fingerprint not in unique_issues:
                    # First time seeing this issue
                    unique_issues[fingerprint] = issue
                    issue_seen_count[fingerprint] = 1
                else:
                    # Seen before - increment count and merge details
                    issue_seen_count[fingerprint] += 1

                    # Merge additional context if available
                    existing = unique_issues[fingerprint]

                    # Use longer description if available
                    if len(issue.get('description', '')) > len(existing.get('description', '')):
                        existing['description'] = issue['description']

                    # Merge fix_code if different
                    if issue.get('fix_code') and issue.get('fix_code') != existing.get('fix_code'):
                        if 'alternative_fixes' not in existing:
                            existing['alternative_fixes'] = []
                        existing['alternative_fixes'].append(issue['fix_code'])

        # Add confidence score based on how many SUCCESSFUL scans found it
        total_scans = len(successful_scans)
        for fingerprint, issue in unique_issues.items():
            seen_count = issue_seen_count[fingerprint]
            issue['confidence'] = seen_count / total_scans
            issue['detected_in_scans'] = f"{seen_count}/{total_scans}"

        # Sort by confidence (most consistent issues first), then by severity
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        sorted_issues = sorted(
            unique_issues.values(),
            key=lambda x: (
                -x['confidence'],  # Higher confidence first
                severity_order.get(x.get('severity', 'info').lower(), 5)
            )
        )

        return {
            'issues': sorted_issues,
            'scans_merged': total_scans,
            'total_issues_found': len(sorted_issues),
            'issues_found_in_all_scans': sum(1 for fp in unique_issues if issue_seen_count[fp] == total_scans),
            'issues_found_in_one_scan_only': sum(1 for fp in unique_issues if issue_seen_count[fp] == 1)
        }

    def save_merged_report(self, merged_result: Dict[str, Any], output_path: str):
        """Save merged report to JSON file"""
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with open(output_file, 'w') as f:
            json.dump(merged_result, f, indent=2)

        return str(output_file)


def main():
    """Test the merger with sample data"""
    # Simulate 2 scans with some overlapping and some unique issues
    scan1 = {
        'issues': [
            {
                'type': 'xss',
                'severity': 'high',
                'file': 'wp-content/themes/theme/functions.php',
                'line': 939,
                'description': 'Reflected XSS vulnerability in search function',
                'fix_code': 'echo esc_html($_GET["s"]);'
            },
            {
                'type': 'malware',
                'severity': 'critical',
                'file': 'wp-content/plugins/malicious-plugin/backdoor.php',
                'line': 1,
                'description': 'PHP Backdoor detected with eval() code execution'
            }
        ]
    }

    scan2 = {
        'issues': [
            {
                'type': 'xss',
                'severity': 'high',
                'file': 'wp-content/themes/theme/functions.php',
                'line': 939,
                'description': 'Reflected XSS in search - user input not sanitized',  # Similar issue
                'fix_code': 'echo esc_html($_GET["s"]);'
            },
            {
                'type': 'path_traversal',
                'severity': 'high',
                'file': 'wp-content/plugins/contact-form/admin.php',
                'line': 329,
                'description': 'Path traversal vulnerability allows file access'
            }
        ]
    }

    merger = MultiScanMerger()
    result = merger.merge_scans([scan1, scan2])

    print(f"Scans merged: {result['scans_merged']}")
    print(f"Total unique issues: {result['total_issues_found']}")
    print(f"Issues found in all scans: {result['issues_found_in_all_scans']}")
    print(f"Issues found in only one scan: {result['issues_found_in_one_scan_only']}")
    print("\nMerged Issues:")
    for issue in result['issues']:
        print(f"  - [{issue['severity']}] {issue['type']} in {issue['file']} "
              f"(confidence: {issue['confidence']:.0%}, detected: {issue['detected_in_scans']})")


if __name__ == '__main__':
    main()
