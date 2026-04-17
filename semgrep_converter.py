#!/usr/bin/env python3
"""
Semgrep to Specialist Format Converter

Converts Semgrep SAST findings to specialist finding format
so they can be processed by the V3 triage system.
"""

from pathlib import Path
from typing import Dict, List


def convert_semgrep_to_specialist_format(
    semgrep_results: Dict, wordpress_path: str
) -> List[Dict]:
    """
    Convert Semgrep SAST results to specialist finding format for triage.

    Args:
        semgrep_results: Raw Semgrep results with 'results' array
        wordpress_path: Base WordPress path to make file paths relative

    Returns:
        List of findings in specialist format compatible with triage
    """
    specialist_findings = []
    wordpress_path_obj = Path(wordpress_path)

    for result in semgrep_results.get("results", []):
        # Extract key information
        check_id = result.get("check_id", "unknown")
        path = result.get("path", "")
        line = result.get("start", {}).get("line", 0)
        message = result.get("extra", {}).get("message", "")
        metadata = result.get("extra", {}).get("metadata", {})

        # Map Semgrep severity to our format
        likelihood = metadata.get("likelihood", "MEDIUM").upper()
        impact = metadata.get("impact", "MEDIUM").upper()

        # Determine severity based on likelihood + impact
        # IMPORTANT: Return uppercase to match specialist format (CRITICAL, HIGH, MEDIUM, LOW)
        if likelihood == "HIGH" and impact == "HIGH":
            severity = "CRITICAL"
        elif likelihood == "HIGH" or impact == "HIGH":
            severity = "HIGH"
        elif likelihood == "MEDIUM" or impact == "MEDIUM":
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Make path relative
        try:
            relative_path = Path(path).relative_to(wordpress_path_obj)
            file_path = str(relative_path).replace("\\", "/")
        except ValueError:
            # Path is already relative or outside wordpress path
            file_path = path.replace(str(wordpress_path_obj) + "\\", "").replace(
                str(wordpress_path_obj) + "/", ""
            )

        # Generate clean title from check_id
        title_parts = check_id.split(".")[-1].replace("-", " ").split()
        title = " ".join(word.capitalize() for word in title_parts)

        # Convert to specialist format
        finding = {
            "id": f"semgrep-{check_id}-{line}",
            "title": f"Semgrep SAST: {title}",
            "description": message,
            "severity": severity,
            "file": file_path,
            "line": line,
            "category": "semgrep-sast",
            "cwe": metadata.get("cwe", []),
            "owasp": metadata.get("owasp", []),
            "confidence": metadata.get("confidence", "MEDIUM"),
            "source": "Semgrep SAST",
            "recommendation": f"Review Semgrep finding: {check_id}. Apply recommended sanitization or fix.",
            "references": metadata.get("references", []),
            "vulnerability_class": metadata.get("vulnerability_class", []),
        }

        specialist_findings.append(finding)

    return specialist_findings


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 3:
        print(
            "Usage: python semgrep_converter.py <semgrep-results.json> <wordpress_path>"
        )
        sys.exit(1)

    semgrep_file = sys.argv[1]
    wordpress_path = sys.argv[2]

    with open(semgrep_file, "r") as f:
        semgrep_results = json.load(f)

    findings = convert_semgrep_to_specialist_format(semgrep_results, wordpress_path)

    print(json.dumps({"findings": findings}, indent=2))
    print(
        f"\n✅ Converted {len(findings)} Semgrep findings to specialist format",
        file=sys.stderr,
    )
