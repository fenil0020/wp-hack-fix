#!/usr/bin/env python3
"""
WordPress Security Audit - Report Parser
Parses markdown audit reports into structured JSON for the UI
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from auto_fix_classifier import AutoFixClassifier
except ImportError:
    # Fallback if classifier not available
    AutoFixClassifier = None


class ReportParser:
    """Parse markdown security reports into structured data"""

    # Severity patterns
    SEVERITY_PATTERNS = {
        "critical": r"🔴|CRITICAL|critical",
        "high": r"🟠|HIGH|high",
        "medium": r"🟡|MEDIUM|medium",
        "low": r"🟢|LOW|low",
    }

    # Issue type patterns
    ISSUE_TYPES = {
        "malware": r"malware|malicious|backdoor|MALWARE|BACKDOOR",
        "sql_injection": r"SQL.?injection|SQLi",
        "xss": r"XSS|Cross-Site Scripting",
        "csrf": r"CSRF|Cross-Site Request Forgery",
        "auth": r"authentication|authorization|AUTH",
        "file_security": r"file.?upload|file.?inclusion",
        "other": r".*",
    }

    def __init__(self, reports_dir: str):
        """Initialize parser with reports directory path"""
        self.reports_dir = Path(reports_dir)

    def parse_all_reports(self) -> Dict[str, Any]:
        """
        Parse all markdown reports and return structured data

        Returns:
            {
                'summary': {...},
                'reports': [...],
                'issues': [...],
                'stats': {...}
            }
        """
        if not self.reports_dir.exists():
            return self._empty_result()

        reports = []
        all_issues = []

        # Parse each report file (01-06 and 11-14)
        for report_file in sorted(self.reports_dir.glob("*.md")):
            if report_file.name.startswith(
                ("01", "02", "03", "04", "05", "06", "11", "12", "13", "14")
            ):
                report_data = self._parse_single_report(report_file)
                reports.append(report_data)
                all_issues.extend(report_data["issues"])

        # Generate summary statistics
        stats = self._generate_stats(all_issues)
        summary = self._generate_summary(all_issues, reports)

        return {
            "summary": summary,
            "reports": reports,
            "issues": all_issues,
            "stats": stats,
        }

    def _parse_single_report(self, report_file: Path) -> Dict[str, Any]:
        """Parse a single markdown report file"""
        content = report_file.read_text(encoding="utf-8", errors="ignore")

        # Extract report metadata
        report_id = report_file.stem
        report_name = self._extract_report_name(content, report_id)

        # Extract issues from the report
        issues = self._extract_issues(content, report_id)

        # Determine overall severity
        severity = self._determine_report_severity(issues)

        return {
            "id": report_id,
            "name": report_name,
            "file": str(report_file.name),
            "size": report_file.stat().st_size,
            "severity": severity,
            "issues_count": len(issues),
            "issues": issues,
            "content": content[:1000],  # First 1000 chars for preview
        }

    def _extract_report_name(self, content: str, report_id: str) -> str:
        """Extract the report title from markdown content"""
        # Look for the first H1 heading
        match = re.search(r"^#\s+(.+)$", content, re.MULTILINE)
        if match:
            return match.group(1).strip()

        # Fallback to report ID
        name_map = {
            "01-discovery": "Discovery & Mapping",
            "02-sql-injection": "SQL Injection Vulnerabilities",
            "03-xss": "XSS Vulnerabilities",
            "04-auth": "Authentication & Authorization",
            "05-file-security": "File Security",
            "06-additional": "Additional Security Checks",
        }
        return name_map.get(report_id, report_id)

    def _extract_issues(self, content: str, report_id: str) -> List[Dict[str, Any]]:
        """Extract individual security issues from report content"""
        issues = []

        # Different extraction strategies based on report type
        if report_id == "01-discovery":
            issues.extend(self._extract_malware_issues(content))
        else:
            # All other reports use the standard vulnerability format
            issues.extend(self._extract_vulnerability_issues(content, report_id))

        return issues

    def _extract_malware_issues(self, content: str) -> List[Dict[str, Any]]:
        """Extract malware/plugin issues from discovery report - BE AGGRESSIVE!"""
        issues = []

        # Pattern 1: ### 1. **plugin-name** - MALWARE BACKDOOR
        plugin_pattern1 = r"###\s+\d+\.\s+\*\*(.+?)\*\*\s*-\s*(.+?)(?=\n)"
        matches1 = re.finditer(plugin_pattern1, content)

        for match in matches1:
            plugin_name = match.group(1).strip()
            issue_type = match.group(2).strip()

            # Only process if it's clearly malware/backdoor
            if any(
                keyword in issue_type.lower()
                for keyword in ["malware", "backdoor", "fake", "malicious"]
            ):
                location = f"wp-content/plugins/{plugin_name}/"

                issues.append(
                    {
                        "id": f"MALWARE-{len(issues) + 1:03d}",
                        "type": "malware",
                        "severity": "critical",
                        "title": f"DELETE MALWARE: {plugin_name}",
                        "description": f"{issue_type}",
                        "file": location,
                        "line": 1,
                        "auto_fixable": True,
                        "fix_type": "delete_plugin",
                        "current_code": f"Malicious plugin directory: {location}",
                        "fix_code": f"# DELETE THIS MALICIOUS PLUGIN:\nrm -rf {location}\n# Or via WordPress admin, delete the '{plugin_name}' plugin",
                        "estimated_time": "10s",
                        "risk": "low",
                    }
                )

        # Pattern 2: Extract backdoor admin accounts - multiple formats
        # "Creates hidden admin user: `username`"
        admin_pattern1 = r"[Cc]reates hidden admin(?:\s+user)?:\s*`(.+?)`"
        # "hidden admin user: `username` with password"
        admin_pattern2 = r"hidden admin(?:istrator)?\s+(?:user|account):\s*`(.+?)`"

        all_admin_matches = []
        all_admin_matches.extend(re.finditer(admin_pattern1, content))
        all_admin_matches.extend(re.finditer(admin_pattern2, content))

        seen_usernames = set()
        for match in all_admin_matches:
            username = match.group(1).split("/")[0].strip()
            if username and username not in seen_usernames:
                seen_usernames.add(username)

                issues.append(
                    {
                        "id": f"BACKDOOR-{len(seen_usernames):03d}",
                        "type": "backdoor",
                        "severity": "critical",
                        "title": f"DELETE BACKDOOR USER: {username}",
                        "description": f"Hidden administrator account that provides attackers full site access",
                        "file": "wp_users table (database)",
                        "line": 1,
                        "auto_fixable": True,
                        "fix_type": "delete_user",
                        "current_code": f"Backdoor admin username: {username}",
                        "fix_code": f"# DELETE THIS BACKDOOR USER:\nwp user delete {username} --yes --network\n# Or manually delete from database wp_users table",
                        "estimated_time": "5s",
                        "risk": "low",
                        "username": username,
                    }
                )

        return issues

    def _extract_vulnerability_issues(
        self, content: str, report_id: str
    ) -> List[Dict[str, Any]]:
        """Extract vulnerabilities from SQL, XSS, Auth, File, or Additional reports"""
        issues = []

        # Pattern for vulnerability sections (e.g., ### **[SQLi-001]:**, ### **[XSS-002]:**)
        # Also matches ### **CODE-###:** format
        vuln_pattern = r"###\s+\*?\*?\[?([A-Z]+-\d+)\]?:?\s*(.+?)(?=\n###|\Z)"
        matches = re.finditer(vuln_pattern, content, re.DOTALL | re.MULTILINE)

        for match in matches:
            issue_id = match.group(1)
            section_content = match.group(2)

            # Extract title (remove markdown ** formatting)
            title_match = re.search(r"^(.+?)[\n\r]", section_content)
            title = (
                title_match.group(1).strip() if title_match else section_content[:100]
            )
            title = title.strip("*").strip()  # Remove ** from title

            # Extract severity
            severity = self._extract_severity(section_content)

            # Extract file and line
            file_match = re.search(r"\*\*File:\*\*\s+`(.+?)`", section_content)
            # Match both "Line:" and "Lines:" with various formats (single, range, comma-separated)
            line_match = re.search(r"\*\*Lines?:\*\*\s+([\d,\s-]+)", section_content)

            file_path = file_match.group(1) if file_match else None
            # Extract first line number from the match
            if line_match:
                line_str = line_match.group(1).strip()
                # Get first number (handles "19-167", "113, 124, 136", "123")
                first_num = re.search(r"(\d+)", line_str)
                line_number = int(first_num.group(1)) if first_num else None
            else:
                line_number = None

            # Extract fix code if available
            fix_code = self._extract_fix_code(section_content)
            current_code = self._extract_current_code(section_content)

            # Create the issue object first
            issue = {
                "id": issue_id,
                "type": self._determine_issue_type(issue_id, title),
                "severity": severity,
                "title": title,
                "description": self._extract_description(section_content),
                "file": file_path,
                "line": line_number,
                "current_code": current_code,
                "fix_code": fix_code,
            }

            # Use intelligent classifier if available, otherwise fallback to aggressive mode
            if AutoFixClassifier:
                auto_fixable, reason = AutoFixClassifier.is_auto_fixable(issue)
                risk_level = AutoFixClassifier.classify_risk_level(issue)
                fix_approach = AutoFixClassifier.suggest_fix_approach(issue)

                issue["auto_fixable"] = auto_fixable
                issue["auto_fix_reason"] = reason
                issue["risk"] = risk_level
                issue["fix_type"] = fix_approach["method"]
                issue["fix_tool"] = fix_approach["tool"]
                issue["fix_steps"] = fix_approach["steps"]
                issue["rollback"] = fix_approach["rollback"]
                issue["estimated_time"] = "30s" if auto_fixable else "manual"
            else:
                # Fallback: Maximum aggression mode
                has_any_code = bool(fix_code or current_code)
                has_file = bool(file_path)
                is_config = "cfg" in issue_id.lower() or "config" in issue_id.lower()
                is_critical = severity == "critical"
                is_high = severity == "high"

                auto_fixable = (
                    has_any_code or (has_file and (is_critical or is_high)) or is_config
                )

                issue["auto_fixable"] = auto_fixable
                issue["fix_type"] = "code_patch" if auto_fixable else "manual"
                issue["estimated_time"] = "30s" if auto_fixable else "manual"
                issue["risk"] = "medium" if auto_fixable else "review"

            issues.append(issue)

        return issues

    def _extract_severity(self, text: str) -> str:
        """Extract severity level from text"""
        for severity, pattern in self.SEVERITY_PATTERNS.items():
            if re.search(pattern, text, re.IGNORECASE):
                return severity
        return "medium"

    def _determine_issue_type(self, issue_id: str, title: str) -> str:
        """Determine issue type from ID and title"""
        text = f"{issue_id} {title}"
        for issue_type, pattern in self.ISSUE_TYPES.items():
            if re.search(pattern, text, re.IGNORECASE):
                return issue_type
        return "other"

    def _extract_fix_code(self, text: str) -> Optional[str]:
        """Extract recommended fix code from markdown code blocks"""
        # Look for "Recommended Fix" or "Fixed Code" sections
        fix_pattern = (
            r"(?:Recommended Fix|Fixed Code|After).*?```(?:php)?\s*\n(.+?)\n```"
        )
        match = re.search(fix_pattern, text, re.DOTALL | re.IGNORECASE)
        return match.group(1).strip() if match else None

    def _extract_current_code(self, text: str) -> Optional[str]:
        """Extract vulnerable code from markdown code blocks"""
        # Look for "Vulnerable Code" or "Before" sections
        current_pattern = (
            r"(?:Vulnerable Code|Current|Before).*?```(?:php)?\s*\n(.+?)\n```"
        )
        match = re.search(current_pattern, text, re.DOTALL | re.IGNORECASE)
        return match.group(1).strip() if match else None

    def _extract_description(self, text: str) -> str:
        """Extract issue description (first paragraph after heading)"""
        # Get first paragraph
        lines = text.strip().split("\n")
        description_lines = []
        for line in lines[:10]:  # First 10 lines
            line = line.strip()
            if line and not line.startswith(("*", "-", "#", "`")):
                description_lines.append(line)
                if len(description_lines) >= 3:  # Max 3 lines
                    break
        return " ".join(description_lines)[:200]  # Max 200 chars

    def _determine_report_severity(self, issues: List[Dict]) -> str:
        """Determine overall severity of a report based on its issues"""
        if not issues:
            return "low"

        severities = [issue["severity"] for issue in issues]
        if "critical" in severities:
            return "critical"
        elif "high" in severities:
            return "high"
        elif "medium" in severities:
            return "medium"
        return "low"

    def _generate_stats(self, issues: List[Dict]) -> Dict[str, Any]:
        """Generate statistics from all issues"""
        stats = {
            "total_issues": len(issues),
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "by_type": {},
            "auto_fixable": 0,
            "manual_review": 0,
        }

        for issue in issues:
            # Count by severity
            severity = issue.get("severity", "medium")
            stats["by_severity"][severity] = stats["by_severity"].get(severity, 0) + 1

            # Count by type
            issue_type = issue.get("type", "other")
            stats["by_type"][issue_type] = stats["by_type"].get(issue_type, 0) + 1

            # Count fixable vs manual
            if issue.get("auto_fixable"):
                stats["auto_fixable"] += 1
            else:
                stats["manual_review"] += 1

        # Add top-level severity counts for frontend compatibility
        stats["critical"] = stats["by_severity"]["critical"]
        stats["high"] = stats["by_severity"]["high"]
        stats["medium"] = stats["by_severity"]["medium"]
        stats["low"] = stats["by_severity"]["low"]

        return stats

    def _generate_summary(
        self, issues: List[Dict], reports: List[Dict]
    ) -> Dict[str, Any]:
        """Generate executive summary"""
        critical_count = sum(1 for i in issues if i.get("severity") == "critical")
        high_count = sum(1 for i in issues if i.get("severity") == "high")

        # Determine alert level
        alert_level = (
            "critical" if critical_count > 0 else "high" if high_count > 0 else "medium"
        )
        alert_message = self._get_alert_message(critical_count, high_count, len(issues))

        # FIX: Load component counts from security-report-triaged.json if it exists
        malware_components = 0
        vulnerable_components = 0
        low_risk_components = 0

        triaged_report = self.reports_dir / "security-report-triaged.json"

        # DEBUG: Log that this code is being executed
        try:
            with open(
                "C:\\Users\\Hardy\\wordpress-security-audits\\reportparser-called.log",
                "a",
            ) as debugf:
                debugf.write(
                    f"ReportParser._generate_summary called, triaged_report={triaged_report}, exists={triaged_report.exists()}\n"
                )
        except:
            pass

        if triaged_report.exists():
            try:
                import json

                with open(triaged_report) as f:
                    report_data = json.load(f)
                    summary_data = report_data.get("summary", {})
                    malware_components = summary_data.get("malware_components", 0)
                    vulnerable_components = summary_data.get("vulnerable_components", 0)
                    low_risk_components = summary_data.get("low_risk_components", 0)
            except:
                pass  # If reading fails, use defaults of 0

        return {
            "alert_level": alert_level,
            "alert_message": alert_message,
            "total_issues": len(issues),
            "critical_issues": critical_count,
            "high_issues": high_count,
            "reports_count": len(reports),
            "malware_components": malware_components,
            "vulnerable_components": vulnerable_components,
            "low_risk_components": low_risk_components,
        }

    def _get_alert_message(self, critical: int, high: int, total: int) -> str:
        """Get appropriate alert message based on issue counts"""
        if critical > 10:
            return f"CRITICAL SECURITY ALERT: {critical} critical vulnerabilities detected. Immediate action required!"
        elif critical > 0:
            return f"Security Alert: {critical} critical issue(s) found. Please review and fix promptly."
        elif high > 5:
            return f"Multiple high-severity issues detected ({high} issues). Schedule security review."
        elif high > 0:
            return f"{high} high-severity issue(s) found. Review recommended."
        elif total > 0:
            return f"{total} security issue(s) detected. Review when convenient."
        return "No critical security issues detected."

    def _empty_result(self) -> Dict[str, Any]:
        """Return empty result structure"""
        return {
            "summary": {
                "alert_level": "none",
                "alert_message": "No reports found.",
                "total_issues": 0,
                "critical_issues": 0,
                "high_issues": 0,
                "reports_count": 0,
            },
            "reports": [],
            "issues": [],
            "stats": {
                "total_issues": 0,
                "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                "by_type": {},
                "auto_fixable": 0,
                "manual_review": 0,
            },
        }


# Utility function for easy import
def parse_reports(reports_dir: str) -> Dict[str, Any]:
    """
    Parse all security reports in a directory

    Args:
        reports_dir: Path to directory containing .md report files

    Returns:
        Structured dictionary with summary, reports, issues, and stats
    """
    parser = ReportParser(reports_dir)
    return parser.parse_all_reports()


if __name__ == "__main__":
    # Test the parser
    import sys

    if len(sys.argv) > 1:
        report_dir = sys.argv[1]
    else:
        # Default test directory
        report_dir = (
            "security-audit-reports/riversdaleprestigecomau-100625-20251009-140504"
        )

    print(f"Parsing reports from: {report_dir}\n")

    result = parse_reports(report_dir)

    print("=" * 60)
    print("SECURITY AUDIT SUMMARY")
    print("=" * 60)
    print(f"Alert Level: {result['summary']['alert_level'].upper()}")
    print(f"Message: {result['summary']['alert_message']}")
    print(f"\nTotal Issues: {result['stats']['total_issues']}")
    print(f"  🔴 Critical: {result['stats']['by_severity']['critical']}")
    print(f"  🟠 High: {result['stats']['by_severity']['high']}")
    print(f"  🟡 Medium: {result['stats']['by_severity']['medium']}")
    print(f"  🟢 Low: {result['stats']['by_severity']['low']}")
    print(f"\n💡 Auto-fixable: {result['stats']['auto_fixable']}")
    print(f"⚠️  Manual review: {result['stats']['manual_review']}")
    print(f"\nReports analyzed: {len(result['reports'])}")

    # Show first few issues
    if result["issues"]:
        print(f"\nFirst 3 issues:")
        for issue in result["issues"][:3]:
            print(f"\n  [{issue['id']}] {issue['severity'].upper()}")
            print(f"  {issue['title']}")
            if issue.get("file"):
                location = f"{issue['file']}"
                if issue.get("line"):
                    location += f":{issue['line']}"
                print(f"  Location: {location}")
            print(f"  Auto-fixable: {'Yes' if issue.get('auto_fixable') else 'No'}")

    # Save JSON output
    output_file = f"{report_dir}/parsed-report.json"
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print(f"\n✓ Full JSON saved to: {output_file}")
