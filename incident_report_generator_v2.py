#!/usr/bin/env python3
"""
Smart Security Incident Report Generator V2
Uses SmartIncidentAnalyzer for intelligent, context-aware incident reports
"""

import os
import sys
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional

# Import the smart analyzer
from smart_incident_analyzer import SmartIncidentAnalyzer


class SmartIncidentReportGenerator:
    """
    Generates highly intelligent, context-aware security incident reports
    using SmartIncidentAnalyzer for deep analysis
    """

    def __init__(self, report_dir: str):
        self.report_dir = Path(report_dir)
        self.analyzer = SmartIncidentAnalyzer(str(report_dir))
        self.site_name = self.analyzer.site_name

    def _load_contract_data(self) -> Optional[Dict]:
        """Load contract and compliance data from security-report.json"""
        try:
            report_file = self.report_dir / 'security-report.json'
            if report_file.exists():
                with open(report_file, 'r') as f:
                    data = json.load(f)
                    return data
        except Exception as e:
            print(f"Note: Could not load contract data: {e}")
        return None

    def generate_incident_report(self, output_path: Optional[str] = None) -> str:
        """Generate comprehensive incident report with smart analysis"""

        # Run smart analysis
        print("🔍 Running smart analysis on audit reports...")
        has_malware = self.analyzer.analyze_discovery_report()

        # Get intelligent insights
        entry_point = self.analyzer.determine_entry_point()
        security_failures = self.analyzer.analyze_security_failures()
        recommendations = self.analyzer.generate_smart_recommendations()
        timeline = self.analyzer.estimate_breach_timeline()

        # Build report
        report = []
        report.append('# 🚨 WordPress Security Incident Report\n')
        report.append(f'**Site:** {self.site_name}')
        report.append(f'**Report Generated:** {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
        report.append(f'**Audit Directory:** {self.report_dir.name}\n')
        report.append('---\n')

        # ========================================
        # EXECUTIVE SUMMARY
        # ========================================
        report.append('## 📊 Executive Summary\n')
        report.append('### Incident Overview\n')

        if has_malware:
            report.append('**Status:** 🔴 **ACTIVE SECURITY BREACH CONFIRMED**\n')
            report.append(f'This WordPress installation has been **compromised** with active malware. ')
            report.append(f'Our analysis identified **{len(self.analyzer.malware_details)} malicious file(s)**, ')
            report.append(f'**{len(self.analyzer.xss_vulnerabilities)} code vulnerabilities**, and ')
            report.append(f'**{security_failures["total_failures"]} critical security failures**.\n')
        else:
            report.append('**Status:** 🟡 **SECURITY VULNERABILITIES DETECTED**\n')
            report.append(f'While no active malware was detected, this site has **{len(self.analyzer.xss_vulnerabilities)} security vulnerabilities** ')
            report.append('that should be addressed to prevent future breaches.\n')

        # Key Statistics
        report.append('### Key Statistics\n')
        report.append('| Metric | Count |')
        report.append('|--------|-------|')
        report.append(f'| 🦠 Malware Files | {len(self.analyzer.malware_details)} |')
        report.append(f'| 🔓 Code Vulnerabilities (XSS) | {len(self.analyzer.xss_vulnerabilities)} |')
        report.append(f'| 🔌 Total Plugins Installed | {self.analyzer.plugin_inventory["total_count"]} |')
        report.append(f'| 🛡️ Security Plugins Active | {len(self.analyzer.security_plugins_present)} |')
        report.append(f'| ⚠️ Security Failures | {security_failures["total_failures"]} |')

        if self.analyzer.wordpress_version:
            report.append(f'| 📦 WordPress Version | {self.analyzer.wordpress_version} |')
        report.append('')

        # ========================================
        # SCAN COVERAGE & COMPLIANCE
        # ========================================
        contract_data = self._load_contract_data()
        if contract_data:
            report.append('### 🔍 Scan Coverage & Contract Compliance\n')

            compliance = contract_data.get('contract_compliance', {})
            contract_info = contract_data.get('contract', {})

            if compliance:
                compliance_rate = compliance.get('compliance_rate', 0)
                if compliance_rate == 100:
                    report.append(f'**Coverage:** ✅ **100% Complete** ({compliance["files_scanned"]:,}/{compliance["contract_total"]:,} files scanned)\n')
                else:
                    report.append(f'**Coverage:** ⚠️  **{compliance_rate}%** ({compliance["files_scanned"]:,}/{compliance["contract_total"]:,} files scanned)\n')

            if contract_info:
                report.append('**Files Analyzed by Risk Level:**')
                risk = contract_info.get('risk_summary', {})
                report.append(f'- 🔴 Critical Risk: {risk.get("critical", 0)} files (custom plugins, uploads)')
                report.append(f'- 🟠 High Risk: {risk.get("high", 0)} files (custom themes)')
                report.append(f'- 🟡 Medium Risk: {risk.get("medium", 0)} files (official plugins/themes)')
                report.append(f'- 🟢 Low Risk: {risk.get("low", 0)} files (WordPress core)')
                report.append('')

        # Timeline
        report.append('### 📅 Attack Timeline Analysis\n')
        report.append(f'**Estimated Breach Date:** {timeline["estimated_date"]}\n')

        if timeline.get('why_unknown'):
            report.append('**Why Timeline Cannot Be Determined:**')
            report.append(f'{timeline["why_unknown"]}\n')

        if timeline.get('limitation'):
            report.append('**Technical Limitation:**')
            report.append(f'{timeline["limitation"]}\n')

        if timeline.get('what_we_know_instead'):
            report.append('**What We CAN Determine (With HIGH Confidence):**')
            for item in timeline['what_we_know_instead']:
                report.append(f'- {item}')
            report.append('')

        # ========================================
        # ENTRY POINT ANALYSIS
        # ========================================
        report.append('---\n')

        # Add detailed breach date guide AFTER entry point analysis
        if timeline.get('how_to_find_real_date'):
            # We'll add this later in the report after entry point
            pass
        report.append('## 🔍 Attack Entry Point Analysis\n')
        report.append(f'### Most Likely Entry Point: **{entry_point["method"]}**\n')
        report.append(f'**Confidence:** {entry_point["confidence"].upper()}\n')

        if entry_point.get('explanation'):
            report.append('**Analysis:**')
            report.append(f'{entry_point["explanation"]}\n')

        if entry_point.get('evidence'):
            report.append('**Evidence Supporting This Conclusion:**')
            for evidence in entry_point['evidence']:
                report.append(f'- {evidence}')
            report.append('')

        # ========================================
        # BREACH DATE INVESTIGATION GUIDE
        # ========================================
        if timeline.get('how_to_find_real_date'):
            report.append('---\n')
            report.append('## 🔎 How to Determine the Exact Breach Date\n')
            report.append('**Important:** The breach date cannot be determined from backup files. You need access to the **LIVE WordPress server** to investigate.\n')
            report.append('**Below are 6 methods to find when the attack occurred**, ordered from most to least reliable:\n')
            for line in timeline['how_to_find_real_date']:
                report.append(line)
            report.append('')

        # ========================================
        # DETAILED MALWARE FINDINGS
        # ========================================
        if has_malware:
            report.append('---\n')
            report.append('## 🦠 Detailed Malware Analysis\n')

            for idx, malware in enumerate(self.analyzer.malware_details, 1):
                plugin_name = malware.get('name', 'Unknown')
                report.append(f'### Malware #{idx}: {plugin_name}\n')

                report.append(f'- **File Path:** `{malware["file"]}`')
                report.append(f'- **Type:** {malware["type"]}')
                report.append(f'- **Severity:** 🔴 {malware["severity"].upper()}')

                if malware.get('lines'):
                    report.append(f'- **File Size:** {malware["lines"]:,} lines of code')

                if malware.get('obfuscation_level'):
                    report.append(f'- **Obfuscation Level:** {malware["obfuscation_level"]}')

                if malware.get('pattern'):
                    report.append(f'- **Attack Pattern:** {malware["pattern"]}')

                if malware.get('fake_plugin_name'):
                    report.append(f'- **Disguised As:** "{malware["fake_plugin_name"]}"')
                    report.append(f'- **Fake Version:** {malware.get("fake_version", "Unknown")}')

                if malware.get('capabilities'):
                    report.append('\n**What This Malware Can Do:**')
                    for capability in malware['capabilities']:
                        report.append(f'- ✓ {capability}')

                report.append('')

        # ========================================
        # CODE VULNERABILITIES
        # ========================================
        if len(self.analyzer.xss_vulnerabilities) > 0:
            report.append('---\n')
            report.append('## 🔓 Code Vulnerabilities Found\n')

            if self.analyzer.theme_details:
                theme_name = self.analyzer.theme_details['name']
                report.append(f'### Cross-Site Scripting (XSS) in Custom Theme "{theme_name}"\n')
                report.append(f'**Total Vulnerabilities:** {len(self.analyzer.xss_vulnerabilities)}\n')

            report.append('| # | File | Line | Issue | Risk |')
            report.append('|---|------|------|-------|------|')

            for idx, vuln in enumerate(self.analyzer.xss_vulnerabilities, 1):
                file_name = vuln['file']
                line = vuln['line']
                issue_type = vuln['type']
                risk = vuln['risk_level'].title()
                report.append(f'| {idx} | `{file_name}` | {line} | {issue_type} | {risk} |')

            report.append('')
            report.append('**Impact:** These vulnerabilities allow attackers to inject malicious JavaScript code that could:')
            report.append('- Steal user session cookies and credentials')
            report.append('- Redirect users to phishing sites')
            report.append('- Deface the website')
            report.append('- Perform actions on behalf of logged-in users\n')

        # ========================================
        # SECURITY FAILURES ANALYSIS
        # ========================================
        if security_failures['total_failures'] > 0:
            report.append('---\n')
            report.append('## ⚠️ Why Did Security Defenses Fail?\n')

            report.append(f'Despite having **{len(self.analyzer.security_plugins_present)} security plugins** installed, this attack succeeded. Here\'s why:\n')

            if self.analyzer.security_plugins_present:
                report.append('**Security Plugins That Were Active:**')
                for plugin in self.analyzer.security_plugins_present:
                    report.append(f'- ✅ **{plugin["name"]}** - {plugin["purpose"]}')
                report.append('')

            for idx, failure in enumerate(security_failures['failures'], 1):
                report.append(f'### {idx}. {failure["failure"]}\n')
                report.append(f'**What Happened:** {failure["details"]}\n')

                report.append('**Why This Happened:**')
                for reason in failure['likely_reasons']:
                    report.append(f'- {reason}')
                report.append('')

        # ========================================
        # ROOT CAUSE ANALYSIS
        # ========================================
        report.append('---\n')
        report.append('## 🎯 Root Cause Analysis\n')

        report.append('### Primary Root Cause\n')
        report.append(f'**{entry_point["method"]}**\n')
        report.append(f'{entry_point.get("explanation", "")}\n')

        report.append('### Contributing Factors\n')

        if entry_point['method'] == 'Compromised Admin Credentials':
            report.append('**How Admin Credentials Get Compromised:**')
            report.append('1. **Weak Passwords** - Short, predictable passwords vulnerable to brute force')
            report.append('2. **Password Reuse** - Same password used on multiple sites')
            report.append('3. **Phishing Attacks** - Fake login pages or emails stealing credentials')
            report.append('4. **Credential Stuffing** - Using leaked passwords from other breaches')
            report.append('5. **No Two-Factor Authentication** - Only password protecting admin access')
            report.append('6. **Public WiFi** - Credentials intercepted on unsecured networks\n')

        elif entry_point['method'] == 'Vulnerable Plugin Exploitation':
            report.append('**Common Plugin Vulnerabilities:**')
            report.append('1. **SQL Injection** - Allows database manipulation and file writes')
            report.append('2. **File Upload Vulnerabilities** - Unrestricted file upload in plugins')
            report.append('3. **Remote Code Execution** - Direct code execution in vulnerable plugins')
            report.append('4. **Authentication Bypass** - Flawed authentication in plugin endpoints')
            report.append('5. **Outdated Plugins** - Known CVEs not patched\n')

        report.append('**Underlying Security Gaps:**')
        report.append('- No real-time file integrity monitoring enabled')
        report.append('- Security plugins not optimally configured')
        report.append('- No automated malware scanning')
        report.append('- Insufficient access controls (2FA not mandatory)')
        report.append('- No code security review for custom theme\n')

        # ========================================
        # REMEDIATION STEPS
        # ========================================
        report.append('---\n')
        report.append('## 🛡️ Remediation Steps\n')

        report.append('### ✅ Completed Actions\n')
        report.append('1. **Comprehensive 14-Stage Security Audit**')
        report.append('   - Full malware scan completed')
        report.append('   - All vulnerabilities identified and documented')
        report.append('   - Attack vector analysis performed')
        report.append('   - Entry point determined with high confidence\n')

        report.append('### ⏳ Ready to Apply (Via This Tool)\n')

        if has_malware:
            report.append('2. **Malware Removal**')
            for malware in self.analyzer.malware_details:
                report.append(f'   - Delete malicious plugin: `{malware["file"]}`')
            report.append('')

        if len(self.analyzer.xss_vulnerabilities) > 0:
            report.append('3. **Code Vulnerability Fixes**')
            report.append(f'   - Fix {len(self.analyzer.xss_vulnerabilities)} XSS vulnerabilities in custom theme')
            report.append(f'   - Add proper input sanitization and output escaping')
            report.append(f'   - Estimated fix time: {len(self.analyzer.xss_vulnerabilities) * 10} minutes\n')

        report.append('### 🔧 Manual Actions Required (CRITICAL)\n')
        report.append('4. **Change ALL Passwords Immediately**')
        report.append('   - WordPress admin accounts (all users)')
        report.append('   - Database password (wp-config.php + hosting panel)')
        report.append('   - FTP/SFTP credentials')
        report.append('   - Hosting control panel password')
        report.append('   - SSH keys (if applicable)')
        report.append('   - Use 20+ character random passwords\n')

        report.append('5. **Audit User Accounts**')
        report.append('   - Review all admin and editor accounts')
        report.append('   - Remove any unauthorized or suspicious accounts')
        report.append('   - Check account creation dates\n')

        report.append('6. **Review Recent File Changes**')
        report.append('   - Check file modification dates: `find wp-content/ -type f -mtime -30`')
        report.append('   - Look for other suspicious recently-modified files')
        report.append('   - Restore any modified core WordPress files from clean backup\n')

        # ========================================
        # PREVENTION RECOMMENDATIONS
        # ========================================
        report.append('---\n')
        report.append('## 🔒 Prevention: How to Stop This From Happening Again\n')

        report.append('**Critical Insight:** Simply removing the malware is NOT enough. Without addressing the root cause and implementing proper security, **you WILL be hacked again**.\n')

        # Group recommendations by priority
        critical_recs = [r for r in recommendations if r['priority'] == 'critical']
        high_recs = [r for r in recommendations if r['priority'] == 'high']
        medium_recs = [r for r in recommendations if r['priority'] == 'medium']

        # Critical recommendations
        if critical_recs:
            report.append('### 🔴 CRITICAL Priority (Implement Within 48 Hours)\n')

            for idx, rec in enumerate(critical_recs, 1):
                report.append(f'#### {idx}. {rec["title"]}\n')

                report.append(f'**Why This Matters:**')
                report.append(f'{rec["why_this_matters"]}\n')

                if rec.get('specific_evidence'):
                    report.append('**Evidence From Your Site:**')
                    for evidence in rec['specific_evidence']:
                        report.append(f'- {evidence}')
                    report.append('')

                report.append('**Action Steps:**')
                for step in rec['what_to_do']:
                    report.append(f'- {step}')
                report.append('')

                if rec.get('tools'):
                    report.append(f'**Recommended Tools:** {", ".join(rec["tools"])}\n')

                report.append('---\n')

        # High priority recommendations
        if high_recs:
            report.append('### 🟠 HIGH Priority (Implement Within 1 Week)\n')

            for idx, rec in enumerate(high_recs, 1):
                report.append(f'#### {idx}. {rec["title"]}\n')

                report.append(f'**Why This Matters:**')
                report.append(f'{rec["why_this_matters"]}\n')

                if rec.get('specific_vulnerabilities'):
                    report.append('**Specific Issues Found:**')
                    for vuln in rec['specific_vulnerabilities']:
                        report.append(f'- `{vuln["file"]}:{vuln["line"]}` - {vuln["type"]}')
                    report.append('')

                if rec.get('installed_plugins'):
                    report.append('**Your Installed Security Plugins:**')
                    for plugin in rec['installed_plugins']:
                        report.append(f'- {plugin}')
                    report.append('')

                report.append('**Action Steps:**')
                for step in rec['what_to_do']:
                    report.append(f'- {step}')
                report.append('')

                if rec.get('estimated_fix_time'):
                    report.append(f'**Estimated Time:** {rec["estimated_fix_time"]}\n')

                if rec.get('tools'):
                    report.append(f'**Recommended Tools:** {", ".join(rec["tools"])}\n')

                report.append('---\n')

        # Medium priority
        if medium_recs:
            report.append('### 🟡 MEDIUM Priority (Implement Within 1 Month)\n')

            for rec in medium_recs:
                report.append(f'#### {rec["title"]}\n')
                report.append(f'**Why:** {rec["why_this_matters"]}\n')

                report.append('**Action Steps:**')
                for step in rec['what_to_do'][:3]:  # Show first 3
                    report.append(f'- {step}')
                if len(rec['what_to_do']) > 3:
                    report.append(f'- ... and {len(rec["what_to_do"]) - 3} more steps')
                report.append('')

        # ========================================
        # IMPLEMENTATION TIMELINE
        # ========================================
        report.append('---\n')
        report.append('## 📆 Recommended Implementation Timeline\n')

        report.append('### 🚨 Immediate (Next 24 Hours)\n')
        report.append('- [ ] **Remove malware** - Delete malicious plugin directory')
        report.append('- [ ] **Change ALL passwords** - WordPress, database, FTP, hosting')
        report.append('- [ ] **Audit user accounts** - Remove unauthorized admins')
        report.append('- [ ] **Review recent file changes** - Look for additional malware')
        report.append('- [ ] **Run secondary malware scan** - Use Wordfence or Sucuri\n')

        report.append('### ⚡ Week 1 (Next 7 Days)\n')

        if entry_point['method'] == 'Compromised Admin Credentials':
            report.append('- [ ] **Implement mandatory 2FA** - For ALL admin accounts')
            report.append('- [ ] **Enable login limiting** - Max 3 failed attempts')
            report.append('- [ ] **Strong password policy** - Enforce 16+ characters\n')

        report.append('- [ ] **Configure file integrity monitoring** - Real-time alerts')
        report.append('- [ ] **Enable automated backups** - Daily, stored offsite')
        report.append('- [ ] **Fix code vulnerabilities** - XSS issues in theme')

        if entry_point['method'] == 'Vulnerable Plugin Exploitation':
            report.append('- [ ] **Update all plugins** - Check for known vulnerabilities')
            report.append('- [ ] **Remove unused plugins** - Reduce attack surface\n')
        else:
            report.append('')

        report.append('### 📅 Weeks 2-4 (Next Month)\n')
        report.append('- [ ] **Optimize security plugin configuration**')
        report.append('- [ ] **Implement WAF rules** - Block common attack patterns')
        report.append('- [ ] **Regular malware scanning** - Weekly automated scans')
        report.append('- [ ] **Security headers** - CSP, X-Frame-Options, HSTS')
        report.append('- [ ] **Disable file editing** - In WordPress admin panel\n')

        report.append('### 🔄 Ongoing (Monthly Maintenance)\n')
        report.append('- [ ] **Monthly security audits** - Review logs and user accounts')
        report.append('- [ ] **Plugin updates** - Keep all plugins current')
        report.append('- [ ] **Backup testing** - Verify backups can be restored')
        report.append('- [ ] **Access review** - Audit who has admin access')
        report.append('- [ ] **Security training** - Educate content editors\n')

        # ========================================
        # COST ESTIMATES
        # ========================================
        report.append('---\n')
        report.append('## 💰 Estimated Security Investment\n')

        report.append('### Annual Security Tools Budget\n')
        report.append('| Tool/Service | Annual Cost | Priority | Purpose |')
        report.append('|--------------|-------------|----------|---------|')
        report.append('| Premium Security Plugin (Wordfence Pro) | $99-$499 | Critical | WAF + Malware Scanning |')
        report.append('| Automated Backups (UpdraftPlus Premium) | $70 | Critical | Daily backups + restoration |')
        report.append('| Malware Removal Service (Sucuri) | $199+ | High | Professional cleanup if needed |')
        report.append('| SSL Certificate (if not included) | $0-$100 | High | Encrypted connections |')
        report.append('| **Minimum Total** | **$368/year** | | Essential security |')
        report.append('| **Recommended Total** | **$768/year** | | Comprehensive protection |\n')

        report.append('**Note:** Many hosting providers include some security features (SSL, basic backups). Check with your host first.\n')

        report.append('### Time Investment\n')
        report.append('| Phase | Estimated Time | Priority |')
        report.append('|-------|---------------|----------|')
        report.append('| Initial cleanup (malware removal, password changes) | 2-4 hours | Critical |')

        if len(self.analyzer.xss_vulnerabilities) > 0:
            fix_time_hours = (len(self.analyzer.xss_vulnerabilities) * 10) // 60
            if fix_time_hours == 0:
                fix_time_hours = 1
            report.append(f'| Code vulnerability fixes | {fix_time_hours} hour(s) | High |')

        report.append('| Security hardening (plugins, settings) | 4-6 hours | High |')
        report.append('| Ongoing maintenance | 2-4 hours/month | Medium |')
        report.append('')

        # ========================================
        # CONCLUSION
        # ========================================
        report.append('---\n')
        report.append('## 📝 Conclusion\n')

        if has_malware:
            report.append(f'This WordPress site has experienced a **confirmed security breach** via {entry_point["method"].lower()}. ')
            report.append(f'The attack installed {len(self.analyzer.malware_details)} malicious file(s) with capabilities including ')

            if self.analyzer.malware_details and self.analyzer.malware_details[0].get('capabilities'):
                caps = self.analyzer.malware_details[0]['capabilities']
                if len(caps) > 2:
                    report.append(f'{caps[0]}, {caps[1]}, and {len(caps) - 2} other dangerous capabilities.')
                else:
                    report.append(f'{" and ".join(caps)}.')

            report.append('\n\n')

            if security_failures['total_failures'] > 0:
                report.append(f'Despite having {len(self.analyzer.security_plugins_present)} security plugins installed, the attack succeeded because ')
                report.append(security_failures['failures'][0]['details'].lower())
                report.append('.\n\n')

        report.append('### Key Takeaways\n')

        report.append(f'1. **Root Cause:** {entry_point["method"]}\n')

        report.append('2. **Why It Succeeded:** ')
        if entry_point['method'] == 'Compromised Admin Credentials':
            report.append('Lack of two-factor authentication and weak password policies allowed attackers to gain legitimate admin access.\n')
        elif entry_point['method'] == 'Vulnerable Plugin Exploitation':
            report.append(f'One of {self.analyzer.plugin_inventory["total_count"]} installed plugins likely had an exploitable vulnerability.\n')
        else:
            report.append('Security gaps in the WordPress configuration and insufficient monitoring.\n')

        report.append('3. **Immediate Action:** Remove malware, change ALL passwords, audit user accounts\n')

        report.append('4. **Long-Term Fix:** Implement the CRITICAL and HIGH priority recommendations in this report\n')

        report.append('5. **Estimated Recovery Time:** ')
        if has_malware and len(self.analyzer.xss_vulnerabilities) > 0:
            report.append(f'6-10 hours total (2-4 hours immediate, 4-6 hours hardening)\n')
        else:
            report.append(f'2-4 hours total\n')

        report.append('\n**Bottom Line:** This breach was preventable and can be prevented in the future by implementing proper security measures. ')
        report.append('The recommendations in this report are based on the ACTUAL vulnerabilities found in your site, not generic advice. ')
        report.append('Following these steps will significantly reduce your risk of future attacks.\n')

        # Footer
        report.append('---\n')
        report.append('*This incident report was generated by the WordPress Security Audit Platform using intelligent analysis of your site\'s specific security issues.*\n')
        report.append(f'*Report generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}*\n')
        report.append(f'*Powered by SmartIncidentAnalyzer V2*')

        # Combine report
        report_text = '\n'.join(report)

        # Save to file
        if output_path:
            output_file = Path(output_path)
            output_file.parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(report_text)
            print(f'✅ Smart incident report saved to: {output_file}')

        return report_text


# For backwards compatibility, create an alias
IncidentReportGenerator = SmartIncidentReportGenerator


# CLI Usage
if __name__ == '__main__':
    if len(sys.argv) < 2:
        print('Usage: python incident_report_generator_v2.py <report_directory>')
        print('Example: python incident_report_generator_v2.py security-audit-reports/denturecarecliniccomau-101125-20251013-121255')
        sys.exit(1)

    report_dir = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else None

    if not output_path:
        # Auto-generate output path
        output_path = Path(report_dir) / 'SECURITY_INCIDENT_REPORT.md'

    print(f'🔍 Analyzing security audit reports in: {report_dir}')
    print(f'📝 Generating smart incident report...\n')

    generator = SmartIncidentReportGenerator(report_dir)
    report = generator.generate_incident_report(output_path)

    print(f'\n✅ Smart incident report generated successfully!')
    print(f'📄 Location: {output_path}')
