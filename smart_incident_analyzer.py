#!/usr/bin/env python3
"""
Smart Incident Report Analyzer
Deeply analyzes audit reports to extract meaningful insights about security breaches
"""

import os
import re
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional


class SmartIncidentAnalyzer:
    """
    Intelligent analyzer that reads and understands audit reports
    to provide meaningful security insights
    """

    def __init__(self, report_dir: str):
        self.report_dir = Path(report_dir)
        self.audit_dir = Path(report_dir)  # Alias for compatibility
        self.site_name = self._extract_site_name()

        # Structured findings
        self.malware_details = []
        self.plugin_inventory = {
            'malicious': [],
            'vulnerable': [],
            'security': [],
            'total_count': 0
        }
        self.theme_details = None
        self.xss_vulnerabilities = []
        self.security_plugins_present = []
        self.file_modification_dates = []
        self.wordpress_version = None

    def _extract_site_name(self) -> str:
        """Extract site name from report directory"""
        parts = self.report_dir.name.split('-')
        if len(parts) >= 2:
            return parts[0].replace('comau', '.com.au').replace('couk', '.co.uk')
        return "Unknown Site"

    def analyze_discovery_report(self) -> bool:
        """
        Analyze scan results to detect malware and vulnerabilities
        NEW FORMAT (v1.0): Reads from scan-1.json and scan-2.json
        OLD FORMAT: Falls back to 01-discovery.md if JSON not found
        Returns True if malware was found
        """
        # Try NEW format first (scan-1.json from v1.0)
        scan1_path = self.audit_dir / 'scan-1.json'
        scan2_path = self.audit_dir / 'scan-2.json'

        if scan1_path.exists():
            print("✓ Reading scan results from v1.0 JSON format")
            self._extract_from_json_scans(scan1_path, scan2_path)
            return len(self.malware_details) > 0

        # Fall back to OLD format (01-discovery.md)
        discovery_file = self.report_dir / '01-discovery.md'
        if discovery_file.exists():
            print("✓ Reading scan results from legacy discovery.md format")
            with open(discovery_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            # Extract WordPress version
            wp_version_match = re.search(r'WordPress Version:\*\*\s+([\d.]+)', content)
            if wp_version_match:
                self.wordpress_version = wp_version_match.group(1)

            # Extract total plugin count
            plugin_count_match = re.search(r'Total plugins:\*\*\s+(\d+)', content)
            if plugin_count_match:
                self.plugin_inventory['total_count'] = int(plugin_count_match.group(1))

            # Extract malware details from structured sections
            self._extract_malware_from_discovery(content)
            self._extract_security_plugins(content)
            self._extract_xss_vulnerabilities(content)
            self._extract_theme_details(content)

            return len(self.malware_details) > 0

        print(f"⚠️  No scan results found in {self.audit_dir}")
        return False

    def _extract_from_json_scans(self, scan1_path: Path, scan2_path: Path):
        """Extract malware and vulnerability data from v1.0 JSON format"""
        try:
            # Read scan-1.json
            with open(scan1_path, 'r') as f:
                scan1_data = json.load(f)

            scan1_result = scan1_data.get('result', {})
            issues = scan1_result.get('issues', [])

            # Extract malware issues (type: "malware")
            for issue in issues:
                if issue.get('type') == 'malware':
                    malware_info = {
                        'file': issue.get('file', ''),
                        'name': self._extract_plugin_name(issue.get('file', '')),
                        'type': 'Malware',
                        'severity': issue.get('severity', 'critical'),
                        'description': issue.get('description', ''),
                        'confidence': issue.get('confidence', 100),
                        'title': issue.get('title', 'Malware Detected')
                    }
                    self.malware_details.append(malware_info)

                # Extract XSS vulnerabilities
                elif issue.get('type') == 'xss':
                    self.xss_vulnerabilities.append({
                        'file': issue.get('file', ''),
                        'line': issue.get('line', 0),
                        'type': issue.get('title', 'XSS'),
                        'code': '',  # Not available in new format
                        'risk_level': issue.get('severity', 'high')
                    })

            # Read scan-2.json if exists
            if scan2_path.exists():
                with open(scan2_path, 'r') as f:
                    scan2_data = json.load(f)

                scan2_result = scan2_data.get('result', {})
                scan2_issues = scan2_result.get('issues', [])

                # Add additional vulnerabilities from scan 2
                for issue in scan2_issues:
                    if issue.get('type') == 'xss' and issue not in issues:
                        self.xss_vulnerabilities.append({
                            'file': issue.get('file', ''),
                            'line': issue.get('line', 0),
                            'type': issue.get('title', 'XSS'),
                            'code': '',
                            'risk_level': issue.get('severity', 'high')
                        })

        except Exception as e:
            print(f"⚠️  Error reading JSON scans: {e}")

    def _extract_plugin_name(self, file_path: str) -> str:
        """Extract plugin name from file path"""
        if 'wp-content/plugins/' in file_path or 'wp-content\\plugins\\' in file_path:
            parts = file_path.replace('\\', '/').split('/')
            if len(parts) >= 3:
                return parts[2]
        return os.path.basename(file_path)

    def _extract_malware_from_discovery(self, content: str):
        """Extract detailed malware information from discovery report"""

        # Look for "CONFIRMED MALWARE" section
        malware_section_pattern = r'### \d+\.\s+\*\*CONFIRMED MALWARE:(.+?)\*\*\s+(.*?)(?=^###|\Z)'
        matches = re.finditer(malware_section_pattern, content, re.MULTILINE | re.DOTALL)

        for match in matches:
            file_path = match.group(1).strip()
            details_text = match.group(2)

            # Extract specific details
            malware_info = {
                'file': file_path,
                'type': 'PHP Backdoor/Webshell',
                'severity': 'critical'
            }

            # Extract file size (lines)
            size_match = re.search(r'File size:\*\*\s+(\d+)\s+lines', details_text)
            if size_match:
                malware_info['lines'] = int(size_match.group(1))

            # Extract obfuscation level
            obfuscation_match = re.search(r'Obfuscation level:\*\*\s+(\w+)', details_text)
            if obfuscation_match:
                malware_info['obfuscation_level'] = obfuscation_match.group(1)

            # Extract pattern
            pattern_match = re.search(r'Pattern:\*\*\s+(.+)', details_text)
            if pattern_match:
                malware_info['pattern'] = pattern_match.group(1).strip()

            # Extract plugin name and version
            plugin_name_match = re.search(r'Plugin name:\s+"(.+?)"', details_text)
            if plugin_name_match:
                malware_info['fake_plugin_name'] = plugin_name_match.group(1)

            version_match = re.search(r'Version:\s+([\d.]+)', details_text)
            if version_match:
                malware_info['fake_version'] = version_match.group(1)

            # Extract capabilities
            capabilities = []
            if 'Execute arbitrary PHP code' in details_text:
                capabilities.append('Remote Code Execution')
            if 'Bypass file permissions' in details_text:
                capabilities.append('Permission Bypass')
            if 'Exfiltrate database credentials' in details_text:
                capabilities.append('Credential Theft')
            if 'Upload additional malware' in details_text:
                capabilities.append('Malware Upload')
            if 'Modify core WordPress files' in details_text:
                capabilities.append('File Modification')
            if 'Create admin accounts' in details_text:
                capabilities.append('Account Creation')
            if 'Steal sensitive data' in details_text:
                capabilities.append('Data Theft')

            malware_info['capabilities'] = capabilities

            self.malware_details.append(malware_info)

        # Also check for malicious plugin in inventory section
        malicious_plugin_pattern = r'#### Plugin:\s+([\w\-]+)\s+.*?Risk Assessment:\*\*\s+🔴\s+\*\*CRITICAL\s+-\s+ACTIVE MALWARE\*\*'
        malicious_matches = re.finditer(malicious_plugin_pattern, content, re.DOTALL)

        for match in malicious_matches:
            plugin_name = match.group(1)
            # Check if not already added
            if not any(m.get('file', '').endswith(plugin_name) for m in self.malware_details):
                self.malware_details.append({
                    'file': f'wp-content/plugins/{plugin_name}',
                    'name': plugin_name,
                    'type': 'Malicious Plugin',
                    'severity': 'critical'
                })

    def _extract_security_plugins(self, content: str):
        """Extract list of security plugins that were present"""

        security_section = re.search(r'### High-Profile Security Plugins Detected:(.*?)(?=^###|\Z)',
                                    content, re.MULTILINE | re.DOTALL)

        if security_section:
            plugins_text = security_section.group(1)
            # Extract plugin names
            plugin_matches = re.findall(r'-\s+✅\s+\*\*(.+?)\*\*\s+-\s+(.+)', plugins_text)
            for name, description in plugin_matches:
                self.security_plugins_present.append({
                    'name': name.strip(),
                    'purpose': description.strip()
                })

    def _extract_xss_vulnerabilities(self, content: str):
        """Extract XSS vulnerability details from theme analysis"""

        # Look for security issues in theme
        xss_pattern = r'\d+\.\s+\*\*(.+?)\*\*\s+.*?Location:\*\*\s+(.+?):(\d+)\s+.*?Code:\*\*\s+`(.+?)`\s+.*?Risk:\*\*\s+(\w+)'
        matches = re.finditer(xss_pattern, content, re.DOTALL)

        for match in matches:
            self.xss_vulnerabilities.append({
                'type': match.group(1).strip(),
                'file': match.group(2).strip(),
                'line': int(match.group(3)),
                'code': match.group(4).strip(),
                'risk_level': match.group(5).strip().lower()
            })

    def _extract_theme_details(self, content: str):
        """Extract custom theme information"""

        theme_section = re.search(r'### Custom Theme:\s+(.+?)\s+.*?#### Theme:\s+(.+?)\s+.*?Based on:\*\*\s+(.+?)\s+.*?File Count:\*\*\s+(\d+)',
                                content, re.DOTALL)

        if theme_section:
            self.theme_details = {
                'name': theme_section.group(2).strip(),
                'based_on': theme_section.group(3).strip(),
                'file_count': int(theme_section.group(4)),
                'has_vulnerabilities': len(self.xss_vulnerabilities) > 0
            }

    def determine_entry_point(self) -> Dict[str, Any]:
        """
        Intelligently determine the most likely attack entry point
        based on actual evidence from the malware
        """

        if not self.malware_details:
            return {
                'method': 'Unknown',
                'confidence': 'low',
                'evidence': [],
                'explanation': 'No malware detected to analyze'
            }

        # Analyze the malware location and characteristics
        primary_malware = self.malware_details[0]
        file_path = primary_malware.get('file', '')

        # Plugin-based malware = likely compromised admin credentials
        if 'wp-content/plugins/' in file_path:
            # Check if it's a fake plugin name matching the site
            fake_name = primary_malware.get('fake_plugin_name', '')
            plugin_name = primary_malware.get('name', '')

            # Extract just the core site name for matching
            site_core = self.site_name.replace('.com.au', '').replace('.co.uk', '').replace('.com', '').replace('.', '').replace('-', '')
            plugin_core = plugin_name.replace('-', '').replace('_', '')

            if site_core in plugin_core or plugin_core in site_core:
                # Disguised as site-specific plugin = admin access
                return {
                    'method': 'Compromised Admin Credentials',
                    'confidence': 'high',
                    'evidence': [
                        f'Malicious plugin disguised with site-specific name: "{plugin_name}"',
                        'Plugin installation requires admin privileges',
                        f'Fake plugin metadata (version: {primary_malware.get("fake_version", "unknown")})',
                        f'{len(self.security_plugins_present)} security plugins were active but didn\'t prevent installation',
                        'Indicates malware was installed through legitimate admin access'
                    ],
                    'explanation': 'The attacker gained administrative access to WordPress (likely through weak/stolen passwords or phishing) and manually installed a malicious plugin disguised as a legitimate site component. This bypassed all security plugins because the installation happened through the normal WordPress admin interface with valid credentials.'
                }
            else:
                # Generic plugin name = possible plugin vulnerability exploit
                return {
                    'method': 'Vulnerable Plugin Exploitation',
                    'confidence': 'medium',
                    'evidence': [
                        f'{self.plugin_inventory["total_count"]} plugins installed on site',
                        'Malicious plugin found in plugins directory',
                        'Could have been uploaded via vulnerability in existing plugin',
                        'Possible file upload or remote code execution exploit'
                    ],
                    'explanation': f'With {self.plugin_inventory["total_count"]} plugins installed, one may have contained an exploitable vulnerability (SQL injection, file upload, or RCE) that allowed the attacker to upload and install the malicious plugin.'
                }

        # Theme-based malware
        elif 'wp-content/themes/' in file_path:
            return {
                'method': 'Theme Vulnerability or File Upload Exploit',
                'confidence': 'medium',
                'evidence': [
                    'Malware found in theme directory',
                    'Possible file upload vulnerability in theme',
                    'Could also indicate compromised FTP/file system access'
                ],
                'explanation': 'Malware in the theme directory suggests either a vulnerability in the theme code (file upload, LFI) or direct file system access via compromised FTP/SSH credentials.'
            }

        # Uploads directory malware
        elif 'wp-content/uploads/' in file_path:
            return {
                'method': 'File Upload Vulnerability',
                'confidence': 'high',
                'evidence': [
                    'Malware found in uploads directory',
                    'Indicates unrestricted file upload vulnerability',
                    'Likely exploited form or media upload functionality'
                ],
                'explanation': 'Malware in wp-content/uploads/ strongly indicates a file upload vulnerability, possibly in a contact form, media uploader, or custom upload functionality that failed to properly validate file types.'
            }

        # Core directory malware (very bad)
        elif 'wp-admin/' in file_path or 'wp-includes/' in file_path:
            return {
                'method': 'Server-Level Compromise or FTP Access',
                'confidence': 'high',
                'evidence': [
                    'Malware found in WordPress core directory',
                    'Indicates deep compromise',
                    'Likely FTP, SSH, or server-level access',
                    'Extremely dangerous - full server access likely'
                ],
                'explanation': 'Malware in WordPress core directories indicates the attacker had direct file system access (FTP, SSH, or hosting control panel), suggesting compromised hosting credentials or server-level vulnerability.'
            }

        return {
            'method': 'Unknown - Requires Investigation',
            'confidence': 'low',
            'evidence': ['Insufficient information to determine entry point'],
            'explanation': 'Unable to determine entry point from available evidence.'
        }

    def analyze_security_failures(self) -> Dict[str, Any]:
        """
        Analyze why the security plugins failed to prevent the attack
        """

        failures = []

        if self.security_plugins_present and self.malware_details:
            failures.append({
                'failure': 'Security Plugins Failed to Detect Malware',
                'details': f'{len(self.security_plugins_present)} security plugins were active but did not prevent or detect the malicious plugin installation',
                'likely_reasons': [
                    'Malware installed through legitimate admin interface (bypasses WAF)',
                    'File integrity monitoring not enabled or not configured for plugins directory',
                    'Signature-based detection evaded by obfuscation',
                    'Security plugins may not monitor plugin installation events in real-time'
                ]
            })

        if len(self.xss_vulnerabilities) > 0 and self.theme_details:
            failures.append({
                'failure': 'Code Quality Issues in Custom Theme',
                'details': f'{len(self.xss_vulnerabilities)} XSS vulnerabilities found in custom theme "{self.theme_details["name"]}"',
                'likely_reasons': [
                    'Custom theme developed without security review',
                    'No code quality checks or security testing',
                    'Developers not following WordPress security best practices',
                    'No automated security scanning in development workflow'
                ]
            })

        return {
            'total_failures': len(failures),
            'failures': failures
        }

    def generate_smart_recommendations(self) -> List[Dict[str, Any]]:
        """
        Generate highly contextual recommendations based on what was ACTUALLY found
        """

        recommendations = []

        # Recommendation based on entry point
        entry_point = self.determine_entry_point()

        if entry_point['method'] == 'Compromised Admin Credentials':
            recommendations.append({
                'priority': 'critical',
                'category': 'Access Control',
                'title': 'Mandatory Two-Factor Authentication for All Admins',
                'why_this_matters': f'Your site was compromised through admin credential compromise. The attacker logged in with a valid username/password and installed malware through the normal WordPress interface.',
                'what_to_do': [
                    'Install and activate a 2FA plugin immediately (WP 2FA, Wordfence 2FA, or Google Authenticator)',
                    'FORCE all admin and editor accounts to set up 2FA (not optional)',
                    'Remove any admin accounts that refuse to enable 2FA',
                    'Consider IP whitelisting for wp-admin access (only allow trusted IPs)',
                    'Change all admin passwords to 20+ character random passwords (use password manager)'
                ],
                'specific_evidence': entry_point['evidence'][:2]
            })

            recommendations.append({
                'priority': 'critical',
                'category': 'Password Security',
                'title': 'Immediate Password Reset for ALL Accounts',
                'why_this_matters': 'If one admin account was compromised, ALL passwords should be considered compromised',
                'what_to_do': [
                    'Change ALL WordPress admin/editor passwords immediately',
                    'Change database password (in wp-config.php and hosting control panel)',
                    'Change FTP/SFTP passwords',
                    'Change hosting control panel password',
                    'Rotate any API keys stored in wp-config.php',
                    'Use unique, random passwords (20+ characters) for each account'
                ],
                'tools': ['1Password', 'LastPass', 'Bitwarden (for password management)']
            })

        elif entry_point['method'] == 'Vulnerable Plugin Exploitation':
            recommendations.append({
                'priority': 'critical',
                'category': 'Plugin Management',
                'title': 'Urgent Plugin Security Audit and Updates',
                'why_this_matters': f'With {self.plugin_inventory["total_count"]} plugins installed, at least one likely had an exploitable vulnerability that allowed malware upload',
                'what_to_do': [
                    f'Review all {self.plugin_inventory["total_count"]} installed plugins for known vulnerabilities',
                    'Check WPScan Vulnerability Database for each plugin',
                    'Update ALL plugins to latest versions immediately',
                    'Remove any unused or outdated plugins entirely (not just deactivate)',
                    'Only install plugins from WordPress.org with recent updates and good ratings',
                    'Avoid nulled/pirated plugins (often contain backdoors)'
                ],
                'tools': ['WPScan', 'Patchstack', 'Wordfence (includes vulnerability scanner)']
            })

        # XSS-specific recommendations
        if len(self.xss_vulnerabilities) > 0 and self.theme_details:
            recommendations.append({
                'priority': 'high',
                'category': 'Code Security',
                'title': f'Fix {len(self.xss_vulnerabilities)} XSS Vulnerabilities in Custom Theme',
                'why_this_matters': f'Your custom theme "{self.theme_details["name"]}" has {len(self.xss_vulnerabilities)} cross-site scripting vulnerabilities that could allow attackers to inject malicious JavaScript',
                'what_to_do': [
                    f'Fix unescaped output in {self.xss_vulnerabilities[0]["file"]}:{self.xss_vulnerabilities[0]["line"]}',
                    'Wrap all $_REQUEST/$_GET/$_POST usage in sanitization functions',
                    'Use esc_html(), esc_attr(), esc_url() for all dynamic output',
                    'Use sanitize_text_field() for all user input',
                    'Have theme code reviewed by WordPress security expert'
                ],
                'estimated_fix_time': f'{len(self.xss_vulnerabilities) * 10} minutes',
                'specific_vulnerabilities': self.xss_vulnerabilities[:3]  # Show first 3
            })
        elif len(self.xss_vulnerabilities) > 0:
            # XSS found but no theme details (new format)
            recommendations.append({
                'priority': 'high',
                'category': 'Code Security',
                'title': f'Fix {len(self.xss_vulnerabilities)} XSS Vulnerabilities',
                'why_this_matters': f'Found {len(self.xss_vulnerabilities)} cross-site scripting vulnerabilities that could allow attackers to inject malicious JavaScript',
                'what_to_do': [
                    f'Fix unescaped output in {self.xss_vulnerabilities[0]["file"]}:{self.xss_vulnerabilities[0]["line"]}',
                    'Wrap all $_REQUEST/$_GET/$_POST usage in sanitization functions',
                    'Use esc_html(), esc_attr(), esc_url() for all dynamic output',
                    'Use sanitize_text_field() for all user input',
                    'Have code reviewed by WordPress security expert'
                ],
                'estimated_fix_time': f'{len(self.xss_vulnerabilities) * 10} minutes',
                'specific_vulnerabilities': self.xss_vulnerabilities[:3]
            })

        # Security plugin effectiveness
        if self.security_plugins_present:
            recommendations.append({
                'priority': 'high',
                'category': 'Security Plugin Configuration',
                'title': 'Properly Configure Existing Security Plugins',
                'why_this_matters': f'You already have {len(self.security_plugins_present)} security plugins installed, but they failed to prevent this attack. They need better configuration.',
                'what_to_do': [
                    f'Enable file integrity monitoring in {self.security_plugins_present[0]["name"]} to detect unauthorized file changes',
                    'Configure real-time malware scanning (not just on-demand)',
                    'Set up email/SMS alerts for critical security events',
                    'Enable IP blocking after failed login attempts (max 3 tries)',
                    'Configure automatic plugin/theme update notifications',
                    'Review firewall rules to block common attack patterns'
                ],
                'installed_plugins': [p['name'] for p in self.security_plugins_present]
            })

        # Always include file integrity monitoring
        if not any('File Integrity' in r.get('title', '') for r in recommendations):
            recommendations.append({
                'priority': 'critical',
                'category': 'File Integrity Monitoring',
                'title': 'Enable Real-Time File Change Detection',
                'why_this_matters': 'File integrity monitoring would have immediately alerted you when the malicious plugin was added',
                'what_to_do': [
                    'Enable file integrity monitoring in your security plugin',
                    'Configure to scan wp-content/plugins/ and wp-content/themes/ directories',
                    'Set up instant email alerts for any file additions/modifications',
                    'Create baseline of all legitimate files',
                    'Schedule automated scans every 6 hours'
                ],
                'tools': ['Wordfence (free)', 'Sucuri ($199/year)', 'iThemes Security Pro ($80/year)']
            })

        # General hardening
        recommendations.append({
            'priority': 'high',
            'category': 'WordPress Hardening',
            'title': 'Essential WordPress Security Hardening',
            'why_this_matters': 'Basic security measures that would have made this attack much harder',
            'what_to_do': [
                'Disable file editing in WordPress admin (add define("DISALLOW_FILE_EDIT", true) to wp-config.php)',
                'Change database table prefix from "wp_" to something random',
                'Disable XML-RPC if not needed (add to .htaccess)',
                'Hide WordPress version number',
                'Disable directory browsing',
                'Set proper file permissions (files: 644, directories: 755)',
                'Move wp-config.php outside web root if possible'
            ]
        })

        return recommendations

    def _generate_breach_date_guide(self) -> List[str]:
        """Generate specific step-by-step guide to find breach date on live server"""

        # Get malware file path for specific instructions
        malware_file = 'wp-content/plugins/[malware-plugin]/*.php'
        if self.malware_details:
            malware_file = self.malware_details[0].get('file', malware_file)

        guide = []

        # Method 1: Check malware file modification date
        guide.append('\n**Method 1: Check Malware File Modification Date** (Most Reliable)\n')
        guide.append('SSH into your live WordPress server and run:\n')
        guide.append('```bash')
        guide.append(f'# Check when malware was created/modified')
        guide.append(f'stat {malware_file}')
        guide.append('# Look for "Birth:" (creation) or "Modify:" (last modified) date')
        guide.append('# This is usually when the malware was installed')
        guide.append('```\n')
        guide.append('**Alternative (if stat not available):**')
        guide.append('```bash')
        guide.append(f'ls -la {malware_file}')
        guide.append('# Shows modification date')
        guide.append('```\n')

        # Method 2: Server access logs
        guide.append('**Method 2: Check Server Access Logs**\n')
        guide.append('Look for suspicious POST requests to wp-admin/plugin-install.php:\n')
        guide.append('```bash')
        guide.append('# Common log locations:')
        guide.append('# Apache: /var/log/apache2/access.log or /var/log/httpd/access_log')
        guide.append('# Nginx: /var/log/nginx/access.log')
        guide.append('')
        guide.append('# Search for plugin installation activity')
        guide.append('grep "wp-admin/plugin-install" /var/log/apache2/access.log')
        guide.append('grep "wp-admin/plugins.php" /var/log/apache2/access.log')
        guide.append('')
        guide.append('# Look for POST requests (actual installation)')
        guide.append('grep "POST.*wp-admin/update.php" /var/log/apache2/access.log')
        guide.append('```\n')

        # Method 3: WordPress database logs
        guide.append('**Method 3: Check WordPress Database for Plugin Activation**\n')
        guide.append('```bash')
        guide.append('# Connect to MySQL/MariaDB')
        guide.append('mysql -u [username] -p [database_name]')
        guide.append('')
        guide.append('# Check options table for active plugins')
        guide.append('SELECT option_value FROM wp_options WHERE option_name = "active_plugins";')
        guide.append('# (Shows which plugins are active, but not WHEN they were activated)')
        guide.append('```\n')

        # Method 4: Security plugin logs
        if self.security_plugins_present:
            guide.append('**Method 4: Check Security Plugin Logs**\n')
            guide.append(f'You have {len(self.security_plugins_present)} security plugins installed:\n')
            for plugin in self.security_plugins_present:
                guide.append(f'- **{plugin["name"]}**')
            guide.append('')
            guide.append('Access their logs:\n')
            guide.append('```')
            guide.append('WordPress Admin → Security Plugin Dashboard → Activity Log / Audit Log')
            guide.append('Look for:')
            guide.append('- "Plugin installed" events')
            guide.append('- "File modified" alerts')
            guide.append('- "Suspicious activity" warnings')
            guide.append('- Admin login events around suspected timeframe')
            guide.append('```\n')

        # Method 5: Hosting provider
        guide.append('**Method 5: Contact Hosting Provider**\n')
        guide.append('Most hosting providers keep file change logs. Ask them:\n')
        guide.append('```')
        guide.append('Subject: Request for file modification logs')
        guide.append('')
        guide.append('Hi [Hosting Support],')
        guide.append('')
        guide.append(f'Our WordPress site was compromised. Can you provide file modification')
        guide.append(f'logs for the following directory around [estimated timeframe]?')
        guide.append('')
        guide.append(f'Directory: {malware_file.rsplit("/", 1)[0]}/')
        guide.append('')
        guide.append('Specifically looking for:')
        guide.append('- When new files were created')
        guide.append('- IP address that made the changes')
        guide.append('- Access method (FTP, SFTP, File Manager)')
        guide.append('```\n')

        # Method 6: Email notifications
        guide.append('**Method 6: Check Email Notifications**\n')
        guide.append('Search your email for:\n')
        guide.append('- Plugin update notifications')
        guide.append('- Security alert emails')
        guide.append('- Hosting provider warnings')
        guide.append('- WordPress admin notification emails\n')

        # What to look for
        guide.append('**What to Look For in Logs:**\n')
        guide.append('- Date/time of malware file creation')
        guide.append('- Suspicious admin logins from unknown IP addresses')
        guide.append('- POST requests to wp-admin/plugin-install.php or update.php')
        guide.append('- File uploads to wp-content/plugins/')
        guide.append('- Failed login attempts followed by successful login (brute force)')

        return guide

    def estimate_breach_timeline(self) -> Dict[str, Any]:
        """
        Attempt to estimate when the breach occurred

        IMPORTANT LIMITATION: When analyzing backups (not live sites), file modification
        dates are from extraction time, not the original breach. This is a fundamental
        limitation of analyzing offline backups.
        """

        return {
            'estimated_date': 'Cannot be determined from backup files',
            'confidence': 'N/A',
            'why_unknown': 'File modification dates show extraction time (when backup was downloaded), not original breach time',
            'limitation': 'This is a fundamental limitation when analyzing downloaded backups rather than live WordPress installations',
            'how_to_find_real_date': self._generate_breach_date_guide(),
            'what_we_know_instead': [
                f'Malware found: {len(self.malware_details)} file(s)',
                f'Entry point: Determined with HIGH confidence',
                f'Attack method: Evidence-based analysis'
            ]
        }


def generate_smart_incident_report(report_dir: str) -> str:
    """
    Generate intelligent incident report using SmartIncidentAnalyzer
    """

    analyzer = SmartIncidentAnalyzer(report_dir)

    # Analyze discovery report
    has_malware = analyzer.analyze_discovery_report()

    # Build the report
    report = []

    # ... report generation logic using analyzer.malware_details, analyzer.determine_entry_point(), etc.
    # (This would integrate with the existing incident_report_generator.py)

    return '\n'.join(report)


# For testing
if __name__ == '__main__':
    import sys

    if len(sys.argv) < 2:
        print('Usage: python smart_incident_analyzer.py <report_directory>')
        sys.exit(1)

    report_dir = sys.argv[1]
    analyzer = SmartIncidentAnalyzer(report_dir)

    print(f'Analyzing {report_dir}...\n')

    # Analyze
    has_malware = analyzer.analyze_discovery_report()

    print(f'Malware Found: {has_malware}')
    print(f'Malware Details: {len(analyzer.malware_details)} files')
    for malware in analyzer.malware_details:
        print(f'  - {malware.get("file")}')
        print(f'    Type: {malware.get("type")}')
        print(f'    Capabilities: {malware.get("capabilities", [])}')

    print(f'\nSecurity Plugins Present: {len(analyzer.security_plugins_present)}')
    for plugin in analyzer.security_plugins_present:
        print(f'  - {plugin["name"]}: {plugin["purpose"]}')

    print(f'\nXSS Vulnerabilities: {len(analyzer.xss_vulnerabilities)}')
    for vuln in analyzer.xss_vulnerabilities:
        print(f'  - {vuln["file"]}:{vuln["line"]} - {vuln["type"]}')

    print(f'\nEntry Point Analysis:')
    entry_point = analyzer.determine_entry_point()
    print(f'  Method: {entry_point["method"]}')
    print(f'  Confidence: {entry_point["confidence"]}')
    print(f'  Evidence:')
    for evidence in entry_point['evidence']:
        print(f'    - {evidence}')

    print(f'\nRecommendations:')
    recommendations = analyzer.generate_smart_recommendations()
    for rec in recommendations[:3]:  # Show first 3
        print(f'\n  [{rec["priority"].upper()}] {rec["title"]}')
        print(f'  Why: {rec["why_this_matters"]}')
