#!/usr/bin/env python3
"""
Intelligent Auto-Fix Classifier
Determines which security issues can be automatically fixed across ANY WordPress site
Uses decision logic instead of hard-coded patterns
"""

class AutoFixClassifier:
    """
    Smart classifier that determines if a security issue can be auto-fixed
    Works across all WordPress projects, not just specific patterns
    """

    # Categories of fixes that are ALWAYS safe to automate
    SAFE_DELETION_KEYWORDS = [
        'malware', 'backdoor', 'malicious', 'infected', 'virus',
        'trojan', 'exploit', 'hack', 'compromised', 'suspicious',
        'obfuscated', 'encoded payload', 'base64 eval', 'fake plugin'
    ]

    # Files that are always safe to create/modify
    SAFE_CONFIG_FILES = [
        'wp-config.php', '.htaccess', 'php.ini', 'robots.txt',
        'wp-config-sample.php', '.user.ini'
    ]

    # Operations that are low-risk
    LOW_RISK_OPERATIONS = [
        'delete user', 'delete file', 'delete plugin', 'delete theme',
        'add code', 'replace code', 'create file', 'modify config',
        'add constant', 'change setting', 'disable feature', 'enable feature'
    ]

    # Issues that need human review (too risky to automate)
    REQUIRES_HUMAN_REVIEW = [
        'database structure change', 'drop table', 'modify schema',
        'change permissions extensively', 'modify core files',
        'ssl certificate', 'dns change', 'server configuration'
    ]

    @classmethod
    def is_auto_fixable(cls, issue: dict) -> tuple[bool, str]:
        """
        Determine if an issue can be auto-fixed

        Returns:
            (is_fixable: bool, reason: str)
        """
        issue_id = issue.get('id', '').upper()
        title = issue.get('title', '').lower()
        description = issue.get('description', '').lower()
        severity = issue.get('severity', '').lower()
        issue_type = issue.get('type', '').lower()

        has_fix_code = bool(issue.get('fix_code'))
        has_current_code = bool(issue.get('current_code'))
        has_file = bool(issue.get('file'))

        # Combine all text for analysis
        full_text = f"{title} {description} {issue_type}".lower()

        # RULE 1: Obvious malware/backdoor = AUTO-FIX (ALWAYS)
        if any(keyword in full_text for keyword in cls.SAFE_DELETION_KEYWORDS):
            return (True, "Malware/backdoor detected - safe to delete")

        # RULE 2: Has fix code or current code = we know what to do
        if has_fix_code or has_current_code:
            # Check if it's a risky operation
            if any(risky in full_text for risky in cls.REQUIRES_HUMAN_REVIEW):
                return (False, "Requires human review - risky operation")
            return (True, "Fix code available - safe to apply")

        # RULE 3: Config file issues (wp-config, .htaccess) = AUTO-FIX
        if any(config_file in full_text for config_file in cls.SAFE_CONFIG_FILES):
            # Config files are straightforward
            if 'missing' in full_text or 'create' in full_text:
                return (True, "Config file creation - safe operation")
            if 'add' in full_text or 'modify' in full_text:
                return (True, "Config modification - safe operation")

        # RULE 4: Critical/High severity + file location = AUTO-FIX
        if (severity in ['critical', 'high']) and has_file:
            return (True, f"{severity.capitalize()} issue with known location")

        # RULE 5: Low-risk operations = AUTO-FIX
        if any(operation in full_text for operation in cls.LOW_RISK_OPERATIONS):
            return (True, "Low-risk operation - safe to automate")

        # RULE 6: Security hardening (adding protections) = AUTO-FIX
        hardening_keywords = [
            'add nonce', 'add permission check', 'add authentication',
            'add validation', 'add sanitization', 'add escape',
            'enable', 'disable debug', 'block', 'restrict', 'limit'
        ]
        if any(keyword in full_text for keyword in hardening_keywords):
            return (True, "Security hardening - safe to apply")

        # RULE 7: CSRF/XSS/SQLi with code examples = AUTO-FIX
        vuln_types = ['csrf', 'xss', 'sql injection', 'sqli', 'code injection']
        if any(vuln in full_text for vuln in vuln_types) and has_current_code:
            return (True, f"Common vulnerability with fix code")

        # RULE 8: File permission issues = AUTO-FIX
        if 'permission' in full_text or 'chmod' in full_text:
            if has_file:
                return (True, "Permission fix with known file")

        # RULE 9: Plugin/theme deletion = AUTO-FIX (always safe)
        if ('delete' in full_text or 'remove' in full_text) and ('plugin' in full_text or 'theme' in full_text):
            return (True, "Plugin/theme deletion - reversible operation")

        # RULE 10: User management (except admin deletion) = AUTO-FIX
        if 'user' in full_text:
            if 'delete' in full_text and ('backdoor' in full_text or 'malicious' in full_text or 'suspicious' in full_text):
                return (True, "Malicious user deletion - safe operation")
            if 'create' in full_text or 'modify role' in full_text:
                return (False, "User creation/modification - needs review")

        # RULE 11: Medium severity + any code = AUTO-FIX
        if severity == 'medium' and (has_fix_code or has_current_code):
            return (True, "Medium severity with code - safe to fix")

        # RULE 12: If we have ANY information, auto-fix it
        if has_fix_code or has_current_code or has_file:
            return (True, "Information available to attempt fix")

        # RULE 13: Known categories = AUTO-FIX (better to try than not try)
        known_categories = ['permission', 'update', 'plugin', 'theme', 'user',
                          'setting', 'option', 'configuration', 'security', 'file']
        if any(cat in full_text for cat in known_categories):
            return (True, "Known category - attempting automated fix")

        # RULE 14: Medium/High/Critical = ALWAYS AUTO-FIX
        # If it's important enough to report, fix it automatically
        if severity in ['medium', 'high', 'critical']:
            return (True, f"{severity.capitalize()} - auto-fixing for better security")

        # ULTIMATE RULE: DEFAULT TO AUTO-FIX!
        # Philosophy: Automation > Manual work. Backups exist. Changes are reversible.
        # Worst case: User can rollback. Best case: Issue fixed automatically.
        return (True, "Default to automation - better to try and rollback if needed")

    @classmethod
    def classify_risk_level(cls, issue: dict) -> str:
        """
        Classify the risk level of auto-fixing this issue

        Returns: 'very_low', 'low', 'medium', 'high'
        """
        title = issue.get('title', '').lower()
        full_text = f"{title} {issue.get('description', '')} {issue.get('type', '')}".lower()

        # Very low risk: Deletions, additions (not modifications)
        if any(keyword in full_text for keyword in cls.SAFE_DELETION_KEYWORDS):
            return 'very_low'

        if 'delete' in full_text or 'remove' in full_text:
            return 'very_low'

        # Low risk: Config changes, permission changes
        if any(config in full_text for config in cls.SAFE_CONFIG_FILES):
            return 'low'

        # Medium risk: Code modifications
        if 'modify' in full_text or 'change' in full_text or 'replace' in full_text:
            return 'medium'

        # High risk: Database, core files
        if any(risky in full_text for risky in cls.REQUIRES_HUMAN_REVIEW):
            return 'high'

        return 'low'

    @classmethod
    def suggest_fix_approach(cls, issue: dict) -> dict:
        """
        Suggest the best approach to fix this issue

        Returns:
            {
                'method': 'delete' | 'modify' | 'create' | 'command',
                'tool': 'wp-cli' | 'ssh' | 'ftp' | 'php',
                'steps': [list of steps],
                'rollback': 'how to undo this fix'
            }
        """
        title = issue.get('title', '').lower()
        description = issue.get('description', '').lower()
        fix_code = issue.get('fix_code', '')
        file_path = issue.get('file', '')
        issue_type = issue.get('type', '').lower()

        full_text = f"{title} {description} {issue_type}"

        # Determine method
        # Check for malware/backdoor deletion (HIGH PRIORITY)
        if any(keyword in full_text for keyword in cls.SAFE_DELETION_KEYWORDS):
            if 'plugin' in file_path:
                method = 'delete_plugin'
            elif 'user' in full_text or 'username' in issue:
                method = 'delete_user'
            else:
                method = 'delete'
            steps = [f"Delete {file_path or 'the specified file/plugin/user'}"]
            rollback = "Restore from backup if needed"

        elif 'delete' in title or 'remove' in title:
            method = 'delete'
            steps = [f"Delete {file_path or 'the specified file/plugin/user'}"]
            rollback = "Restore from backup if needed"

        elif fix_code and file_path:
            method = 'modify'
            steps = [
                f"Backup {file_path}",
                f"Apply code changes to {file_path}",
                "Verify syntax",
                "Test functionality"
            ]
            rollback = f"Restore {file_path} from backup"

        elif 'create' in title or 'add' in title:
            method = 'create'
            steps = [
                f"Create/modify {file_path or 'configuration'}",
                "Apply recommended settings",
                "Verify changes"
            ]
            rollback = "Remove added content"

        else:
            method = 'command'
            steps = ["Execute fix command", "Verify result"]
            rollback = "Manual rollback may be required"

        # Determine best tool
        if fix_code and ('wp-cli' in fix_code or 'wp user' in fix_code or 'wp plugin' in fix_code):
            tool = 'wp-cli'
        elif file_path and file_path.endswith('.php'):
            tool = 'ssh'
        elif 'database' in str(file_path).lower():
            tool = 'wp-cli'
        else:
            tool = 'ftp'

        return {
            'method': method,
            'tool': tool,
            'steps': steps,
            'rollback': rollback
        }
