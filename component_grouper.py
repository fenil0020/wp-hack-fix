#!/usr/bin/env python3
"""
Component-Based Grouping and Impact Scoring for Security Findings

This module groups security findings by WordPress component (plugin, theme, core)
and calculates impact scores to help developers prioritize fixes.

Author: WordPress Security Audit System
Date: 2025-10-23
"""

import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class ComponentGrouper:
    """
    Groups security findings by WordPress component and calculates impact scores.

    Impact Score Formula:
        Impact = (Severity × Confidence × Exploitability) / 100

    Where:
        - Severity: MALWARE=100, CRITICAL=80, HIGH=50, MEDIUM=25, LOW=10
        - Confidence: 0-100 (from specialist or triage)
        - Exploitability: Unauthenticated=1.0, Authenticated=0.7, Admin=0.5, Local=0.3
    """

    # Severity weights (aligned with CVSS but simplified)
    SEVERITY_WEIGHTS = {
        "MALWARE": 100,  # Special case - requires deletion
        "CRITICAL": 80,
        "HIGH": 50,
        "MEDIUM": 25,
        "LOW": 10,
        "INFO": 5,
    }

    # Exploitability multipliers
    EXPLOITABILITY = {
        "unauthenticated": 1.0,  # Anyone can exploit
        "authenticated": 0.7,  # Requires login
        "admin": 0.5,  # Requires admin access
        "local": 0.3,  # Requires server access
    }

    # Malware categories that require component deletion
    MALWARE_CATEGORIES = {
        "backdoor",
        "malware",
        "eval_backdoor",
        "webshell",
        "trojan",
        "fake_plugin",
        "fake_theme",
        "obfuscated_malware",
    }

    def __init__(self, wordpress_path: str):
        """
        Initialize component grouper.

        Args:
            wordpress_path: Root path to WordPress installation
        """
        self.wordpress_path = Path(wordpress_path)

    def extract_component_from_path(self, file_path: str) -> Dict[str, str]:
        """
        Extract component information from file path.

        Args:
            file_path: Relative path to file (e.g., wp-content/plugins/foo/bar.php)

        Returns:
            Dict with component_type, component_name, component_path

        Examples:
            'wp-content/plugins/wp-optimize/class.php' →
                {type: 'plugin', name: 'wp-optimize', path: 'wp-content/plugins/wp-optimize/'}

            'wp-content/themes/twentytwenty/header.php' →
                {type: 'theme', name: 'twentytwenty', path: 'wp-content/themes/twentytwenty/'}

            'wp-config.php' →
                {type: 'core', name: 'WordPress Core', path: 'wp-config.php'}
        """
        # Normalize path separators
        file_path = file_path.replace("\\", "/")

        # Check for plugins
        if "wp-content/plugins/" in file_path:
            match = re.search(r"wp-content/plugins/([^/]+)", file_path)
            if match:
                plugin_name = match.group(1)
                return {
                    "component_type": "plugin",
                    "component_name": plugin_name,
                    "component_path": f"wp-content/plugins/{plugin_name}/",
                    "display_name": plugin_name.replace("-", " ").title(),
                }

        # Check for themes
        if "wp-content/themes/" in file_path:
            match = re.search(r"wp-content/themes/([^/]+)", file_path)
            if match:
                theme_name = match.group(1)
                return {
                    "component_type": "theme",
                    "component_name": theme_name,
                    "component_path": f"wp-content/themes/{theme_name}/",
                    "display_name": theme_name.replace("-", " ").title(),
                }

        # Check for mu-plugins
        if "wp-content/mu-plugins/" in file_path:
            match = re.search(r"wp-content/mu-plugins/([^/]+)", file_path)
            if match:
                plugin_name = match.group(1)
                return {
                    "component_type": "mu-plugin",
                    "component_name": plugin_name,
                    "component_path": f"wp-content/mu-plugins/{plugin_name}/",
                    "display_name": f"{plugin_name.replace('-', ' ').title()} (MU)",
                }

        # Check for core files
        if file_path in ["wp-config.php", "wp-settings.php", ".htaccess"]:
            return {
                "component_type": "core",
                "component_name": file_path,
                "component_path": file_path,
                "display_name": f"WordPress Core ({file_path})",
            }

        if file_path.startswith("wp-admin/") or file_path.startswith("wp-includes/"):
            return {
                "component_type": "core",
                "component_name": "WordPress Core",
                "component_path": "core",
                "display_name": "WordPress Core",
            }

        # Isolated/other files
        return {
            "component_type": "isolated",
            "component_name": file_path,
            "component_path": file_path,
            "display_name": file_path,
        }

    def determine_exploitability(self, finding: Dict[str, Any]) -> str:
        """
        Determine exploitability level based on finding details.

        Args:
            finding: Security finding dict

        Returns:
            'unauthenticated' | 'authenticated' | 'admin' | 'local'
        """
        category = finding.get("category", "").lower()
        title = finding.get("title", "").lower()
        description = finding.get("issue", "") or finding.get("description", "")
        description = description.lower() if description else ""
        attack_vector = finding.get("attack_vector", "").lower()

        # Malware is always exploitable (attacker already has access)
        if category in self.MALWARE_CATEGORIES:
            return "unauthenticated"

        # Check for authentication requirements in text
        auth_indicators = {
            "unauthenticated": [
                "unauthenticated",
                "without authentication",
                "no authentication",
                "wp_ajax_nopriv",
                "public",
                "anyone can",
            ],
            "authenticated": [
                "authenticated user",
                "logged in",
                "authenticated",
                "requires login",
                "any user",
            ],
            "admin": [
                "admin",
                "administrator",
                "manage_options",
                "capability",
                "admin panel",
                "dashboard",
            ],
            "local": ["local file", "server access", "file system", "direct file"],
        }

        # Check all text fields
        full_text = f"{title} {description} {attack_vector}"

        # Check in priority order (most restrictive first gets overridden by less restrictive)
        result = "authenticated"  # Default assumption

        if any(ind in full_text for ind in auth_indicators["local"]):
            result = "local"
        if any(ind in full_text for ind in auth_indicators["admin"]):
            result = "admin"
        if any(ind in full_text for ind in auth_indicators["authenticated"]):
            result = "authenticated"
        if any(ind in full_text for ind in auth_indicators["unauthenticated"]):
            result = "unauthenticated"

        # AJAX endpoints without nonce are usually unauthenticated
        if "ajax" in category and "nonce" in full_text:
            result = "unauthenticated"

        # REST API without permission callback is unauthenticated
        if "rest" in category and "permission" in full_text:
            result = "unauthenticated"

        return result

    def calculate_impact_score(
        self, finding: Dict[str, Any]
    ) -> Tuple[float, Dict[str, Any]]:
        """
        Calculate impact score for a finding.

        Args:
            finding: Security finding dict

        Returns:
            Tuple of (impact_score, breakdown_dict)

        Formula:
            Impact = (Severity × Confidence × Exploitability) / 100
        """
        # Get severity
        severity = finding.get("severity", "MEDIUM").upper()

        # Special handling for malware
        category = (finding.get("category") or "").lower()
        if category in self.MALWARE_CATEGORIES:
            severity = "MALWARE"

        severity_weight = self.SEVERITY_WEIGHTS.get(severity, 25)

        # Get confidence (prefer verification_confidence, fallback to specialist_confidence, then old confidence field)
        confidence = finding.get("verification_confidence")
        if confidence is None or confidence == 0:
            # Try specialist_confidence (new field name)
            confidence = finding.get("specialist_confidence")
        if confidence is None or confidence == 0:
            # Try old confidence field (deprecated, for backwards compatibility)
            confidence = finding.get("confidence", 50)

        # Handle None confidence (bug fallback - should never happen after normalizer fix)
        if confidence is None:
            # CRITICAL: For malware, use 100% if confidence is None
            category = finding.get("category", "").lower()
            if category in self.MALWARE_CATEGORIES:
                confidence = 100
                print(
                    f"WARNING: Malware finding {finding.get('id')} has None confidence! Using 100% as fallback."
                )
            else:
                confidence = 50
                print(
                    f"WARNING: Finding {finding.get('id')} has None confidence! Using 50% as fallback."
                )

        # Convert to int/float if it's a string (defensive programming)
        if isinstance(confidence, str):
            try:
                confidence = float(confidence)
            except (ValueError, TypeError):
                confidence = 50  # Default fallback

        # Normalize confidence to 0-1 range
        confidence_normalized = confidence / 100.0

        # Get exploitability
        exploitability_level = self.determine_exploitability(finding)
        exploitability_multiplier = self.EXPLOITABILITY[exploitability_level]

        # Calculate impact score
        impact_score = (
            severity_weight * confidence_normalized * exploitability_multiplier
        )

        # Breakdown for transparency
        breakdown = {
            "severity": severity,
            "severity_weight": severity_weight,
            "confidence": confidence,
            "confidence_normalized": confidence_normalized,
            "exploitability": exploitability_level,
            "exploitability_multiplier": exploitability_multiplier,
            "calculation": f"({severity_weight} × {confidence_normalized:.2f} × {exploitability_multiplier}) = {impact_score:.1f}",
        }

        return round(impact_score, 1), breakdown

    def group_findings_by_component(
        self, findings: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Group findings by component and calculate component-level metadata.

        Args:
            findings: List of security findings

        Returns:
            Dict with component groups and metadata
        """
        components = defaultdict(
            lambda: {
                "issues": [],
                "severity_counts": defaultdict(int),
                "verified_severity_counts": defaultdict(int),  # Only CONFIRMED findings
                "uncertain_severity_counts": defaultdict(
                    int
                ),  # Only UNCERTAIN findings
                "verified_count": 0,
                "uncertain_count": 0,
                "has_malware": False,
                "total_impact": 0,
                "max_impact": 0,
                "auto_fixable_count": 0,
                "requires_deletion": False,
            }
        )

        isolated_issues = []

        for finding in findings:
            file_path = finding.get("file", "")

            # Extract component info
            component_info = self.extract_component_from_path(file_path)
            component_key = (
                f"{component_info['component_type']}:{component_info['component_name']}"
            )

            # Calculate impact score for this finding
            impact_score, impact_breakdown = self.calculate_impact_score(finding)

            # Enrich finding with impact data
            enriched_finding = {
                **finding,
                "impact_score": impact_score,
                "impact_breakdown": impact_breakdown,
                "component_info": component_info,
            }

            # Check if isolated issue (single file, not affecting whole component)
            is_isolated = component_info["component_type"] == "isolated"

            if is_isolated:
                isolated_issues.append(enriched_finding)
            else:
                # Add to component
                comp_data = components[component_key]
                comp_data["issues"].append(enriched_finding)

                # Update component metadata
                comp_data["component_info"] = component_info

                severity = finding.get("severity", "MEDIUM").upper()
                category = (finding.get("category") or "").lower()
                malware_type = (finding.get("malware_type") or "").lower()

                # Check for malware
                # For malware, trust the specialist's categorization rather than triage confidence
                # since malware detection is specialized and false negatives are dangerous
                is_malware_finding = False

                # Get original IDs for specialist detection
                original_ids = finding.get("original_ids", [])
                if not original_ids:
                    original_ids = [finding.get("id", "")]

                # Method 1: Check category field (set by specialist)
                if category in self.MALWARE_CATEGORIES:
                    is_malware_finding = True

                # Method 2: Check malware_type field (set by specialist)
                if malware_type in self.MALWARE_CATEGORIES:
                    is_malware_finding = True

                # Method 3: Check if finding came from malware specialist
                if any("MALWARE-" in str(oid).upper() for oid in original_ids):
                    is_malware_finding = True

                if is_malware_finding:
                    comp_data["has_malware"] = True
                    comp_data["requires_deletion"] = True

                # Track severity distribution (all findings)
                comp_data["severity_counts"][severity] += 1

                # Track verified vs uncertain separately for transparency
                verification_status = finding.get("verification_status", "CONFIRMED")
                if verification_status == "CONFIRMED":
                    comp_data["verified_severity_counts"][severity] += 1
                    comp_data["verified_count"] += 1
                elif verification_status == "UNCERTAIN":
                    comp_data["uncertain_severity_counts"][severity] += 1
                    comp_data["uncertain_count"] += 1

                # Track impact
                comp_data["total_impact"] += impact_score
                comp_data["max_impact"] = max(comp_data["max_impact"], impact_score)

                # Track auto-fixable
                if (
                    finding.get("auto_fixable")
                    or finding.get("auto_fix_classification") == "AUTO_FIX_SAFE"
                ):
                    comp_data["auto_fixable_count"] += 1

        # Calculate component-level impact scores and categorize
        malware_components = []
        vulnerable_components = []
        low_risk_components = []

        for comp_key, comp_data in components.items():
            # Component impact = max individual impact (worst issue determines priority)
            comp_data["component_impact_score"] = comp_data["max_impact"]

            # Determine recommendation
            if comp_data["has_malware"]:
                comp_data["recommendation"] = "DELETE_IMMEDIATELY"
                comp_data["recommendation_reason"] = "Contains confirmed malware"
                malware_components.append((comp_key, comp_data))
            elif comp_data["max_impact"] >= 70:
                comp_data["recommendation"] = "FIX_CRITICAL_ISSUES"
                comp_data["recommendation_reason"] = "Contains critical vulnerabilities"
                vulnerable_components.append((comp_key, comp_data))
            elif comp_data["max_impact"] >= 30:
                comp_data["recommendation"] = "FIX_ISSUES"
                comp_data["recommendation_reason"] = "Contains security issues"
                vulnerable_components.append((comp_key, comp_data))
            else:
                comp_data["recommendation"] = "FIX_WHEN_CONVENIENT"
                comp_data["recommendation_reason"] = "Low risk issues"
                low_risk_components.append((comp_key, comp_data))

        # Sort by impact score (descending)
        malware_components.sort(
            key=lambda x: x[1]["component_impact_score"], reverse=True
        )
        vulnerable_components.sort(
            key=lambda x: x[1]["component_impact_score"], reverse=True
        )
        low_risk_components.sort(
            key=lambda x: x[1]["component_impact_score"], reverse=True
        )

        # Count isolated malware files (malware not in a component)
        isolated_malware_count = 0
        for issue in isolated_issues:
            category = (issue.get("category") or "").lower()
            malware_type = (issue.get("malware_type") or "").lower()
            original_ids = issue.get("original_ids", [])
            if not original_ids:
                original_ids = [issue.get("id", "")]

            # Check if it's malware
            # For malware, trust the specialist's categorization (category field)
            # rather than requiring high triage confidence, since malware detection
            # is a specialized task and false negatives are more dangerous than false positives
            is_malware = False

            # Primary check: category field (set by specialist)
            if category in self.MALWARE_CATEGORIES:
                is_malware = True

            # Secondary check: malware_type field
            if malware_type in self.MALWARE_CATEGORIES:
                is_malware = True

            # Tertiary check: came from malware specialist (original ID pattern)
            if any("MALWARE-" in str(oid).upper() for oid in original_ids):
                is_malware = True

            if is_malware:
                isolated_malware_count += 1

        return {
            "components": {
                "malware": [
                    self._format_component(k, v) for k, v in malware_components
                ],
                "vulnerable": [
                    self._format_component(k, v) for k, v in vulnerable_components
                ],
                "low_risk": [
                    self._format_component(k, v) for k, v in low_risk_components
                ],
            },
            "isolated_issues": isolated_issues,
            "summary": {
                "total_components": len(components),
                "malware_components": len(malware_components)
                + isolated_malware_count,  # Include isolated malware
                "vulnerable_components": len(vulnerable_components),
                "low_risk_components": len(low_risk_components),
                "isolated_issues": len(isolated_issues),
                "isolated_malware": isolated_malware_count,  # Track separately for transparency
                "total_issues": len(findings),
                # TRANSPARENCY: Global verified vs uncertain counts
                "total_verified": sum(
                    c[1]["verified_count"] for c in malware_components
                )
                + sum(c[1]["verified_count"] for c in vulnerable_components)
                + sum(c[1]["verified_count"] for c in low_risk_components),
                "total_uncertain": sum(
                    c[1]["uncertain_count"] for c in malware_components
                )
                + sum(c[1]["uncertain_count"] for c in vulnerable_components)
                + sum(c[1]["uncertain_count"] for c in low_risk_components),
            },
        }

    def _format_component(self, component_key: str, component_data: Dict) -> Dict:
        """Format component data for output."""

        # ULTRA-CAREFUL: Verify all fields exist before formatting
        # This ensures we catch any missing fields early
        verified_count = component_data.get("verified_count", 0)
        uncertain_count = component_data.get("uncertain_count", 0)
        verified_severity = component_data.get(
            "verified_severity_counts", defaultdict(int)
        )
        uncertain_severity = component_data.get(
            "uncertain_severity_counts", defaultdict(int)
        )

        result = {
            "component_key": component_key,
            # FIX: Frontend expects 'type' and 'name', not 'component_type' and 'component_name'
            "type": component_data["component_info"]["component_type"],
            "name": component_data["component_info"]["component_name"],
            # Keep legacy fields for backwards compatibility
            "component_type": component_data["component_info"]["component_type"],
            "component_name": component_data["component_info"]["component_name"],
            "component_path": component_data["component_info"]["component_path"],
            "display_name": component_data["component_info"]["display_name"],
            "impact_score": component_data["component_impact_score"],
            "total_issues": len(component_data["issues"]),
            "severity_breakdown": dict(component_data["severity_counts"]),
            # TRANSPARENCY: Separate verified vs uncertain severity counts
            "verified_severity_breakdown": dict(verified_severity),
            "uncertain_severity_breakdown": dict(uncertain_severity),
            "verified_count": verified_count,
            "uncertain_count": uncertain_count,
            "has_malware": component_data["has_malware"],
            "requires_deletion": component_data["requires_deletion"],
            "auto_fixable_count": component_data["auto_fixable_count"],
            "recommendation": component_data["recommendation"],
            "recommendation_reason": component_data["recommendation_reason"],
            "issues": component_data["issues"],
        }

        return result


# Test function
if __name__ == "__main__":
    import json

    # Test with sample findings
    test_findings = [
        {
            "id": "MALWARE-001",
            "file": "wp-content/plugins/denturecareclinic-com-au/plugin.php",
            "category": "backdoor",
            "severity": "CRITICAL",
            "confidence": 100,
            "title": "eval() backdoor detected",
        },
        {
            "id": "AUTH-001",
            "file": "wp-content/plugins/wp-optimize/admin.php",
            "category": "authentication",
            "severity": "CRITICAL",
            "confidence": 85,
            "title": "Missing authentication check",
            "issue": "Unauthenticated AJAX endpoint",
        },
        {
            "id": "CFG-001",
            "file": "wp-config.php",
            "category": "configuration",
            "severity": "CRITICAL",
            "confidence": 95,
            "title": "Debug mode enabled",
        },
    ]

    grouper = ComponentGrouper("/path/to/wordpress")
    result = grouper.group_findings_by_component(test_findings)

    print(json.dumps(result, indent=2))
