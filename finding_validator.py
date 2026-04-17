#!/usr/bin/env python3
"""
Finding Schema Validator

Validates security findings against the canonical schema throughout the pipeline.
Ensures field consistency and prevents data loss.

Usage:
    from finding_validator import FindingValidator, PipelineStage

    validator = FindingValidator()

    # Validate specialist output
    validator.validate(finding, PipelineStage.SPECIALIST)

    # Validate triage output
    validator.validate(finding, PipelineStage.TRIAGE)
"""

import json
from pathlib import Path
from typing import Dict, List, Any, Optional
from enum import Enum


class PipelineStage(Enum):
    """Pipeline stages for validation"""
    SPECIALIST = 1
    MERGER = 2
    TRIAGE = 3
    NORMALIZER = 4
    COMPONENT_GROUPER = 5
    ORCHESTRATOR = 6


class ValidationError(Exception):
    """Raised when finding validation fails"""
    pass


class FindingValidator:
    """
    Validates security findings against the canonical schema.

    Ensures:
    - Required fields are present
    - Field types are correct
    - Deprecated fields trigger warnings
    - Critical fields (confidence, auto_fixable) are preserved
    """

    def __init__(self, schema_path: Optional[Path] = None):
        """
        Initialize validator.

        Args:
            schema_path: Path to finding_schema.json (defaults to ./finding_schema.json)
        """
        if schema_path is None:
            schema_path = Path(__file__).parent / 'finding_schema.json'

        with open(schema_path, 'r', encoding='utf-8') as f:
            self.schema = json.load(f)

    def validate(self, finding: Dict[str, Any], stage: PipelineStage, strict: bool = True) -> List[str]:
        """
        Validate a finding against the schema.

        Args:
            finding: Finding dict to validate
            stage: Current pipeline stage
            strict: If True, raise ValidationError on failure. If False, return warnings.

        Returns:
            List of warning messages

        Raises:
            ValidationError: If strict=True and validation fails
        """
        warnings = []

        # Check required fields for this stage
        warnings.extend(self._check_required_fields(finding, stage))

        # Check for deprecated fields
        warnings.extend(self._check_deprecated_fields(finding))

        # Check field types
        warnings.extend(self._check_field_types(finding))

        # Stage-specific validations
        warnings.extend(self._check_stage_specific(finding, stage))

        # Malware-specific validations
        if self._is_malware(finding):
            warnings.extend(self._check_malware_requirements(finding, stage))

        if strict and warnings:
            raise ValidationError(f"Validation failed for {finding.get('id', 'UNKNOWN')}: " + "; ".join(warnings))

        return warnings

    def _check_required_fields(self, finding: Dict[str, Any], stage: PipelineStage) -> List[str]:
        """Check that required fields are present for this stage."""
        warnings = []

        # Core fields required from Stage 1 onwards
        core_fields = self.schema['field_definitions']['CORE_FIELDS']['fields']

        for field_name, field_spec in core_fields.items():
            if field_spec.get('required') and field_name not in finding:
                warnings.append(f"Missing required core field: '{field_name}'")

        # Specialist fields required from Stage 1 onwards
        if stage.value >= PipelineStage.SPECIALIST.value:
            if 'specialist_confidence' not in finding:
                warnings.append("Missing required field: 'specialist_confidence' (Stage 1+)")

        # Triage fields required from Stage 3 onwards
        if stage.value >= PipelineStage.TRIAGE.value:
            triage_fields = ['verification_status', 'verification_confidence', 'triage_reasoning',
                           'auto_fix_classification', 'auto_fix_confidence', 'auto_fix_reasoning']
            for field in triage_fields:
                if field not in finding:
                    warnings.append(f"Missing required triage field: '{field}' (Stage 3+)")

        # Component fields required from Stage 5 onwards
        if stage.value >= PipelineStage.COMPONENT_GROUPER.value:
            component_fields = ['component_type', 'component_name', 'component_path',
                              'display_name', 'impact_score', 'impact_breakdown']
            for field in component_fields:
                if field not in finding:
                    warnings.append(f"Missing required component field: '{field}' (Stage 5+)")

        return warnings

    def _check_deprecated_fields(self, finding: Dict[str, Any]) -> List[str]:
        """Check for usage of deprecated fields."""
        warnings = []

        deprecated = self.schema['field_definitions']['DEPRECATED_FIELDS']['fields']

        for old_field, spec in deprecated.items():
            if old_field in finding:
                new_field = spec.get('replaced_by', 'unknown')
                warnings.append(f"DEPRECATED: Field '{old_field}' should be '{new_field}'. {spec.get('notes', '')}")

        return warnings

    def _check_field_types(self, finding: Dict[str, Any]) -> List[str]:
        """Check that field values have correct types."""
        warnings = []

        # Severity validation
        if 'severity' in finding:
            valid_severities = self.schema['definitions']['severity']['enum']
            if finding['severity'].upper() not in valid_severities:
                warnings.append(f"Invalid severity: '{finding['severity']}'. Must be one of {valid_severities}")

        # Confidence validation
        for conf_field in ['specialist_confidence', 'verification_confidence', 'auto_fix_confidence', 'final_confidence']:
            if conf_field in finding:
                conf = finding[conf_field]
                if conf is None:
                    warnings.append(f"CRITICAL: {conf_field} is None - must be 0-100")
                elif not isinstance(conf, (int, float)):
                    warnings.append(f"{conf_field} must be numeric, got {type(conf)}")
                elif not (0 <= conf <= 100):
                    warnings.append(f"{conf_field} must be 0-100, got {conf}")

        # Verification status validation
        if 'verification_status' in finding:
            valid_statuses = self.schema['definitions']['verification_status']['enum']
            if finding['verification_status'] not in valid_statuses:
                warnings.append(f"Invalid verification_status: '{finding['verification_status']}'. Must be one of {valid_statuses}")

        # Auto-fix classification validation
        if 'auto_fix_classification' in finding:
            valid_classifications = self.schema['definitions']['auto_fix_classification']['enum']
            if finding['auto_fix_classification'] not in valid_classifications:
                warnings.append(f"Invalid auto_fix_classification: '{finding['auto_fix_classification']}'. Must be one of {valid_classifications}")

        # Component type validation
        if 'component_type' in finding:
            valid_types = self.schema['definitions']['component_type']['enum']
            if finding['component_type'] not in valid_types:
                warnings.append(f"Invalid component_type: '{finding['component_type']}'. Must be one of {valid_types}")

        return warnings

    def _check_stage_specific(self, finding: Dict[str, Any], stage: PipelineStage) -> List[str]:
        """Stage-specific validation rules."""
        warnings = []

        # Stage 3+: Ensure specialist_confidence is preserved
        if stage.value >= PipelineStage.TRIAGE.value:
            if 'specialist_confidence' not in finding:
                warnings.append("CRITICAL: specialist_confidence LOST after Stage 1! Must be preserved.")
            elif finding.get('specialist_confidence') is None:
                warnings.append("CRITICAL: specialist_confidence is None! Must be preserved from Stage 1.")

        # Stage 6: Check computed fields
        if stage == PipelineStage.ORCHESTRATOR:
            if 'final_confidence' not in finding:
                warnings.append("Missing computed field: 'final_confidence' (Stage 6)")
            if 'final_auto_fixable' not in finding:
                warnings.append("Missing computed field: 'final_auto_fixable' (Stage 6)")

        return warnings

    def _is_malware(self, finding: Dict[str, Any]) -> bool:
        """Check if this is a malware finding."""
        category = finding.get('category', '').lower()
        malware_categories = {'backdoor', 'malware', 'eval_backdoor', 'webshell', 'trojan', 'fake_plugin', 'fake_theme', 'obfuscated_malware'}
        return category in malware_categories

    def _check_malware_requirements(self, finding: Dict[str, Any], stage: PipelineStage) -> List[str]:
        """Validate malware-specific requirements."""
        warnings = []

        # Malware must have high specialist confidence
        if stage.value >= PipelineStage.SPECIALIST.value:
            conf = finding.get('specialist_confidence', 0)
            if conf is None:
                warnings.append("CRITICAL MALWARE BUG: specialist_confidence is None for malware! Must be >= 95.")
            elif conf < 95:
                warnings.append(f"Malware must have specialist_confidence >= 95, got {conf}")

        # Malware must have correct auto_fix_classification
        if stage.value >= PipelineStage.TRIAGE.value:
            classification = finding.get('auto_fix_classification')
            if classification != 'DELETE_COMPONENT':
                warnings.append(f"Malware must have auto_fix_classification='DELETE_COMPONENT', got '{classification}'")

            if not finding.get('requires_deletion'):
                warnings.append("Malware must have requires_deletion=True")

        # Malware must have component info
        if stage.value >= PipelineStage.COMPONENT_GROUPER.value:
            if not finding.get('component_name'):
                warnings.append("CRITICAL MALWARE BUG: Missing component_name! Cannot group malware component.")
            if not finding.get('component_type'):
                warnings.append("CRITICAL MALWARE BUG: Missing component_type! Cannot group malware component.")

        return warnings

    def validate_batch(self, findings: List[Dict[str, Any]], stage: PipelineStage, strict: bool = True) -> Dict[str, List[str]]:
        """
        Validate a batch of findings.

        Args:
            findings: List of findings to validate
            stage: Current pipeline stage
            strict: If True, raise ValidationError on first failure

        Returns:
            Dict mapping finding IDs to warning lists

        Raises:
            ValidationError: If strict=True and any validation fails
        """
        all_warnings = {}

        for finding in findings:
            finding_id = finding.get('id', 'UNKNOWN')
            warnings = self.validate(finding, stage, strict=False)

            if warnings:
                all_warnings[finding_id] = warnings

                if strict:
                    raise ValidationError(f"Validation failed for {finding_id}: " + "; ".join(warnings))

        return all_warnings

    def check_field_preservation(self, before: Dict[str, Any], after: Dict[str, Any],
                                critical_fields: List[str]) -> List[str]:
        """
        Check that critical fields are preserved across pipeline stages.

        Args:
            before: Finding before transformation
            after: Finding after transformation
            critical_fields: List of field names that MUST be preserved

        Returns:
            List of warnings for fields that were lost or modified
        """
        warnings = []

        for field in critical_fields:
            if field in before:
                if field not in after:
                    warnings.append(f"CRITICAL: Field '{field}' was LOST! Value before: {before[field]}")
                elif before[field] != after[field]:
                    warnings.append(f"WARNING: Field '{field}' was MODIFIED! Before: {before[field]}, After: {after[field]}")

        return warnings


# Convenience function for quick validation
def validate_finding(finding: Dict[str, Any], stage: PipelineStage, strict: bool = True) -> List[str]:
    """
    Quick validation function.

    Args:
        finding: Finding to validate
        stage: Current pipeline stage
        strict: If True, raise ValidationError on failure

    Returns:
        List of warning messages
    """
    validator = FindingValidator()
    return validator.validate(finding, stage, strict=strict)


# Critical fields that must NEVER be lost or modified
CRITICAL_PRESERVATION_FIELDS = [
    'id',
    'file',
    'severity',
    'specialist_confidence',  # NEVER overwrite!
    'category',  # Required for malware detection
]


if __name__ == '__main__':
    # Example usage and tests
    print("=" * 80)
    print("Finding Schema Validator - Test Suite")
    print("=" * 80)
    print()

    validator = FindingValidator()

    # Test 1: Valid malware finding
    print("Test 1: Valid Malware Finding")
    print("-" * 80)
    malware_finding = {
        "id": "MALWARE-001",
        "file": "wp-content/plugins/malicious/malicious.php",
        "line": 1098,
        "severity": "CRITICAL",
        "title": "Obfuscated eval() backdoor",
        "description": "Malicious backdoor detected",
        "type": "vulnerability",
        "specialist_confidence": 100,
        "category": "backdoor",
        "verification_status": "CONFIRMED",
        "verification_confidence": 100,
        "triage_reasoning": "Clear malware",
        "auto_fix_classification": "DELETE_COMPONENT",
        "auto_fix_confidence": 100,
        "auto_fix_reasoning": "Malware must be deleted",
        "requires_deletion": True,
        "component_type": "plugin",
        "component_name": "malicious",
        "component_path": "wp-content/plugins/malicious/",
        "display_name": "Malicious",
        "impact_score": 100,
        "impact_breakdown": {"severity_weight": 100, "confidence": 100, "exploitability": 1.0}
    }

    warnings = validator.validate(malware_finding, PipelineStage.COMPONENT_GROUPER, strict=False)
    if warnings:
        print(f"❌ FAILED with {len(warnings)} warnings:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("✅ PASSED - Valid malware finding")
    print()

    # Test 2: Malware with missing specialist_confidence (BUG!)
    print("Test 2: Malware with Missing specialist_confidence (Current Bug)")
    print("-" * 80)
    buggy_malware = malware_finding.copy()
    del buggy_malware['specialist_confidence']

    warnings = validator.validate(buggy_malware, PipelineStage.COMPONENT_GROUPER, strict=False)
    if warnings:
        print(f"❌ FAILED with {len(warnings)} warnings:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("✅ PASSED")
    print()

    # Test 3: Malware with None specialist_confidence (Current Bug!)
    print("Test 3: Malware with specialist_confidence=None (Current Bug)")
    print("-" * 80)
    buggy_malware2 = malware_finding.copy()
    buggy_malware2['specialist_confidence'] = None

    warnings = validator.validate(buggy_malware2, PipelineStage.COMPONENT_GROUPER, strict=False)
    if warnings:
        print(f"❌ FAILED with {len(warnings)} warnings:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("✅ PASSED")
    print()

    # Test 4: Using deprecated fields
    print("Test 4: Using Deprecated Fields")
    print("-" * 80)
    deprecated_finding = {
        "id": "SQL-001",
        "file": "test.php",
        "severity": "HIGH",
        "title": "SQL Injection",
        "description": "Test",
        "type": "vulnerability",
        "confidence": 95,  # DEPRECATED! Should be specialist_confidence
        "auto_fixable": True  # DEPRECATED! Should be specialist_auto_fixable
    }

    warnings = validator.validate(deprecated_finding, PipelineStage.SPECIALIST, strict=False)
    if warnings:
        print(f"⚠️  {len(warnings)} warnings:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("✅ PASSED")
    print()

    # Test 5: Field preservation check
    print("Test 5: Field Preservation Check")
    print("-" * 80)
    before = {
        "id": "SQL-001",
        "specialist_confidence": 95,
        "category": "sql_injection"
    }
    after = {
        "id": "SQL-001",
        "specialist_confidence": 85,  # MODIFIED! Should be preserved
        # category MISSING! Should be preserved
    }

    preservation_warnings = validator.check_field_preservation(before, after, CRITICAL_PRESERVATION_FIELDS)
    if preservation_warnings:
        print(f"❌ {len(preservation_warnings)} critical issues:")
        for w in preservation_warnings:
            print(f"  - {w}")
    else:
        print("✅ PASSED - All critical fields preserved")
    print()

    print("=" * 80)
    print("Test suite complete!")
    print("=" * 80)
