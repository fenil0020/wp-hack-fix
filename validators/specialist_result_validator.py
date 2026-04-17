#!/usr/bin/env python3
"""
Specialist Result Validator

Validates that specialist findings meet quality standards:
- Include actual code snippets (prove content analysis)
- Reference files that exist in contract (prevent hallucinations)
- Have all required fields
- Meet severity guidelines

Author: Hardy (with Claude Code)
Date: 2025-11-10
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ValidationResult:
    """Result of validation check"""

    is_valid: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def __str__(self):
        if self.is_valid:
            if self.warnings:
                warning_str = "\n".join(f"  ⚠️  {w}" for w in self.warnings)
                return f"✅ Validation passed with warnings:\n{warning_str}"
            return "✅ Validation passed"
        else:
            error_str = "\n".join(f"  ❌ {e}" for e in self.errors)
            warning_str = (
                "\n".join(f"  ⚠️  {w}" for w in self.warnings) if self.warnings else ""
            )
            result = f"❌ Validation failed:\n{error_str}"
            if warning_str:
                result += f"\n{warning_str}"
            return result


class SpecialistResultValidator:
    """Validates specialist findings for quality and correctness"""

    # Required fields in every finding
    REQUIRED_FIELDS = [
        "id",
        "category",
        "severity",
        "title",
        "file",
        "line",
        "vulnerable_code",  # Still required - specialists SHOULD add this
        "explanation",  # Changed from "issue" to match current specialist output
        "recommendation",  # Changed from "fix" to match current specialist output
    ]

    # Valid severity levels
    VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    # Minimum code snippet length (characters)
    MIN_CODE_SNIPPET_LENGTH = 10

    # Maximum reasonable line number
    MAX_LINE_NUMBER = 100000

    def __init__(self, file_contract: Dict[str, Any]):
        """
        Initialize validator with file contract.

        Args:
            file_contract: File contract from file discovery
                          Must contain 'files' key with list of file dicts
        """
        self.file_contract = file_contract

        # Build set of valid file paths from contract
        self.contract_files = set(
            f.get("path") for f in file_contract.get("files", []) if f.get("path")
        )

        if not self.contract_files:
            raise ValueError("File contract contains no files")

    def validate(self, specialist_result: Dict[str, Any]) -> ValidationResult:
        """
        Validate specialist result.

        Args:
            specialist_result: Result from specialist.run()
                              Expected format: {'findings': [...], 'metadata': {...}}

        Returns:
            ValidationResult with errors and warnings
        """
        errors = []
        warnings = []

        # Check result structure
        if not isinstance(specialist_result, dict):
            errors.append("Result must be a dictionary")
            return ValidationResult(False, errors, warnings)

        findings = specialist_result.get("findings", [])

        if not isinstance(findings, list):
            errors.append("'findings' must be a list")
            return ValidationResult(False, errors, warnings)

        # Validate each finding
        for i, finding in enumerate(findings):
            finding_errors, finding_warnings = self._validate_finding(finding, i)
            errors.extend(finding_errors)
            warnings.extend(finding_warnings)

        # Validation passes if no errors (warnings are acceptable)
        is_valid = len(errors) == 0
        return ValidationResult(is_valid, errors, warnings)

    def _validate_finding(self, finding: Dict, index: int) -> tuple:
        """
        Validate a single finding.

        Args:
            finding: Finding dictionary
            index: Index in findings list (for error messages)

        Returns:
            Tuple of (errors, warnings) lists
        """
        errors = []
        warnings = []
        prefix = f"Finding #{index + 1}"

        # Check if finding is a dict
        if not isinstance(finding, dict):
            errors.append(f"{prefix}: Must be a dictionary, got {type(finding)}")
            return errors, warnings

        # 1. Check required fields
        for field in self.REQUIRED_FIELDS:
            if field not in finding:
                errors.append(f"{prefix}: Missing required field '{field}'")

        # If critical fields are missing, skip further validation
        if "file" not in finding or "severity" not in finding:
            return errors, warnings

        # 2. Validate severity
        severity = finding.get("severity", "")
        if severity not in self.VALID_SEVERITIES:
            errors.append(
                f"{prefix}: Invalid severity '{severity}'. "
                f"Must be one of: {', '.join(self.VALID_SEVERITIES)}"
            )

        # 3. Validate file exists in contract (CRITICAL - prevents hallucinations)
        file_path = finding.get("file", "")
        if file_path and file_path not in self.contract_files:
            errors.append(
                f"{prefix}: File '{file_path}' not in contract (HALLUCINATION DETECTED)"
            )

        # 4. Validate line number
        line = finding.get("line")
        if line is not None:
            if not isinstance(line, int):
                errors.append(
                    f"{prefix}: Line number must be integer, got {type(line)}"
                )
            elif line < 1:
                errors.append(f"{prefix}: Invalid line number {line} (must be >= 1)")
            elif line > self.MAX_LINE_NUMBER:
                warnings.append(
                    f"{prefix}: Suspiciously large line number {line} "
                    f"(file may not be that long)"
                )

        # 5. Validate code snippet quality (CRITICAL - proves content analysis)
        vulnerable_code = finding.get("vulnerable_code", "")
        if not vulnerable_code or len(vulnerable_code.strip()) == 0:
            errors.append(
                f"{prefix}: Empty 'vulnerable_code' field "
                "(no proof of content analysis)"
            )
        elif len(vulnerable_code.strip()) < self.MIN_CODE_SNIPPET_LENGTH:
            warnings.append(
                f"{prefix}: Very short vulnerable_code ('{vulnerable_code.strip()}') - "
                "may be too generic"
            )
        elif self._is_generic_snippet(vulnerable_code):
            warnings.append(
                f"{prefix}: Generic code snippet detected - "
                "should quote actual code from file"
            )

        # 6. Validate title and explanation are descriptive
        title = finding.get("title", "")
        if len(title.strip()) < 10:
            warnings.append(f"{prefix}: Title too short ('{title}')")

        explanation = finding.get("explanation", "")
        if len(explanation.strip()) < 20:
            warnings.append(f"{prefix}: Explanation too short")

        # 7. Validate recommendation exists
        recommendation = finding.get("recommendation", "")
        if len(recommendation.strip()) < 10:
            warnings.append(f"{prefix}: Recommendation too short or missing")

        return errors, warnings

    def _is_generic_snippet(self, code: str) -> bool:
        """
        Check if code snippet is too generic.

        Generic snippets like "User input in query" don't prove
        actual content was analyzed.

        Args:
            code: Code snippet to check

        Returns:
            True if snippet appears generic
        """
        # Generic phrases that suggest the snippet was made up
        generic_patterns = [
            "user input",
            "database query",
            "unescaped output",
            "file upload",
            "example:",
            "...",  # Indicates truncated/made-up example
            "plugin slug:",
            "file:",
        ]

        code_lower = code.lower().strip()

        # If the code is just a description, it's generic
        for pattern in generic_patterns:
            if code_lower.startswith(pattern):
                return True

        return False


def validate_specialist_result(
    specialist_name: str,
    result: Dict[str, Any],
    file_contract: Dict[str, Any],
    verbose: bool = True,
) -> ValidationResult:
    """
    Convenience function to validate specialist result.

    Args:
        specialist_name: Name of specialist (for logging)
        result: Specialist result to validate
        file_contract: File contract for validation
        verbose: Whether to print validation results

    Returns:
        ValidationResult object
    """
    try:
        validator = SpecialistResultValidator(file_contract)
        validation = validator.validate(result)

        if verbose:
            if not validation.is_valid:
                print(f"\n❌ Specialist '{specialist_name}' validation failed:")
                for error in validation.errors:
                    print(f"  {error}")
            else:
                print(f"✅ Specialist '{specialist_name}' validation passed")

            if validation.warnings:
                print(f"  Warnings:")
                for warning in validation.warnings:
                    print(f"    {warning}")

        return validation

    except Exception as e:
        error_msg = f"Validation error: {str(e)}"
        print(f"❌ {error_msg}")
        return ValidationResult(False, [error_msg], [])


if __name__ == "__main__":
    """Test the validator with example data"""
    import json

    print("=" * 80)
    print("SPECIALIST RESULT VALIDATOR - UNIT TEST")
    print("=" * 80)

    # Example file contract
    file_contract = {
        "files": [
            {"path": "wp-content/plugins/test/test.php", "size": 1000},
            {"path": "wp-content/plugins/test/admin.php", "size": 2000},
        ],
        "total_files": 2,
    }

    # Test 1: Valid finding
    print("\n--- Test 1: Valid Finding ---")
    valid_result = {
        "findings": [
            {
                "id": "TEST-001",
                "category": "sql-injection",
                "severity": "CRITICAL",
                "title": "SQL Injection in user query",
                "file": "wp-content/plugins/test/test.php",
                "line": 42,
                "vulnerable_code": '$wpdb->query("SELECT * FROM users WHERE id = " . $_GET["id"])',
                "issue": "Direct concatenation of user input into SQL query without sanitization or prepared statements",
                "fix": 'Use $wpdb->prepare() with placeholders: $wpdb->prepare("SELECT * FROM users WHERE id = %d", $_GET["id"])',
            }
        ]
    }

    result = validate_specialist_result("test-valid", valid_result, file_contract)
    assert result.is_valid, "Valid finding should pass"
    print("✅ Test 1 passed")

    # Test 2: Hallucinated file
    print("\n--- Test 2: Hallucinated File ---")
    hallucinated_result = {
        "findings": [
            {
                "id": "TEST-002",
                "category": "xss",
                "severity": "HIGH",
                "title": "XSS vulnerability",
                "file": "wp-content/plugins/nonexistent/fake.php",  # Not in contract!
                "line": 10,
                "vulnerable_code": 'echo $_GET["name"]',
                "issue": "Unescaped output of user input",
                "fix": 'Use esc_html($_GET["name"])',
            }
        ]
    }

    result = validate_specialist_result(
        "test-hallucination", hallucinated_result, file_contract
    )
    assert not result.is_valid, "Hallucinated file should fail"
    assert any("HALLUCINATION" in err for err in result.errors), (
        "Should detect hallucination"
    )
    print("✅ Test 2 passed")

    # Test 3: Missing required fields
    print("\n--- Test 3: Missing Required Fields ---")
    incomplete_result = {
        "findings": [
            {
                "id": "TEST-003",
                "severity": "HIGH",
                "file": "wp-content/plugins/test/test.php",
                # Missing: category, title, line, vulnerable_code, issue, fix
            }
        ]
    }

    result = validate_specialist_result(
        "test-incomplete", incomplete_result, file_contract
    )
    assert not result.is_valid, "Incomplete finding should fail"
    assert len(result.errors) >= 6, "Should report all missing fields"
    print("✅ Test 3 passed")

    # Test 4: Generic code snippet
    print("\n--- Test 4: Generic Code Snippet ---")
    generic_result = {
        "findings": [
            {
                "id": "TEST-004",
                "category": "sql-injection",
                "severity": "CRITICAL",
                "title": "SQL Injection detected",
                "file": "wp-content/plugins/test/test.php",
                "line": 42,
                "vulnerable_code": "User input in query",  # Too generic!
                "issue": "SQL injection vulnerability",
                "fix": "Use prepared statements",
            }
        ]
    }

    result = validate_specialist_result("test-generic", generic_result, file_contract)
    assert result.is_valid, "Should pass but with warnings"
    assert len(result.warnings) > 0, "Should warn about generic snippet"
    print("✅ Test 4 passed")

    # Test 5: Invalid severity
    print("\n--- Test 5: Invalid Severity ---")
    invalid_severity_result = {
        "findings": [
            {
                "id": "TEST-005",
                "category": "xss",
                "severity": "SUPER_CRITICAL",  # Invalid!
                "title": "XSS vulnerability",
                "file": "wp-content/plugins/test/test.php",
                "line": 10,
                "vulnerable_code": 'echo $_GET["input"]',
                "issue": "XSS issue",
                "fix": "Use esc_html()",
            }
        ]
    }

    result = validate_specialist_result(
        "test-severity", invalid_severity_result, file_contract
    )
    assert not result.is_valid, "Invalid severity should fail"
    print("✅ Test 5 passed")

    print("\n" + "=" * 80)
    print("ALL UNIT TESTS PASSED ✅")
    print("=" * 80)
    print("\nValidator is ready for integration.")
