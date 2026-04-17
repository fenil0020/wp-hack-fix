#!/usr/bin/env python3
"""
THREE-STAGE SPECIALIST ADAPTER
===============================
Integration adapter for using three-stage specialists in the audit orchestrator.

This allows the orchestrator to seamlessly use either:
- Old pattern-based specialists (via focused_specialist_scanner)
- New three-stage specialists (via this adapter)

Author: Hardy (with Claude Code)
Date: October 2025
"""

import json
from pathlib import Path
from typing import Any, Dict, List

# Import exception for fail-fast behavior
from specialist_exceptions import SpecialistFailureException


class ThreeStageAdapter:
    """
    Adapter for integrating three-stage specialists into the audit orchestrator.

    Usage:
        adapter = ThreeStageAdapter(
            wordpress_path="path/to/site",
            file_contract=contract_dict,
            report_dir="path/to/reports"
        )

        # Run a three-stage specialist
        result = adapter.run_specialist('auth')
    """

    def __init__(
        self,
        wordpress_path: str,
        file_contract: dict,
        report_dir: str,
        id_generator=None,
        claude_executor=None,
    ):
        self.wordpress_path = wordpress_path
        self.file_contract = file_contract
        self.report_dir = report_dir
        self.id_generator = id_generator  # Centralized ID generator for unique IDs
        self.claude_executor = claude_executor  # Shared executor for cost tracking

        # Map specialist names to their classes
        self.specialist_map = {
            "xss": "XSSThreeStageSpecialist",
            "sql-injection": "SQLInjectionThreeStageSpecialist",
            "auth": "AuthThreeStageSpecialist",
            "file-security": "FileSecurityThreeStageSpecialist",
            "additional": "AdditionalThreeStageSpecialist",
            "config": "ConfigThreeStageSpecialist",
            "database-malware": "DatabaseMalwareThreeStageSpecialist",
            "php-malware": "PhpMalwareThreeStage",
        }

    def is_three_stage_specialist(self, specialist_name: str) -> bool:
        """
        Check if a specialist has a three-stage implementation.

        Args:
            specialist_name: Name of specialist (e.g., 'auth', 'file-security')

        Returns:
            True if three-stage version exists
        """
        return specialist_name in self.specialist_map

    def run_specialist(self, specialist_name: str) -> Dict[str, Any]:
        """
        Run a three-stage specialist.

        Args:
            specialist_name: Name of specialist to run

        Returns:
            Specialist findings in standard format
        """
        if not self.is_three_stage_specialist(specialist_name):
            raise ValueError(f"No three-stage implementation for {specialist_name}")

        # Import the specialist class dynamically
        class_name = self.specialist_map[specialist_name]

        if specialist_name == "xss":
            from specialists.xss_three_stage import XSSThreeStageSpecialist

            specialist = XSSThreeStageSpecialist(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        elif specialist_name == "sql-injection":
            from specialists.sql_injection_three_stage import (
                SQLInjectionThreeStageSpecialist,
            )

            specialist = SQLInjectionThreeStageSpecialist(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        elif specialist_name == "auth":
            from specialists.auth_three_stage import AuthThreeStageSpecialist

            specialist = AuthThreeStageSpecialist(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        elif specialist_name == "file-security":
            from specialists.file_security_three_stage import (
                FileSecurityThreeStageSpecialist,
            )

            specialist = FileSecurityThreeStageSpecialist(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        elif specialist_name == "additional":
            from specialists.additional_three_stage import (
                AdditionalThreeStageSpecialist,
            )

            specialist = AdditionalThreeStageSpecialist(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        elif specialist_name == "config":
            from specialists.config_three_stage import ConfigThreeStageSpecialist

            specialist = ConfigThreeStageSpecialist(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        elif specialist_name == "database-malware":
            from specialists.database_malware_three_stage import (
                DatabaseMalwareThreeStageSpecialist,
            )

            specialist = DatabaseMalwareThreeStageSpecialist(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        elif specialist_name == "php-malware":
            from specialists.php_malware_three_stage import PhpMalwareThreeStage

            specialist = PhpMalwareThreeStage(
                wordpress_path=self.wordpress_path,
                file_contract=self.file_contract,
                report_dir=self.report_dir,
                id_generator=self.id_generator,
                claude_executor=self.claude_executor,
            )
        else:
            raise ValueError(f"Unknown specialist: {specialist_name}")

        # Run the specialist with exception handling
        try:
            return specialist.run()
        except SpecialistFailureException as e:
            # Specialist failed critically - return failure status
            print(f"\n{'=' * 80}")
            print(f"🚨 THREE-STAGE SPECIALIST FAILURE")
            print(f"🚨 Specialist: {e.specialist}")
            print(f"🚨 Error: {e.error}")
            print(f"🚨 Batch failures: {len(e.batch_failures)}")
            print(f"{'=' * 80}\n")

            return {
                "status": "failed",
                "specialist": specialist_name,
                "error": e.error,
                "batch_failures": e.batch_failures,
                "failure_details": e.to_dict(),
            }

    def get_available_specialists(self) -> List[str]:
        """
        Get list of specialists with three-stage implementations.

        Returns:
            List of specialist names
        """
        return list(self.specialist_map.keys())

    def convert_to_orchestrator_format(
        self, specialist_result: Dict[str, Any], specialist_name: str
    ) -> Dict[str, Any]:
        """
        Convert three-stage specialist output to orchestrator format.

        The orchestrator expects a specific format - this ensures compatibility.

        Args:
            specialist_result: Output from three-stage specialist
            specialist_name: Name of specialist

        Returns:
            Result in orchestrator format
        """
        # FIX: Save findings to JSON file so orchestrator can load them
        # This ensures both new (embedded findings) and old (file-based) code paths work
        import json
        from pathlib import Path

        output_filename = f"{specialist_name}-findings.json"
        output_path = Path(self.report_dir) / output_filename

        # Write findings to JSON file for orchestrator to load
        findings_data = {
            "specialist": specialist_name,
            "findings": specialist_result.get("findings", []),
            "summary": specialist_result.get("summary", {}),
            "scan_metadata": specialist_result.get("scan_metadata", {}),
        }

        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(findings_data, indent=2, fp=f)
        except Exception as e:
            print(f"⚠️  WARNING: Failed to write {output_filename}: {e}")

        return {
            "specialist": specialist_name,
            "status": "success",
            "scan_metadata": specialist_result.get("scan_metadata", {}),
            "findings": specialist_result.get("findings", []),
            "summary": specialist_result.get("summary", {}),
            "output_file": str(output_path),  # Include output_file for compatibility
        }


def main():
    """Test the adapter"""
    import argparse

    parser = argparse.ArgumentParser(description="Three-Stage Specialist Adapter")
    parser.add_argument(
        "specialist",
        help="Specialist to run (auth, file-security, additional, config, database-malware)",
    )
    parser.add_argument("wordpress_path", help="Path to WordPress installation")
    parser.add_argument("report_dir", help="Directory for reports")
    args = parser.parse_args()

    # Load file contract
    contract_path = Path(args.report_dir) / "file-contract.json"
    if not contract_path.exists():
        print(f"ERROR: File contract not found: {contract_path}")
        return 1

    with open(contract_path) as f:
        file_contract = json.load(f)

    # Create adapter
    adapter = ThreeStageAdapter(
        wordpress_path=args.wordpress_path,
        file_contract=file_contract,
        report_dir=args.report_dir,
    )

    # Run specialist
    print(f"\nRunning three-stage {args.specialist} specialist...")
    result = adapter.run_specialist(args.specialist)

    # Convert to orchestrator format
    orchestrator_result = adapter.convert_to_orchestrator_format(
        result, args.specialist
    )

    # Save result
    output_file = Path(args.report_dir) / f"{args.specialist}-findings.json"
    with open(output_file, "w") as f:
        json.dump(orchestrator_result, f, indent=2)

    print(f"\nCompleted!")
    print(f"  Findings: {len(result['findings'])}")
    print(f"  Method: {result['scan_metadata']['method']}")
    print(f"  Output: {output_file}")

    return 0


if __name__ == "__main__":
    exit(main())
