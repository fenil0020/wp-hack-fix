#!/usr/bin/env python3
"""
WordPress Security Scanner using Semgrep CLI
Runs Semgrep with WordPress-specific rules and saves results to JSON
"""

import subprocess
import json
import sys
import os
import shutil
import platform
from pathlib import Path
from datetime import datetime


def get_semgrep_path():
    """
    Get the semgrep executable path, cross-platform compatible.

    Returns:
        str: Path to semgrep executable, or None if not found
    """
    # First, try to find semgrep in PATH (works on Linux/Docker)
    semgrep_in_path = shutil.which('semgrep')
    if semgrep_in_path:
        return semgrep_in_path

    # Platform-specific fallbacks
    if platform.system() == 'Windows':
        # Windows: Check common locations
        windows_paths = [
            os.path.expanduser(r'~\.semgrep-venv\Scripts\semgrep.exe'),
            r'C:\Users\Hardy\.semgrep-venv\Scripts\semgrep.exe',
            os.path.join(sys.prefix, 'Scripts', 'semgrep.exe'),
        ]
        for path in windows_paths:
            if os.path.exists(path):
                return path
    else:
        # Linux/Mac: Check common locations
        linux_paths = [
            '/usr/local/bin/semgrep',
            '/usr/bin/semgrep',
            os.path.join(sys.prefix, 'bin', 'semgrep'),
            os.path.expanduser('~/.local/bin/semgrep'),
        ]
        for path in linux_paths:
            if os.path.exists(path):
                return path

    return None


def run_semgrep_scan(wordpress_path, output_json="semgrep-results.json"):
    """
    Run Semgrep scan on WordPress directory

    Args:
        wordpress_path: Path to WordPress installation
        output_json: Output file for JSON results

    Returns:
        dict: Scan results with success status and findings
    """
    wordpress_path = Path(wordpress_path).resolve()

    if not wordpress_path.exists():
        return {
            'success': False,
            'error': f'WordPress path does not exist: {wordpress_path}'
        }

    print(f"🔍 Starting Semgrep scan on: {wordpress_path}")
    print(f"📊 Output will be saved to: {output_json}")

    # Get semgrep path (cross-platform)
    semgrep_exe = get_semgrep_path()

    # Check if semgrep exists
    if not semgrep_exe:
        return {
            'success': False,
            'error': 'Semgrep not found. Install with: pip install semgrep'
        }

    # Test semgrep
    try:
        test_result = subprocess.run(
            [semgrep_exe, '--version'],
            capture_output=True,
            timeout=15  # Increased timeout for slow systems
        )
        if test_result.returncode == 0:
            version_info = test_result.stdout.decode().strip()
            print(f"✓ Using Semgrep: {version_info}")
        else:
            return {
                'success': False,
                'error': f'Semgrep test failed (exit code {test_result.returncode}): {test_result.stderr.decode()}'
            }
    except Exception as e:
        return {
            'success': False,
            'error': f'Failed to run Semgrep: {e}'
        }

    # Semgrep command with WordPress security rules
    cmd = [
        semgrep_exe,
        'scan',
        '--config=auto',  # Auto-detect language and use appropriate rules
        '--json',
        '--output', output_json,
        '--max-memory', '4000',  # 4GB max memory
        '--timeout', '300',  # 5 minute timeout per file
        '--verbose',
        str(wordpress_path)
    ]

    # Alternative: Use specific PHP rulesets
    # Uncomment if you want more focused scanning:
    # cmd = [
    #     'semgrep',
    #     'scan',
    #     '--config=p/php',  # PHP security rules
    #     '--config=p/sql-injection',  # SQL injection rules
    #     '--config=p/xss',  # XSS rules
    #     '--config=p/security-audit',  # General security audit
    #     '--json',
    #     '--output', output_json,
    #     str(wordpress_path)
    # ]

    try:
        print(f"🚀 Executing: {' '.join(cmd)}")

        # Run Semgrep with clean environment (clear only PYTHONPATH pollution from ZKBioTime)
        # Keep other env vars that venv needs
        env = os.environ.copy()
        if 'PYTHONPATH' in env:
            del env['PYTHONPATH']  # Remove PYTHONPATH to avoid ZKBioTime conflicts

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=1200,  # 20 minute total timeout (WordPress sites can be large)
            env=env  # Use clean environment
        )

        # Semgrep returns exit code 1 if it finds issues (not an error)
        # Exit code 0 = no findings, 1 = findings, 2+ = actual errors
        if result.returncode >= 2:
            print(f"❌ Semgrep failed with exit code {result.returncode}")
            print(f"STDERR: {result.stderr}")
            return {
                'success': False,
                'error': f'Semgrep error (code {result.returncode}): {result.stderr}'
            }

        # Check if output file was created
        if not os.path.exists(output_json):
            return {
                'success': False,
                'error': f'Semgrep output file not created: {output_json}'
            }

        # Read and parse results
        with open(output_json, 'r', encoding='utf-8') as f:
            results = json.load(f)

        # Extract findings
        findings = results.get('results', [])
        errors = results.get('errors', [])

        # Count by severity
        severity_counts = {
            'ERROR': 0,
            'WARNING': 0,
            'INFO': 0
        }

        for finding in findings:
            severity = finding.get('extra', {}).get('severity', 'INFO').upper()
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        print(f"\n✅ Semgrep scan completed!")
        print(f"📈 Total findings: {len(findings)}")
        print(f"   🔴 Critical/High (ERROR): {severity_counts['ERROR']}")
        print(f"   🟡 Medium (WARNING): {severity_counts['WARNING']}")
        print(f"   🔵 Low (INFO): {severity_counts['INFO']}")

        if errors:
            print(f"⚠️  Scan errors: {len(errors)}")

        return {
            'success': True,
            'output_file': output_json,
            'total_findings': len(findings),
            'severity_counts': severity_counts,
            'findings': findings,
            'errors': errors,
            'scan_time': datetime.now().isoformat()
        }

    except subprocess.TimeoutExpired:
        return {
            'success': False,
            'error': 'Semgrep scan timed out (20 minutes)'
        }
    except Exception as e:
        return {
            'success': False,
            'error': f'Unexpected error: {str(e)}'
        }

def main():
    if len(sys.argv) < 2:
        print("Usage: python run-semgrep-scan.py <wordpress_path> [output_json]")
        print("\nExample:")
        print("  python run-semgrep-scan.py ./client-sites/example/wordpress")
        print("  python run-semgrep-scan.py ./client-sites/example/wordpress custom-output.json")
        sys.exit(1)

    wordpress_path = sys.argv[1]
    output_json = sys.argv[2] if len(sys.argv) > 2 else "semgrep-results.json"

    result = run_semgrep_scan(wordpress_path, output_json)

    if result['success']:
        print(f"\n✅ Results saved to: {output_json}")
        print(f"📊 Total findings: {result['total_findings']}")
        sys.exit(0)
    else:
        print(f"\n❌ Scan failed: {result['error']}")
        sys.exit(1)

if __name__ == '__main__':
    main()
