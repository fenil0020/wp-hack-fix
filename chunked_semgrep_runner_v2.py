#!/usr/bin/env python3
"""
ChunkedSemgrepRunner v2 - SIMPLIFIED APPROACH

Problem: Semgrep times out on 4,000+ files
Solution: Split by DIRECTORY PATTERNS, not individual files

Strategy:
- Chunk 1: wp-content/plugins/plugin-a-*
- Chunk 2: wp-content/plugins/plugin-b-*
- Chunk 3: wp-content/themes/*
- Chunk 4: wp-admin/*
- etc.

This is MUCH faster than copying files and avoids Windows command-line limits.
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional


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


class ChunkedSemgrepRunnerV2:
    """
    Run Semgrep in chunks by scanning different directory patterns.

    Much simpler than v1:
    - No file copying
    - No command-line length issues
    - Natural WordPress directory structure
    """

    def __init__(
        self,
        wordpress_path: str,
        report_dir: str,
        max_workers: int = 4,
        timeout_per_chunk: int = 600,  # 10 minutes per chunk
        id_generator=None,  # Centralized ID generator for unique IDs
    ):
        self.wordpress_path = Path(wordpress_path)
        self.report_dir = Path(report_dir)
        self.max_workers = max_workers
        self.timeout_per_chunk = timeout_per_chunk
        self.id_generator = id_generator  # Will be used for generating unique IDs

        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.failed_chunks = []

    def find_wp_content(self) -> Optional[Path]:
        """Find wp-content directory in the WordPress installation."""
        # Common locations
        candidates = [
            self.wordpress_path / "files" / "wp-content",
            self.wordpress_path / "htdocs" / "wp-content",
            self.wordpress_path / "public_html" / "wp-content",
            self.wordpress_path / "wp-content",
        ]

        for candidate in candidates:
            if candidate.exists():
                return candidate

        return None

    def get_directory_chunks(self) -> List[Dict]:
        """
        Get natural directory chunks based on WordPress structure.

        Returns:
            List of chunk definitions with patterns
        """
        chunks = []

        # Find wp-content directory
        wp_content = self.find_wp_content()
        if not wp_content:
            print("   ⚠️  wp-content directory not found!")
            return chunks

        # Get relative path from wordpress_path to wp-content
        wp_content_rel = wp_content.relative_to(self.wordpress_path)

        print(f"   📍 Found wp-content at: {wp_content_rel}")

        # Get all plugin directories
        plugins_dir = wp_content / "plugins"
        if plugins_dir.exists():
            plugin_dirs = [d for d in plugins_dir.iterdir() if d.is_dir()]

            # Group plugins into chunks (max 20 plugins per chunk to avoid huge scans)
            chunk_size = 20
            for i in range(0, len(plugin_dirs), chunk_size):
                plugin_batch = plugin_dirs[i : i + chunk_size]
                plugin_names = [d.name for d in plugin_batch]

                chunks.append(
                    {
                        "name": f"plugins-{i // chunk_size + 1:02d}",
                        "pattern": f"{wp_content_rel}/plugins/{{"
                        + ",".join(plugin_names)
                        + "}}",
                        "description": f"Plugins chunk {i // chunk_size + 1} ({len(plugin_batch)} plugins)",
                    }
                )

        # Themes
        themes_dir = wp_content / "themes"
        if themes_dir.exists():
            chunks.append(
                {
                    "name": "themes",
                    "pattern": f"{wp_content_rel}/themes",
                    "description": "All themes",
                }
            )

        # IMPROVEMENT: Uploads directory excluded from Semgrep scan
        # Reason: Takes 9+ minutes to scan only 11 files (binary/data files)
        # Uploads are better handled by specialists with targeted malware detection
        # uploads_dir = wp_content / 'uploads'
        # if uploads_dir.exists():
        #     chunks.append({
        #         'name': 'uploads',
        #         'pattern': f'{wp_content_rel}/uploads',
        #         'description': 'Uploads directory'
        #     })

        # MU plugins
        mu_plugins_dir = wp_content / "mu-plugins"
        if mu_plugins_dir.exists():
            chunks.append(
                {
                    "name": "mu-plugins",
                    "pattern": f"{wp_content_rel}/mu-plugins",
                    "description": "Must-use plugins",
                }
            )

        # WordPress core (low priority, usually not scanned)
        # chunks.append({
        #     'name': 'wp-core',
        #     'pattern': 'files/wp-{admin,includes}',
        #     'description': 'WordPress core files'
        # })

        print(f"📦 Created {len(chunks)} directory-based chunks")
        for chunk in chunks:
            print(f"   - {chunk['name']}: {chunk['description']}")

        return chunks

    def run_semgrep_on_chunk(self, chunk_id: int, chunk_def: Dict) -> Optional[Dict]:
        """
        Run Semgrep on a specific directory pattern.

        Args:
            chunk_id: Chunk identifier
            chunk_def: Chunk definition with name, pattern, description

        Returns:
            Results dict or None if failed
        """
        chunk_name = chunk_def["name"]
        chunk_output = self.report_dir / f"{chunk_name}-results.json"

        try:
            print(f"   🔍 Chunk '{chunk_name}': {chunk_def['description']}...")
            start_time = time.time()

            # Semgrep exe path (cross-platform)
            semgrep_exe = get_semgrep_path()
            if not semgrep_exe:
                print(f"      ❌ Semgrep not found. Install with: pip install semgrep")
                return None

            # Build Semgrep command with --include pattern
            cmd = [
                semgrep_exe,
                "scan",
                "--config=auto",
                "--json",
                "--output",
                str(chunk_output),
                "--max-memory",
                "4000",
                "--timeout",
                "60",
                "--include",
                chunk_def["pattern"],
                str(self.wordpress_path),
            ]

            # Clean environment
            env = os.environ.copy()
            if "PYTHONPATH" in env:
                del env["PYTHONPATH"]

            # Run Semgrep
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_per_chunk,
                env=env,
                errors="ignore",  # Ignore Unicode errors
            )

            elapsed = time.time() - start_time

            # Exit codes: 0 = no findings, 1 = findings, 2+ = errors
            if result.returncode >= 2:
                print(
                    f"      ❌ '{chunk_name}': Semgrep error (code {result.returncode})"
                )
                if result.stderr:
                    print(f"         STDERR: {result.stderr[:300]}")
                self.failed_chunks.append(
                    {
                        "chunk_name": chunk_name,
                        "error": f"Exit code {result.returncode}",
                        "stderr": result.stderr[:500] if result.stderr else "",
                    }
                )
                return None

            # Check output
            if not chunk_output.exists():
                print(f"      ⚠️  '{chunk_name}': No output file")
                self.failed_chunks.append(
                    {"chunk_name": chunk_name, "error": "No output file created"}
                )
                return None

            # Parse results
            with open(chunk_output, encoding="utf-8", errors="ignore") as f:
                chunk_results = json.load(f)

            findings_count = len(chunk_results.get("results", []))
            errors_count = len(chunk_results.get("errors", []))

            emoji = "✅" if result.returncode == 0 else "🔍"
            print(
                f"      {emoji} '{chunk_name}': {findings_count} findings, {errors_count} errors ({elapsed:.1f}s)"
            )

            return {
                "chunk_name": chunk_name,
                "results": chunk_results,
                "duration": elapsed,
                "status": "success",
            }

        except subprocess.TimeoutExpired:
            print(f"      ❌ '{chunk_name}': TIMEOUT after {self.timeout_per_chunk}s")
            self.failed_chunks.append(
                {
                    "chunk_name": chunk_name,
                    "error": f"Timeout after {self.timeout_per_chunk}s",
                }
            )
            return None

        except Exception as e:
            print(f"      ❌ '{chunk_name}': ERROR - {str(e)}")
            self.failed_chunks.append({"chunk_name": chunk_name, "error": str(e)})
            return None

    def merge_results(self, chunk_results: List[Dict]) -> Dict:
        """Merge results from all chunks."""
        print("\n🔀 Merging results...")

        merged = {
            "results": [],
            "errors": [],
            "paths": {"scanned": []},
            "metadata": {
                "scan_type": "chunked_directory_patterns",
                "chunk_count": len(chunk_results),
                "failed_chunks": len(self.failed_chunks),
                "timestamp": datetime.now().isoformat(),
            },
        }

        seen_findings = set()
        total_duration = 0

        for chunk_result in chunk_results:
            if chunk_result["status"] != "success":
                continue

            total_duration += chunk_result["duration"]
            semgrep_output = chunk_result["results"]

            # Merge findings with deduplication
            for finding in semgrep_output.get("results", []):
                key = (
                    finding.get("path", ""),
                    finding.get("start", {}).get("line", 0),
                    finding.get("check_id", ""),
                )

                if key not in seen_findings:
                    seen_findings.add(key)
                    merged["results"].append(finding)

            merged["errors"].extend(semgrep_output.get("errors", []))
            merged["paths"]["scanned"].extend(
                semgrep_output.get("paths", {}).get("scanned", [])
            )

        merged["metadata"]["total_duration_seconds"] = total_duration
        merged["metadata"]["findings_count"] = len(merged["results"])
        merged["metadata"]["error_count"] = len(merged["errors"])
        merged["metadata"]["files_scanned"] = len(merged["paths"]["scanned"])

        if self.failed_chunks:
            merged["metadata"]["failed_chunks_details"] = self.failed_chunks

        print(f"   ✅ Merged {len(merged['results'])} unique findings")
        print(f"   ⏱️  Total: {total_duration:.1f}s across {len(chunk_results)} chunks")

        return merged

    def run_chunked_scan(self) -> Dict:
        """Main entry point."""
        print("=" * 88)
        print("🚀 CHUNKED SEMGREP RUNNER V2 - Directory Pattern Strategy")
        print("=" * 88)
        print(f"WordPress: {self.wordpress_path}")
        print(f"Report: {self.report_dir}")
        print(f"Workers: {self.max_workers} parallel")
        print(f"Timeout: {self.timeout_per_chunk}s per chunk")
        print("=" * 88)
        print()

        overall_start = time.time()

        # Get directory chunks
        chunks = self.get_directory_chunks()
        if not chunks:
            print("❌ No chunks created!")
            return {"results": [], "errors": [], "metadata": {"error": "no_chunks"}}

        print()
        print(f"⚡ Running {len(chunks)} chunks ({self.max_workers} parallel)...\n")

        # Run parallel scans
        successful_results = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_chunk = {
                executor.submit(self.run_semgrep_on_chunk, i, chunk): i
                for i, chunk in enumerate(chunks)
            }

            for future in as_completed(future_to_chunk):
                try:
                    result = future.result()
                    if result:
                        successful_results.append(result)
                except Exception as e:
                    print(f"      ❌ Unexpected error: {e}")

        print()

        # Merge results
        merged = self.merge_results(successful_results)

        # Save
        output_path = self.report_dir / "semgrep-results.json"
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(merged, f, indent=2)

        print(f"\n💾 Saved: {output_path}")

        if self.failed_chunks:
            failures_path = self.report_dir / "chunk-failures.json"
            with open(failures_path, "w", encoding="utf-8") as f:
                json.dump(self.failed_chunks, f, indent=2)
            print(f"⚠️  Failures: {failures_path}")

        overall_elapsed = time.time() - overall_start

        print("\n" + "=" * 88)
        print("✅ SCAN COMPLETE")
        print("=" * 88)
        print(f"Chunks: {len(successful_results)}/{len(chunks)}")
        print(f"Findings: {len(merged['results'])}")
        print(f"Errors: {len(merged['errors'])}")
        print(f"Time: {overall_elapsed:.1f}s (~{overall_elapsed / 60:.1f} min)")
        print("=" * 88)

        return merged


def main():
    import sys

    if len(sys.argv) < 2:
        print(
            "Usage: python chunked_semgrep_runner_v2.py <wordpress-path> [report-dir]"
        )
        sys.exit(1)

    wordpress_path = sys.argv[1]
    report_dir = (
        sys.argv[2]
        if len(sys.argv) > 2
        else f"security-audit-reports/chunked-v2-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    )

    runner = ChunkedSemgrepRunnerV2(
        wordpress_path=wordpress_path, report_dir=report_dir, max_workers=4
    )

    results = runner.run_chunked_scan()

    print(f"\n✅ Total findings: {len(results['results'])}")


if __name__ == "__main__":
    main()
